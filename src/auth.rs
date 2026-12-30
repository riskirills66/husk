use std::collections::HashMap;
use std::fmt;
use std::io;

pub const RATE_LIMIT_MAX_FAILURES: usize = 5;
pub const RATE_LIMIT_WINDOW_MS: u64 = 5 * 60 * 1000;
pub const RATE_LIMIT_BASE_COOLDOWN_MS: u64 = 30 * 1000;
pub const RATE_LIMIT_MAX_COOLDOWN_MS: u64 = 300 * 1000;

/// Windows account identity used to match entries in `Config.allowed_windows_users`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsUser {
    pub account: String,
    pub domain: String,
    pub is_admin: bool,
}

pub fn allowed_user_matches(entry: &str, user: &WindowsUser) -> bool {
    let entry = entry.trim();
    if entry.is_empty() {
        return false;
    }
    let (entry_domain, entry_account) = match entry.split_once('\\') {
        Some((domain, account)) => (Some(domain.trim()), account.trim()),
        None => (None, entry),
    };
    if !entry_account.eq_ignore_ascii_case(&user.account) {
        return false;
    }
    match entry_domain {
        None => true,
        Some(domain) => domain == "." || domain.eq_ignore_ascii_case(&user.domain),
    }
}

#[derive(Debug)]
pub enum AuthError {
    InvalidCredentials,
    NotAuthorized,
    Windows(String),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::InvalidCredentials => write!(f, "Windows username or password is incorrect"),
            AuthError::NotAuthorized => {
                write!(f, "Windows account is not an allowed local administrator")
            }
            AuthError::Windows(message) => {
                write!(f, "Windows credential validation failed: {message}")
            }
        }
    }
}

impl std::error::Error for AuthError {}

pub trait CredentialValidator: Send + Sync {
    fn validate(&self, username: &str, password: &str) -> Result<WindowsUser, AuthError>;
}

/// Parses a Windows account name into the user and domain arguments for LogonUserW.
pub fn parse_windows_username(raw: &str) -> Result<(String, Option<String>), AuthError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(|c| c.is_control()) {
        return Err(AuthError::InvalidCredentials);
    }
    if let Some((domain, user)) = trimmed.split_once('\\') {
        let domain = domain.trim();
        let user = user.trim();
        if domain.is_empty() || user.is_empty() || user.contains('\\') {
            return Err(AuthError::InvalidCredentials);
        }
        return Ok((user.to_string(), Some(domain.to_string())));
    }
    if let Some((user, domain)) = trimmed.rsplit_once('@') {
        if user.is_empty() || domain.is_empty() {
            return Err(AuthError::InvalidCredentials);
        }
        return Ok((trimmed.to_string(), None));
    }
    Ok((trimmed.to_string(), Some(".".to_string())))
}

pub struct WindowsCredentialValidator;

impl CredentialValidator for WindowsCredentialValidator {
    fn validate(&self, username: &str, password: &str) -> Result<WindowsUser, AuthError> {
        use crate::launcher::OwnedHandle;
        use windows_sys::Win32::Foundation::{
            ERROR_ACCOUNT_DISABLED, ERROR_ACCOUNT_LOCKED_OUT, ERROR_ACCOUNT_RESTRICTION,
            ERROR_INVALID_LOGON_HOURS, ERROR_INVALID_WORKSTATION, ERROR_LOGON_FAILURE,
            ERROR_PASSWORD_EXPIRED, ERROR_PASSWORD_MUST_CHANGE, HANDLE,
        };
        use windows_sys::Win32::Security::{
            LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, LogonUserW,
        };
        if password.contains('\0') {
            return Err(AuthError::InvalidCredentials);
        }
        let (user, domain) = parse_windows_username(username)?;
        let user_wide = crate::wide(&user);
        let domain_wide = domain.as_deref().map(crate::wide);
        let mut password_wide = crate::wide(password);
        let mut raw_token: HANDLE = std::ptr::null_mut();
        let domain_ptr = domain_wide
            .as_deref()
            .map_or(std::ptr::null(), |value| value.as_ptr());
        // SAFETY: all strings are NUL-terminated UTF-16 and raw_token is an out pointer.
        let ok = unsafe {
            LogonUserW(
                user_wide.as_ptr(),
                domain_ptr,
                password_wide.as_ptr(),
                LOGON32_LOGON_INTERACTIVE,
                LOGON32_PROVIDER_DEFAULT,
                &mut raw_token,
            )
        };
        password_wide.fill(0);
        if ok == 0 {
            let error = io::Error::last_os_error();
            let code = error.raw_os_error().unwrap_or(0) as u32;
            return Err(match code {
                ERROR_LOGON_FAILURE
                | ERROR_ACCOUNT_RESTRICTION
                | ERROR_ACCOUNT_DISABLED
                | ERROR_ACCOUNT_LOCKED_OUT
                | ERROR_PASSWORD_EXPIRED
                | ERROR_PASSWORD_MUST_CHANGE
                | ERROR_INVALID_LOGON_HOURS
                | ERROR_INVALID_WORKSTATION => AuthError::InvalidCredentials,
                _ => AuthError::Windows(format!("LogonUserW failed: {error}")),
            });
        }
        // SAFETY: raw_token is a newly opened handle owned by the wrapper.
        let token = unsafe { OwnedHandle::from_raw(raw_token) }
            .ok_or_else(|| AuthError::Windows("LogonUserW returned an invalid token".into()))?;
        let is_admin = token_is_admin_or_linked(token.raw()).map_err(AuthError::Windows)?;
        let (account, domain) = token_account(token.raw()).map_err(AuthError::Windows)?;
        Ok(WindowsUser {
            account,
            domain,
            is_admin,
        })
    }
}

/// Resolves an account name accepted in `allowed_windows_users` to its string SID.
pub fn lookup_account_sid(name: &str) -> Option<String> {
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{LookupAccountNameW, SID_NAME_USE};

    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let name_wide = crate::wide(name);
    let mut sid_len = 0u32;
    let mut domain_len = 0u32;
    let mut use_type: SID_NAME_USE = 0;
    // SAFETY: null buffers with zero length are the documented sizing call.
    unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            name_wide.as_ptr(),
            std::ptr::null_mut(),
            &mut sid_len,
            std::ptr::null_mut(),
            &mut domain_len,
            &mut use_type,
        );
    }
    if sid_len == 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return None;
        }
    }
    let mut sid = vec![0u8; sid_len.max(1) as usize];
    let mut domain = vec![0u16; domain_len.max(1) as usize];
    // SAFETY: sid/domain are writable for their declared sizes.
    if unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            name_wide.as_ptr(),
            sid.as_mut_ptr() as *mut core::ffi::c_void,
            &mut sid_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut use_type,
        )
    } == 0
    {
        return None;
    }
    let mut sid_string: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: sid holds the SID written by LookupAccountNameW.
    if unsafe {
        ConvertSidToStringSidW(sid.as_mut_ptr() as *mut core::ffi::c_void, &mut sid_string)
    } == 0
    {
        return None;
    }
    let string = crate::service::wide_ptr_to_string(sid_string);
    // SAFETY: sid_string was allocated by ConvertSidToStringSidW with LocalAlloc.
    unsafe {
        LocalFree(sid_string as *mut core::ffi::c_void);
    }
    Some(string)
}

fn token_is_administrator(token: windows_sys::Win32::Foundation::HANDLE) -> Result<bool, String> {
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, EqualSid, GetTokenInformation, SECURITY_MAX_SID_SIZE,
        SID_AND_ATTRIBUTES, TOKEN_GROUPS, TokenGroups, WinBuiltinAdministratorsSid,
    };
    use windows_sys::Win32::System::SystemServices::{
        SE_GROUP_ENABLED, SE_GROUP_USE_FOR_DENY_ONLY,
    };

    let mut sid_buffer = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut sid_size = SECURITY_MAX_SID_SIZE;
    // SAFETY: sid_buffer is writable for SECURITY_MAX_SID_SIZE bytes.
    if unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            std::ptr::null_mut(),
            sid_buffer.as_mut_ptr() as *mut core::ffi::c_void,
            &mut sid_size,
        )
    } == 0
    {
        return Err("cannot create Administrators group SID".into());
    }
    let mut needed = 0u32;
    // SAFETY: null buffer queries the required TokenGroups size.
    unsafe {
        GetTokenInformation(token, TokenGroups, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(format!(
            "cannot query token groups: {}",
            std::io::Error::last_os_error()
        ));
    }
    // u64 elements keep the buffer aligned for the SID_AND_ATTRIBUTES pointers inside TOKEN_GROUPS.
    let mut buffer = vec![0u64; (needed as usize).div_ceil(std::mem::size_of::<u64>())];
    // SAFETY: buffer is writable for needed bytes.
    if unsafe {
        GetTokenInformation(
            token,
            TokenGroups,
            buffer.as_mut_ptr() as *mut core::ffi::c_void,
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(format!(
            "cannot read token groups: {}",
            std::io::Error::last_os_error()
        ));
    }
    let count = unsafe { *(buffer.as_ptr() as *const u32) } as usize;
    let groups_offset = std::mem::offset_of!(TOKEN_GROUPS, Groups);
    let groups =
        unsafe { (buffer.as_ptr() as *const u8).add(groups_offset) as *const SID_AND_ATTRIBUTES };
    for index in 0..count {
        // SAFETY: buffer contains count SID_AND_ATTRIBUTES entries written by GetTokenInformation.
        let group = unsafe { std::ptr::read_unaligned(groups.add(index)) };
        if group.Sid.is_null() {
            continue;
        }
        // SAFETY: group.Sid and sid_buffer are valid SID pointers.
        if unsafe { EqualSid(group.Sid, sid_buffer.as_mut_ptr() as *mut core::ffi::c_void) } != 0 {
            let attributes = group.Attributes as i32;
            return Ok(
                attributes & SE_GROUP_ENABLED != 0 && attributes & SE_GROUP_USE_FOR_DENY_ONLY == 0
            );
        }
    }
    Ok(false)
}

pub(crate) fn token_is_admin_or_linked(
    token: windows_sys::Win32::Foundation::HANDLE,
) -> Result<bool, String> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_LINKED_TOKEN, TokenLinkedToken};

    if token_is_administrator(token)? {
        return Ok(true);
    }
    let mut linked: TOKEN_LINKED_TOKEN = Default::default();
    let mut returned = 0u32;
    // SAFETY: token is open and linked is a sized out buffer.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenLinkedToken,
            &mut linked as *mut TOKEN_LINKED_TOKEN as *mut core::ffi::c_void,
            std::mem::size_of::<TOKEN_LINKED_TOKEN>() as u32,
            &mut returned,
        )
    };
    if ok == 0 || linked.LinkedToken.is_null() {
        return Ok(false);
    }
    let linked_token: HANDLE = linked.LinkedToken;
    let result = token_is_administrator(linked_token);
    // SAFETY: linked_token was returned by GetTokenInformation and is closed once.
    unsafe {
        CloseHandle(linked_token);
    }
    result
}

pub(crate) fn token_is_elevated(
    token: windows_sys::Win32::Foundation::HANDLE,
) -> Result<bool, String> {
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TokenElevation};

    let mut elevation: TOKEN_ELEVATION = Default::default();
    let mut returned = 0u32;
    // SAFETY: token is open and elevation is a sized out buffer.
    if unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut TOKEN_ELEVATION as *mut core::ffi::c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    } == 0
    {
        return Err(format!(
            "cannot read token elevation: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(elevation.TokenIsElevated != 0)
}

pub(crate) fn token_account(
    token: windows_sys::Win32::Foundation::HANDLE,
) -> Result<(String, String), String> {
    use windows_sys::Win32::Security::{
        GetTokenInformation, LookupAccountSidW, SID_NAME_USE, TOKEN_USER, TokenUser,
    };
    let mut needed = 0u32;
    // SAFETY: null buffer with zero length queries the required size.
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(format!(
            "cannot query token user: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut buffer = vec![0u8; needed as usize];
    // SAFETY: buffer is valid for needed bytes and token is open.
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr() as *mut core::ffi::c_void,
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(format!(
            "cannot read token user: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: buffer holds a TOKEN_USER written by GetTokenInformation.
    let token_user = unsafe { std::ptr::read_unaligned(buffer.as_ptr() as *const TOKEN_USER) };
    let sid = token_user.User.Sid;
    let mut name_len = 0u32;
    let mut domain_len = 0u32;
    let mut sid_type: SID_NAME_USE = 0;
    // SAFETY: sid is valid; null buffers query required lengths.
    unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            sid,
            std::ptr::null_mut(),
            &mut name_len,
            std::ptr::null_mut(),
            &mut domain_len,
            &mut sid_type,
        );
    }
    if name_len == 0 {
        return Err(format!(
            "cannot look up token account: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut name = vec![0u16; name_len as usize];
    let mut domain = vec![0u16; domain_len.max(1) as usize];
    // SAFETY: name/domain buffers are valid for their declared sizes.
    if unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            sid,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut sid_type,
        )
    } == 0
    {
        return Err(format!(
            "cannot resolve token account: {}",
            std::io::Error::last_os_error()
        ));
    }
    let account = String::from_utf16_lossy(&name[..(name_len as usize).min(name.len())])
        .trim_end_matches('\0')
        .to_string();
    let domain = String::from_utf16_lossy(&domain[..(domain_len as usize).min(domain.len())])
        .trim_end_matches('\0')
        .to_string();
    Ok((account, domain))
}

#[cfg(test)]
pub struct TestCredentialValidator {
    entries: Vec<(String, String, bool)>,
}

#[cfg(test)]
impl TestCredentialValidator {
    pub fn new(entries: &[(&str, &str, bool)]) -> Self {
        Self {
            entries: entries
                .iter()
                .map(|(user, password, admin)| ((*user).into(), (*password).into(), *admin))
                .collect(),
        }
    }
}

#[cfg(test)]
impl CredentialValidator for TestCredentialValidator {
    fn validate(&self, username: &str, password: &str) -> Result<WindowsUser, AuthError> {
        let Some((_, _, is_admin)) = self
            .entries
            .iter()
            .find(|(user, pass, _)| user.eq_ignore_ascii_case(username.trim()) && pass == password)
        else {
            return Err(AuthError::InvalidCredentials);
        };
        let (account, domain) = parse_windows_username(username)?;
        Ok(WindowsUser {
            account,
            domain: domain.unwrap_or_default(),
            is_admin: *is_admin,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthPurpose {
    Management,
}

#[derive(Debug, Clone)]
struct PurposeState {
    failures: Vec<u64>,
    cooldown_until: Option<u64>,
    next_cooldown_ms: u64,
}

impl PurposeState {
    fn new() -> Self {
        Self {
            failures: Vec::new(),
            cooldown_until: None,
            next_cooldown_ms: RATE_LIMIT_BASE_COOLDOWN_MS,
        }
    }
}

/// In-memory failure counter for token authentication and unlock attempts.
#[derive(Debug, Clone)]
pub struct RateLimiter {
    states: HashMap<AuthPurpose, PurposeState>,
    max_failures: usize,
    window_ms: u64,
    max_cooldown_ms: u64,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            states: HashMap::new(),
            max_failures: RATE_LIMIT_MAX_FAILURES,
            window_ms: RATE_LIMIT_WINDOW_MS,
            max_cooldown_ms: RATE_LIMIT_MAX_COOLDOWN_MS,
        }
    }

    /// Returns `Err(remaining_seconds)` while a cooldown is active.
    pub fn check(&self, purpose: AuthPurpose, now_ms: u64) -> Result<(), u64> {
        let Some(state) = self.states.get(&purpose) else {
            return Ok(());
        };
        match state.cooldown_until {
            Some(until) if now_ms < until => Err(remaining_seconds(until, now_ms)),
            _ => Ok(()),
        }
    }

    /// Records a failed check. The fifth failure within the window starts a cooldown.
    pub fn record_failure(&mut self, purpose: AuthPurpose, now_ms: u64) -> Result<(), u64> {
        let max_cooldown_ms = self.max_cooldown_ms;
        let max_failures = self.max_failures;
        let window_ms = self.window_ms;
        let state = self.states.entry(purpose).or_insert_with(PurposeState::new);
        if let Some(until) = state.cooldown_until
            && now_ms < until
        {
            return Err(remaining_seconds(until, now_ms));
        }
        state.cooldown_until = None;
        state
            .failures
            .retain(|failed_at| now_ms.saturating_sub(*failed_at) <= window_ms);
        state.failures.push(now_ms);
        if state.failures.len() >= max_failures {
            let cooldown = state.next_cooldown_ms.min(max_cooldown_ms);
            state.failures.clear();
            state.cooldown_until = Some(now_ms.saturating_add(cooldown));
            state.next_cooldown_ms = cooldown.saturating_mul(2).min(max_cooldown_ms);
            return Err(cooldown / 1000);
        }
        Ok(())
    }

    /// A successful authentication of that purpose clears its counter and cooldown.
    pub fn record_success(&mut self, purpose: AuthPurpose) {
        self.states.remove(&purpose);
    }
}

fn remaining_seconds(until_ms: u64, now_ms: u64) -> u64 {
    until_ms.saturating_sub(now_ms).div_ceil(1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_user_matching_accepts_bare_or_qualified_local_account() {
        let user = WindowsUser {
            account: "Admin".into(),
            domain: "PC01".into(),
            is_admin: true,
        };
        assert!(allowed_user_matches("admin", &user));
        assert!(allowed_user_matches("pc01\\ADMIN", &user));
        assert!(allowed_user_matches(".\\Admin", &user));
        assert!(!allowed_user_matches("OTHERPC\\Admin", &user));
        assert!(!allowed_user_matches("Other", &user));
    }

    #[test]
    fn lookup_account_sid_rejects_blank_names() {
        assert!(lookup_account_sid(" ").is_none());
        assert!(lookup_account_sid("").is_none());
    }

    #[test]
    fn rate_limiter_cooldown_doubles_to_cap() {
        let mut limiter = RateLimiter::new();
        let now = 1_000_000u64;
        for attempt in 0..4 {
            assert!(
                limiter
                    .record_failure(AuthPurpose::Management, now + attempt)
                    .is_ok()
            );
            assert!(limiter.check(AuthPurpose::Management, now).is_ok());
        }
        // Fifth failure starts a 30-second cooldown.
        assert_eq!(
            limiter.record_failure(AuthPurpose::Management, now + 4),
            Err(30)
        );
        assert_eq!(limiter.check(AuthPurpose::Management, now + 4), Err(30));
        assert_eq!(
            limiter.check(AuthPurpose::Management, now + 4 + 9_999),
            Err(21)
        );
        assert!(
            limiter
                .check(AuthPurpose::Management, now + 4 + 30_000)
                .is_ok()
        );
        // Next round doubles to 60 seconds.
        let mut t = now + 40_000;
        for _ in 0..4 {
            assert!(limiter.record_failure(AuthPurpose::Management, t).is_ok());
            t += 1;
        }
        assert_eq!(limiter.record_failure(AuthPurpose::Management, t), Err(60));

        // A success clears both the counter and the cooldown.
        limiter.record_success(AuthPurpose::Management);
        assert!(limiter.check(AuthPurpose::Management, t + 1).is_ok());

        // Keep failing rounds until the 300-second cap.
        let mut now = t + 10;
        let mut cooldowns = Vec::new();
        for _ in 0..8 {
            for _ in 0..4 {
                limiter
                    .record_failure(AuthPurpose::Management, now)
                    .unwrap();
                now += 1;
            }
            let remaining = limiter
                .record_failure(AuthPurpose::Management, now)
                .unwrap_err();
            cooldowns.push(remaining);
            now += remaining * 1000;
        }
        assert_eq!(cooldowns[0], 30);
        assert_eq!(cooldowns[1], 60);
        assert_eq!(cooldowns[2], 120);
        assert_eq!(cooldowns[3], 240);
        assert_eq!(cooldowns[4], 300);
        assert_eq!(*cooldowns.last().unwrap(), 300);
    }

    #[test]
    fn rate_limiter_window_expires() {
        let mut limiter = RateLimiter::new();
        let now = 0;
        for i in 0..4 {
            limiter
                .record_failure(AuthPurpose::Management, now + i)
                .unwrap();
        }
        // The old failures fall out of the 5-minute window before the fifth arrives.
        assert!(
            limiter
                .record_failure(AuthPurpose::Management, now + RATE_LIMIT_WINDOW_MS + 100)
                .is_ok()
        );
    }
}
