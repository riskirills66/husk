use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::config::Store;
use crate::ipc::ErrorCode;
use crate::launcher::{LaunchContext, OwnedHandle};
use crate::model::{IdentityMode, Profile};

pub const DEDICATED_USER_PREFIX: &str = "HuskSbx";
pub const DEDICATED_PASSWORD_BYTES: usize = 32;
pub const SECRETS_SCHEMA_VERSION: u32 = 1;

pub const ENVIRONMENT_OVERRIDE_KEYS: [&str; 5] =
    ["USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityError {
    pub code: ErrorCode,
    pub message: String,
}

impl IdentityError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn identity(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::IdentityFailed, message)
    }

    pub fn policy(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::PolicyFailed, message)
    }

    pub fn session(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::SessionUnavailable, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Conflict, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, message)
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Invalid, message)
    }
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for IdentityError {}

/// `HuskSbx<8 lowercase hex>` derived from four random bytes.
pub fn dedicated_user_name_from_bytes(bytes: &[u8]) -> String {
    let mut name = String::from(DEDICATED_USER_PREFIX);
    for index in 0..4 {
        let byte = bytes.get(index).copied().unwrap_or(0);
        name.push_str(&format!("{byte:02x}"));
    }
    name
}

pub fn is_valid_dedicated_user_name(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix(DEDICATED_USER_PREFIX) else {
        return false;
    };
    suffix.len() == 8
        && suffix
            .chars()
            .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character))
}

fn random_bytes(buffer: &mut [u8]) -> Result<(), IdentityError> {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    // SAFETY: buffer is a valid writable slice with the system-preferred RNG flag.
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(IdentityError::internal(format!(
            "BCryptGenRandom failed with status {status:#x}"
        )));
    }
    Ok(())
}

pub fn new_dedicated_user_name() -> Result<String, IdentityError> {
    let mut bytes = [0u8; 4];
    random_bytes(&mut bytes)?;
    Ok(dedicated_user_name_from_bytes(&bytes))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn wipe_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        *byte = 0;
    }
}

fn hex_decode(text: &str) -> Result<Vec<u8>, IdentityError> {
    if !text.len().is_multiple_of(2) {
        return Err(IdentityError::internal(
            "stored secret has invalid encoding",
        ));
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| IdentityError::internal("stored secret has invalid encoding"))?;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| IdentityError::internal("stored secret has invalid encoding"))?;
        out.push(((high << 4) | low) as u8);
    }
    Ok(out)
}

fn wipe_string(value: &mut String) {
    // SAFETY: overwriting bytes of an ASCII/UTF-8 buffer keeps it valid UTF-8.
    unsafe {
        for byte in value.as_bytes_mut() {
            *byte = 0;
        }
    }
    value.clear();
}

// ---------- Pure identity policy checks ----------

/// Existing-user launches must bind to the owner SID in the requested session.
pub fn validate_existing_user_token(
    token_sid: &str,
    token_session: u32,
    owner_sid: &str,
    requested_session: u32,
) -> Result<(), IdentityError> {
    if token_sid != owner_sid {
        return Err(IdentityError::identity(
            "existing-user token does not belong to the requesting owner",
        ));
    }
    if token_session != requested_session {
        return Err(IdentityError::session(
            "existing-user token does not match the requested session",
        ));
    }
    Ok(())
}

pub fn validate_dedicated_sid(stored: &str, actual: &str) -> Result<(), IdentityError> {
    if stored != actual {
        return Err(IdentityError::identity(
            "dedicated user SID does not match the stored SID",
        ));
    }
    Ok(())
}

pub fn ensure_not_administrator(is_administrator: bool) -> Result<(), IdentityError> {
    if is_administrator {
        Err(IdentityError::policy(
            "dedicated sandbox user must not be a member of Administrators",
        ))
    } else {
        Ok(())
    }
}

/// Identity mode changes are refused while a sandbox instance exists; no data migration occurs.
pub fn validate_identity_change(
    _current: Option<IdentityMode>,
    requested: IdentityMode,
    instance_exists: bool,
) -> Result<IdentityMode, IdentityError> {
    if instance_exists {
        return Err(IdentityError::conflict(
            "identity mode cannot change while the sandbox instance exists",
        ));
    }
    Ok(requested)
}

// ---------- Deterministic sandbox environment paths ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxEnvironmentPaths {
    pub user_profile: String,
    pub appdata: String,
    pub local_appdata: String,
    pub temp: String,
}

/// Deterministic per-sandbox package root; extended to the AppContainer folder in T1.6.
pub fn sandbox_package_root(profile_guid: &str) -> PathBuf {
    crate::config::default_store_root()
        .join("sandboxes")
        .join(profile_guid)
        .join("package")
}

pub fn sandbox_environment_paths(profile_guid: &str) -> SandboxEnvironmentPaths {
    let root = sandbox_package_root(profile_guid);
    let join = |parts: &[&str]| -> String {
        let mut path = root.clone();
        for part in parts {
            path = path.join(part);
        }
        path.to_string_lossy().into_owned()
    };
    SandboxEnvironmentPaths {
        user_profile: join(&["home"]),
        appdata: join(&["appdata", "roaming"]),
        local_appdata: join(&["appdata", "local"]),
        temp: join(&["temp"]),
    }
}

pub fn environment_overrides(paths: &SandboxEnvironmentPaths) -> Vec<(String, String)> {
    vec![
        ("USERPROFILE".into(), paths.user_profile.clone()),
        ("APPDATA".into(), paths.appdata.clone()),
        ("LOCALAPPDATA".into(), paths.local_appdata.clone()),
        ("TEMP".into(), paths.temp.clone()),
        ("TMP".into(), paths.temp.clone()),
    ]
}

/// Applies overrides case-insensitively, replacing existing keys and keeping the rest.
pub fn apply_environment_overrides(
    environment: &[(String, String)],
    overrides: &[(String, String)],
) -> Vec<(String, String)> {
    let mut result: Vec<(String, String)> = environment
        .iter()
        .filter(|(key, _)| {
            !overrides
                .iter()
                .any(|(override_key, _)| override_key.eq_ignore_ascii_case(key))
        })
        .cloned()
        .collect();
    result.extend(overrides.iter().cloned());
    result.sort_by(|left, right| {
        left.0
            .to_ascii_uppercase()
            .cmp(&right.0.to_ascii_uppercase())
    });
    result
}

// ---------- DPAPI LocalMachine secrets file ----------

#[derive(Debug, Serialize, Deserialize)]
struct SecretsFile {
    schema_version: u32,
    #[serde(default)]
    entries: BTreeMap<String, String>,
}

impl Default for SecretsFile {
    fn default() -> Self {
        Self {
            schema_version: SECRETS_SCHEMA_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, IdentityError> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CryptProtectData,
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: input points to `data`; output receives a LocalAlloc buffer.
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_LOCAL_MACHINE,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(IdentityError::internal(format!(
            "DPAPI protect failed: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: output.pbData is valid for output.cbData bytes until LocalFree.
    let protected = unsafe {
        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let bytes = slice.to_vec();
        LocalFree(output.pbData as *mut core::ffi::c_void);
        bytes
    };
    Ok(protected)
}

fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>, IdentityError> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CryptUnprotectData};
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: input points to `data`; output receives a LocalAlloc buffer.
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(IdentityError::internal(format!(
            "DPAPI unprotect failed: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: output.pbData is valid for output.cbData bytes until LocalFree.
    let plain = unsafe {
        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let bytes = slice.to_vec();
        LocalFree(output.pbData as *mut core::ffi::c_void);
        bytes
    };
    Ok(plain)
}

#[derive(Debug, Clone)]
pub struct SecretsStore {
    store: Store,
}

impl SecretsStore {
    pub fn new(store: &Store) -> Self {
        Self {
            store: store.clone(),
        }
    }

    fn path(&self) -> PathBuf {
        self.store.secrets_path()
    }

    fn load(&self) -> Result<SecretsFile, IdentityError> {
        let path = self.path();
        if !path.exists() {
            return Ok(SecretsFile::default());
        }
        let file: SecretsFile = self
            .store
            .load_json(&path)
            .map_err(|error| IdentityError::internal(error.to_string()))?;
        if file.schema_version != SECRETS_SCHEMA_VERSION {
            return Err(IdentityError::internal(format!(
                "unsupported secrets schema version {}",
                file.schema_version
            )));
        }
        Ok(file)
    }

    fn save(&self, file: &SecretsFile) -> Result<(), IdentityError> {
        self.store
            .save_json(&self.path(), file)
            .map_err(|error| IdentityError::internal(error.to_string()))
    }

    pub fn store_password(&self, profile_id: &str, password: &str) -> Result<(), IdentityError> {
        let blob = dpapi_protect(password.as_bytes())?;
        let mut file = self.load()?;
        file.entries
            .insert(profile_id.to_string(), hex_encode(&blob));
        self.save(&file)
    }

    pub fn load_password(&self, profile_id: &str) -> Result<String, IdentityError> {
        let file = self.load()?;
        let encoded = file
            .entries
            .get(profile_id)
            .ok_or_else(|| IdentityError::identity("dedicated user password is missing"))?;
        let blob = hex_decode(encoded)?;
        let plain = dpapi_unprotect(&blob)?;
        String::from_utf8(plain)
            .map_err(|_| IdentityError::internal("stored dedicated password is not UTF-8"))
    }

    pub fn remove_password(&self, profile_id: &str) -> Result<(), IdentityError> {
        let mut file = self.load()?;
        if file.entries.remove(profile_id).is_some() {
            self.save(&file)?;
        }
        Ok(())
    }

    /// Returns the DPAPI-protected password blob for backup; never plaintext.
    pub fn password_blob(&self, profile_id: &str) -> Result<Option<String>, IdentityError> {
        let file = self.load()?;
        Ok(file.entries.get(profile_id).cloned())
    }
}

/// Decrypts a backed-up DPAPI LocalMachine secret blob to its plaintext password.
fn decrypt_password_blob(encoded: &str) -> Result<String, IdentityError> {
    let blob = hex_decode(encoded)?;
    let plain = dpapi_unprotect(&blob).map_err(|error| {
        IdentityError::identity(format!(
            "backup dedicated-user secret cannot be decrypted on this machine: {}",
            error.message
        ))
    })?;
    match String::from_utf8(plain) {
        Ok(password) => Ok(password),
        Err(error) => {
            let mut bytes = error.into_bytes();
            wipe_bytes(&mut bytes);
            Err(IdentityError::internal(
                "backup dedicated-user secret is not UTF-8",
            ))
        }
    }
}

// ---------- Win32 dedicated user and identity resolution ----------

fn wide_mut(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn lookup_account_sid(name: &str) -> Result<String, IdentityError> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{LookupAccountNameW, SECURITY_MAX_SID_SIZE, SID_NAME_USE};
    let name_wide = wide_mut(name);
    let mut sid_size = SECURITY_MAX_SID_SIZE;
    let mut sid_buffer = vec![0u8; sid_size as usize];
    let mut domain_size: u32 = 256;
    let mut domain = vec![0u16; domain_size as usize];
    let mut use_type: SID_NAME_USE = 0;
    // SAFETY: all buffers are valid for their declared sizes.
    let ok = unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            name_wide.as_ptr(),
            sid_buffer.as_mut_ptr() as *mut core::ffi::c_void,
            &mut sid_size,
            domain.as_mut_ptr(),
            &mut domain_size,
            &mut use_type,
        )
    };
    if ok == 0 {
        return Err(IdentityError::identity(format!(
            "cannot look up SID for {name}: {}",
            io::Error::last_os_error()
        )));
    }
    let mut sid_string: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: sid_buffer holds a valid SID written by LookupAccountNameW.
    if unsafe {
        ConvertSidToStringSidW(
            sid_buffer.as_mut_ptr() as *mut core::ffi::c_void,
            &mut sid_string,
        )
    } == 0
    {
        return Err(IdentityError::identity("cannot format dedicated user SID"));
    }
    let mut length = 0usize;
    // SAFETY: sid_string is a NUL-terminated UTF-16 allocation from LocalAlloc.
    let sid = unsafe {
        while *sid_string.add(length) != 0 {
            length += 1;
        }
        let value = String::from_utf16_lossy(std::slice::from_raw_parts(sid_string, length));
        LocalFree(sid_string as *mut core::ffi::c_void);
        value
    };
    Ok(sid)
}

fn logon_user(name: &str, password: &str) -> Result<OwnedHandle, IdentityError> {
    use windows_sys::Win32::Security::{
        LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, LogonUserW,
    };
    let name_wide = wide_mut(name);
    let domain_wide = wide_mut(".");
    let password_wide = wide_mut(password);
    let mut token: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
    // SAFETY: strings are NUL-terminated UTF-16 and token is a valid out pointer.
    let ok = unsafe {
        LogonUserW(
            name_wide.as_ptr(),
            domain_wide.as_ptr(),
            password_wide.as_ptr(),
            LOGON32_LOGON_INTERACTIVE,
            LOGON32_PROVIDER_DEFAULT,
            &mut token,
        )
    };
    if ok == 0 {
        return Err(IdentityError::identity(format!(
            "cannot log on dedicated user {name}: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: token is a newly opened handle owned by the caller.
    unsafe { OwnedHandle::from_raw(token) }
        .ok_or_else(|| IdentityError::identity("logon returned an invalid token"))
}

fn token_is_administrator(
    token: windows_sys::Win32::Foundation::HANDLE,
) -> Result<bool, IdentityError> {
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::{
        CheckTokenMembership, CreateWellKnownSid, DuplicateTokenEx, SECURITY_MAX_SID_SIZE,
        SecurityImpersonation, TOKEN_QUERY, TokenImpersonation, WinBuiltinAdministratorsSid,
    };
    // CheckTokenMembership rejects primary tokens; the callers hold primary tokens.
    let mut impersonation: HANDLE = std::ptr::null_mut();
    // SAFETY: token is an open token handle and impersonation is an out pointer.
    if unsafe {
        DuplicateTokenEx(
            token,
            TOKEN_QUERY,
            std::ptr::null(),
            SecurityImpersonation,
            TokenImpersonation,
            &mut impersonation,
        )
    } == 0
    {
        return Err(IdentityError::identity(format!(
            "cannot duplicate token for Administrators check: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: impersonation is a newly opened handle owned by the returned wrapper.
    let impersonation = unsafe { OwnedHandle::from_raw(impersonation) }
        .ok_or_else(|| IdentityError::identity("impersonation token handle is invalid"))?;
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
        return Err(IdentityError::internal("cannot create Administrators SID"));
    }
    let mut is_member: windows_sys::core::BOOL = 0;
    // SAFETY: token is open and sid_buffer holds the Administrators SID.
    if unsafe {
        CheckTokenMembership(
            impersonation.raw(),
            sid_buffer.as_mut_ptr() as *mut core::ffi::c_void,
            &mut is_member,
        )
    } == 0
    {
        return Err(IdentityError::identity(format!(
            "cannot check Administrators membership: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(is_member != 0)
}

fn load_user_profile(
    token: windows_sys::Win32::Foundation::HANDLE,
    name: &str,
) -> Result<windows_sys::Win32::Foundation::HANDLE, IdentityError> {
    use windows_sys::Win32::UI::Shell::{LoadUserProfileW, PROFILEINFOW};
    let name_wide = wide_mut(name);
    let mut info = PROFILEINFOW {
        dwSize: std::mem::size_of::<PROFILEINFOW>() as u32,
        dwFlags: 0,
        lpUserName: name_wide.as_ptr() as *mut u16,
        lpProfilePath: std::ptr::null_mut(),
        lpDefaultPath: std::ptr::null_mut(),
        lpServerName: std::ptr::null_mut(),
        lpPolicyPath: std::ptr::null_mut(),
        hProfile: std::ptr::null_mut(),
    };
    // SAFETY: token is open and info is a valid PROFILEINFOW.
    if unsafe { LoadUserProfileW(token, &mut info) } == 0 {
        return Err(IdentityError::identity(format!(
            "cannot load user profile for {name}: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(info.hProfile)
}

// ---------- Public provisioning and resolution ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedicatedUser {
    pub name: String,
    pub sid: String,
}

/// Hides a Husk-managed account from the Windows sign-in/user picker using the documented
/// `SpecialAccounts\UserList` value (0 = hidden). Only `HuskSbx...` names are accepted.
pub fn hide_dedicated_user(name: &str) -> Result<(), IdentityError> {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE,
        RegCloseKey, RegCreateKeyExW, RegSetValueExW,
    };
    if !is_valid_dedicated_user_name(name) {
        return Err(IdentityError::invalid(
            "only Husk dedicated user accounts can be hidden",
        ));
    }
    let subkey = crate::wide(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList",
    );
    let name_wide = wide_mut(name);
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: strings are NUL-terminated UTF-16 and key is a valid out pointer.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE | KEY_WOW64_64KEY,
            std::ptr::null(),
            &mut key,
            std::ptr::null_mut(),
        )
    };
    if status != 0 {
        return Err(IdentityError::internal(format!(
            "cannot open SpecialAccounts UserList for {name}: registry status {status}"
        )));
    }
    let hidden: u32 = 0;
    // SAFETY: key is open, name_wide is NUL-terminated, and hidden is a valid DWORD.
    let status = unsafe {
        RegSetValueExW(
            key,
            name_wide.as_ptr(),
            0,
            REG_DWORD,
            &hidden as *const u32 as *const u8,
            std::mem::size_of::<u32>() as u32,
        )
    };
    // SAFETY: key was opened by RegCreateKeyExW and is closed once.
    unsafe {
        RegCloseKey(key);
    }
    if status != 0 {
        return Err(IdentityError::internal(format!(
            "cannot hide dedicated account {name}: registry status {status}"
        )));
    }
    Ok(())
}

/// Removes the hidden-account marker when a dedicated account is deleted or rolled back.
pub fn unhide_dedicated_user(name: &str) -> Result<(), IdentityError> {
    use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, KEY_WRITE, RegCloseKey, RegDeleteValueW,
        RegOpenKeyExW,
    };
    if !is_valid_dedicated_user_name(name) {
        return Err(IdentityError::invalid(
            "only Husk dedicated user accounts can be unhidden",
        ));
    }
    let subkey = crate::wide(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList",
    );
    let name_wide = wide_mut(name);
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: strings are NUL-terminated UTF-16 and key is a valid out pointer.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_WRITE | KEY_WOW64_64KEY,
            &mut key,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    if status != 0 {
        return Err(IdentityError::internal(format!(
            "cannot open SpecialAccounts UserList for {name}: registry status {status}"
        )));
    }
    // SAFETY: key is open and name_wide is a NUL-terminated UTF-16 value name.
    let status = unsafe { RegDeleteValueW(key, name_wide.as_ptr()) };
    // SAFETY: key was opened by RegOpenKeyExW and is closed once.
    unsafe {
        RegCloseKey(key);
    }
    if status != 0 && status != ERROR_FILE_NOT_FOUND {
        return Err(IdentityError::internal(format!(
            "cannot remove hidden marker for {name}: registry status {status}"
        )));
    }
    Ok(())
}

fn add_local_user(name: &str, password: &str) -> Result<(), IdentityError> {
    use windows_sys::Win32::NetworkManagement::NetManagement::{
        LOCALGROUP_MEMBERS_INFO_3, NetLocalGroupAddMembers, NetUserAdd, UF_DONT_EXPIRE_PASSWD,
        UF_SCRIPT, USER_INFO_1, USER_PRIV_USER,
    };
    let mut name_wide = wide_mut(name);
    let mut password_wide = wide_mut(password);
    let info = USER_INFO_1 {
        usri1_name: name_wide.as_mut_ptr(),
        usri1_password: password_wide.as_mut_ptr(),
        usri1_password_age: 0,
        usri1_priv: USER_PRIV_USER,
        usri1_home_dir: std::ptr::null_mut(),
        usri1_comment: std::ptr::null_mut(),
        usri1_flags: UF_SCRIPT | UF_DONT_EXPIRE_PASSWD,
        usri1_script_path: std::ptr::null_mut(),
    };
    // SAFETY: all pointers stay valid for the call; null server means local machine.
    let status = unsafe {
        NetUserAdd(
            std::ptr::null(),
            1,
            &info as *const USER_INFO_1 as *const u8,
            std::ptr::null_mut(),
        )
    };
    if status != 0 {
        return Err(IdentityError::internal(format!(
            "NetUserAdd failed with status {status}"
        )));
    }
    let group_wide = wide_mut("Users");
    let mut member = LOCALGROUP_MEMBERS_INFO_3 {
        lgrmi3_domainandname: name_wide.as_mut_ptr(),
    };
    // SAFETY: level 3 expects LOCALGROUP_MEMBERS_INFO_3; one entry is supplied.
    let status = unsafe {
        NetLocalGroupAddMembers(
            std::ptr::null(),
            group_wide.as_ptr(),
            3,
            &mut member as *mut LOCALGROUP_MEMBERS_INFO_3 as *const u8,
            1,
        )
    };
    if status != 0 {
        // Roll back the account creation so no half-created user remains.
        // SAFETY: name_wide is a valid NUL-terminated UTF-16 string.
        unsafe {
            windows_sys::Win32::NetworkManagement::NetManagement::NetUserDel(
                std::ptr::null(),
                name_wide.as_ptr(),
            );
        }
        return Err(IdentityError::internal(format!(
            "NetLocalGroupAddMembers failed with status {status}"
        )));
    }
    Ok(())
}

fn delete_local_user(name: &str) {
    let name_wide = wide_mut(name);
    // SAFETY: null server targets the local machine; name is valid UTF-16.
    unsafe {
        windows_sys::Win32::NetworkManagement::NetManagement::NetUserDel(
            std::ptr::null(),
            name_wide.as_ptr(),
        );
    }
    let _ = unhide_dedicated_user(name);
}

fn create_dedicated_user_account(
    store: &Store,
    profile_id: &str,
    name: &str,
    password: &str,
) -> Result<DedicatedUser, IdentityError> {
    if !is_valid_dedicated_user_name(name) {
        return Err(IdentityError::invalid(
            "generated dedicated user name is invalid",
        ));
    }
    add_local_user(name, password)?;
    let sid = match lookup_account_sid(name) {
        Ok(sid) => sid,
        Err(error) => {
            delete_local_user(name);
            return Err(error);
        }
    };
    // Confirm the new account is not an administrator before persisting its secret.
    let token = match logon_user(name, password) {
        Ok(token) => token,
        Err(error) => {
            delete_local_user(name);
            return Err(error);
        }
    };
    let is_admin = match token_is_administrator(token.raw()) {
        Ok(is_admin) => is_admin,
        Err(error) => {
            drop(token);
            delete_local_user(name);
            return Err(error);
        }
    };
    drop(token);
    if let Err(error) = ensure_not_administrator(is_admin) {
        delete_local_user(name);
        return Err(error);
    }
    if let Err(error) = hide_dedicated_user(name) {
        delete_local_user(name);
        return Err(error);
    }
    if let Err(error) = SecretsStore::new(store).store_password(profile_id, password) {
        delete_local_user(name);
        return Err(error);
    }
    Ok(DedicatedUser {
        name: name.to_string(),
        sid,
    })
}

/// Creates the dedicated non-administrator Windows user for a sandbox and persists its
/// DPAPI-protected password in `secrets.bin`. Already provisioned profiles are returned as-is.
pub fn provision_dedicated_user(
    store: &Store,
    profile: &mut Profile,
) -> Result<DedicatedUser, IdentityError> {
    if let (Some(name), Some(sid)) = (
        profile.dedicated_user_name.clone(),
        profile.dedicated_user_sid.clone(),
    ) {
        hide_dedicated_user(&name)?;
        return Ok(DedicatedUser { name, sid });
    }
    let name = new_dedicated_user_name()?;
    let mut password_bytes = [0u8; DEDICATED_PASSWORD_BYTES];
    random_bytes(&mut password_bytes)?;
    let mut password = hex_encode(&password_bytes);
    wipe_bytes(&mut password_bytes);
    let created = create_dedicated_user_account(store, &profile.id, &name, &password);
    wipe_string(&mut password);
    let created = created?;
    profile.dedicated_user_name = Some(created.name.clone());
    profile.dedicated_user_sid = Some(created.sid.clone());
    Ok(created)
}

/// Chooses the recorded dedicated user name when it is a valid Husk name that is still free,
/// otherwise a fresh random name.
fn restored_dedicated_user_name(
    recorded: Option<&str>,
    is_taken: impl Fn(&str) -> bool,
) -> Result<String, IdentityError> {
    if let Some(name) = recorded
        && is_valid_dedicated_user_name(name)
        && !is_taken(name)
    {
        return Ok(name.to_string());
    }
    new_dedicated_user_name()
}

/// Prepares the dedicated Windows account for a profile restored from a backup.
///
/// Keeps the recorded account when it still exists with the recorded SID and a usable secret.
/// Otherwise creates a dedicated account, reusing the recorded name and the backed-up password
/// when available; a secret blob from another machine gets a fresh password. Returns `true`
/// when the account was recreated and the profile identity changed.
pub fn restore_dedicated_user(
    store: &Store,
    profile: &mut Profile,
    backup_secret: Option<&str>,
) -> Result<bool, IdentityError> {
    let secrets = SecretsStore::new(store);
    let mut backup_password = backup_secret.and_then(|encoded| decrypt_password_blob(encoded).ok());
    let existing_name = match (
        profile.dedicated_user_name.as_deref(),
        profile.dedicated_user_sid.as_deref(),
    ) {
        (Some(name), Some(sid))
            if is_valid_dedicated_user_name(name)
                && lookup_account_sid(name).is_ok_and(|actual| actual == sid) =>
        {
            Some(name.to_string())
        }
        _ => None,
    };
    if let Some(name) = existing_name {
        let has_local_secret = secrets.password_blob(&profile.id).ok().flatten().is_some();
        if backup_password.is_none() && !has_local_secret {
            return Err(IdentityError::identity(
                "backup has no dedicated-user secret and the account password is unavailable",
            ));
        }
        hide_dedicated_user(&name)?;
        if let Some(mut password) = backup_password.take() {
            let stored = secrets.store_password(&profile.id, &password);
            wipe_string(&mut password);
            stored?;
        }
        return Ok(false);
    }
    let name = restored_dedicated_user_name(profile.dedicated_user_name.as_deref(), |candidate| {
        lookup_account_sid(candidate).is_ok()
    })?;
    let mut password = match backup_password.take() {
        Some(password) => password,
        None => {
            let mut bytes = [0u8; DEDICATED_PASSWORD_BYTES];
            random_bytes(&mut bytes)?;
            let password = hex_encode(&bytes);
            wipe_bytes(&mut bytes);
            password
        }
    };
    let created = create_dedicated_user_account(store, &profile.id, &name, &password);
    wipe_string(&mut password);
    let created = created?;
    profile.dedicated_user_name = Some(created.name);
    profile.dedicated_user_sid = Some(created.sid);
    Ok(true)
}

#[cfg(not(test))]
const PROFILE_DELETE_RETRY_ATTEMPTS: u32 = 25;
#[cfg(test)]
const PROFILE_DELETE_RETRY_ATTEMPTS: u32 = 3;
#[cfg(not(test))]
const PROFILE_DELETE_RETRY_DELAY_MS: u64 = 200;
#[cfg(test)]
const PROFILE_DELETE_RETRY_DELAY_MS: u64 = 0;

struct ProfileDeleteFailure {
    code: Option<i32>,
    message: String,
}

impl ProfileDeleteFailure {
    /// ERROR_ACCESS_DENIED / ERROR_SHARING_VIOLATION: profile still in use after retries.
    fn in_use(&self) -> bool {
        matches!(self.code, Some(5) | Some(32))
    }
}

/// Retries DeleteProfileW while the profile is still releasing, unloading a stale mounted
/// hive once when Windows reports the profile in use.
fn delete_profile_with_retry(
    mut delete: impl FnMut() -> io::Result<()>,
    mut unload_stale_hives: impl FnMut() -> Result<(), String>,
) -> Result<(), ProfileDeleteFailure> {
    let mut unload_attempted = false;
    let mut unload_error: Option<String> = None;
    let mut attempt = 0;
    loop {
        match delete() {
            Ok(()) => return Ok(()),
            Err(error) => {
                let code = error.raw_os_error();
                // ERROR_FILE_NOT_FOUND means the profile was never created.
                if code == Some(2) {
                    return Ok(());
                }
                // ERROR_ACCESS_DENIED / ERROR_SHARING_VIOLATION: a process or mounted hive
                // is still releasing the profile.
                if code != Some(5) && code != Some(32) {
                    return Err(ProfileDeleteFailure {
                        code,
                        message: error.to_string(),
                    });
                }
                if !unload_attempted {
                    unload_attempted = true;
                    if let Err(detail) = unload_stale_hives() {
                        unload_error = Some(detail);
                    }
                }
                attempt += 1;
                if attempt >= PROFILE_DELETE_RETRY_ATTEMPTS {
                    return Err(ProfileDeleteFailure {
                        code,
                        message: match unload_error {
                            Some(detail) => format!("{error} (hive unload failed: {detail})"),
                            None => error.to_string(),
                        },
                    });
                }
                std::thread::sleep(std::time::Duration::from_millis(
                    PROFILE_DELETE_RETRY_DELAY_MS,
                ));
            }
        }
    }
}

fn unload_mounted_user_hives(sid: &str) -> Result<(), String> {
    use windows_sys::Win32::System::Registry::{HKEY_USERS, RegUnLoadKeyW};
    // LoadUserProfile also mounts the per-user classes hive under "<SID>_Classes".
    let mut failures = Vec::new();
    for name in [sid.to_string(), format!("{sid}_Classes")] {
        let name_wide = crate::wide(&name);
        // SAFETY: HKEY_USERS is predefined and name_wide is NUL-terminated UTF-16.
        let status = unsafe { RegUnLoadKeyW(HKEY_USERS, name_wide.as_ptr()) };
        // ERROR_SUCCESS or ERROR_FILE_NOT_FOUND (hive not mounted) are both fine.
        if status != 0 && status != 2 {
            failures.push(format!("{name}: status {status}"));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

fn profile_cleanup_task_name(sid: &str) -> String {
    format!("Husk profile cleanup {sid}")
}

fn powershell_literal(value: &str) -> String {
    value.replace('\'', "''")
}

/// Boot-time SYSTEM cleanup: without interactive logon Windows services (BrokerInfrastructure)
/// can keep keys in the hive open, so RegUnLoadKey and DeleteProfileW fail until a restart.
/// Removes the profile via Win32_UserProfile, then deletes this task; exits nonzero on failure
/// so the task stays and retries at the next boot.
fn profile_cleanup_script(sid: &str, profile_path: Option<&str>) -> String {
    let sid_literal = powershell_literal(sid);
    let path_literal = powershell_literal(profile_path.unwrap_or(""));
    let task_literal = powershell_literal(&profile_cleanup_task_name(sid));
    format!(
        "$ErrorActionPreference = 'Stop'; $sid = '{sid_literal}'; $path = '{path_literal}'; \
$task = '{task_literal}'; try {{ \
$p = Get-CimInstance -ClassName Win32_UserProfile -Filter \"SID='$sid'\" -ErrorAction SilentlyContinue; \
if ($p) {{ Remove-CimInstance -InputObject $p -ErrorAction Stop }}; \
if ($path -and (Test-Path -LiteralPath $path)) {{ \
Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue }}; \
if (Get-CimInstance -ClassName Win32_UserProfile -Filter \"SID='$sid'\" -ErrorAction SilentlyContinue) {{ exit 1 }}; \
if ($path -and (Test-Path -LiteralPath $path)) {{ exit 1 }} }} catch {{ exit 1 }}; \
& \"$env:SystemRoot\\System32\\schtasks.exe\" /Delete /TN $task /F | Out-Null; exit $LASTEXITCODE"
    )
}

fn profile_cleanup_task_xml(sid: &str, profile_path: Option<&str>) -> String {
    use base64::Engine as _;
    let script = profile_cleanup_script(sid, profile_path);
    let utf16: Vec<u8> = script
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    let encoded = base64::engine::general_purpose::STANDARD.encode(utf16);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n\
<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n\
  <RegistrationInfo>\n\
    <Description>Husk uninstall: deletes the sandbox profile Windows kept loaded, then itself.</Description>\n\
  </RegistrationInfo>\n\
  <Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>\n\
  <Principals><Principal id=\"System\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\n\
  <Settings>\n\
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n\
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n\
    <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>\n\
    <Enabled>true</Enabled>\n\
  </Settings>\n\
  <Actions Context=\"System\">\n\
    <Exec>\n\
      <Command>%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Command>\n\
      <Arguments>-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}</Arguments>\n\
    </Exec>\n\
  </Actions>\n\
</Task>"
    )
}

fn schedule_profile_cleanup_at_restart(sid: &str, user_name: Option<&str>) -> Result<(), String> {
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let temp_dir = std::path::Path::new(&system_root).join("Temp");
    std::fs::create_dir_all(&temp_dir)
        .map_err(|error| format!("cannot create {}: {error}", temp_dir.display()))?;
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let xml_path = temp_dir.join(format!("husk-profile-{}-{unique}.xml", std::process::id()));
    let profile_path = user_name.map(|name| {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        format!(r"{drive}\Users\{name}")
    });
    let xml = profile_cleanup_task_xml(sid, profile_path.as_deref());
    // Task Scheduler expects the UTF-16 file to match the XML declaration encoding.
    let mut bytes = Vec::with_capacity(2 + xml.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for unit in xml.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    std::fs::write(&xml_path, bytes)
        .map_err(|error| format!("cannot write {}: {error}", xml_path.display()))?;
    let system32 = std::path::Path::new(&system_root).join("System32");
    let schtasks = system32.join("schtasks.exe");
    let task_name = profile_cleanup_task_name(sid);
    let output = std::process::Command::new(&schtasks)
        .current_dir(&system32)
        .arg("/Create")
        .arg("/TN")
        .arg(&task_name)
        .arg("/XML")
        .arg(&xml_path)
        .arg("/F")
        .output();
    let _ = std::fs::remove_file(&xml_path);
    let output = output.map_err(|error| format!("cannot run schtasks.exe: {error}"))?;
    if !output.status.success() {
        let mut detail = String::new();
        detail.push_str(&String::from_utf8_lossy(&output.stdout));
        detail.push_str(&String::from_utf8_lossy(&output.stderr));
        return Err(format!(
            "cannot create startup task {task_name}: {} {}",
            output.status,
            detail.trim()
        ));
    }
    Ok(())
}

/// Removes the dedicated user's Windows profile directory when possible.
pub fn delete_dedicated_profile(profile: &Profile) -> Result<(), IdentityError> {
    let has_account = profile.dedicated_user_name.is_some() || profile.dedicated_user_sid.is_some();
    if !has_account {
        return Ok(());
    }
    let Some(sid) = &profile.dedicated_user_sid else {
        return Err(IdentityError::identity(
            "dedicated user SID is missing for profile cleanup",
        ));
    };
    let sid_wide = crate::wide(sid);
    // RegUnLoadKey (used by the retry path) needs both privileges enabled on the token.
    let _restore = crate::privilege::enable(windows_sys::Win32::Security::SE_RESTORE_NAME).ok();
    let _backup = crate::privilege::enable(windows_sys::Win32::Security::SE_BACKUP_NAME).ok();
    let result = delete_profile_with_retry(
        || {
            // SAFETY: sid_wide is a NUL-terminated UTF-16 SID string; null profile path means
            // default.
            let ok = unsafe {
                windows_sys::Win32::UI::Shell::DeleteProfileW(
                    sid_wide.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            };
            if ok != 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        },
        || unload_mounted_user_hives(sid),
    );
    match result {
        Ok(()) => Ok(()),
        Err(failure) if failure.in_use() => {
            schedule_profile_cleanup_at_restart(sid, profile.dedicated_user_name.as_deref())
                .map_err(|schedule_error| {
                    IdentityError::internal(format!(
                        "DeleteProfileW failed for {sid}: {}; {schedule_error}",
                        failure.message
                    ))
                })?;
            crate::debug_log(&format!(
                "identity: profile {sid} is held by Windows ({}); scheduled deletion at next restart",
                failure.message
            ));
            Ok(())
        }
        Err(failure) => Err(IdentityError::internal(format!(
            "DeleteProfileW failed for {sid}: {}",
            failure.message
        ))),
    }
}

/// Removes the dedicated user account and its stored secret (used by delete_sandbox).
pub fn remove_dedicated_user(store: &Store, profile: &Profile) -> Result<(), IdentityError> {
    if let Some(name) = &profile.dedicated_user_name {
        let name_wide = wide_mut(name);
        // SAFETY: null server targets the local machine and name is valid UTF-16.
        let status = unsafe {
            windows_sys::Win32::NetworkManagement::NetManagement::NetUserDel(
                std::ptr::null(),
                name_wide.as_ptr(),
            )
        };
        // NERR_UserNotFound (2221) means the account is already absent.
        if status != 0 && status != 2221 {
            return Err(IdentityError::internal(format!(
                "NetUserDel failed for {name}: status {status}"
            )));
        }
        let _ = unhide_dedicated_user(name);
    }
    SecretsStore::new(store).remove_password(&profile.id)
}

/// A validated identity token ready for process creation.
pub struct ResolvedIdentity {
    pub token: OwnedHandle,
    pub sid: String,
    pub name: Option<String>,
    profile_handle: Option<windows_sys::Win32::Foundation::HANDLE>,
}

// SAFETY: handles are owned exclusively by ResolvedIdentity and only used from the
// service-owned launch state under its mutex.
unsafe impl Send for ResolvedIdentity {}

impl Drop for ResolvedIdentity {
    fn drop(&mut self) {
        if let Some(profile_handle) = self.profile_handle.take() {
            use windows_sys::Win32::UI::Shell::UnloadUserProfile;
            // SAFETY: token is still alive during Drop::drop and profile_handle was loaded.
            unsafe {
                UnloadUserProfile(self.token.raw(), profile_handle);
            }
        }
    }
}

fn map_launch_error(error: crate::launcher::LaunchError) -> IdentityError {
    IdentityError::new(error.code, error.message)
}

/// Duplicates a token into an independent primary token so the original is never modified.
pub fn duplicate_primary_token(token: &OwnedHandle) -> Result<OwnedHandle, IdentityError> {
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, TOKEN_ALL_ACCESS, TokenPrimary,
    };
    let mut duplicate: HANDLE = std::ptr::null_mut();
    // SAFETY: token is an open token handle and duplicate is an out pointer.
    let ok = unsafe {
        DuplicateTokenEx(
            token.raw(),
            TOKEN_ALL_ACCESS,
            std::ptr::null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut duplicate,
        )
    };
    if ok == 0 {
        return Err(IdentityError::identity(format!(
            "cannot duplicate identity token: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: duplicate is a newly opened handle owned by the returned wrapper.
    unsafe { OwnedHandle::from_raw(duplicate) }
        .ok_or_else(|| IdentityError::identity("duplicated token handle is invalid"))
}

fn validate_active_owner_session(session_id: u32, owner_sid: &str) -> Result<(), IdentityError> {
    if session_id == 0 || !crate::session::active_session_ids().contains(&session_id) {
        return Err(IdentityError::session(
            "requested interactive session is not active",
        ));
    }
    let probe = crate::launcher::query_session_token(session_id).map_err(map_launch_error)?;
    let sid = crate::launcher::token_sid(probe.raw()).map_err(map_launch_error)?;
    let token_session = crate::launcher::token_session_id(probe.raw()).map_err(map_launch_error)?;
    validate_existing_user_token(&sid, token_session, owner_sid, session_id)
}

/// Resolves and validates the identity selected by the profile for an isolated launch.
pub fn resolve_identity(
    store: &Store,
    profile: &Profile,
    context: &LaunchContext,
) -> Result<ResolvedIdentity, IdentityError> {
    match profile.identity_mode {
        Some(IdentityMode::ExistingUser) => {
            validate_active_owner_session(context.session_id, &context.owner_sid)?;
            let raw = crate::launcher::query_session_token(context.session_id)
                .map_err(map_launch_error)?;
            let token_sid = crate::launcher::token_sid(raw.raw()).map_err(map_launch_error)?;
            let token_session =
                crate::launcher::token_session_id(raw.raw()).map_err(map_launch_error)?;
            validate_existing_user_token(
                &token_sid,
                token_session,
                &context.owner_sid,
                context.session_id,
            )?;
            // Never mutate the WTS session token: duplicate into an independent primary token.
            let token = duplicate_primary_token(&raw)?;
            drop(raw);
            Ok(ResolvedIdentity {
                token,
                sid: token_sid,
                name: None,
                profile_handle: None,
            })
        }
        Some(IdentityMode::DedicatedUser) => {
            validate_active_owner_session(context.session_id, &context.owner_sid)?;
            let name = profile
                .dedicated_user_name
                .clone()
                .ok_or_else(|| IdentityError::identity("dedicated user is not provisioned"))?;
            let stored_sid = profile
                .dedicated_user_sid
                .clone()
                .ok_or_else(|| IdentityError::identity("dedicated user SID is not recorded"))?;
            let secrets = SecretsStore::new(store);
            let mut password = secrets.load_password(&profile.id)?;
            let raw = logon_user(&name, &password);
            wipe_string(&mut password);
            let raw = raw?;
            let token = duplicate_primary_token(&raw)?;
            drop(raw);
            // Bind the duplicated dedicated token to the validated requesting session.
            use windows_sys::Win32::Security::{SetTokenInformation, TokenSessionId};
            // SAFETY: token is an independent duplicated token; session id is a valid u32.
            let set_session = unsafe {
                SetTokenInformation(
                    token.raw(),
                    TokenSessionId,
                    &context.session_id as *const u32 as *const core::ffi::c_void,
                    std::mem::size_of::<u32>() as u32,
                )
            };
            if set_session == 0 {
                return Err(IdentityError::session(format!(
                    "cannot bind dedicated user token to session {}: {}",
                    context.session_id,
                    io::Error::last_os_error()
                )));
            }
            let bound_session =
                crate::launcher::token_session_id(token.raw()).map_err(map_launch_error)?;
            if bound_session != context.session_id {
                return Err(IdentityError::identity(
                    "dedicated user token session binding did not apply",
                ));
            }
            let actual_sid = crate::launcher::token_sid(token.raw()).map_err(map_launch_error)?;
            validate_dedicated_sid(&stored_sid, &actual_sid)?;
            let is_admin = token_is_administrator(token.raw())?;
            ensure_not_administrator(is_admin)?;
            let profile_handle = load_user_profile(token.raw(), &name)?;
            Ok(ResolvedIdentity {
                token,
                sid: actual_sid,
                name: Some(name),
                profile_handle: Some(profile_handle),
            })
        }
        None => Err(IdentityError::identity(
            "isolated launch requires an explicit identity mode",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_delete_retries_sharing_violation_after_unloading_hive() {
        let mut calls = 0;
        let mut unloads = 0;
        let result = delete_profile_with_retry(
            || {
                calls += 1;
                if calls < 3 {
                    Err(io::Error::from_raw_os_error(32))
                } else {
                    Ok(())
                }
            },
            || {
                unloads += 1;
                Ok(())
            },
        );
        assert!(result.is_ok());
        assert_eq!(calls, 3);
        assert_eq!(unloads, 1);
    }

    #[test]
    fn profile_delete_accepts_missing_profile_and_stops_on_other_errors() {
        let result = delete_profile_with_retry(
            || Err(io::Error::from_raw_os_error(2)),
            || panic!("missing profile must not trigger an unload"),
        );
        assert!(result.is_ok());

        let mut calls = 0;
        let mut unloads = 0;
        let result = delete_profile_with_retry(
            || {
                calls += 1;
                Err(io::Error::from_raw_os_error(87))
            },
            || {
                unloads += 1;
                Ok(())
            },
        );
        let error = result.unwrap_err();
        assert_eq!(error.code, Some(87));
        assert!(error.message.contains("os error 87"), "{}", error.message);
        assert!(!error.in_use());
        assert_eq!(calls, 1);
        assert_eq!(unloads, 0);
    }

    #[test]
    fn profile_delete_reports_unload_failure_when_retries_run_out() {
        let mut calls = 0;
        let result = delete_profile_with_retry(
            || {
                calls += 1;
                Err(io::Error::from_raw_os_error(32))
            },
            || Err("S-1-5-21-1: status 1314".into()),
        );
        let error = result.unwrap_err();
        assert_eq!(error.code, Some(32));
        assert!(error.in_use());
        assert!(error.message.contains("os error 32"), "{}", error.message);
        assert!(
            error.message.contains("hive unload failed"),
            "{}",
            error.message
        );
        assert!(error.message.contains("status 1314"), "{}", error.message);
        assert_eq!(calls, PROFILE_DELETE_RETRY_ATTEMPTS);
    }

    #[test]
    fn profile_cleanup_task_deletes_profile_at_boot_as_system() {
        let sid = "S-1-5-21-4153932597-2160185156-2261945016-1008";
        let path = r"C:\Users\HuskSbxf5b60afe";
        let script = profile_cleanup_script(sid, Some(path));
        assert!(script.contains(sid));
        assert!(script.contains(path));
        assert!(script.contains("Win32_UserProfile"));
        assert!(script.contains("Remove-CimInstance"));
        assert!(script.contains("/Delete /TN $task /F"));
        let xml = profile_cleanup_task_xml(sid, Some(path));
        assert!(xml.contains("<BootTrigger>"));
        assert!(xml.contains("<UserId>S-1-5-18</UserId>"));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains("powershell.exe"));
        let utf16: Vec<u8> = script
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(utf16);
        assert!(xml.contains(&format!("-EncodedCommand {encoded}")));
        assert_eq!(
            profile_cleanup_task_name(sid),
            format!("Husk profile cleanup {sid}")
        );
    }

    #[test]
    fn profile_cleanup_script_escapes_single_quotes() {
        let script = profile_cleanup_script("S-1-5-21-1'-2", Some(r"C:\Users\o'brien"));
        assert!(script.contains("S-1-5-21-1''-2"));
        assert!(script.contains(r"C:\Users\o''brien"));
        assert!(script.contains("Husk profile cleanup S-1-5-21-1''-2"));
    }

    #[test]
    fn dedicated_user_naming_is_husk_sbx_eight_hex() {
        let name = dedicated_user_name_from_bytes(&[0x0a, 0xff, 0x00, 0x7b]);
        assert_eq!(name, "HuskSbx0aff007b");
        assert!(is_valid_dedicated_user_name(&name));
        let generated = new_dedicated_user_name().unwrap();
        assert!(is_valid_dedicated_user_name(&generated));
        assert_eq!(generated.len(), DEDICATED_USER_PREFIX.len() + 8);
        let other = new_dedicated_user_name().unwrap();
        assert_ne!(generated, other);

        assert!(!is_valid_dedicated_user_name("HuskSbx1234"));
        assert!(!is_valid_dedicated_user_name("HuskSbxGGGGGGGG"));
        assert!(!is_valid_dedicated_user_name("Administrator"));
        assert!(!is_valid_dedicated_user_name("husksbx0aff007b"));
    }

    #[test]
    fn hiding_rejects_non_husk_accounts() {
        let error = hide_dedicated_user("Administrator").unwrap_err();
        assert_eq!(error.code, ErrorCode::Invalid);
        let error = unhide_dedicated_user("Administrator").unwrap_err();
        assert_eq!(error.code, ErrorCode::Invalid);
    }

    #[test]
    fn dedicated_sid_and_admin_checks() {
        validate_dedicated_sid("S-1-5-21-1", "S-1-5-21-1").unwrap();
        let error = validate_dedicated_sid("S-1-5-21-1", "S-1-5-21-2").unwrap_err();
        assert_eq!(error.code, ErrorCode::IdentityFailed);

        ensure_not_administrator(false).unwrap();
        let error = ensure_not_administrator(true).unwrap_err();
        assert_eq!(error.code, ErrorCode::PolicyFailed);
        assert!(error.message.contains("Administrators"));
    }

    #[test]
    fn admin_membership_check_accepts_primary_token() {
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Security::{TOKEN_DUPLICATE, TOKEN_QUERY};
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: the current process pseudo-handle and token out pointer are valid.
        assert_ne!(
            unsafe {
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_QUERY | TOKEN_DUPLICATE,
                    &mut token,
                )
            },
            0
        );
        let token = unsafe { OwnedHandle::from_raw(token) }.unwrap();
        token_is_administrator(token.raw()).unwrap();
    }

    #[test]
    fn existing_user_token_sid_and_session_checks() {
        let owner = "S-1-5-21-100";
        validate_existing_user_token(owner, 2, owner, 2).unwrap();

        let error = validate_existing_user_token("S-1-5-21-999", 2, owner, 2).unwrap_err();
        assert_eq!(error.code, ErrorCode::IdentityFailed);

        let error = validate_existing_user_token(owner, 3, owner, 2).unwrap_err();
        assert_eq!(error.code, ErrorCode::SessionUnavailable);
    }

    #[test]
    fn identity_change_refused_without_migration() {
        let current = Some(IdentityMode::DedicatedUser);
        let requested = IdentityMode::ExistingUser;
        // No running instance: accepted.
        assert_eq!(
            validate_identity_change(current, requested, false).unwrap(),
            IdentityMode::ExistingUser
        );
        // Existing instance: refused, and no data movement is performed.
        let error = validate_identity_change(current, requested, true).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(error.message.contains("instance exists"));
    }

    #[test]
    fn environment_overrides_map_sandbox_paths() {
        let paths = SandboxEnvironmentPaths {
            user_profile: r"C:\ProgramData\Husk\sandboxes\g1\package\home".into(),
            appdata: r"C:\ProgramData\Husk\sandboxes\g1\package\appdata\roaming".into(),
            local_appdata: r"C:\ProgramData\Husk\sandboxes\g1\package\appdata\local".into(),
            temp: r"C:\ProgramData\Husk\sandboxes\g1\package\temp".into(),
        };
        let overrides = environment_overrides(&paths);
        assert_eq!(
            overrides
                .iter()
                .map(|(key, _)| key.as_str())
                .collect::<Vec<_>>(),
            ENVIRONMENT_OVERRIDE_KEYS.to_vec()
        );
        assert_eq!(overrides[0].1, paths.user_profile);
        assert_eq!(overrides[1].1, paths.appdata);
        assert_eq!(overrides[2].1, paths.local_appdata);
        assert_eq!(overrides[3].1, paths.temp);
        assert_eq!(overrides[4].1, paths.temp);

        let existing = vec![
            ("USERPROFILE".to_string(), r"C:\Users\owner".to_string()),
            ("PATH".to_string(), r"C:\Windows".to_string()),
            ("temp".to_string(), r"C:\Temp".to_string()),
        ];
        let merged = apply_environment_overrides(&existing, &overrides);
        assert_eq!(
            merged
                .iter()
                .find(|(key, _)| key == "USERPROFILE")
                .unwrap()
                .1,
            paths.user_profile
        );
        assert_eq!(
            merged.iter().find(|(key, _)| key == "PATH").unwrap().1,
            r"C:\Windows"
        );
        assert_eq!(
            merged
                .iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case("TEMP"))
                .count(),
            1
        );
        assert!(
            merged
                .iter()
                .any(|(key, value)| key == "APPDATA" && value == &paths.appdata)
        );
        assert!(
            merged
                .iter()
                .any(|(key, value)| key == "TMP" && value == &paths.temp)
        );

        let derived = sandbox_environment_paths("g1");
        assert!(derived.user_profile.ends_with(r"g1\package\home"));
        assert!(derived.appdata.ends_with(r"g1\package\appdata\roaming"));
        assert!(derived.local_appdata.ends_with(r"g1\package\appdata\local"));
        assert!(derived.temp.ends_with(r"g1\package\temp"));
    }

    #[test]
    fn secrets_are_dpapi_protected_and_hex_round_trip() {
        // Raw DPAPI round trip without touching ProgramData.
        let secret = b"random-user-password";
        let blob = dpapi_protect(secret).unwrap();
        assert_ne!(blob, secret);
        assert_eq!(dpapi_unprotect(&blob).unwrap(), secret);

        assert_eq!(hex_decode(&hex_encode(&blob)).unwrap(), blob);
        assert_eq!(hex_encode(&[0x0a, 0xf0]), "0af0");
        assert!(hex_decode("0").is_err());
        assert!(hex_decode("zz").is_err());
    }

    #[test]
    fn restored_dedicated_name_reuses_free_recorded_name_only() {
        assert_eq!(
            restored_dedicated_user_name(Some("HuskSbx0aff007b"), |_| false).unwrap(),
            "HuskSbx0aff007b"
        );
        let taken = restored_dedicated_user_name(Some("HuskSbx0aff007b"), |_| true).unwrap();
        assert!(is_valid_dedicated_user_name(&taken));
        assert_ne!(taken, "HuskSbx0aff007b");
        let invalid = restored_dedicated_user_name(Some("Administrator"), |_| false).unwrap();
        assert!(is_valid_dedicated_user_name(&invalid));
    }
}
