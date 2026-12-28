use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;

use serde_json::{Value, json};

use crate::config::Store;
use crate::ipc::{self, ErrorCode, Request, Response};
use crate::model::Profile;
use crate::sandbox;

pub const NONCE_HEX_LEN: usize = 64;
pub const SESSION_HELLO_METHOD: &str = "session_hello";

fn random_nonce_bytes() -> Result<[u8; 32], String> {
    let mut bytes = [0u8; 32];
    #[cfg(windows)]
    {
        use windows_sys::Win32::Security::Cryptography::{
            BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
        };
        // SAFETY: bytes is a writable 32-byte buffer with the system-preferred RNG.
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                bytes.as_mut_ptr(),
                bytes.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status < 0 {
            return Err(format!("BCryptGenRandom failed with status {status:#x}"));
        }
    }
    #[cfg(not(windows))]
    {
        use std::io::Read;
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut bytes))
            .map_err(|error| error.to_string())?;
    }
    Ok(bytes)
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

/// Service-issued per-session host nonce.
pub fn generate_nonce() -> Result<String, String> {
    Ok(hex_encode(&random_nonce_bytes()?))
}

/// Constant-time comparison of the expected and presented nonce.
pub fn verify_nonce(expected: &str, provided: &str) -> bool {
    if expected.len() != NONCE_HEX_LEN || provided.len() != NONCE_HEX_LEN {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in expected.as_bytes().iter().zip(provided.as_bytes()) {
        difference |= left ^ right;
    }
    difference == 0
}

pub fn session_pipe_name(session_id: u32, nonce: &str) -> String {
    format!(r"\\.\pipe\husk-session-{session_id}-{nonce}")
}

pub fn handshake_request(nonce: &str) -> Request {
    Request::new(0, SESSION_HELLO_METHOD, json!({"nonce": nonce}))
}

pub fn verify_handshake(expected_nonce: &str, request: &Request) -> Result<(), String> {
    if request.method != SESSION_HELLO_METHOD {
        return Err("session host must authenticate before sending commands".into());
    }
    let provided = request
        .params
        .get("nonce")
        .and_then(Value::as_str)
        .unwrap_or("");
    if verify_nonce(expected_nonce, provided) {
        Ok(())
    } else {
        Err("session host nonce is invalid".into())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionHostArgs {
    pub session_id: u32,
    pub pipe: String,
    pub nonce: String,
}

pub fn session_host_args(session_id: u32, pipe: &str, nonce: &str) -> Vec<String> {
    vec![
        "--session".into(),
        session_id.to_string(),
        "--pipe".into(),
        pipe.to_owned(),
        "--nonce".into(),
        nonce.to_owned(),
    ]
}

pub fn parse_session_host_args(
    args: impl IntoIterator<Item = String>,
) -> Result<SessionHostArgs, String> {
    let mut session_id: Option<u32> = None;
    let mut pipe: Option<String> = None;
    let mut nonce: Option<String> = None;
    let mut iter = args.into_iter();
    while let Some(flag) = iter.next() {
        let value = iter
            .next()
            .ok_or_else(|| format!("{flag} requires a value"))?;
        match flag.as_str() {
            "--session" => {
                session_id = Some(
                    value
                        .parse::<u32>()
                        .map_err(|_| format!("invalid session id: {value}"))?,
                );
            }
            "--pipe" => pipe = Some(value),
            "--nonce" => nonce = Some(value),
            other => return Err(format!("unknown session host argument: {other}")),
        }
    }
    let session_id = session_id.ok_or_else(|| "--session is required".to_string())?;
    let pipe = pipe.ok_or_else(|| "--pipe is required".to_string())?;
    let nonce = nonce.ok_or_else(|| "--nonce is required".to_string())?;
    if !verify_nonce(&nonce, &nonce) {
        return Err("nonce must be 64 hexadecimal characters".into());
    }
    Ok(SessionHostArgs {
        session_id,
        pipe,
        nonce,
    })
}

/// Dispatches one service-to-session command. Extended by the launch and AppLock tasks.
pub fn handle_session_request(request: &Request) -> Response {
    match request.method.as_str() {
        SESSION_HELLO_METHOD => Response::ok(request.id, json!({"ok": true})),
        other => Response::error(
            request.id,
            ErrorCode::Invalid,
            format!("unknown session command: {other}"),
        ),
    }
}

/// Entry for the per-session host binary: authenticate on the nonce-protected pipe, then serve.
pub fn run_session_host() -> Result<(), String> {
    let args = parse_session_host_args(std::env::args().skip(1))?;
    #[cfg(windows)]
    let mut stream = crate::service::connect_pipe(&args.pipe)
        .map_err(|error| format!("cannot connect to service pipe: {error}"))?;
    #[cfg(not(windows))]
    {
        let _ = &args;
        return Err("husk-session is only supported on Windows".into());
    }
    #[cfg(windows)]
    let mut desktop_handles: HashMap<
        String,
        windows_sys::Win32::System::StationsAndDesktops::HDESK,
    > = HashMap::new();
    #[cfg(windows)]
    {
        let handshake = handshake_request(&args.nonce);
        crate::ipc::write_frame(&mut stream, &handshake)
            .map_err(|error| format!("cannot send session handshake: {error}"))?;
        let response: Response = crate::ipc::read_frame(&mut stream)
            .map_err(|error| format!("cannot read session handshake response: {error}"))?
            .ok_or_else(|| "service closed the session pipe".to_string())?;
        if !response.ok {
            return Err(response
                .error
                .map(|error| error.message)
                .unwrap_or_else(|| "session handshake rejected".into()));
        }
        loop {
            let request: Option<Request> = crate::ipc::read_frame(&mut stream)
                .map_err(|error| format!("session pipe read failed: {error}"))?;
            match request {
                Some(request) => {
                    let response = match request.method.as_str() {
                        "start_registry_broker" => handle_start_registry_broker(&request),
                        "create_desktop" => handle_create_desktop(&request, &mut desktop_handles),
                        "switch_desktop" => handle_switch_desktop(&request, &mut desktop_handles),
                        "switch_default" => handle_switch_default(&request),
                        "destroy_desktop" => handle_destroy_desktop(&request, &mut desktop_handles),
                        _ => handle_session_request(&request),
                    };
                    crate::ipc::write_frame(&mut stream, &response)
                        .map_err(|error| format!("session pipe write failed: {error}"))?;
                }
                None => return Ok(()),
            }
        }
    }
}

/// Active interactive sessions (excluding session 0) for host startup.
#[cfg(windows)]
pub fn active_session_ids() -> Vec<u32> {
    use windows_sys::Win32::System::RemoteDesktop::{
        WTS_SESSION_INFOW, WTSActive, WTSEnumerateSessionsW, WTSFreeMemory,
    };
    let mut info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count: u32 = 0;
    // SAFETY: null server selects the local machine; out pointers are valid.
    let ok = unsafe { WTSEnumerateSessionsW(std::ptr::null_mut(), 0, 1, &mut info, &mut count) };
    if ok == 0 || info.is_null() {
        return Vec::new();
    }
    let mut sessions = Vec::new();
    // SAFETY: WTSEnumerateSessionsW returned `count` entries at `info`.
    unsafe {
        for index in 0..count as usize {
            let session = &*info.add(index);
            if session.State == WTSActive && session.SessionId != 0 {
                sessions.push(session.SessionId);
            }
        }
        WTSFreeMemory(info as *mut core::ffi::c_void);
    }
    sessions
}

#[cfg(not(windows))]
pub fn active_session_ids() -> Vec<u32> {
    Vec::new()
}

/// Spawns `husk-session.exe` with the service's SYSTEM token retargeted to the target session.
#[cfg(windows)]
pub fn spawn_session_host(session_id: u32, pipe: &str, nonce: &str) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, SetTokenInformation, TOKEN_ALL_ACCESS,
        TOKEN_QUERY, TokenPrimary, TokenSessionId,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, GetCurrentProcess, OpenProcessToken, PROCESS_INFORMATION,
        STARTUPINFOW,
    };

    let exe = std::env::current_exe().map_err(|error| format!("current exe: {error}"))?;
    let host_exe = exe
        .parent()
        .map(|parent| parent.join("husk-session.exe"))
        .ok_or_else(|| "cannot resolve session host path".to_string())?;
    if !host_exe.is_file() {
        return Err(format!(
            "session host binary is missing: {}",
            host_exe.display()
        ));
    }
    let args = session_host_args(session_id, pipe, nonce);
    let command_line = format!("\"{}\" {}", host_exe.display(), args.join(" "));
    let mut command_wide = crate::wide(&command_line);

    let mut own_token: HANDLE = std::ptr::null_mut();
    // SAFETY: current process pseudo handle is always valid.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_ALL_ACCESS,
            &mut own_token,
        )
    } == 0
    {
        return Err(format!(
            "cannot open service token: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut session_token: HANDLE = std::ptr::null_mut();
    // SAFETY: own_token is open; duplicate as a primary token.
    let duplicated = unsafe {
        DuplicateTokenEx(
            own_token,
            TOKEN_ALL_ACCESS,
            std::ptr::null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut session_token,
        )
    };
    // SAFETY: own_token was opened above.
    unsafe {
        CloseHandle(own_token);
    }
    if duplicated == 0 {
        return Err(format!(
            "cannot duplicate service token: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: session_token is a duplicated primary token; session_id is a valid u32.
    let set_session = unsafe {
        SetTokenInformation(
            session_token,
            TokenSessionId,
            &session_id as *const u32 as *const core::ffi::c_void,
            std::mem::size_of::<u32>() as u32,
        )
    };
    if set_session == 0 {
        let error = std::io::Error::last_os_error();
        // SAFETY: session_token is open.
        unsafe {
            CloseHandle(session_token);
        }
        return Err(format!("cannot set token session id: {error}"));
    }

    // SAFETY: STARTUPINFOW is a plain C struct; zeroed with cb set is the documented form.
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut process_info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: token, mutable command line, and out struct are valid for the call.
    let created = unsafe {
        CreateProcessAsUserW(
            session_token,
            std::ptr::null(),
            command_wide.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            0,
            std::ptr::null(),
            std::ptr::null(),
            &startup,
            &mut process_info,
        )
    };
    let creation_error = std::io::Error::last_os_error();
    // SAFETY: session_token is open; close it regardless of outcome.
    unsafe {
        CloseHandle(session_token);
    }
    if created == 0 {
        return Err(format!("cannot start session host: {creation_error}"));
    }
    // SAFETY: process/thread handles were returned by CreateProcessAsUserW.
    unsafe {
        CloseHandle(process_info.hThread);
        CloseHandle(process_info.hProcess);
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn spawn_session_host(_session_id: u32, _pipe: &str, _nonce: &str) -> Result<(), String> {
    Err("husk-session is only supported on Windows".into())
}

// ---------- Sandbox desktops ----------

#[cfg(windows)]
fn validate_desktop_request(name: &str, package_sid: Option<&str>) -> Result<(), String> {
    if !name.starts_with("HuskSandbox-") || name.len() > 128 || name.contains(['\\', '/']) {
        return Err("invalid sandbox desktop name".into());
    }
    if let Some(sid) = package_sid {
        let valid = sid.strip_prefix("S-1-").is_some_and(|rest| {
            !rest.is_empty()
                && sid.len() <= 184
                && rest
                    .chars()
                    .all(|character| character.is_ascii_digit() || character == '-')
                && !sid.contains(')')
                && !sid.contains('(')
        });
        if !valid {
            return Err("invalid package SID for desktop ACL".into());
        }
    }
    Ok(())
}

#[cfg(windows)]
fn create_desktop_with_acl(
    name: &str,
    package_sid: &str,
) -> Result<windows_sys::Win32::System::StationsAndDesktops::HDESK, String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::System::StationsAndDesktops::{
        CreateDesktopW, DESKTOP_CREATEWINDOW, DESKTOP_READOBJECTS, DESKTOP_SWITCHDESKTOP,
        DESKTOP_WRITEOBJECTS, OpenDesktopW,
    };
    validate_desktop_request(name, Some(package_sid))?;
    let name_wide = crate::wide(name);
    let access = windows_sys::Win32::Foundation::GENERIC_ALL;
    // SAFETY: name_wide is NUL-terminated; open an existing desktop if already created.
    let existing = unsafe { OpenDesktopW(name_wide.as_ptr(), 0, 0, access) };
    if !existing.is_null() {
        return Ok(existing);
    }
    let sddl = format!("D:PAI(A;;GA;;;S-1-5-18)(A;;GA;;;{package_sid})");
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: sddl is NUL-terminated UTF-16 and descriptor is an out pointer.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            crate::wide(&sddl).as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(format!(
            "cannot build desktop security descriptor: {}",
            std::io::Error::last_os_error()
        ));
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let _rights =
        DESKTOP_CREATEWINDOW | DESKTOP_READOBJECTS | DESKTOP_SWITCHDESKTOP | DESKTOP_WRITEOBJECTS;
    // SAFETY: name_wide and attributes are valid during CreateDesktopW.
    let handle = unsafe {
        CreateDesktopW(
            name_wide.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            access,
            &attributes,
        )
    };
    // SAFETY: descriptor came from ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe {
        LocalFree(descriptor);
    }
    if handle.is_null() {
        return Err(format!(
            "cannot create sandbox desktop {name}: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(handle)
}

#[cfg(windows)]
fn handle_create_desktop(
    request: &Request,
    desktops: &mut HashMap<String, windows_sys::Win32::System::StationsAndDesktops::HDESK>,
) -> Response {
    let Some(name) = request.params.get("name").and_then(Value::as_str) else {
        return Response::error(request.id, ErrorCode::Invalid, "desktop name is required");
    };
    let Some(package_sid) = request.params.get("package_sid").and_then(Value::as_str) else {
        return Response::error(request.id, ErrorCode::Invalid, "package_sid is required");
    };
    match create_desktop_with_acl(name, package_sid) {
        Ok(handle) => {
            if let Some(previous) = desktops.insert(name.to_string(), handle) {
                // SAFETY: previous was opened by this session host.
                unsafe {
                    windows_sys::Win32::System::StationsAndDesktops::CloseDesktop(previous);
                }
            }
            Response::ok(request.id, json!({"ok": true}))
        }
        Err(message) => Response::error(request.id, ErrorCode::PolicyFailed, message),
    }
}

#[cfg(windows)]
fn handle_switch_desktop(
    request: &Request,
    desktops: &mut HashMap<String, windows_sys::Win32::System::StationsAndDesktops::HDESK>,
) -> Response {
    use windows_sys::Win32::System::StationsAndDesktops::{OpenDesktopW, SwitchDesktop};
    let Some(name) = request.params.get("name").and_then(Value::as_str) else {
        return Response::error(request.id, ErrorCode::Invalid, "desktop name is required");
    };
    let handle = if let Some(handle) = desktops.get(name) {
        *handle
    } else {
        let name_wide = crate::wide(name);
        // SAFETY: name_wide is NUL-terminated; open with switch rights.
        unsafe { OpenDesktopW(name_wide.as_ptr(), 0, 0, 0x0100) }
    };
    if handle.is_null() {
        return Response::error(
            request.id,
            ErrorCode::SessionUnavailable,
            "sandbox desktop is unavailable",
        );
    }
    // SAFETY: handle is an open desktop handle; SwitchDesktop activates it on WinSta0.
    let ok = unsafe { SwitchDesktop(handle) };
    let was_temporary = !desktops.contains_key(name);
    if was_temporary {
        // SAFETY: handle was opened just above.
        unsafe {
            windows_sys::Win32::System::StationsAndDesktops::CloseDesktop(handle);
        }
    }
    if ok == 0 {
        return Response::error(
            request.id,
            ErrorCode::SessionUnavailable,
            format!(
                "cannot switch to sandbox desktop: {}",
                std::io::Error::last_os_error()
            ),
        );
    }
    Response::ok(request.id, json!({"ok": true}))
}

#[cfg(windows)]
fn handle_switch_default(request: &Request) -> Response {
    use windows_sys::Win32::System::StationsAndDesktops::{
        CloseDesktop, OpenDesktopW, SwitchDesktop,
    };
    let default_wide = crate::wide("Default");
    // SAFETY: default_wide is NUL-terminated; open Default with switch rights.
    let handle = unsafe { OpenDesktopW(default_wide.as_ptr(), 0, 0, 0x0100) };
    if handle.is_null() {
        return Response::error(
            request.id,
            ErrorCode::SessionUnavailable,
            "default desktop is unavailable",
        );
    }
    // SAFETY: handle is an open desktop handle.
    let ok = unsafe { SwitchDesktop(handle) };
    // SAFETY: handle was opened just above.
    unsafe {
        CloseDesktop(handle);
    }
    if ok == 0 {
        return Response::error(
            request.id,
            ErrorCode::SessionUnavailable,
            format!(
                "cannot switch to default desktop: {}",
                std::io::Error::last_os_error()
            ),
        );
    }
    Response::ok(request.id, json!({"ok": true}))
}

#[cfg(windows)]
fn handle_destroy_desktop(
    request: &Request,
    desktops: &mut HashMap<String, windows_sys::Win32::System::StationsAndDesktops::HDESK>,
) -> Response {
    let Some(name) = request.params.get("name").and_then(Value::as_str) else {
        return Response::error(request.id, ErrorCode::Invalid, "desktop name is required");
    };
    if let Some(handle) = desktops.remove(name) {
        // SAFETY: handle was opened by this session host.
        unsafe {
            windows_sys::Win32::System::StationsAndDesktops::CloseDesktop(handle);
        }
    }
    Response::ok(request.id, json!({"ok": true}))
}

// ---------- Registry broker ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryError {
    pub code: ErrorCode,
    pub message: String,
}

impl RegistryError {
    pub fn invalid(message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::Invalid,
            message: message.into(),
        }
    }

    pub fn denied(message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::PolicyFailed,
            message: message.into(),
        }
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::NotFound,
            message: message.into(),
        }
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::Internal,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for RegistryError {}

const MAX_REGISTRY_SUBKEY_LEN: usize = 512;

/// Validates a broker request path strictly inside the HKCU overlay namespace.
pub fn validate_registry_subkey(subkey: &str) -> Result<String, RegistryError> {
    let trimmed = subkey.trim();
    if trimmed.len() > MAX_REGISTRY_SUBKEY_LEN {
        return Err(RegistryError::invalid("registry path is too long"));
    }
    let stripped = trimmed.trim_matches('\\');
    if stripped.is_empty() {
        return Ok(String::new());
    }
    let lower = stripped.to_ascii_lowercase();
    for forbidden in [
        "hkcu",
        "hklm",
        "hkcr",
        "hku",
        "hkcc",
        "hkey_local_machine",
        "hkey_classes_root",
        "hkey_users",
        "hkey_current_config",
        "hkey_current_user",
    ] {
        if lower == forbidden || lower.starts_with(&format!("{forbidden}\\")) {
            return Err(RegistryError::invalid(
                "only HKCU-relative registry paths are allowed",
            ));
        }
    }
    let mut segments = Vec::new();
    for segment in stripped.split('\\') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(RegistryError::invalid("invalid registry path segment"));
        }
        if segment.contains('/')
            || segment.contains(':')
            || segment.contains('\0')
            || segment.chars().any(|character| character.is_control())
        {
            return Err(RegistryError::invalid("invalid registry path"));
        }
        segments.push(segment.to_string());
    }
    Ok(segments.join("\\"))
}

pub const SYNTHETIC_HANDLE_BASE: u64 = 0x4855_0000_0000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HandleToken(pub u64);

impl HandleToken {
    pub fn id(self) -> u64 {
        self.0
    }

    /// Synthetic HKEY returned to the shim; never a real host registry handle.
    pub fn synthetic_handle(self) -> usize {
        (SYNTHETIC_HANDLE_BASE | (self.0 & 0xFFFF_FFFF)) as usize
    }
}

/// Maps broker-allocated tokens and shim-visible synthetic handles to open objects.
#[derive(Debug)]
pub struct HandleTable<T> {
    next: u64,
    entries: HashMap<u64, T>,
}

impl<T> Default for HandleTable<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> HandleTable<T> {
    pub fn new() -> Self {
        Self {
            next: 1,
            entries: HashMap::new(),
        }
    }

    pub fn insert(&mut self, value: T) -> HandleToken {
        let id = self.next;
        self.next = self.next.wrapping_add(1).max(1);
        self.entries.insert(id, value);
        HandleToken(id)
    }

    pub fn get(&self, token: HandleToken) -> Option<&T> {
        self.entries.get(&token.0)
    }

    pub fn get_mut(&mut self, token: HandleToken) -> Option<&mut T> {
        self.entries.get_mut(&token.0)
    }

    pub fn remove(&mut self, token: HandleToken) -> Option<T> {
        self.entries.remove(&token.0)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn hex_encode_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode_bytes(text: &str) -> Result<Vec<u8>, RegistryError> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(RegistryError::invalid("registry data has invalid encoding"));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| RegistryError::invalid("registry data has invalid encoding"))?;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| RegistryError::invalid("registry data has invalid encoding"))?;
        out.push(((high << 4) | low) as u8);
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerTarget {
    pub dedicated_sid: Option<String>,
    pub virtual_hive: Option<PathBuf>,
    pub owner_sid: String,
}

pub fn broker_target(store: &Store, profile: &Profile) -> Result<BrokerTarget, RegistryError> {
    match sandbox::registry_hive_location(store, profile).map_err(|error| RegistryError {
        code: error.code,
        message: error.message,
    })? {
        sandbox::RegistryHiveLocation::DedicatedUser { user_sid, .. } => Ok(BrokerTarget {
            dedicated_sid: Some(user_sid),
            virtual_hive: None,
            owner_sid: String::new(),
        }),
        sandbox::RegistryHiveLocation::VirtualHive { hive_file } => {
            let owner_sid = store
                .load_config()
                .map(|config| config.owner_sid)
                .unwrap_or_default();
            Ok(BrokerTarget {
                dedicated_sid: None,
                virtual_hive: Some(PathBuf::from(hive_file)),
                owner_sid,
            })
        }
    }
}

struct BrokerKey {
    handle: windows_sys::Win32::System::Registry::HKEY,
    read_only: bool,
    path: String,
}

impl Drop for BrokerKey {
    fn drop(&mut self) {
        // SAFETY: handle was opened by the broker and is closed exactly once.
        unsafe {
            windows_sys::Win32::System::Registry::RegCloseKey(self.handle);
        }
    }
}

/// Per-sandbox registry broker. Writes target only the sandbox hive; host HKU reads are read-only.
pub struct RegistryBroker {
    dedicated: bool,
    root: windows_sys::Win32::System::Registry::HKEY,
    fallback: windows_sys::Win32::System::Registry::HKEY,
    keys: HandleTable<BrokerKey>,
}

unsafe impl Send for RegistryBroker {}

impl Drop for RegistryBroker {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Registry::RegCloseKey;
        // SAFETY: root and fallback are open registry handles owned by this broker.
        unsafe {
            if !self.root.is_null() {
                RegCloseKey(self.root);
            }
            if !self.fallback.is_null() {
                RegCloseKey(self.fallback);
            }
        }
    }
}

impl RegistryBroker {
    pub fn open(store: &Store, profile: &Profile) -> Result<Self, RegistryError> {
        use windows_sys::Win32::System::Registry::{
            HKEY, HKEY_USERS, KEY_ALL_ACCESS, KEY_READ, RegLoadAppKeyW, RegOpenKeyExW,
        };
        let target = broker_target(store, profile)?;
        let mut root: HKEY = std::ptr::null_mut();
        let mut fallback: HKEY = std::ptr::null_mut();
        let dedicated = target.dedicated_sid.is_some();
        if let Some(sid) = &target.dedicated_sid {
            let sid_wide = crate::wide(sid);
            // SAFETY: sid_wide is NUL-terminated and root is an out pointer.
            let status = unsafe {
                RegOpenKeyExW(HKEY_USERS, sid_wide.as_ptr(), 0, KEY_ALL_ACCESS, &mut root)
            };
            if status != 0 {
                return Err(RegistryError::internal(format!(
                    "cannot open dedicated user registry hive: status {status}"
                )));
            }
        } else if let Some(hive) = &target.virtual_hive {
            if let Some(parent) = hive.parent() {
                fs::create_dir_all(parent).map_err(|error| {
                    RegistryError::internal(format!("cannot create registry directory: {error}"))
                })?;
            }
            let hive_wide = crate::wide(&hive.to_string_lossy());
            // SAFETY: hive_wide is NUL-terminated and root is an out pointer.
            let status =
                unsafe { RegLoadAppKeyW(hive_wide.as_ptr(), &mut root, KEY_ALL_ACCESS, 0, 0) };
            if status != 0 {
                return Err(RegistryError::internal(format!(
                    "cannot load sandbox registry hive: status {status}"
                )));
            }
            if !target.owner_sid.is_empty() {
                let owner_wide = crate::wide(&target.owner_sid);
                // SAFETY: owner_wide is NUL-terminated and fallback is an out pointer.
                let status = unsafe {
                    RegOpenKeyExW(HKEY_USERS, owner_wide.as_ptr(), 0, KEY_READ, &mut fallback)
                };
                if status != 0 {
                    fallback = std::ptr::null_mut();
                }
            }
        }
        Ok(Self {
            dedicated,
            root,
            fallback,
            keys: HandleTable::new(),
        })
    }

    fn error_response(id: u64, error: RegistryError) -> Response {
        Response::error(id, error.code, error.message)
    }

    fn token_param(&self, request: &Request) -> Result<HandleToken, RegistryError> {
        let id = request
            .params
            .get("token")
            .and_then(Value::as_u64)
            .ok_or_else(|| RegistryError::invalid("handle token is required"))?;
        Ok(HandleToken(id))
    }

    fn base_handle(
        &self,
        token: HandleToken,
    ) -> Result<(windows_sys::Win32::System::Registry::HKEY, bool, String), RegistryError> {
        if token.0 == 0 {
            return Ok((self.root, false, String::new()));
        }
        let key = self
            .keys
            .get(token)
            .ok_or_else(|| RegistryError::invalid("unknown registry handle token"))?;
        Ok((key.handle, key.read_only, key.path.clone()))
    }

    pub fn handle_request(&mut self, request: &Request) -> Response {
        match request.method.as_str() {
            "reg_open" => match self.open_key(request, false) {
                Ok(value) => Response::ok(request.id, value),
                Err(error) => Self::error_response(request.id, error),
            },
            "reg_create" => match self.open_key(request, true) {
                Ok(value) => Response::ok(request.id, value),
                Err(error) => Self::error_response(request.id, error),
            },
            "reg_query_value" => match self.query_value(request) {
                Ok(value) => Response::ok(request.id, value),
                Err(error) => Self::error_response(request.id, error),
            },
            "reg_set_value" => match self.set_value(request) {
                Ok(()) => Response::ok(request.id, json!({"ok": true})),
                Err(error) => Self::error_response(request.id, error),
            },
            "reg_delete_value" => match self.delete_value(request) {
                Ok(()) => Response::ok(request.id, json!({"ok": true})),
                Err(error) => Self::error_response(request.id, error),
            },
            "reg_delete_key" => match self.delete_key(request) {
                Ok(()) => Response::ok(request.id, json!({"ok": true})),
                Err(error) => Self::error_response(request.id, error),
            },
            "reg_enum_key" => match self.enum_key(request) {
                Ok(value) => Response::ok(request.id, value),
                Err(error) => Self::error_response(request.id, error),
            },
            "reg_enum_value" => match self.enum_value(request) {
                Ok(value) => Response::ok(request.id, value),
                Err(error) => Self::error_response(request.id, error),
            },
            "reg_close" => {
                let Ok(token) = self.token_param(request) else {
                    return Response::error(request.id, ErrorCode::Invalid, "token is required");
                };
                if token.0 != 0 {
                    self.keys.remove(token);
                }
                Response::ok(request.id, json!({"ok": true}))
            }
            other => Response::error(
                request.id,
                ErrorCode::Invalid,
                format!("unknown registry broker method: {other}"),
            ),
        }
    }

    fn open_key(&mut self, request: &Request, create: bool) -> Result<Value, RegistryError> {
        use windows_sys::Win32::System::Registry::{
            HKEY, KEY_ALL_ACCESS, KEY_READ, REG_OPTION_NON_VOLATILE, RegCreateKeyExW, RegOpenKeyExW,
        };
        let token = self.token_param(request)?;
        let subkey = request
            .params
            .get("subkey")
            .and_then(Value::as_str)
            .unwrap_or("");
        let subkey = validate_registry_subkey(subkey)?;
        let (base, read_only, parent_path) = self.base_handle(token)?;
        if create && read_only {
            return Err(RegistryError::denied(
                "sandbox registry handle is read-only",
            ));
        }
        let subkey_wide = crate::wide(&subkey);
        let new_path = if parent_path.is_empty() {
            subkey.clone()
        } else if subkey.is_empty() {
            parent_path.clone()
        } else {
            format!("{parent_path}\\{subkey}")
        };
        let mut handle: HKEY = std::ptr::null_mut();
        if create {
            let mut disposition: u32 = 0;
            // SAFETY: base handle is open and subkey_wide is NUL-terminated.
            let status = unsafe {
                RegCreateKeyExW(
                    base,
                    subkey_wide.as_ptr(),
                    0,
                    std::ptr::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_ALL_ACCESS,
                    std::ptr::null(),
                    &mut handle,
                    &mut disposition,
                )
            };
            if status != 0 {
                return Err(RegistryError::internal(format!(
                    "cannot create sandbox registry key: status {status}"
                )));
            }
            let key_token = self.keys.insert(BrokerKey {
                handle,
                read_only: false,
                path: new_path,
            });
            return Ok(json!({"token": key_token.id()}));
        }
        // SAFETY: base handle is open and subkey_wide is NUL-terminated.
        let status =
            unsafe { RegOpenKeyExW(base, subkey_wide.as_ptr(), 0, KEY_ALL_ACCESS, &mut handle) };
        let mut opened_read_only = read_only;
        if status != 0 {
            if !self.dedicated && token.0 == 0 && !self.fallback.is_null() {
                let fallback_status = unsafe {
                    RegOpenKeyExW(
                        self.fallback,
                        subkey_wide.as_ptr(),
                        0,
                        KEY_READ,
                        &mut handle,
                    )
                };
                if fallback_status == 0 {
                    opened_read_only = true;
                } else {
                    return Err(RegistryError::not_found("registry key not found"));
                }
            } else if !self.dedicated
                && !self.fallback.is_null()
                && !new_path.is_empty()
                && !opened_read_only
            {
                // Overlay read fallback for a nested key missing from the sandbox hive.
                let fallback_wide = crate::wide(&new_path);
                let fallback_status = unsafe {
                    RegOpenKeyExW(
                        self.fallback,
                        fallback_wide.as_ptr(),
                        0,
                        KEY_READ,
                        &mut handle,
                    )
                };
                if fallback_status == 0 {
                    opened_read_only = true;
                } else {
                    return Err(RegistryError::not_found("registry key not found"));
                }
            } else {
                return Err(RegistryError::not_found("registry key not found"));
            }
        }
        let key_token = self.keys.insert(BrokerKey {
            handle,
            read_only: opened_read_only,
            path: new_path,
        });
        Ok(json!({"token": key_token.id()}))
    }

    fn query_raw(
        handle: windows_sys::Win32::System::Registry::HKEY,
        value_name: &str,
    ) -> Result<Option<(u32, Vec<u8>)>, RegistryError> {
        use windows_sys::Win32::System::Registry::RegQueryValueExW;
        let name_wide = crate::wide(value_name);
        let mut kind: u32 = 0;
        let mut size: u32 = 0;
        // SAFETY: handle is open; sizing query with null data pointer is documented.
        let status = unsafe {
            RegQueryValueExW(
                handle,
                name_wide.as_ptr(),
                std::ptr::null(),
                &mut kind,
                std::ptr::null_mut(),
                &mut size,
            )
        };
        if status == 2 {
            return Ok(None);
        }
        if status != 0 {
            return Err(RegistryError::internal(format!(
                "cannot query registry value: status {status}"
            )));
        }
        let mut data = vec![0u8; size as usize];
        // SAFETY: data is writable for `size` bytes.
        let status = unsafe {
            RegQueryValueExW(
                handle,
                name_wide.as_ptr(),
                std::ptr::null(),
                &mut kind,
                data.as_mut_ptr(),
                &mut size,
            )
        };
        if status == 2 {
            return Ok(None);
        }
        if status != 0 {
            return Err(RegistryError::internal(format!(
                "cannot read registry value: status {status}"
            )));
        }
        data.truncate(size as usize);
        Ok(Some((kind, data)))
    }

    fn query_value(&self, request: &Request) -> Result<Value, RegistryError> {
        use windows_sys::Win32::System::Registry::{KEY_READ, RegOpenKeyExW};
        let token = self.token_param(request)?;
        let (handle, read_only, path) = self.base_handle(token)?;
        let value_name = request
            .params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("");
        if let Some((kind, data)) = Self::query_raw(handle, value_name)? {
            return Ok(json!({
                "found": true,
                "kind": kind,
                "data_hex": hex_encode_bytes(&data),
            }));
        }
        // Existing-user overlay: reads resolve in the sandbox hive first, then host HKU.
        if !self.dedicated && !self.fallback.is_null() && !path.is_empty() {
            let fallback_wide = crate::wide(&path);
            let mut fallback_key = std::ptr::null_mut();
            // SAFETY: fallback root is open and fallback_wide is NUL-terminated.
            let status = unsafe {
                RegOpenKeyExW(
                    self.fallback,
                    fallback_wide.as_ptr(),
                    0,
                    KEY_READ,
                    &mut fallback_key,
                )
            };
            if status == 0 {
                let result = Self::query_raw(fallback_key, value_name);
                // SAFETY: fallback_key was opened just above.
                unsafe {
                    windows_sys::Win32::System::Registry::RegCloseKey(fallback_key);
                }
                if let Some((kind, data)) = result? {
                    return Ok(json!({
                        "found": true,
                        "kind": kind,
                        "data_hex": hex_encode_bytes(&data),
                    }));
                }
            }
        }
        let _ = read_only;
        Ok(json!({"found": false}))
    }

    fn set_value(&self, request: &Request) -> Result<(), RegistryError> {
        use windows_sys::Win32::System::Registry::RegSetValueExW;
        let token = self.token_param(request)?;
        let (handle, read_only, _) = self.base_handle(token)?;
        if read_only {
            return Err(RegistryError::denied(
                "host registry is read-only in the sandbox overlay",
            ));
        }
        let name = request
            .params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("");
        let kind = request
            .params
            .get("kind")
            .and_then(Value::as_u64)
            .ok_or_else(|| RegistryError::invalid("value kind is required"))?
            as u32;
        let data_hex = request
            .params
            .get("data_hex")
            .and_then(Value::as_str)
            .unwrap_or("");
        let data = hex_decode_bytes(data_hex)?;
        let name_wide = crate::wide(name);
        // SAFETY: handle is open and data is valid for data.len() bytes.
        let status = unsafe {
            RegSetValueExW(
                handle,
                name_wide.as_ptr(),
                0,
                kind,
                data.as_ptr(),
                data.len() as u32,
            )
        };
        if status != 0 {
            return Err(RegistryError::internal(format!(
                "cannot write registry value: status {status}"
            )));
        }
        Ok(())
    }

    fn delete_value(&self, request: &Request) -> Result<(), RegistryError> {
        use windows_sys::Win32::System::Registry::RegDeleteValueW;
        let token = self.token_param(request)?;
        let (handle, read_only, _) = self.base_handle(token)?;
        if read_only {
            return Err(RegistryError::denied(
                "host registry is read-only in the sandbox overlay",
            ));
        }
        let name = request
            .params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("");
        let name_wide = crate::wide(name);
        // SAFETY: handle is open and name_wide is NUL-terminated.
        let status = unsafe { RegDeleteValueW(handle, name_wide.as_ptr()) };
        if status != 0 {
            return Err(RegistryError::not_found("registry value not found"));
        }
        Ok(())
    }

    fn delete_key(&self, request: &Request) -> Result<(), RegistryError> {
        use windows_sys::Win32::System::Registry::RegDeleteKeyExW;
        let token = self.token_param(request)?;
        let (base, read_only, _) = self.base_handle(token)?;
        if read_only {
            return Err(RegistryError::denied(
                "host registry is read-only in the sandbox overlay",
            ));
        }
        let subkey = request
            .params
            .get("subkey")
            .and_then(Value::as_str)
            .unwrap_or("");
        let subkey = validate_registry_subkey(subkey)?;
        let subkey_wide = crate::wide(&subkey);
        // SAFETY: base is open and subkey_wide is NUL-terminated.
        let status = unsafe { RegDeleteKeyExW(base, subkey_wide.as_ptr(), 0, 0) };
        if status != 0 {
            return Err(RegistryError::not_found("registry key not found"));
        }
        Ok(())
    }

    fn enum_key(&self, request: &Request) -> Result<Value, RegistryError> {
        use windows_sys::Win32::System::Registry::RegEnumKeyExW;
        let token = self.token_param(request)?;
        let (handle, _, _) = self.base_handle(token)?;
        let index = request
            .params
            .get("index")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32;
        let mut buffer = vec![0u16; 512];
        let mut length = buffer.len() as u32;
        // SAFETY: handle is open and buffer is writable for `length` UTF-16 units.
        let status = unsafe {
            RegEnumKeyExW(
                handle,
                index,
                buffer.as_mut_ptr(),
                &mut length,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if status == 259 {
            return Ok(json!({"done": true}));
        }
        if status != 0 {
            return Err(RegistryError::internal(format!(
                "cannot enumerate registry subkeys: status {status}"
            )));
        }
        let name = String::from_utf16_lossy(&buffer[..length as usize]);
        Ok(json!({"done": false, "name": name}))
    }

    fn enum_value(&self, request: &Request) -> Result<Value, RegistryError> {
        use windows_sys::Win32::System::Registry::RegEnumValueW;
        let token = self.token_param(request)?;
        let (handle, _, _) = self.base_handle(token)?;
        let index = request
            .params
            .get("index")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32;
        let mut name_buffer = vec![0u16; 512];
        let mut name_length = name_buffer.len() as u32;
        let mut kind: u32 = 0;
        let mut data_size: u32 = 1024;
        let mut data = vec![0u8; data_size as usize];
        // SAFETY: handle is open and both buffers are writable for their sizes.
        let status = unsafe {
            RegEnumValueW(
                handle,
                index,
                name_buffer.as_mut_ptr(),
                &mut name_length,
                std::ptr::null(),
                &mut kind,
                data.as_mut_ptr(),
                &mut data_size,
            )
        };
        if status == 259 {
            return Ok(json!({"done": true}));
        }
        if status != 0 {
            return Err(RegistryError::internal(format!(
                "cannot enumerate registry values: status {status}"
            )));
        }
        let name = String::from_utf16_lossy(&name_buffer[..name_length as usize]);
        data.truncate(data_size as usize);
        Ok(json!({
            "done": false,
            "name": name,
            "kind": kind,
            "data_hex": hex_encode_bytes(&data),
        }))
    }
}

/// Starts the package-SID-ACL'd registry broker pipe for one sandbox in the session host.
pub fn start_registry_broker(store: &Store, profile: &Profile) -> Result<String, RegistryError> {
    let broker = RegistryBroker::open(store, profile)?;
    let profile_guid = sandbox::normalize_profile_guid(profile);
    let metadata = sandbox::read_sandbox_metadata(store, &profile_guid)
        .map_err(|error| RegistryError {
            code: error.code,
            message: error.message,
        })?
        .ok_or_else(|| RegistryError::denied("sandbox metadata is missing"))?;
    let pipe_name = sandbox::registry_broker_pipe_name(&profile_guid);
    let sddl = sandbox::registry_broker_pipe_sddl(&metadata.package_sid).map_err(|error| {
        RegistryError {
            code: error.code,
            message: error.message,
        }
    })?;
    let broker = Arc::new(Mutex::new(broker));
    let server_pipe_name = pipe_name.clone();
    thread::spawn(move || {
        loop {
            let pipe = match crate::service::create_pipe_with_sddl(&server_pipe_name, &sddl) {
                Ok(pipe) => pipe,
                Err(_) => break,
            };
            if crate::service::accept_pipe(&pipe).is_err() {
                continue;
            }
            let broker = Arc::clone(&broker);
            let mut stream = pipe;
            thread::spawn(move || {
                while let Ok(Some(request)) = ipc::read_frame::<_, Request>(&mut stream) {
                    let response = match broker.lock() {
                        Ok(mut guard) => guard.handle_request(&request),
                        Err(_) => Response::error(
                            request.id,
                            ErrorCode::Internal,
                            "registry broker lock poisoned",
                        ),
                    };
                    if ipc::write_frame(&mut stream, &response).is_err() {
                        break;
                    }
                }
            });
        }
    });
    Ok(pipe_name)
}

/// Session command handler for `start_registry_broker`.
pub fn handle_start_registry_broker(request: &Request) -> Response {
    let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
        return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
    };
    let store = Store::open_default();
    let profile = match store.load_config() {
        Ok(config) => config
            .profiles
            .into_iter()
            .find(|profile| profile.id == profile_id),
        Err(error) => {
            return Response::error(
                request.id,
                ErrorCode::Internal,
                format!("cannot load config: {error}"),
            );
        }
    };
    let Some(profile) = profile else {
        return Response::error(request.id, ErrorCode::NotFound, "profile not found");
    };
    match start_registry_broker(&store, &profile) {
        Ok(pipe_name) => Response::ok(request.id, json!({"ok": true, "pipe": pipe_name})),
        Err(error) => Response::error(request.id, error.code, error.message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn nonce_generation_and_constant_time_verify() {
        let first = generate_nonce().unwrap();
        let second = generate_nonce().unwrap();
        assert_eq!(first.len(), NONCE_HEX_LEN);
        assert!(first.chars().all(|character| character.is_ascii_hexdigit()));
        assert_ne!(first, second);
        assert!(verify_nonce(&first, &first));
        assert!(!verify_nonce(&first, &second));
        assert!(!verify_nonce(&first, "short"));
        assert!(!verify_nonce(&first, &first.to_uppercase()));
        // Even a one-character difference is detected.
        let mut altered = first.clone();
        altered.replace_range(0..1, if first.starts_with('a') { "b" } else { "a" });
        assert!(!verify_nonce(&first, &altered));
    }

    #[test]
    fn handshake_requires_matching_nonce_and_method() {
        let nonce = generate_nonce().unwrap();
        let request = handshake_request(&nonce);
        verify_handshake(&nonce, &request).unwrap();
        assert!(verify_handshake(&nonce, &handshake_request("0".repeat(64).as_str())).is_err());

        let wrong_method = Request::new(0, "launch", json!({"nonce": nonce}));
        assert!(verify_handshake(&nonce, &wrong_method).is_err());
        let missing = Request::new(0, SESSION_HELLO_METHOD, json!({}));
        assert!(verify_handshake(&nonce, &missing).is_err());
    }

    #[test]
    fn pipe_name_and_argument_round_trip() {
        let nonce = "ab".repeat(32);
        let pipe = session_pipe_name(3, &nonce);
        assert_eq!(pipe, format!(r"\\.\pipe\husk-session-3-{nonce}"));
        let args = session_host_args(3, &pipe, &nonce);
        let parsed = parse_session_host_args(args).unwrap();
        assert_eq!(parsed.session_id, 3);
        assert_eq!(parsed.pipe, pipe);
        assert_eq!(parsed.nonce, nonce);

        assert!(parse_session_host_args(vec!["--session".into(), "3".into()]).is_err());
        assert!(
            parse_session_host_args(vec![
                "--session".into(),
                "x".into(),
                "--pipe".into(),
                "p".into(),
                "--nonce".into(),
                nonce.clone()
            ])
            .is_err()
        );
        assert!(
            parse_session_host_args(vec![
                "--session".into(),
                "3".into(),
                "--pipe".into(),
                "p".into(),
                "--nonce".into(),
                "bad".into()
            ])
            .is_err()
        );
    }
    #[test]
    fn registry_path_validation_stays_in_hkcu_namespace() {
        assert_eq!(validate_registry_subkey("Software").unwrap(), "Software");
        assert_eq!(
            validate_registry_subkey("Software\\Vendor\\App").unwrap(),
            "Software\\Vendor\\App"
        );
        assert_eq!(
            validate_registry_subkey("\\Software\\Vendor\\").unwrap(),
            "Software\\Vendor"
        );
        assert_eq!(validate_registry_subkey("").unwrap(), "");

        for bad in [
            "HKLM\\Software",
            "HKEY_LOCAL_MACHINE\\Software",
            "HKU\\S-1-5-21-1",
            "HKCU\\Software",
            "..\\Software",
            "Software\\..\\Vendor",
            "Software\\.\\Vendor",
            "Software\\\\Vendor",
            "Software/Vendor",
            "C:\\Software",
            "Software\\bad\0name",
        ] {
            let error = validate_registry_subkey(bad).unwrap_err();
            assert_eq!(error.code, ErrorCode::Invalid, "path: {bad}");
        }
        assert!(validate_registry_subkey(&"a".repeat(MAX_REGISTRY_SUBKEY_LEN + 1)).is_err());
    }

    #[test]
    fn handle_tokens_map_synthetic_handles_and_fail_closed_unknown() {
        let mut table: HandleTable<u64> = HandleTable::new();
        let first = table.insert(42);
        let second = table.insert(43);
        assert_ne!(first, second);
        assert_eq!(table.len(), 2);
        assert_ne!(first.synthetic_handle(), second.synthetic_handle());
        assert!(first.synthetic_handle() >= SYNTHETIC_HANDLE_BASE as usize);
        // Synthetic handles are never a real HKEY root value.
        assert_ne!(first.synthetic_handle(), 0);
        assert_ne!(first.synthetic_handle(), 0x8000_0001usize);
        assert_ne!(first.synthetic_handle(), 0x8000_0002usize);

        assert_eq!(table.get(first), Some(&42));
        assert_eq!(table.get(second), Some(&43));
        // Unknown or closed tokens fail closed.
        let unknown = HandleToken(first.id() + 100);
        assert_eq!(table.get(unknown), None);
        assert_eq!(table.remove(HandleToken(999)), None);
        assert_eq!(table.remove(first), Some(42));
        assert_eq!(table.get(first), None);
        assert_eq!(table.len(), 1);
        // Tokens are not reused after close.
        let third = table.insert(44);
        assert_ne!(third, first);
    }

    #[test]
    fn broker_target_uses_identity_mode_hive() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let root =
            std::env::temp_dir().join(format!("husk-registry-test-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let store = Store::new(&root);
        let config = crate::model::Config::new("S-1-5-21-1".into());
        store.save_config(&config).unwrap();
        let mut profile = Profile {
            id: "p1".into(),
            name: "App".into(),
            executable: r"C:\\App\\app.exe".into(),
            app_id: "app".into(),
            process_names: vec!["app.exe".into()],
            helper_rules: vec![],
            launch_mode: crate::model::LaunchMode::Isolated,
            identity_mode: Some(crate::model::IdentityMode::ExistingUser),
            permitted_paths: vec![],
            network_policy: crate::model::NetworkPolicy::Allow,
            network_endpoints: vec![],
            applock: crate::model::AppLockConfig::default(),
            sandbox_guid: Some("g1".into()),
            dedicated_user_name: None,
            dedicated_user_sid: None,
            cleanup_required: false,
        };
        let target = broker_target(&store, &profile).unwrap();
        assert!(target.dedicated_sid.is_none());
        assert!(
            target
                .virtual_hive
                .as_ref()
                .unwrap()
                .ends_with(Path::new("g1").join("registry").join("husk.hiv"))
        );
        assert_eq!(target.owner_sid, "S-1-5-21-1");

        profile.identity_mode = Some(crate::model::IdentityMode::DedicatedUser);
        profile.dedicated_user_sid = Some("S-1-5-21-77".into());
        let target = broker_target(&store, &profile).unwrap();
        assert_eq!(target.dedicated_sid.as_deref(), Some("S-1-5-21-77"));
        assert!(target.virtual_hive.is_none());
        let _ = std::fs::remove_dir_all(&root);
    }
}
