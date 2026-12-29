use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use serde_json::{Value, json};

use crate::config::Store;
use crate::ipc::{self, ErrorCode, Request, Response};
use crate::model::Profile;
use crate::sandbox;
use crate::service::PipeStream;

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
        let writer_stream = stream
            .try_clone()
            .map_err(|error| format!("cannot duplicate session pipe: {error}"))?;
        let writer = Arc::new(Mutex::new(writer_stream));
        let mut runtime = SessionRuntime::new(Arc::clone(&writer));
        loop {
            let request: Option<Request> = crate::ipc::read_frame(&mut stream)
                .map_err(|error| format!("session pipe read failed: {error}"))?;
            match request {
                Some(request) => {
                    let response = runtime.handle_request(&request);
                    let Ok(mut writer) = writer.lock() else {
                        return Err("session pipe writer lock poisoned".into());
                    };
                    crate::ipc::write_frame(&mut *writer, &response)
                        .map_err(|error| format!("session pipe write failed: {error}"))?;
                    drop(writer);
                    if runtime.shutdown {
                        return Ok(());
                    }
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

/// Returns (session id, active, locked) for interactive sessions on the local machine.
#[cfg(windows)]
pub fn interactive_session_states() -> Vec<(u32, bool, bool)> {
    use windows_sys::Win32::System::RemoteDesktop::{
        WTS_SESSION_INFOW, WTSActive, WTSEnumerateSessionsW, WTSFreeMemory, WTSINFOEXW,
        WTSQuerySessionInformationW, WTSSessionInfoEx,
    };
    let mut info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count: u32 = 0;
    // SAFETY: null server selects the local machine; out pointers are valid.
    let ok = unsafe { WTSEnumerateSessionsW(std::ptr::null_mut(), 0, 1, &mut info, &mut count) };
    if ok == 0 || info.is_null() {
        return Vec::new();
    }
    let mut states = Vec::new();
    // SAFETY: WTSEnumerateSessionsW returned `count` entries at `info`.
    unsafe {
        for index in 0..count as usize {
            let session = &*info.add(index);
            if session.SessionId == 0 {
                continue;
            }
            let active = session.State == WTSActive;
            let mut buffer: *mut u16 = std::ptr::null_mut();
            let mut bytes: u32 = 0;
            // SAFETY: session id is valid and out pointers are valid.
            let queried = WTSQuerySessionInformationW(
                std::ptr::null_mut(),
                session.SessionId,
                WTSSessionInfoEx,
                &mut buffer,
                &mut bytes,
            );
            let mut locked = false;
            if queried != 0
                && !buffer.is_null()
                && bytes as usize >= std::mem::size_of::<WTSINFOEXW>()
            {
                let info_ex = &*(buffer as *const WTSINFOEXW);
                let level = &info_ex.Data.WTSInfoExLevel1;
                // WTS_SESSIONSTATE_LOCK = 0, WTS_SESSIONSTATE_UNLOCK = 1.
                locked = (level.SessionFlags & 1) == 0;
            }
            if !buffer.is_null() {
                WTSFreeMemory(buffer as *mut core::ffi::c_void);
            }
            states.push((session.SessionId, active, locked));
        }
        WTSFreeMemory(info as *mut core::ffi::c_void);
    }
    states
}

#[cfg(not(windows))]
pub fn interactive_session_states() -> Vec<(u32, bool, bool)> {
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
        CREATE_NO_WINDOW, CreateProcessAsUserW, GetCurrentProcess, OpenProcessToken,
        PROCESS_INFORMATION, STARTUPINFOW,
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
    let mut desktop = crate::wide(r"WinSta0\Default");
    startup.lpDesktop = desktop.as_mut_ptr();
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
            CREATE_NO_WINDOW,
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

/// Normalizes a desktop name to the bare `HuskSandbox-...` form accepted by Win32 APIs.
pub fn normalize_desktop_name(name: &str) -> Option<String> {
    let trimmed = name.trim();
    let lower = trimmed.to_ascii_lowercase();
    let bare = if lower.starts_with("winsta0\\") {
        &trimmed[8..]
    } else {
        trimmed
    };
    if bare.len() <= 128
        && bare.starts_with("HuskSandbox-")
        && bare.chars().all(|character| {
            character.is_ascii_alphanumeric() || character == '-' || character == '_'
        })
    {
        Some(bare.to_string())
    } else {
        None
    }
}

pub fn validate_package_sid_text(package_sid: &str) -> bool {
    package_sid.strip_prefix("S-1-").is_some_and(|rest| {
        !rest.is_empty()
            && package_sid.len() <= 184
            && rest
                .chars()
                .all(|character| character.is_ascii_digit() || character == '-')
    })
}

/// Minimal desktop DACL: the package can create/enumerate windows and receive input,
/// but cannot switch the desktop or take ownership; SYSTEM keeps switch rights for the host.
pub fn sandbox_desktop_sddl(package_sid: &str, logon_sid: &str) -> Result<String, String> {
    if !validate_package_sid_text(package_sid) {
        return Err("invalid package SID for desktop ACL".into());
    }
    if !validate_package_sid_text(logon_sid) {
        return Err("invalid logon SID for desktop ACL".into());
    }
    Ok(format!(
        "D:PAI(A;;0x001F01FF;;;S-1-5-18)(A;;0x000F00FF;;;{package_sid})(A;;0x000F00FF;;;{logon_sid})"
    ))
}

const SANDBOX_DESKTOP_ACCESS: u32 = 0x0012_01FF;
const WINSTA_PACKAGE_RIGHTS: u32 = 0x0002_0327; // default package access to a window station

#[cfg(windows)]
fn modify_window_station_ace(package_sid: &str, grant: bool) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSidToSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetExplicitEntriesFromAclW,
        GetSecurityInfo, REVOKE_ACCESS, SE_WINDOW_OBJECT, SetEntriesInAclW, SetSecurityInfo,
        TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, EqualSid, PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::System::StationsAndDesktops::{CloseWindowStation, OpenWindowStationW};
    if !validate_package_sid_text(package_sid) {
        return Err("invalid package SID for WinSta0 ACE".into());
    }
    let station_name = crate::wide("WinSta0");
    // READ_CONTROL | WRITE_DAC are required to read and modify the station DACL.
    let station =
        unsafe { OpenWindowStationW(station_name.as_ptr(), 0, 0x0002_0000 | 0x0004_0000) };
    if station.is_null() {
        return Err(format!(
            "cannot open WinSta0: {}",
            std::io::Error::last_os_error()
        ));
    }
    let result = (|| -> Result<(), String> {
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: station handle is open and out pointers are valid.
        let status = unsafe {
            GetSecurityInfo(
                station,
                SE_WINDOW_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut descriptor,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!("cannot read WinSta0 DACL: status {status}"));
        }
        let sid_wide = crate::wide(package_sid);
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: sid_wide is NUL-terminated UTF-16 and sid is an out pointer.
        if unsafe { ConvertStringSidToSidW(sid_wide.as_ptr(), &mut sid) } == 0 {
            // SAFETY: descriptor came from GetSecurityInfo.
            unsafe { LocalFree(descriptor) };
            return Err("cannot convert package SID".into());
        }
        let access = EXPLICIT_ACCESS_W {
            grfAccessPermissions: WINSTA_PACKAGE_RIGHTS,
            grfAccessMode: if grant { GRANT_ACCESS } else { REVOKE_ACCESS },
            grfInheritance: 0,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: sid as windows_sys::core::PWSTR,
            },
        };
        let mut new_dacl: *mut ACL = std::ptr::null_mut();
        // SAFETY: explicit access entry, old DACL, and out pointer are valid.
        let status = unsafe { SetEntriesInAclW(1, &access, dacl, &mut new_dacl) };
        let mut outcome = Ok(());
        if status != ERROR_SUCCESS {
            outcome = Err(format!("cannot build WinSta0 DACL: status {status}"));
        } else {
            // SAFETY: new_dacl is valid and station handle is open.
            let status = unsafe {
                SetSecurityInfo(
                    station,
                    SE_WINDOW_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    new_dacl,
                    std::ptr::null(),
                )
            };
            if status != ERROR_SUCCESS {
                outcome = Err(format!("cannot update WinSta0 DACL: status {status}"));
            }
        }
        // Verify the ACE state after the update.
        if outcome.is_ok() {
            let mut verify_dacl: *mut ACL = std::ptr::null_mut();
            let mut verify_sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            // SAFETY: station handle is open and out pointers are valid.
            let status = unsafe {
                GetSecurityInfo(
                    station,
                    SE_WINDOW_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut verify_dacl,
                    std::ptr::null_mut(),
                    &mut verify_sd,
                )
            };
            if status != ERROR_SUCCESS {
                outcome = Err(format!("cannot verify WinSta0 DACL: status {status}"));
            } else {
                let mut count: u32 = 0;
                let mut entries: *mut EXPLICIT_ACCESS_W = std::ptr::null_mut();
                // SAFETY: verify_dacl came from GetSecurityInfo.
                let status =
                    unsafe { GetExplicitEntriesFromAclW(verify_dacl, &mut count, &mut entries) };
                let mut present = false;
                if status == ERROR_SUCCESS {
                    // SAFETY: entries contains `count` explicit access entries.
                    for index in 0..count as usize {
                        let entry = unsafe { &*entries.add(index) };
                        if entry.Trustee.TrusteeForm == TRUSTEE_IS_SID
                            && !entry.Trustee.ptstrName.is_null()
                        {
                            let trustee_sid = entry.Trustee.ptstrName as PSID;
                            // SAFETY: both are valid SIDs.
                            if unsafe { EqualSid(trustee_sid, sid) } != 0 {
                                present = true;
                                break;
                            }
                        }
                    }
                    if !entries.is_null() {
                        // SAFETY: entries allocated by GetExplicitEntriesFromAclW.
                        unsafe { LocalFree(entries as *mut core::ffi::c_void) };
                    }
                }
                // SAFETY: verify_sd came from GetSecurityInfo.
                unsafe { LocalFree(verify_sd) };
                if grant && !present {
                    outcome = Err("WinSta0 package ACE was not applied".into());
                }
                if !grant && present {
                    outcome = Err("WinSta0 package ACE was not removed".into());
                }
                let _ = count;
            }
        }
        // SAFETY: allocations came from Win32 LocalAlloc APIs.
        unsafe {
            if !new_dacl.is_null() {
                LocalFree(new_dacl as *mut core::ffi::c_void);
            }
            LocalFree(sid);
            LocalFree(descriptor);
        }
        outcome
    })();
    // SAFETY: station handle was opened above.
    unsafe {
        CloseWindowStation(station);
    }
    result
}

#[cfg(windows)]
fn create_desktop_with_acl(
    name: &str,
    package_sid: &str,
    logon_sid: &str,
) -> Result<windows_sys::Win32::System::StationsAndDesktops::HDESK, String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::System::StationsAndDesktops::{CreateDesktopW, OpenDesktopW};
    let bare =
        normalize_desktop_name(name).ok_or_else(|| "invalid sandbox desktop name".to_string())?;
    let sddl = sandbox_desktop_sddl(package_sid, logon_sid)?;
    let name_wide = crate::wide(&bare);
    // SAFETY: name_wide is NUL-terminated; open an existing desktop if already created.
    let existing = unsafe { OpenDesktopW(name_wide.as_ptr(), 0, 0, SANDBOX_DESKTOP_ACCESS) };
    if !existing.is_null() {
        return Ok(existing);
    }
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
    // SAFETY: name_wide and attributes are valid during CreateDesktopW.
    let handle = unsafe {
        CreateDesktopW(
            name_wide.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            SANDBOX_DESKTOP_ACCESS,
            &attributes,
        )
    };
    // SAFETY: descriptor came from ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe {
        LocalFree(descriptor);
    }
    if handle.is_null() {
        return Err(format!(
            "cannot create sandbox desktop {bare}: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(handle)
}

#[cfg(windows)]
fn switch_to_default_desktop() -> Result<(), String> {
    use windows_sys::Win32::System::StationsAndDesktops::{
        CloseDesktop, OpenDesktopW, SwitchDesktop,
    };
    let default_wide = crate::wide("Default");
    // SAFETY: default_wide is NUL-terminated; open Default with switch rights.
    let handle = unsafe { OpenDesktopW(default_wide.as_ptr(), 0, 0, 0x0100) };
    if handle.is_null() {
        return Err("default desktop is unavailable".into());
    }
    // SAFETY: handle is an open desktop handle.
    let ok = unsafe { SwitchDesktop(handle) };
    // SAFETY: handle was opened just above.
    unsafe {
        CloseDesktop(handle);
    }
    if ok == 0 {
        return Err(format!(
            "cannot switch to default desktop: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn last_input_tick() -> Result<u32, String> {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    let mut info = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: info is a valid LASTINPUTINFO structure.
    if unsafe { GetLastInputInfo(&mut info) } == 0 {
        return Err(format!(
            "GetLastInputInfo failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(info.dwTime)
}

#[cfg(windows)]
struct DesktopEntry {
    handle: windows_sys::Win32::System::StationsAndDesktops::HDESK,
    package_sid: String,
    profile_id: Option<String>,
    profile_name: String,
    hotkey_thread: Option<HotkeyThread>,
}

#[cfg(windows)]
struct HotkeyThread {
    thread_id: u32,
    handle: Option<thread::JoinHandle<()>>,
}

#[cfg(windows)]
impl HotkeyThread {
    fn stop(mut self) {
        if self.thread_id != 0 {
            // SAFETY: thread_id belongs to a live message loop; WM_QUIT ends it.
            unsafe {
                windows_sys::Win32::UI::WindowsAndMessaging::PostThreadMessageW(
                    self.thread_id,
                    windows_sys::Win32::UI::WindowsAndMessaging::WM_QUIT,
                    0,
                    0,
                );
            }
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(windows)]
struct SessionRuntime {
    writer: Arc<Mutex<PipeStream>>,
    active_profile: Arc<Mutex<Option<String>>>,
    desktops: HashMap<String, DesktopEntry>,
    brokers: HashMap<String, BrokerHandle>,
    active_desktop: Option<String>,
    shutdown: bool,
}

#[cfg(windows)]
impl SessionRuntime {
    fn new(writer: Arc<Mutex<PipeStream>>) -> Self {
        Self {
            writer,
            active_profile: Arc::new(Mutex::new(None)),
            desktops: HashMap::new(),
            brokers: HashMap::new(),
            active_desktop: None,
            shutdown: false,
        }
    }

    fn handle_request(&mut self, request: &Request) -> Response {
        match request.method.as_str() {
            "start_registry_broker" => self.start_broker(request),
            "stop_registry_broker" => self.stop_broker(request),
            "create_desktop" => self.create_desktop(request),
            "switch_desktop" => self.switch_desktop(request),
            "switch_default" => match switch_to_default_desktop() {
                Ok(()) => {
                    self.stop_all_hotkeys();
                    self.active_desktop = None;
                    if let Ok(mut active) = self.active_profile.lock() {
                        *active = None;
                    }
                    Response::ok(request.id, json!({"ok": true}))
                }
                Err(message) => Response::error(request.id, ErrorCode::SessionUnavailable, message),
            },
            "destroy_desktop" => self.destroy_desktop(request),
            "idle_snapshot" => self.idle_snapshot(request),
            "shutdown" => {
                self.shutdown = true;
                Response::ok(request.id, json!({"ok": true}))
            }
            SESSION_HELLO_METHOD => Response::ok(request.id, json!({"ok": true})),
            other => Response::error(
                request.id,
                ErrorCode::Invalid,
                format!("unknown session command: {other}"),
            ),
        }
    }

    fn start_broker(&mut self, request: &Request) -> Response {
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        if let Some(mut previous) = self.brokers.remove(profile_id) {
            previous.stop();
        }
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
        match start_broker(&store, &profile) {
            Ok(broker) => {
                let pipe = broker.pipe_name.clone();
                self.brokers.insert(profile_id.to_string(), broker);
                Response::ok(request.id, json!({"ok": true, "pipe": pipe}))
            }
            Err(error) => Response::error(request.id, error.code, error.message),
        }
    }

    fn stop_broker(&mut self, request: &Request) -> Response {
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        if let Some(mut broker) = self.brokers.remove(profile_id) {
            broker.stop();
        }
        Response::ok(request.id, json!({"ok": true}))
    }

    fn create_desktop(&mut self, request: &Request) -> Response {
        let Some(raw_name) = request.params.get("name").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "desktop name is required");
        };
        let Some(package_sid) = request.params.get("package_sid").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "package_sid is required");
        };
        let Some(logon_sid) = request.params.get("logon_sid").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "logon_sid is required");
        };
        let Some(name) = normalize_desktop_name(raw_name) else {
            return Response::error(request.id, ErrorCode::Invalid, "invalid desktop name");
        };
        match create_desktop_with_acl(&name, package_sid, logon_sid) {
            Ok(handle) => {
                if let Err(message) = modify_window_station_ace(package_sid, true) {
                    // SAFETY: handle was created above.
                    unsafe {
                        windows_sys::Win32::System::StationsAndDesktops::CloseDesktop(handle);
                    }
                    return Response::error(request.id, ErrorCode::PolicyFailed, message);
                }
                if let Some(mut previous) = self.desktops.remove(&name) {
                    if let Some(hotkey) = previous.hotkey_thread.take() {
                        hotkey.stop();
                    }
                    // SAFETY: previous handle was owned by this runtime.
                    unsafe {
                        windows_sys::Win32::System::StationsAndDesktops::CloseDesktop(
                            previous.handle,
                        );
                    }
                }
                self.desktops.insert(
                    name,
                    DesktopEntry {
                        handle,
                        package_sid: package_sid.to_string(),
                        profile_id: request
                            .params
                            .get("profile_id")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        profile_name: request
                            .params
                            .get("profile_name")
                            .and_then(Value::as_str)
                            .unwrap_or("Sandbox")
                            .to_string(),
                        hotkey_thread: None,
                    },
                );
                Response::ok(request.id, json!({"ok": true}))
            }
            Err(message) => Response::error(request.id, ErrorCode::PolicyFailed, message),
        }
    }

    fn switch_desktop(&mut self, request: &Request) -> Response {
        use windows_sys::Win32::System::StationsAndDesktops::{OpenDesktopW, SwitchDesktop};
        let Some(raw_name) = request.params.get("name").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "desktop name is required");
        };
        let Some(name) = normalize_desktop_name(raw_name) else {
            return Response::error(request.id, ErrorCode::Invalid, "invalid desktop name");
        };
        let (handle, temporary, profile_id) = if let Some(entry) = self.desktops.get(&name) {
            (entry.handle, false, entry.profile_id.clone())
        } else {
            let name_wide = crate::wide(&name);
            // SAFETY: name_wide is NUL-terminated; open with switch rights.
            (
                unsafe { OpenDesktopW(name_wide.as_ptr(), 0, 0, 0x0100) },
                true,
                None,
            )
        };
        if handle.is_null() {
            return Response::error(
                request.id,
                ErrorCode::SessionUnavailable,
                "sandbox desktop is unavailable",
            );
        }
        // SAFETY: handle is an open desktop handle.
        let ok = unsafe { SwitchDesktop(handle) };
        if temporary {
            // SAFETY: handle was opened above.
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
        self.start_hotkeys_for(&name);
        self.active_desktop = Some(name);
        if let Ok(mut active) = self.active_profile.lock() {
            *active = profile_id;
        }
        Response::ok(request.id, json!({"ok": true}))
    }

    fn start_hotkeys_for(&mut self, name: &str) {
        let Some(entry) = self.desktops.get(name) else {
            return;
        };
        if entry.hotkey_thread.is_some() {
            return;
        }
        let handle = entry.handle;
        let profile_name = entry.profile_name.clone();
        let thread = spawn_desktop_hotkey_thread(
            handle,
            Arc::clone(&self.writer),
            Arc::clone(&self.active_profile),
            name,
            &profile_name,
        );
        if let Some(entry) = self.desktops.get_mut(name) {
            entry.hotkey_thread = Some(thread);
        }
    }

    fn stop_all_hotkeys(&mut self) {
        for entry in self.desktops.values_mut() {
            if let Some(hotkey) = entry.hotkey_thread.take() {
                hotkey.stop();
            }
        }
    }

    fn destroy_desktop(&mut self, request: &Request) -> Response {
        let Some(raw_name) = request.params.get("name").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "desktop name is required");
        };
        let Some(name) = normalize_desktop_name(raw_name) else {
            return Response::error(request.id, ErrorCode::Invalid, "invalid desktop name");
        };
        if self.active_desktop.as_deref() == Some(name.as_str()) {
            if let Err(message) = switch_to_default_desktop() {
                return Response::error(request.id, ErrorCode::SessionUnavailable, message);
            }
            self.active_desktop = None;
            if let Ok(mut active) = self.active_profile.lock() {
                *active = None;
            }
        }
        let Some(mut entry) = self.desktops.remove(&name) else {
            return Response::ok(request.id, json!({"ok": true}));
        };
        if let Some(hotkey) = entry.hotkey_thread.take() {
            hotkey.stop();
        }
        // SAFETY: handle is owned by this runtime.
        unsafe {
            windows_sys::Win32::System::StationsAndDesktops::CloseDesktop(entry.handle);
        }
        let still_used = self
            .desktops
            .values()
            .any(|other| other.package_sid.eq_ignore_ascii_case(&entry.package_sid));
        if !still_used && let Err(message) = modify_window_station_ace(&entry.package_sid, false) {
            return Response::error(request.id, ErrorCode::PolicyFailed, message);
        }
        Response::ok(request.id, json!({"ok": true}))
    }

    fn idle_snapshot(&self, request: &Request) -> Response {
        let Some(raw_name) = request.params.get("desktop_name").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "desktop_name is required");
        };
        let Some(name) = normalize_desktop_name(raw_name) else {
            return Response::error(request.id, ErrorCode::Invalid, "invalid desktop name");
        };
        match last_input_tick() {
            Ok(last_input_ms) => {
                let active = self.active_desktop.as_deref() == Some(name.as_str());
                // SAFETY: GetTickCount has no preconditions and returns milliseconds since boot.
                let now_ms =
                    unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount() };
                Response::ok(
                    request.id,
                    json!({"active": active, "last_input_ms": last_input_ms, "now_ms": now_ms}),
                )
            }
            Err(message) => Response::error(request.id, ErrorCode::Internal, message),
        }
    }

    /// Stops all brokers and releases desktops when the session pipe closes.
    fn shutdown(&mut self) {
        for (_, mut broker) in self.brokers.drain() {
            broker.stop();
        }
        for (_, mut entry) in self.desktops.drain() {
            if let Some(hotkey) = entry.hotkey_thread.take() {
                hotkey.stop();
            }
            // SAFETY: handle is owned by this runtime.
            unsafe {
                windows_sys::Win32::System::StationsAndDesktops::CloseDesktop(entry.handle);
            }
        }
    }
}

#[cfg(windows)]
impl Drop for SessionRuntime {
    fn drop(&mut self) {
        self.shutdown();
    }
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

static HIVE_INIT_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn create_empty_hive_file(path: &Path) -> Result<(), RegistryError> {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_ALL_ACCESS, REG_OPTION_NON_VOLATILE, RegCloseKey,
        RegCreateKeyExW, RegDeleteKeyW, RegSaveKeyW,
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            RegistryError::internal(format!("cannot create registry directory: {error}"))
        })?;
    }
    let privilege = crate::privilege::enable(windows_sys::Win32::Security::SE_BACKUP_NAME)
        .map_err(|error| {
            RegistryError::internal(format!("cannot enable SeBackupPrivilege: {error}"))
        })?;
    let sequence = HIVE_INIT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let subkey = format!("Software\\HuskHiveInit-{}-{sequence}", std::process::id());
    let subkey_wide = crate::wide(&subkey);
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: subkey_wide is NUL-terminated UTF-16 and key is an out pointer.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey_wide.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_ALL_ACCESS,
            std::ptr::null(),
            &mut key,
            std::ptr::null_mut(),
        )
    };
    if status != 0 {
        return Err(RegistryError::internal(format!(
            "cannot create temporary hive seed key: status {status}"
        )));
    }
    let path_wide = crate::wide(&path.to_string_lossy());
    // SAFETY: key is open and path_wide is NUL-terminated; null security attributes.
    let save_status = unsafe { RegSaveKeyW(key, path_wide.as_ptr(), std::ptr::null()) };
    drop(privilege);
    // SAFETY: key was created above; delete temporary seed key and close handle.
    unsafe {
        RegCloseKey(key);
        RegDeleteKeyW(HKEY_CURRENT_USER, subkey_wide.as_ptr());
    }
    if save_status != 0 {
        let _ = fs::remove_file(path);
        return Err(RegistryError::internal(format!(
            "cannot initialize sandbox registry hive file: status {save_status}"
        )));
    }
    Ok(())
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
            if !hive.is_file() {
                create_empty_hive_file(hive)?;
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

/// Running registry broker owned by a session host; stop closes its hive handle.
pub struct BrokerHandle {
    pub pipe_name: String,
    stop_flag: Arc<AtomicBool>,
    accept_thread: Option<thread::JoinHandle<()>>,
    connections: Arc<Mutex<Vec<thread::JoinHandle<()>>>>,
}

impl BrokerHandle {
    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        // Wake a blocked ConnectNamedPipe with a dummy client connection.
        let _ = crate::service::connect_pipe(&self.pipe_name);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        if let Ok(mut connections) = self.connections.lock() {
            for handle in connections.drain(..) {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for BrokerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn broker_frame_ready(stream: &PipeStream, stop: &AtomicBool) -> bool {
    use windows_sys::Win32::System::Pipes::PeekNamedPipe;
    loop {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        let mut available: u32 = 0;
        // SAFETY: stream is an open pipe handle; only the available byte count is queried.
        let peek = unsafe {
            PeekNamedPipe(
                stream.handle(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut available,
                std::ptr::null_mut(),
            )
        };
        if peek == 0 {
            return false;
        }
        if available < 4 {
            thread::sleep(std::time::Duration::from_millis(10));
            continue;
        }
        let mut header = [0u8; 4];
        let mut copied: u32 = 0;
        // SAFETY: header is writable and only a prefix is copied without consuming it.
        let peek = unsafe {
            PeekNamedPipe(
                stream.handle(),
                header.as_mut_ptr() as *mut core::ffi::c_void,
                header.len() as u32,
                &mut copied,
                &mut available,
                std::ptr::null_mut(),
            )
        };
        if peek == 0 {
            return false;
        }
        if copied < 4 {
            thread::sleep(std::time::Duration::from_millis(10));
            continue;
        }
        let length = u32::from_le_bytes(header) as usize;
        if length > crate::ipc::MAX_FRAME_BYTES {
            return false;
        }
        if (available as usize) < 4 + length {
            thread::sleep(std::time::Duration::from_millis(10));
            continue;
        }
        return true;
    }
}

fn serve_broker_connection(
    mut stream: PipeStream,
    broker: Arc<Mutex<RegistryBroker>>,
    stop: Arc<AtomicBool>,
) {
    while broker_frame_ready(&stream, &stop) {
        match ipc::read_frame::<_, Request>(&mut stream) {
            Ok(Some(request)) => {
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
            _ => break,
        }
    }
}

/// Starts one broker and confirms its pipe is listening before returning.
pub fn start_broker(store: &Store, profile: &Profile) -> Result<BrokerHandle, RegistryError> {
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
    // Bind the first pipe instance synchronously so the broker is confirmed listening.
    let first_pipe = crate::service::create_pipe_with_sddl(&pipe_name, &sddl).map_err(|error| {
        RegistryError::internal(format!("cannot create registry broker pipe: {error}"))
    })?;
    let broker = Arc::new(Mutex::new(broker));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let connections: Arc<Mutex<Vec<thread::JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
    let accept_stop = Arc::clone(&stop_flag);
    let accept_connections = Arc::clone(&connections);
    let accept_broker = Arc::clone(&broker);
    let accept_pipe_name = pipe_name.clone();
    let accept_sddl = sddl.clone();
    let accept_thread = thread::spawn(move || {
        let mut next_pipe = Some(first_pipe);
        while let Some(pipe) = next_pipe.take() {
            if crate::service::accept_pipe(&pipe).is_err() {
                if accept_stop.load(Ordering::SeqCst) {
                    break;
                }
                next_pipe =
                    crate::service::create_pipe_with_sddl(&accept_pipe_name, &accept_sddl).ok();
                continue;
            }
            let broker = Arc::clone(&accept_broker);
            let stop = Arc::clone(&accept_stop);
            let handle = thread::spawn(move || serve_broker_connection(pipe, broker, stop));
            if let Ok(mut list) = accept_connections.lock() {
                list.push(handle);
            }
            if accept_stop.load(Ordering::SeqCst) {
                break;
            }
            next_pipe = crate::service::create_pipe_with_sddl(&accept_pipe_name, &accept_sddl).ok();
        }
    });
    Ok(BrokerHandle {
        pipe_name,
        stop_flag,
        accept_thread: Some(accept_thread),
        connections,
    })
}

#[cfg(windows)]
fn spawn_desktop_hotkey_thread(
    desktop: windows_sys::Win32::System::StationsAndDesktops::HDESK,
    writer: Arc<Mutex<PipeStream>>,
    active_profile: Arc<Mutex<Option<String>>>,
    desktop_name: &str,
    profile_name: &str,
) -> HotkeyThread {
    use windows_sys::Win32::System::StationsAndDesktops::SetThreadDesktop;
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        MOD_ALT, MOD_CONTROL, RegisterHotKey, UnregisterHotKey,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, GetMessageW, MSG, TranslateMessage, WM_HOTKEY,
    };
    const HOTKEY_LOCK: i32 = 1;
    const HOTKEY_HOME: i32 = 2;
    let desktop_label = desktop_name.to_string();
    let profile_label = profile_name.to_string();
    let desktop_raw = desktop as usize;
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let handle = thread::spawn(move || {
        // SAFETY: fresh thread with no message queue or user/gdi objects yet.
        let attached = unsafe { SetThreadDesktop(desktop_raw as _) } != 0;
        if !attached {
            let _ = ready_tx.send((0u32, 0i32, 0i32, std::io::Error::last_os_error()));
            return;
        }
        let bar = create_sandbox_bar_window(
            Arc::clone(&writer),
            Arc::clone(&active_profile),
            &profile_label,
        );
        let thread_id = unsafe { GetCurrentThreadId() };
        // SAFETY: thread is attached to the sandbox desktop.
        let lock_registered = unsafe {
            RegisterHotKey(
                std::ptr::null_mut(),
                HOTKEY_LOCK,
                MOD_CONTROL | MOD_ALT,
                0x4C,
            )
        };
        let home_registered = unsafe {
            RegisterHotKey(
                std::ptr::null_mut(),
                HOTKEY_HOME,
                MOD_CONTROL | MOD_ALT,
                0x24,
            )
        };
        let fullscreen_registered =
            unsafe { RegisterHotKey(std::ptr::null_mut(), HOTKEY_FULLSCREEN, 0, 0x7A) };
        let registration_error = std::io::Error::last_os_error();
        let _ = ready_tx.send((
            thread_id,
            lock_registered,
            home_registered,
            registration_error,
        ));
        if lock_registered == 0 && home_registered == 0 && bar.is_none() {
            return;
        }
        let mut msg: MSG = unsafe { std::mem::zeroed() };
        loop {
            // SAFETY: thread message loop in the attached desktop's queue.
            let result = unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) };
            if result <= 0 {
                break;
            }
            if msg.message == WM_HOTKEY {
                if msg.wParam as i32 == HOTKEY_FULLSCREEN {
                    if let Some(bar) = bar
                        && let Some(state) = get_bar_state(bar)
                    {
                        toggle_fullscreen(bar, state);
                    }
                    continue;
                }
                let method = if msg.wParam as i32 == HOTKEY_LOCK {
                    "hotkey_lock"
                } else {
                    "hotkey_home"
                };
                let Some(profile_id) = active_profile.lock().ok().and_then(|active| active.clone())
                else {
                    continue;
                };
                let request = Request::new(1_000_000, method, json!({"profile_id": profile_id}));
                if let Ok(mut writer) = writer.lock()
                    && crate::ipc::write_frame(&mut *writer, &request).is_err()
                {
                    break;
                }
            } else {
                // SAFETY: message came from GetMessageW for this thread's windows.
                unsafe {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        }
        if let Some(bar) = bar {
            // SAFETY: bar belongs to this thread and its user-data box is released in WM_NCDESTROY.
            unsafe {
                windows_sys::Win32::UI::WindowsAndMessaging::DestroyWindow(bar);
            }
        }
        // SAFETY: release registered hotkeys on thread exit.
        unsafe {
            if lock_registered != 0 {
                UnregisterHotKey(std::ptr::null_mut(), HOTKEY_LOCK);
            }
            if home_registered != 0 {
                UnregisterHotKey(std::ptr::null_mut(), HOTKEY_HOME);
            }
            if fullscreen_registered != 0 {
                UnregisterHotKey(std::ptr::null_mut(), HOTKEY_FULLSCREEN);
            }
        }
    });
    let (thread_id, lock_registered, home_registered, error) =
        ready_rx
            .recv()
            .unwrap_or((0, 0, 0, std::io::Error::from_raw_os_error(-1)));
    crate::debug_log(&format!(
        "session: desktop hotkeys desktop={desktop_label} tid={thread_id} lock={lock_registered} home={home_registered} err={error}"
    ));
    HotkeyThread {
        thread_id: if thread_id != 0 { thread_id } else { 0 },
        handle: Some(handle),
    }
}

#[cfg(windows)]
const SANDBOX_BAR_HEIGHT: i32 = 30;
#[cfg(windows)]
const SANDBOX_BAR_BUTTON_WIDTH: i32 = 30;
#[cfg(windows)]
const SANDBOX_BAR_BUTTON_GAP: i32 = 2;
#[cfg(windows)]
const HOTKEY_FULLSCREEN: i32 = 3;

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum BarWindowMode {
    Normal,
    Maximized,
    Fullscreen,
}

#[cfg(windows)]
struct SandboxBarState {
    writer: Arc<Mutex<PipeStream>>,
    active_profile: Arc<Mutex<Option<String>>>,
    profile_name: String,
    font: windows_sys::Win32::Graphics::Gdi::HFONT,
    app_hwnd: windows_sys::Win32::Foundation::HWND,
    mode: BarWindowMode,
    normal_rect: windows_sys::Win32::Foundation::RECT,
    pre_fullscreen_mode: BarWindowMode,
    pre_fullscreen_rect: windows_sys::Win32::Foundation::RECT,
    dragging: bool,
    drag_cursor: windows_sys::Win32::Foundation::POINT,
    drag_window: windows_sys::Win32::Foundation::POINT,
}

#[cfg(windows)]
fn bar_rgb(red: u8, green: u8, blue: u8) -> u32 {
    red as u32 | ((green as u32) << 8) | ((blue as u32) << 16)
}

#[cfg(windows)]
fn bar_button_rects(width: i32) -> [windows_sys::Win32::Foundation::RECT; 4] {
    use windows_sys::Win32::Foundation::RECT;
    let total = SANDBOX_BAR_BUTTON_WIDTH * 4 + SANDBOX_BAR_BUTTON_GAP * 3;
    let start = (width - 8 - total).max(0);
    let top = 4;
    let bottom = SANDBOX_BAR_HEIGHT - 4;
    let mut rects = [RECT {
        left: 0,
        top,
        right: 0,
        bottom,
    }; 4];
    for (index, rect) in rects.iter_mut().enumerate() {
        let left = start + index as i32 * (SANDBOX_BAR_BUTTON_WIDTH + SANDBOX_BAR_BUTTON_GAP);
        *rect = RECT {
            left,
            top,
            right: left + SANDBOX_BAR_BUTTON_WIDTH,
            bottom,
        };
    }
    rects
}

#[cfg(windows)]
fn bar_work_rect(screen_width: i32, screen_height: i32) -> windows_sys::Win32::Foundation::RECT {
    windows_sys::Win32::Foundation::RECT {
        left: 0,
        top: SANDBOX_BAR_HEIGHT,
        right: screen_width,
        bottom: screen_height,
    }
}

#[cfg(windows)]
fn centered_default_rect(
    work: windows_sys::Win32::Foundation::RECT,
) -> windows_sys::Win32::Foundation::RECT {
    use windows_sys::Win32::Foundation::RECT;
    let work_width = (work.right - work.left).max(320);
    let work_height = (work.bottom - work.top).max(240);
    let width = ((work_width as i64 * 88 / 100) as i32)
        .max(480)
        .min(work_width - 24);
    let height = ((work_height as i64 * 88 / 100) as i32)
        .max(320)
        .min(work_height - 24);
    let left = work.left + (work_width - width) / 2;
    let top = work.top + (work_height - height) / 2;
    RECT {
        left,
        top,
        right: left + width,
        bottom: top + height,
    }
}

#[cfg(windows)]
fn get_bar_state(
    hwnd: windows_sys::Win32::Foundation::HWND,
) -> Option<&'static mut SandboxBarState> {
    let pointer = unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::GetWindowLongPtrW(
            hwnd,
            windows_sys::Win32::UI::WindowsAndMessaging::GWLP_USERDATA,
        )
    } as *mut SandboxBarState;
    if pointer.is_null() {
        None
    } else {
        // SAFETY: pointer is owned by this window and cleared in WM_NCDESTROY.
        Some(unsafe { &mut *pointer })
    }
}

#[cfg(windows)]
fn send_bar_action(state: &SandboxBarState, method: &str) {
    let Some(profile_id) = state
        .active_profile
        .lock()
        .ok()
        .and_then(|active| active.clone())
    else {
        return;
    };
    crate::debug_log(&format!(
        "session: bar action {method} profile={profile_id}"
    ));
    let request = Request::new(1_000_000, method, json!({"profile_id": profile_id}));
    if let Ok(mut writer) = state.writer.lock() {
        let result = crate::ipc::write_frame(&mut *writer, &request);
        if let Err(error) = result {
            crate::debug_log(&format!("session: bar action write failed: {error}"));
        }
    } else {
        crate::debug_log("session: bar action writer lock unavailable");
    }
}

#[cfg(windows)]
fn apply_app_rect(
    app: windows_sys::Win32::Foundation::HWND,
    rect: windows_sys::Win32::Foundation::RECT,
    frame_changed: bool,
) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOZORDER, SetWindowPos,
    };
    let mut flags = SWP_NOZORDER | SWP_NOACTIVATE;
    if frame_changed {
        flags |= SWP_FRAMECHANGED;
    }
    // SAFETY: app is a checked live top-level window.
    unsafe {
        SetWindowPos(
            app,
            std::ptr::null_mut(),
            rect.left,
            rect.top,
            rect.right - rect.left,
            rect.bottom - rect.top,
            flags,
        );
    }
}

#[cfg(windows)]
struct AppWindowSearch {
    best: windows_sys::Win32::Foundation::HWND,
    area: i64,
}

#[cfg(windows)]
unsafe extern "system" fn find_app_window_proc(
    hwnd: windows_sys::Win32::Foundation::HWND,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> i32 {
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowThreadProcessId, IsWindowVisible};
    let search = unsafe { &mut *(lparam as *mut AppWindowSearch) };
    if unsafe { IsWindowVisible(hwnd) } == 0 {
        return 1;
    }
    let mut pid: u32 = 0;
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut pid);
    }
    if pid == unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() } {
        return 1;
    }
    let owner = unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::GetWindow(
            hwnd,
            windows_sys::Win32::UI::WindowsAndMessaging::GW_OWNER,
        )
    };
    if !owner.is_null() {
        return 1;
    }
    let mut rect: windows_sys::Win32::Foundation::RECT = unsafe { std::mem::zeroed() };
    if unsafe { windows_sys::Win32::UI::WindowsAndMessaging::GetWindowRect(hwnd, &mut rect) } == 0 {
        return 1;
    }
    let width = rect.right - rect.left;
    let height = rect.bottom - rect.top;
    if width < 200 || height < 150 {
        return 1;
    }
    let area = i64::from(width) * i64::from(height);
    if area > search.area {
        search.best = hwnd;
        search.area = area;
    }
    1
}

#[cfg(windows)]
fn find_sandbox_app_window() -> windows_sys::Win32::Foundation::HWND {
    use windows_sys::Win32::UI::WindowsAndMessaging::EnumWindows;
    let mut search = AppWindowSearch {
        best: std::ptr::null_mut(),
        area: 0,
    };
    // SAFETY: EnumWindows invokes the callback synchronously with valid lparam.
    unsafe {
        EnumWindows(
            Some(find_app_window_proc),
            &mut search as *mut AppWindowSearch as windows_sys::Win32::Foundation::LPARAM,
        );
    }
    search.best
}

#[cfg(windows)]
fn ensure_sandbox_app(state: &mut SandboxBarState) -> Option<windows_sys::Win32::Foundation::HWND> {
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GWL_STYLE, GetSystemMetrics, GetWindowLongPtrW, GetWindowRect, IsWindow, SM_CXSCREEN,
        SM_CYSCREEN, SetWindowLongPtrW, WS_THICKFRAME,
    };
    if !state.app_hwnd.is_null() && unsafe { IsWindow(state.app_hwnd) } == 0 {
        state.app_hwnd = std::ptr::null_mut();
        state.mode = BarWindowMode::Normal;
    }
    if state.app_hwnd.is_null() {
        state.app_hwnd = find_sandbox_app_window();
        if state.app_hwnd.is_null() {
            return None;
        }
        let app = state.app_hwnd;
        let style = unsafe { GetWindowLongPtrW(app, GWL_STYLE) };
        if (style as u32 & WS_THICKFRAME) == 0 {
            // SAFETY: app is a live top-level window on this desktop.
            unsafe {
                SetWindowLongPtrW(app, GWL_STYLE, style | WS_THICKFRAME as isize);
            }
            apply_app_rect(
                app,
                unsafe {
                    let mut rect = std::mem::zeroed();
                    GetWindowRect(app, &mut rect);
                    rect
                },
                true,
            );
        }
        let screen_width = unsafe { GetSystemMetrics(SM_CXSCREEN) };
        let screen_height = unsafe { GetSystemMetrics(SM_CYSCREEN) };
        let work = bar_work_rect(screen_width, screen_height);
        let mut rect: RECT = unsafe {
            let mut rect = std::mem::zeroed();
            GetWindowRect(app, &mut rect);
            rect
        };
        let width = rect.right - rect.left;
        let height = rect.bottom - rect.top;
        let covers_screen = (width >= screen_width - 8 && height >= screen_height - 8)
            || (rect.top < SANDBOX_BAR_HEIGHT && height >= screen_height - SANDBOX_BAR_HEIGHT - 8);
        if covers_screen {
            let target = centered_default_rect(work);
            apply_app_rect(app, target, false);
            state.normal_rect = target;
        } else {
            if rect.top < SANDBOX_BAR_HEIGHT {
                let delta = SANDBOX_BAR_HEIGHT - rect.top;
                rect.top += delta;
                rect.bottom += delta;
            }
            if rect.left < 0 {
                let delta = -rect.left;
                rect.left = 0;
                rect.right += delta;
            }
            state.normal_rect = rect;
            apply_app_rect(app, rect, false);
        }
        state.mode = BarWindowMode::Normal;
    }
    Some(state.app_hwnd)
}

#[cfg(windows)]
fn toggle_maximize(bar_hwnd: windows_sys::Win32::Foundation::HWND, state: &mut SandboxBarState) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, IsWindowVisible, SM_CXSCREEN, SM_CYSCREEN,
    };
    let Some(app) = ensure_sandbox_app(state) else {
        return;
    };
    let screen_width = unsafe { GetSystemMetrics(SM_CXSCREEN) };
    let screen_height = unsafe { GetSystemMetrics(SM_CYSCREEN) };
    let work = bar_work_rect(screen_width, screen_height);
    match state.mode {
        BarWindowMode::Normal => {
            let rect: windows_sys::Win32::Foundation::RECT = unsafe {
                let mut rect = std::mem::zeroed();
                windows_sys::Win32::UI::WindowsAndMessaging::GetWindowRect(app, &mut rect);
                rect
            };
            if rect.right - rect.left >= 200 && rect.bottom - rect.top >= 150 {
                state.normal_rect = rect;
            }
            apply_app_rect(app, work, false);
            state.mode = BarWindowMode::Maximized;
        }
        BarWindowMode::Maximized => {
            apply_app_rect(app, state.normal_rect, false);
            state.mode = BarWindowMode::Normal;
        }
        BarWindowMode::Fullscreen => {
            state.mode = BarWindowMode::Maximized;
            apply_app_rect(app, work, false);
            if unsafe { IsWindowVisible(bar_hwnd) } == 0 {
                // SAFETY: bar window is owned by this thread.
                unsafe {
                    windows_sys::Win32::UI::WindowsAndMessaging::ShowWindow(
                        bar_hwnd,
                        windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNOACTIVATE,
                    );
                }
            }
        }
    }
    unsafe {
        windows_sys::Win32::Graphics::Gdi::InvalidateRect(bar_hwnd, std::ptr::null(), 1);
    }
}

#[cfg(windows)]
fn toggle_fullscreen(bar_hwnd: windows_sys::Win32::Foundation::HWND, state: &mut SandboxBarState) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, HWND_TOPMOST, SM_CXSCREEN, SM_CYSCREEN, SW_HIDE, SW_SHOWNOACTIVATE,
        SWP_NOACTIVATE, SWP_SHOWWINDOW, SetWindowPos, ShowWindow,
    };
    let Some(app) = ensure_sandbox_app(state) else {
        return;
    };
    let screen_width = unsafe { GetSystemMetrics(SM_CXSCREEN) };
    let screen_height = unsafe { GetSystemMetrics(SM_CYSCREEN) };
    let work = bar_work_rect(screen_width, screen_height);
    match state.mode {
        BarWindowMode::Fullscreen => {
            let restored_mode = state.pre_fullscreen_mode;
            let restored_rect = match restored_mode {
                BarWindowMode::Maximized => work,
                _ => state.pre_fullscreen_rect,
            };
            apply_app_rect(app, restored_rect, false);
            state.mode = restored_mode;
            // SAFETY: bar belongs to this thread.
            unsafe {
                ShowWindow(bar_hwnd, SW_SHOWNOACTIVATE);
                SetWindowPos(
                    bar_hwnd,
                    HWND_TOPMOST,
                    0,
                    0,
                    screen_width,
                    SANDBOX_BAR_HEIGHT,
                    SWP_NOACTIVATE | SWP_SHOWWINDOW,
                );
            }
        }
        mode => {
            state.pre_fullscreen_mode = mode;
            state.pre_fullscreen_rect = if mode == BarWindowMode::Maximized {
                state.normal_rect
            } else {
                let rect: windows_sys::Win32::Foundation::RECT = unsafe {
                    let mut rect = std::mem::zeroed();
                    windows_sys::Win32::UI::WindowsAndMessaging::GetWindowRect(app, &mut rect);
                    rect
                };
                rect
            };
            apply_app_rect(
                app,
                windows_sys::Win32::Foundation::RECT {
                    left: 0,
                    top: 0,
                    right: screen_width,
                    bottom: screen_height,
                },
                false,
            );
            state.mode = BarWindowMode::Fullscreen;
            // SAFETY: bar belongs to this thread.
            unsafe {
                ShowWindow(bar_hwnd, SW_HIDE);
            }
        }
    }
    unsafe {
        windows_sys::Win32::Graphics::Gdi::InvalidateRect(bar_hwnd, std::ptr::null(), 1);
    }
}

#[cfg(windows)]
fn bar_timer(hwnd: windows_sys::Win32::Foundation::HWND) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, HWND_TOPMOST, IsWindowVisible, SM_CXSCREEN, SWP_NOACTIVATE, SWP_NOMOVE,
        SWP_NOSIZE, SetWindowPos,
    };
    let Some(state) = get_bar_state(hwnd) else {
        return;
    };
    if state.mode == BarWindowMode::Fullscreen {
        let alive = !state.app_hwnd.is_null()
            && unsafe { windows_sys::Win32::UI::WindowsAndMessaging::IsWindow(state.app_hwnd) }
                != 0;
        if !alive {
            state.mode = state.pre_fullscreen_mode;
            state.app_hwnd = std::ptr::null_mut();
            unsafe {
                windows_sys::Win32::UI::WindowsAndMessaging::ShowWindow(
                    hwnd,
                    windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNOACTIVATE,
                );
            }
        }
        return;
    }
    if let Some(app) = ensure_sandbox_app(state)
        && state.mode == BarWindowMode::Normal
        && !state.dragging
    {
        let mut rect: windows_sys::Win32::Foundation::RECT = unsafe {
            let mut rect = std::mem::zeroed();
            windows_sys::Win32::UI::WindowsAndMessaging::GetWindowRect(app, &mut rect);
            rect
        };
        if rect.top < SANDBOX_BAR_HEIGHT {
            let delta = SANDBOX_BAR_HEIGHT - rect.top;
            rect.top += delta;
            rect.bottom += delta;
            apply_app_rect(app, rect, false);
        }
        if rect.right - rect.left >= 200 && rect.bottom - rect.top >= 150 {
            state.normal_rect = rect;
        }
    }
    if unsafe { IsWindowVisible(hwnd) } != 0 {
        let width = unsafe { GetSystemMetrics(SM_CXSCREEN) };
        // SAFETY: hwnd is a live topmost popup owned by this thread.
        unsafe {
            SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                0,
                0,
                width,
                SANDBOX_BAR_HEIGHT,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
            );
        }
    }
}

#[cfg(windows)]
unsafe fn paint_bar_button(
    hdc: windows_sys::Win32::Graphics::Gdi::HDC,
    rect: &windows_sys::Win32::Foundation::RECT,
    fill: u32,
) {
    use windows_sys::Win32::Graphics::Gdi::{CreateSolidBrush, DeleteObject, FillRect};
    // SAFETY: hdc and rect are valid for the duration of the paint.
    unsafe {
        let brush = CreateSolidBrush(fill);
        FillRect(hdc, rect, brush);
        DeleteObject(brush as _);
    }
}

#[cfg(windows)]
unsafe fn draw_window_glyph(
    hdc: windows_sys::Win32::Graphics::Gdi::HDC,
    rect: &windows_sys::Win32::Foundation::RECT,
    id: u32,
    mode: BarWindowMode,
) {
    use windows_sys::Win32::Graphics::Gdi::{
        CreatePen, DeleteObject, GetStockObject, LineTo, MoveToEx, NULL_BRUSH, PS_SOLID, Rectangle,
        SelectObject,
    };
    let cx = (rect.left + rect.right) / 2;
    let cy = (rect.top + rect.bottom) / 2;
    let color = if id == 4 {
        bar_rgb(185, 28, 28)
    } else {
        bar_rgb(55, 65, 81)
    };
    // SAFETY: GDI pen/brush selection is restored before objects are deleted.
    unsafe {
        let pen = CreatePen(PS_SOLID, 1, color);
        let old_pen = SelectObject(hdc, pen as _);
        let old_brush = SelectObject(hdc, GetStockObject(NULL_BRUSH) as _);
        match id {
            1 => {
                MoveToEx(hdc, cx - 4, cy + 3, std::ptr::null_mut());
                LineTo(hdc, cx + 4, cy + 3);
            }
            2 => {
                if mode == BarWindowMode::Maximized {
                    Rectangle(hdc, cx - 5, cy - 3, cx + 2, cy + 4);
                    Rectangle(hdc, cx - 2, cy - 5, cx + 5, cy + 2);
                } else {
                    Rectangle(hdc, cx - 4, cy - 4, cx + 4, cy + 4);
                }
            }
            3 => {
                let r = 5;
                let arm = 3;
                // Four corner brackets for fullscreen.
                for (sx, sy) in [(-1, -1), (1, -1), (-1, 1), (1, 1)] {
                    let x = cx + sx * r;
                    let y = cy + sy * r;
                    let x2 = x - sx * arm;
                    let y2 = y - sy * arm;
                    MoveToEx(hdc, x2, y, std::ptr::null_mut());
                    LineTo(hdc, x, y);
                    LineTo(hdc, x, y2);
                }
            }
            4 => {
                MoveToEx(hdc, cx - 4, cy - 4, std::ptr::null_mut());
                LineTo(hdc, cx + 4, cy + 4);
                MoveToEx(hdc, cx + 4, cy - 4, std::ptr::null_mut());
                LineTo(hdc, cx - 4, cy + 4);
            }
            _ => {}
        }
        SelectObject(hdc, old_brush);
        SelectObject(hdc, old_pen);
        DeleteObject(pen as _);
    }
}

#[cfg(windows)]
unsafe extern "system" fn sandbox_bar_wndproc(
    hwnd: windows_sys::Win32::Foundation::HWND,
    msg: u32,
    wparam: windows_sys::Win32::Foundation::WPARAM,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::LRESULT {
    use windows_sys::Win32::Foundation::{POINT, RECT};
    use windows_sys::Win32::Graphics::Gdi::{
        BeginPaint, CreateSolidBrush, DEFAULT_GUI_FONT, DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX,
        DT_SINGLELINE, DT_VCENTER, DeleteObject, DrawTextW, EndPaint, FillRect, GetStockObject,
        PAINTSTRUCT, SelectObject, SetBkMode, SetTextColor, TRANSPARENT,
    };
    use windows_sys::Win32::UI::Controls::{DRAWITEMSTRUCT, ODS_SELECTED};
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{ReleaseCapture, SetCapture};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DefWindowProcW, GWLP_USERDATA, GetClientRect, GetCursorPos, GetSystemMetrics,
        GetWindowLongPtrW, GetWindowRect, SM_CXSCREEN, SM_CYSCREEN, SWP_NOACTIVATE,
        SWP_NOSIZE as SWP_KEEP_SIZE, SWP_NOZORDER, SetWindowLongPtrW, SetWindowPos,
        WM_CAPTURECHANGED, WM_COMMAND, WM_DRAWITEM, WM_ERASEBKGND, WM_LBUTTONDBLCLK,
        WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_NCDESTROY, WM_PAINT, WM_TIMER,
    };
    match msg {
        WM_COMMAND => {
            let id = (wparam & 0xFFFF) as i32;
            if let Some(state) = get_bar_state(hwnd) {
                match id {
                    1 => send_bar_action(state, "minimize"),
                    2 => toggle_maximize(hwnd, state),
                    3 => toggle_fullscreen(hwnd, state),
                    4 => send_bar_action(state, "bar_terminate"),
                    _ => {}
                }
            }
            0
        }
        WM_DRAWITEM => {
            let item = lparam as *const DRAWITEMSTRUCT;
            if !item.is_null() {
                // SAFETY: lparam is a DRAWITEMSTRUCT for a child owner-draw button.
                let item = unsafe { &*item };
                if !(1..=4).contains(&item.CtlID) {
                    return 0;
                }
                let state = get_bar_state(hwnd);
                let mode = state
                    .map(|state| state.mode)
                    .unwrap_or(BarWindowMode::Normal);
                let selected = item.itemState & ODS_SELECTED != 0;
                let fill = if selected {
                    if item.CtlID == 4 {
                        bar_rgb(254, 226, 226)
                    } else {
                        bar_rgb(229, 231, 235)
                    }
                } else {
                    bar_rgb(246, 247, 249)
                };
                // SAFETY: hDC/rcItem come from the system DRAWITEMSTRUCT.
                unsafe {
                    paint_bar_button(item.hDC, &item.rcItem, fill);
                    draw_window_glyph(item.hDC, &item.rcItem, item.CtlID, mode);
                }
                return 1;
            }
            0
        }
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            let mut paint: PAINTSTRUCT = unsafe { std::mem::zeroed() };
            // SAFETY: BeginPaint is valid for the live window.
            let hdc = unsafe { BeginPaint(hwnd, &mut paint) };
            let mut client: RECT = unsafe { std::mem::zeroed() };
            // SAFETY: hwnd is live; client is an out pointer.
            unsafe {
                GetClientRect(hwnd, &mut client);
            }
            let background = bar_rgb(246, 247, 249);
            let border = bar_rgb(208, 213, 221);
            let text = bar_rgb(55, 65, 81);
            // SAFETY: GDI objects are created and released around the paint.
            unsafe {
                let brush = CreateSolidBrush(background);
                FillRect(hdc, &client, brush);
                DeleteObject(brush as _);
                let bottom = RECT {
                    left: 0,
                    top: client.bottom - 1,
                    right: client.right,
                    bottom: client.bottom,
                };
                let border_brush = CreateSolidBrush(border);
                FillRect(hdc, &bottom, border_brush);
                DeleteObject(border_brush as _);
                let old_font = if let Some(state) = get_bar_state(hwnd)
                    && !state.font.is_null()
                {
                    SelectObject(hdc, state.font as _)
                } else {
                    SelectObject(hdc, GetStockObject(DEFAULT_GUI_FONT))
                };
                SetBkMode(hdc, TRANSPARENT as i32);
                SetTextColor(hdc, text);
                let rects = bar_button_rects(client.right);
                let label = {
                    if let Some(state) = get_bar_state(hwnd) {
                        format!("Husk Sandbox  —  {}", state.profile_name)
                    } else {
                        String::from("Husk Sandbox")
                    }
                };
                let label_wide = crate::wide(&label);
                let mut label_rect = RECT {
                    left: 10,
                    top: 0,
                    right: (rects[0].left - 10).max(20),
                    bottom: client.bottom - 1,
                };
                DrawTextW(
                    hdc,
                    label_wide.as_ptr(),
                    -1,
                    &mut label_rect,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
                );
                SelectObject(hdc, old_font);
                EndPaint(hwnd, &paint);
            }
            0
        }
        WM_LBUTTONDOWN => {
            if let Some(state) = get_bar_state(hwnd)
                && state.mode == BarWindowMode::Normal
                && !state.app_hwnd.is_null()
                && !state.dragging
            {
                let mut rect: RECT = unsafe { std::mem::zeroed() };
                let mut cursor: POINT = unsafe { std::mem::zeroed() };
                // SAFETY: app_hwnd is a live window; both are out pointers.
                unsafe {
                    GetWindowRect(state.app_hwnd, &mut rect);
                    GetCursorPos(&mut cursor);
                    SetCapture(hwnd);
                }
                state.dragging = true;
                state.drag_cursor = cursor;
                state.drag_window = POINT {
                    x: rect.left,
                    y: rect.top,
                };
            }
            0
        }
        WM_MOUSEMOVE => {
            if let Some(state) = get_bar_state(hwnd)
                && state.dragging
                && !state.app_hwnd.is_null()
                && state.mode == BarWindowMode::Normal
            {
                let mut cursor: POINT = unsafe { std::mem::zeroed() };
                // SAFETY: cursor is an out pointer.
                unsafe {
                    GetCursorPos(&mut cursor);
                }
                let screen_width = unsafe { GetSystemMetrics(SM_CXSCREEN) };
                let screen_height = unsafe { GetSystemMetrics(SM_CYSCREEN) };
                let app = state.app_hwnd;
                let mut rect: RECT = unsafe { std::mem::zeroed() };
                // SAFETY: app is a live window.
                unsafe {
                    GetWindowRect(app, &mut rect);
                }
                let width = rect.right - rect.left;
                let height = rect.bottom - rect.top;
                let mut left = state.drag_window.x + (cursor.x - state.drag_cursor.x);
                let mut top = state.drag_window.y + (cursor.y - state.drag_cursor.y);
                left = left.clamp(-(width - 80), screen_width - 80);
                top = top.clamp(SANDBOX_BAR_HEIGHT, screen_height - 60);
                state.normal_rect = RECT {
                    left,
                    top,
                    right: left + width,
                    bottom: top + height,
                };
                // SAFETY: app is live and we are only moving it.
                unsafe {
                    SetWindowPos(
                        app,
                        std::ptr::null_mut(),
                        left,
                        top,
                        0,
                        0,
                        SWP_KEEP_SIZE | SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
            }
            0
        }
        WM_LBUTTONUP | WM_CAPTURECHANGED => {
            if let Some(state) = get_bar_state(hwnd)
                && state.dragging
            {
                state.dragging = false;
                if msg == WM_LBUTTONUP {
                    // SAFETY: capture was set on this window.
                    unsafe {
                        ReleaseCapture();
                    }
                }
            }
            0
        }
        WM_LBUTTONDBLCLK => {
            if let Some(state) = get_bar_state(hwnd) {
                toggle_maximize(hwnd, state);
            }
            0
        }
        WM_TIMER => {
            bar_timer(hwnd);
            0
        }
        WM_NCDESTROY => {
            let pointer = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut SandboxBarState;
            if !pointer.is_null() {
                // SAFETY: pointer was set with Box::into_raw and is released exactly once.
                unsafe {
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    let state = Box::from_raw(pointer);
                    if !state.font.is_null() {
                        windows_sys::Win32::Graphics::Gdi::DeleteObject(state.font as _);
                    }
                }
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

#[cfg(windows)]
fn create_sandbox_bar_window(
    writer: Arc<Mutex<PipeStream>>,
    active_profile: Arc<Mutex<Option<String>>>,
    profile_name: &str,
) -> Option<windows_sys::Win32::Foundation::HWND> {
    use std::sync::OnceLock;
    use windows_sys::Win32::Graphics::Gdi::{
        CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, CreateFontW, DEFAULT_CHARSET, DEFAULT_PITCH,
        FF_SWISS, FW_NORMAL, OUT_DEFAULT_PRECIS,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        BS_OWNERDRAW, CS_DBLCLKS, CreateWindowExW, GWLP_USERDATA, GetSystemMetrics, HWND_TOPMOST,
        IDC_ARROW, LoadCursorW, RegisterClassW, SM_CXSCREEN, SW_SHOWNOACTIVATE, SWP_NOACTIVATE,
        SWP_SHOWWINDOW, SetTimer, SetWindowLongPtrW, SetWindowPos, WNDCLASSW, WS_CHILD,
        WS_CLIPCHILDREN, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP, WS_TABSTOP, WS_VISIBLE,
    };
    static CLASS_REGISTERED: OnceLock<bool> = OnceLock::new();
    let registered = *CLASS_REGISTERED.get_or_init(|| {
        let class_name = crate::wide("HuskSandboxBar");
        let mut window_class: WNDCLASSW = unsafe { std::mem::zeroed() };
        window_class.style = CS_DBLCLKS;
        window_class.lpfnWndProc = Some(sandbox_bar_wndproc);
        window_class.hInstance = unsafe { GetModuleHandleW(std::ptr::null()) };
        window_class.hCursor = unsafe { LoadCursorW(std::ptr::null_mut(), IDC_ARROW) };
        window_class.lpszClassName = class_name.as_ptr();
        // SAFETY: class_name is valid during the call and the wndproc is valid.
        unsafe { RegisterClassW(&window_class) != 0 }
    });
    if !registered {
        return None;
    }
    let screen_width = unsafe { GetSystemMetrics(SM_CXSCREEN) };
    let title = crate::wide(&format!("Husk Sandbox — {profile_name}"));
    let class_wide = crate::wide("HuskSandboxBar");
    let module = unsafe { GetModuleHandleW(std::ptr::null()) };
    // SAFETY: class is registered and strings/module handles remain valid during creation.
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            class_wide.as_ptr(),
            title.as_ptr(),
            WS_POPUP | WS_CLIPCHILDREN,
            0,
            0,
            screen_width,
            SANDBOX_BAR_HEIGHT,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            module,
            std::ptr::null(),
        )
    };
    if hwnd.is_null() {
        return None;
    }
    let font = unsafe {
        CreateFontW(
            -13,
            0,
            0,
            0,
            FW_NORMAL as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET as u32,
            OUT_DEFAULT_PRECIS as u32,
            CLIP_DEFAULT_PRECIS as u32,
            CLEARTYPE_QUALITY as u32,
            (DEFAULT_PITCH | FF_SWISS) as u32,
            crate::wide("Segoe UI").as_ptr(),
        )
    };
    let state = Box::new(SandboxBarState {
        writer,
        active_profile,
        profile_name: profile_name.to_string(),
        font,
        app_hwnd: std::ptr::null_mut(),
        mode: BarWindowMode::Normal,
        normal_rect: unsafe { std::mem::zeroed() },
        pre_fullscreen_mode: BarWindowMode::Normal,
        pre_fullscreen_rect: unsafe { std::mem::zeroed() },
        dragging: false,
        drag_cursor: unsafe { std::mem::zeroed() },
        drag_window: unsafe { std::mem::zeroed() },
    });
    let rects = bar_button_rects(screen_width);
    let button_class = crate::wide("BUTTON");
    // SAFETY: parent is live and these child buttons are created on the same thread.
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, Box::into_raw(state) as isize);
        for (index, rect) in rects.iter().enumerate() {
            CreateWindowExW(
                0,
                button_class.as_ptr(),
                crate::wide("").as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                rect.left,
                rect.top,
                rect.right - rect.left,
                rect.bottom - rect.top,
                hwnd,
                std::ptr::without_provenance_mut(index + 1),
                module,
                std::ptr::null(),
            );
        }
        SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            0,
            0,
            screen_width,
            SANDBOX_BAR_HEIGHT,
            SWP_NOACTIVATE | SWP_SHOWWINDOW,
        );
        SetTimer(hwnd, 1, 250, None);
    }
    let _ = SW_SHOWNOACTIVATE;
    Some(hwnd)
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
