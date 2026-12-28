use serde_json::{Value, json};

use crate::ipc::{ErrorCode, Request, Response};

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
        loop {
            let request: Option<Request> = crate::ipc::read_frame(&mut stream)
                .map_err(|error| format!("session pipe read failed: {error}"))?;
            match request {
                Some(request) => {
                    let response = handle_session_request(&request);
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
