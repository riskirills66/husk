use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::applock;
use crate::audit::rfc3339_utc;
use crate::audit::{AuditEvent, AuditEventKind, AuditLog};
use crate::auth::{self, AuthError, RateLimiter};
use crate::config::{ConfigError, Store};
use crate::ipc::{self, ErrorCode, Request, Response};
use crate::launcher::{self, LaunchContext, LaunchedProcess};
use crate::model::{Config, IdentityMode, Instance, InstanceState, Profile, RemovedProfile};
use crate::sandbox::{self, CleanupMode, CleanupStep};
use crate::session;

pub const UI_PIPE_NAME: &str = r"\\.\pipe\husk-ui";
pub const SERVICE_NAME: &str = "huskd";
pub const SERVICE_DISPLAY_NAME: &str = "Husk Sandbox Launcher";
pub const GRANT_TTL_MS: u64 = 5 * 60 * 1000;
pub const API_SESSION_IDLE_MS: u64 = 5 * 60 * 1000;
pub const API_SESSION_MAX_MS: u64 = 6 * 60 * 60 * 1000;

/// Error codes returned through the IPC envelope.
#[derive(Debug, Clone)]
pub struct ServiceError {
    pub code: ErrorCode,
    pub message: String,
}

impl ServiceError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, message)
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Invalid, message)
    }

    pub fn auth_required(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::AuthRequired, message)
    }
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for ServiceError {}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// Identity facts gathered from the connecting process token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    pub user_sid: String,
    pub account: String,
    pub domain: String,
    pub is_admin: bool,
    pub is_elevated: bool,
    pub is_appcontainer: bool,
    pub image_path: String,
    pub session_id: u32,
}

/// Installed UI image path: `husk.exe` beside the running service binary.
pub fn installed_ui_path() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|executable| {
            executable
                .parent()
                .map(|directory| directory.join("husk.exe"))
        })
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// A ClientIdentity passes the management pipe only when it is the installed Husk UI running as
/// the designated owner, or as a local Administrator explicitly listed in allowed_windows_users.
pub fn authorize_client(
    owner_sid: &str,
    allowed_windows_users: &[String],
    client: &ClientIdentity,
) -> Result<(), ServiceError> {
    authorize_client_against(
        owner_sid,
        allowed_windows_users,
        client,
        &installed_ui_path(),
    )
}

pub fn authorize_client_against(
    owner_sid: &str,
    allowed_windows_users: &[String],
    client: &ClientIdentity,
    installed_ui_path: &str,
) -> Result<(), ServiceError> {
    if client.is_appcontainer {
        return Err(ServiceError::new(
            ErrorCode::PolicyFailed,
            "AppContainer clients cannot use the management pipe",
        ));
    }
    if !is_installed_ui_image(&client.image_path, installed_ui_path) {
        return Err(ServiceError::new(
            ErrorCode::PolicyFailed,
            "client image is not the installed husk UI",
        ));
    }
    if owner_sid.trim().is_empty() || client.user_sid == owner_sid {
        if owner_sid.trim().is_empty() {
            return Err(ServiceError::auth_required(
                "client is not the designated owner",
            ));
        }
        return Ok(());
    }
    let user = auth::WindowsUser {
        account: client.account.clone(),
        domain: client.domain.clone(),
        is_admin: client.is_admin,
    };
    if client.is_admin
        && (allowed_windows_users.is_empty()
            || allowed_windows_users
                .iter()
                .any(|entry| auth::allowed_user_matches(entry, &user)))
    {
        Ok(())
    } else {
        Err(ServiceError::auth_required(
            "client is not an allowed Windows administrator",
        ))
    }
}

fn is_installed_ui_image(image_path: &str, installed_ui_path: &str) -> bool {
    let client = image_path.trim();
    let installed = installed_ui_path.trim();
    if client.is_empty() || installed.is_empty() {
        return false;
    }
    if !std::path::Path::new(client).is_absolute() || !std::path::Path::new(installed).is_absolute()
    {
        return false;
    }
    match (
        std::fs::canonicalize(client),
        std::fs::canonicalize(installed),
    ) {
        (Ok(client_path), Ok(installed_path)) => client_path
            .to_string_lossy()
            .eq_ignore_ascii_case(&installed_path.to_string_lossy()),
        _ => false,
    }
}

/// Validates a string SID before it is interpolated into SDDL.
pub fn validate_sid(sid: &str) -> Result<(), ServiceError> {
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return Err(ServiceError::invalid("owner SID is not valid"));
    };
    if rest.is_empty()
        || sid.len() > 184
        || !rest
            .chars()
            .all(|character| character.is_ascii_digit() || character == '-')
    {
        return Err(ServiceError::invalid("owner SID is not valid"));
    }
    Ok(())
}

/// Pipe DACL: deny AppContainer SIDs first, then allow SYSTEM, Administrators, the owner, and
/// explicitly allowed administrator SIDs. Non-elevated allowed admins need their own SID ACE
/// because a filtered UAC token carries Administrators as deny-only.
pub fn pipe_sddl(owner_sid: &str, extra_sids: &[String]) -> Result<String, ServiceError> {
    validate_sid(owner_sid)?;
    let mut sddl = format!(
        "D:PAI(D;;GA;;;S-1-15-2-1)(D;;GA;;;S-1-15-2-2)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)(A;;GA;;;{owner_sid})"
    );
    for sid in extra_sids {
        if sid.eq_ignore_ascii_case(owner_sid) {
            continue;
        }
        validate_sid(sid)?;
        sddl.push_str(&format!("(A;;GA;;;{sid})"));
    }
    Ok(sddl)
}

/// Connection-bound management grant table; grants last five minutes and end on disconnect.
#[derive(Debug, Default, Clone)]
pub struct GrantTable {
    grants: HashMap<u64, u64>,
}

impl GrantTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn grant(&mut self, connection_id: u64, now_ms: u64) -> u64 {
        let expires_at = now_ms.saturating_add(GRANT_TTL_MS);
        self.grants.insert(connection_id, expires_at);
        expires_at
    }

    pub fn check(&mut self, connection_id: u64, now_ms: u64) -> Result<(), ServiceError> {
        match self.grants.get(&connection_id).copied() {
            Some(expires_at) if now_ms < expires_at => Ok(()),
            Some(_) => {
                self.grants.remove(&connection_id);
                Err(ServiceError::auth_required(
                    "sandbox administrator authentication has expired",
                ))
            }
            None => Err(ServiceError::auth_required(
                "sandbox administrator authentication is required",
            )),
        }
    }

    pub fn revoke(&mut self, connection_id: u64) {
        self.grants.remove(&connection_id);
    }

    pub fn revoke_all(&mut self) {
        self.grants.clear();
    }

    pub fn len(&self) -> usize {
        self.grants.len()
    }

    pub fn is_empty(&self) -> bool {
        self.grants.is_empty()
    }
}

#[cfg(windows)]
#[derive(Debug)]
pub struct PipeStream {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
unsafe impl Send for PipeStream {}

#[cfg(windows)]
impl PipeStream {
    fn from_handle(handle: windows_sys::Win32::Foundation::HANDLE) -> Self {
        Self { handle }
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle};
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        let mut duplicate = std::ptr::null_mut();
        // SAFETY: current process pseudo handle and pipe handle are valid.
        let ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                self.handle,
                GetCurrentProcess(),
                &mut duplicate,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { handle: duplicate })
    }

    pub fn handle(&self) -> windows_sys::Win32::Foundation::HANDLE {
        self.handle
    }
}

#[cfg(windows)]
impl Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use windows_sys::Win32::Foundation::{CloseHandle, ERROR_BROKEN_PIPE, ERROR_IO_PENDING};
        use windows_sys::Win32::Storage::FileSystem::ReadFile;
        use windows_sys::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};
        use windows_sys::Win32::System::Threading::CreateEventW;

        // SAFETY: null security/name selects an unnamed manual-reset event.
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = event;
        let mut read: u32 = 0;
        // SAFETY: pipe handle is overlapped; buf/overlapped/read are valid for the call.
        let mut ok = unsafe {
            ReadFile(
                self.handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut read,
                &mut overlapped,
            )
        };
        let result = if ok != 0 {
            Ok(read as usize)
        } else {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_IO_PENDING as i32) {
                // SAFETY: overlapped is registered with the pending ReadFile above.
                ok = unsafe { GetOverlappedResult(self.handle, &overlapped, &mut read, 1) };
                if ok != 0 {
                    Ok(read as usize)
                } else {
                    let status = io::Error::last_os_error();
                    if status.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
                        Ok(0)
                    } else {
                        Err(status)
                    }
                }
            } else if error.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
                Ok(0)
            } else {
                Err(error)
            }
        };
        // SAFETY: event was created above and the I/O has completed.
        unsafe {
            CloseHandle(event);
        }
        result
    }
}

#[cfg(windows)]
impl Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        use windows_sys::Win32::Foundation::{CloseHandle, ERROR_IO_PENDING};
        use windows_sys::Win32::Storage::FileSystem::WriteFile;
        use windows_sys::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};
        use windows_sys::Win32::System::Threading::CreateEventW;

        // SAFETY: null security/name selects an unnamed manual-reset event.
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = event;
        let mut written: u32 = 0;
        // SAFETY: pipe handle is overlapped; buf/overlapped/written are valid for the call.
        let ok = unsafe {
            WriteFile(
                self.handle,
                buf.as_ptr(),
                buf.len() as u32,
                &mut written,
                &mut overlapped,
            )
        };
        let result = if ok != 0 {
            Ok(written as usize)
        } else {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_IO_PENDING as i32) {
                // SAFETY: overlapped is registered with the pending WriteFile above.
                let finished =
                    unsafe { GetOverlappedResult(self.handle, &overlapped, &mut written, 1) };
                if finished != 0 {
                    Ok(written as usize)
                } else {
                    Err(io::Error::last_os_error())
                }
            } else {
                Err(error)
            }
        };
        // SAFETY: event was created above and the I/O has completed.
        unsafe {
            CloseHandle(event);
        }
        result
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for PipeStream {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        // SAFETY: the handle is owned by this stream and closed once.
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

#[cfg(windows)]
pub(crate) fn create_pipe_with_sddl(name: &str, sddl: &str) -> io::Result<PipeStream> {
    use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX};
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
        PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: sddl is a NUL-terminated UTF-16 string and descriptor is an out pointer.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            crate::wide(sddl).as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    // SAFETY: pipe name and security descriptor are valid for the duration of the call.
    let handle = unsafe {
        CreateNamedPipeW(
            crate::wide(name).as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            65_536,
            65_536,
            0,
            &attributes,
        )
    };
    // SAFETY: descriptor came from ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe {
        LocalFree(descriptor);
    }
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(PipeStream::from_handle(handle))
}

#[cfg(windows)]
pub fn accept_pipe(pipe: &PipeStream) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED};
    use windows_sys::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Pipes::ConnectNamedPipe;
    use windows_sys::Win32::System::Threading::CreateEventW;

    // SAFETY: null security/name selects an unnamed manual-reset event.
    let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if event.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    overlapped.hEvent = event;
    // SAFETY: pipe is an open overlapped pipe handle.
    let ok = unsafe { ConnectNamedPipe(pipe.handle, &mut overlapped) };
    let result = if ok != 0 {
        Ok(())
    } else {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) {
            Ok(())
        } else if error.raw_os_error() == Some(ERROR_IO_PENDING as i32) {
            let mut transferred: u32 = 0;
            // SAFETY: overlapped is registered with ConnectNamedPipe above.
            let finished =
                unsafe { GetOverlappedResult(pipe.handle, &overlapped, &mut transferred, 1) };
            if finished != 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        } else {
            Err(error)
        }
    };
    // SAFETY: event was created above and the connect operation has completed.
    unsafe {
        CloseHandle(event);
    }
    result
}

#[cfg(windows)]
pub fn connect_pipe(name: &str) -> io::Result<PipeStream> {
    use windows_sys::Win32::Foundation::{
        ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
    let wide_name = crate::wide(name);
    for _ in 0..50 {
        // SAFETY: name is NUL-terminated UTF-16; null attributes/template are valid.
        let handle = unsafe {
            CreateFileW(
                wide_name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            return Ok(PipeStream::from_handle(handle));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_PIPE_BUSY as i32) {
            return Err(error);
        }
        // SAFETY: WaitNamedPipeW takes a valid NUL-terminated pipe name.
        unsafe {
            WaitNamedPipeW(wide_name.as_ptr(), 200);
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "timed out connecting to named pipe",
    ))
}

#[cfg(windows)]
pub(crate) fn wide_ptr_to_string(pointer: *const u16) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let mut length = 0usize;
    // SAFETY: the pointer is a NUL-terminated UTF-16 string returned by Win32.
    unsafe {
        while *pointer.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(pointer, length))
    }
}

#[cfg(windows)]
pub fn query_client_identity(pipe: &PipeStream) -> Result<ClientIdentity, ServiceError> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenIsAppContainer, TokenSessionId,
        TokenUser,
    };
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };

    let mut pid: u32 = 0;
    // SAFETY: pipe is an open pipe handle and pid is a valid out pointer.
    if unsafe { GetNamedPipeClientProcessId(pipe.handle, &mut pid) } == 0 {
        return Err(ServiceError::new(
            ErrorCode::PolicyFailed,
            "cannot identify pipe client process",
        ));
    }
    // SAFETY: OpenProcess with query rights on the reported client PID.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(ServiceError::new(
            ErrorCode::PolicyFailed,
            "cannot open pipe client process",
        ));
    }
    let result = (|| -> Result<ClientIdentity, ServiceError> {
        let mut image_buffer = [0u16; 1024];
        let mut image_size = image_buffer.len() as u32;
        // SAFETY: image_buffer is writable for image_size UTF-16 units.
        if unsafe {
            QueryFullProcessImageNameW(process, 0, image_buffer.as_mut_ptr(), &mut image_size)
        } == 0
        {
            return Err(ServiceError::new(
                ErrorCode::PolicyFailed,
                "cannot read pipe client image path",
            ));
        }
        let image_path = String::from_utf16_lossy(&image_buffer[..image_size as usize]);

        let mut token = std::ptr::null_mut();
        // SAFETY: process is open and token is an out pointer.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
            return Err(ServiceError::new(
                ErrorCode::PolicyFailed,
                "cannot open pipe client token",
            ));
        }
        let token_result = (|| -> Result<ClientIdentity, ServiceError> {
            let mut needed: u32 = 0;
            // First call sizes the TOKEN_USER buffer.
            // SAFETY: null buffer with zero length is the documented sizing call.
            unsafe {
                GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
            }
            if needed == 0 {
                return Err(ServiceError::new(
                    ErrorCode::PolicyFailed,
                    "cannot size pipe client token user",
                ));
            }
            let mut buffer = vec![0u8; needed as usize];
            // SAFETY: buffer is aligned enough for TOKEN_USER (Vec<u8> from allocator is
            // suitably aligned for u32/usize on Windows) and needed bytes long.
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
                return Err(ServiceError::new(
                    ErrorCode::PolicyFailed,
                    "cannot read pipe client token user",
                ));
            }
            // SAFETY: buffer holds a TOKEN_USER whose Sid pointer is valid inside buffer.
            let token_user: TOKEN_USER =
                unsafe { std::ptr::read_unaligned(buffer.as_ptr() as *const TOKEN_USER) };
            let mut sid_string: windows_sys::core::PWSTR = std::ptr::null_mut();
            // SAFETY: token_user.User.Sid is a valid SID from GetTokenInformation.
            if unsafe {
                windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW(
                    token_user.User.Sid,
                    &mut sid_string,
                )
            } == 0
            {
                return Err(ServiceError::new(
                    ErrorCode::PolicyFailed,
                    "cannot format pipe client SID",
                ));
            }
            let user_sid = wide_ptr_to_string(sid_string);
            // SAFETY: sid_string was allocated by ConvertSidToStringSidW with LocalAlloc.
            unsafe {
                LocalFree(sid_string as *mut core::ffi::c_void);
            }

            let (account, domain) = auth::token_account(token)
                .map_err(|message| ServiceError::new(ErrorCode::PolicyFailed, message))?;
            let is_admin = auth::token_is_admin_or_linked(token)
                .map_err(|message| ServiceError::new(ErrorCode::PolicyFailed, message))?;
            let is_elevated = auth::token_is_elevated(token)
                .map_err(|message| ServiceError::new(ErrorCode::PolicyFailed, message))?;
            let mut is_appcontainer: u32 = 1;
            let mut returned: u32 = 0;
            // SAFETY: token is open; buffer is a 4-byte u32 for TokenIsAppContainer.
            if unsafe {
                GetTokenInformation(
                    token,
                    TokenIsAppContainer,
                    &mut is_appcontainer as *mut u32 as *mut core::ffi::c_void,
                    std::mem::size_of::<u32>() as u32,
                    &mut returned,
                )
            } == 0
            {
                // Fail closed if the token cannot be classified.
                is_appcontainer = 1;
            }

            let mut session_id: u32 = u32::MAX;
            let mut returned: u32 = 0;
            // SAFETY: token is open; buffer is a 4-byte u32 for TokenSessionId.
            if unsafe {
                GetTokenInformation(
                    token,
                    TokenSessionId,
                    &mut session_id as *mut u32 as *mut core::ffi::c_void,
                    std::mem::size_of::<u32>() as u32,
                    &mut returned,
                )
            } == 0
            {
                return Err(ServiceError::new(
                    ErrorCode::PolicyFailed,
                    "cannot read pipe client session",
                ));
            }
            Ok(ClientIdentity {
                user_sid,
                account,
                domain,
                is_admin,
                is_elevated,
                is_appcontainer: is_appcontainer != 0,
                image_path,
                session_id,
            })
        })();
        // SAFETY: token was opened above and closed once.
        unsafe {
            CloseHandle(token);
        }
        token_result
    })();
    // SAFETY: process was opened above and closed once.
    unsafe {
        CloseHandle(process);
    }
    result
}

/// Frames sent by the per-connection writer thread.
#[derive(Debug, Clone)]
pub enum UiOutgoing {
    Response(Response),
    Event(crate::ipc::Event),
}

/// Duplex session-host connection with response routing and unsolicited hotkey requests.
pub struct SessionConn {
    writer: Mutex<PipeStream>,
    pending: Mutex<HashMap<u64, mpsc::Sender<Response>>>,
    next_id: AtomicU64,
}

impl SessionConn {
    fn new(stream: PipeStream) -> io::Result<Arc<Self>> {
        let writer = stream.try_clone()?;
        Ok(Arc::new(Self {
            writer: Mutex::new(writer),
            pending: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
        }))
    }

    fn send_command(&self, method: &str, params: Value) -> Result<Value, ServiceError> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (sender, receiver) = mpsc::channel();
        {
            let mut pending = self
                .pending
                .lock()
                .map_err(|_| ServiceError::internal("session response map lock poisoned"))?;
            pending.insert(id, sender);
        }
        let request = Request::new(id, method, params);
        {
            let mut writer = self
                .writer
                .lock()
                .map_err(|_| ServiceError::internal("session pipe writer lock poisoned"))?;
            ipc::write_frame(&mut *writer, &request).map_err(|error| {
                ServiceError::new(ErrorCode::SessionUnavailable, error.to_string())
            })?;
        }
        match receiver.recv_timeout(std::time::Duration::from_secs(15)) {
            Ok(response) if response.ok => Ok(response.result.unwrap_or(Value::Null)),
            Ok(response) => {
                let (code, message) = response
                    .error
                    .map(|error| (error.code, error.message))
                    .unwrap_or((ErrorCode::Internal, "session host returned an error".into()));
                Err(ServiceError::new(code, message))
            }
            Err(_) => {
                if let Ok(mut pending) = self.pending.lock() {
                    pending.remove(&id);
                }
                Err(ServiceError::new(
                    ErrorCode::SessionUnavailable,
                    "session host did not respond",
                ))
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct RemoteSession {
    pub profile_id: String,
    pub session_id: u32,
    pub desktop_name: String,
    pub expires_at: u64,
    pub last_activity_at: u64,
}

#[derive(Debug, Clone)]
pub struct ApiSession {
    pub account: String,
    pub domain: String,
    pub created_at: u64,
    pub last_used_at: u64,
}

#[derive(Debug, Clone)]
pub struct ApiSessionInfo {
    pub account: String,
    pub domain: String,
    pub created_at: u64,
    pub last_used_at: u64,
    pub expires_at: u64,
}

impl ApiSession {
    fn info(&self) -> ApiSessionInfo {
        ApiSessionInfo {
            account: self.account.clone(),
            domain: self.domain.clone(),
            created_at: self.created_at,
            last_used_at: self.last_used_at,
            expires_at: self.created_at.saturating_add(API_SESSION_MAX_MS),
        }
    }

    fn expired(&self, now: u64) -> bool {
        now.saturating_sub(self.last_used_at) >= API_SESSION_IDLE_MS
            || now.saturating_sub(self.created_at) >= API_SESSION_MAX_MS
    }
}

#[derive(Debug, Clone)]
pub struct RemoteFrame {
    pub data: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub changed: bool,
}

#[derive(Debug, Clone)]
pub struct PendingUac {
    pub expires_at: u64,
    pub session_id: u32,
}

/// Shared in-memory service state.
pub struct ServiceCore {
    pub owner_sid: String,
    pub store: Store,
    pub audit: AuditLog,
    pub limiter: RateLimiter,
    pub grants: GrantTable,
    pub config: Config,
    pub credentials: Box<dyn auth::CredentialValidator>,
    pub pending_uac: HashMap<String, PendingUac>,
    pub instances: Vec<Instance>,
    pub processes: HashMap<String, LaunchedProcess>,
    pub browser_processes: Vec<LaunchedProcess>,
    pub pending_launches: Vec<(u32, String)>,
    pub session_hosts: HashMap<u32, Arc<SessionConn>>,
    pub connections: HashMap<u64, ClientIdentity>,
    pub applock: HashMap<String, applock::AppLockMachine>,
    pub remote_sessions: HashMap<String, RemoteSession>,
    pub api_sessions: HashMap<String, ApiSession>,
    session_nonces: HashMap<u32, String>,
    ui_senders: HashMap<u64, mpsc::Sender<UiOutgoing>>,
    event_version: u64,
}

fn verify_authorized_windows(
    validator: &dyn auth::CredentialValidator,
    config: &Config,
    username: &str,
    password: &str,
) -> Result<auth::WindowsUser, AuthError> {
    let user = validator.validate(username, password)?;
    if !user.is_admin {
        return Err(AuthError::NotAuthorized);
    }
    if !config.allowed_windows_users.is_empty()
        && !config
            .allowed_windows_users
            .iter()
            .any(|entry| auth::allowed_user_matches(entry, &user))
    {
        return Err(AuthError::NotAuthorized);
    }
    Ok(user)
}

impl ServiceCore {
    pub fn new(owner_sid: String, store: Store) -> Result<Self, ServiceError> {
        store.ensure_layout().map_err(|error| {
            ServiceError::internal(format!("cannot create store layout: {error}"))
        })?;
        let config = match store.load_config() {
            Ok(config) => config,
            Err(ConfigError::Missing(_)) => {
                let config = Config::new(owner_sid.clone());
                store
                    .save_config(&config)
                    .map_err(|error| ServiceError::internal(error.to_string()))?;
                config
            }
            Err(ConfigError::UnsupportedSchema(version)) => {
                return Err(ServiceError::new(
                    ErrorCode::PolicyFailed,
                    format!("unsupported config schema version {version}"),
                ));
            }
            Err(error) => return Err(ServiceError::internal(error.to_string())),
        };
        // Existing profiles created before account hiding was added must be hidden too.
        for profile in &config.profiles {
            if let Some(name) = profile.dedicated_user_name.as_deref()
                && let Err(error) = crate::identity::hide_dedicated_user(name)
            {
                eprintln!(
                    "husk service: cannot hide dedicated account {name}: {}",
                    error.message
                );
            }
        }
        let mut instances = Self::load_instances(&store)?;
        let audit = AuditLog::new(store.audit_path());
        if !instances.is_empty() {
            let summary = applock::apply_crash_recovery(&mut instances, process_is_alive);
            if summary.locked > 0 || summary.stopped > 0 {
                store
                    .save_json(&store.instances_path(), &instances)
                    .map_err(|error| ServiceError::internal(error.to_string()))?;
                let event =
                    AuditEvent::new(AuditEventKind::Recovery, "system", "ok").detail(format!(
                        "crash recovery locked {} instance(s) and stopped {} exited instance(s)",
                        summary.locked, summary.stopped
                    ));
                audit
                    .append(&event)
                    .map_err(|error| ServiceError::internal(error.to_string()))?;
            }
        }
        Ok(Self {
            owner_sid,
            store,
            audit,
            limiter: RateLimiter::new(),
            grants: GrantTable::new(),
            config,
            credentials: Box::new(auth::WindowsCredentialValidator),
            pending_uac: HashMap::new(),
            instances,
            processes: HashMap::new(),
            browser_processes: Vec::new(),
            pending_launches: Vec::new(),
            session_hosts: HashMap::new(),
            connections: HashMap::new(),
            applock: HashMap::new(),
            remote_sessions: HashMap::new(),
            api_sessions: HashMap::new(),
            session_nonces: HashMap::new(),
            ui_senders: HashMap::new(),
            event_version: 0,
        })
    }

    pub fn verify_windows_credentials(
        &self,
        username: &str,
        password: &str,
    ) -> Result<auth::WindowsUser, AuthError> {
        verify_authorized_windows(&*self.credentials, &self.config, username, password)
    }

    /// API login requires an explicit allowed-user list; a blank list means the API is not ready.
    pub fn verify_api_credentials(
        &self,
        username: &str,
        password: &str,
    ) -> Result<auth::WindowsUser, AuthError> {
        if self.config.allowed_windows_users.is_empty() {
            return Err(AuthError::NotAuthorized);
        }
        self.verify_windows_credentials(username, password)
    }

    pub fn create_api_session(
        &mut self,
        user: &auth::WindowsUser,
        now: u64,
    ) -> Result<(String, ApiSessionInfo), ServiceError> {
        let token = session::generate_nonce().map_err(ServiceError::internal)?;
        let session = ApiSession {
            account: user.account.clone(),
            domain: user.domain.clone(),
            created_at: now,
            last_used_at: now,
        };
        let info = session.info();
        self.api_sessions.insert(token.clone(), session);
        Ok((token, info))
    }

    pub fn validate_api_session(
        &mut self,
        token: &str,
        now: u64,
    ) -> Result<ApiSessionInfo, ServiceError> {
        let expired: Vec<String> = self
            .api_sessions
            .iter()
            .filter(|(_, session)| session.expired(now))
            .map(|(token, _)| token.clone())
            .collect();
        for token in expired {
            self.api_sessions.remove(&token);
        }
        let Some(session) = self.api_sessions.get_mut(token) else {
            return Err(ServiceError::auth_required(
                "session is missing or expired; login again",
            ));
        };
        session.last_used_at = now;
        Ok(session.info())
    }

    pub fn revoke_api_session(&mut self, token: &str) -> bool {
        self.api_sessions.remove(token).is_some()
    }

    fn revoke_disallowed_api_sessions(&mut self) {
        let allowed = self.config.allowed_windows_users.clone();
        self.api_sessions.retain(|_, session| {
            !allowed.is_empty()
                && allowed.iter().any(|entry| {
                    auth::allowed_user_matches(
                        entry,
                        &auth::WindowsUser {
                            account: session.account.clone(),
                            domain: session.domain.clone(),
                            is_admin: true,
                        },
                    )
                })
        });
    }

    #[cfg(test)]
    pub fn use_test_credentials(&mut self, entries: &[(&str, &str, bool)]) {
        self.credentials = Box::new(auth::TestCredentialValidator::new(entries));
    }

    fn load_instances(store: &Store) -> Result<Vec<Instance>, ServiceError> {
        let path = store.instances_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        store
            .load_json(&path)
            .map_err(|error| ServiceError::internal(error.to_string()))
    }

    pub fn record_audit(&self, event: AuditEvent) -> Result<(), ServiceError> {
        self.audit.append(&event).map_err(|error| {
            ServiceError::new(
                ErrorCode::AuditUnavailable,
                format!("audit log unavailable: {error}"),
            )
        })
    }

    pub fn actor(&self) -> &str {
        &self.owner_sid
    }

    pub fn broadcast_event(&mut self, event: &str, payload: Value) {
        self.event_version = self.event_version.saturating_add(1);
        let frame = crate::ipc::Event::new(event, self.event_version, payload);
        self.ui_senders
            .retain(|_, sender| sender.send(UiOutgoing::Event(frame.clone())).is_ok());
    }

    pub fn register_session_nonce(&mut self, session_id: u32, nonce: String) {
        self.session_nonces.insert(session_id, nonce);
    }

    pub fn verify_session_nonce(&self, session_id: u32, nonce: &str) -> bool {
        self.session_nonces
            .get(&session_id)
            .map(|expected| session::verify_nonce(expected, nonce))
            .unwrap_or(false)
    }

    pub fn handle_request(
        &mut self,
        connection_id: u64,
        request: &Request,
        now_ms: u64,
    ) -> Response {
        self.browser_processes
            .retain(|process| process.is_running());
        match request.method.as_str() {
            "hello" => self.handle_hello(request),
            "list" => self.handle_list(request),
            "authenticate" => self.handle_authenticate(connection_id, request, now_ms),
            "uac_approve" => self.handle_uac_approve(connection_id, request, now_ms),
            "set_allowed_users" => self.handle_set_allowed_users(connection_id, request, now_ms),
            "get_profile" => self.handle_get_profile(request),
            "get_settings" => self.handle_get_settings(request),
            "get_allowed_users" => self.handle_get_allowed_users(request),
            "sessions" => self.handle_sessions(request),
            "remote_url" => self.handle_remote_url(request),
            "add_profile" => self.handle_add_profile(connection_id, request, now_ms),
            "update_profile" => self.handle_update_profile(connection_id, request, now_ms),
            "remove_profile" => self.handle_remove_profile(connection_id, request, now_ms),
            "change_identity" => self.handle_change_identity(connection_id, request, now_ms),
            "set_permitted_paths" => {
                self.handle_set_permitted_paths(connection_id, request, now_ms)
            }
            "set_network" => self.handle_set_network(connection_id, request, now_ms),
            "set_api_bind" => self.handle_set_api_bind(connection_id, request, now_ms),
            "launch" => self.handle_launch(connection_id, request, now_ms),
            "terminate" => self.handle_terminate(connection_id, request),
            "lock" => self.handle_lock(connection_id, request),
            "unlock" => self.handle_unlock(connection_id, request, now_ms),
            "switch" => self.handle_switch(connection_id, request, now_ms),
            "minimize" => self.handle_minimize(connection_id, request),
            "vfs_list" => self.handle_vfs_list(connection_id, request, now_ms),
            "open_vfs_browser" => self.handle_open_vfs_browser(connection_id, request, now_ms),
            "vfs_read" => self.handle_vfs_read(connection_id, request, now_ms),
            "vfs_write" => self.handle_vfs_write(connection_id, request, now_ms),
            "vfs_import" => self.handle_vfs_import(connection_id, request, now_ms),
            "vfs_delete" => self.handle_vfs_delete(connection_id, request, now_ms),
            "backup_sandbox" => self.handle_backup_sandbox(connection_id, request, now_ms),
            "restore_sandbox" => self.handle_restore_sandbox(connection_id, request, now_ms),
            "remote_start" => self.handle_remote_start(connection_id, request, now_ms),
            "reset_sandbox" => {
                self.handle_cleanup(connection_id, request, now_ms, CleanupMode::Reset)
            }
            "delete_sandbox" => {
                self.handle_cleanup(connection_id, request, now_ms, CleanupMode::Delete)
            }
            other => Response::error(
                request.id,
                ErrorCode::Invalid,
                format!("unknown method: {other}"),
            ),
        }
    }

    fn error_response(id: u64, error: ServiceError) -> Response {
        Response::error(id, error.code, error.message)
    }

    fn handle_hello(&self, request: &Request) -> Response {
        let protocol = request.params.get("protocol").and_then(Value::as_u64);
        if protocol != Some(crate::PROTOCOL_VERSION as u64) {
            return Response::error(
                request.id,
                ErrorCode::Invalid,
                format!(
                    "unsupported protocol version; expected {}",
                    crate::PROTOCOL_VERSION
                ),
            );
        }
        Response::ok(
            request.id,
            json!({
                "owner": self.owner_sid,
                "api_bind": self.config.api_bind,
                "remote_base_url": self.config.remote_base_url,
                "allowed_windows_users": self.config.allowed_windows_users,
                "profiles": self.config.profiles,
                "instances": self.instances,
            }),
        )
    }

    fn handle_list(&self, request: &Request) -> Response {
        let profiles: Vec<Value> = self
            .config
            .profiles
            .iter()
            .map(|profile| self.profile_with_remote_url(profile))
            .collect();
        Response::ok(
            request.id,
            json!({
                "api_bind": self.config.api_bind,
                "remote_base_url": self.config.remote_base_url,
                "allowed_windows_users": self.config.allowed_windows_users,
                "profiles": profiles,
                "instances": self.instances,
            }),
        )
    }

    fn profile_with_remote_url(&self, profile: &Profile) -> Value {
        let mut value = serde_json::to_value(profile).unwrap_or(Value::Null);
        if let Some(object) = value.as_object_mut() {
            object.insert(
                "remote_url".into(),
                json!(crate::remote::remote_url(
                    &self.config.api_bind,
                    &self.config.remote_base_url,
                    &profile.id
                )),
            );
        }
        value
    }

    fn handle_get_profile(&self, request: &Request) -> Response {
        let Some(identifier) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let profile_id = match self.resolve_remote_profile_id(identifier) {
            Ok(id) => id,
            Err(error) => return Self::error_response(request.id, error),
        };
        let Some(profile) = self.config.find_profile(&profile_id) else {
            return Response::error(request.id, ErrorCode::NotFound, "profile not found");
        };
        let instance = self
            .instances
            .iter()
            .find(|instance| instance.record.profile_id == profile_id)
            .map(|instance| instance.record.clone());
        Response::ok(
            request.id,
            json!({
                "profile": self.profile_with_remote_url(profile),
                "instance": instance,
            }),
        )
    }

    fn handle_get_settings(&self, request: &Request) -> Response {
        Response::ok(
            request.id,
            json!({
                "api_bind": self.config.api_bind,
                "remote_base_url": self.config.remote_base_url,
                "allowed_windows_users": self.config.allowed_windows_users,
                "api_ready": !self.config.allowed_windows_users.is_empty(),
            }),
        )
    }

    fn handle_get_allowed_users(&self, request: &Request) -> Response {
        Response::ok(
            request.id,
            json!({
                "allowed_windows_users": self.config.allowed_windows_users,
            }),
        )
    }

    fn handle_sessions(&self, request: &Request) -> Response {
        Response::ok(
            request.id,
            json!({"sessions": crate::session::active_session_ids()}),
        )
    }

    fn handle_remote_url(&self, request: &Request) -> Response {
        let Some(identifier) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let profile_id = match self.resolve_remote_profile_id(identifier) {
            Ok(id) => id,
            Err(error) => return Self::error_response(request.id, error),
        };
        let Some(profile) = self.config.find_profile(&profile_id) else {
            return Response::error(request.id, ErrorCode::NotFound, "profile not found");
        };
        if !profile.is_isolated() {
            return Response::error(
                request.id,
                ErrorCode::PolicyFailed,
                "remote display is only available for isolated profiles",
            );
        }
        Response::ok(
            request.id,
            json!({
                "profile_id": profile_id,
                "remote_url": crate::remote::remote_url(
                    &self.config.api_bind,
                    &self.config.remote_base_url,
                    &profile_id
                ),
            }),
        )
    }

    fn client_is_allowed_management(&self, client: &ClientIdentity) -> bool {
        if client.user_sid == self.owner_sid {
            return true;
        }
        if !client.is_admin {
            return false;
        }
        let user = auth::WindowsUser {
            account: client.account.clone(),
            domain: client.domain.clone(),
            is_admin: client.is_admin,
        };
        self.config.allowed_windows_users.is_empty()
            || self
                .config
                .allowed_windows_users
                .iter()
                .any(|entry| auth::allowed_user_matches(entry, &user))
    }

    fn handle_uac_approve(
        &mut self,
        connection_id: u64,
        request: &Request,
        now_ms: u64,
    ) -> Response {
        let Some(nonce) = request.params.get("nonce").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "nonce is required");
        };
        if nonce.len() < 32
            || nonce.len() > 128
            || !nonce.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Response::error(request.id, ErrorCode::Invalid, "nonce is invalid");
        }
        let Some(client) = self.connections.get(&connection_id).cloned() else {
            return Response::error(
                request.id,
                ErrorCode::AuthRequired,
                "client identity is unavailable",
            );
        };
        if !client.is_elevated || !client.is_admin || !self.client_is_allowed_management(&client) {
            return Response::error(
                request.id,
                ErrorCode::AuthRequired,
                "UAC approval requires an elevated allowed Windows local administrator",
            );
        }
        self.pending_uac
            .retain(|_, pending| pending.expires_at > now_ms);
        self.pending_uac.insert(
            nonce.to_string(),
            PendingUac {
                expires_at: now_ms.saturating_add(2 * 60 * 1000),
                session_id: client.session_id,
            },
        );
        let event = AuditEvent::new(AuditEventKind::AuthSuccess, self.owner_sid.clone(), "ok")
            .detail(format!(
                "UAC local management approval granted for {}",
                client.account
            ));
        if let Err(error) = self.record_audit(event) {
            return Self::error_response(request.id, error);
        }
        Response::ok(request.id, json!({"approved": true}))
    }

    fn handle_authenticate(
        &mut self,
        connection_id: u64,
        request: &Request,
        now_ms: u64,
    ) -> Response {
        let Some(client) = self.connections.get(&connection_id).cloned() else {
            return Response::error(
                request.id,
                ErrorCode::AuthRequired,
                "client identity is unavailable",
            );
        };
        if !self.client_is_allowed_management(&client) {
            return Response::error(
                request.id,
                ErrorCode::AuthRequired,
                "management access requires an allowed Windows local administrator",
            );
        }
        let Some(nonce) = request.params.get("uac_nonce").and_then(Value::as_str) else {
            return Response::error(
                request.id,
                ErrorCode::Invalid,
                "uac_nonce is required; approve the UAC prompt first",
            );
        };
        let Some(pending) = self.pending_uac.remove(nonce) else {
            return Response::error(
                request.id,
                ErrorCode::AuthFailed,
                "UAC approval is missing or expired; try again",
            );
        };
        if pending.expires_at <= now_ms || pending.session_id != client.session_id {
            return Response::error(
                request.id,
                ErrorCode::AuthFailed,
                "UAC approval is missing or expired; try again",
            );
        }
        let expires_at = self.grants.grant(connection_id, now_ms);
        let event = AuditEvent::new(AuditEventKind::AuthSuccess, self.owner_sid.clone(), "ok")
            .detail(format!(
                "local management grant redeemed by {} via UAC approval",
                client.account
            ));
        if let Err(error) = self.record_audit(event) {
            return Self::error_response(request.id, error);
        }
        Response::ok(request.id, json!({"grant_expires_at": expires_at}))
    }

    fn handle_set_allowed_users(
        &mut self,
        connection_id: u64,
        request: &Request,
        now_ms: u64,
    ) -> Response {
        if let Err(error) = self.grants.check(connection_id, now_ms) {
            return Self::error_response(request.id, error);
        }
        let Some(items) = request.params.get("users").and_then(Value::as_array) else {
            return Response::error(request.id, ErrorCode::Invalid, "users array is required");
        };
        let mut users: Vec<String> = Vec::new();
        for item in items {
            let Some(raw) = item.as_str() else {
                return Response::error(
                    request.id,
                    ErrorCode::Invalid,
                    "users must contain only string account names",
                );
            };
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || users
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(trimmed))
            {
                continue;
            }
            users.push(trimmed.to_string());
        }
        let previous = self.config.allowed_windows_users.clone();
        if users != previous {
            self.config.allowed_windows_users = users;
            if let Err(error) = self.config.validate() {
                self.config.allowed_windows_users = previous;
                return Response::error(request.id, ErrorCode::Invalid, error);
            }
            let event = AuditEvent::new(AuditEventKind::ProfileChange, self.actor(), "ok")
                .detail("allowed Windows users updated");
            if let Err(error) = self.persist_config(event) {
                self.config.allowed_windows_users = previous;
                return Self::error_response(request.id, error);
            }
            self.revoke_disallowed_api_sessions();
        }
        Response::ok(
            request.id,
            json!({"allowed_windows_users": self.config.allowed_windows_users}),
        )
    }

    fn persist_config(&self, event: AuditEvent) -> Result<(), ServiceError> {
        self.store
            .save_config(&self.config)
            .map_err(|error| ServiceError::internal(error.to_string()))?;
        self.record_audit(event)
    }

    fn restricted_roots_for_service() -> Vec<String> {
        crate::sandbox::default_restricted_roots(r"C:\Users\default", r"C:\Users")
    }

    fn validate_permitted_paths_list(paths: &[String]) -> Result<(), ServiceError> {
        let restricted = Self::restricted_roots_for_service();
        for path in paths {
            crate::sandbox::validate_permitted_path(path, &restricted)
                .map_err(|error| ServiceError::new(error.code, error.message))?;
        }
        Ok(())
    }

    fn kept_grant_paths(profile: &Profile) -> Vec<String> {
        let mut kept = profile.permitted_paths.clone();
        if let Some(parent) = std::path::Path::new(&profile.executable).parent() {
            kept.push(parent.to_string_lossy().into_owned());
        }
        for rule in &profile.helper_rules {
            if let Some(path) = &rule.path
                && let Some(parent) = std::path::Path::new(path).parent()
            {
                kept.push(parent.to_string_lossy().into_owned());
            }
        }
        kept
    }

    fn provision_profile_identity(&self, profile: &mut Profile) -> Result<bool, ServiceError> {
        if profile.is_isolated()
            && profile.identity_mode == Some(IdentityMode::DedicatedUser)
            && (profile.dedicated_user_name.is_none() || profile.dedicated_user_sid.is_none())
        {
            crate::identity::provision_dedicated_user(&self.store, profile)
                .map_err(|error| ServiceError::new(error.code, error.message))?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn revoke_stale_grants(
        &self,
        profile: &Profile,
        keep_paths: &[String],
    ) -> Result<(), ServiceError> {
        let profile_guid = sandbox::normalize_profile_guid(profile);
        let Some(mut metadata) = sandbox::read_sandbox_metadata(&self.store, &profile_guid)
            .map_err(|error| ServiceError::new(error.code, error.message))?
        else {
            return Ok(());
        };
        let mut stale = Vec::new();
        for granted in &metadata.granted_paths {
            if !keep_paths
                .iter()
                .any(|keep| keep.eq_ignore_ascii_case(granted))
            {
                stale.push(granted.clone());
            }
        }
        for path in &stale {
            crate::sandbox::revoke_permitted_read_grant(
                path,
                &metadata.package_sid,
                metadata.identity_sid.as_deref(),
            )
            .map_err(|error| ServiceError::new(error.code, error.message))?;
        }
        let stale_executables: Vec<String> = metadata
            .executable_grants
            .iter()
            .filter(|executable| !executable.eq_ignore_ascii_case(&profile.executable))
            .cloned()
            .collect();
        for executable in &stale_executables {
            crate::sandbox::revoke_executable_read_grant(
                executable,
                &metadata.package_sid,
                metadata.identity_sid.as_deref(),
            )
            .map_err(|error| ServiceError::new(error.code, error.message))?;
        }
        if !stale_executables.is_empty() {
            metadata
                .executable_grants
                .retain(|executable| executable.eq_ignore_ascii_case(&profile.executable));
        }
        if !stale.is_empty() || !stale_executables.is_empty() {
            metadata.granted_paths.retain(|granted| {
                keep_paths
                    .iter()
                    .any(|keep| keep.eq_ignore_ascii_case(granted))
            });
            sandbox::write_sandbox_metadata(&self.store, &profile_guid, &metadata)
                .map_err(|error| ServiceError::new(error.code, error.message))?;
        }
        Ok(())
    }

    fn handle_add_profile(
        &mut self,
        connection_id: u64,
        request: &Request,
        now_ms: u64,
    ) -> Response {
        if let Err(error) = self.grants.check(connection_id, now_ms) {
            return Self::error_response(request.id, error);
        }
        let mut profile: Profile = match serde_json::from_value(request.params.clone()) {
            Ok(profile) => profile,
            Err(error) => {
                return Response::error(
                    request.id,
                    ErrorCode::Invalid,
                    format!("invalid profile: {error}"),
                );
            }
        };
        if profile.id.trim().is_empty() {
            match new_guid() {
                Ok(guid) => profile.id = guid,
                Err(error) => return Self::error_response(request.id, error),
            }
        }
        // Server owns the sandbox GUID and dedicated identity fields on registration.
        match new_guid() {
            Ok(guid) => profile.sandbox_guid = Some(guid),
            Err(error) => return Self::error_response(request.id, error),
        }
        profile.dedicated_user_name = None;
        profile.dedicated_user_sid = None;
        profile.cleanup_required = false;
        if let Err(message) = profile.validate() {
            return Response::error(request.id, ErrorCode::Invalid, message);
        }
        if let Err(error) = Self::validate_permitted_paths_list(&profile.permitted_paths) {
            return Self::error_response(request.id, error);
        }
        if let Err(error) = crate::sandbox::validate_runtime_dlls(&profile.runtime_dlls) {
            return Self::error_response(request.id, ServiceError::new(error.code, error.message));
        }
        if self
            .config
            .profiles
            .iter()
            .any(|item| item.id == profile.id)
        {
            return Response::error(request.id, ErrorCode::Conflict, "profile already exists");
        }
        if let Some(guid) = &profile.sandbox_guid
            && self.config.profiles.iter().any(|item| {
                item.sandbox_guid
                    .as_deref()
                    .map(|existing| existing.eq_ignore_ascii_case(guid))
                    .unwrap_or(false)
            })
        {
            return Response::error(
                request.id,
                ErrorCode::Conflict,
                "sandbox GUID is already in use",
            );
        }
        let newly_provisioned = match self.provision_profile_identity(&mut profile) {
            Ok(provisioned) => provisioned,
            Err(error) => return Self::error_response(request.id, error),
        };
        let id = profile.id.clone();
        self.config.profiles.push(profile.clone());
        let event = AuditEvent::new(AuditEventKind::ProfileChange, self.owner_sid.clone(), "ok")
            .profile(id)
            .detail("profile added");
        if let Err(error) = self.persist_config(event) {
            self.config.profiles.pop();
            if newly_provisioned {
                let _ = crate::identity::remove_dedicated_user(&self.store, &profile);
            }
            return Self::error_response(request.id, error);
        }
        Response::ok(
            request.id,
            json!({"profile": self.profile_with_remote_url(&profile)}),
        )
    }

    fn handle_update_profile(
        &mut self,
        connection_id: u64,
        request: &Request,
        now_ms: u64,
    ) -> Response {
        if let Err(error) = self.grants.check(connection_id, now_ms) {
            return Self::error_response(request.id, error);
        }
        let mut profile: Profile = match request
            .params
            .get("profile")
            .cloned()
            .ok_or_else(|| "profile is required".to_string())
            .and_then(|value| serde_json::from_value(value).map_err(|error| error.to_string()))
        {
            Ok(profile) => profile,
            Err(message) => {
                return Response::error(
                    request.id,
                    ErrorCode::Invalid,
                    format!("invalid profile: {message}"),
                );
            }
        };
        let Some(index) = self
            .config
            .profiles
            .iter()
            .position(|item| item.id == profile.id)
        else {
            return Response::error(request.id, ErrorCode::NotFound, "profile not found");
        };
        let existing = self.config.profiles[index].clone();
        // Preserve server-owned immutable fields.
        profile.id = existing.id.clone();
        profile.sandbox_guid = existing.sandbox_guid.clone();
        profile.dedicated_user_name = existing.dedicated_user_name.clone();
        profile.dedicated_user_sid = existing.dedicated_user_sid.clone();
        profile.cleanup_required = existing.cleanup_required;
        if let Err(message) = profile.validate() {
            return Response::error(request.id, ErrorCode::Invalid, message);
        }
        if let Err(error) = Self::validate_permitted_paths_list(&profile.permitted_paths) {
            return Self::error_response(request.id, error);
        }
        if let Err(error) = crate::sandbox::validate_runtime_dlls(&profile.runtime_dlls) {
            return Self::error_response(request.id, ServiceError::new(error.code, error.message));
        }
        let identity_changed = existing.identity_mode != profile.identity_mode;
        let instance_exists = self
            .instances
            .iter()
            .any(|instance| instance.record.profile_id == profile.id);
        if identity_changed && profile.is_isolated() {
            let Some(requested_mode) = profile.identity_mode else {
                return Response::error(
                    request.id,
                    ErrorCode::Invalid,
                    "isolated profile requires an identity mode",
                );
            };
            if let Err(error) = crate::identity::validate_identity_change(
                existing.identity_mode,
                requested_mode,
                instance_exists,
            ) {
                return Response::error(request.id, error.code, error.message);
            }
        }
        let newly_provisioned = match self.provision_profile_identity(&mut profile) {
            Ok(provisioned) => provisioned,
            Err(error) => return Self::error_response(request.id, error),
        };
        let id = profile.id.clone();
        self.config.profiles[index] = profile.clone();
        let mut marked_restart = false;
        for instance in &mut self.instances {
            if instance.record.profile_id == id {
                instance.restart_required = true;
                marked_restart = true;
            }
        }
        if marked_restart && let Err(error) = self.save_instances() {
            self.config.profiles[index] = existing;
            if newly_provisioned {
                let _ = crate::identity::remove_dedicated_user(&self.store, &profile);
            }
            return Self::error_response(request.id, error);
        }
        let event = AuditEvent::new(AuditEventKind::ProfileChange, self.owner_sid.clone(), "ok")
            .profile(id.clone())
            .detail("profile updated");
        if let Err(error) = self.persist_config(event) {
            self.config.profiles[index] = existing;
            if newly_provisioned {
                let _ = crate::identity::remove_dedicated_user(&self.store, &profile);
            }
            return Self::error_response(request.id, error);
        }
        if identity_changed && let Some(mode) = profile.identity_mode {
            let event =
                AuditEvent::new(AuditEventKind::IdentityChange, self.owner_sid.clone(), "ok")
                    .profile(id.clone())
                    .detail(format!("identity mode set to {}", mode.label()));
            if let Err(error) = self.record_audit(event) {
                return Self::error_response(request.id, error);
            }
        }
        let keep_paths = Self::kept_grant_paths(&profile);
        if let Err(error) = self.revoke_stale_grants(&profile, &keep_paths) {
            if let Some(stored) = self.config.profiles.get_mut(index) {
                stored.cleanup_required = true;
            }
            let _ = self.store.save_config(&self.config);
            return Self::error_response(request.id, error);
        }
        Response::ok(
            request.id,
            json!({"profile": self.profile_with_remote_url(&profile)}),
        )
    }

    fn handle_remove_profile(
        &mut self,
        connection_id: u64,
        request: &Request,
        now_ms: u64,
    ) -> Response {
        if let Err(error) = self.grants.check(connection_id, now_ms) {
            return Self::error_response(request.id, error);
        }
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let Some(index) = self
            .config
            .profiles
            .iter()
            .position(|profile| profile.id == profile_id)
        else {
            return Response::error(request.id, ErrorCode::NotFound, "profile not found");
        };
        if self
            .instances
            .iter()
            .any(|instance| instance.record.profile_id == profile_id)
        {
            return Response::error(
                request.id,
                ErrorCode::Conflict,
                "terminate the profile before removing it",
            );
        }
        let profile = self.config.profiles[index].clone();
        if profile.is_isolated()
            && let Err(error) = self.perform_sandbox_cleanup(index, CleanupMode::Delete, true)
        {
            return Self::error_response(request.id, error);
        }
        let removed = self.config.profiles.remove(index);
        self.config.removed_profiles.push(RemovedProfile {
            profile_id: removed.id.clone(),
            executable: removed.executable,
            process_names: removed.process_names,
        });
        let event = AuditEvent::new(AuditEventKind::ProfileChange, self.owner_sid.clone(), "ok")
            .profile(removed.id)
            .detail("profile removed");
        if let Err(error) = self.persist_config(event) {
            return Self::error_response(request.id, error);
        }
        Response::ok(request.id, json!({"ok": true}))
    }

    fn handle_change_identity(
        &mut self,
        connection_id: u64,
        request: &Request,
        now_ms: u64,
    ) -> Response {
        if let Err(error) = self.grants.check(connection_id, now_ms) {
            return Self::error_response(request.id, error);
        }
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let identity_mode: IdentityMode = match request
            .params
            .get("identity_mode")
            .cloned()
            .ok_or_else(|| "identity_mode is required".to_string())
            .and_then(|value| serde_json::from_value(value).map_err(|error| error.to_string()))
        {
            Ok(mode) => mode,
            Err(message) => {
                return Response::error(request.id, ErrorCode::Invalid, message);
            }
        };
        let Some(index) = self
            .config
            .profiles
            .iter()
            .position(|profile| profile.id == profile_id)
        else {
            return Response::error(request.id, ErrorCode::NotFound, "profile not found");
        };
        if !self.config.profiles[index].is_isolated() {
            return Response::error(
                request.id,
                ErrorCode::Invalid,
                "identity mode applies only to isolated profiles",
            );
        }
        let instance_exists = self
            .instances
            .iter()
            .any(|instance| instance.record.profile_id == profile_id);
        if let Err(error) = crate::identity::validate_identity_change(
            self.config.profiles[index].identity_mode,
            identity_mode,
            instance_exists,
        ) {
            return Response::error(request.id, error.code, error.message);
        }
        let mut profile = self.config.profiles[index].clone();
        profile.identity_mode = Some(identity_mode);
        let newly_provisioned = match self.provision_profile_identity(&mut profile) {
            Ok(provisioned) => provisioned,
            Err(error) => return Self::error_response(request.id, error),
        };
        self.config.profiles[index] = profile;
        let profile = self.config.profiles[index].clone();
        let event = AuditEvent::new(AuditEventKind::IdentityChange, self.owner_sid.clone(), "ok")
            .profile(profile_id)
            .detail(format!("identity mode set to {}", identity_mode.label()));
        if let Err(error) = self.persist_config(event) {
            if newly_provisioned {
                let _ = crate::identity::remove_dedicated_user(&self.store, &profile);
            }
            return Self::error_response(request.id, error);
        }
        Response::ok(request.id, json!({"profile": profile}))
    }

    fn handle_lock(&mut self, connection_id: u64, request: &Request) -> Response {
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let Some(profile) = self.config.find_profile(profile_id).cloned() else {
            return Response::error(request.id, ErrorCode::NotFound, "profile not found");
        };
        if !profile.is_isolated() {
            return Response::error(
                request.id,
                ErrorCode::Invalid,
                "AppLock applies only to isolated profiles",
            );
        }
        if !profile.applock.enabled {
            return Response::error(
                request.id,
                ErrorCode::Invalid,
                "AppLock is disabled for this profile",
            );
        }
        let Some(index) = self
            .instances
            .iter()
            .position(|instance| instance.record.profile_id == profile_id)
        else {
            return Response::error(
                request.id,
                ErrorCode::NotFound,
                "no running sandbox for profile",
            );
        };
        if let Err(error) = self.require_instance_session(connection_id, &self.instances[index]) {
            return Self::error_response(request.id, error);
        }
        match self.lock_instance_at(index, None) {
            Ok(()) => Response::ok(request.id, json!({"ok": true})),
            Err(error) => Self::error_response(request.id, error),
        }
    }

    fn handle_unlock(&mut self, connection_id: u64, request: &Request, now_ms: u64) -> Response {
        if let Err(error) = self.grants.check(connection_id, now_ms) {
            return Self::error_response(request.id, error);
        }
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let Some(index) = self
            .instances
            .iter()
            .position(|instance| instance.record.profile_id == profile_id)
        else {
            return Response::error(
                request.id,
                ErrorCode::NotFound,
                "no running sandbox for profile",
            );
        };
        if let Err(error) = self.require_instance_session(connection_id, &self.instances[index]) {
            return Self::error_response(request.id, error);
        }
        if self.instances[index].record.state != InstanceState::Locked {
            return Response::error(request.id, ErrorCode::Invalid, "the sandbox is not locked");
        }
        let session_id = self.instances[index].record.session_id;
        let pid = self.instances[index].record.pid;
        let desktop_name = self.instances[index].record.desktop_name.clone();
        if let Err(error) =
            self.send_session_command(session_id, "switch_desktop", json!({"name": desktop_name}))
        {
            let event =
                applock::unlock_audit_event(&self.owner_sid, profile_id, session_id, pid, "failed");
            let _ = self.record_audit(event);
            return Self::error_response(request.id, error);
        }
        self.instances[index].record.state = InstanceState::Running;
        if let Err(error) = self.save_instances() {
            return Self::error_response(request.id, error);
        }
        let event = applock::unlock_audit_event(&self.owner_sid, profile_id, session_id, pid, "ok");
        if let Err(error) = self.record_audit(event) {
            return Self::error_response(request.id, error);
        }
        self.broadcast_event(
            crate::ipc::EVENT_LOCK_CHANGED,
            applock::lock_changed_payload(profile_id, applock::LockState::Unlocked),
        );
        Response::ok(request.id, json!({"ok": true}))
    }

    fn handle_minimize(&mut self, connection_id: u64, request: &Request) -> Response {
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let Some(index) = self
            .instances
            .iter()
            .position(|instance| instance.record.profile_id == profile_id)
        else {
            return Response::error(
                request.id,
                ErrorCode::NotFound,
                "no running sandbox for profile",
            );
        };
        if let Err(error) = self.require_instance_session(connection_id, &self.instances[index]) {
            return Self::error_response(request.id, error);
        }
        let session_id = self.instances[index].record.session_id;
        if self.minimize_instance(session_id, Some(profile_id)) {
            Response::ok(request.id, json!({"ok": true}))
        } else {
            Response::error(
                request.id,
                ErrorCode::SessionUnavailable,
                "cannot minimize the sandbox",
            )
        }
    }

    fn handle_switch(&mut self, connection_id: u64, request: &Request, now_ms: u64) -> Response {
        if let Err(error) = self.grants.check(connection_id, now_ms) {
            return Self::error_response(request.id, error);
        }
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let Some(index) = self
            .instances
            .iter()
            .position(|instance| instance.record.profile_id == profile_id)
        else {
            return Response::error(
                request.id,
                ErrorCode::NotFound,
                "no running sandbox for profile",
            );
        };
        if let Err(error) = self.require_instance_session(connection_id, &self.instances[index]) {
            return Self::error_response(request.id, error);
        }
        if self.instances[index].record.launch_mode != crate::model::LaunchMode::Isolated {
            return Response::error(
                request.id,
                ErrorCode::Invalid,
                "switching applies only to isolated sandboxes",
            );
        }
        match self.instances[index].record.state {
            InstanceState::Locked => match self.restore_locked_instance(index) {
                Ok(()) => Response::ok(request.id, json!({"ok": true})),
                Err(error) => Self::error_response(request.id, error),
            },
            InstanceState::Running => {
                let session_id = self.instances[index].record.session_id;
                let desktop_name = self.instances[index].record.desktop_name.clone();
                match self.send_session_command(
                    session_id,
                    "switch_desktop",
                    json!({"name": desktop_name}),
                ) {
                    Ok(_) => Response::ok(request.id, json!({"ok": true})),
                    Err(error) => Self::error_response(request.id, error),
                }
            }
            _ => Response::error(
                request.id,
                ErrorCode::NotFound,
                "no running sandbox for profile",
            ),
        }
    }

    /// Session lock/disconnect/logoff marks every running isolated instance Locked.
    pub fn lock_all_for_session_event(&mut self) -> usize {
        let locked = applock::apply_session_lock(&mut self.instances);
        if locked == 0 {
            return 0;
        }
        let locked_ids: Vec<String> = self
            .instances
            .iter()
            .filter(|instance| instance.record.state == InstanceState::Locked)
            .map(|instance| instance.record.profile_id.clone())
            .collect();
        let _ = self.save_instances();
        for session_id in self.session_hosts.keys().copied().collect::<Vec<_>>() {
            let _ = self.send_session_command(session_id, "switch_default", json!({}));
        }
        let event = AuditEvent::new(AuditEventKind::SessionLock, &self.owner_sid, "ok").detail(
            format!("{locked} sandbox instance(s) locked on session change"),
        );
        let _ = self.record_audit(event);
        for profile_id in locked_ids {
            self.broadcast_event(
                crate::ipc::EVENT_LOCK_CHANGED,
                applock::lock_changed_payload(&profile_id, applock::LockState::Locked),
            );
        }
        locked
    }

    pub(crate) fn send_session_command(
        &mut self,
        session_id: u32,
        method: &str,
        params: Value,
    ) -> Result<Value, ServiceError> {
        let Some(conn) = self.session_hosts.get(&session_id).cloned() else {
            return Err(ServiceError::new(
                ErrorCode::SessionUnavailable,
                "session host is unavailable",
            ));
        };
        conn.send_command(method, params)
    }

    fn client_session(&self, connection_id: u64) -> Option<u32> {
        self.connections
            .get(&connection_id)
            .map(|client| client.session_id)
    }

    fn require_instance_session(
        &self,
        connection_id: u64,
        instance: &Instance,
    ) -> Result<(), ServiceError> {
        if let Some(session_id) = self.client_session(connection_id)
            && instance.record.session_id != session_id
        {
            return Err(ServiceError::auth_required(
                "sandbox instance belongs to another session",
            ));
        }
        Ok(())
    }

    /// Locks the instance at `index`, switches to the default desktop and audits the event.
    pub fn lock_instance_at(
        &mut self,
        index: usize,
        idle_ms: Option<u64>,
    ) -> Result<(), ServiceError> {
        let Some(instance) = self.instances.get(index) else {
            return Err(ServiceError::new(
                ErrorCode::NotFound,
                "no running sandbox for profile",
            ));
        };
        if !instance.record.launch_mode.is_isolated() {
            return Err(ServiceError::invalid(
                "AppLock applies only to isolated profiles",
            ));
        }
        if instance.record.state == InstanceState::Locked {
            return Ok(());
        }
        let profile_id = instance.record.profile_id.clone();
        let session_id = instance.record.session_id;
        let pid = instance.record.pid;
        crate::debug_log(&format!(
            "applock: locking profile={profile_id} pid={pid} idle_ms={idle_ms:?}"
        ));
        self.instances[index].record.state = InstanceState::Locked;
        self.save_instances()?;
        if let Some(machine) = self.applock.get_mut(&profile_id) {
            machine.force_locked();
        }
        let switched = self.send_session_command(session_id, "switch_default", json!({}));
        if let Err(error) = switched {
            let event = applock::lock_audit_event(
                &self.owner_sid,
                &profile_id,
                session_id,
                pid,
                idle_ms,
                "failed",
            );
            let _ = self.record_audit(event);
            return Err(error);
        }
        let event =
            applock::lock_audit_event(&self.owner_sid, &profile_id, session_id, pid, idle_ms, "ok");
        self.record_audit(event)?;
        self.broadcast_event(
            crate::ipc::EVENT_LOCK_CHANGED,
            applock::lock_changed_payload(&profile_id, applock::LockState::Locked),
        );
        Ok(())
    }

    /// Locks every running isolated instance of one session (disconnect/logoff/lock events).
    pub fn lock_instances_for_session(&mut self, session_id: u32) -> usize {
        let indexes: Vec<usize> = self
            .instances
            .iter()
            .enumerate()
            .filter(|(_, instance)| {
                instance.record.session_id == session_id
                    && instance.record.launch_mode.is_isolated()
                    && instance.record.state == InstanceState::Running
            })
            .map(|(index, _)| index)
            .collect();
        let mut locked = 0;
        for index in indexes {
            if self.lock_instance_at(index, None).is_ok() {
                locked += 1;
            }
        }
        if locked > 0 {
            let event = AuditEvent::new(AuditEventKind::SessionLock, &self.owner_sid, "ok")
                .session(session_id)
                .detail(format!("{locked} instance(s) locked on session change"));
            let _ = self.record_audit(event);
        }
        locked
    }

    /// Handles Ctrl+Alt+L / Ctrl+Alt+Home requests coming from the session host.
    pub fn hotkey_lock(&mut self, session_id: u32, profile_id: Option<&str>, home: bool) -> bool {
        let target = profile_id
            .and_then(|profile_id| {
                self.instances.iter().position(|instance| {
                    instance.record.profile_id == profile_id
                        && instance.record.session_id == session_id
                        && instance.record.launch_mode.is_isolated()
                        && instance.record.state == InstanceState::Running
                })
            })
            .or_else(|| {
                self.instances.iter().position(|instance| {
                    instance.record.session_id == session_id
                        && instance.record.launch_mode.is_isolated()
                        && instance.record.state == InstanceState::Running
                })
            });
        let Some(index) = target else {
            return false;
        };
        let enabled = self
            .config
            .find_profile(&self.instances[index].record.profile_id)
            .map(|profile| profile.applock.enabled)
            .unwrap_or(self.instances[index].record.applock_enabled);
        if enabled {
            return self.lock_instance_at(index, None).is_ok();
        }
        if home {
            let profile_id = self.instances[index].record.profile_id.clone();
            let session_id = self.instances[index].record.session_id;
            let _ = self.send_session_command(session_id, "switch_default", json!({}));
            let _ = profile_id;
        }
        false
    }

    /// Switches back to a Locked instance's desktop without re-authentication (maximize/restore).
    fn restore_locked_instance(&mut self, index: usize) -> Result<(), ServiceError> {
        let record = self.instances[index].record.clone();
        if record.state != InstanceState::Locked {
            return Ok(());
        }
        if record.launch_mode != crate::model::LaunchMode::Isolated {
            return Err(ServiceError::invalid(
                "only isolated sandboxes can be restored",
            ));
        }
        self.send_session_command(
            record.session_id,
            "switch_desktop",
            json!({"name": record.desktop_name}),
        )?;
        self.instances[index].record.state = InstanceState::Running;
        self.applock.remove(&record.profile_id);
        self.save_instances()?;
        let event = applock::unlock_audit_event(
            &self.owner_sid,
            &record.profile_id,
            record.session_id,
            record.pid,
            "ok",
        );
        let _ = self.record_audit(event);
        self.broadcast_event(
            crate::ipc::EVENT_LOCK_CHANGED,
            applock::lock_changed_payload(&record.profile_id, applock::LockState::Unlocked),
        );
        Ok(())
    }

    /// Leaves an isolated sandbox running on its desktop and returns to the normal desktop.
    pub fn minimize_instance(&mut self, session_id: u32, profile_id: Option<&str>) -> bool {
        let target = profile_id
            .and_then(|profile_id| {
                self.instances.iter().position(|instance| {
                    instance.record.profile_id == profile_id
                        && instance.record.session_id == session_id
                        && instance.record.launch_mode.is_isolated()
                        && matches!(
                            instance.record.state,
                            InstanceState::Running | InstanceState::Locked
                        )
                })
            })
            .or_else(|| {
                self.instances.iter().position(|instance| {
                    instance.record.session_id == session_id
                        && instance.record.launch_mode.is_isolated()
                        && matches!(
                            instance.record.state,
                            InstanceState::Running | InstanceState::Locked
                        )
                })
            });
        let Some(index) = target else {
            return false;
        };
        let session_id = self.instances[index].record.session_id;
        self.send_session_command(session_id, "switch_default", json!({}))
            .is_ok()
    }

    fn mark_restart_required(&mut self, profile_id: &str) -> Result<(), ServiceError> {
        let mut marked = false;
        for instance in &mut self.instances {
            if instance.record.profile_id == profile_id {
                instance.restart_required = true;
                marked = true;
            }
        }
        if marked {
            self.save_instances()?;
        }
        Ok(())
    }

    fn handle_set_permitted_paths(
        &mut self,
        connection_id: u64,
        request: &Request,
        now_ms: u64,
    ) -> Response {
        if let Err(error) = self.grants.check(connection_id, now_ms) {
            return Self::error_response(request.id, error);
        }
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let paths: Vec<String> = match request.params.get("paths").cloned() {
            Some(value) => match serde_json::from_value(value) {
                Ok(paths) => paths,
                Err(error) => {
                    return Response::error(
                        request.id,
                        ErrorCode::Invalid,
                        format!("invalid paths: {error}"),
                    );
                }
            },
            None => Vec::new(),
        };
        if let Err(error) = Self::validate_permitted_paths_list(&paths) {
            return Self::error_response(request.id, error);
        }
        let Some(index) = self
            .config
            .profiles
            .iter()
            .position(|profile| profile.id == profile_id)
        else {
            return Response::error(request.id, ErrorCode::NotFound, "profile not found");
        };
        let previous_paths = self.config.profiles[index].permitted_paths.clone();
        self.config.profiles[index].permitted_paths = paths;
        let profile = self.config.profiles[index].clone();
        if let Err(error) = self.mark_restart_required(profile_id) {
            self.config.profiles[index].permitted_paths = previous_paths;
            return Self::error_response(request.id, error);
        }
        let event = AuditEvent::new(AuditEventKind::ProfileChange, self.owner_sid.clone(), "ok")
            .profile(profile_id)
            .detail("permitted files and directories updated");
        if let Err(error) = self.persist_config(event) {
            self.config.profiles[index].permitted_paths = previous_paths;
            return Self::error_response(request.id, error);
        }
        let keep_paths = Self::kept_grant_paths(&profile);
        if let Err(error) = self.revoke_stale_grants(&profile, &keep_paths) {
            if let Some(stored) = self.config.profiles.get_mut(index) {
                stored.cleanup_required = true;
            }
            let _ = self.store.save_config(&self.config);
            return Self::error_response(request.id, error);
        }
        Response::ok(request.id, json!({"profile": profile}))
    }

    fn handle_set_api_bind(
        &mut self,
        connection_id: u64,
        request: &Request,
        now_ms: u64,
    ) -> Response {
        if let Err(error) = self.grants.check(connection_id, now_ms) {
            return Self::error_response(request.id, error);
        }
        let Some(raw) = request.params.get("api_bind").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "api_bind is required");
        };
        let address = raw.trim().to_string();
        if address.parse::<std::net::SocketAddr>().is_err() {
            return Response::error(
                request.id,
                ErrorCode::Invalid,
                "API bind must be IP:port, for example 127.0.0.1:8765",
            );
        }
        let base_url = request
            .params
            .get("remote_base_url")
            .and_then(Value::as_str)
            .map(|value| value.trim().trim_end_matches('/').to_string())
            .unwrap_or_else(|| self.config.remote_base_url.clone());
        let previous_address = self.config.api_bind.clone();
        let previous_base_url = self.config.remote_base_url.clone();
        if address != previous_address || base_url != previous_base_url {
            self.config.api_bind = address.clone();
            self.config.remote_base_url = base_url.clone();
            if let Err(error) = self.config.validate() {
                self.config.api_bind = previous_address;
                self.config.remote_base_url = previous_base_url;
                return Response::error(request.id, ErrorCode::Invalid, error);
            }
            let event = AuditEvent::new(AuditEventKind::ProfileChange, self.actor(), "ok")
                .detail("API bind or remote URL base updated");
            if let Err(error) = self.persist_config(event) {
                self.config.api_bind = previous_address;
                self.config.remote_base_url = previous_base_url;
                return Self::error_response(request.id, error);
            }
            if address != previous_address {
                crate::api::request_api_rebind(&address);
            }
        }
        Response::ok(
            request.id,
            json!({"api_bind": address, "remote_base_url": self.config.remote_base_url}),
        )
    }

    fn handle_set_network(
        &mut self,
        connection_id: u64,
        request: &Request,
        now_ms: u64,
    ) -> Response {
        if let Err(error) = self.grants.check(connection_id, now_ms) {
            return Self::error_response(request.id, error);
        }
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let policy: crate::model::NetworkPolicy = match request
            .params
            .get("policy")
            .cloned()
            .ok_or_else(|| "policy is required".to_string())
            .and_then(|value| serde_json::from_value(value).map_err(|error| error.to_string()))
        {
            Ok(policy) => policy,
            Err(message) => {
                return Response::error(request.id, ErrorCode::Invalid, message);
            }
        };
        let endpoints: Vec<crate::model::EndpointRule> = match request.params.get("endpoints") {
            Some(value) => match serde_json::from_value(value.clone()) {
                Ok(endpoints) => endpoints,
                Err(error) => {
                    return Response::error(
                        request.id,
                        ErrorCode::Invalid,
                        format!("invalid network endpoints: {error}"),
                    );
                }
            },
            None => Vec::new(),
        };
        if endpoints.len() > crate::network::MAX_ENDPOINTS {
            return Response::error(
                request.id,
                ErrorCode::Invalid,
                format!(
                    "at most {} network endpoints are allowed",
                    crate::network::MAX_ENDPOINTS
                ),
            );
        }
        for endpoint in &endpoints {
            if let Err(message) = endpoint.validate() {
                return Response::error(request.id, ErrorCode::Invalid, message);
            }
        }
        let Some(index) = self
            .config
            .profiles
            .iter()
            .position(|profile| profile.id == profile_id)
        else {
            return Response::error(request.id, ErrorCode::NotFound, "profile not found");
        };
        self.config.profiles[index].network_policy = policy;
        self.config.profiles[index].network_endpoints = endpoints;
        let profile = self.config.profiles[index].clone();
        if let Err(error) = self.mark_restart_required(profile_id) {
            return Self::error_response(request.id, error);
        }
        let event = AuditEvent::new(AuditEventKind::ProfileChange, self.owner_sid.clone(), "ok")
            .profile(profile_id)
            .detail("network policy updated");
        if let Err(error) = self.persist_config(event) {
            return Self::error_response(request.id, error);
        }
        Response::ok(request.id, json!({"profile": profile}))
    }

    fn audit_policy_failure(&self, profile_id: &str, detail: &str) {
        let event = AuditEvent::new(AuditEventKind::PolicyFailure, "system", "failed")
            .profile(profile_id)
            .detail(detail);
        let _ = self.record_audit(event);
    }

    fn handle_launch(&mut self, connection_id: u64, request: &Request, now_ms: u64) -> Response {
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let Some(session_id) = request
            .params
            .get("session_id")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
        else {
            return Response::error(request.id, ErrorCode::Invalid, "session_id is required");
        };
        match self.client_session(connection_id) {
            Some(client_session) if client_session == session_id => {}
            Some(_) => {
                return Response::error(
                    request.id,
                    ErrorCode::SessionUnavailable,
                    "launch session does not match the authenticated client session",
                );
            }
            None => {
                return Response::error(
                    request.id,
                    ErrorCode::AuthRequired,
                    "launch requires an authenticated client session",
                );
            }
        }
        let Some(profile_index) = self
            .config
            .profiles
            .iter()
            .position(|profile| profile.id == profile_id)
        else {
            return Response::error(request.id, ErrorCode::NotFound, "profile not found");
        };
        let mut profile = self.config.profiles[profile_index].clone();
        if profile.is_isolated() {
            let profile_guid = crate::sandbox::normalize_profile_guid(&profile);
            if needs_fresh_sandbox_guid(&self.store, &profile_guid) {
                // A previous first provision may have failed before metadata was written,
                // leaving an unusable AppContainer name. Assign fresh per-sandbox storage so the
                // next launch can recover without requiring the user to re-add the profile.
                let previous_guid = profile.sandbox_guid.clone();
                let Ok(guid) = new_guid() else {
                    return Response::error(
                        request.id,
                        ErrorCode::Internal,
                        "cannot allocate sandbox storage",
                    );
                };
                profile.sandbox_guid = Some(guid);
                self.config.profiles[profile_index].sandbox_guid = profile.sandbox_guid.clone();
                if let Err(error) = self.store.save_config(&self.config) {
                    self.config.profiles[profile_index].sandbox_guid = previous_guid;
                    return Response::error(
                        request.id,
                        ErrorCode::Internal,
                        format!("cannot persist sandbox storage: {error}"),
                    );
                }
            }
        }
        if profile.cleanup_required {
            return Response::error(
                request.id,
                ErrorCode::Conflict,
                "sandbox cleanup is required before launch",
            );
        }
        if let Some(existing) = self
            .instances
            .iter()
            .find(|instance| instance.record.profile_id == profile_id)
            .cloned()
        {
            let attaches_screen = existing.record.launch_mode == crate::model::LaunchMode::Isolated
                && matches!(
                    existing.record.state,
                    InstanceState::Running | InstanceState::Locked
                );
            if attaches_screen && let Err(error) = self.grants.check(connection_id, now_ms) {
                return Self::error_response(request.id, error);
            }
            match existing.record.state {
                InstanceState::Locked => {
                    let Some(index) = self
                        .instances
                        .iter()
                        .position(|instance| instance.record.profile_id == profile_id)
                    else {
                        return Response::error(
                            request.id,
                            ErrorCode::NotFound,
                            "no running sandbox for profile",
                        );
                    };
                    if let Err(error) = self.restore_locked_instance(index) {
                        return Self::error_response(request.id, error);
                    }
                    return Response::ok(
                        request.id,
                        json!({"instance": self.instances[index].record}),
                    );
                }
                InstanceState::Running => {
                    if existing.record.launch_mode == crate::model::LaunchMode::Isolated {
                        let session_id = existing.record.session_id;
                        let desktop_name = existing.record.desktop_name.clone();
                        if let Err(error) = self.send_session_command(
                            session_id,
                            "switch_desktop",
                            json!({"name": desktop_name}),
                        ) {
                            return Self::error_response(request.id, error);
                        }
                    }
                    return Response::ok(request.id, json!({"instance": existing}));
                }
                InstanceState::Stopped | InstanceState::TerminatedUnauthorized => {
                    self.instances.retain(|instance| {
                        !(instance.record.profile_id == profile_id
                            && matches!(
                                instance.record.state,
                                InstanceState::Stopped | InstanceState::TerminatedUnauthorized
                            ))
                    });
                    self.processes.remove(profile_id);
                }
            }
        }
        if profile.launch_mode == crate::model::LaunchMode::Isolated
            && profile.identity_mode == Some(IdentityMode::DedicatedUser)
            && (profile.dedicated_user_sid.is_none() || profile.dedicated_user_name.is_none())
        {
            self.audit_policy_failure(profile_id, "dedicated user is not provisioned");
            return Response::error(
                request.id,
                ErrorCode::IdentityFailed,
                "dedicated user is not provisioned; update the profile to provision it",
            );
        }
        let instance_number = self
            .instances
            .iter()
            .filter(|instance| instance.record.profile_id == profile_id)
            .map(|instance| instance.instance_number)
            .max()
            .unwrap_or(0)
            + 1;
        let instance_id = match new_guid() {
            Ok(guid) => guid,
            Err(error) => return Self::error_response(request.id, error),
        };
        let context = LaunchContext {
            owner_sid: self.owner_sid.clone(),
            session_id,
            user_profile: launcher::user_profile_directory(session_id),
            instance_id,
            instance_number,
            start_time: rfc3339_utc(SystemTime::now()),
        };
        let plan = match launcher::plan_launch(&profile, &context) {
            Ok(plan) => plan,
            Err(error) => {
                self.audit_policy_failure(profile_id, &error.message);
                return Response::error(request.id, error.code, error.message);
            }
        };
        crate::debug_log(&format!(
            "handle_launch: profile={} isolated={}",
            profile.id,
            profile.is_isolated()
        ));
        let store = self.store.clone();
        let isolated = profile.is_isolated();
        let launch_result = {
            let core_cell = std::cell::RefCell::new(&mut *self);
            let profile_for_desktop = profile.id.clone();
            let profile_name_for_desktop = profile.name.clone();
            let mut on_desktop = |desktop: &str,
                                  package_sid: &str,
                                  logon_sid: &str|
             -> Result<(), launcher::LaunchError> {
                core_cell
                    .borrow_mut()
                    .send_session_command(
                        session_id,
                        "create_desktop",
                        json!({
                            "name": desktop,
                            "package_sid": package_sid,
                            "logon_sid": logon_sid,
                            "profile_id": profile_for_desktop,
                            "profile_name": profile_name_for_desktop,
                        }),
                    )
                    .map(|_| ())
                    .map_err(|error| launcher::LaunchError::new(error.code, error.message))
            };
            let profile_for_broker = profile.id.clone();
            let mut before_resume = |pid: u32| -> Result<(), launcher::LaunchError> {
                core_cell
                    .borrow_mut()
                    .send_session_command(
                        session_id,
                        "start_registry_broker",
                        json!({"profile_id": profile_for_broker}),
                    )
                    .map_err(|error| launcher::LaunchError::new(error.code, error.message))?;
                // The process is about to resume; authorize it before the monitor can observe it.
                core_cell
                    .borrow_mut()
                    .pending_launches
                    .push((pid, profile_for_broker.clone()));
                Ok(())
            };
            if isolated {
                launcher::launch_isolated(
                    &plan,
                    &profile,
                    &context,
                    &store,
                    &mut on_desktop,
                    &mut before_resume,
                )
            } else {
                launcher::launch_launcher_only(&plan)
            }
        };
        crate::debug_log("handle_launch: launcher returned");
        let launched = match launch_result {
            Ok(launched) => launched,
            Err(error) => {
                crate::debug_log(&format!("handle_launch: launcher error {}", error.message));
                self.pending_launches
                    .retain(|(_, pending_profile)| pending_profile != profile_id);
                if isolated {
                    let _ = self.send_session_command(
                        session_id,
                        "stop_registry_broker",
                        json!({"profile_id": profile.id}),
                    );
                    let _ = self.send_session_command(
                        session_id,
                        "destroy_desktop",
                        json!({"name": plan.desktop_name}),
                    );
                }
                self.audit_policy_failure(profile_id, &error.message);
                return Response::error(request.id, error.code, error.message);
            }
        };
        if isolated
            && let Err(error) = self.send_session_command(
                session_id,
                "switch_desktop",
                json!({"name": plan.desktop_name}),
            )
        {
            self.pending_launches
                .retain(|(pid, _)| *pid != launched.pid);
            launched.terminate_tree(launcher::GRACEFUL_TERMINATE_TIMEOUT_MS);
            let _ = self.send_session_command(
                session_id,
                "stop_registry_broker",
                json!({"profile_id": profile.id}),
            );
            let _ = self.send_session_command(session_id, "switch_default", json!({}));
            let _ = self.send_session_command(
                session_id,
                "destroy_desktop",
                json!({"name": plan.desktop_name}),
            );
            self.audit_policy_failure(profile_id, &error.message);
            return Self::error_response(request.id, error);
        }
        let mut record = launcher::build_launch_record(&plan, launched.pid);
        record.appcontainer_sid = launched.appcontainer_package_sid.clone();
        let instance = Instance {
            record,
            instance_number,
            restart_required: false,
        };
        self.instances.push(instance.clone());
        self.processes.insert(profile_id.to_string(), launched);
        self.pending_launches
            .retain(|(pid, _)| *pid != instance.record.pid);
        self.applock.insert(
            profile.id.clone(),
            applock::AppLockMachine::new(
                profile.id.clone(),
                profile.applock.enabled,
                profile.applock.idle_timeout_ms,
            ),
        );
        if let Err(error) = self.save_instances() {
            if let Some(process) = self.processes.remove(profile_id) {
                process.terminate_tree(launcher::GRACEFUL_TERMINATE_TIMEOUT_MS);
            }
            self.instances
                .retain(|item| item.record.profile_id != profile_id);
            self.applock.remove(profile_id);
            if isolated {
                let _ = self.send_session_command(
                    session_id,
                    "stop_registry_broker",
                    json!({"profile_id": profile.id}),
                );
                let _ = self.send_session_command(session_id, "switch_default", json!({}));
                let _ = self.send_session_command(
                    session_id,
                    "destroy_desktop",
                    json!({"name": plan.desktop_name}),
                );
            }
            return Self::error_response(request.id, error);
        }
        let event = AuditEvent::new(AuditEventKind::Launch, self.owner_sid.clone(), "ok")
            .profile(profile_id)
            .session(session_id)
            .pid(instance.record.pid)
            .detail(if isolated {
                "launched isolated"
            } else {
                "launched launcher-only"
            });
        if let Err(error) = self.record_audit(event) {
            if let Some(process) = self.processes.remove(profile_id) {
                process.terminate_tree(launcher::GRACEFUL_TERMINATE_TIMEOUT_MS);
            }
            self.instances
                .retain(|item| item.record.profile_id != profile_id);
            self.applock.remove(profile_id);
            let _ = self.save_instances();
            if isolated {
                let _ = self.send_session_command(
                    session_id,
                    "stop_registry_broker",
                    json!({"profile_id": profile.id}),
                );
                let _ = self.send_session_command(session_id, "switch_default", json!({}));
                let _ = self.send_session_command(
                    session_id,
                    "destroy_desktop",
                    json!({"name": plan.desktop_name}),
                );
            }
            return Self::error_response(request.id, error);
        }
        Response::ok(request.id, json!({"instance": instance}))
    }

    fn handle_terminate(&mut self, connection_id: u64, request: &Request) -> Response {
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let Some(index) = self
            .instances
            .iter()
            .position(|instance| instance.record.profile_id == profile_id)
        else {
            return Response::error(
                request.id,
                ErrorCode::NotFound,
                "no running instance for profile",
            );
        };
        if let Err(error) = self.require_instance_session(connection_id, &self.instances[index]) {
            return Self::error_response(request.id, error);
        }
        match self.terminate_instance(index, "terminated process tree") {
            Ok(()) => Response::ok(request.id, json!({"ok": true})),
            Err(error) => Self::error_response(request.id, error),
        }
    }

    fn terminate_instance(&mut self, index: usize, detail: &str) -> Result<(), ServiceError> {
        let mut instance = self.instances.remove(index);
        let profile_id = instance.record.profile_id.clone();
        let process = self.processes.remove(&profile_id);
        let isolated = instance.record.launch_mode.is_isolated();
        if isolated {
            let profile_id_for_stop = instance.record.profile_id.clone();
            let _ = self.send_session_command(
                instance.record.session_id,
                "stop_registry_broker",
                json!({"profile_id": profile_id_for_stop}),
            );
        }
        if let Some(process) = &process {
            process.terminate_tree(launcher::GRACEFUL_TERMINATE_TIMEOUT_MS);
        }
        self.applock.remove(&profile_id);
        if isolated {
            let desktop = instance.record.desktop_name.clone();
            let _ =
                self.send_session_command(instance.record.session_id, "switch_default", json!({}));
            let _ = self.send_session_command(
                instance.record.session_id,
                "destroy_desktop",
                json!({"name": desktop}),
            );
        }
        // Drop after the broker stops so the dedicated profile can be unloaded cleanly.
        drop(process);
        instance.record.state = InstanceState::Stopped;
        instance.record.terminal_status = Some("terminated".into());
        if let Err(error) = self.append_history(&instance) {
            self.instances.insert(index, instance);
            let _ = self.save_instances();
            return Err(ServiceError::new(error.code, error.message));
        }
        if let Err(error) = self.save_instances() {
            return Err(ServiceError::new(error.code, error.message));
        }
        let event = AuditEvent::new(AuditEventKind::Terminate, self.owner_sid.clone(), "ok")
            .profile(profile_id)
            .session(instance.record.session_id)
            .pid(instance.record.pid)
            .detail(detail);
        if let Err(error) = self.record_audit(event) {
            return Err(ServiceError::new(error.code, error.message));
        }
        Ok(())
    }

    /// Terminates the isolated sandbox from its on-desktop control bar without a password.
    pub fn bar_terminate(&mut self, session_id: u32, profile_id: Option<&str>) -> bool {
        let target = profile_id
            .and_then(|profile_id| {
                self.instances.iter().position(|instance| {
                    instance.record.profile_id == profile_id
                        && instance.record.session_id == session_id
                        && instance.record.launch_mode.is_isolated()
                })
            })
            .or_else(|| {
                self.instances.iter().position(|instance| {
                    instance.record.session_id == session_id
                        && instance.record.launch_mode.is_isolated()
                })
            });
        let Some(index) = target else {
            return false;
        };
        self.terminate_instance(index, "terminated from sandbox control bar")
            .is_ok()
    }

    fn sandbox_storage(
        &self,
        profile: &Profile,
    ) -> Result<(std::path::PathBuf, crate::sandbox::SandboxMetadata), ServiceError> {
        let profile_guid = sandbox::normalize_profile_guid(profile);
        let metadata = sandbox::read_sandbox_metadata(&self.store, &profile_guid)
            .map_err(|error| ServiceError::new(error.code, error.message))?
            .ok_or_else(|| {
                ServiceError::new(
                    ErrorCode::NotFound,
                    "sandbox storage is not initialized; launch the application once first",
                )
            })?;
        Ok((std::path::PathBuf::from(&metadata.package_root), metadata))
    }

    fn sandbox_root(&self, profile: &Profile) -> Result<std::path::PathBuf, ServiceError> {
        self.sandbox_storage(profile).map(|(root, _)| root)
    }

    fn handle_open_vfs_browser(
        &mut self,
        connection_id: u64,
        request: &Request,
        now_ms: u64,
    ) -> Response {
        if let Err(error) = self.grants.check(connection_id, now_ms) {
            return Self::error_response(request.id, error);
        }
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let Some(profile) = self.config.find_profile(profile_id).cloned() else {
            return Response::error(request.id, ErrorCode::NotFound, "profile not found");
        };
        if !profile.is_isolated() {
            return Response::error(
                request.id,
                ErrorCode::PolicyFailed,
                "virtual filesystem is only available for isolated profiles",
            );
        }
        let Some(session_id) = self.client_session(connection_id) else {
            return Response::error(
                request.id,
                ErrorCode::SessionUnavailable,
                "VFS browser requires an authenticated interactive session",
            );
        };
        let (root, metadata) = match self.sandbox_storage(&profile) {
            Ok(storage) => storage,
            Err(error) => return Self::error_response(request.id, error),
        };
        if let Err(error) = sandbox::secure_storage_tree_acl(
            &root,
            &metadata.package_sid,
            metadata
                .identity_sid
                .as_deref()
                .filter(|sid| !sid.trim().is_empty())
                .unwrap_or(&self.owner_sid),
            &self.owner_sid,
        ) {
            return Self::error_response(request.id, ServiceError::new(error.code, error.message));
        }
        let requested_path = request
            .params
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("");
        let target = if requested_path.trim().is_empty() {
            root.clone()
        } else {
            match sandbox::confine_sandbox_path(&root, requested_path) {
                Ok(path) => path,
                Err(error) => {
                    return Self::error_response(
                        request.id,
                        ServiceError::new(error.code, error.message),
                    );
                }
            }
        };
        if !target.is_dir() {
            return Response::error(
                request.id,
                ErrorCode::PolicyFailed,
                "Explorer++ can only open a VFS directory",
            );
        }
        let installation = match crate::explorer::ensure_explorer_installed(&self.store) {
            Ok(installation) => installation,
            Err(error) => {
                return Self::error_response(
                    request.id,
                    ServiceError::new(error.code, error.message),
                );
            }
        };
        let token = match launcher::requesting_user_token(session_id, &self.owner_sid) {
            Ok(token) => token,
            Err(error) => {
                return Response::error(request.id, error.code, error.message);
            }
        };
        let working_directory = target.clone();
        let launched = match launcher::launch_host_program(
            &installation.executable,
            &[target.to_string_lossy().into_owned()],
            &working_directory,
            &token,
            &self.owner_sid,
            session_id,
        ) {
            Ok(launched) => launched,
            Err(error) => {
                return Response::error(request.id, error.code, error.message);
            }
        };
        let pid = launched.pid;
        self.browser_processes.push(launched);
        let event = AuditEvent::new(AuditEventKind::VfsBrowser, self.owner_sid.clone(), "ok")
            .profile(profile_id)
            .session(session_id)
            .pid(pid)
            .detail(if installation.downloaded {
                "downloaded Explorer++ and opened the VFS browser"
            } else {
                "opened the VFS browser in Explorer++"
            });
        if let Err(error) = self.record_audit(event) {
            return Self::error_response(request.id, error);
        }
        Response::ok(
            request.id,
            json!({
                "pid": pid,
                "executable": installation.executable.to_string_lossy(),
                "downloaded": installation.downloaded,
                "target": target.to_string_lossy(),
            }),
        )
    }

    pub fn resolve_remote_profile_id(&self, identifier: &str) -> Result<String, ServiceError> {
        let identifier = identifier.trim();
        if identifier.is_empty() {
            return Err(ServiceError::new(
                ErrorCode::Invalid,
                "profile_id is required",
            ));
        }
        if let Some(profile) = self.config.find_profile(identifier) {
            return Ok(profile.id.clone());
        }
        let matches: Vec<&Profile> = self
            .config
            .profiles
            .iter()
            .filter(|profile| profile.name.eq_ignore_ascii_case(identifier))
            .collect();
        match matches.as_slice() {
            [profile] => Ok(profile.id.clone()),
            [] => Err(ServiceError::new(ErrorCode::NotFound, "profile not found")),
            _ => Err(ServiceError::new(
                ErrorCode::Conflict,
                "profile name is ambiguous; use the application id",
            )),
        }
    }

    fn handle_remote_start(
        &mut self,
        connection_id: u64,
        request: &Request,
        now_ms: u64,
    ) -> Response {
        if let Err(error) = self.grants.check(connection_id, now_ms) {
            return Self::error_response(request.id, error);
        }
        let Some(identifier) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let profile_id = match self.resolve_remote_profile_id(identifier) {
            Ok(profile_id) => profile_id,
            Err(error) => return Self::error_response(request.id, error),
        };
        let Some(profile) = self.config.find_profile(&profile_id).cloned() else {
            return Response::error(request.id, ErrorCode::NotFound, "profile not found");
        };
        if !profile.is_isolated() {
            return Response::error(
                request.id,
                ErrorCode::PolicyFailed,
                "remote display is only available for isolated profiles",
            );
        }
        let Some(index) = self.instances.iter().position(|instance| {
            instance.record.profile_id == profile_id
                && instance.record.state == InstanceState::Running
        }) else {
            return Response::error(
                request.id,
                ErrorCode::Conflict,
                "launch and unlock the sandbox before opening remote display",
            );
        };
        let session_id = self.instances[index].record.session_id;
        let desktop_name = self.instances[index].record.desktop_name.clone();
        self.stop_remote_sessions();
        if let Err(error) =
            self.send_session_command(session_id, "switch_desktop", json!({"name": desktop_name}))
        {
            return Self::error_response(request.id, error);
        }
        if let Err(error) = self.send_session_command(
            session_id,
            "remote_begin",
            json!({"desktop_name": desktop_name}),
        ) {
            let _ = self.send_session_command(session_id, "switch_default", json!({}));
            return Self::error_response(request.id, error);
        }
        let token = match crate::session::generate_nonce() {
            Ok(token) => token,
            Err(message) => {
                let _ = self.send_session_command(session_id, "switch_default", json!({}));
                return Response::error(request.id, ErrorCode::Internal, message);
            }
        };
        self.remote_sessions.insert(
            token.clone(),
            RemoteSession {
                profile_id: profile_id.clone(),
                session_id,
                desktop_name: desktop_name.clone(),
                expires_at: now_ms.saturating_add(crate::remote::REMOTE_TOKEN_TTL_MS),
                last_activity_at: now_ms,
            },
        );
        let event = AuditEvent::new(AuditEventKind::Remote, self.owner_sid.clone(), "ok")
            .profile(profile_id.clone())
            .session(session_id)
            .detail("started per-container web remote display");
        if let Err(error) = self.record_audit(event) {
            return Self::error_response(request.id, error);
        }
        Response::ok(
            request.id,
            json!({
                "token": token,
                "profile_id": profile_id,
                "desktop": desktop_name,
                "frame_interval_ms": crate::remote::REMOTE_FRAME_INTERVAL_MS,
                "remote_url": crate::remote::remote_url(
                    &self.config.api_bind,
                    &self.config.remote_base_url,
                    &profile_id
                ),
            }),
        )
    }

    fn stop_remote_sessions(&mut self) {
        let sessions: Vec<RemoteSession> = self
            .remote_sessions
            .drain()
            .map(|(_, value)| value)
            .collect();
        for session in sessions {
            let _ = self.send_session_command(
                session.session_id,
                "remote_end",
                json!({"desktop_name": session.desktop_name}),
            );
        }
    }

    fn validate_remote_session(
        &mut self,
        profile_id: &str,
        token: &str,
    ) -> Result<RemoteSession, ServiceError> {
        let now = now_ms();
        let expired: Vec<RemoteSession> = self
            .remote_sessions
            .iter()
            .filter(|(_, session)| {
                session.expires_at <= now
                    || now.saturating_sub(session.last_activity_at)
                        >= crate::remote::REMOTE_IDLE_TIMEOUT_MS
            })
            .map(|(_, session)| session.clone())
            .collect();
        self.remote_sessions.retain(|_, session| {
            session.expires_at > now
                && now.saturating_sub(session.last_activity_at)
                    < crate::remote::REMOTE_IDLE_TIMEOUT_MS
        });
        for session in expired {
            let _ = self.send_session_command(
                session.session_id,
                "remote_end",
                json!({"desktop_name": session.desktop_name}),
            );
        }
        let session = self.remote_sessions.get(token).cloned().ok_or_else(|| {
            ServiceError::new(
                ErrorCode::AuthRequired,
                "remote display token is invalid or expired",
            )
        })?;
        let identifier_matches = session.profile_id == profile_id
            || self
                .resolve_remote_profile_id(profile_id)
                .map(|resolved| resolved == session.profile_id)
                .unwrap_or(false);
        if !identifier_matches {
            return Err(ServiceError::new(
                ErrorCode::AuthRequired,
                "remote display token does not belong to this container",
            ));
        }
        let profile_id = session.profile_id.as_str();
        let running = self.instances.iter().any(|instance| {
            instance.record.profile_id == profile_id
                && instance.record.session_id == session.session_id
                && instance.record.desktop_name == session.desktop_name
                && instance.record.state == InstanceState::Running
        });
        if !running {
            return Err(ServiceError::new(
                ErrorCode::Conflict,
                "sandbox is no longer running or is locked",
            ));
        }
        Ok(session)
    }

    pub fn remote_validate_request(
        &mut self,
        profile_id: &str,
        token: &str,
    ) -> Result<RemoteSession, ServiceError> {
        self.validate_remote_session(profile_id, token)
    }

    pub fn remote_frame_request(
        &mut self,
        profile_id: &str,
        token: &str,
    ) -> Result<RemoteFrame, ServiceError> {
        let session = self.validate_remote_session(profile_id, token)?;
        let value = self.send_session_command(
            session.session_id,
            "remote_frame",
            json!({"desktop_name": session.desktop_name}),
        )?;
        let changed = value
            .get("changed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let data = if changed {
            let encoded = value
                .get("data")
                .and_then(Value::as_str)
                .ok_or_else(|| ServiceError::internal("remote frame response is missing data"))?;
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|_| ServiceError::internal("remote frame is not valid base64"))?
        } else {
            Vec::new()
        };
        let width = value
            .get("width")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .unwrap_or(0);
        let height = value
            .get("height")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .unwrap_or(0);
        Ok(RemoteFrame {
            data,
            width,
            height,
            changed,
        })
    }

    pub fn remote_input_request(
        &mut self,
        profile_id: &str,
        token: &str,
        event: Value,
    ) -> Result<(), ServiceError> {
        let session = self.validate_remote_session(profile_id, token)?;
        self.send_session_command(
            session.session_id,
            "remote_input",
            json!({"desktop_name": session.desktop_name, "event": event}),
        )?;
        if let Some(remote) = self.remote_sessions.get_mut(token) {
            remote.last_activity_at = now_ms();
        }
        Ok(())
    }

    pub fn remote_clipboard_request(
        &mut self,
        profile_id: &str,
        token: &str,
    ) -> Result<String, ServiceError> {
        let session = self.validate_remote_session(profile_id, token)?;
        let value = self.send_session_command(
            session.session_id,
            "remote_clipboard",
            json!({"desktop_name": session.desktop_name}),
        )?;
        Ok(value
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string())
    }

    pub fn remote_end_request(
        &mut self,
        profile_id: &str,
        token: &str,
    ) -> Result<(), ServiceError> {
        let session = self.validate_remote_session(profile_id, token)?;
        self.remote_sessions.remove(token);
        let _ = self.send_session_command(
            session.session_id,
            "remote_end",
            json!({"desktop_name": session.desktop_name}),
        );
        Ok(())
    }

    fn handle_vfs_list(&mut self, connection_id: u64, request: &Request, now_ms: u64) -> Response {
        if let Err(error) = self.grants.check(connection_id, now_ms) {
            return Self::error_response(request.id, error);
        }
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let Some(profile) = self.config.find_profile(profile_id).cloned() else {
            return Response::error(request.id, ErrorCode::NotFound, "profile not found");
        };
        if !profile.is_isolated() {
            return Response::error(
                request.id,
                ErrorCode::PolicyFailed,
                "virtual filesystem is only available for isolated profiles",
            );
        }
        let root = match self.sandbox_root(&profile) {
            Ok(root) => root,
            Err(error) => return Self::error_response(request.id, error),
        };
        let path = request
            .params
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("");
        match sandbox::vfs_list(&root, path) {
            Ok(entries) => {
                let entries = serde_json::to_value(entries).unwrap_or_else(|_| json!([]));
                Response::ok(request.id, json!({"entries": entries}))
            }
            Err(error) => Response::error(request.id, error.code, error.message),
        }
    }

    fn handle_vfs_read(&mut self, connection_id: u64, request: &Request, now_ms: u64) -> Response {
        if let Err(error) = self.grants.check(connection_id, now_ms) {
            return Self::error_response(request.id, error);
        }
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let Some(path) = request.params.get("path").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "path is required");
        };
        let Some(profile) = self.config.find_profile(profile_id).cloned() else {
            return Response::error(request.id, ErrorCode::NotFound, "profile not found");
        };
        if !profile.is_isolated() {
            return Response::error(
                request.id,
                ErrorCode::PolicyFailed,
                "virtual filesystem is only available for isolated profiles",
            );
        }
        let root = match self.sandbox_root(&profile) {
            Ok(root) => root,
            Err(error) => return Self::error_response(request.id, error),
        };
        match sandbox::vfs_read_text(&root, path) {
            Ok(content) => Response::ok(request.id, json!({"content": content})),
            Err(error) => Response::error(request.id, error.code, error.message),
        }
    }

    fn handle_vfs_write(&mut self, connection_id: u64, request: &Request, now_ms: u64) -> Response {
        if let Err(error) = self.grants.check(connection_id, now_ms) {
            return Self::error_response(request.id, error);
        }
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let Some(path) = request.params.get("path").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "path is required");
        };
        let Some(content) = request.params.get("content").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "content is required");
        };
        let Some(profile) = self.config.find_profile(profile_id).cloned() else {
            return Response::error(request.id, ErrorCode::NotFound, "profile not found");
        };
        if !profile.is_isolated() {
            return Response::error(
                request.id,
                ErrorCode::PolicyFailed,
                "virtual filesystem is only available for isolated profiles",
            );
        }
        let root = match self.sandbox_root(&profile) {
            Ok(root) => root,
            Err(error) => return Self::error_response(request.id, error),
        };
        if let Err(error) = sandbox::vfs_write_text(&root, path, content) {
            return Response::error(request.id, error.code, error.message);
        }
        let event = AuditEvent::new(AuditEventKind::ProfileChange, self.owner_sid.clone(), "ok")
            .profile(profile_id)
            .detail(format!("virtual filesystem file saved: {path}"));
        if let Err(error) = self.record_audit(event) {
            return Self::error_response(request.id, error);
        }
        Response::ok(request.id, json!({"ok": true}))
    }

    fn handle_vfs_import(
        &mut self,
        connection_id: u64,
        request: &Request,
        now_ms: u64,
    ) -> Response {
        if let Err(error) = self.grants.check(connection_id, now_ms) {
            return Self::error_response(request.id, error);
        }
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let Some(path) = request.params.get("path").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "path is required");
        };
        let Some(source_path) = request.params.get("source_path").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "source_path is required");
        };
        let Some(profile) = self.config.find_profile(profile_id).cloned() else {
            return Response::error(request.id, ErrorCode::NotFound, "profile not found");
        };
        if !profile.is_isolated() {
            return Response::error(
                request.id,
                ErrorCode::PolicyFailed,
                "virtual filesystem is only available for isolated profiles",
            );
        }
        let root = match self.sandbox_root(&profile) {
            Ok(root) => root,
            Err(error) => return Self::error_response(request.id, error),
        };
        if let Err(error) = sandbox::vfs_import(&root, path, std::path::Path::new(source_path)) {
            return Response::error(request.id, error.code, error.message);
        }
        let event = AuditEvent::new(AuditEventKind::ProfileChange, self.owner_sid.clone(), "ok")
            .profile(profile_id)
            .detail("virtual filesystem file imported");
        if let Err(error) = self.record_audit(event) {
            return Self::error_response(request.id, error);
        }
        Response::ok(request.id, json!({"ok": true}))
    }

    fn handle_backup_sandbox(
        &mut self,
        connection_id: u64,
        request: &Request,
        _now_ms: u64,
    ) -> Response {
        if let Err(error) = self.grants.check(connection_id, _now_ms) {
            return Self::error_response(request.id, error);
        }
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let Some(profile) = self
            .config
            .profiles
            .iter()
            .find(|profile| profile.id == profile_id)
            .cloned()
        else {
            return Response::error(request.id, ErrorCode::NotFound, "profile not found");
        };
        if !profile.is_isolated() {
            return Response::error(
                request.id,
                ErrorCode::Invalid,
                "only isolated sandboxes can be backed up",
            );
        }
        if self.instances.iter().any(|instance| {
            instance.record.profile_id == profile_id
                && matches!(
                    instance.record.state,
                    InstanceState::Running | InstanceState::Locked
                )
        }) {
            return Response::error(
                request.id,
                ErrorCode::Conflict,
                "stop the sandbox before backing it up",
            );
        }
        let profile_guid = sandbox::normalize_profile_guid(&profile);
        let metadata = match sandbox::read_sandbox_metadata(&self.store, &profile_guid) {
            Ok(Some(metadata)) => metadata,
            Ok(None) => {
                return Response::error(
                    request.id,
                    ErrorCode::Conflict,
                    "sandbox storage is not initialized; launch the application once first",
                );
            }
            Err(error) => {
                return Self::error_response(
                    request.id,
                    ServiceError::new(error.code, error.message),
                );
            }
        };
        let destination = match request
            .params
            .get("destination_path")
            .and_then(Value::as_str)
        {
            Some(path) => std::path::PathBuf::from(path),
            None => {
                let path = crate::backup::default_backup_destination(&self.store, &profile);
                if let Some(parent) = path.parent()
                    && let Err(error) = fs::create_dir_all(parent)
                {
                    return Response::error(
                        request.id,
                        ErrorCode::Internal,
                        format!("cannot create backup directory: {error}"),
                    );
                }
                path
            }
        };
        let secret_blob =
            match crate::identity::SecretsStore::new(&self.store).password_blob(&profile.id) {
                Ok(blob) => blob,
                Err(error) => {
                    return Response::error(request.id, ErrorCode::Internal, error.message);
                }
            };
        let registry_hive = (profile.identity_mode == Some(IdentityMode::ExistingUser))
            .then(|| self.store.sandbox_registry_hive(&profile_guid))
            .filter(|path| path.is_file());
        let package_root = std::path::PathBuf::from(&metadata.package_root);
        let spec = crate::backup::BackupSpec {
            profile: &profile,
            metadata: Some(&metadata),
            package_root: &package_root,
            registry_hive: registry_hive.as_deref(),
            secret_blob,
        };
        match crate::backup::write_backup(&spec, &destination) {
            Ok(summary) => {
                let event = AuditEvent::new(AuditEventKind::Backup, self.owner_sid.clone(), "ok")
                    .profile(profile_id)
                    .detail(format!(
                        "sandbox backed up: {} file(s), {} folder(s), {} byte(s)",
                        summary.files, summary.directories, summary.bytes
                    ));
                if let Err(error) = self.record_audit(event) {
                    return Self::error_response(request.id, error);
                }
                Response::ok(request.id, json!({"backup": summary}))
            }
            Err(error) => {
                Self::error_response(request.id, ServiceError::new(error.code, error.message))
            }
        }
    }

    fn handle_restore_sandbox(
        &mut self,
        connection_id: u64,
        request: &Request,
        now_ms: u64,
    ) -> Response {
        if let Err(error) = self.grants.check(connection_id, now_ms) {
            return Self::error_response(request.id, error);
        }
        let Some(backup_path) = request.params.get("backup_path").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "backup_path is required");
        };
        let backup_path = std::path::PathBuf::from(backup_path);
        let manifest = match crate::backup::read_manifest(&backup_path) {
            Ok(manifest) => manifest,
            Err(error) => {
                return Self::error_response(
                    request.id,
                    ServiceError::new(error.code, error.message),
                );
            }
        };
        let mut restored = manifest.profile.clone();
        if let Err(message) = restored.validate() {
            return Response::error(request.id, ErrorCode::Invalid, message);
        }
        let Some(profile_guid) = restored.sandbox_guid.clone() else {
            return Response::error(
                request.id,
                ErrorCode::Invalid,
                "backup profile has no sandbox GUID",
            );
        };
        if let Err(error) = crate::sandbox::validate_runtime_dlls(&restored.runtime_dlls) {
            return Self::error_response(request.id, ServiceError::new(error.code, error.message));
        }
        let existing_index = self
            .config
            .profiles
            .iter()
            .position(|profile| profile.id == restored.id);
        if self.instances.iter().any(|instance| {
            instance.record.profile_id == restored.id
                && matches!(
                    instance.record.state,
                    InstanceState::Running | InstanceState::Locked
                )
        }) {
            return Response::error(
                request.id,
                ErrorCode::Conflict,
                "stop the sandbox before restoring it",
            );
        }
        if self.config.profiles.iter().any(|profile| {
            profile.id != restored.id
                && profile
                    .sandbox_guid
                    .as_deref()
                    .map(|existing| existing.eq_ignore_ascii_case(&profile_guid))
                    .unwrap_or(false)
        }) {
            return Response::error(
                request.id,
                ErrorCode::Conflict,
                "backup sandbox GUID is already used by another profile",
            );
        }
        let previous_profile = existing_index.map(|index| self.config.profiles[index].clone());
        if let Some(index) = existing_index
            && let Err(error) = self.perform_sandbox_cleanup(index, CleanupMode::Reset, false)
        {
            return Self::error_response(request.id, error);
        }
        restored.cleanup_required = false;
        if let Err(error) =
            crate::backup::stage_pending_restore(&self.store, &profile_guid, &backup_path)
        {
            if let Some(index) = existing_index {
                self.config.profiles[index].cleanup_required = true;
                let _ = self.store.save_config(&self.config);
            }
            return Self::error_response(request.id, ServiceError::new(error.code, error.message));
        }
        let mut dedicated_identity_recreated = false;
        if restored.is_isolated() && restored.identity_mode == Some(IdentityMode::DedicatedUser) {
            match crate::identity::restore_dedicated_user(
                &self.store,
                &mut restored,
                manifest.secret_blob.as_deref(),
            ) {
                Ok(recreated) => dedicated_identity_recreated = recreated,
                Err(error) => {
                    let _ = fs::remove_file(crate::backup::pending_restore_path(
                        &self.store,
                        &profile_guid,
                    ));
                    if let Some(index) = existing_index {
                        self.config.profiles[index].cleanup_required = true;
                        let _ = self.store.save_config(&self.config);
                    }
                    return Response::error(request.id, error.code, error.message);
                }
            }
        }
        let restored_id = restored.id.clone();
        if let Some(index) = existing_index {
            self.config.profiles[index] = restored.clone();
        } else {
            self.config.profiles.push(restored.clone());
        }
        self.config
            .removed_profiles
            .retain(|removed| removed.profile_id != restored_id);
        let detail = if dedicated_identity_recreated {
            format!(
                "sandbox restored from backup; dedicated Windows account {} recreated; VFS will apply on next launch",
                restored.dedicated_user_name.as_deref().unwrap_or("unknown")
            )
        } else {
            "sandbox restored from backup; VFS will apply on next launch".to_string()
        };
        let event = AuditEvent::new(AuditEventKind::Restore, self.owner_sid.clone(), "ok")
            .profile(restored_id.clone())
            .detail(detail);
        if let Err(error) = self.persist_config(event) {
            let _ = fs::remove_file(crate::backup::pending_restore_path(
                &self.store,
                &profile_guid,
            ));
            if dedicated_identity_recreated {
                let _ = crate::identity::remove_dedicated_user(&self.store, &restored);
            }
            if let Some(index) = existing_index {
                if let Some(previous) = previous_profile {
                    self.config.profiles[index] = previous;
                }
            } else {
                self.config.profiles.pop();
            }
            return Self::error_response(request.id, error);
        }
        Response::ok(
            request.id,
            json!({"profile": restored, "pending_vfs": true}),
        )
    }

    fn handle_vfs_delete(
        &mut self,
        connection_id: u64,
        request: &Request,
        now_ms: u64,
    ) -> Response {
        if let Err(error) = self.grants.check(connection_id, now_ms) {
            return Self::error_response(request.id, error);
        }
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let Some(path) = request.params.get("path").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "path is required");
        };
        let Some(profile) = self.config.find_profile(profile_id).cloned() else {
            return Response::error(request.id, ErrorCode::NotFound, "profile not found");
        };
        if !profile.is_isolated() {
            return Response::error(
                request.id,
                ErrorCode::PolicyFailed,
                "virtual filesystem is only available for isolated profiles",
            );
        }
        let root = match self.sandbox_root(&profile) {
            Ok(root) => root,
            Err(error) => return Self::error_response(request.id, error),
        };
        if let Err(error) = sandbox::vfs_delete(&root, path) {
            return Response::error(request.id, error.code, error.message);
        }
        let event = AuditEvent::new(AuditEventKind::ProfileChange, self.owner_sid.clone(), "ok")
            .profile(profile_id)
            .detail("virtual filesystem entry deleted");
        if let Err(error) = self.record_audit(event) {
            return Self::error_response(request.id, error);
        }
        Response::ok(request.id, json!({"ok": true}))
    }

    fn perform_sandbox_cleanup(
        &mut self,
        index: usize,
        mode: CleanupMode,
        delete_user: bool,
    ) -> Result<(), ServiceError> {
        let Some(profile) = self.config.profiles.get(index).cloned() else {
            return Err(ServiceError::new(ErrorCode::NotFound, "profile not found"));
        };
        let profile_id = profile.id.clone();
        let store = self.store.clone();
        let mut cleanup_session: Option<(u32, String)> = None;
        let mut removed_process = None;
        if let Some(instance_index) = self
            .instances
            .iter()
            .position(|instance| instance.record.profile_id == profile_id)
        {
            let mut instance = self.instances.remove(instance_index);
            if instance.record.launch_mode.is_isolated() {
                cleanup_session = Some((
                    instance.record.session_id,
                    instance.record.desktop_name.clone(),
                ));
            }
            if let Some(process) = self.processes.remove(&profile_id) {
                process.terminate_tree(launcher::GRACEFUL_TERMINATE_TIMEOUT_MS);
                removed_process = Some(process);
            }
            instance.record.state = InstanceState::Stopped;
            instance.record.terminal_status = Some(
                if mode == CleanupMode::Reset {
                    "reset"
                } else {
                    "deleted"
                }
                .into(),
            );
            let _ = self.append_history(&instance);
            self.applock.remove(&profile_id);
        }
        let mut teardown_error: Option<String> = None;
        if let Some((session_id, desktop)) = cleanup_session {
            if let Err(error) = self.send_session_command(
                session_id,
                "stop_registry_broker",
                json!({"profile_id": profile_id}),
            ) {
                teardown_error = Some(format!("stop registry broker failed: {}", error.message));
            }
            if let Err(error) = self.send_session_command(session_id, "switch_default", json!({})) {
                teardown_error = Some(format!(
                    "switch to default desktop failed: {}",
                    error.message
                ));
            }
            if let Err(error) =
                self.send_session_command(session_id, "destroy_desktop", json!({"name": desktop}))
            {
                teardown_error = Some(format!("destroy sandbox desktop failed: {}", error.message));
            }
        }
        drop(removed_process);
        let cleanup_error = cleanup_sandbox_storage(&store, &profile, mode, delete_user).err();
        if cleanup_error.is_some() || teardown_error.is_some() {
            if let Some(stored) = self.config.profiles.get_mut(index) {
                stored.cleanup_required = true;
            }
            let _ = self.store.save_config(&self.config);
            let _ = self.save_instances();
            let detail = cleanup_error
                .or(teardown_error)
                .unwrap_or_else(|| "sandbox cleanup failed".into());
            let event = AuditEvent::new(AuditEventKind::Cleanup, self.owner_sid.clone(), "failed")
                .profile(&profile_id)
                .detail(&detail);
            let _ = self.record_audit(event);
            return Err(ServiceError::new(
                ErrorCode::Internal,
                format!("sandbox cleanup incomplete: {detail}"),
            ));
        }
        let leftover = store.sandbox_dir(&sandbox::normalize_profile_guid(&profile));
        if leftover.is_dir() {
            let _ = fs::remove_dir_all(&leftover);
        }
        let _ = self.save_instances();
        Ok(())
    }

    fn handle_cleanup(
        &mut self,
        connection_id: u64,
        request: &Request,
        now_ms: u64,
        mode: CleanupMode,
    ) -> Response {
        if let Err(error) = self.grants.check(connection_id, now_ms) {
            return Self::error_response(request.id, error);
        }
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let delete_user = mode == CleanupMode::Delete
            && request
                .params
                .get("delete_user")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        let Some(index) = self
            .config
            .profiles
            .iter()
            .position(|profile| profile.id == profile_id)
        else {
            return Response::error(request.id, ErrorCode::NotFound, "profile not found");
        };
        if let Err(error) = self.perform_sandbox_cleanup(index, mode, delete_user) {
            return Self::error_response(request.id, error);
        }
        if mode == CleanupMode::Delete {
            let removed = self.config.profiles.remove(index);
            self.config.removed_profiles.push(RemovedProfile {
                profile_id: removed.id.clone(),
                executable: removed.executable,
                process_names: removed.process_names,
            });
        } else if let Some(stored) = self.config.profiles.get_mut(index) {
            stored.cleanup_required = false;
        }
        if let Err(error) = self.store.save_config(&self.config) {
            return Response::error(request.id, ErrorCode::Internal, error.to_string());
        }
        let event = AuditEvent::new(AuditEventKind::Cleanup, self.owner_sid.clone(), "ok")
            .profile(profile_id)
            .detail(if mode == CleanupMode::Reset {
                "sandbox data reset"
            } else {
                "sandbox data deleted"
            });
        if let Err(error) = self.record_audit(event) {
            return Self::error_response(request.id, error);
        }
        Response::ok(request.id, json!({"ok": true}))
    }

    /// Writes launch history records atomically via the shared store.
    pub fn save_instances(&self) -> Result<(), ServiceError> {
        self.store
            .save_json(&self.store.instances_path(), &self.instances)
            .map_err(|error| ServiceError::internal(error.to_string()))
    }

    pub fn append_history(&self, instance: &Instance) -> Result<(), ServiceError> {
        let path = self.store.history_path();
        let mut line = serde_json::to_vec(&instance.record)
            .map_err(|error| ServiceError::internal(error.to_string()))?;
        line.push(b'\n');
        crate::audit::append_jsonl_rotated(
            &path,
            &line,
            crate::audit::AUDIT_MAX_BYTES,
            crate::audit::AUDIT_KEEP_FILES,
        )
        .map_err(|error| ServiceError::internal(error.to_string()))
    }
}

pub fn process_is_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, WaitForSingleObject,
    };
    if pid == 0 {
        return false;
    }
    // SAFETY: query rights on the target pid; null handle means no such process.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return false;
    }
    // SAFETY: process handle is open; zero-timeout wait polls liveness.
    let status = unsafe { WaitForSingleObject(handle, 0) };
    // SAFETY: handle was opened above.
    unsafe {
        CloseHandle(handle);
    }
    status == WAIT_TIMEOUT
}

/// Copies config.json and auth.json to `.bak` siblings before install/upgrade work.
pub fn backup_config_and_auth(store: &Store) -> Result<usize, String> {
    let mut count = 0;
    for path in [store.config_path(), store.auth_path()] {
        if path.is_file() {
            let mut backup_os = path.clone().into_os_string();
            backup_os.push(".bak");
            let backup = PathBuf::from(backup_os);
            fs::copy(&path, &backup)
                .map_err(|error| format!("cannot back up {}: {error}", path.display()))?;
            count += 1;
        }
    }
    Ok(count)
}

/// Loads and validates config before repair; refuses missing or future schema versions.
pub fn repair_preflight(store: &Store) -> Result<Config, String> {
    store.load_config().map_err(|error| error.to_string())
}

/// Cleans one sandbox's storage and OS artifacts; callers handle live process/session teardown.
fn cleanup_sandbox_storage(
    store: &Store,
    profile: &Profile,
    mode: CleanupMode,
    delete_user: bool,
) -> Result<(), String> {
    let profile_guid = sandbox::normalize_profile_guid(profile);
    let has_dedicated_account =
        profile.dedicated_user_name.is_some() || profile.dedicated_user_sid.is_some();
    let metadata = sandbox::read_sandbox_metadata(store, &profile_guid)
        .ok()
        .flatten();
    let steps = sandbox::cleanup_steps(
        mode,
        profile.identity_mode,
        has_dedicated_account,
        delete_user,
    );
    let report = sandbox::execute_cleanup(&steps, |step| match step {
        CleanupStep::TerminateProcessTree | CleanupStep::StopRegistryBroker => Ok(()),
        CleanupStep::RevokeReadGrants => {
            if let Some(metadata) = &metadata {
                let mut paths = metadata.granted_paths.clone();
                for path in &profile.permitted_paths {
                    if !paths
                        .iter()
                        .any(|existing| existing.eq_ignore_ascii_case(path))
                    {
                        paths.push(path.clone());
                    }
                }
                for path in paths {
                    sandbox::revoke_permitted_read_grant(
                        &path,
                        &metadata.package_sid,
                        metadata.identity_sid.as_deref(),
                    )
                    .map_err(|error| error.message)?;
                }
                for executable in &metadata.executable_grants {
                    sandbox::revoke_executable_read_grant(
                        executable,
                        &metadata.package_sid,
                        metadata.identity_sid.as_deref(),
                    )
                    .map_err(|error| error.message)?;
                }
            }
            Ok(())
        }
        CleanupStep::DeleteRegistryHive => {
            let registry = store.sandbox_dir(&profile_guid).join("registry");
            if registry.exists() {
                fs::remove_dir_all(&registry).map_err(|error| error.to_string())?;
            }
            Ok(())
        }
        CleanupStep::DeletePackageFolder => {
            if let Some(metadata) = &metadata {
                let folder = std::path::Path::new(&metadata.package_root);
                if folder.is_dir() {
                    fs::remove_dir_all(folder).map_err(|error| error.to_string())?;
                }
            }
            Ok(())
        }
        CleanupStep::DeleteAppContainerProfile => {
            if let Some(metadata) = &metadata {
                sandbox::delete_appcontainer_profile_by_name(&metadata.appcontainer_name)
                    .map_err(|error| error.message)
            } else {
                Ok(())
            }
        }
        CleanupStep::DeleteDedicatedUserProfile => {
            crate::identity::delete_dedicated_profile(profile).map_err(|error| error.message)
        }
        CleanupStep::DeleteWindowsUser => {
            crate::identity::remove_dedicated_user(store, profile).map_err(|error| error.message)
        }
    });
    if !report.success {
        return Err(report
            .failed
            .map(|(step, message)| format!("cleanup step {step:?} failed: {message}"))
            .unwrap_or_else(|| "sandbox cleanup failed".into()));
    }
    Ok(())
}

/// Deletes all sandbox/VFS data, OS sandbox artifacts, and Husk's ProgramData store.
/// Used by the uninstaller's full removal option; idempotent.
pub fn purge_all_data(store: &Store) -> Result<(), String> {
    if !store.root().exists() {
        return Ok(());
    }
    let profiles = match store.load_config() {
        Ok(config) => config.profiles,
        Err(ConfigError::Missing(_)) => Vec::new(),
        Err(_) => store
            .load_json::<Config>(&store.config_path())
            .map(|config| config.profiles)
            .map_err(|error| format!("cannot read Husk configuration for purge: {error}"))?,
    };
    for profile in profiles.iter().filter(|profile| profile.is_isolated()) {
        cleanup_sandbox_storage(store, profile, CleanupMode::Delete, true)
            .map_err(|detail| format!("cannot delete sandbox {}: {detail}", profile.id))?;
    }
    cleanup_orphaned_sandboxes(store, &Config::new(String::new()))?;
    crate::network::reconcile_service_startup()
        .map_err(|error| format!("cannot clear Husk network filters: {}", error.message))?;
    remove_store_root(store)
}

fn remove_store_root(store: &Store) -> Result<(), String> {
    if !store.root().exists() {
        return Ok(());
    }
    fs::remove_dir_all(store.root())
        .map_err(|error| format!("cannot remove {}: {error}", store.root().display()))
}

/// Removes sandbox directories and OS artifacts for profiles that are no longer configured.
pub fn cleanup_orphaned_sandboxes(store: &Store, config: &Config) -> Result<usize, String> {
    let sandboxes = store.root().join("sandboxes");
    if !sandboxes.is_dir() {
        return Ok(0);
    }
    let active: std::collections::HashSet<String> = config
        .profiles
        .iter()
        .filter(|profile| profile.is_isolated())
        .map(sandbox::normalize_profile_guid)
        .collect();
    let mut removed = 0usize;
    let entries = fs::read_dir(&sandboxes)
        .map_err(|error| format!("cannot list sandbox storage: {error}"))?;
    for entry in entries {
        let entry = entry.map_err(|error| error.to_string())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if active.contains(&name) {
            continue;
        }
        let directory = entry.path();
        if !directory.is_dir() {
            continue;
        }
        if let Ok(Some(metadata)) = sandbox::read_sandbox_metadata(store, &name) {
            if !metadata.package_root.is_empty() {
                let package_folder = std::path::Path::new(&metadata.package_root);
                if package_folder.is_dir() {
                    let _ = fs::remove_dir_all(package_folder);
                }
            }
            let _ = sandbox::delete_appcontainer_profile_by_name(&metadata.appcontainer_name);
        }
        fs::remove_dir_all(&directory)
            .map_err(|error| format!("cannot remove orphaned sandbox {name}: {error}"))?;
        removed += 1;
    }
    Ok(removed)
}

/// Returns true when launch must allocate fresh sandbox storage because the recorded GUID has
/// neither initialized metadata nor a staged restore waiting for its first launch.
fn needs_fresh_sandbox_guid(store: &Store, profile_guid: &str) -> bool {
    let has_metadata = match crate::sandbox::read_sandbox_metadata(store, profile_guid) {
        Ok(metadata) => metadata.is_some(),
        Err(_) => true,
    };
    !has_metadata && !crate::backup::pending_restore_path(store, profile_guid).is_file()
}

/// Generates a random version-4 GUID (no `uuid` crate, no COM dependency).
pub fn new_guid() -> Result<String, ServiceError> {
    let guid = crate::random_guid().map_err(|status| {
        ServiceError::internal(format!("BCryptGenRandom failed with status {status:#x}"))
    })?;
    let d = guid.data4;
    Ok(format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        guid.data1, guid.data2, guid.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
    ))
}

static NEXT_CONNECTION_ID: AtomicU64 = AtomicU64::new(1);

fn handle_connection(
    mut stream: PipeStream,
    connection_id: u64,
    client: ClientIdentity,
    core: Arc<Mutex<ServiceCore>>,
) {
    let Ok(writer_stream) = stream.try_clone() else {
        return;
    };
    let (sender, receiver) = mpsc::channel::<UiOutgoing>();
    let writer = std::thread::spawn(move || {
        let mut writer_stream = writer_stream;
        while let Ok(outgoing) = receiver.recv() {
            let result = match outgoing {
                UiOutgoing::Response(response) => {
                    crate::ipc::write_frame(&mut writer_stream, &response)
                }
                UiOutgoing::Event(event) => crate::ipc::write_frame(&mut writer_stream, &event),
            };
            if result.is_err() {
                break;
            }
        }
    });
    if let Ok(mut guard) = core.lock() {
        guard.ui_senders.insert(connection_id, sender.clone());
        guard.connections.insert(connection_id, client);
    }
    loop {
        match crate::ipc::read_frame::<_, Request>(&mut stream) {
            Ok(Some(request)) => {
                let response = {
                    let Ok(mut guard) = core.lock() else {
                        let response = Response::error(
                            request.id,
                            ErrorCode::Internal,
                            "service lock poisoned",
                        );
                        let _ = sender.send(UiOutgoing::Response(response));
                        break;
                    };
                    guard.handle_request(connection_id, &request, now_ms())
                };
                if sender.send(UiOutgoing::Response(response)).is_err() {
                    break;
                }
            }
            Ok(None) => break,
            Err(_) => break,
        }
    }
    // Grants and event subscriptions are connection-bound and end on disconnect.
    if let Ok(mut guard) = core.lock() {
        guard.grants.revoke(connection_id);
        guard.ui_senders.remove(&connection_id);
        guard.connections.remove(&connection_id);
    }
    drop(sender);
    let _ = writer.join();
}

#[cfg(windows)]
pub fn run_ui_pipe_server(core: Arc<Mutex<ServiceCore>>, owner_sid: String) -> io::Result<()> {
    loop {
        let allowed_users = core
            .lock()
            .map(|guard| guard.config.allowed_windows_users.clone())
            .unwrap_or_default();
        let extra_sids: Vec<String> = allowed_users
            .iter()
            .filter_map(|name| auth::lookup_account_sid(name))
            .collect();
        let sddl = pipe_sddl(&owner_sid, &extra_sids)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.message))?;
        let pipe = create_pipe_with_sddl(UI_PIPE_NAME, &sddl)?;
        if let Err(error) = accept_pipe(&pipe) {
            eprintln!("husk service: accept failed: {error}");
            continue;
        }
        let identity = match query_client_identity(&pipe) {
            Ok(identity) => identity,
            Err(error) => {
                let event = AuditEvent::new(AuditEventKind::AuthFailure, "system", "rejected")
                    .detail(error.message.clone());
                if let Ok(guard) = core.lock() {
                    let _ = guard.record_audit(event);
                }
                continue;
            }
        };
        // Re-read after accept so a just-added allowed account is authorized on a pipe that was
        // created before the list changed (the DACL admits interactive users and authorization
        // rejects everyone outside the current owner/allowed-administrator set).
        let allowed_users = core
            .lock()
            .map(|guard| guard.config.allowed_windows_users.clone())
            .unwrap_or_default();
        if let Err(error) = authorize_client(&owner_sid, &allowed_users, &identity) {
            let event =
                AuditEvent::new(AuditEventKind::AuthFailure, "system", "rejected").detail(format!(
                    "management pipe client rejected: {} (sid={}, image={})",
                    error.message, identity.user_sid, identity.image_path
                ));
            if let Ok(guard) = core.lock() {
                let _ = guard.record_audit(event);
            }
            continue;
        }
        let connection_id = NEXT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed);
        let core = Arc::clone(&core);
        let client = identity;
        std::thread::spawn(move || handle_connection(pipe, connection_id, client, core));
    }
}

/// Creates the internal pipe and starts the session host for one interactive session.
#[cfg(windows)]
pub fn start_session_host(
    session_id: u32,
    core: Arc<Mutex<ServiceCore>>,
) -> Result<(), ServiceError> {
    let owner_sid = core
        .lock()
        .map_err(|_| ServiceError::internal("service lock poisoned"))?
        .owner_sid
        .clone();
    let nonce = session::generate_nonce().map_err(ServiceError::internal)?;
    let pipe_name = session::session_pipe_name(session_id, &nonce);
    let sddl = pipe_sddl(&owner_sid, &[])?;
    let pipe = create_pipe_with_sddl(&pipe_name, &sddl)
        .map_err(|error| ServiceError::internal(format!("cannot create session pipe: {error}")))?;
    {
        let mut guard = core
            .lock()
            .map_err(|_| ServiceError::internal("service lock poisoned"))?;
        guard.register_session_nonce(session_id, nonce.clone());
    }
    let expected_nonce = nonce.clone();
    let accept_core = Arc::clone(&core);
    std::thread::spawn(move || {
        if let Err(error) = accept_pipe(&pipe) {
            eprintln!("husk service: session pipe accept failed: {error}");
            return;
        }
        let mut stream = pipe;
        match crate::ipc::read_frame::<_, Request>(&mut stream) {
            Ok(Some(request)) => {
                if let Err(message) = session::verify_handshake(&expected_nonce, &request) {
                    let _ = crate::ipc::write_frame(
                        &mut stream,
                        &Response::error(request.id, ErrorCode::AuthFailed, message),
                    );
                    return;
                }
                if crate::ipc::write_frame(
                    &mut stream,
                    &Response::ok(request.id, json!({"ok": true, "session_id": session_id})),
                )
                .is_err()
                {
                    return;
                }
            }
            _ => return,
        }
        let Ok(conn) = SessionConn::new(
            stream
                .try_clone()
                .unwrap_or_else(|_| stream.try_clone().expect("session pipe duplicate")),
        ) else {
            return;
        };
        if let Ok(mut guard) = accept_core.lock() {
            guard.session_hosts.insert(session_id, Arc::clone(&conn));
        }
        session_reader_loop(stream, conn, session_id, accept_core);
    });
    session::spawn_session_host(session_id, &pipe_name, &nonce).map_err(ServiceError::internal)
}

fn session_reader_loop(
    mut reader: PipeStream,
    conn: Arc<SessionConn>,
    session_id: u32,
    core: Arc<Mutex<ServiceCore>>,
) {
    loop {
        let frame: Option<Value> = match crate::ipc::read_frame(&mut reader) {
            Ok(Some(value)) => Some(value),
            _ => None,
        };
        let Some(frame) = frame else {
            break;
        };
        if frame.get("method").is_some() && frame.get("ok").is_none() {
            if let Ok(request) = serde_json::from_value::<Request>(frame) {
                let method = request.method.clone();
                if matches!(
                    method.as_str(),
                    "hotkey_lock" | "hotkey_home" | "bar_terminate" | "minimize"
                ) {
                    let profile_id = request
                        .params
                        .get("profile_id")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let core = Arc::clone(&core);
                    // These handlers send commands back over this same pipe; run them off the
                    // reader thread so the reader can receive the session host's responses.
                    std::thread::spawn(move || {
                        if let Ok(mut guard) = core.lock() {
                            match method.as_str() {
                                "hotkey_lock" => {
                                    guard.hotkey_lock(session_id, profile_id.as_deref(), false);
                                }
                                "hotkey_home" => {
                                    guard.hotkey_lock(session_id, profile_id.as_deref(), true);
                                }
                                "bar_terminate" => {
                                    guard.bar_terminate(session_id, profile_id.as_deref());
                                }
                                "minimize" => {
                                    guard.minimize_instance(session_id, profile_id.as_deref());
                                }
                                _ => {}
                            }
                        }
                    });
                }
            }
        } else if let Some(id) = frame.get("id").and_then(Value::as_u64)
            && let Ok(response) = serde_json::from_value::<Response>(frame)
        {
            let sender = conn
                .pending
                .lock()
                .ok()
                .and_then(|mut pending| pending.remove(&id));
            if let Some(sender) = sender {
                let _ = sender.send(response);
            }
        }
    }
    // Session host pipe closed/crashed: drop connection and lock its sandboxes.
    if let Ok(mut guard) = core.lock() {
        let still_current = guard
            .session_hosts
            .get(&session_id)
            .map(|existing| Arc::ptr_eq(existing, &conn))
            .unwrap_or(false);
        if still_current {
            guard.session_hosts.remove(&session_id);
        }
        guard.lock_instances_for_session(session_id);
    }
}

/// Called on service startup and after crash recovery.
#[cfg(windows)]
pub fn start_session_hosts(core: Arc<Mutex<ServiceCore>>) {
    for session_id in session::active_session_ids() {
        if let Err(error) = start_session_host(session_id, Arc::clone(&core)) {
            eprintln!("husk service: cannot start session host for session {session_id}: {error}");
        }
    }
}

/// Polls session states: starts hosts for active interactive sessions, stops hosts for
/// inactive sessions, and locks sandboxes when a session locks/disconnects/logs off.
pub fn start_session_reconcile(core: Arc<Mutex<ServiceCore>>) {
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(2));
            let states = session::interactive_session_states();
            let mut start_sessions = Vec::new();
            {
                let Ok(mut guard) = core.lock() else {
                    break;
                };
                let mut known = std::collections::HashSet::new();
                for &(session_id, active, locked) in &states {
                    known.insert(session_id);
                    if active && !locked {
                        if !guard.session_hosts.contains_key(&session_id) {
                            start_sessions.push(session_id);
                        }
                    } else {
                        if locked || !active {
                            guard.lock_instances_for_session(session_id);
                        }
                        if !active && guard.session_hosts.contains_key(&session_id) {
                            let _ = guard.send_session_command(session_id, "shutdown", json!({}));
                            guard.session_hosts.remove(&session_id);
                        }
                    }
                }
                let stale: Vec<u32> = guard
                    .session_hosts
                    .keys()
                    .copied()
                    .filter(|session_id| !known.contains(session_id))
                    .collect();
                for session_id in stale {
                    guard.lock_instances_for_session(session_id);
                    let _ = guard.send_session_command(session_id, "shutdown", json!({}));
                    guard.session_hosts.remove(&session_id);
                }
            }
            for session_id in start_sessions {
                if let Err(error) = start_session_host(session_id, Arc::clone(&core)) {
                    eprintln!(
                        "husk service: cannot start session host for session {session_id}: {error}"
                    );
                }
            }
        }
    });
}

/// Idle timer runtime: queries each running sandbox desktop's activity and auto-locks idle
/// sandboxes. Uses the session host tick domain (`GetTickCount`/`GetLastInputInfo`).
pub fn start_applock_runtime(core: Arc<Mutex<ServiceCore>>) {
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
            let Ok(mut guard) = core.lock() else {
                break;
            };
            let running: Vec<(usize, String, u32, String, bool, u64)> = guard
                .instances
                .iter()
                .enumerate()
                .filter(|(_, instance)| {
                    instance.record.launch_mode.is_isolated()
                        && instance.record.state == InstanceState::Running
                })
                .map(|(index, instance)| {
                    let profile = guard.config.find_profile(&instance.record.profile_id);
                    let enabled = profile
                        .map(|profile| profile.applock.enabled)
                        .unwrap_or(instance.record.applock_enabled);
                    let timeout = profile
                        .map(|profile| profile.applock.idle_timeout_ms)
                        .unwrap_or(applock::DEFAULT_APPLOCK_TIMEOUT_MS);
                    (
                        index,
                        instance.record.profile_id.clone(),
                        instance.record.session_id,
                        instance.record.desktop_name.clone(),
                        enabled,
                        timeout,
                    )
                })
                .collect();
            let mut locks = Vec::new();
            for (index, profile_id, session_id, desktop_name, enabled, timeout) in running {
                if !enabled {
                    guard.applock.remove(&profile_id);
                    continue;
                }
                let snapshot = match guard.send_session_command(
                    session_id,
                    "idle_snapshot",
                    json!({"desktop_name": desktop_name}),
                ) {
                    Ok(snapshot) => snapshot,
                    Err(_) => continue,
                };
                let active = snapshot
                    .get("active")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let last_input = snapshot
                    .get("last_input_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let now_tick = snapshot.get("now_ms").and_then(Value::as_u64).unwrap_or(0);
                let machine = guard.applock.entry(profile_id.clone()).or_insert_with(|| {
                    applock::AppLockMachine::new(profile_id.clone(), enabled, timeout)
                });
                machine.enabled = enabled;
                machine.timeout_ms = timeout;
                if machine.state == applock::LockState::Locked {
                    let _ = machine.unlock(true, now_tick);
                }
                if !active {
                    machine.on_desktop_deactivated();
                    continue;
                }
                if !machine.active {
                    machine.on_desktop_activated(now_tick);
                }
                if let applock::TickOutcome::AutoLocked { idle_ms } =
                    machine.tick(now_tick, last_input)
                {
                    locks.push((index, idle_ms));
                }
            }
            let active_profiles: std::collections::HashSet<String> = guard
                .instances
                .iter()
                .map(|instance| instance.record.profile_id.clone())
                .collect();
            guard
                .applock
                .retain(|profile_id, _| active_profiles.contains(profile_id));
            for (index, idle_ms) in locks {
                if let Err(error) = guard.lock_instance_at(index, Some(idle_ms)) {
                    eprintln!("husk service: AppLock auto-lock failed: {error}");
                }
            }
        }
    });
}

/// Secures store directories before the service starts using them.
pub fn secure_store_permissions(store: &Store) -> Result<(), String> {
    sandbox::secure_store_directories(store).map_err(|error| error.message)
}

// ---------- SCM service installation and lifecycle ----------

#[cfg(windows)]
mod scm {
    use super::*;
    use std::sync::atomic::AtomicPtr;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SERVICE_EXISTS};
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfig2W, ChangeServiceConfigW, CreateServiceW, DeleteService, OpenSCManagerW,
        OpenServiceW, RegisterServiceCtrlHandlerExW, SC_ACTION, SC_ACTION_RESTART,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
        SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
        SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
        SetServiceStatus, StartServiceCtrlDispatcherW,
    };

    static STATUS_HANDLE: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());

    fn report_status(state: u32, controls: u32, exit_code: u32) {
        let handle = STATUS_HANDLE.load(Ordering::SeqCst);
        if handle.is_null() {
            return;
        }
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls,
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 0,
        };
        // SAFETY: handle was returned by RegisterServiceCtrlHandlerExW.
        unsafe {
            SetServiceStatus(handle, &status);
        }
    }

    unsafe extern "system" fn control_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut core::ffi::c_void,
        _context: *mut core::ffi::c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                report_status(SERVICE_STOPPED, 0, 0);
                // shortcut: SCM stop exits after reporting stopped; replace with a stop event
                // when graceful sandbox cleanup lands.
                std::process::exit(0);
            }
            windows_sys::Win32::System::Services::SERVICE_CONTROL_INTERROGATE => {
                let handle = STATUS_HANDLE.load(Ordering::SeqCst);
                if !handle.is_null() {
                    let status = SERVICE_STATUS {
                        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                        dwCurrentState: SERVICE_RUNNING,
                        dwControlsAccepted: SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                        dwWin32ExitCode: 0,
                        dwServiceSpecificExitCode: 0,
                        dwCheckPoint: 0,
                        dwWaitHint: 0,
                    };
                    // SAFETY: handle is the registered service status handle.
                    unsafe {
                        SetServiceStatus(handle, &status);
                    }
                }
            }
            _ => {}
        }
        0
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
        let name = crate::wide(SERVICE_NAME);
        // SAFETY: name is a live NUL-terminated UTF-16 string.
        let handle = unsafe {
            RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control_handler), std::ptr::null())
        };
        if handle.is_null() {
            return;
        }
        STATUS_HANDLE.store(handle, Ordering::SeqCst);
        report_status(SERVICE_START_PENDING, 0, 0);

        let store = Store::open_default();
        if let Err(error) = secure_store_permissions(&store) {
            eprintln!("husk service: cannot secure store permissions: {error}");
            report_status(SERVICE_STOPPED, 0, 1);
            return;
        }
        let owner_sid = match store.load_config() {
            Ok(config) => config.owner_sid,
            Err(error) => {
                eprintln!("husk service: cannot load config: {error}");
                report_status(SERVICE_STOPPED, 0, 1);
                return;
            }
        };
        let core = match ServiceCore::new(owner_sid.clone(), store) {
            Ok(core) => Arc::new(Mutex::new(core)),
            Err(error) => {
                eprintln!("husk service: cannot initialize: {error}");
                report_status(SERVICE_STOPPED, 0, 1);
                return;
            }
        };
        if let Err(error) = crate::network::reconcile_service_startup() {
            eprintln!("husk service: network filter reconcile failed: {error}");
        }
        start_session_hosts(Arc::clone(&core));
        start_session_reconcile(Arc::clone(&core));
        start_applock_runtime(Arc::clone(&core));
        crate::monitor::start_process_monitor(Arc::clone(&core));
        crate::api::start_api_server(Arc::clone(&core));
        report_status(
            SERVICE_RUNNING,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
            0,
        );
        if let Err(error) = run_ui_pipe_server(core, owner_sid) {
            eprintln!("husk service: pipe server failed: {error}");
            report_status(SERVICE_STOPPED, 0, 1);
        }
    }

    pub fn install(owner_sid: &str) -> Result<(), String> {
        validate_sid(owner_sid).map_err(|error| error.message)?;
        let store = Store::open_default();
        store
            .ensure_layout()
            .map_err(|error| format!("cannot create store layout: {error}"))?;
        secure_store_permissions(&store)?;
        backup_config_and_auth(&store)?;
        let mut config = match store.load_config() {
            Ok(config) => config,
            Err(ConfigError::Missing(_)) => Config::new(owner_sid.to_string()),
            Err(error) => return Err(error.to_string()),
        };
        config.owner_sid = owner_sid.to_string();
        store
            .save_config(&config)
            .map_err(|error| format!("cannot save config: {error}"))?;

        let exe = std::env::current_exe().map_err(|error| format!("current exe: {error}"))?;
        let binary_path = format!("\"{}\"", exe.display());
        let wide_name = crate::wide(SERVICE_NAME);
        let wide_display = crate::wide(SERVICE_DISPLAY_NAME);
        let wide_binary = crate::wide(&binary_path);
        // SAFETY: null machine/database selects the local SCM.
        let manager = unsafe {
            OpenSCManagerW(
                std::ptr::null(),
                std::ptr::null(),
                windows_sys::Win32::System::Services::SC_MANAGER_CONNECT
                    | windows_sys::Win32::System::Services::SC_MANAGER_CREATE_SERVICE,
            )
        };
        if manager.is_null() {
            return Err(format!(
                "cannot open service manager: {}",
                io::Error::last_os_error()
            ));
        }
        // SAFETY: all pointers reference NUL-terminated UTF-16 strings or null.
        let mut service = unsafe {
            CreateServiceW(
                manager,
                wide_name.as_ptr(),
                wide_display.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                wide_binary.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if service.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_SERVICE_EXISTS as i32) {
                // SAFETY: manager and name are valid; update the existing service path.
                service = unsafe { OpenServiceW(manager, wide_name.as_ptr(), SERVICE_ALL_ACCESS) };
                if service.is_null() {
                    // SAFETY: manager is open.
                    unsafe {
                        CloseHandle(manager);
                    }
                    return Err(format!(
                        "cannot open existing service: {}",
                        io::Error::last_os_error()
                    ));
                }
                // SAFETY: service handle is open and pointers are valid.
                let changed = unsafe {
                    ChangeServiceConfigW(
                        service,
                        SERVICE_WIN32_OWN_PROCESS,
                        SERVICE_AUTO_START,
                        SERVICE_ERROR_NORMAL,
                        wide_binary.as_ptr(),
                        std::ptr::null(),
                        std::ptr::null_mut(),
                        std::ptr::null(),
                        std::ptr::null(),
                        std::ptr::null(),
                        wide_display.as_ptr(),
                    )
                };
                if changed == 0 {
                    let error = io::Error::last_os_error();
                    // SAFETY: service and manager are open handles.
                    unsafe {
                        CloseHandle(service);
                        CloseHandle(manager);
                    }
                    return Err(format!("cannot update service: {error}"));
                }
            } else {
                // SAFETY: manager is open.
                unsafe {
                    CloseHandle(manager);
                }
                return Err(format!("cannot create service: {error}"));
            }
        }
        let mut actions = [
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 5_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 30_000,
            },
            SC_ACTION {
                Type: windows_sys::Win32::System::Services::SC_ACTION_NONE,
                Delay: 0,
            },
        ];
        let mut failure = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 86_400,
            lpRebootMsg: std::ptr::null_mut(),
            lpCommand: std::ptr::null_mut(),
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
        };
        // SAFETY: service is open; failure points to a valid struct for the call.
        let recovered = unsafe {
            ChangeServiceConfig2W(
                service,
                SERVICE_CONFIG_FAILURE_ACTIONS,
                &mut failure as *mut SERVICE_FAILURE_ACTIONSW as *const core::ffi::c_void,
            )
        };
        // SAFETY: service and manager are open handles.
        unsafe {
            CloseHandle(service);
            CloseHandle(manager);
        }
        if recovered == 0 {
            return Err(format!(
                "cannot set service recovery: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    pub fn uninstall() -> Result<(), String> {
        let wide_name = crate::wide(SERVICE_NAME);
        // SAFETY: null machine/database selects the local SCM.
        let manager = unsafe {
            OpenSCManagerW(
                std::ptr::null(),
                std::ptr::null(),
                windows_sys::Win32::System::Services::SC_MANAGER_CONNECT,
            )
        };
        if manager.is_null() {
            return Err(format!(
                "cannot open service manager: {}",
                io::Error::last_os_error()
            ));
        }
        // SAFETY: manager is open and name is a valid NUL-terminated UTF-16 string.
        let service = unsafe { OpenServiceW(manager, wide_name.as_ptr(), SERVICE_ALL_ACCESS) };
        if service.is_null() {
            let error = io::Error::last_os_error();
            // SAFETY: manager is open.
            unsafe {
                CloseHandle(manager);
            }
            return Err(format!("cannot open service: {error}"));
        }
        let mut status = SERVICE_STATUS::default();
        // SAFETY: service is open; a stop attempt on a stopped service is harmless.
        unsafe {
            windows_sys::Win32::System::Services::ControlService(
                service,
                SERVICE_CONTROL_STOP,
                &mut status,
            );
        }
        // SAFETY: service is open.
        let deleted = unsafe { DeleteService(service) };
        let delete_error = io::Error::last_os_error();
        // SAFETY: service and manager are open.
        unsafe {
            CloseHandle(service);
            CloseHandle(manager);
        }
        if deleted == 0 {
            return Err(format!("cannot delete service: {delete_error}"));
        }
        Ok(())
    }

    pub fn start() -> Result<(), String> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Services::{
            OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, StartServiceW,
        };
        const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
        // SAFETY: null machine/database selects the local SCM.
        let manager =
            unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
        if manager.is_null() {
            return Err(format!(
                "cannot open service manager: {}",
                io::Error::last_os_error()
            ));
        }
        let wide_name = crate::wide(SERVICE_NAME);
        // SAFETY: manager is open and name is a valid UTF-16 string.
        let service = unsafe {
            OpenServiceW(
                manager,
                wide_name.as_ptr(),
                windows_sys::Win32::System::Services::SERVICE_START,
            )
        };
        if service.is_null() {
            let error = io::Error::last_os_error();
            // SAFETY: manager is open.
            unsafe {
                CloseHandle(manager);
            }
            return Err(format!("cannot open service: {error}"));
        }
        // SAFETY: service is open; StartServiceW takes null args and out pointer.
        let started = unsafe { StartServiceW(service, 0, std::ptr::null()) };
        let error = io::Error::last_os_error();
        // SAFETY: service and manager are open handles.
        unsafe {
            CloseHandle(service);
            CloseHandle(manager);
        }
        if started == 0 && error.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
            return Err(format!("cannot start service: {error}"));
        }
        Ok(())
    }

    pub fn stop() -> Result<(), String> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Services::{
            ControlService, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, SERVICE_CONTROL_STOP,
            SERVICE_STATUS,
        };
        // SAFETY: null machine/database selects the local SCM.
        let manager =
            unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
        if manager.is_null() {
            return Err(format!(
                "cannot open service manager: {}",
                io::Error::last_os_error()
            ));
        }
        let wide_name = crate::wide(SERVICE_NAME);
        // SAFETY: manager is open and name is a valid UTF-16 string.
        let service = unsafe {
            OpenServiceW(
                manager,
                wide_name.as_ptr(),
                windows_sys::Win32::System::Services::SERVICE_STOP,
            )
        };
        if service.is_null() {
            let error = io::Error::last_os_error();
            // SAFETY: manager is open.
            unsafe {
                CloseHandle(manager);
            }
            return Err(format!("cannot open service: {error}"));
        }
        let mut status = SERVICE_STATUS::default();
        // SAFETY: service is open and status is a valid out pointer.
        let stopped = unsafe { ControlService(service, SERVICE_CONTROL_STOP, &mut status) };
        let error = io::Error::last_os_error();
        // SAFETY: service and manager are open handles.
        unsafe {
            CloseHandle(service);
            CloseHandle(manager);
        }
        if stopped == 0 && error.raw_os_error() != Some(1062) {
            return Err(format!("cannot stop service: {error}"));
        }
        Ok(())
    }

    pub fn repair() -> Result<(), String> {
        let store = Store::open_default();
        secure_store_permissions(&store)?;
        let config = repair_preflight(&store)?;
        let _ = backup_config_and_auth(&store)?;
        let removed = cleanup_orphaned_sandboxes(&store, &config)?;
        if removed > 0 {
            eprintln!("huskd repair: removed {removed} orphaned sandbox(es)");
        }
        let filters = crate::network::reconcile_service_startup()
            .map_err(|error| format!("cannot reconcile network filters: {error}"))?;
        if filters > 0 {
            eprintln!("huskd repair: removed {filters} stale network filter(s)");
        }
        let owner = config.owner_sid.clone();
        install(&owner)?;
        start()
    }

    pub fn run() -> Result<(), String> {
        let mut name = crate::wide(SERVICE_NAME);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: name.as_mut_ptr(),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: std::ptr::null_mut(),
                lpServiceProc: None,
            },
        ];
        // SAFETY: table is a valid null-terminated array alive for the call.
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok == 0 {
            return Err(format!(
                "cannot start service dispatcher: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(())
    }
}

/// CLI entry for the `huskd` binary: install, uninstall, or run as the SCM service.
pub fn huskd_main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some(crate::sandbox::APPCONTAINER_HELPER_FLAG) => {
            let Some(profile_guid) = args.get(1) else {
                return Err("AppContainer helper requires a profile GUID".to_string());
            };
            let capabilities = args.iter().skip(2).cloned().collect::<Vec<_>>();
            let profile = crate::sandbox::create_appcontainer_profile_current_user(
                profile_guid,
                &capabilities,
            )
            .map_err(|error| error.to_string())?;
            let json = serde_json::to_string(&profile)
                .map_err(|error| format!("cannot encode AppContainer helper result: {error}"))?;
            println!("{json}");
            Ok(())
        }
        Some("install") => {
            let mut owner: Option<String> = None;
            let mut index = 1;
            while index < args.len() {
                match args[index].as_str() {
                    "--owner" => {
                        let value = args
                            .get(index + 1)
                            .ok_or_else(|| "--owner requires a SID value".to_string())?;
                        owner = Some(value.clone());
                        index += 2;
                    }
                    other => return Err(format!("unknown install option: {other}")),
                }
            }
            let owner = owner.ok_or_else(|| "huskd install requires --owner <sid>".to_string())?;
            #[cfg(windows)]
            {
                scm::install(&owner)
            }
            #[cfg(not(windows))]
            {
                let _ = owner;
                Err("huskd is only supported on Windows".into())
            }
        }
        Some("uninstall") => {
            #[cfg(windows)]
            {
                scm::uninstall()
            }
            #[cfg(not(windows))]
            {
                Err("huskd is only supported on Windows".into())
            }
        }
        Some("purge") => {
            #[cfg(windows)]
            {
                purge_all_data(&Store::open_default())
            }
            #[cfg(not(windows))]
            {
                Err("huskd is only supported on Windows".into())
            }
        }
        Some("repair") => {
            #[cfg(windows)]
            {
                scm::repair()
            }
            #[cfg(not(windows))]
            {
                Err("huskd is only supported on Windows".into())
            }
        }
        Some("start") => {
            #[cfg(windows)]
            {
                scm::start()
            }
            #[cfg(not(windows))]
            {
                Err("huskd is only supported on Windows".into())
            }
        }
        Some("stop") => {
            #[cfg(windows)]
            {
                scm::stop()
            }
            #[cfg(not(windows))]
            {
                Err("huskd is only supported on Windows".into())
            }
        }
        Some("run") | None => {
            #[cfg(windows)]
            {
                scm::run()
            }
            #[cfg(not(windows))]
            {
                Err("huskd is only supported on Windows".into())
            }
        }
        Some(other) => Err(format!("unknown huskd command: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir()
                .join(format!("husk-service-{tag}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const OWNER: &str = "S-1-5-21-100-200-300-1001";

    fn client(sid: &str, appcontainer: bool, image: &str) -> ClientIdentity {
        ClientIdentity {
            user_sid: sid.into(),
            account: "Owner".into(),
            domain: "PC".into(),
            is_admin: true,
            is_elevated: false,
            is_appcontainer: appcontainer,
            image_path: image.into(),
            session_id: 1,
        }
    }

    fn account_client(
        sid: &str,
        account: &str,
        domain: &str,
        is_admin: bool,
        is_elevated: bool,
    ) -> ClientIdentity {
        ClientIdentity {
            user_sid: sid.into(),
            account: account.into(),
            domain: domain.into(),
            is_admin,
            is_elevated,
            is_appcontainer: false,
            image_path: installed_ui_path(),
            session_id: 1,
        }
    }

    fn grant_connection(core: &mut ServiceCore, connection_id: u64, now_ms: u64) -> u64 {
        core.grants.grant(connection_id, now_ms)
    }

    fn isolated_profile(id: &str, guid: &str, mode: IdentityMode) -> Profile {
        Profile {
            id: id.into(),
            name: "App".into(),
            executable: r"C:\App\app.exe".into(),
            app_id: "app".into(),
            process_names: vec!["app.exe".into()],
            helper_rules: vec![],
            launch_mode: crate::model::LaunchMode::Isolated,
            identity_mode: Some(mode),
            permitted_paths: vec![],
            runtime_dlls: vec![],
            network_policy: crate::model::NetworkPolicy::Allow,
            network_endpoints: vec![],
            applock: crate::model::AppLockConfig::default(),
            sandbox_guid: Some(guid.into()),
            dedicated_user_name: None,
            dedicated_user_sid: None,
            cleanup_required: false,
        }
    }

    fn write_profile_storage(
        store: &Store,
        profile: &Profile,
        root: &std::path::Path,
        content: &str,
    ) {
        fs::create_dir_all(root).unwrap();
        fs::write(root.join("config.txt"), content).unwrap();
        let metadata = sandbox::SandboxMetadata {
            schema_version: 1,
            appcontainer_name: sandbox::appcontainer_profile_name(
                &sandbox::normalize_profile_guid(profile),
            ),
            package_sid: "S-1-15-2-1".into(),
            package_root: root.to_string_lossy().into_owned(),
            identity_sid: None,
            granted_paths: vec![],
            executable_grants: vec![],
        };
        sandbox::write_sandbox_metadata(
            store,
            &sandbox::normalize_profile_guid(profile),
            &metadata,
        )
        .unwrap();
    }

    #[test]
    fn owner_sid_check_and_image_check() {
        let temp = TempDir::new("ui-image");
        let installed_path = temp.0.join("husk.exe");
        fs::write(&installed_path, b"husk").unwrap();
        let installed = installed_path.to_string_lossy().into_owned();
        let good = client(OWNER, false, &installed);
        authorize_client_against(OWNER, &[], &good, &installed).unwrap();

        let case_variant = client(OWNER, false, &installed.to_ascii_uppercase());
        authorize_client_against(OWNER, &[], &case_variant, &installed).unwrap();

        let mut wrong_owner = client("S-1-5-21-999", false, &installed);
        wrong_owner.is_admin = false;
        let error = authorize_client_against(OWNER, &[], &wrong_owner, &installed).unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthRequired);

        let mut allowed = account_client("S-1-5-21-999", "OtherAdmin", "PC", true, false);
        allowed.image_path = installed.clone();
        authorize_client_against(OWNER, &["PC\\OtherAdmin".into()], &allowed, &installed).unwrap();
        authorize_client_against(OWNER, &[], &allowed, &installed).unwrap();
        assert!(
            authorize_client_against(OWNER, &["PC\\OtherName".into()], &allowed, &installed)
                .is_err()
        );
        allowed.is_admin = false;
        assert!(
            authorize_client_against(OWNER, &["PC\\OtherAdmin".into()], &allowed, &installed)
                .is_err()
        );

        let decoy_path = temp.0.join("notepad.exe");
        fs::write(&decoy_path, b"decoy").unwrap();
        let wrong_image = client(OWNER, false, &decoy_path.to_string_lossy());
        let error = authorize_client_against(OWNER, &[], &wrong_image, &installed).unwrap_err();
        assert_eq!(error.code, ErrorCode::PolicyFailed);

        let relative_image = client(OWNER, false, "husk.exe");
        assert!(authorize_client_against(OWNER, &[], &relative_image, &installed).is_err());

        let missing_installed = client(OWNER, false, &installed);
        let missing_path = temp
            .0
            .join("missing-husk.exe")
            .to_string_lossy()
            .into_owned();
        assert!(authorize_client_against(OWNER, &[], &missing_installed, &missing_path).is_err());
    }

    #[test]
    fn appcontainer_client_is_rejected_even_with_owner_sid() {
        let app = client(OWNER, true, &installed_ui_path());
        let error = authorize_client(OWNER, &[], &app).unwrap_err();
        assert_eq!(error.code, ErrorCode::PolicyFailed);
        assert!(error.message.contains("AppContainer"));
    }

    #[test]
    fn overlapped_pipe_allows_concurrent_read_and_write() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::mpsc;
        use std::time::Duration;

        static NEXT: AtomicU64 = AtomicU64::new(1);
        let name = format!(
            r"\\.\pipe\husk-duplex-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        );
        let pipe = create_pipe_with_sddl(&name, "D:(A;;GA;;;AU)").unwrap();
        let (ready_tx, ready_rx) = mpsc::channel();
        let server = std::thread::spawn(move || {
            ready_tx.send(()).unwrap();
            accept_pipe(&pipe).unwrap();
            let mut writer = pipe.try_clone().unwrap();
            let mut reader = pipe;
            let reader_thread = std::thread::spawn(move || {
                let _: Option<Request> = crate::ipc::read_frame(&mut reader).unwrap();
            });
            // Let the reader block in ReadFile before writing on the duplicate handle.
            std::thread::sleep(Duration::from_millis(100));
            crate::ipc::write_frame(&mut writer, &Response::ok(7, json!({"ok": true}))).unwrap();
            reader_thread.join().unwrap();
        });
        ready_rx.recv().unwrap();
        let mut client = connect_pipe(&name).unwrap();
        let (response_tx, response_rx) = mpsc::channel();
        let client_thread = std::thread::spawn(move || {
            let response: Response = crate::ipc::read_frame(&mut client).unwrap().unwrap();
            let _ = response_tx.send(response);
        });
        let response = response_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("writer blocked behind the pending reader");
        assert!(response.ok);
        client_thread.join().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn pipe_sddl_denies_appcontainers_and_grants_owner() {
        let sddl = pipe_sddl(OWNER, &["S-1-5-21-555".into()]).unwrap();
        assert!(sddl.starts_with("D:PAI(D;;GA;;;S-1-15-2-1)(D;;GA;;;S-1-15-2-2)"));
        assert!(sddl.contains("(A;;GA;;;SY)"));
        assert!(sddl.contains("(A;;GA;;;BA)"));
        assert!(sddl.contains("(A;;GA;;;IU)"));
        assert!(sddl.contains(&format!("(A;;GA;;;{OWNER})")));
        assert!(sddl.contains("(A;;GA;;;S-1-5-21-555)"));
        // The deny ACEs must precede the allow ACEs.
        assert!(sddl.find("(D;;GA;;;S-1-15-2-1)").unwrap() < sddl.find("(A;;GA;;;SY)").unwrap());
        // SDDL injection is rejected.
        assert!(pipe_sddl("S-1-5-21-1)(A;;GA;;;WD", &[]).is_err());
        assert!(pipe_sddl("not-a-sid", &[]).is_err());
        assert!(pipe_sddl(OWNER, &["S-1-5-21-1)(A;;GA;;;WD".into()]).is_err());
    }

    #[test]
    fn admin_grant_expires_and_revokes() {
        let mut grants = GrantTable::new();
        let start = 1_000_000;
        let expires_at = grants.grant(7, start);
        assert_eq!(expires_at, start + GRANT_TTL_MS);
        grants.check(7, start + GRANT_TTL_MS - 1).unwrap();
        let error = grants.check(7, start + GRANT_TTL_MS).unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthRequired);
        // Expired grant is removed.
        assert!(grants.is_empty());

        grants.grant(7, start);
        grants.grant(8, start);
        grants.revoke(7);
        assert!(grants.check(7, start + 1).is_err());
        grants.check(8, start + 1).unwrap();
        grants.revoke_all();
        assert!(grants.check(8, start + 1).is_err());
    }

    #[test]
    fn service_uac_approval_and_windows_password_authentication() {
        let temp = TempDir::new("uac-flow");
        let store = Store::new(&temp.0);
        let mut core = ServiceCore::new(OWNER.to_string(), store.clone()).unwrap();
        let now = 5_000_000u64;
        core.connections
            .insert(1, account_client(OWNER, "Owner", "PC", true, false));
        core.connections
            .insert(2, account_client(OWNER, "Owner", "PC", true, true));
        let nonce = "a".repeat(64);

        // Grant-protected RPCs refuse a connection before UAC approval.
        let set_users = Request::new(1, "set_allowed_users", json!({"users": ["PC\\OtherAdmin"]}));
        assert_eq!(
            core.handle_request(1, &set_users, now).error.unwrap().code,
            ErrorCode::AuthRequired
        );

        // A non-elevated helper cannot create the approval.
        let approve = Request::new(3, "uac_approve", json!({"nonce": nonce}));
        assert_eq!(
            core.handle_request(1, &approve, now).error.unwrap().code,
            ErrorCode::AuthRequired
        );
        // The elevated helper records the one-time approval; the launcher redeems it.
        assert!(core.handle_request(2, &approve, now + 1).ok);
        let redeem = Request::new(4, "authenticate", json!({"uac_nonce": nonce}));
        let response = core.handle_request(1, &redeem, now + 2);
        assert!(response.ok, "{:?}", response.error);
        let expires = response.result.unwrap()["grant_expires_at"]
            .as_u64()
            .unwrap();
        assert_eq!(expires, now + 2 + GRANT_TTL_MS);
        // Nonce is single-use.
        assert_eq!(
            core.handle_request(1, &redeem, now + 3).error.unwrap().code,
            ErrorCode::AuthFailed
        );
        // A second connection has no grant.
        core.connections
            .insert(3, account_client(OWNER, "Owner", "PC", true, false));
        assert_eq!(
            core.handle_request(3, &set_users, now + 4)
                .error
                .unwrap()
                .code,
            ErrorCode::AuthRequired
        );

        // A grant can set allowed users; listed local administrators can then approve via UAC.
        let response = core.handle_request(1, &set_users, now + 5);
        assert!(response.ok, "{:?}", response.error);
        assert_eq!(core.config.allowed_windows_users, vec!["PC\\OtherAdmin"]);
        assert_eq!(
            store.load_config().unwrap().allowed_windows_users,
            vec!["PC\\OtherAdmin"]
        );
        let other_nonce = "b".repeat(64);
        core.connections.insert(
            4,
            account_client("S-1-5-21-999", "OtherAdmin", "PC", true, true),
        );
        core.connections.insert(
            5,
            account_client("S-1-5-21-999", "OtherAdmin", "PC", true, false),
        );
        let approve_other = Request::new(5, "uac_approve", json!({"nonce": other_nonce}));
        assert!(core.handle_request(4, &approve_other, now + 6).ok);
        let redeem_other = Request::new(6, "authenticate", json!({"uac_nonce": other_nonce}));
        assert!(core.handle_request(5, &redeem_other, now + 7).ok);

        // A non-owner not in the list is rejected even when elevated.
        core.connections.insert(
            6,
            account_client("S-1-5-21-777", "Stranger", "PC", true, true),
        );
        let stranger_nonce = "c".repeat(64);
        let approve_stranger = Request::new(7, "uac_approve", json!({"nonce": stranger_nonce}));
        assert_eq!(
            core.handle_request(6, &approve_stranger, now + 8)
                .error
                .unwrap()
                .code,
            ErrorCode::AuthRequired
        );

        // Remote/API authentication validates Windows credentials live and observes changes.
        core.use_test_credentials(&[
            ("PC\\OtherAdmin", "other password", true),
            ("Guest", "guest password", false),
        ]);
        assert!(
            core.verify_windows_credentials("PC\\OtherAdmin", "other password")
                .is_ok()
        );
        assert!(
            core.verify_windows_credentials("Guest", "guest password")
                .is_err()
        );
        core.use_test_credentials(&[("PC\\OtherAdmin", "new windows password", true)]);
        assert!(
            core.verify_windows_credentials("PC\\OtherAdmin", "other password")
                .is_err()
        );
        assert!(
            core.verify_windows_credentials("PC\\OtherAdmin", "new windows password")
                .is_ok()
        );

        // Invalid allowed-user names are rejected without changing the list.
        let invalid_users = core.handle_request(
            5,
            &Request::new(10, "set_allowed_users", json!({"users": ["bad\nname"]})),
            now + 10,
        );
        assert_eq!(invalid_users.error.unwrap().code, ErrorCode::Invalid);

        let log = fs::read_to_string(core.store.audit_path()).unwrap();
        assert!(log.contains("\"auth_success\""));
        assert!(log.contains("UAC local management approval granted"));
        assert!(log.contains("local management grant redeemed"));
    }

    #[test]
    fn switch_and_attach_require_grant_with_expiry() {
        let temp = TempDir::new("attach-grant");
        let store = Store::new(&temp.0);
        let mut core = ServiceCore::new(OWNER.to_string(), store.clone()).unwrap();
        core.connections
            .insert(1, client(OWNER, false, &installed_ui_path()));
        let now = 9_000_000u64;
        let switch = Request::new(1, "switch", json!({"profile_id": "missing"}));
        assert_eq!(
            core.handle_request(1, &switch, now).error.unwrap().code,
            ErrorCode::AuthRequired
        );
        grant_connection(&mut core, 1, now);
        assert_eq!(
            core.handle_request(1, &switch, now).error.unwrap().code,
            ErrorCode::NotFound
        );
        assert_eq!(
            core.handle_request(1, &switch, now + GRANT_TTL_MS)
                .error
                .unwrap()
                .code,
            ErrorCode::AuthRequired
        );

        let profile = isolated_profile("p1", "guid-1", IdentityMode::ExistingUser);
        write_profile_storage(&store, &profile, &temp.0.join("package-p1"), "data");
        core.config.profiles.push(profile);
        core.instances.push(Instance {
            record: crate::model::LaunchRecord {
                instance_id: "instance-1".into(),
                profile_id: "p1".into(),
                owner_sid: OWNER.into(),
                session_id: 1,
                pid: 42,
                start_time: "2026-01-01T00:00:00Z".into(),
                launch_mode: crate::model::LaunchMode::Isolated,
                identity_mode: Some(IdentityMode::ExistingUser),
                identity_sid: None,
                identity_name: None,
                appcontainer_sid: None,
                desktop_name: r"WinSta0\HuskSandbox-test".into(),
                applock_idle_timeout_ms: 0,
                applock_enabled: false,
                state: InstanceState::Running,
                terminal_status: None,
            },
            instance_number: 1,
            restart_required: false,
        });
        let launch = Request::new(2, "launch", json!({"profile_id": "p1", "session_id": 1}));
        core.grants.revoke(1);
        assert_eq!(
            core.handle_request(1, &launch, now).error.unwrap().code,
            ErrorCode::AuthRequired
        );
        grant_connection(&mut core, 1, now);
        assert_eq!(
            core.handle_request(1, &launch, now + 1).error.unwrap().code,
            ErrorCode::SessionUnavailable
        );
        assert_eq!(
            core.handle_request(1, &launch, now + 1 + GRANT_TTL_MS)
                .error
                .unwrap()
                .code,
            ErrorCode::AuthRequired
        );
    }

    #[test]
    fn open_vfs_browser_requires_grant_before_network_or_process_launch() {
        let temp = TempDir::new("vfs-browser-grant");
        let store = Store::new(&temp.0);
        let mut core = ServiceCore::new(OWNER.to_string(), store).unwrap();
        let response = core.handle_request(
            9,
            &Request::new(1, "open_vfs_browser", json!({"profile_id": "missing"})),
            100,
        );
        assert_eq!(response.error.unwrap().code, ErrorCode::AuthRequired);
    }

    #[test]
    fn remote_profile_lookup_resolves_unique_display_name() {
        let temp = TempDir::new("remote-profile-name");
        let store = Store::new(&temp.0);
        let mut core = ServiceCore::new(OWNER.to_string(), store).unwrap();
        let mut profile = isolated_profile("guid-1", "guid-1", IdentityMode::ExistingUser);
        profile.name = "saldo_monitor".into();
        core.config.profiles.push(profile.clone());
        assert_eq!(
            core.resolve_remote_profile_id("saldo_monitor").unwrap(),
            "guid-1"
        );
        assert_eq!(core.resolve_remote_profile_id("guid-1").unwrap(), "guid-1");
        assert_eq!(
            core.resolve_remote_profile_id("missing").unwrap_err().code,
            ErrorCode::NotFound
        );
        let mut duplicate = profile;
        duplicate.id = "guid-2".into();
        duplicate.sandbox_guid = Some("guid-2".into());
        core.config.profiles.push(duplicate);
        assert_eq!(
            core.resolve_remote_profile_id("saldo_monitor")
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );
    }

    #[test]
    fn set_api_bind_requires_grant_and_persists_valid_address() {
        let temp = TempDir::new("api-bind");
        let store = Store::new(&temp.0);
        let mut core = ServiceCore::new(OWNER.to_string(), store.clone()).unwrap();
        let now = 9_000_000u64;
        let unauth = core.handle_request(
            1,
            &Request::new(1, "set_api_bind", json!({"api_bind": "0.0.0.0:8765"})),
            now,
        );
        assert_eq!(unauth.error.unwrap().code, ErrorCode::AuthRequired);
        grant_connection(&mut core, 1, now + 1);
        let invalid = core.handle_request(
            1,
            &Request::new(4, "set_api_bind", json!({"api_bind": "not-an-address"})),
            now + 2,
        );
        assert_eq!(invalid.error.unwrap().code, ErrorCode::Invalid);
        let updated = core.handle_request(
            1,
            &Request::new(5, "set_api_bind", json!({"api_bind": "127.0.0.1:9999"})),
            now + 3,
        );
        assert!(updated.ok, "{:?}", updated.error);
        assert_eq!(core.config.api_bind, "127.0.0.1:9999");
        assert_eq!(store.load_config().unwrap().api_bind, "127.0.0.1:9999");
        let invalid_base = core.handle_request(
            1,
            &Request::new(
                6,
                "set_api_bind",
                json!({"api_bind": "127.0.0.1:9999", "remote_base_url": "vnc.example.com"}),
            ),
            now + 4,
        );
        assert_eq!(invalid_base.error.unwrap().code, ErrorCode::Invalid);
        let named = core.handle_request(
            1,
            &Request::new(
                7,
                "set_api_bind",
                json!({
                    "api_bind": "127.0.0.1:9999",
                    "remote_base_url": "https://vnc.example.com/",
                }),
            ),
            now + 5,
        );
        assert!(named.ok, "{:?}", named.error);
        assert_eq!(core.config.remote_base_url, "https://vnc.example.com");
        assert_eq!(
            store.load_config().unwrap().remote_base_url,
            "https://vnc.example.com"
        );
    }

    #[test]
    fn pending_restore_keeps_sandbox_guid_on_launch() {
        let temp = TempDir::new("pending-guid");
        let store = Store::new(&temp.0);
        let profile = isolated_profile("restored", "guid-restored", IdentityMode::ExistingUser);

        assert!(needs_fresh_sandbox_guid(&store, "guid-restored"));
        let root = temp.0.join("package-restored");
        write_profile_storage(&store, &profile, &root, "data");
        assert!(!needs_fresh_sandbox_guid(&store, "guid-restored"));

        fs::remove_dir_all(store.sandbox_dir("guid-restored")).unwrap();
        let pending = crate::backup::pending_restore_path(&store, "guid-restored");
        fs::create_dir_all(pending.parent().unwrap()).unwrap();
        fs::write(&pending, b"staged").unwrap();
        assert!(!needs_fresh_sandbox_guid(&store, "guid-restored"));
    }

    #[test]
    fn backup_and_restore_service_requires_grant_and_restages_vfs_image() {
        let temp = TempDir::new("backup-service");
        let store = Store::new(&temp.0);
        let mut core = ServiceCore::new(OWNER.to_string(), store.clone()).unwrap();
        let now = 8_000_000u64;
        let profile = isolated_profile("backup", "guid-backup", IdentityMode::ExistingUser);
        let root = temp.0.join("package-backup");
        write_profile_storage(&store, &profile, &root, "backup data");
        core.config.profiles.push(profile);
        let backup_path = temp.0.join("sample.huskbackup");

        let unauth = core.handle_request(
            9,
            &Request::new(
                1,
                "backup_sandbox",
                json!({"profile_id": "backup", "destination_path": backup_path.to_string_lossy()}),
            ),
            now,
        );
        assert_eq!(unauth.error.unwrap().code, ErrorCode::AuthRequired);
        assert!(!backup_path.exists());

        grant_connection(&mut core, 1, now + 1);
        let backup = core.handle_request(
            1,
            &Request::new(
                4,
                "backup_sandbox",
                json!({"profile_id": "backup", "destination_path": backup_path.to_string_lossy()}),
            ),
            now + 2,
        );
        assert!(backup.ok, "{:?}", backup.error);
        let summary = backup.result.unwrap()["backup"].clone();
        assert_eq!(summary["files"], 1);
        assert!(backup_path.is_file());

        // Simulate a removed profile and lost storage, then restore the single-file image.
        core.config.profiles.clear();
        fs::remove_dir_all(&root).unwrap();
        let restore = core.handle_request(
            1,
            &Request::new(
                5,
                "restore_sandbox",
                json!({"backup_path": backup_path.to_string_lossy()}),
            ),
            now + 3,
        );
        assert!(restore.ok, "{:?}", restore.error);
        assert_eq!(restore.result.as_ref().unwrap()["pending_vfs"], true);
        assert_eq!(core.config.profiles.len(), 1);
        let restored = core.config.profiles[0].clone();
        assert_eq!(restored.id, "backup");
        assert!(crate::backup::pending_restore_path(&store, "guid-backup").is_file());
        assert!(!needs_fresh_sandbox_guid(&store, "guid-backup"));
        let fresh_root = temp.0.join("fresh-package");
        fs::create_dir_all(&fresh_root).unwrap();
        crate::backup::apply_pending_restore(&store, &restored, &fresh_root).unwrap();
        assert_eq!(
            fs::read_to_string(fresh_root.join("config.txt")).unwrap(),
            "backup data"
        );
        assert!(
            fs::read_to_string(core.store.audit_path())
                .unwrap()
                .contains("\"event\":\"backup\"")
        );
    }

    #[test]
    fn purge_helpers_remove_store_data_and_ignore_missing_root() {
        let temp = TempDir::new("purge");
        let store = Store::new(&temp.0);
        store.ensure_layout().unwrap();
        fs::write(store.root().join("config.json"), b"{}").unwrap();
        fs::create_dir_all(store.root().join("third-party").join("cache")).unwrap();
        fs::write(
            store
                .root()
                .join("third-party")
                .join("cache")
                .join("file.bin"),
            b"binary",
        )
        .unwrap();
        remove_store_root(&store).unwrap();
        assert!(!store.root().exists());
        remove_store_root(&store).unwrap();
        assert!(purge_all_data(&store).is_ok());
    }

    #[test]
    fn backup_and_repair_preflight_and_orphan_cleanup() {
        let temp = TempDir::new("repair");
        let store = Store::new(&temp.0);
        store.ensure_layout().unwrap();
        let config = Config::new(OWNER.to_string());
        store.save_config(&config).unwrap();
        fs::write(store.auth_path(), b"{\"schema_version\":1}").unwrap();
        let count = backup_config_and_auth(&store).unwrap();
        assert_eq!(count, 2);
        assert!(store.config_path().with_extension("json.bak").is_file());
        assert!(store.auth_path().with_extension("json.bak").is_file());
        // Repair preflight refuses unknown future schema versions.
        let future = temp.0.join("future");
        fs::create_dir_all(&future).unwrap();
        let future_store = Store::new(&future);
        fs::write(
            future_store.config_path(),
            br#"{"schema_version":99,"owner_sid":"S-1-5-21-42","profiles":[]}"#,
        )
        .unwrap();
        assert!(repair_preflight(&future_store).is_err());
        assert!(repair_preflight(&store).is_ok());

        // Orphaned sandbox directories are removed, active profile dirs are kept.
        let active_dir = store.sandbox_dir("active-guid");
        let orphan_dir = store.sandbox_dir("orphan-guid");
        fs::create_dir_all(active_dir.join("registry")).unwrap();
        fs::create_dir_all(orphan_dir.join("registry")).unwrap();
        fs::write(orphan_dir.join("registry").join("husk.hiv"), b"hive").unwrap();
        let mut active_config = config.clone();
        let profile = crate::model::Profile {
            id: "p1".into(),
            name: "App".into(),
            executable: r"C:\\App\\app.exe".into(),
            app_id: "app".into(),
            process_names: vec!["app.exe".into()],
            helper_rules: vec![],
            launch_mode: crate::model::LaunchMode::Isolated,
            identity_mode: Some(crate::model::IdentityMode::ExistingUser),
            permitted_paths: vec![],
            runtime_dlls: vec![],
            network_policy: crate::model::NetworkPolicy::Allow,
            network_endpoints: vec![],
            applock: crate::model::AppLockConfig::default(),
            sandbox_guid: Some("active-guid".into()),
            dedicated_user_name: None,
            dedicated_user_sid: None,
            cleanup_required: false,
        };
        profile.validate().unwrap();
        active_config.profiles.push(profile);
        let removed = cleanup_orphaned_sandboxes(&store, &active_config).unwrap();
        assert_eq!(removed, 1);
        assert!(active_dir.is_dir());
        assert!(!orphan_dir.exists());
    }

    #[test]
    fn vfs_service_requires_grant_and_reads_writes_audits() {
        let temp = TempDir::new("vfs-service");
        let store = Store::new(&temp.0);
        let mut core = ServiceCore::new(OWNER.to_string(), store.clone()).unwrap();
        let now = 7_000_000u64;

        let existing = isolated_profile("existing", "guid-existing", IdentityMode::ExistingUser);
        let mut dedicated =
            isolated_profile("dedicated", "guid-dedicated", IdentityMode::DedicatedUser);
        dedicated.dedicated_user_name = Some("HuskDedicated".into());
        dedicated.dedicated_user_sid = Some("S-1-5-21-9".into());
        let existing_root = temp.0.join("package-existing");
        let dedicated_root = temp.0.join("package-dedicated");
        write_profile_storage(&store, &existing, &existing_root, "original existing");
        write_profile_storage(&store, &dedicated, &dedicated_root, "original dedicated");
        core.config.profiles.push(existing);
        core.config.profiles.push(dedicated);
        core.config.profiles.push(isolated_profile(
            "uninitialized",
            "guid-uninitialized",
            IdentityMode::ExistingUser,
        ));

        // Without a management grant every VFS method is refused and nothing changes.
        for (id, method, params) in [
            (1, "vfs_list", json!({"profile_id": "existing", "path": ""})),
            (
                2,
                "vfs_read",
                json!({"profile_id": "existing", "path": "config.txt"}),
            ),
            (
                3,
                "vfs_write",
                json!({"profile_id": "existing", "path": "config.txt", "content": "refused"}),
            ),
        ] {
            let response = core.handle_request(9, &Request::new(id, method, params), now);
            assert_eq!(
                response.error.unwrap().code,
                ErrorCode::AuthRequired,
                "{method}"
            );
        }
        assert_eq!(
            fs::read_to_string(existing_root.join("config.txt")).unwrap(),
            "original existing"
        );

        grant_connection(&mut core, 1, now + 1);

        for (profile_id, root, original) in [
            ("existing", &existing_root, "original existing"),
            ("dedicated", &dedicated_root, "original dedicated"),
        ] {
            let response = core.handle_request(
                1,
                &Request::new(
                    10,
                    "vfs_list",
                    json!({"profile_id": profile_id, "path": ""}),
                ),
                now + 2,
            );
            assert!(response.ok, "list {profile_id}");
            let entries = response.result.unwrap()["entries"]
                .as_array()
                .unwrap()
                .clone();
            assert!(entries.iter().any(|entry| entry["name"] == "config.txt"));

            let response = core.handle_request(
                1,
                &Request::new(
                    11,
                    "vfs_read",
                    json!({"profile_id": profile_id, "path": "config.txt"}),
                ),
                now + 3,
            );
            assert!(response.ok, "read {profile_id}");
            assert_eq!(response.result.unwrap()["content"], original);

            let edited = format!("edited-{profile_id}-not-in-audit");
            let response = core.handle_request(
                1,
                &Request::new(
                    12,
                    "vfs_write",
                    json!({"profile_id": profile_id, "path": "config.txt", "content": edited}),
                ),
                now + 4,
            );
            assert!(response.ok, "write {profile_id}");
            assert_eq!(response.result.unwrap()["ok"], true);
            assert_eq!(fs::read_to_string(root.join("config.txt")).unwrap(), edited);
        }

        // Uninitialized storage reports the launch guidance and creates nothing.
        let response = core.handle_request(
            1,
            &Request::new(
                13,
                "vfs_list",
                json!({"profile_id": "uninitialized", "path": ""}),
            ),
            now + 5,
        );
        let error = response.error.unwrap();
        assert_eq!(error.code, ErrorCode::NotFound);
        assert_eq!(
            error.message,
            "sandbox storage is not initialized; launch the application once first"
        );
        assert!(!store.sandbox_dir("guid-uninitialized").exists());

        // A failed save leaves the original file untouched and audits nothing for it.
        let locked = existing_root.join("locked.txt");
        fs::write(&locked, "keep original").unwrap();
        let original_permissions = fs::metadata(&locked).unwrap().permissions();
        let mut permissions = original_permissions.clone();
        permissions.set_readonly(true);
        fs::set_permissions(&locked, permissions).unwrap();
        let response = core.handle_request(
            1,
            &Request::new(
                14,
                "vfs_write",
                json!({"profile_id": "existing", "path": "locked.txt", "content": "must not apply"}),
            ),
            now + 6,
        );
        assert_eq!(response.error.unwrap().code, ErrorCode::Internal);
        assert_eq!(fs::read_to_string(&locked).unwrap(), "keep original");
        fs::set_permissions(&locked, original_permissions).unwrap();

        // Successful saves are audited with profile ID and relative path, never content.
        let log = fs::read_to_string(core.store.audit_path()).unwrap();
        assert!(log.contains("\"event\":\"profile_change\""));
        assert!(log.contains("\"profile_id\":\"existing\""));
        assert!(log.contains("\"profile_id\":\"dedicated\""));
        assert!(log.contains("\"result\":\"ok\""));
        assert!(log.contains("virtual filesystem file saved: config.txt"));
        assert!(!log.contains("edited-existing-not-in-audit"));
        assert!(!log.contains("edited-dedicated-not-in-audit"));
        assert!(!log.contains("must not apply"));
    }

    #[test]
    fn api_sessions_expire_after_idle_or_max_lifetime() {
        let temp = TempDir::new("api-session");
        let store = Store::new(&temp.0);
        let mut core = ServiceCore::new(OWNER.to_string(), store).unwrap();
        let user = auth::WindowsUser {
            account: "Admin".into(),
            domain: "PC".into(),
            is_admin: true,
        };
        let (token, info) = core.create_api_session(&user, 1_000).unwrap();
        assert_eq!(info.expires_at, 1_000 + API_SESSION_MAX_MS);
        let last = 1_000 + API_SESSION_IDLE_MS - 1;
        assert!(core.validate_api_session(&token, last).is_ok());
        let last = last + API_SESSION_IDLE_MS - 1;
        assert!(core.validate_api_session(&token, last).is_ok());
        assert!(
            core.validate_api_session(&token, last + API_SESSION_IDLE_MS)
                .is_err()
        );
        let (long_token, _) = core.create_api_session(&user, 0).unwrap();
        core.api_sessions.get_mut(&long_token).unwrap().last_used_at = API_SESSION_MAX_MS;
        assert!(
            core.validate_api_session(&long_token, API_SESSION_MAX_MS)
                .is_err()
        );
    }

    #[test]
    fn remote_sessions_expire_without_input_after_thirty_minutes() {
        assert_eq!(crate::remote::REMOTE_IDLE_TIMEOUT_MS, 30 * 60 * 1000);
        let temp = TempDir::new("remote-idle");
        let store = Store::new(&temp.0);
        let mut core = ServiceCore::new(OWNER.to_string(), store).unwrap();
        core.remote_sessions.insert(
            "token".into(),
            RemoteSession {
                profile_id: "profile".into(),
                session_id: 1,
                desktop_name: r"WinSta0\HuskSandbox-test".into(),
                expires_at: u64::MAX,
                last_activity_at: 0,
            },
        );
        let error = core
            .remote_validate_request("profile", "token")
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthRequired);
        assert!(core.remote_sessions.is_empty());
    }

    #[test]
    fn query_client_identity_reads_current_process_token() {
        let name = format!(r"\\.\pipe\husk-ident-{}-{}", std::process::id(), now_ms());
        let pipe = create_pipe_with_sddl(&name, "D:(A;;GA;;;AU)").unwrap();
        let server = std::thread::spawn(move || {
            accept_pipe(&pipe).unwrap();
            query_client_identity(&pipe)
        });
        let _client = connect_pipe(&name).unwrap();
        let identity = server.join().unwrap().expect("client identity");
        assert!(identity.user_sid.starts_with("S-1-5-21-"));
        assert!(!identity.account.is_empty());
        assert!(!identity.is_appcontainer);
        assert!(!identity.image_path.is_empty());
        assert_ne!(identity.session_id, u32::MAX);
    }
}
