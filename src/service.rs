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
use crate::auth::{self, AuthError, AuthPurpose, RateLimiter};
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
    pub is_appcontainer: bool,
    pub image_path: String,
    pub session_id: u32,
}

/// Only the designated owner SID, a non-AppContainer token, and the installed UI image may use
/// the management pipe.
pub fn authorize_client(owner_sid: &str, client: &ClientIdentity) -> Result<(), ServiceError> {
    if client.is_appcontainer {
        return Err(ServiceError::new(
            ErrorCode::PolicyFailed,
            "AppContainer clients cannot use the management pipe",
        ));
    }
    if owner_sid.trim().is_empty() || client.user_sid != owner_sid {
        return Err(ServiceError::auth_required(
            "client is not the designated owner",
        ));
    }
    if !is_ui_image(&client.image_path) {
        return Err(ServiceError::new(
            ErrorCode::PolicyFailed,
            "client image is not the installed husk UI",
        ));
    }
    Ok(())
}

fn is_ui_image(image_path: &str) -> bool {
    let trimmed = image_path.trim();
    if trimmed.is_empty() {
        return false;
    }
    let path = std::path::Path::new(trimmed);
    if !path.is_absolute() {
        return false;
    }
    path.file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.eq_ignore_ascii_case("husk.exe"))
        .unwrap_or(false)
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

/// Pipe DACL: deny AppContainer SIDs first, then allow SYSTEM, Administrators, and the owner.
pub fn pipe_sddl(owner_sid: &str) -> Result<String, ServiceError> {
    validate_sid(owner_sid)?;
    Ok(format!(
        "D:PAI(D;;GA;;;S-1-15-2-1)(D;;GA;;;S-1-15-2-2)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{owner_sid})"
    ))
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
        use windows_sys::Win32::Foundation::ERROR_BROKEN_PIPE;
        use windows_sys::Win32::Storage::FileSystem::ReadFile;
        let mut read: u32 = 0;
        // SAFETY: buf is valid for buf.len() bytes and read points to a valid u32.
        let ok = unsafe {
            ReadFile(
                self.handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut read,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
                return Ok(0);
            }
            return Err(error);
        }
        Ok(read as usize)
    }
}

#[cfg(windows)]
impl Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        use windows_sys::Win32::Storage::FileSystem::WriteFile;
        let mut written: u32 = 0;
        // SAFETY: buf is valid for buf.len() bytes and written points to a valid u32.
        let ok = unsafe {
            WriteFile(
                self.handle,
                buf.as_ptr(),
                buf.len() as u32,
                &mut written,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(written as usize)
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
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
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
            PIPE_ACCESS_DUPLEX,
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
    use windows_sys::Win32::Foundation::ERROR_PIPE_CONNECTED;
    use windows_sys::Win32::System::Pipes::ConnectNamedPipe;
    // SAFETY: the handle is an open pipe instance; blocking connect uses no OVERLAPPED.
    let ok = unsafe { ConnectNamedPipe(pipe.handle, std::ptr::null_mut()) };
    if ok != 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) {
        Ok(())
    } else {
        Err(error)
    }
}

#[cfg(windows)]
pub fn connect_pipe(name: &str) -> io::Result<PipeStream> {
    use windows_sys::Win32::Foundation::{
        ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, OPEN_EXISTING};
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
                0,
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
fn wide_ptr_to_string(pointer: *const u16) -> String {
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

/// Shared in-memory service state.
pub struct ServiceCore {
    pub owner_sid: String,
    pub store: Store,
    pub audit: AuditLog,
    pub limiter: RateLimiter,
    pub grants: GrantTable,
    pub config: Config,
    pub instances: Vec<Instance>,
    pub processes: HashMap<String, LaunchedProcess>,
    #[cfg(windows)]
    pub session_hosts: HashMap<u32, PipeStream>,
    session_nonces: HashMap<u32, String>,
    ui_senders: HashMap<u64, mpsc::Sender<UiOutgoing>>,
    event_version: u64,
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
            instances,
            processes: HashMap::new(),
            #[cfg(windows)]
            session_hosts: HashMap::new(),
            session_nonces: HashMap::new(),
            ui_senders: HashMap::new(),
            event_version: 0,
        })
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
        match request.method.as_str() {
            "hello" => self.handle_hello(request),
            "list" => self.handle_list(request),
            "setup_password" => self.handle_setup_password(request),
            "authenticate" => self.handle_authenticate(connection_id, request, now_ms),
            "change_password" => self.handle_change_password(connection_id, request, now_ms),
            "add_profile" => self.handle_add_profile(connection_id, request, now_ms),
            "update_profile" => self.handle_update_profile(connection_id, request, now_ms),
            "remove_profile" => self.handle_remove_profile(connection_id, request, now_ms),
            "change_identity" => self.handle_change_identity(connection_id, request, now_ms),
            "set_permitted_paths" => {
                self.handle_set_permitted_paths(connection_id, request, now_ms)
            }
            "set_network" => self.handle_set_network(connection_id, request, now_ms),
            "launch" => self.handle_launch(request),
            "terminate" => self.handle_terminate(request),
            "lock" => self.handle_lock(request),
            "unlock" => self.handle_unlock(request, now_ms),
            "switch" => self.handle_switch(request),
            "vfs_list" => self.handle_vfs_list(connection_id, request, now_ms),
            "vfs_import" => self.handle_vfs_import(connection_id, request, now_ms),
            "vfs_delete" => self.handle_vfs_delete(connection_id, request, now_ms),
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

    fn rate_limited_error(id: u64, remaining_seconds: u64) -> Response {
        Response::error(
            id,
            ErrorCode::RateLimited,
            format!("Too many attempts. Try again in {remaining_seconds} seconds."),
        )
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
                "has_password": self.store.auth_path().is_file(),
                "profiles": self.config.profiles,
                "instances": self.instances,
            }),
        )
    }

    fn handle_list(&self, request: &Request) -> Response {
        Response::ok(
            request.id,
            json!({
                "profiles": self.config.profiles,
                "instances": self.instances,
            }),
        )
    }

    fn handle_setup_password(&mut self, request: &Request) -> Response {
        let Some(password) = request.params.get("password").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "password is required");
        };
        if self.store.auth_path().exists() {
            return Response::error(
                request.id,
                ErrorCode::Conflict,
                "sandbox administrator password is already configured",
            );
        }
        if let Err(error) = auth::setup_password(&self.store, password) {
            return match error {
                AuthError::InvalidPassword(message) => {
                    Response::error(request.id, ErrorCode::Invalid, message)
                }
                AuthError::AlreadyConfigured => Response::error(
                    request.id,
                    ErrorCode::Conflict,
                    "sandbox administrator password is already configured",
                ),
                other => Response::error(request.id, ErrorCode::Internal, other.to_string()),
            };
        }
        let event = AuditEvent::new(AuditEventKind::AuthSuccess, self.actor(), "ok")
            .detail("sandbox administrator password set up");
        if let Err(error) = self.record_audit(event) {
            return Self::error_response(request.id, error);
        }
        Response::ok(request.id, json!({"ok": true}))
    }

    fn handle_authenticate(
        &mut self,
        connection_id: u64,
        request: &Request,
        now_ms: u64,
    ) -> Response {
        if let Err(remaining) = self.limiter.check(AuthPurpose::Management, now_ms) {
            let event = AuditEvent::new(AuditEventKind::AuthFailure, self.actor(), "rate_limited")
                .detail("authentication attempt during cooldown");
            if let Err(error) = self.record_audit(event) {
                return Self::error_response(request.id, error);
            }
            return Self::rate_limited_error(request.id, remaining);
        }
        let Some(password) = request.params.get("password").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "password is required");
        };
        match auth::verify_stored_password(&self.store, password) {
            Ok(true) => {
                self.limiter.record_success(AuthPurpose::Management);
                let expires_at = self.grants.grant(connection_id, now_ms);
                let event = AuditEvent::new(AuditEventKind::AuthSuccess, self.actor(), "ok")
                    .detail("management authentication succeeded");
                if let Err(error) = self.record_audit(event) {
                    return Self::error_response(request.id, error);
                }
                Response::ok(request.id, json!({"grant_expires_at": expires_at}))
            }
            Ok(false) => {
                let cooldown = self.limiter.record_failure(AuthPurpose::Management, now_ms);
                let event = AuditEvent::new(AuditEventKind::AuthFailure, self.actor(), "failed")
                    .detail("management authentication failed");
                if let Err(error) = self.record_audit(event) {
                    return Self::error_response(request.id, error);
                }
                match cooldown {
                    Err(remaining) => Self::rate_limited_error(request.id, remaining),
                    Ok(()) => Response::error(
                        request.id,
                        ErrorCode::AuthFailed,
                        "Sandbox administrator password is incorrect.",
                    ),
                }
            }
            Err(AuthError::NoPasswordConfigured) => Response::error(
                request.id,
                ErrorCode::Conflict,
                "sandbox administrator password is not configured",
            ),
            Err(error) => Response::error(request.id, ErrorCode::Internal, error.to_string()),
        }
    }

    fn handle_change_password(
        &mut self,
        connection_id: u64,
        request: &Request,
        now_ms: u64,
    ) -> Response {
        if let Err(error) = self.grants.check(connection_id, now_ms) {
            return Self::error_response(request.id, error);
        }
        let Some(current) = request.params.get("current").and_then(Value::as_str) else {
            return Response::error(
                request.id,
                ErrorCode::Invalid,
                "current password is required",
            );
        };
        let Some(new_password) = request.params.get("new").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "new password is required");
        };
        if let Err(remaining) = self.limiter.check(AuthPurpose::Management, now_ms) {
            let event = AuditEvent::new(AuditEventKind::AuthFailure, self.actor(), "rate_limited")
                .detail("password change during cooldown");
            if let Err(error) = self.record_audit(event) {
                return Self::error_response(request.id, error);
            }
            return Self::rate_limited_error(request.id, remaining);
        }
        match auth::change_password(&self.store, current, new_password) {
            Ok(()) => {
                self.limiter.record_success(AuthPurpose::Management);
                let event = AuditEvent::new(AuditEventKind::AuthSuccess, self.actor(), "ok")
                    .detail("sandbox administrator password changed");
                if let Err(error) = self.record_audit(event) {
                    return Self::error_response(request.id, error);
                }
                Response::ok(request.id, json!({"ok": true}))
            }
            Err(AuthError::WrongPassword) => {
                let cooldown = self.limiter.record_failure(AuthPurpose::Management, now_ms);
                let event = AuditEvent::new(AuditEventKind::AuthFailure, self.actor(), "failed")
                    .detail("password change rejected: current password incorrect");
                if let Err(error) = self.record_audit(event) {
                    return Self::error_response(request.id, error);
                }
                match cooldown {
                    Err(remaining) => Self::rate_limited_error(request.id, remaining),
                    Ok(()) => Response::error(
                        request.id,
                        ErrorCode::AuthFailed,
                        "Current password is incorrect.",
                    ),
                }
            }
            Err(AuthError::InvalidPassword(message)) => {
                Response::error(request.id, ErrorCode::Invalid, message)
            }
            Err(AuthError::NoPasswordConfigured) => Response::error(
                request.id,
                ErrorCode::Conflict,
                "sandbox administrator password is not configured",
            ),
            Err(error) => Response::error(request.id, ErrorCode::Internal, error.to_string()),
        }
    }

    fn persist_config(&self, event: AuditEvent) -> Result<(), ServiceError> {
        self.store
            .save_config(&self.config)
            .map_err(|error| ServiceError::internal(error.to_string()))?;
        self.record_audit(event)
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
        if profile.sandbox_guid.is_none() {
            match new_guid() {
                Ok(guid) => profile.sandbox_guid = Some(guid),
                Err(error) => return Self::error_response(request.id, error),
            }
        }
        if let Err(message) = profile.validate() {
            return Response::error(request.id, ErrorCode::Invalid, message);
        }
        if self
            .config
            .profiles
            .iter()
            .any(|item| item.id == profile.id)
        {
            return Response::error(request.id, ErrorCode::Conflict, "profile already exists");
        }
        let id = profile.id.clone();
        self.config.profiles.push(profile.clone());
        let event = AuditEvent::new(AuditEventKind::ProfileChange, self.owner_sid.clone(), "ok")
            .profile(id)
            .detail("profile added");
        if let Err(error) = self.persist_config(event) {
            return Self::error_response(request.id, error);
        }
        Response::ok(request.id, json!({"profile": profile}))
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
        let profile: Profile = match request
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
        if let Err(message) = profile.validate() {
            return Response::error(request.id, ErrorCode::Invalid, message);
        }
        let Some(index) = self
            .config
            .profiles
            .iter()
            .position(|item| item.id == profile.id)
        else {
            return Response::error(request.id, ErrorCode::NotFound, "profile not found");
        };
        let existing = &self.config.profiles[index];
        if existing.identity_mode != profile.identity_mode
            && self
                .instances
                .iter()
                .any(|instance| instance.record.profile_id == profile.id)
        {
            return Response::error(
                request.id,
                ErrorCode::Conflict,
                "identity mode cannot change while the sandbox instance exists",
            );
        }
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
            return Self::error_response(request.id, error);
        }
        let event = AuditEvent::new(AuditEventKind::ProfileChange, self.owner_sid.clone(), "ok")
            .profile(id)
            .detail("profile updated");
        if let Err(error) = self.persist_config(event) {
            return Self::error_response(request.id, error);
        }
        Response::ok(request.id, json!({"profile": profile}))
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
        if self.config.profiles[index].is_isolated()
            && self
                .instances
                .iter()
                .any(|instance| instance.record.profile_id == profile_id)
        {
            return Response::error(
                request.id,
                ErrorCode::Conflict,
                "terminate the sandbox before removing its profile",
            );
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
        self.config.profiles[index].identity_mode = Some(identity_mode);
        let profile = self.config.profiles[index].clone();
        let event = AuditEvent::new(AuditEventKind::IdentityChange, self.owner_sid.clone(), "ok")
            .profile(profile_id)
            .detail(format!("identity mode set to {}", identity_mode.label()));
        if let Err(error) = self.persist_config(event) {
            return Self::error_response(request.id, error);
        }
        Response::ok(request.id, json!({"profile": profile}))
    }

    fn handle_lock(&mut self, request: &Request) -> Response {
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
        if self.instances[index].record.state == InstanceState::Locked {
            return Response::ok(request.id, json!({"ok": true}));
        }
        self.instances[index].record.state = InstanceState::Locked;
        let session_id = self.instances[index].record.session_id;
        let pid = self.instances[index].record.pid;
        if let Err(error) = self.save_instances() {
            return Self::error_response(request.id, error);
        }
        let switched = self.send_session_command(session_id, "switch_default", json!({}));
        if let Err(error) = switched {
            let event = applock::lock_audit_event(
                &self.owner_sid,
                profile_id,
                session_id,
                pid,
                None,
                "failed",
            );
            let _ = self.record_audit(event);
            return Self::error_response(request.id, error);
        }
        let event =
            applock::lock_audit_event(&self.owner_sid, profile_id, session_id, pid, None, "ok");
        if let Err(error) = self.record_audit(event) {
            return Self::error_response(request.id, error);
        }
        self.broadcast_event(
            crate::ipc::EVENT_LOCK_CHANGED,
            applock::lock_changed_payload(profile_id, applock::LockState::Locked),
        );
        Response::ok(request.id, json!({"ok": true}))
    }

    fn handle_unlock(&mut self, request: &Request, now_ms: u64) -> Response {
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let Some(password) = request.params.get("password").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "password is required");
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
        if self.instances[index].record.state != InstanceState::Locked {
            return Response::error(request.id, ErrorCode::Invalid, "the sandbox is not locked");
        }
        let session_id = self.instances[index].record.session_id;
        let pid = self.instances[index].record.pid;
        let desktop_name = self.instances[index].record.desktop_name.clone();
        let password = password.to_string();
        let verified =
            match applock::unlock_with_password(&mut self.limiter, &password, now_ms, |candidate| {
                auth::verify_stored_password(&self.store, candidate).unwrap_or(false)
            }) {
                Ok(()) => true,
                Err(applock::UnlockError::WrongPassword) => {
                    let event =
                        AuditEvent::new(AuditEventKind::AuthFailure, &self.owner_sid, "failed")
                            .profile(profile_id)
                            .detail("unlock failed: incorrect sandbox administrator password");
                    let _ = self.record_audit(event);
                    return Response::error(request.id, ErrorCode::AuthFailed, "Unlock failed");
                }
                Err(applock::UnlockError::RateLimited(remaining)) => {
                    let event = AuditEvent::new(
                        AuditEventKind::AuthFailure,
                        &self.owner_sid,
                        "rate_limited",
                    )
                    .profile(profile_id)
                    .detail("unlock rate limited");
                    let _ = self.record_audit(event);
                    return Response::error(
                        request.id,
                        ErrorCode::RateLimited,
                        format!("Too many attempts. Try again in {remaining} seconds."),
                    );
                }
            };
        if !verified {
            return Response::error(request.id, ErrorCode::AuthFailed, "Unlock failed");
        }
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

    fn handle_switch(&mut self, request: &Request) -> Response {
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
        match self.instances[index].record.state {
            InstanceState::Locked => Response::error(
                request.id,
                ErrorCode::LockRequired,
                "the sandbox is locked; unlock it to switch",
            ),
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

    fn send_session_command(
        &mut self,
        session_id: u32,
        method: &str,
        params: Value,
    ) -> Result<Value, ServiceError> {
        let Some(stream) = self.session_hosts.get_mut(&session_id) else {
            return Err(ServiceError::new(
                ErrorCode::SessionUnavailable,
                "session host is unavailable",
            ));
        };
        let request = Request::new(0, method, params);
        ipc::write_frame(stream, &request)
            .map_err(|error| ServiceError::new(ErrorCode::SessionUnavailable, error.to_string()))?;
        let response: Option<Response> = ipc::read_frame(stream)
            .map_err(|error| ServiceError::new(ErrorCode::SessionUnavailable, error.to_string()))?;
        match response {
            Some(response) if response.ok => Ok(response.result.unwrap_or(Value::Null)),
            Some(response) => {
                let (code, message) = response
                    .error
                    .map(|error| (error.code, error.message))
                    .unwrap_or((ErrorCode::Internal, "session host returned an error".into()));
                Err(ServiceError::new(code, message))
            }
            None => Err(ServiceError::new(
                ErrorCode::SessionUnavailable,
                "session host disconnected",
            )),
        }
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
        let restricted = crate::sandbox::default_restricted_roots(r"C:\Users\default", r"C:\Users");
        for path in &paths {
            if let Err(error) = crate::sandbox::validate_permitted_path(path, &restricted) {
                return Response::error(request.id, error.code, error.message);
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
        self.config.profiles[index].permitted_paths = paths;
        let profile = self.config.profiles[index].clone();
        if let Err(error) = self.mark_restart_required(profile_id) {
            return Self::error_response(request.id, error);
        }
        let event = AuditEvent::new(AuditEventKind::ProfileChange, self.owner_sid.clone(), "ok")
            .profile(profile_id)
            .detail("permitted directories updated");
        if let Err(error) = self.persist_config(event) {
            return Self::error_response(request.id, error);
        }
        Response::ok(request.id, json!({"profile": profile}))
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

    fn handle_launch(&mut self, request: &Request) -> Response {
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
        let mut profile = match self
            .config
            .profiles
            .iter()
            .find(|profile| profile.id == profile_id)
        {
            Some(profile) => profile.clone(),
            None => return Response::error(request.id, ErrorCode::NotFound, "profile not found"),
        };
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
        {
            if existing.record.state == InstanceState::Locked {
                return Response::error(
                    request.id,
                    ErrorCode::LockRequired,
                    "the sandbox is locked; unlock it to switch",
                );
            }
            return Response::ok(request.id, json!({"instance": existing}));
        }
        if profile.launch_mode == crate::model::LaunchMode::Isolated
            && profile.identity_mode == Some(IdentityMode::DedicatedUser)
            && profile.dedicated_user_sid.is_none()
        {
            match crate::identity::provision_dedicated_user(&self.store, &mut profile) {
                Ok(_) => {
                    if let Some(stored) = self
                        .config
                        .profiles
                        .iter_mut()
                        .find(|item| item.id == profile.id)
                    {
                        stored.dedicated_user_name = profile.dedicated_user_name.clone();
                        stored.dedicated_user_sid = profile.dedicated_user_sid.clone();
                    }
                    if let Err(error) = self.store.save_config(&self.config) {
                        let _ = crate::identity::remove_dedicated_user(&self.store, &profile);
                        return Self::error_response(
                            request.id,
                            ServiceError::internal(error.to_string()),
                        );
                    }
                }
                Err(error) => {
                    self.audit_policy_failure(profile_id, &error.message);
                    return Response::error(request.id, error.code, error.message);
                }
            }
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
        let store = self.store.clone();
        let mut on_desktop =
            |desktop: &str, package_sid: &str| -> Result<(), launcher::LaunchError> {
                self.send_session_command(
                    session_id,
                    "create_desktop",
                    json!({"name": desktop, "package_sid": package_sid}),
                )
                .map(|_| ())
                .map_err(|error| launcher::LaunchError::new(error.code, error.message))
            };
        let launched = match if profile.launch_mode == crate::model::LaunchMode::Isolated {
            launcher::launch_isolated(&plan, &profile, &context, &store, &mut on_desktop)
        } else {
            launcher::launch_launcher_only(&plan)
        } {
            Ok(launched) => launched,
            Err(error) => {
                self.audit_policy_failure(profile_id, &error.message);
                return Response::error(request.id, error.code, error.message);
            }
        };
        if profile.is_isolated()
            && let Err(error) = self.send_session_command(
                session_id,
                "start_registry_broker",
                json!({"profile_id": profile.id}),
            )
        {
            launched.terminate_tree(launcher::GRACEFUL_TERMINATE_TIMEOUT_MS);
            self.audit_policy_failure(profile_id, &error.message);
            return Response::error(request.id, error.code, error.message);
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
        if let Err(error) = self.save_instances() {
            if let Some(process) = self.processes.remove(profile_id) {
                process.terminate_tree(launcher::GRACEFUL_TERMINATE_TIMEOUT_MS);
            }
            self.instances
                .retain(|item| item.record.profile_id != profile_id);
            return Self::error_response(request.id, error);
        }
        let event = AuditEvent::new(AuditEventKind::Launch, self.owner_sid.clone(), "ok")
            .profile(profile_id)
            .session(session_id)
            .pid(instance.record.pid)
            .detail(if profile.is_isolated() {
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
            let _ = self.save_instances();
            return Self::error_response(request.id, error);
        }
        Response::ok(request.id, json!({"instance": instance}))
    }

    fn handle_terminate(&mut self, request: &Request) -> Response {
        let Some(profile_id) = request.params.get("profile_id").and_then(Value::as_str) else {
            return Response::error(request.id, ErrorCode::Invalid, "profile_id is required");
        };
        let profile_id = profile_id.to_string();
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
        let mut instance = self.instances.remove(index);
        if let Some(process) = self.processes.remove(&profile_id) {
            process.terminate_tree(launcher::GRACEFUL_TERMINATE_TIMEOUT_MS);
        }
        if instance.record.launch_mode.is_isolated() {
            let desktop = instance.record.desktop_name.clone();
            let _ = self.send_session_command(
                instance.record.session_id,
                "destroy_desktop",
                json!({"name": desktop}),
            );
        }
        instance.record.state = InstanceState::Stopped;
        instance.record.terminal_status = Some("terminated".into());
        if let Err(error) = self.append_history(&instance) {
            self.instances.insert(index, instance);
            let _ = self.save_instances();
            return Self::error_response(request.id, error);
        }
        if let Err(error) = self.save_instances() {
            return Self::error_response(request.id, error);
        }
        let event = AuditEvent::new(AuditEventKind::Terminate, self.owner_sid.clone(), "ok")
            .profile(profile_id)
            .session(instance.record.session_id)
            .pid(instance.record.pid)
            .detail("terminated process tree");
        if let Err(error) = self.record_audit(event) {
            return Self::error_response(request.id, error);
        }
        Response::ok(request.id, json!({"ok": true}))
    }

    fn sandbox_root(&self, profile: &Profile) -> Result<std::path::PathBuf, ServiceError> {
        let profile_guid = sandbox::normalize_profile_guid(profile);
        let metadata = sandbox::read_sandbox_metadata(&self.store, &profile_guid)
            .map_err(|error| ServiceError::new(error.code, error.message))?
            .ok_or_else(|| {
                ServiceError::new(ErrorCode::NotFound, "sandbox storage is not initialized")
            })?;
        Ok(std::path::PathBuf::from(metadata.package_root))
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
        let profile_id = profile_id.to_string();
        let Some(index) = self
            .config
            .profiles
            .iter()
            .position(|profile| profile.id == profile_id)
        else {
            return Response::error(request.id, ErrorCode::NotFound, "profile not found");
        };
        let profile = self.config.profiles[index].clone();
        if let Some(process) = self.processes.remove(&profile_id) {
            process.terminate_tree(launcher::GRACEFUL_TERMINATE_TIMEOUT_MS);
        }
        if let Some(instance_index) = self
            .instances
            .iter()
            .position(|instance| instance.record.profile_id == profile_id)
        {
            let mut instance = self.instances.remove(instance_index);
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
        }
        let store = self.store.clone();
        let profile_guid = sandbox::normalize_profile_guid(&profile);
        let metadata = sandbox::read_sandbox_metadata(&store, &profile_guid)
            .ok()
            .flatten();
        let steps = sandbox::cleanup_steps(mode, profile.identity_mode);
        let report = sandbox::execute_cleanup(&steps, |step| match step {
            CleanupStep::TerminateProcessTree | CleanupStep::StopRegistryBroker => Ok(()),
            CleanupStep::RevokeReadGrants => {
                if let Some(metadata) = &metadata {
                    for path in &profile.permitted_paths {
                        sandbox::revoke_permitted_read_grant(path, &metadata.package_sid)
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
                sandbox::delete_appcontainer_profile(&profile_guid).map_err(|error| error.message)
            }
            CleanupStep::DeleteDedicatedUserProfile => {
                crate::identity::delete_dedicated_profile(&profile).map_err(|error| error.message)
            }
            CleanupStep::DeleteWindowsUser => {
                crate::identity::remove_dedicated_user(&store, &profile)
                    .map_err(|error| error.message)
            }
        });
        let _ = self.save_instances();
        if !report.success {
            if let Some(stored) = self.config.profiles.get_mut(index) {
                stored.cleanup_required = true;
            }
            let _ = self.store.save_config(&self.config);
            let detail = report
                .failed
                .as_ref()
                .map(|(step, message)| format!("cleanup step {step:?} failed: {message}"))
                .unwrap_or_else(|| "sandbox cleanup failed".into());
            let event = AuditEvent::new(AuditEventKind::Cleanup, self.owner_sid.clone(), "failed")
                .profile(&profile_id)
                .detail(&detail);
            let _ = self.record_audit(event);
            return Response::error(
                request.id,
                ErrorCode::Internal,
                format!("sandbox cleanup incomplete: {detail}"),
            );
        }
        let leftover = self.store.sandbox_dir(&profile_guid);
        if leftover.is_dir() {
            let _ = fs::remove_dir_all(&leftover);
        }
        if mode == CleanupMode::Delete {
            self.config.profiles.remove(index);
            self.config.removed_profiles.push(RemovedProfile {
                profile_id: profile.id.clone(),
                executable: profile.executable.clone(),
                process_names: profile.process_names.clone(),
            });
        } else if let Some(stored) = self.config.profiles.get_mut(index) {
            stored.cleanup_required = false;
        }
        if let Err(error) = self.store.save_config(&self.config) {
            return Response::error(request.id, ErrorCode::Internal, error.to_string());
        }
        let event = AuditEvent::new(AuditEventKind::Cleanup, self.owner_sid.clone(), "ok")
            .profile(&profile_id)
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
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| ServiceError::internal(error.to_string()))?;
        }
        let mut line = serde_json::to_vec(&instance.record)
            .map_err(|error| ServiceError::internal(error.to_string()))?;
        line.push(b'\n');
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|error| ServiceError::internal(error.to_string()))?;
        file.write_all(&line)
            .map_err(|error| ServiceError::internal(error.to_string()))?;
        file.sync_data()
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
            let _ = sandbox::delete_appcontainer_profile(&name);
        }
        fs::remove_dir_all(&directory)
            .map_err(|error| format!("cannot remove orphaned sandbox {name}: {error}"))?;
        removed += 1;
    }
    Ok(removed)
}

/// Generates a random GUID with `CoCreateGuid` (no `uuid` crate).
pub fn new_guid() -> Result<String, ServiceError> {
    use windows_sys::Win32::System::Com::CoCreateGuid;
    let mut guid = windows_sys::core::GUID::from_u128(0);
    // SAFETY: guid is a valid out pointer for CoCreateGuid.
    let result = unsafe { CoCreateGuid(&mut guid) };
    if result < 0 {
        return Err(ServiceError::internal(format!(
            "CoCreateGuid failed with status {result:#x}"
        )));
    }
    let d = guid.data4;
    Ok(format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        guid.data1, guid.data2, guid.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
    ))
}

static NEXT_CONNECTION_ID: AtomicU64 = AtomicU64::new(1);

fn handle_connection(mut stream: PipeStream, connection_id: u64, core: Arc<Mutex<ServiceCore>>) {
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
    }
    drop(sender);
    let _ = writer.join();
}

#[cfg(windows)]
pub fn run_ui_pipe_server(core: Arc<Mutex<ServiceCore>>, owner_sid: String) -> io::Result<()> {
    let sddl = pipe_sddl(&owner_sid)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.message))?;
    loop {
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
        if let Err(error) = authorize_client(&owner_sid, &identity) {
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
        std::thread::spawn(move || handle_connection(pipe, connection_id, core));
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
    let sddl = pipe_sddl(&owner_sid)?;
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
        if let Ok(mut guard) = accept_core.lock() {
            guard.session_hosts.insert(session_id, stream);
        }
    });
    session::spawn_session_host(session_id, &pipe_name, &nonce).map_err(ServiceError::internal)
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
        crate::monitor::start_process_monitor(Arc::clone(&core));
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
            is_appcontainer: appcontainer,
            image_path: image.into(),
            session_id: 1,
        }
    }

    #[test]
    fn owner_sid_check_and_image_check() {
        let good = client(OWNER, false, r"C:\Program Files\Husk\husk.exe");
        authorize_client(OWNER, &good).unwrap();

        let wrong_owner = client("S-1-5-21-999", false, r"C:\Program Files\Husk\husk.exe");
        let error = authorize_client(OWNER, &wrong_owner).unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthRequired);

        let wrong_image = client(OWNER, false, r"C:\Temp\notepad.exe");
        let error = authorize_client(OWNER, &wrong_image).unwrap_err();
        assert_eq!(error.code, ErrorCode::PolicyFailed);

        let relative_image = client(OWNER, false, "husk.exe");
        assert!(authorize_client(OWNER, &relative_image).is_err());
    }

    #[test]
    fn appcontainer_client_is_rejected_even_with_owner_sid() {
        let app = client(OWNER, true, r"C:\Program Files\Husk\husk.exe");
        let error = authorize_client(OWNER, &app).unwrap_err();
        assert_eq!(error.code, ErrorCode::PolicyFailed);
        assert!(error.message.contains("AppContainer"));
    }

    #[test]
    fn pipe_sddl_denies_appcontainers_and_grants_owner() {
        let sddl = pipe_sddl(OWNER).unwrap();
        assert!(sddl.starts_with("D:PAI(D;;GA;;;S-1-15-2-1)(D;;GA;;;S-1-15-2-2)"));
        assert!(sddl.contains("(A;;GA;;;SY)"));
        assert!(sddl.contains("(A;;GA;;;BA)"));
        assert!(sddl.contains(&format!("(A;;GA;;;{OWNER})")));
        // The deny ACEs must precede the allow ACEs.
        assert!(sddl.find("(D;;GA;;;S-1-15-2-1)").unwrap() < sddl.find("(A;;GA;;;SY)").unwrap());
        // SDDL injection is rejected.
        assert!(pipe_sddl("S-1-5-21-1)(A;;GA;;;WD").is_err());
        assert!(pipe_sddl("not-a-sid").is_err());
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
    fn service_auth_flow_rate_limit_and_password_change() {
        let temp = TempDir::new("flow");
        let store = Store::new(&temp.0);
        let mut core = ServiceCore::new(OWNER.to_string(), store).unwrap();
        let now = 5_000_000u64;

        // Hello requires protocol 1.
        let bad_hello = Request::new(1, "hello", json!({"protocol": 2}));
        let response = core.handle_request(1, &bad_hello, now);
        assert!(!response.ok);
        assert_eq!(response.error.unwrap().code, ErrorCode::Invalid);
        let hello = Request::new(2, "hello", json!({"protocol": 1}));
        let response = core.handle_request(1, &hello, now);
        assert!(response.ok);
        let result = response.result.unwrap();
        assert_eq!(result["owner"], OWNER);
        assert_eq!(result["has_password"], false);

        // Weak password rejected; valid setup succeeds once.
        let weak = Request::new(3, "setup_password", json!({"password": "short"}));
        assert_eq!(
            core.handle_request(1, &weak, now).error.unwrap().code,
            ErrorCode::Invalid
        );
        let setup = Request::new(
            4,
            "setup_password",
            json!({"password": "correct horse battery"}),
        );
        assert!(core.handle_request(1, &setup, now).ok);
        assert_eq!(
            core.handle_request(1, &setup, now).error.unwrap().code,
            ErrorCode::Conflict
        );

        // change_password needs a grant first.
        let change = Request::new(
            5,
            "change_password",
            json!({"current": "correct horse battery", "new": "a new long password"}),
        );
        assert_eq!(
            core.handle_request(1, &change, now).error.unwrap().code,
            ErrorCode::AuthRequired
        );

        // Five failures start a 30-second cooldown; correct password is refused during it.
        let wrong = Request::new(6, "authenticate", json!({"password": "wrong password!!"}));
        for _ in 0..4 {
            let response = core.handle_request(1, &wrong, now);
            assert_eq!(response.error.unwrap().code, ErrorCode::AuthFailed);
        }
        let response = core.handle_request(1, &wrong, now);
        assert_eq!(response.error.unwrap().code, ErrorCode::RateLimited);
        let correct = Request::new(
            7,
            "authenticate",
            json!({"password": "correct horse battery"}),
        );
        let response = core.handle_request(1, &correct, now + 100);
        let error = response.error.unwrap();
        assert_eq!(error.code, ErrorCode::RateLimited);
        assert!(error.message.contains("30 seconds"));

        // After the cooldown, the correct password creates a connection-bound grant.
        let response = core.handle_request(1, &correct, now + 30_000);
        assert!(response.ok);
        let grant_expires = response.result.unwrap()["grant_expires_at"]
            .as_u64()
            .unwrap();
        assert_eq!(grant_expires, now + 30_000 + GRANT_TTL_MS);
        // A different connection does not inherit the grant.
        assert_eq!(
            core.handle_request(2, &change, now + 30_001)
                .error
                .unwrap()
                .code,
            ErrorCode::AuthRequired
        );

        // Wrong current password via change_password is rate-limited and does not change state.
        let wrong_change = Request::new(
            8,
            "change_password",
            json!({"current": "wrong current pass", "new": "a new long password"}),
        );
        assert_eq!(
            core.handle_request(1, &wrong_change, now + 30_001)
                .error
                .unwrap()
                .code,
            ErrorCode::AuthFailed
        );
        // Correct current password replaces the verifier atomically.
        assert!(core.handle_request(1, &change, now + 30_002).ok);
        assert!(!auth::verify_stored_password(&core.store, "correct horse battery").unwrap());
        assert!(auth::verify_stored_password(&core.store, "a new long password").unwrap());
        // Grant expiry blocks further management actions 5 minutes later.
        assert_eq!(
            core.handle_request(1, &change, now + 30_002 + GRANT_TTL_MS)
                .error
                .unwrap()
                .code,
            ErrorCode::AuthRequired
        );

        // Audit log recorded auth events without any password text.
        let log = fs::read_to_string(core.store.audit_path()).unwrap();
        assert!(log.contains("\"auth_failure\""));
        assert!(log.contains("\"auth_success\""));
        assert!(!log.contains("correct horse battery"));
        assert!(!log.contains("a new long password"));
        assert!(!log.contains("wrong password"));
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
}
