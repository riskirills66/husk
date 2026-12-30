use std::io;
use std::path::Path;

use crate::ipc::ErrorCode;
use crate::model::{IdentityMode, InstanceState, LaunchMode, LaunchRecord, Profile};

pub const DEFAULT_DESKTOP: &str = r"WinSta0\Default";
pub const GRACEFUL_TERMINATE_TIMEOUT_MS: u64 = 3_000;
const JOB_TERMINATE_DRAIN_TIMEOUT_MS: u64 = 5_000;

/// Where the application identity token comes from at launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentitySource {
    /// The requesting user's interactive session token (`WTSQueryUserToken`).
    RequestingUserToken,
    /// The dedicated non-administrator sandbox user (`LogonUser`).
    DedicatedUser,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LaunchContext {
    pub owner_sid: String,
    pub session_id: u32,
    pub user_profile: Option<String>,
    pub instance_id: String,
    pub instance_number: u32,
    pub start_time: String,
}

/// Job object configuration for one launched process tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobPlan {
    pub kill_on_job_close: bool,
    pub silent_breakaway_ok: bool,
}

impl JobPlan {
    pub fn launcher_only() -> Self {
        Self {
            kill_on_job_close: true,
            silent_breakaway_ok: false,
        }
    }

    pub fn isolated() -> Self {
        Self {
            kill_on_job_close: true,
            silent_breakaway_ok: false,
        }
    }

    pub fn limit_flags(&self) -> u32 {
        let mut flags = 0u32;
        if self.kill_on_job_close {
            flags |= windows_sys::Win32::System::JobObjects::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        }
        if self.silent_breakaway_ok {
            flags |= windows_sys::Win32::System::JobObjects::JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
        }
        flags
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchPlan {
    pub profile_id: String,
    pub launch_mode: LaunchMode,
    pub identity_mode: Option<IdentityMode>,
    pub identity_source: IdentitySource,
    pub identity_sid: String,
    pub identity_name: Option<String>,
    pub appcontainer_package_sid: Option<String>,
    pub executable: String,
    pub desktop_name: String,
    pub working_directory: String,
    pub environment_overrides: Vec<(String, String)>,
    pub job: JobPlan,
    pub applock_idle_timeout_ms: u64,
    pub applock_enabled: bool,
    pub session_id: u32,
    pub owner_sid: String,
    pub instance_id: String,
    pub instance_number: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchError {
    pub code: ErrorCode,
    pub message: String,
}

impl LaunchError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn policy(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::PolicyFailed, message)
    }

    pub fn session(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::SessionUnavailable, message)
    }

    pub fn identity(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::IdentityFailed, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, message)
    }
}

impl std::fmt::Display for LaunchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for LaunchError {}

/// Default working directory for a launcher-only launch: the requesting user's profile
/// directory when known, otherwise the executable's directory.
pub fn default_working_directory(
    executable: &str,
    user_profile: Option<&str>,
) -> Result<String, LaunchError> {
    if let Some(profile) = user_profile {
        let profile = profile.trim();
        if !profile.is_empty() && Path::new(profile).is_absolute() {
            return Ok(profile.to_string());
        }
    }
    let path = Path::new(executable);
    if !path.is_absolute() {
        return Err(LaunchError::policy("executable path must be absolute"));
    }
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(|parent| parent.to_string_lossy().into_owned())
        .ok_or_else(|| LaunchError::policy("executable path has no parent directory"))
}

/// Builds the launch plan. Launcher-only never applies AppContainer, ACL, WFP, or registry
/// policy and never falls back from an isolated request.
pub fn plan_launch(profile: &Profile, context: &LaunchContext) -> Result<LaunchPlan, LaunchError> {
    profile
        .validate()
        .map_err(|message| LaunchError::new(ErrorCode::Invalid, message))?;
    if !Path::new(&profile.executable).is_absolute() {
        return Err(LaunchError::policy("executable path must be absolute"));
    }
    match profile.launch_mode {
        LaunchMode::LauncherOnly => {
            let working_directory =
                default_working_directory(&profile.executable, context.user_profile.as_deref())?;
            Ok(LaunchPlan {
                profile_id: profile.id.clone(),
                launch_mode: LaunchMode::LauncherOnly,
                identity_mode: None,
                identity_source: IdentitySource::RequestingUserToken,
                identity_sid: context.owner_sid.clone(),
                identity_name: None,
                appcontainer_package_sid: None,
                executable: profile.executable.clone(),
                desktop_name: DEFAULT_DESKTOP.to_string(),
                working_directory,
                environment_overrides: Vec::new(),
                job: JobPlan::launcher_only(),
                applock_idle_timeout_ms: 0,
                applock_enabled: false,
                session_id: context.session_id,
                owner_sid: context.owner_sid.clone(),
                instance_id: context.instance_id.clone(),
                instance_number: context.instance_number,
            })
        }
        LaunchMode::Isolated => {
            let identity_mode = profile.identity_mode.ok_or_else(|| {
                LaunchError::policy("isolated profile requires an explicit identity mode")
            })?;
            let sandbox_guid = profile
                .sandbox_guid
                .as_deref()
                .filter(|guid| !guid.is_empty())
                .unwrap_or(&profile.id);
            let paths = crate::identity::sandbox_environment_paths(sandbox_guid);
            let environment_overrides = crate::identity::environment_overrides(&paths);
            let desktop_name = format!(
                "WinSta0\\HuskSandbox-{sandbox_guid}-{}",
                context.instance_number
            );
            let working_directory = default_working_directory(&profile.executable, None)?;
            let (identity_source, identity_sid, identity_name) = match identity_mode {
                IdentityMode::ExistingUser => (
                    IdentitySource::RequestingUserToken,
                    context.owner_sid.clone(),
                    None,
                ),
                IdentityMode::DedicatedUser => (
                    IdentitySource::DedicatedUser,
                    profile.dedicated_user_sid.clone().ok_or_else(|| {
                        LaunchError::identity("dedicated user is not provisioned")
                    })?,
                    profile.dedicated_user_name.clone(),
                ),
            };
            Ok(LaunchPlan {
                profile_id: profile.id.clone(),
                launch_mode: LaunchMode::Isolated,
                identity_mode: Some(identity_mode),
                identity_source,
                identity_sid,
                identity_name,
                appcontainer_package_sid: None,
                executable: profile.executable.clone(),
                desktop_name,
                working_directory,
                environment_overrides,
                job: JobPlan::isolated(),
                applock_idle_timeout_ms: profile.applock.idle_timeout_ms,
                applock_enabled: profile.applock.enabled,
                session_id: context.session_id,
                owner_sid: context.owner_sid.clone(),
                instance_id: context.instance_id.clone(),
                instance_number: context.instance_number,
            })
        }
    }
}

/// Builds the R28 launch record for a planned launch and its created process id.
pub fn build_launch_record(plan: &LaunchPlan, pid: u32) -> LaunchRecord {
    LaunchRecord {
        instance_id: plan.instance_id.clone(),
        profile_id: plan.profile_id.clone(),
        owner_sid: plan.owner_sid.clone(),
        session_id: plan.session_id,
        pid,
        start_time: crate::audit::rfc3339_utc(std::time::SystemTime::now()),
        launch_mode: plan.launch_mode,
        identity_mode: plan.identity_mode,
        identity_sid: Some(plan.identity_sid.clone()),
        identity_name: plan.identity_name.clone(),
        appcontainer_sid: plan.appcontainer_package_sid.clone(),
        desktop_name: plan.desktop_name.clone(),
        applock_idle_timeout_ms: plan.applock_idle_timeout_ms,
        applock_enabled: plan.applock_enabled,
        state: InstanceState::Running,
        terminal_status: None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminationDecision {
    AlreadyStopped,
    CloseWindows,
    Wait,
    TerminateJob,
}

/// Graceful then forced termination decision used for every launcher-managed tree.
pub fn terminate_tree_decision(
    remaining_processes: usize,
    windows_close_sent: bool,
    elapsed_ms: u64,
) -> TerminationDecision {
    if remaining_processes == 0 {
        TerminationDecision::AlreadyStopped
    } else if !windows_close_sent {
        TerminationDecision::CloseWindows
    } else if elapsed_ms < GRACEFUL_TERMINATE_TIMEOUT_MS {
        TerminationDecision::Wait
    } else {
        TerminationDecision::TerminateJob
    }
}

// ---------- Win32 process handling ----------

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};

/// Owned Win32 handle closed on drop.
#[derive(Debug)]
pub struct OwnedHandle {
    handle: HANDLE,
}

unsafe impl Send for OwnedHandle {}

impl OwnedHandle {
    /// # Safety
    /// `handle` must be a valid owned handle that the caller transfers to this wrapper.
    pub unsafe fn from_raw(handle: HANDLE) -> Option<Self> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self { handle })
        }
    }

    pub fn raw(&self) -> HANDLE {
        self.handle
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the handle is owned by this wrapper and closed exactly once.
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

/// A running launcher-managed process tree. The job handle kills the tree on service exit.
pub struct LaunchedProcess {
    pub pid: u32,
    pub job: OwnedHandle,
    pub process: OwnedHandle,
    pub appcontainer_package_sid: Option<String>,
    pub wfp_filter_ids: Vec<u64>,
    /// Keeps the dedicated profile loaded and token alive until the process tree exits.
    pub identity: Option<crate::identity::ResolvedIdentity>,
}

impl LaunchedProcess {
    pub fn is_running(&self) -> bool {
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        // SAFETY: process is an open process handle; zero timeout polls completion.
        unsafe { WaitForSingleObject(self.process.raw(), 0) != WAIT_OBJECT_0 }
    }

    /// True while any process remains assigned to this launch's job object.
    pub fn tree_running(&self) -> bool {
        use windows_sys::Win32::System::JobObjects::{
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JobObjectBasicAccountingInformation,
            QueryInformationJobObject,
        };
        let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: job is open; info is a valid accounting structure.
        let ok = unsafe {
            QueryInformationJobObject(
                self.job.raw(),
                JobObjectBasicAccountingInformation,
                &mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION as *mut core::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                std::ptr::null_mut(),
            )
        };
        let job_has_processes = ok != 0 && info.ActiveProcesses > 0;
        job_has_processes || self.is_running()
    }

    /// Closes top-level windows, waits up to the grace period, then terminates the job tree.
    pub fn terminate_tree(&self, grace_ms: u64) -> bool {
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        request_graceful_close(self.pid);
        // SAFETY: process is an open process handle; the wait is bounded by grace_ms.
        unsafe {
            WaitForSingleObject(self.process.raw(), grace_ms.min(u32::MAX as u64) as u32);
        }
        // SAFETY: job is an open job handle; termination kills the whole tree.
        let terminated = unsafe { TerminateJobObject(self.job.raw(), 1) != 0 };
        crate::network::remove_profile_filters(&self.wfp_filter_ids);
        // TerminateJobObject returns before the killed processes finish exiting; the identity
        // drop unloads the dedicated profile, so wait for the job to drain first.
        let deadline = std::time::Instant::now()
            + std::time::Duration::from_millis(JOB_TERMINATE_DRAIN_TIMEOUT_MS);
        while self.tree_running() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        terminated
    }
}

type WindowEnumProc = Option<unsafe extern "system" fn(*mut core::ffi::c_void, isize) -> i32>;
type EnumWindowsFn = unsafe extern "system" fn(WindowEnumProc, isize) -> i32;
type GetWindowThreadProcessIdFn =
    unsafe extern "system" fn(*mut core::ffi::c_void, *mut u32) -> u32;
type PostMessageFn = unsafe extern "system" fn(*mut core::ffi::c_void, u32, usize, isize) -> i32;

struct CloseWindowContext {
    pid: u32,
    get_window_thread_process_id: GetWindowThreadProcessIdFn,
    post_message: PostMessageFn,
}

unsafe extern "system" fn close_window_for_pid(hwnd: *mut core::ffi::c_void, lparam: isize) -> i32 {
    use windows_sys::Win32::UI::WindowsAndMessaging::WM_CLOSE;
    // SAFETY: lparam points to the CloseWindowContext alive for this synchronous enumeration.
    let context = unsafe { &*(lparam as *const CloseWindowContext) };
    let mut window_pid: u32 = 0;
    // SAFETY: hwnd is a window handle from EnumWindows and the context functions are resolved.
    unsafe {
        (context.get_window_thread_process_id)(hwnd, &mut window_pid);
        if window_pid == context.pid {
            (context.post_message)(hwnd, WM_CLOSE, 0, 0);
        }
    }
    1
}

/// Sends WM_CLOSE to every visible or hidden top-level window owned by `pid`.
pub fn request_graceful_close(pid: u32) {
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    // Resolve user32 lazily: huskd links this module and spawns the AppContainer helper as a
    // dedicated user that cannot open an interactive window station, so a static user32 import
    // would fail DLL initialization (0xC0000142) before the helper runs.
    let user32_name = crate::wide("user32.dll");
    // SAFETY: name is NUL-terminated UTF-16.
    let user32 = unsafe { LoadLibraryW(user32_name.as_ptr()) };
    if user32.is_null() {
        return;
    }
    // SAFETY: each name is NUL-terminated and transmuted to the matching Win32 function type.
    let (enum_windows, get_window_thread_process_id, post_message) = unsafe {
        let Some(enum_windows) = GetProcAddress(user32, c"EnumWindows".as_ptr() as *const u8)
        else {
            FreeLibrary(user32);
            return;
        };
        let Some(get_window_thread_process_id) =
            GetProcAddress(user32, c"GetWindowThreadProcessId".as_ptr() as *const u8)
        else {
            FreeLibrary(user32);
            return;
        };
        let Some(post_message) = GetProcAddress(user32, c"PostMessageW".as_ptr() as *const u8)
        else {
            FreeLibrary(user32);
            return;
        };
        (
            std::mem::transmute::<unsafe extern "system" fn() -> isize, EnumWindowsFn>(
                enum_windows,
            ),
            std::mem::transmute::<unsafe extern "system" fn() -> isize, GetWindowThreadProcessIdFn>(
                get_window_thread_process_id,
            ),
            std::mem::transmute::<unsafe extern "system" fn() -> isize, PostMessageFn>(
                post_message,
            ),
        )
    };
    let context = CloseWindowContext {
        pid,
        get_window_thread_process_id,
        post_message,
    };
    // SAFETY: callback and context are valid for the synchronous EnumWindows call.
    unsafe {
        enum_windows(
            Some(close_window_for_pid),
            &context as *const CloseWindowContext as isize,
        );
        FreeLibrary(user32);
    }
}

pub(crate) fn token_sid(token: HANDLE) -> Result<String, LaunchError> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_USER, TokenUser};
    let mut needed: u32 = 0;
    // SAFETY: sizing call with a null buffer is documented.
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(LaunchError::identity("cannot size token user information"));
    }
    let mut buffer = vec![0u8; needed as usize];
    // SAFETY: buffer is writable for `needed` bytes.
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
        return Err(LaunchError::identity("cannot read token user information"));
    }
    // SAFETY: buffer holds a TOKEN_USER with a valid SID pointer.
    let token_user = unsafe { std::ptr::read_unaligned(buffer.as_ptr() as *const TOKEN_USER) };
    let mut sid_string: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: token_user.User.Sid is a valid SID from GetTokenInformation.
    if unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_string) } == 0 {
        return Err(LaunchError::identity("cannot format token SID"));
    }
    let mut length = 0usize;
    // SAFETY: ConvertSidToStringSidW returns a NUL-terminated UTF-16 string.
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

pub(crate) fn token_session_id(token: HANDLE) -> Result<u32, LaunchError> {
    use windows_sys::Win32::Security::{GetTokenInformation, TokenSessionId};
    let mut session_id: u32 = u32::MAX;
    let mut returned: u32 = 0;
    // SAFETY: token is open and session_id is a valid 4-byte out buffer.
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
        return Err(LaunchError::identity("cannot read token session id"));
    }
    Ok(session_id)
}

pub(crate) fn query_session_token(session_id: u32) -> Result<OwnedHandle, LaunchError> {
    use windows_sys::Win32::System::RemoteDesktop::WTSQueryUserToken;
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: token is a valid out pointer; WTSQueryUserToken requires SYSTEM privilege.
    if unsafe { WTSQueryUserToken(session_id, &mut token) } == 0 {
        return Err(LaunchError::session(format!(
            "cannot obtain the interactive session token for session {session_id}"
        )));
    }
    unsafe { OwnedHandle::from_raw(token) }
        .ok_or_else(|| LaunchError::session("session token handle is invalid"))
}

/// Queries the requesting user's token for `session_id`, validates the session and owner,
/// and returns an independent duplicated primary token.
pub fn requesting_user_token(
    session_id: u32,
    expected_owner_sid: &str,
) -> Result<OwnedHandle, LaunchError> {
    if session_id == 0 || !crate::session::active_session_ids().contains(&session_id) {
        return Err(LaunchError::session(
            "requested interactive session is not active",
        ));
    }
    let raw = query_session_token(session_id)?;
    let sid = token_sid(raw.raw())?;
    if sid != expected_owner_sid {
        return Err(LaunchError::identity(
            "session token does not belong to the requesting owner",
        ));
    }
    let token_session = token_session_id(raw.raw())?;
    if token_session != session_id {
        return Err(LaunchError::identity(
            "session token does not match the requested session",
        ));
    }
    let duplicate = crate::identity::duplicate_primary_token(&raw)
        .map_err(|error| LaunchError::new(error.code, error.message))?;
    drop(raw);
    Ok(duplicate)
}

pub(crate) fn token_environment_block(
    token: HANDLE,
) -> Result<*mut core::ffi::c_void, LaunchError> {
    use windows_sys::Win32::System::Environment::CreateEnvironmentBlock;
    let mut block: *mut core::ffi::c_void = std::ptr::null_mut();
    // SAFETY: token is open; block is an out pointer; inherit=false builds the identity env.
    if unsafe { CreateEnvironmentBlock(&mut block, token, 0) } == 0 || block.is_null() {
        return Err(LaunchError::identity(
            "cannot build the identity environment block",
        ));
    }
    Ok(block)
}

/// Reads USERPROFILE from the requesting user's environment for the default working directory.
pub fn user_profile_directory(session_id: u32) -> Option<String> {
    let token = query_session_token(session_id).ok()?;
    let block = token_environment_block(token.raw()).ok()?;
    let value = read_environment_value(block, "USERPROFILE");
    // SAFETY: block came from CreateEnvironmentBlock.
    unsafe {
        windows_sys::Win32::System::Environment::DestroyEnvironmentBlock(block);
    }
    value
}

/// Reads an entry from a UTF-16 double-NUL-terminated environment block.
pub fn read_environment_value(block: *const core::ffi::c_void, key: &str) -> Option<String> {
    if block.is_null() {
        return None;
    }
    let prefix = format!("{key}=");
    let prefix_lower = prefix.to_ascii_lowercase();
    let mut pointer = block as *const u16;
    // SAFETY: environment blocks are double-NUL-terminated UTF-16 entries.
    unsafe {
        loop {
            if *pointer == 0 {
                return None;
            }
            let mut length = 0usize;
            while *pointer.add(length) != 0 {
                length += 1;
            }
            let entry = String::from_utf16_lossy(std::slice::from_raw_parts(pointer, length));
            if entry.len() >= prefix.len()
                && entry[..prefix.len()].eq_ignore_ascii_case(&prefix_lower)
            {
                return Some(entry[prefix.len()..].to_string());
            }
            pointer = pointer.add(length + 1);
        }
    }
}

fn create_job(plan: &JobPlan) -> Result<OwnedHandle, LaunchError> {
    use windows_sys::Win32::System::JobObjects::{
        CreateJobObjectW, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    // SAFETY: null attributes name an unnamed job object.
    let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    let Some(job) = (unsafe { OwnedHandle::from_raw(handle) }) else {
        return Err(LaunchError::internal(format!(
            "cannot create job object: {}",
            io::Error::last_os_error()
        )));
    };
    // SAFETY: JOBOBJECT_EXTENDED_LIMIT_INFORMATION is a plain C struct.
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    info.BasicLimitInformation.LimitFlags = plan.limit_flags();
    // SAFETY: job is open and info is a valid extended-limit structure.
    if unsafe {
        SetInformationJobObject(
            job.raw(),
            JobObjectExtendedLimitInformation,
            &info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION as *const core::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        return Err(LaunchError::internal(format!(
            "cannot configure job object: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(job)
}

/// Creates the suspended process on the planned desktop, assigns it to the job, and resumes it.
pub fn launch_launcher_only(plan: &LaunchPlan) -> Result<LaunchedProcess, LaunchError> {
    if plan.launch_mode != LaunchMode::LauncherOnly {
        return Err(LaunchError::policy(
            "launcher-only execution requires a launcher-only plan",
        ));
    }
    if plan.appcontainer_package_sid.is_some() || !plan.environment_overrides.is_empty() {
        return Err(LaunchError::policy(
            "launcher-only plan must not carry sandbox policy",
        ));
    }
    if !Path::new(&plan.executable).is_file() {
        return Err(LaunchError::policy(
            "the configured executable does not exist",
        ));
    }
    if plan.desktop_name != DEFAULT_DESKTOP {
        return Err(LaunchError::policy(
            "launcher-only applications must run on the default desktop",
        ));
    }
    let token = requesting_user_token(plan.session_id, &plan.owner_sid)?;
    let environment = token_environment_block(token.raw())?;
    let job = match create_job(&plan.job) {
        Ok(job) => job,
        Err(error) => {
            // SAFETY: environment came from CreateEnvironmentBlock.
            unsafe {
                windows_sys::Win32::System::Environment::DestroyEnvironmentBlock(environment);
            }
            return Err(error);
        }
    };
    crate::debug_log("launch_isolated: spawning process");
    let result = spawn_process_in_job(
        token.raw(),
        plan,
        environment,
        job,
        None,
        &plan.owner_sid,
        &mut |_pid| Ok(()),
    );
    // SAFETY: environment block came from CreateEnvironmentBlock.
    unsafe {
        windows_sys::Win32::System::Environment::DestroyEnvironmentBlock(environment);
    }
    result
}

fn token_logon_sid(token: HANDLE) -> Result<String, LaunchError> {
    use windows_sys::Win32::Security::{
        GetTokenInformation, SID_AND_ATTRIBUTES, TOKEN_GROUPS, TokenGroups,
    };
    use windows_sys::Win32::System::SystemServices::SE_GROUP_LOGON_ID;
    let mut needed: u32 = 0;
    // SAFETY: sizing call with a null buffer is documented.
    unsafe {
        GetTokenInformation(token, TokenGroups, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(LaunchError::identity(
            "cannot size the identity token group list",
        ));
    }
    let mut buffer = vec![0u8; needed as usize];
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
        return Err(LaunchError::identity(
            "cannot read the identity token group list",
        ));
    }
    // SAFETY: buffer holds a TOKEN_GROUPS header followed by GroupCount entries.
    let groups = unsafe { std::ptr::read_unaligned(buffer.as_ptr() as *const TOKEN_GROUPS) };
    let first = unsafe {
        buffer
            .as_ptr()
            .add(std::mem::offset_of!(TOKEN_GROUPS, Groups)) as *const SID_AND_ATTRIBUTES
    };
    for index in 0..groups.GroupCount as usize {
        // SAFETY: TOKEN_GROUPS offset points to GroupCount SID_AND_ATTRIBUTES entries.
        let group = unsafe { &*first.add(index) };
        if group.Attributes & (SE_GROUP_LOGON_ID as u32) != 0 {
            return crate::sandbox::sid_to_string_for_check(group.Sid)
                .map_err(|error| LaunchError::identity(error.message));
        }
    }
    Err(LaunchError::identity(
        "identity token has no interactive logon SID",
    ))
}

fn quote_command_argument(argument: &str) -> String {
    let mut output = String::from("\"");
    let mut backslashes = 0usize;
    for character in argument.chars() {
        match character {
            '\\' => backslashes += 1,
            '"' => {
                output.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                output.push('"');
                backslashes = 0;
            }
            other => {
                if backslashes > 0 {
                    output.extend(std::iter::repeat_n('\\', backslashes));
                    backslashes = 0;
                }
                output.push(other);
            }
        }
    }
    output.extend(std::iter::repeat_n('\\', backslashes * 2));
    output.push('"');
    output
}

fn build_command_line(executable: &Path, arguments: &[String]) -> Vec<u16> {
    let mut line = quote_command_argument(&executable.to_string_lossy());
    for argument in arguments {
        line.push(' ');
        line.push_str(&quote_command_argument(argument));
    }
    crate::wide(&line)
}

/// Launches a trusted maintenance program (such as the downloaded Explorer++ VFS browser)
/// under the selected identity on the default desktop. It is not an AppContainer process and
/// does not inherit sandbox WFP rules; callers must resolve the identity from the profile.
pub fn launch_host_program(
    executable: &Path,
    arguments: &[String],
    working_directory: &Path,
    token: &OwnedHandle,
    expected_user_sid: &str,
    session_id: u32,
) -> Result<LaunchedProcess, LaunchError> {
    use windows_sys::Win32::System::Environment::DestroyEnvironmentBlock;
    use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
    use windows_sys::Win32::System::Threading::{
        CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, PROCESS_INFORMATION,
        ResumeThread, STARTUPINFOW,
    };
    if !executable.is_file() {
        return Err(LaunchError::policy("host program does not exist"));
    }
    if !working_directory.is_dir() {
        return Err(LaunchError::policy(
            "host program working directory does not exist",
        ));
    }
    let executable_wide = crate::wide(&executable.to_string_lossy());
    let mut command_line = build_command_line(executable, arguments);
    let working_directory_wide = crate::wide(&working_directory.to_string_lossy());
    let environment = token_environment_block(token.raw())?;
    let job = match create_job(&JobPlan::launcher_only()) {
        Ok(job) => job,
        Err(error) => {
            // SAFETY: environment came from CreateEnvironmentBlock.
            unsafe {
                DestroyEnvironmentBlock(environment);
            }
            return Err(error);
        }
    };
    // SAFETY: STARTUPINFOW is a plain C struct; zeroed with cb set is the documented form.
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut desktop = crate::wide(DEFAULT_DESKTOP);
    startup.lpDesktop = desktop.as_mut_ptr();
    let mut process_info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let _assign_token =
        crate::privilege::enable(windows_sys::Win32::Security::SE_ASSIGNPRIMARYTOKEN_NAME).ok();
    let _increase_quota =
        crate::privilege::enable(windows_sys::Win32::Security::SE_INCREASE_QUOTA_NAME).ok();
    // SAFETY: token, strings, environment block, and out structures are valid for the call.
    let created = unsafe {
        CreateProcessAsUserW(
            token.raw(),
            executable_wide.as_ptr(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            environment,
            working_directory_wide.as_ptr(),
            &startup,
            &mut process_info,
        )
    };
    let creation_error = io::Error::last_os_error();
    // SAFETY: environment came from CreateEnvironmentBlock.
    unsafe {
        DestroyEnvironmentBlock(environment);
    }
    if created == 0 {
        return Err(LaunchError::identity(format!(
            "cannot start the VFS browser: {creation_error}"
        )));
    }
    let Some(process) = (unsafe { OwnedHandle::from_raw(process_info.hProcess) }) else {
        return Err(LaunchError::internal(
            "created VFS browser handle is invalid",
        ));
    };
    let thread = unsafe { OwnedHandle::from_raw(process_info.hThread) };
    // SAFETY: process is suspended and not yet assigned to the job.
    if unsafe { AssignProcessToJobObject(job.raw(), process.raw()) } == 0 {
        let error = io::Error::last_os_error();
        // SAFETY: process is suspended and unstarted.
        unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(process.raw(), 1);
        }
        return Err(LaunchError::internal(format!(
            "cannot assign the VFS browser to its job: {error}"
        )));
    }
    if let Err(error) = verify_process_token(
        process.raw(),
        process_info.dwProcessId,
        expected_user_sid,
        None,
        session_id,
    ) {
        // SAFETY: process is suspended in the job.
        unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(process.raw(), 1);
        }
        return Err(error);
    }
    let Some(thread) = thread else {
        // SAFETY: process is suspended in the job.
        unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(process.raw(), 1);
        }
        return Err(LaunchError::internal(
            "created VFS browser thread is invalid",
        ));
    };
    // SAFETY: thread is open and process is suspended in the job.
    if unsafe { ResumeThread(thread.raw()) } == u32::MAX {
        let error = io::Error::last_os_error();
        // SAFETY: process is open and still suspended.
        unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(process.raw(), 1);
        }
        return Err(LaunchError::internal(format!(
            "cannot resume the VFS browser: {error}"
        )));
    }
    drop(thread);
    Ok(LaunchedProcess {
        pid: process_info.dwProcessId,
        job,
        process,
        appcontainer_package_sid: None,
        wfp_filter_ids: Vec::new(),
        identity: None,
    })
}

/// Launches an isolated plan using the resolved profile identity and overridden environment.
#[allow(clippy::too_many_arguments)]
pub fn launch_isolated(
    plan: &LaunchPlan,
    profile: &Profile,
    context: &LaunchContext,
    store: &crate::config::Store,
    on_desktop: &mut dyn FnMut(&str, &str, &str) -> Result<(), LaunchError>,
    before_resume: &mut dyn FnMut(u32) -> Result<(), LaunchError>,
) -> Result<LaunchedProcess, LaunchError> {
    if plan.launch_mode != LaunchMode::Isolated {
        return Err(LaunchError::policy(
            "isolated execution requires an isolated plan",
        ));
    }
    if !plan.desktop_name.contains("HuskSandbox-") {
        return Err(LaunchError::policy(
            "isolated plans must use a per-sandbox desktop",
        ));
    }
    if !Path::new(&plan.executable).is_file() {
        return Err(LaunchError::policy(
            "the configured executable does not exist",
        ));
    }
    crate::debug_log("launch_isolated: resolving identity");
    let identity = crate::identity::resolve_identity(store, profile, context)
        .map_err(|error| LaunchError::new(error.code, error.message))?;
    crate::debug_log("launch_isolated: identity resolved");
    // Only a dedicated sandbox user gets an identity SID ACE beside the package SID; the
    // shared-identity SID is the owner's own account and its ACLs must not be touched.
    let identity_grant_sid = match profile.identity_mode {
        Some(IdentityMode::DedicatedUser) => Some(identity.sid.as_str()),
        _ => None,
    };
    let user_profile = context.user_profile.clone().unwrap_or_default();
    let restricted = crate::sandbox::default_restricted_roots(&user_profile, r"C:\Users");
    crate::sandbox::validate_no_restricted_grants(&profile.permitted_paths, &restricted)
        .map_err(|error| LaunchError::new(error.code, error.message))?;
    let capabilities = crate::network::appcontainer_capabilities();
    crate::debug_log("launch_isolated: preparing sandbox");
    let storage = crate::sandbox::prepare_sandbox(
        store,
        profile,
        identity.token.raw(),
        &context.owner_sid,
        &capabilities,
    )
    .map_err(|error| LaunchError::new(error.code, error.message))?;
    crate::debug_log("launch_isolated: sandbox prepared");
    let package_sid = storage.appcontainer.package_sid.clone();
    let restored =
        crate::backup::apply_pending_restore(store, profile, &storage.paths.package_root)
            .map_err(|error| LaunchError::new(error.code, error.message))?
            .is_some();
    if restored {
        crate::debug_log("launch_isolated: restored pending VFS image");
    }
    crate::debug_log("launch_isolated: applying network policy");
    let wfp_filter_ids = match crate::network::apply_profile_network_policy(profile, &package_sid) {
        Ok(ids) => ids,
        Err(error) => return Err(LaunchError::new(error.code, error.message)),
    };
    crate::debug_log("launch_isolated: network policy applied");
    let runtime_staging = match crate::sandbox::stage_runtime_dlls(
        &storage.paths.package_root,
        &profile.runtime_dlls,
    ) {
        Ok(staging) => staging,
        Err(error) => {
            crate::network::remove_profile_filters(&wfp_filter_ids);
            return Err(LaunchError::new(error.code, error.message));
        }
    };
    let runtime_root = storage.paths.package_root.join(".husk-runtime");
    let secure_roots: Vec<&std::path::Path> = if restored {
        vec![storage.paths.package_root.as_path()]
    } else {
        vec![runtime_root.as_path(), storage.paths.app_dir.as_path()]
    };
    for root in secure_roots {
        if let Err(error) = crate::sandbox::secure_storage_tree_acl(
            root,
            &package_sid,
            &identity.sid,
            &context.owner_sid,
        ) {
            crate::network::remove_profile_filters(&wfp_filter_ids);
            return Err(LaunchError::new(error.code, error.message));
        }
    }
    let mut effective_plan = plan.clone();
    let environment_paths =
        crate::sandbox::environment_paths_for_package_root(&storage.paths.package_root);
    effective_plan.environment_overrides =
        crate::identity::environment_overrides(&environment_paths);
    effective_plan.environment_overrides.push((
        "HUSK_REGISTRY_PIPE".to_string(),
        crate::sandbox::registry_broker_pipe_name(&crate::sandbox::normalize_profile_guid(profile)),
    ));
    if let Some(source_root) = Path::new(&profile.executable).parent() {
        effective_plan.environment_overrides.push((
            "HUSK_VFS_SOURCE_ROOT".to_string(),
            source_root.to_string_lossy().into_owned(),
        ));
    }
    effective_plan.environment_overrides.push((
        "HUSK_VFS_TARGET_ROOT".to_string(),
        storage.paths.app_dir.to_string_lossy().into_owned(),
    ));
    effective_plan
        .environment_overrides
        .push(("HUSK_VFS_READ_THROUGH".to_string(), "1".to_string()));
    if let Some(map_file) = runtime_staging.map_file {
        let map = match std::fs::read_to_string(&map_file) {
            Ok(map) => map,
            Err(error) => {
                crate::network::remove_profile_filters(&wfp_filter_ids);
                return Err(LaunchError::internal(format!(
                    "cannot read runtime DLL map {}: {error}",
                    map_file.display()
                )));
            }
        };
        effective_plan
            .environment_overrides
            .push(("HUSK_RUNTIME_DLL_MAP".to_string(), map));
    }
    effective_plan.appcontainer_package_sid = Some(package_sid.clone());

    let mut grant_directories: Vec<String> = Vec::new();
    let push_grant = |path: &str,
                      grants: &mut Vec<String>,
                      granted: &mut Vec<String>|
     -> Result<(), LaunchError> {
        if grants
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(path))
        {
            return Ok(());
        }
        crate::sandbox::validate_permitted_path(path, &restricted)
            .map_err(|error| LaunchError::new(error.code, error.message))?;
        crate::sandbox::apply_permitted_read_grant(path, &package_sid, identity_grant_sid)
            .map_err(|error| LaunchError::new(error.code, error.message))?;
        grants.push(path.to_string());
        granted.push(path.to_string());
        Ok(())
    };
    let mut granted_paths: Vec<String> = Vec::new();
    let mut executable_grant: Option<String> = None;
    if let Some(executable_dir) = Path::new(&profile.executable)
        .parent()
        .map(|parent| parent.to_string_lossy().into_owned())
    {
        if let Err(error) = crate::sandbox::validate_executable_directory(
            &executable_dir,
            &restricted,
            &user_profile,
        ) {
            crate::network::remove_profile_filters(&wfp_filter_ids);
            return Err(LaunchError::new(error.code, error.message));
        }
        if let Err(error) = crate::sandbox::apply_executable_read_grant(
            &profile.executable,
            &package_sid,
            identity_grant_sid,
        ) {
            crate::sandbox::apply_executable_read_grant_cleanup(
                &profile.executable,
                &package_sid,
                identity_grant_sid,
            );
            crate::network::remove_profile_filters(&wfp_filter_ids);
            return Err(LaunchError::new(error.code, error.message));
        }
        executable_grant = Some(profile.executable.clone());
    }
    for path in &profile.permitted_paths {
        if let Err(error) = push_grant(path, &mut grant_directories, &mut granted_paths) {
            crate::network::remove_profile_filters(&wfp_filter_ids);
            revoke_launch_grants(
                &granted_paths,
                executable_grant.as_deref(),
                &package_sid,
                identity_grant_sid,
            );
            return Err(error);
        }
    }
    if let Some(metadata) = crate::sandbox::read_sandbox_metadata(
        store,
        &crate::sandbox::normalize_profile_guid(profile),
    )
    .ok()
    .flatten()
    {
        let mut metadata = metadata;
        metadata.granted_paths = granted_paths.clone();
        metadata.executable_grants = executable_grant.clone().into_iter().collect();
        let _ = crate::sandbox::write_sandbox_metadata(
            store,
            &crate::sandbox::normalize_profile_guid(profile),
            &metadata,
        );
    }
    crate::debug_log("launch_isolated: applying low integrity");
    if let Err(error) = crate::sandbox::apply_low_integrity(identity.token.raw()) {
        crate::network::remove_profile_filters(&wfp_filter_ids);
        revoke_launch_grants(
            &granted_paths,
            executable_grant.as_deref(),
            &package_sid,
            identity_grant_sid,
        );
        return Err(LaunchError::new(error.code, error.message));
    }
    crate::debug_log("launch_isolated: creating desktop");
    let logon_sid = token_logon_sid(identity.token.raw())?;
    if let Err(error) = on_desktop(&effective_plan.desktop_name, &package_sid, &logon_sid) {
        crate::network::remove_profile_filters(&wfp_filter_ids);
        revoke_launch_grants(
            &granted_paths,
            executable_grant.as_deref(),
            &package_sid,
            identity_grant_sid,
        );
        return Err(error);
    }
    crate::debug_log("launch_isolated: building environment");
    let raw_environment = match token_environment_block(identity.token.raw()) {
        Ok(block) => block,
        Err(error) => {
            crate::network::remove_profile_filters(&wfp_filter_ids);
            revoke_launch_grants(
                &granted_paths,
                executable_grant.as_deref(),
                &package_sid,
                identity_grant_sid,
            );
            return Err(error);
        }
    };
    let merged = merge_environment_block(raw_environment, &effective_plan.environment_overrides);
    // Reads fall through to the original install directory; writes copy up into the sandbox.
    // SAFETY: raw_environment came from CreateEnvironmentBlock.
    unsafe {
        windows_sys::Win32::System::Environment::DestroyEnvironmentBlock(raw_environment);
    }
    let environment_block = match merged {
        Ok(block) => block,
        Err(error) => {
            crate::network::remove_profile_filters(&wfp_filter_ids);
            revoke_launch_grants(
                &granted_paths,
                executable_grant.as_deref(),
                &package_sid,
                identity_grant_sid,
            );
            return Err(error);
        }
    };
    crate::debug_log("launch_isolated: creating job");
    let job = match create_job(&effective_plan.job) {
        Ok(job) => job,
        Err(error) => {
            crate::network::remove_profile_filters(&wfp_filter_ids);
            revoke_launch_grants(
                &granted_paths,
                executable_grant.as_deref(),
                &package_sid,
                identity_grant_sid,
            );
            return Err(error);
        }
    };
    let result = spawn_process_in_job(
        identity.token.raw(),
        &effective_plan,
        environment_block.as_ptr() as *const core::ffi::c_void,
        job,
        Some(&package_sid),
        &identity.sid,
        before_resume,
    );
    match result {
        Ok(mut launched) => {
            launched.wfp_filter_ids = wfp_filter_ids;
            launched.appcontainer_package_sid = Some(package_sid);
            launched.identity = Some(identity);
            Ok(launched)
        }
        Err(error) => {
            revoke_launch_grants(
                &granted_paths,
                executable_grant.as_deref(),
                &package_sid,
                identity_grant_sid,
            );
            crate::network::remove_profile_filters(&wfp_filter_ids);
            Err(error)
        }
    }
}

fn revoke_launch_grants(
    permitted: &[String],
    executable: Option<&str>,
    package_sid: &str,
    identity_sid: Option<&str>,
) {
    for granted in permitted {
        let _ = crate::sandbox::revoke_permitted_read_grant(granted, package_sid, identity_sid);
    }
    if let Some(executable) = executable {
        let _ = crate::sandbox::revoke_executable_read_grant(executable, package_sid, identity_sid);
    }
}

/// Parses a double-NUL-terminated UTF-16 environment block into key/value pairs.
pub fn environment_block_to_entries(block: &[u16]) -> Vec<(String, String)> {
    let mut entries = Vec::new();
    let mut index = 0;
    while index < block.len() && block[index] != 0 {
        let start = index;
        while index < block.len() && block[index] != 0 {
            index += 1;
        }
        let entry = String::from_utf16_lossy(&block[start..index]);
        if let Some((key, value)) = entry.split_once('=') {
            entries.push((key.to_string(), value.to_string()));
        }
        index += 1;
    }
    entries
}

/// Serializes sorted key/value pairs into a double-NUL-terminated UTF-16 environment block.
pub fn entries_to_environment_block(entries: &[(String, String)]) -> Vec<u16> {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|left, right| {
        left.0
            .to_ascii_uppercase()
            .cmp(&right.0.to_ascii_uppercase())
    });
    let mut block = Vec::new();
    for (key, value) in sorted {
        block.extend(format!("{key}={value}").encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

/// Clones the identity environment block and applies the sandbox overrides.
pub fn merge_environment_block(
    raw: *const core::ffi::c_void,
    overrides: &[(String, String)],
) -> Result<Vec<u16>, LaunchError> {
    if raw.is_null() {
        return Err(LaunchError::identity("environment block is missing"));
    }
    let mut length = 0usize;
    // SAFETY: environment blocks are double-NUL-terminated UTF-16 sequences.
    unsafe {
        loop {
            let unit = *(raw as *const u16).add(length);
            length += 1;
            if unit == 0 {
                let previous = if length >= 2 {
                    *(raw as *const u16).add(length - 2)
                } else {
                    0
                };
                if previous == 0 {
                    break;
                }
            }
        }
        let block = std::slice::from_raw_parts(raw as *const u16, length);
        let entries = environment_block_to_entries(block);
        let merged = crate::identity::apply_environment_overrides(&entries, overrides);
        Ok(entries_to_environment_block(&merged))
    }
}

type CreateAppContainerTokenFn = unsafe extern "system" fn(
    token: HANDLE,
    capabilities: *const windows_sys::Win32::Security::SECURITY_CAPABILITIES,
    appcontainer_token: *mut HANDLE,
) -> i32;

/// Builds the AppContainer primary token explicitly; CreateProcessAsUser's attribute path
/// resolves the per-user AppContainer profile in the caller's context and fails under SYSTEM.
fn create_app_container_token(
    token: HANDLE,
    capabilities: &windows_sys::Win32::Security::SECURITY_CAPABILITIES,
) -> Result<HANDLE, io::Error> {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    let module_name = crate::wide("kernelbase.dll");
    // SAFETY: module_name is NUL-terminated UTF-16.
    let module = unsafe { GetModuleHandleW(module_name.as_ptr()) };
    if module.is_null() {
        return Err(io::Error::from_raw_os_error(127));
    }
    // SAFETY: the proc name is NUL-terminated and module is loaded.
    let procedure =
        unsafe { GetProcAddress(module, c"CreateAppContainerToken".as_ptr() as *const u8) };
    let Some(procedure) = procedure else {
        return Err(io::Error::from_raw_os_error(127));
    };
    // SAFETY: CreateAppContainerToken has this documented signature on supported Windows.
    let function: CreateAppContainerTokenFn = unsafe { std::mem::transmute(procedure) };
    let mut appcontainer_token: HANDLE = std::ptr::null_mut();
    // SAFETY: token is an open primary token and capabilities references live SIDs.
    let ok = unsafe { function(token, capabilities, &mut appcontainer_token) };
    if ok == 0 || appcontainer_token.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(appcontainer_token)
}

#[allow(clippy::too_many_arguments)]
fn spawn_process_in_job(
    token: HANDLE,
    plan: &LaunchPlan,
    environment: *const core::ffi::c_void,
    job: OwnedHandle,
    package_sid: Option<&str>,
    expected_user_sid: &str,
    before_resume: &mut dyn FnMut(u32) -> Result<(), LaunchError>,
) -> Result<LaunchedProcess, LaunchError> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::{SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES};
    use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
    use windows_sys::Win32::System::SystemServices::SE_GROUP_ENABLED;
    use windows_sys::Win32::System::Threading::{
        CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
        DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
        InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, ResumeThread,
        STARTUPINFOEXW, UpdateProcThreadAttribute,
    };
    let executable_wide = crate::wide(&plan.executable);
    let mut command_line = crate::wide(&format!("\"{}\"", plan.executable));
    let mut desktop_wide = crate::wide(&plan.desktop_name);
    let working_directory_wide = crate::wide(&plan.working_directory);
    // SAFETY: STARTUPINFOEXW is a plain C struct; zeroed is the documented initial state.
    let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    let mut process_info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let mut attribute_list: LPPROC_THREAD_ATTRIBUTE_LIST = std::ptr::null_mut();
    let mut attribute_buffer: Vec<usize> = Vec::new();
    let mut package_psid: windows_sys::Win32::Security::PSID = std::ptr::null_mut();
    let mut capability_sids: Vec<windows_sys::Win32::Security::PSID> = Vec::new();
    // UpdateProcThreadAttribute stores lpValue pointers until DeleteProcThreadAttributeList.
    let mut security_holder: Option<(Vec<SID_AND_ATTRIBUTES>, Box<SECURITY_CAPABILITIES>)> = None;
    let mut creation_flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;
    let mut appcontainer_token: HANDLE = std::ptr::null_mut();
    if let Some(package_sid) = package_sid {
        package_psid = crate::sandbox::string_sid_to_psid(package_sid)
            .map_err(|error| LaunchError::new(error.code, error.message))?;
        capability_sids =
            crate::sandbox::capability_sids(&crate::network::appcontainer_capabilities())
                .map_err(|error| LaunchError::new(error.code, error.message))?;
        let mut entries: Vec<SID_AND_ATTRIBUTES> = capability_sids
            .iter()
            .map(|sid| SID_AND_ATTRIBUTES {
                Sid: *sid,
                Attributes: SE_GROUP_ENABLED as u32,
            })
            .collect();
        let capabilities = Box::new(SECURITY_CAPABILITIES {
            AppContainerSid: package_psid,
            Capabilities: if entries.is_empty() {
                std::ptr::null_mut()
            } else {
                entries.as_mut_ptr()
            },
            CapabilityCount: entries.len() as u32,
            Reserved: 0,
        });
        match create_app_container_token(token, &capabilities) {
            Ok(app_token) => {
                appcontainer_token = app_token;
                startup.StartupInfo.cb = std::mem::size_of::<
                    windows_sys::Win32::System::Threading::STARTUPINFOW,
                >() as u32;
                security_holder = Some((entries, capabilities));
                crate::debug_log("spawn: using explicit AppContainer token");
            }
            Err(error) => {
                crate::debug_log(&format!(
                    "spawn: CreateAppContainerToken failed: {error}; using attribute list"
                ));
                startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
                let mut size: usize = 0;
                // SAFETY: sizing call with null list is documented.
                unsafe {
                    InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size);
                }
                if size == 0 {
                    return Err(LaunchError::internal("cannot size process attribute list"));
                }
                attribute_buffer = vec![0usize; size.div_ceil(std::mem::size_of::<usize>())];
                attribute_list = attribute_buffer.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
                // SAFETY: attribute_buffer is suitably sized for one attribute.
                if unsafe { InitializeProcThreadAttributeList(attribute_list, 1, 0, &mut size) }
                    == 0
                {
                    return Err(LaunchError::internal(format!(
                        "cannot initialize process attribute list: {}",
                        io::Error::last_os_error()
                    )));
                }
                // SAFETY: Box keeps the SECURITY_CAPABILITIES address stable until the list is deleted.
                let updated = unsafe {
                    UpdateProcThreadAttribute(
                        attribute_list,
                        0,
                        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                        &*capabilities as *const SECURITY_CAPABILITIES as *const core::ffi::c_void,
                        std::mem::size_of::<SECURITY_CAPABILITIES>(),
                        std::ptr::null_mut(),
                        std::ptr::null(),
                    )
                };
                if updated == 0 {
                    let error = io::Error::last_os_error();
                    // SAFETY: attribute_list was initialized above.
                    unsafe {
                        DeleteProcThreadAttributeList(attribute_list);
                        LocalFree(package_psid);
                        for sid in &capability_sids {
                            LocalFree(*sid);
                        }
                    }
                    return Err(LaunchError::policy(format!(
                        "cannot configure AppContainer process attributes: {error}"
                    )));
                }
                security_holder = Some((entries, capabilities));
                startup.lpAttributeList = attribute_list;
                creation_flags |= EXTENDED_STARTUPINFO_PRESENT;
            }
        }
    } else {
        startup.StartupInfo.cb =
            std::mem::size_of::<windows_sys::Win32::System::Threading::STARTUPINFOW>() as u32;
    }
    startup.StartupInfo.lpDesktop = desktop_wide.as_mut_ptr();

    let _assign_token =
        crate::privilege::enable(windows_sys::Win32::Security::SE_ASSIGNPRIMARYTOKEN_NAME).ok();
    let _increase_quota =
        crate::privilege::enable(windows_sys::Win32::Security::SE_INCREASE_QUOTA_NAME).ok();
    crate::debug_log(&format!(
        "spawn: CreateProcessAsUser exe_exists={} wd_exists={} desktop={}",
        Path::new(&plan.executable).is_file(),
        Path::new(&plan.working_directory).is_dir(),
        plan.desktop_name
    ));
    let original_command_line = command_line.clone();
    let launch_token = if appcontainer_token.is_null() {
        token
    } else {
        appcontainer_token
    };
    // SAFETY: token, strings, environment block, and out structure are valid for the call.
    let created = unsafe {
        CreateProcessAsUserW(
            launch_token,
            executable_wide.as_ptr(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            creation_flags,
            environment,
            working_directory_wide.as_ptr(),
            &startup.StartupInfo,
            &mut process_info,
        )
    };
    let create_error = io::Error::last_os_error();
    if !appcontainer_token.is_null() {
        // SAFETY: handle came from CreateAppContainerToken and the process holds its own reference.
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(appcontainer_token);
        }
    }
    crate::debug_log(&format!(
        "spawn: CreateProcessAsUser returned {created} err={create_error} explicit_appcontainer={}",
        !appcontainer_token.is_null()
    ));
    if created == 0 && create_error.raw_os_error() == Some(2) && !attribute_list.is_null() {
        let mut probe_startup = startup;
        probe_startup.StartupInfo.lpDesktop = std::ptr::null_mut();
        let mut probe_command_line = original_command_line.clone();
        let mut probe_info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: diagnostic launch with the same token/attributes is immediately terminated
        // before it can run; only the desktop differs to isolate ERROR_FILE_NOT_FOUND.
        let probe = unsafe {
            CreateProcessAsUserW(
                token,
                executable_wide.as_ptr(),
                probe_command_line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                creation_flags,
                environment,
                working_directory_wide.as_ptr(),
                &probe_startup.StartupInfo,
                &mut probe_info,
            )
        };
        let probe_error = io::Error::last_os_error();
        crate::debug_log(&format!(
            "spawn: null-desktop probe returned {probe} err={probe_error} package_sid={}",
            package_sid.unwrap_or("<none>")
        ));
        if probe != 0 {
            unsafe {
                windows_sys::Win32::System::Threading::TerminateProcess(probe_info.hProcess, 1);
                windows_sys::Win32::Foundation::CloseHandle(probe_info.hThread);
                windows_sys::Win32::Foundation::CloseHandle(probe_info.hProcess);
            }
        }
        // Probe a system executable that AppContainer tokens can normally execute.
        let probe_exe = crate::wide(r"C:\Windows\System32\cmd.exe");
        let probe_wd = crate::wide(r"C:\Windows");
        let run_cmd_probe =
            |label: &str, env_ptr: *const core::ffi::c_void, dir_ptr: *const u16| {
                let mut probe_cmd = crate::wide(r#""C:\Windows\System32\cmd.exe""#);
                let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
                // SAFETY: diagnostic launch is terminated while still suspended.
                let ok = unsafe {
                    CreateProcessAsUserW(
                        token,
                        probe_exe.as_ptr(),
                        probe_cmd.as_mut_ptr(),
                        std::ptr::null(),
                        std::ptr::null(),
                        0,
                        creation_flags,
                        env_ptr,
                        dir_ptr,
                        &probe_startup.StartupInfo,
                        &mut info,
                    )
                };
                crate::debug_log(&format!(
                    "spawn: {label} returned {ok} err={}",
                    io::Error::last_os_error()
                ));
                if ok != 0 {
                    unsafe {
                        windows_sys::Win32::System::Threading::TerminateProcess(info.hProcess, 1);
                        windows_sys::Win32::Foundation::CloseHandle(info.hThread);
                        windows_sys::Win32::Foundation::CloseHandle(info.hProcess);
                    }
                }
            };
        run_cmd_probe("cmd env=null wd=null", std::ptr::null(), std::ptr::null());
        run_cmd_probe("cmd env=real wd=null", environment, std::ptr::null());
        run_cmd_probe(
            "cmd env=null wd=C:\\Windows",
            std::ptr::null(),
            probe_wd.as_ptr(),
        );
        // Probe the target session's default desktop through the same AppContainer path.
        let mut default_desktop_wide = crate::wide(r"WinSta0\Default");
        let mut default_startup = startup;
        default_startup.StartupInfo.lpDesktop = default_desktop_wide.as_mut_ptr();
        let mut default_cmd = crate::wide(r#""C:\Windows\System32\cmd.exe""#);
        let mut default_info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let default_cmd_ok = unsafe {
            CreateProcessAsUserW(
                token,
                probe_exe.as_ptr(),
                default_cmd.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                creation_flags,
                std::ptr::null(),
                std::ptr::null(),
                &default_startup.StartupInfo,
                &mut default_info,
            )
        };
        crate::debug_log(&format!(
            "spawn: cmd default-desktop probe returned {default_cmd_ok} err={}",
            io::Error::last_os_error()
        ));
        if default_cmd_ok != 0 {
            unsafe {
                windows_sys::Win32::System::Threading::TerminateProcess(default_info.hProcess, 1);
                windows_sys::Win32::Foundation::CloseHandle(default_info.hThread);
                windows_sys::Win32::Foundation::CloseHandle(default_info.hProcess);
            }
        }
        let mut default_exe_cmd = original_command_line.clone();
        let mut default_exe_info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let default_exe_ok = unsafe {
            CreateProcessAsUserW(
                token,
                executable_wide.as_ptr(),
                default_exe_cmd.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                creation_flags,
                environment,
                working_directory_wide.as_ptr(),
                &default_startup.StartupInfo,
                &mut default_exe_info,
            )
        };
        crate::debug_log(&format!(
            "spawn: exe default-desktop probe returned {default_exe_ok} err={}",
            io::Error::last_os_error()
        ));
        if default_exe_ok != 0 {
            unsafe {
                windows_sys::Win32::System::Threading::TerminateProcess(
                    default_exe_info.hProcess,
                    1,
                );
                windows_sys::Win32::Foundation::CloseHandle(default_exe_info.hThread);
                windows_sys::Win32::Foundation::CloseHandle(default_exe_info.hProcess);
            }
        }
        // Probe without the AppContainer attribute list to isolate token/path from attributes.
        let mut plain_startup = startup;
        plain_startup.StartupInfo.cb =
            std::mem::size_of::<windows_sys::Win32::System::Threading::STARTUPINFOW>() as u32;
        plain_startup.lpAttributeList = std::ptr::null_mut();
        let mut plain_command_line = original_command_line;
        let mut plain_info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let plain = unsafe {
            CreateProcessAsUserW(
                token,
                executable_wide.as_ptr(),
                plain_command_line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                environment,
                working_directory_wide.as_ptr(),
                &plain_startup.StartupInfo,
                &mut plain_info,
            )
        };
        let plain_error = io::Error::last_os_error();
        crate::debug_log(&format!(
            "spawn: no-attribute probe returned {plain} err={plain_error}"
        ));
        if plain != 0 {
            unsafe {
                windows_sys::Win32::System::Threading::TerminateProcess(plain_info.hProcess, 1);
                windows_sys::Win32::Foundation::CloseHandle(plain_info.hThread);
                windows_sys::Win32::Foundation::CloseHandle(plain_info.hProcess);
            }
        }
    }
    if !attribute_list.is_null() {
        // SAFETY: attribute_list was initialized above.
        unsafe {
            DeleteProcThreadAttributeList(attribute_list);
        }
    }
    drop(security_holder);
    drop(attribute_buffer);
    if !package_psid.is_null() {
        // SAFETY: package_psid came from ConvertStringSidToSidW.
        unsafe {
            LocalFree(package_psid);
        }
    }
    for sid in &capability_sids {
        // SAFETY: capability SIDs were allocated by DeriveCapabilitySidsFromName.
        unsafe {
            LocalFree(*sid);
        }
    }
    if created == 0 {
        crate::debug_log("spawn: CreateProcessAsUser failed");
        return Err(LaunchError::identity(format!(
            "cannot start the application: {create_error}"
        )));
    }
    crate::debug_log("spawn: process created");
    let Some(process) = (unsafe { OwnedHandle::from_raw(process_info.hProcess) }) else {
        return Err(LaunchError::internal("created process handle is invalid"));
    };
    let thread = unsafe { OwnedHandle::from_raw(process_info.hThread) };
    // SAFETY: both handles are valid; process is suspended and not yet assigned to the job.
    crate::debug_log("spawn: assigning job");
    if unsafe { AssignProcessToJobObject(job.raw(), process.raw()) } == 0 {
        let error = io::Error::last_os_error();
        // SAFETY: terminating the suspended process leaves the host unchanged.
        unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(process.raw(), 1);
        }
        return Err(LaunchError::internal(format!(
            "cannot assign process to job: {error}"
        )));
    }
    crate::debug_log("spawn: verifying token");
    if let Err(error) = verify_process_token(
        process.raw(),
        process_info.dwProcessId,
        expected_user_sid,
        package_sid,
        plan.session_id,
    ) {
        // SAFETY: process is suspended in the job.
        unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(process.raw(), 1);
        }
        return Err(error);
    }
    crate::debug_log("spawn: injecting registry shim");
    if package_sid.is_some()
        && let Err(error) = inject_registry_shim(process.raw())
    {
        // SAFETY: process is suspended in the job.
        unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(process.raw(), 1);
        }
        return Err(error);
    }
    crate::debug_log("spawn: before_resume callback");
    if let Err(error) = before_resume(process_info.dwProcessId) {
        // SAFETY: process is still suspended in the job.
        unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(process.raw(), 1);
        }
        return Err(error);
    }
    let Some(thread) = thread else {
        // SAFETY: process is open; fail closed on a missing thread handle.
        unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(process.raw(), 1);
        }
        return Err(LaunchError::internal("created thread handle is invalid"));
    };
    // SAFETY: thread handle is valid and the process is assigned to the job.
    crate::debug_log("spawn: resuming");
    let resumed = unsafe { ResumeThread(thread.raw()) };
    if resumed == u32::MAX {
        let error = io::Error::last_os_error();
        // SAFETY: process is open and still suspended/unstarted.
        unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(process.raw(), 1);
        }
        return Err(LaunchError::internal(format!(
            "cannot resume the application process: {error}"
        )));
    }
    drop(thread);
    crate::debug_log("spawn: resumed");
    Ok(LaunchedProcess {
        pid: process_info.dwProcessId,
        job,
        process,
        appcontainer_package_sid: package_sid.map(str::to_string),
        wfp_filter_ids: Vec::new(),
        identity: None,
    })
}

fn inject_registry_shim(process: HANDLE) -> Result<(), LaunchError> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAllocEx, VirtualFreeEx,
    };
    use windows_sys::Win32::System::Threading::{
        CreateRemoteThread, GetExitCodeThread, WaitForSingleObject,
    };
    let executable = std::env::current_exe()
        .map_err(|error| LaunchError::internal(format!("cannot resolve current exe: {error}")))?;
    let Some(directory) = executable.parent() else {
        return Err(LaunchError::internal("cannot resolve install directory"));
    };
    let shim_path = directory.join("husk_registry.dll");
    if !shim_path.is_file() {
        return Err(LaunchError::policy(
            "husk_registry.dll is missing; isolated launch fails closed",
        ));
    }
    let shim_wide = crate::wide(&shim_path.to_string_lossy());
    let byte_len = shim_wide.len() * std::mem::size_of::<u16>();
    // SAFETY: process is a suspended target process handle.
    let remote_buffer = unsafe {
        VirtualAllocEx(
            process,
            std::ptr::null(),
            byte_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    if remote_buffer.is_null() {
        return Err(LaunchError::policy(format!(
            "cannot allocate shim path in the target process: {}",
            io::Error::last_os_error()
        )));
    }
    let mut written = 0usize;
    // SAFETY: remote_buffer is allocated for byte_len bytes and shim_wide is valid.
    let wrote = unsafe {
        WriteProcessMemory(
            process,
            remote_buffer,
            shim_wide.as_ptr() as *const core::ffi::c_void,
            byte_len,
            &mut written,
        )
    };
    if wrote == 0 || written != byte_len {
        let error = io::Error::last_os_error();
        // SAFETY: remote_buffer was allocated by VirtualAllocEx above.
        unsafe {
            VirtualFreeEx(process, remote_buffer, 0, MEM_RELEASE);
        }
        return Err(LaunchError::policy(format!(
            "cannot write shim path into the target process: {error}"
        )));
    }
    let kernel32_name = crate::wide("kernel32.dll");
    // SAFETY: null module name is not used; kernel32 is always loaded.
    let kernel32 = unsafe { GetModuleHandleW(kernel32_name.as_ptr()) };
    if kernel32.is_null() {
        // SAFETY: remote_buffer was allocated above.
        unsafe {
            VirtualFreeEx(process, remote_buffer, 0, MEM_RELEASE);
        }
        return Err(LaunchError::internal("cannot resolve kernel32.dll"));
    }
    // SAFETY: GetProcAddress looks up a static NUL-terminated export name.
    let load_library = unsafe { GetProcAddress(kernel32, c"LoadLibraryW".as_ptr() as *const u8) };
    let Some(load_library) = load_library else {
        // SAFETY: remote_buffer was allocated above.
        unsafe {
            VirtualFreeEx(process, remote_buffer, 0, MEM_RELEASE);
        }
        return Err(LaunchError::internal("cannot resolve LoadLibraryW"));
    };
    // SAFETY: LoadLibraryW has the standard thread-start signature for the entry argument.
    let start_routine: unsafe extern "system" fn(*mut core::ffi::c_void) -> u32 =
        unsafe { std::mem::transmute(load_library) };
    let mut thread_id: u32 = 0;
    // SAFETY: process is suspended and remote_buffer holds a NUL-terminated UTF-16 path.
    let thread = unsafe {
        CreateRemoteThread(
            process,
            std::ptr::null(),
            0,
            Some(start_routine),
            remote_buffer as *const core::ffi::c_void,
            0,
            &mut thread_id,
        )
    };
    if thread.is_null() {
        let error = io::Error::last_os_error();
        // SAFETY: remote_buffer was allocated above.
        unsafe {
            VirtualFreeEx(process, remote_buffer, 0, MEM_RELEASE);
        }
        return Err(LaunchError::policy(format!(
            "cannot start shim injection thread: {error}"
        )));
    }
    // SAFETY: thread is an open thread handle; 5 second bounded wait.
    unsafe {
        WaitForSingleObject(thread, 5_000);
    }
    let mut exit_code: u32 = 0;
    // SAFETY: thread is open and exit_code is a valid out pointer.
    unsafe {
        GetExitCodeThread(thread, &mut exit_code);
        CloseHandle(thread);
        VirtualFreeEx(process, remote_buffer, 0, MEM_RELEASE);
    }
    if exit_code == 0 {
        return Err(LaunchError::policy(
            "husk_registry.dll failed to load in the sandbox process",
        ));
    }
    Ok(())
}

fn verify_process_token(
    process: HANDLE,
    pid: u32,
    expected_user_sid: &str,
    package_sid: Option<&str>,
    expected_session: u32,
) -> Result<(), LaunchError> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_QUERY, TokenAppContainerSid, TokenIsAppContainer, TokenUser,
    };
    use windows_sys::Win32::System::Threading::OpenProcessToken;
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: process is open and token is a valid out pointer.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(LaunchError::identity(
            "cannot verify the created process token",
        ));
    }
    let result = (|| -> Result<(), LaunchError> {
        let mut process_session: u32 = 0;
        // SAFETY: pid is the created process id and process_session is an out pointer.
        if unsafe {
            windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId(
                pid,
                &mut process_session,
            )
        } == 0
        {
            return Err(LaunchError::identity(
                "cannot read created process session id",
            ));
        }
        if process_session != expected_session {
            return Err(LaunchError::identity(
                "created process session does not match the requested interactive session",
            ));
        }
        let token_session = token_session_id(token)?;
        if token_session != expected_session {
            return Err(LaunchError::identity(
                "created process token session does not match the requested session",
            ));
        }
        let actual_sid = token_sid(token)?;
        if actual_sid != expected_user_sid {
            return Err(LaunchError::identity(
                "created process does not run under the selected identity",
            ));
        }
        let mut is_appcontainer: u32 = 0;
        let mut returned: u32 = 0;
        // SAFETY: token is open and the u32 buffer matches TokenIsAppContainer.
        if unsafe {
            GetTokenInformation(
                token,
                TokenIsAppContainer,
                &mut is_appcontainer as *mut u32 as *mut core::ffi::c_void,
                4,
                &mut returned,
            )
        } == 0
        {
            return Err(LaunchError::identity(
                "cannot verify AppContainer token state",
            ));
        }
        match package_sid {
            Some(expected_package) => {
                if is_appcontainer == 0 {
                    return Err(LaunchError::policy(
                        "isolated process is not running in an AppContainer",
                    ));
                }
                let mut needed: u32 = 0;
                // SAFETY: sizing call with null buffer is documented.
                unsafe {
                    GetTokenInformation(
                        token,
                        TokenAppContainerSid,
                        std::ptr::null_mut(),
                        0,
                        &mut needed,
                    );
                }
                if needed == 0 {
                    return Err(LaunchError::identity(
                        "cannot read the process AppContainer SID",
                    ));
                }
                let mut buffer = vec![0u8; needed as usize];
                // SAFETY: buffer is writable for `needed` bytes.
                if unsafe {
                    GetTokenInformation(
                        token,
                        TokenAppContainerSid,
                        buffer.as_mut_ptr() as *mut core::ffi::c_void,
                        needed,
                        &mut needed,
                    )
                } == 0
                {
                    return Err(LaunchError::identity(
                        "cannot read the process AppContainer SID",
                    ));
                }
                // TOKEN_APPCONTAINER_INFORMATION { TokenAppContainer: PSID }
                let sid_pointer = unsafe { *(buffer.as_ptr() as *const *mut core::ffi::c_void) };
                let actual_package = crate::sandbox::sid_to_string_for_check(sid_pointer)?;
                if actual_package != expected_package {
                    return Err(LaunchError::identity(
                        "created process AppContainer SID does not match the sandbox",
                    ));
                }
            }
            None => {
                if is_appcontainer != 0 {
                    return Err(LaunchError::policy(
                        "launcher-only process must not run in an AppContainer",
                    ));
                }
            }
        }
        let _ = TokenUser;
        Ok(())
    })();
    // SAFETY: token was opened above.
    unsafe {
        CloseHandle(token);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AppLockConfig, NetworkPolicy};

    fn launcher_only_profile() -> Profile {
        Profile {
            id: "p1".into(),
            name: "Notes".into(),
            executable: r"C:\Tools\notes.exe".into(),
            app_id: "notes.app".into(),
            process_names: vec!["notes.exe".into()],
            helper_rules: vec![],
            launch_mode: LaunchMode::LauncherOnly,
            identity_mode: None,
            permitted_paths: vec![],
            runtime_dlls: vec![],
            network_policy: NetworkPolicy::Allow,
            network_endpoints: vec![],
            applock: AppLockConfig::default(),
            sandbox_guid: Some("guid-1".into()),
            dedicated_user_name: None,
            dedicated_user_sid: None,
            cleanup_required: false,
        }
    }

    fn context() -> LaunchContext {
        LaunchContext {
            owner_sid: "S-1-5-21-1".into(),
            session_id: 2,
            user_profile: Some(r"C:\Users\owner".into()),
            instance_id: "instance-1".into(),
            instance_number: 1,
            start_time: "2026-12-28T00:00:00Z".into(),
        }
    }

    #[test]
    fn command_line_quotes_paths_and_trailing_backslashes() {
        let line = build_command_line(
            Path::new(r"C:\Program Files\Explorer++\Explorer++.exe"),
            &[r"C:\Sandbox Root\AC".to_string(), r"C:\trail\".to_string()],
        );
        let text: String = line
            .into_iter()
            .take_while(|unit| *unit != 0)
            .map(|unit| char::from_u32(unit as u32).unwrap_or('?'))
            .collect();
        assert_eq!(
            text,
            "\"C:\\Program Files\\Explorer++\\Explorer++.exe\" \"C:\\Sandbox Root\\AC\" \"C:\\trail\\\\\""
        );
    }

    #[test]
    fn launcher_only_plan_uses_user_identity_and_default_desktop() {
        let profile = launcher_only_profile();
        let plan = plan_launch(&profile, &context()).unwrap();
        assert_eq!(plan.launch_mode, LaunchMode::LauncherOnly);
        assert_eq!(plan.identity_source, IdentitySource::RequestingUserToken);
        assert_eq!(plan.identity_sid, "S-1-5-21-1");
        assert_eq!(plan.identity_mode, None);
        assert_eq!(plan.appcontainer_package_sid, None);
        assert_eq!(plan.desktop_name, r"WinSta0\Default");
        assert_eq!(plan.working_directory, r"C:\Users\owner");
        assert!(plan.environment_overrides.is_empty());
        assert_eq!(plan.session_id, 2);
        assert_eq!(plan.applock_idle_timeout_ms, 0);
        assert_eq!(plan.executable, r"C:\Tools\notes.exe");

        // Default desktop is not a sandbox desktop.
        assert!(!plan.desktop_name.starts_with("HuskSandbox-"));
    }

    #[test]
    fn graceful_close_posts_wm_close_to_process_windows() {
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, IsWindow, MSG,
            PM_REMOVE, PeekMessageW, RegisterClassW, TranslateMessage, UnregisterClassW, WNDCLASSW,
            WS_OVERLAPPEDWINDOW,
        };

        let class_name = crate::wide("HuskGracefulCloseTest");
        // SAFETY: null requests the current module handle.
        let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
        let class = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(DefWindowProcW),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: instance,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        // SAFETY: the class name is unique to this test and the struct is valid.
        assert_ne!(unsafe { RegisterClassW(&class) }, 0);
        // SAFETY: class atom was registered above; null parent/menu are allowed.
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                WS_OVERLAPPEDWINDOW,
                0,
                0,
                100,
                100,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                instance,
                std::ptr::null_mut(),
            )
        };
        assert!(!hwnd.is_null());
        request_graceful_close(std::process::id());
        let mut closed = false;
        for _ in 0..50 {
            let mut message: MSG = unsafe { std::mem::zeroed() };
            // SAFETY: message is a valid out pointer for this thread's queue.
            unsafe {
                while PeekMessageW(&mut message, hwnd, 0, 0, PM_REMOVE) != 0 {
                    TranslateMessage(&message);
                    DispatchMessageW(&message);
                }
            }
            if unsafe { IsWindow(hwnd) } == 0 {
                closed = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        // SAFETY: handles came from the calls above.
        unsafe {
            if IsWindow(hwnd) != 0 {
                DestroyWindow(hwnd);
            }
            UnregisterClassW(class_name.as_ptr(), instance);
        }
        assert!(closed, "WM_CLOSE was not delivered to the process window");
    }

    #[test]
    fn working_directory_falls_back_to_executable_directory() {
        assert_eq!(
            default_working_directory(r"C:\Tools\notes.exe", None).unwrap(),
            r"C:\Tools"
        );
        assert_eq!(
            default_working_directory(r"C:\Tools\notes.exe", Some("")).unwrap(),
            r"C:\Tools"
        );
        // A relative profile path is ignored in favour of the executable directory.
        assert_eq!(
            default_working_directory(r"C:\Tools\notes.exe", Some("relative")).unwrap(),
            r"C:\Tools"
        );
        assert!(default_working_directory("relative.exe", None).is_err());

        let mut context = context();
        context.user_profile = None;
        let plan = plan_launch(&launcher_only_profile(), &context).unwrap();
        assert_eq!(plan.working_directory, r"C:\Tools");
    }

    #[test]
    fn job_plan_creates_kill_on_close_without_breakaway() {
        let job = JobPlan::launcher_only();
        assert!(job.kill_on_job_close);
        assert!(!job.silent_breakaway_ok);
        let flags = job.limit_flags();
        assert_ne!(
            flags & windows_sys::Win32::System::JobObjects::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            0
        );
        assert_eq!(
            flags & windows_sys::Win32::System::JobObjects::JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
            0
        );

        let isolated = JobPlan::isolated();
        assert!(isolated.kill_on_job_close);
        assert!(!isolated.silent_breakaway_ok);
    }

    #[test]
    fn launch_record_contains_r28_fields() {
        let plan = plan_launch(&launcher_only_profile(), &context()).unwrap();
        let record = build_launch_record(&plan, 4242);
        assert_eq!(record.profile_id, "p1");
        assert_eq!(record.owner_sid, "S-1-5-21-1");
        assert_eq!(record.session_id, 2);
        assert_eq!(record.pid, 4242);
        assert!(!record.start_time.is_empty());
        assert_eq!(record.launch_mode, LaunchMode::LauncherOnly);
        assert_eq!(record.identity_mode, None);
        assert_eq!(record.identity_sid.as_deref(), Some("S-1-5-21-1"));
        assert_eq!(record.appcontainer_sid, None);
        assert_eq!(record.desktop_name, r"WinSta0\Default");
        assert_eq!(record.applock_idle_timeout_ms, 0);
        assert!(!record.applock_enabled);
        assert_eq!(record.state, InstanceState::Running);

        // The JSON form carries every field.
        let value = serde_json::to_value(&record).unwrap();
        for field in [
            "profile_id",
            "owner_sid",
            "session_id",
            "pid",
            "start_time",
            "launch_mode",
            "identity_mode",
            "applock_idle_timeout_ms",
        ] {
            assert!(
                value.get(field).is_some(),
                "missing launch record field {field}"
            );
        }
    }

    #[test]
    fn terminate_tree_decisions_graceful_then_forced() {
        assert_eq!(
            terminate_tree_decision(0, false, 0),
            TerminationDecision::AlreadyStopped
        );
        assert_eq!(
            terminate_tree_decision(1, false, 0),
            TerminationDecision::CloseWindows
        );
        assert_eq!(
            terminate_tree_decision(1, true, 0),
            TerminationDecision::Wait
        );
        assert_eq!(
            terminate_tree_decision(3, true, GRACEFUL_TERMINATE_TIMEOUT_MS - 1),
            TerminationDecision::Wait
        );
        assert_eq!(
            terminate_tree_decision(3, true, GRACEFUL_TERMINATE_TIMEOUT_MS),
            TerminationDecision::TerminateJob
        );
        assert_eq!(
            terminate_tree_decision(3, true, GRACEFUL_TERMINATE_TIMEOUT_MS + 500),
            TerminationDecision::TerminateJob
        );
    }

    #[test]
    fn terminate_tree_waits_for_job_processes_to_exit() {
        use std::os::windows::io::{AsRawHandle, IntoRawHandle};
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        use windows_sys::Win32::System::Threading::WaitForSingleObject;

        let child = std::process::Command::new("ping.exe")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let job = create_job(&JobPlan::isolated()).unwrap();
        // SAFETY: child handle is open and job is a valid job handle.
        assert_ne!(
            unsafe { AssignProcessToJobObject(job.raw(), child.as_raw_handle() as HANDLE) },
            0
        );
        let pid = child.id();
        let process = unsafe { OwnedHandle::from_raw(child.into_raw_handle() as HANDLE) }.unwrap();
        let launched = LaunchedProcess {
            pid,
            job,
            process,
            appcontainer_package_sid: None,
            wfp_filter_ids: Vec::new(),
            identity: None,
        };
        assert!(launched.tree_running());
        assert!(launched.terminate_tree(0));
        assert!(!launched.tree_running());
        // SAFETY: process handle is still owned and the process has exited.
        assert_eq!(
            unsafe { WaitForSingleObject(launched.process.raw(), 0) },
            WAIT_OBJECT_0
        );
    }

    #[test]
    fn isolated_plan_never_falls_back_to_launcher_only() {
        let mut profile = launcher_only_profile();
        profile.launch_mode = LaunchMode::Isolated;
        profile.identity_mode = Some(IdentityMode::ExistingUser);
        let plan = plan_launch(&profile, &context()).unwrap();
        assert_eq!(plan.launch_mode, LaunchMode::Isolated);
        assert_eq!(plan.identity_mode, Some(IdentityMode::ExistingUser));
        assert_eq!(plan.identity_source, IdentitySource::RequestingUserToken);
        assert_eq!(plan.identity_sid, "S-1-5-21-1");
        assert_ne!(plan.desktop_name, DEFAULT_DESKTOP);
        assert_eq!(plan.desktop_name, "WinSta0\\HuskSandbox-guid-1-1");
        assert_eq!(plan.job, JobPlan::isolated());
        assert_eq!(plan.environment_overrides.len(), 5);
        assert_eq!(plan.applock_idle_timeout_ms, 300_000);
        assert!(plan.applock_enabled);
        assert_ne!(plan.working_directory, r"C:\Users\owner");
        assert_eq!(plan.working_directory, r"C:\Tools");

        // Dedicated user requires stored identity details and never falls back to owner.
        profile.identity_mode = Some(IdentityMode::DedicatedUser);
        profile.dedicated_user_name = Some("HuskSbx0aff007b".into());
        profile.dedicated_user_sid = Some("S-1-5-21-77".into());
        let plan = plan_launch(&profile, &context()).unwrap();
        assert_eq!(plan.identity_source, IdentitySource::DedicatedUser);
        assert_eq!(plan.identity_sid, "S-1-5-21-77");
        assert_eq!(plan.identity_name.as_deref(), Some("HuskSbx0aff007b"));
        profile.dedicated_user_sid = None;
        let error = plan_launch(&profile, &context()).unwrap_err();
        assert_eq!(error.code, ErrorCode::IdentityFailed);
    }

    #[test]
    fn environment_block_merges_overrides() {
        let block: Vec<u16> = "USERPROFILE=C:\\Users\\owner\0TEMP=C:\\Temp\0PATH=C:\\Windows\0\0"
            .encode_utf16()
            .collect();
        let entries = environment_block_to_entries(&block);
        assert_eq!(entries.len(), 3);
        let overrides = vec![
            ("USERPROFILE".to_string(), r"C:\Sbx\home".to_string()),
            ("APPDATA".to_string(), r"C:\Sbx\appdata".to_string()),
        ];
        let merged =
            merge_environment_block(block.as_ptr() as *const core::ffi::c_void, &overrides)
                .unwrap();
        let merged_entries = environment_block_to_entries(&merged);
        assert_eq!(
            merged_entries
                .iter()
                .find(|(key, _)| key == "USERPROFILE")
                .unwrap()
                .1,
            r"C:\Sbx\home"
        );
        assert!(
            merged_entries
                .iter()
                .any(|(key, value)| key == "APPDATA" && value == r"C:\Sbx\appdata")
        );
        assert!(
            merged_entries
                .iter()
                .any(|(key, value)| key == "TEMP" && value == r"C:\Temp")
        );
        assert!(
            merged_entries
                .iter()
                .any(|(key, value)| key == "PATH" && value == r"C:\Windows")
        );
        // Serialized blocks end with a double NUL.
        assert_eq!(*merged.last().unwrap(), 0);
        assert_eq!(merged[merged.len() - 2], 0);
    }

    #[test]
    fn invalid_profile_is_rejected_before_launch() {
        let mut profile = launcher_only_profile();
        profile.executable = "relative.exe".into();
        let error = plan_launch(&profile, &context()).unwrap_err();
        assert_eq!(error.code, ErrorCode::Invalid);
    }

    #[test]
    fn environment_block_value_reader() {
        let block: Vec<u16> = "USERPROFILE=C:\\Users\\owner\0HOME=C:\\Users\\owner\0\0"
            .encode_utf16()
            .collect();
        let value =
            read_environment_value(block.as_ptr() as *const core::ffi::c_void, "USERPROFILE");
        assert_eq!(value.as_deref(), Some(r"C:\Users\owner"));
        assert_eq!(
            read_environment_value(block.as_ptr() as *const core::ffi::c_void, "MISSING"),
            None
        );
    }
}
