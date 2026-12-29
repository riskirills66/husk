use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::audit::{AuditEvent, AuditEventKind};
use crate::ipc::EVENT_UNAUTHORIZED_TERMINATION;
use crate::model::{HelperRule, RemovedProfile};
use crate::service::ServiceCore;

pub const SYSTEM_COMPONENTS_VERSION: &str = "1";
pub const MONITOR_GRACEFUL_TIMEOUT_MS: u64 = 3_000;
pub const MONITOR_POLL_INTERVAL_MS: u64 = 500;

/// Exact, versioned list of Windows shell/desktop components (never a wildcard).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemComponentList {
    pub version: String,
    pub paths: Vec<String>,
}

pub fn default_system_components() -> SystemComponentList {
    SystemComponentList {
        version: SYSTEM_COMPONENTS_VERSION.to_string(),
        paths: [
            r"C:\Windows\explorer.exe",
            r"C:\Windows\System32\dwm.exe",
            r"C:\Windows\System32\sihost.exe",
            r"C:\Windows\System32\ctfmon.exe",
            r"C:\Windows\System32\taskhostw.exe",
            r"C:\Windows\System32\SearchHost.exe",
            r"C:\Windows\System32\StartMenuExperienceHost.exe",
            r"C:\Windows\SystemApps\ShellExperienceHost_cw5n1h2txyewy\ShellExperienceHost.exe",
            r"C:\Windows\SystemApps\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\StartMenuExperienceHost.exe",
            r"C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SearchHost.exe",
            r"C:\Windows\System32\ApplicationFrameHost.exe",
            r"C:\Windows\System32\TextInputHost.exe",
        ]
        .iter()
        .map(|path| path.to_string())
        .collect(),
    }
}

pub fn system_components_for_version(version: &str) -> Option<SystemComponentList> {
    if version == SYSTEM_COMPONENTS_VERSION {
        Some(default_system_components())
    } else {
        None
    }
}

/// Interpreters and administrative tools that are never authorized by the system list.
pub const FORBIDDEN_TOOLS: [&str; 13] = [
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "regedit.exe",
    "mmc.exe",
    "wmic.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "rundll32.exe",
    "regsvr32.exe",
];

pub fn file_name_lower(image_path: &str) -> String {
    Path::new(image_path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(image_path)
        .to_ascii_lowercase()
}

pub fn is_forbidden_tool(image_path: &str) -> bool {
    let name = file_name_lower(image_path);
    FORBIDDEN_TOOLS.contains(&name.as_str())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveInstanceRules {
    pub profile_id: String,
    pub process_names: Vec<String>,
    pub helper_rules: Vec<HelperRule>,
    pub root_pid: u32,
    pub root_start_time: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredApp {
    pub profile_id: String,
    pub executable: String,
    pub process_names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorDecisionContext {
    pub trusted_paths: Vec<String>,
    pub system_components: SystemComponentList,
    pub active_instances: Vec<ActiveInstanceRules>,
    pub configured_profiles: Vec<RegisteredApp>,
    pub removed_profiles: Vec<RemovedProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEvent {
    pub pid: u32,
    pub parent_pid: u32,
    pub image_path: Option<String>,
    pub session_id: Option<u32>,
    pub start_time: Option<u64>,
    pub signature_verified: bool,
    pub query_failed: bool,
    pub job_profile_id: Option<String>,
    pub parent_job_profile_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonitorDecision {
    AuthorizedTrustedBinary,
    AuthorizedActiveLaunch {
        profile_id: String,
    },
    AuthorizedHelper {
        profile_id: String,
    },
    AuthorizedSystemComponent,
    Ignored,
    Unauthorized {
        profile_id: Option<String>,
        reason: String,
    },
    Unverified {
        reason: String,
    },
}

fn path_eq(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
}

fn helper_matches(rule: &HelperRule, image_path: &str) -> bool {
    let name = rule.name.trim();
    if name.contains('\\') || name.contains('/') {
        if !path_eq(name, image_path) {
            return false;
        }
    } else {
        let basename = Path::new(image_path)
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or(image_path);
        if !path_eq(name, basename) && !path_eq(name, image_path) {
            return false;
        }
    }
    match &rule.path {
        Some(expected) => path_eq(expected.trim(), image_path),
        None => true,
    }
}

fn attribute_profile(
    context: &MonitorDecisionContext,
    image_path: &str,
) -> Option<(Option<String>, String)> {
    for profile in &context.configured_profiles {
        if path_eq(&profile.executable, image_path)
            || profile.process_names.iter().any(|name| {
                path_eq(name, &file_name_lower(image_path)) || path_eq(name, image_path)
            })
        {
            return Some((
                Some(profile.profile_id.clone()),
                "registered application is not associated with an active launch".to_string(),
            ));
        }
    }
    for removed in &context.removed_profiles {
        if path_eq(&removed.executable, image_path)
            || removed.process_names.iter().any(|name| {
                path_eq(name, &file_name_lower(image_path)) || path_eq(name, image_path)
            })
        {
            return Some((
                Some(removed.profile_id.clone()),
                "process belongs to a removed profile and is never authorized".to_string(),
            ));
        }
    }
    None
}

/// Evaluates a process start in the design's exact priority order.
pub fn evaluate_process(event: &ProcessEvent, context: &MonitorDecisionContext) -> MonitorDecision {
    if event.query_failed {
        return MonitorDecision::Unverified {
            reason: "process token, session, or image path could not be read".into(),
        };
    }
    let Some(image_path) = event.image_path.as_deref() else {
        return MonitorDecision::Unverified {
            reason: "process image path is unavailable".into(),
        };
    };
    if image_path.trim().is_empty() || event.session_id.is_none() || event.start_time.is_none() {
        return MonitorDecision::Unverified {
            reason: "process metadata is incomplete".into(),
        };
    }

    // 1. Service, session host, UI, and registry broker: exact installed path + verified signature.
    if context
        .trusted_paths
        .iter()
        .any(|trusted| path_eq(trusted, image_path))
    {
        if event.signature_verified {
            return MonitorDecision::AuthorizedTrustedBinary;
        }
        return MonitorDecision::Unverified {
            reason: "installed binary signature could not be verified".into(),
        };
    }

    // 2. Active launch record: job membership, root PID/start time, or active profile helper rule.
    if let Some(profile_id) = &event.job_profile_id
        && context
            .active_instances
            .iter()
            .any(|instance| &instance.profile_id == profile_id)
    {
        return MonitorDecision::AuthorizedActiveLaunch {
            profile_id: profile_id.clone(),
        };
    }
    if let Some(profile_id) = &event.parent_job_profile_id
        && context
            .active_instances
            .iter()
            .any(|instance| &instance.profile_id == profile_id)
    {
        return MonitorDecision::AuthorizedActiveLaunch {
            profile_id: profile_id.clone(),
        };
    }
    if event.start_time.is_some() {
        for instance in &context.active_instances {
            if instance.root_pid == event.pid
                && instance.root_start_time != 0
                && Some(instance.root_start_time) == event.start_time
            {
                return MonitorDecision::AuthorizedActiveLaunch {
                    profile_id: instance.profile_id.clone(),
                };
            }
        }
    }
    for instance in &context.active_instances {
        if instance
            .helper_rules
            .iter()
            .any(|rule| helper_matches(rule, image_path))
        {
            return MonitorDecision::AuthorizedHelper {
                profile_id: instance.profile_id.clone(),
            };
        }
    }

    // 3. Versioned exact system component allowlist; interpreters and admin tools are excluded.
    let allowed_system = context
        .system_components
        .paths
        .iter()
        .any(|component| path_eq(component, image_path));
    if allowed_system && !is_forbidden_tool(image_path) {
        return MonitorDecision::AuthorizedSystemComponent;
    }
    if is_forbidden_tool(image_path) {
        return match attribute_profile(context, image_path) {
            Some((profile_id, _)) => MonitorDecision::Unauthorized {
                profile_id,
                reason:
                    "interpreter or administrative tool is not authorized outside a launcher launch"
                        .into(),
            },
            None => MonitorDecision::Ignored,
        };
    }

    // 4. Only processes belonging to a registered or removed application profile are terminated.
    // Unrelated user and system processes are left alone so normal desktop work is not disrupted.
    match attribute_profile(context, image_path) {
        Some((profile_id, reason)) => MonitorDecision::Unauthorized { profile_id, reason },
        None => MonitorDecision::Ignored,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorTerminationStep {
    CloseWindows,
    Wait,
    ForceTerminateTree,
    Done,
}

/// Graceful close of top-level windows for 3 seconds, then forced tree termination.
pub fn termination_step(
    remaining_processes: usize,
    windows_close_sent: bool,
    elapsed_ms: u64,
) -> MonitorTerminationStep {
    if remaining_processes == 0 {
        MonitorTerminationStep::Done
    } else if !windows_close_sent {
        MonitorTerminationStep::CloseWindows
    } else if elapsed_ms < MONITOR_GRACEFUL_TIMEOUT_MS {
        MonitorTerminationStep::Wait
    } else {
        MonitorTerminationStep::ForceTerminateTree
    }
}

// ---------- Real process observation and termination ----------

fn snapshot_processes() -> Vec<(u32, u32, String)> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    // SAFETY: snapshot flags request the process list; invalid handle checked below.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut processes = Vec::new();
    // SAFETY: snapshot is open and entry is sized per Win32 contract.
    let mut more = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    while more {
        let end = entry
            .szExeFile
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
        processes.push((entry.th32ProcessID, entry.th32ParentProcessID, name));
        // SAFETY: snapshot and entry remain valid across the enumeration loop.
        more = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    // SAFETY: snapshot handle was opened above.
    unsafe {
        CloseHandle(snapshot);
    }
    processes
}

struct ProcessProbe {
    image_path: Option<String>,
    session_id: Option<u32>,
    user_sid: Option<String>,
    start_time: Option<u64>,
}

fn probe_process(pid: u32) -> Option<(windows_sys::Win32::Foundation::HANDLE, ProcessProbe)> {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenSessionId, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    // SAFETY: OpenProcess with query rights on the requested PID.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut image_buffer = [0u16; 1024];
    let mut image_size = image_buffer.len() as u32;
    // SAFETY: image_buffer is writable for image_size UTF-16 units.
    let image_path = if unsafe {
        QueryFullProcessImageNameW(handle, 0, image_buffer.as_mut_ptr(), &mut image_size)
    } != 0
    {
        Some(String::from_utf16_lossy(
            &image_buffer[..image_size as usize],
        ))
    } else {
        None
    };
    let mut token = std::ptr::null_mut();
    // SAFETY: handle is open and token is an out pointer.
    let (session_id, user_sid) = if unsafe { OpenProcessToken(handle, TOKEN_QUERY, &mut token) }
        != 0
    {
        let result = {
            let mut session: u32 = u32::MAX;
            let mut returned = 0u32;
            // SAFETY: token is open and session is a 4-byte u32.
            let session_ok = unsafe {
                GetTokenInformation(
                    token,
                    TokenSessionId,
                    &mut session as *mut u32 as *mut core::ffi::c_void,
                    4,
                    &mut returned,
                )
            };
            let session_id = if session_ok != 0 { Some(session) } else { None };
            let mut needed = 0u32;
            // SAFETY: sizing call with null buffer is documented.
            unsafe {
                GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
            }
            let user_sid = if needed > 0 {
                let mut buffer = vec![0u8; needed as usize];
                // SAFETY: buffer is writable for needed bytes.
                if unsafe {
                    GetTokenInformation(
                        token,
                        TokenUser,
                        buffer.as_mut_ptr() as *mut core::ffi::c_void,
                        needed,
                        &mut needed,
                    )
                } != 0
                {
                    let token_user =
                        unsafe { std::ptr::read_unaligned(buffer.as_ptr() as *const TOKEN_USER) };
                    let mut sid_string: windows_sys::core::PWSTR = std::ptr::null_mut();
                    // SAFETY: token_user.User.Sid is a valid SID.
                    if unsafe {
                        windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW(
                            token_user.User.Sid,
                            &mut sid_string,
                        )
                    } != 0
                    {
                        let mut length = 0usize;
                        // SAFETY: sid_string is NUL-terminated UTF-16 from LocalAlloc.
                        let value = unsafe {
                            while *sid_string.add(length) != 0 {
                                length += 1;
                            }
                            let value = String::from_utf16_lossy(std::slice::from_raw_parts(
                                sid_string, length,
                            ));
                            windows_sys::Win32::Foundation::LocalFree(
                                sid_string as *mut core::ffi::c_void,
                            );
                            value
                        };
                        Some(value)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            (session_id, user_sid)
        };
        // SAFETY: token was opened above and closed once.
        unsafe {
            CloseHandle(token);
        }
        result
    } else {
        (None, None)
    };
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: handle is open and FILETIME pointers are valid out parameters.
    let times_ok =
        unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
    let start_time = if times_ok != 0 {
        Some(((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64)
    } else {
        None
    };
    Some((
        handle,
        ProcessProbe {
            image_path,
            session_id,
            user_sid,
            start_time,
        },
    ))
}

fn is_in_job(
    process: windows_sys::Win32::Foundation::HANDLE,
    job: windows_sys::Win32::Foundation::HANDLE,
) -> bool {
    use windows_sys::Win32::System::JobObjects::IsProcessInJob;
    let mut result = 0;
    // SAFETY: both handles are open and result is a valid out pointer.
    unsafe { IsProcessInJob(process, job, &mut result) != 0 && result != 0 }
}

fn terminate_process_tree(pid: u32, process: windows_sys::Win32::Foundation::HANDLE) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess};
    // The probe handle is query-only; open a termination/synchronization handle for the root.
    let owned_root = unsafe { OpenProcess(0x0010_1001, 0, pid) };
    let root = if owned_root.is_null() {
        process
    } else {
        owned_root
    };
    let snapshot = snapshot_processes();
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for (child, parent, _) in &snapshot {
        children.entry(*parent).or_default().push(*child);
    }
    let mut descendants = Vec::new();
    let mut stack = vec![pid];
    while let Some(current) = stack.pop() {
        if let Some(list) = children.get(&current) {
            for child in list {
                descendants.push(*child);
                stack.push(*child);
            }
        }
    }
    for child in descendants {
        // SAFETY: open child for termination with broad rights; close immediately after.
        let child_handle =
            unsafe { windows_sys::Win32::System::Threading::OpenProcess(0x0001, 0, child) };
        if !child_handle.is_null() {
            // SAFETY: child_handle is open; termination is best-effort.
            unsafe {
                TerminateProcess(child_handle, 1);
                CloseHandle(child_handle);
            }
        }
    }
    crate::launcher::request_graceful_close(pid);
    let deadline = Instant::now() + Duration::from_millis(MONITOR_GRACEFUL_TIMEOUT_MS);
    while Instant::now() < deadline {
        // SAFETY: root handle is open; zero wait polls exit status.
        let status = unsafe { windows_sys::Win32::System::Threading::WaitForSingleObject(root, 0) };
        if status == 0 {
            if !owned_root.is_null() {
                // SAFETY: owned_root was opened above.
                unsafe { CloseHandle(owned_root) };
            }
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
    // SAFETY: root handle is open; force termination after the grace period.
    unsafe {
        TerminateProcess(root, 1);
    }
    if !owned_root.is_null() {
        // SAFETY: owned_root was opened above.
        unsafe { CloseHandle(owned_root) };
    }
}

/// Verifies the Authenticode signature of one executable with WinVerifyTrust.
pub fn verify_file_signature(path: &str) -> bool {
    use windows_sys::Win32::Security::WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
        WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
        WinVerifyTrust,
    };
    if path.trim().is_empty() {
        return false;
    }
    let wide_path = crate::wide(path);
    let mut file_info: WINTRUST_FILE_INFO = unsafe { std::mem::zeroed() };
    file_info.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
    file_info.pcwszFilePath = wide_path.as_ptr();
    let mut data: WINTRUST_DATA = unsafe { std::mem::zeroed() };
    data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous.pFile = &mut file_info;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: all structures are initialized and live for the call.
    let status = unsafe {
        WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut core::ffi::c_void,
        )
    };
    // Release the verification state regardless of result.
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: closes the WVT state handle opened by the verify call.
    unsafe {
        WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut core::ffi::c_void,
        );
    }
    status == 0
}

fn trusted_binary_paths() -> Vec<String> {
    let Ok(executable) = std::env::current_exe() else {
        return Vec::new();
    };
    let Some(directory) = executable.parent() else {
        return Vec::new();
    };
    ["husk.exe", "huskd.exe", "husk-session.exe"]
        .iter()
        .map(|name| directory.join(name).to_string_lossy().into_owned())
        .collect()
}

fn build_context(core: &ServiceCore) -> Option<MonitorDecisionContext> {
    let system_components = system_components_for_version(&core.config.system_components_version)
        .unwrap_or_else(default_system_components);
    let mut active_instances = Vec::new();
    let mut job_roots = Vec::new();
    for (profile_id, launched) in &core.processes {
        let Some(profile) = core.config.find_profile(profile_id) else {
            continue;
        };
        let root_start_time = probe_process(launched.pid)
            .and_then(|(handle, probe)| {
                // SAFETY: probe handle was opened by probe_process.
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(handle);
                }
                probe.start_time
            })
            .unwrap_or(0);
        active_instances.push(ActiveInstanceRules {
            profile_id: profile_id.clone(),
            process_names: profile.process_names.clone(),
            helper_rules: profile.helper_rules.clone(),
            root_pid: launched.pid,
            root_start_time,
        });
        job_roots.push((profile_id.clone(), launched.job.raw()));
    }
    for (pid, profile_id) in &core.pending_launches {
        let Some(profile) = core.config.find_profile(profile_id) else {
            continue;
        };
        let root_start_time = probe_process(*pid)
            .and_then(|(handle, probe)| {
                // SAFETY: probe handle was opened by probe_process.
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(handle);
                }
                probe.start_time
            })
            .unwrap_or(0);
        active_instances.push(ActiveInstanceRules {
            profile_id: profile_id.clone(),
            process_names: profile.process_names.clone(),
            helper_rules: profile.helper_rules.clone(),
            root_pid: *pid,
            root_start_time,
        });
    }
    let configured_profiles = core
        .config
        .profiles
        .iter()
        .map(|profile| RegisteredApp {
            profile_id: profile.id.clone(),
            executable: profile.executable.clone(),
            process_names: profile.process_names.clone(),
        })
        .collect();
    let context = MonitorDecisionContext {
        trusted_paths: trusted_binary_paths(),
        system_components,
        active_instances,
        configured_profiles,
        removed_profiles: core.config.removed_profiles.clone(),
    };
    // Job root handles are needed during evaluation; stash them in a thread-local side channel
    // via the returned tuple below instead of leaking into the pure context.
    let _ = job_roots;
    Some(context)
}

struct MonitorThreadState {
    seen: HashSet<u32>,
    parent_profile: HashMap<u32, String>,
}

/// Starts the background best-effort process monitor.
///
/// shortcut: process starts are observed by polling Toolhelp snapshots every 500 ms instead
/// of subscribing to WMI Win32_ProcessStartTrace; upgrade to the WMI event subscription if
/// detection latency becomes a requirement.
pub fn start_process_monitor(core: Arc<Mutex<ServiceCore>>) {
    thread::spawn(move || {
        let mut state = MonitorThreadState {
            seen: HashSet::new(),
            parent_profile: HashMap::new(),
        };
        // Baseline existing processes so service start does not terminate unrelated apps.
        for (pid, _, _) in snapshot_processes() {
            state.seen.insert(pid);
        }
        loop {
            thread::sleep(Duration::from_millis(MONITOR_POLL_INTERVAL_MS));
            // Reap sandbox instances whose process tree has exited.
            if let Ok(mut guard) = core.lock() {
                let exited: Vec<String> = guard
                    .processes
                    .iter()
                    .filter(|(_, launched)| !launched.tree_running())
                    .map(|(profile_id, _)| profile_id.clone())
                    .collect();
                for profile_id in exited {
                    let Some(process) = guard.processes.remove(&profile_id) else {
                        continue;
                    };
                    let mut exit_code: u32 = 0;
                    // SAFETY: process handle is open.
                    unsafe {
                        windows_sys::Win32::System::Threading::GetExitCodeProcess(
                            process.process.raw(),
                            &mut exit_code,
                        );
                    }
                    crate::debug_log(&format!(
                        "monitor: reaping stopped tree profile={} pid={} exit_code={exit_code}",
                        profile_id, process.pid
                    ));
                    let instance_cleanup = if let Some(pos) = guard
                        .instances
                        .iter()
                        .position(|instance| instance.record.profile_id == profile_id)
                    {
                        let mut instance = guard.instances.remove(pos);
                        instance.record.state = crate::model::InstanceState::Stopped;
                        instance.record.terminal_status = Some("exited".into());
                        let _ = guard.append_history(&instance);
                        Some((
                            instance.record.session_id,
                            instance.record.desktop_name.clone(),
                            instance.record.launch_mode == crate::model::LaunchMode::Isolated,
                            instance.record.profile_id.clone(),
                            instance.record.pid,
                        ))
                    } else {
                        None
                    };
                    if let Some((session_id, desktop_name, isolated, profile_id, pid)) =
                        instance_cleanup
                    {
                        if isolated {
                            let _ = guard.send_session_command(
                                session_id,
                                "stop_registry_broker",
                                json!({"profile_id": profile_id}),
                            );
                            let _ =
                                guard.send_session_command(session_id, "switch_default", json!({}));
                            let _ = guard.send_session_command(
                                session_id,
                                "destroy_desktop",
                                json!({"name": desktop_name}),
                            );
                        }
                        guard.applock.remove(&profile_id);
                        let _ = guard.save_instances();
                        let audit = AuditEvent::new(AuditEventKind::Terminate, "system", "exited")
                            .profile(&profile_id)
                            .session(session_id)
                            .pid(pid)
                            .detail("sandbox process tree exited");
                        let _ = guard.record_audit(audit);
                        guard.broadcast_event(
                            crate::ipc::EVENT_INSTANCE_CHANGED,
                            json!({"profile_id": profile_id, "state": "stopped", "terminal_status": "exited"}),
                        );
                    }
                    // Keep the dedicated profile loaded until the broker and desktop are stopped.
                    drop(process);
                }
            }
            let snapshot = snapshot_processes();
            let current_pids: HashSet<u32> = snapshot.iter().map(|(pid, _, _)| *pid).collect();
            state.seen.retain(|pid| current_pids.contains(pid));
            state
                .parent_profile
                .retain(|pid, _| current_pids.contains(pid));
            for (pid, parent_pid, exe_name) in &snapshot {
                if *pid == 0 || *pid == 4 || state.seen.contains(pid) {
                    continue;
                }
                state.seen.insert(*pid);
                let (owner_sid, allowed_identity_sids) = match core.lock() {
                    Ok(guard) => (
                        guard.owner_sid.clone(),
                        guard
                            .instances
                            .iter()
                            .filter_map(|instance| instance.record.identity_sid.clone())
                            .collect::<Vec<_>>(),
                    ),
                    Err(_) => continue,
                };
                let probed = probe_process(*pid);
                let mut event = ProcessEvent {
                    pid: *pid,
                    parent_pid: *parent_pid,
                    image_path: None,
                    session_id: None,
                    start_time: None,
                    signature_verified: false,
                    query_failed: true,
                    job_profile_id: None,
                    parent_job_profile_id: state.parent_profile.get(parent_pid).cloned(),
                };
                let _ = exe_name;
                let mut process_handle = None;
                if let Some((handle, probe)) = probed {
                    event.image_path = probe.image_path.clone();
                    event.session_id = probe.session_id;
                    event.start_time = probe.start_time;
                    let in_owner_session =
                        probe.user_sid.as_deref().is_some_and(|sid| {
                            sid == owner_sid
                                || allowed_identity_sids
                                    .iter()
                                    .any(|allowed| allowed.eq_ignore_ascii_case(sid))
                        }) && probe.session_id.is_some_and(|session| session != 0);
                    if !in_owner_session {
                        // SAFETY: handle was opened by probe_process.
                        unsafe {
                            windows_sys::Win32::Foundation::CloseHandle(handle);
                        }
                        continue;
                    }
                    event.query_failed = probe.image_path.is_none()
                        || probe.session_id.is_none()
                        || probe.start_time.is_none();
                    process_handle = Some(handle);
                } else {
                    // Could not open the process at all; record unverified without killing.
                    event.query_failed = true;
                }
                let decision = {
                    let Ok(guard) = core.lock() else {
                        if let Some(handle) = process_handle {
                            // SAFETY: handle was opened by probe_process.
                            unsafe {
                                windows_sys::Win32::Foundation::CloseHandle(handle);
                            }
                        }
                        continue;
                    };
                    let context = match build_context(&guard) {
                        Some(context) => context,
                        None => {
                            if let Some(handle) = process_handle {
                                // SAFETY: handle was opened by probe_process.
                                unsafe {
                                    windows_sys::Win32::Foundation::CloseHandle(handle);
                                }
                            }
                            continue;
                        }
                    };
                    if let Some(handle) = process_handle {
                        for (profile_id, launched) in &guard.processes {
                            if is_in_job(handle, launched.job.raw()) {
                                event.job_profile_id = Some(profile_id.clone());
                                break;
                            }
                        }
                    }
                    if let Some(image) = &event.image_path
                        && context
                            .trusted_paths
                            .iter()
                            .any(|trusted| trusted.eq_ignore_ascii_case(image))
                    {
                        event.signature_verified = verify_file_signature(image);
                    }
                    let decision = evaluate_process(&event, &context);
                    match &decision {
                        MonitorDecision::AuthorizedActiveLaunch { profile_id }
                        | MonitorDecision::AuthorizedHelper { profile_id } => {
                            state.parent_profile.insert(*pid, profile_id.clone());
                        }
                        MonitorDecision::AuthorizedTrustedBinary
                        | MonitorDecision::AuthorizedSystemComponent => {
                            state.parent_profile.insert(*pid, String::new());
                        }
                        _ => {}
                    }
                    (decision, context)
                };
                let (decision, _context) = decision;
                match decision {
                    MonitorDecision::Unauthorized { profile_id, reason } => {
                        crate::debug_log(&format!(
                            "monitor: unauthorized termination pid={} image={:?} parent={} job_profile={:?} reason={}",
                            pid, event.image_path, event.parent_pid, event.job_profile_id, reason
                        ));
                        if let Some(handle) = process_handle {
                            terminate_process_tree(*pid, handle);
                            // SAFETY: handle was opened by probe_process.
                            unsafe {
                                windows_sys::Win32::Foundation::CloseHandle(handle);
                            }
                        }
                        if let Ok(mut guard) = core.lock() {
                            let audit_event = AuditEvent::new(
                                AuditEventKind::UnauthorizedTermination,
                                "system",
                                "terminated",
                            )
                            .pid(*pid)
                            .session(event.session_id.unwrap_or(0))
                            .detail(format!("unauthorized process terminated: {reason}"));
                            let audit_event = if let Some(profile_id) = &profile_id {
                                audit_event.profile(profile_id)
                            } else {
                                audit_event
                            };
                            let _ = guard.record_audit(audit_event);
                            let payload = json!({
                                "profile_id": profile_id,
                                "process_image": event.image_path,
                                "pid": *pid,
                                "timestamp": crate::audit::rfc3339_utc(std::time::SystemTime::now()),
                            });
                            guard.broadcast_event(EVENT_UNAUTHORIZED_TERMINATION, payload);
                        }
                    }
                    MonitorDecision::Unverified { reason } => {
                        if let Some(handle) = process_handle {
                            // SAFETY: handle was opened by probe_process.
                            unsafe {
                                windows_sys::Win32::Foundation::CloseHandle(handle);
                            }
                        }
                        if let Ok(guard) = core.lock() {
                            let audit =
                                AuditEvent::new(AuditEventKind::Unverified, "system", "unverified")
                                    .pid(*pid)
                                    .detail(reason);
                            let _ = guard.record_audit(audit);
                        }
                    }
                    _ => {
                        if let Some(handle) = process_handle {
                            // SAFETY: handle was opened by probe_process.
                            unsafe {
                                windows_sys::Win32::Foundation::CloseHandle(handle);
                            }
                        }
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trusted_context() -> MonitorDecisionContext {
        MonitorDecisionContext {
            trusted_paths: vec![
                r"C:\Program Files\Husk\husk.exe".into(),
                r"C:\Program Files\Husk\huskd.exe".into(),
                r"C:\Program Files\Husk\husk-session.exe".into(),
            ],
            system_components: default_system_components(),
            active_instances: vec![ActiveInstanceRules {
                profile_id: "profile-a".into(),
                process_names: vec!["app.exe".into()],
                helper_rules: vec![HelperRule {
                    name: "helper-a.exe".into(),
                    path: None,
                }],
                root_pid: 5000,
                root_start_time: 1111,
            }],
            configured_profiles: vec![
                RegisteredApp {
                    profile_id: "profile-a".into(),
                    executable: r"C:\Apps\App\app.exe".into(),
                    process_names: vec!["app.exe".into()],
                },
                RegisteredApp {
                    profile_id: "profile-b".into(),
                    executable: r"C:\Apps\Other\other.exe".into(),
                    process_names: vec!["other.exe".into()],
                },
            ],
            removed_profiles: vec![RemovedProfile {
                profile_id: "profile-removed".into(),
                executable: r"C:\Apps\Old\old.exe".into(),
                process_names: vec!["old.exe".into()],
            }],
        }
    }

    fn event(image_path: &str) -> ProcessEvent {
        ProcessEvent {
            pid: 6000,
            parent_pid: 100,
            image_path: Some(image_path.into()),
            session_id: Some(1),
            start_time: Some(2222),
            signature_verified: false,
            query_failed: false,
            job_profile_id: None,
            parent_job_profile_id: None,
        }
    }

    #[test]
    fn trusted_binary_requires_exact_path_and_signature() {
        let context = trusted_context();
        let mut trusted = event(r"C:\Program Files\Husk\huskd.exe");
        // Exact installed path without a verified signature is not trusted.
        assert!(matches!(
            evaluate_process(&trusted, &context),
            MonitorDecision::Unverified { .. }
        ));
        trusted.signature_verified = true;
        assert_eq!(
            evaluate_process(&trusted, &context),
            MonitorDecision::AuthorizedTrustedBinary
        );
        // A same-named binary outside the installed path is never trusted.
        let mut spoofed = event(r"C:\Temp\huskd.exe");
        spoofed.signature_verified = true;
        assert_eq!(
            evaluate_process(&spoofed, &context),
            MonitorDecision::Ignored
        );
    }

    #[test]
    fn active_job_and_root_pid_are_authorized() {
        let context = trusted_context();
        let mut job_event = event(r"C:\Windows\System32\cmd.exe");
        job_event.job_profile_id = Some("profile-a".into());
        assert_eq!(
            evaluate_process(&job_event, &context),
            MonitorDecision::AuthorizedActiveLaunch {
                profile_id: "profile-a".into()
            }
        );

        let mut parent_event = event(r"C:\Windows\System32\cmd.exe");
        parent_event.parent_job_profile_id = Some("profile-a".into());
        assert_eq!(
            evaluate_process(&parent_event, &context),
            MonitorDecision::AuthorizedActiveLaunch {
                profile_id: "profile-a".into()
            }
        );

        let mut root_event = event(r"C:\Apps\App\app.exe");
        root_event.pid = 5000;
        root_event.start_time = Some(1111);
        assert_eq!(
            evaluate_process(&root_event, &context),
            MonitorDecision::AuthorizedActiveLaunch {
                profile_id: "profile-a".into()
            }
        );
        // Wrong start time does not match the root record.
        root_event.start_time = Some(9999);
        assert!(matches!(
            evaluate_process(&root_event, &context),
            MonitorDecision::Unauthorized { .. }
        ));
        // Stale job profile ids are not accepted.
        let mut stale = event(r"C:\Apps\App\app.exe");
        stale.job_profile_id = Some("profile-missing".into());
        assert!(matches!(
            evaluate_process(&stale, &context),
            MonitorDecision::Unauthorized { .. }
        ));
    }

    #[test]
    fn active_helper_profiles_are_isolated_from_other_profiles() {
        let context = trusted_context();
        let helper = event(r"C:\Apps\App\helper-a.exe");
        assert_eq!(
            evaluate_process(&helper, &context),
            MonitorDecision::AuthorizedHelper {
                profile_id: "profile-a".into()
            }
        );

        // Helper with an explicit path rule must match the full path.
        let mut path_context = trusted_context();
        path_context.active_instances[0].helper_rules = vec![HelperRule {
            name: "helper-a.exe".into(),
            path: Some(r"C:\Apps\App\helper-a.exe".into()),
        }];
        assert!(matches!(
            evaluate_process(&helper, &path_context),
            MonitorDecision::AuthorizedHelper { .. }
        ));
        assert_eq!(
            evaluate_process(&event(r"C:\Other\helper-a.exe"), &path_context),
            MonitorDecision::Ignored
        );

        // A helper name never authorizes a different process name.
        assert_eq!(
            evaluate_process(&event(r"C:\Apps\App\helper-b.exe"), &context),
            MonitorDecision::Ignored
        );

        // Another profile's helper is only authorized while that profile is active.
        let mut second_context = trusted_context();
        second_context.active_instances[0].helper_rules = vec![HelperRule {
            name: "helper-of-b.exe".into(),
            path: None,
        }];
        assert_eq!(
            evaluate_process(&event(r"C:\Apps\B\helper-b.exe"), &second_context),
            MonitorDecision::Ignored
        );
        second_context.active_instances.push(ActiveInstanceRules {
            profile_id: "profile-b".into(),
            process_names: vec!["other.exe".into()],
            helper_rules: vec![HelperRule {
                name: "helper-b.exe".into(),
                path: None,
            }],
            root_pid: 7000,
            root_start_time: 3333,
        });
        assert_eq!(
            evaluate_process(&event(r"C:\Apps\B\helper-b.exe"), &second_context),
            MonitorDecision::AuthorizedHelper {
                profile_id: "profile-b".into()
            }
        );
        // helper-a is no longer allowed once profile-a's helper rule is replaced.
        assert_eq!(
            evaluate_process(&helper, &second_context),
            MonitorDecision::Ignored
        );
    }

    #[test]
    fn registered_app_outside_launch_and_removed_profile_are_unauthorized() {
        let context = trusted_context();
        let decision = evaluate_process(&event(r"C:\Apps\Other\other.exe"), &context);
        match decision {
            MonitorDecision::Unauthorized { profile_id, reason } => {
                assert_eq!(profile_id.as_deref(), Some("profile-b"));
                assert!(reason.contains("active launch"));
            }
            other => panic!("expected unauthorized, got {other:?}"),
        }
        let decision = evaluate_process(&event(r"C:\Apps\Old\old.exe"), &context);
        match decision {
            MonitorDecision::Unauthorized { profile_id, reason } => {
                assert_eq!(profile_id.as_deref(), Some("profile-removed"));
                assert!(reason.contains("removed profile"));
            }
            other => panic!("expected unauthorized, got {other:?}"),
        }
        assert_eq!(
            evaluate_process(&event(r"C:\Temp\random.exe"), &context),
            MonitorDecision::Ignored
        );
    }

    #[test]
    fn system_component_allowlist_blocks_interpreters_and_tools() {
        let context = trusted_context();
        assert_eq!(
            evaluate_process(&event(r"C:\Windows\explorer.exe"), &context),
            MonitorDecision::AuthorizedSystemComponent
        );
        assert_eq!(
            evaluate_process(
                &event(
                    r"C:\Windows\SystemApps\ShellExperienceHost_cw5n1h2txyewy\ShellExperienceHost.exe"
                ),
                &context
            ),
            MonitorDecision::AuthorizedSystemComponent
        );
        // Exact paths only: a same-named binary elsewhere is not a system component.
        assert_eq!(
            evaluate_process(&event(r"C:\Temp\explorer.exe"), &context),
            MonitorDecision::Ignored
        );
        for tool in [
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\powershell.exe",
            r"C:\Windows\System32\pwsh.exe",
            r"C:\Windows\System32\wscript.exe",
            r"C:\Windows\System32\cscript.exe",
            r"C:\Windows\System32\mshta.exe",
            r"C:\Windows\regedit.exe",
            r"C:\Windows\System32\mmc.exe",
        ] {
            assert_eq!(
                evaluate_process(&event(tool), &context),
                MonitorDecision::Ignored,
                "unregistered tool: {tool}"
            );
        }
        // An interpreter listed in a corrupt allowlist is still not trusted outside a launch.
        let mut hostile = trusted_context();
        hostile
            .system_components
            .paths
            .push(r"C:\Windows\System32\cmd.exe".into());
        assert_eq!(
            evaluate_process(&event(r"C:\Windows\System32\cmd.exe"), &hostile),
            MonitorDecision::Ignored
        );
        // A registered profile using an interpreter is unauthorized outside a launch.
        let mut registered_tool = trusted_context();
        registered_tool.configured_profiles.push(RegisteredApp {
            profile_id: "profile-cmd".into(),
            executable: r"C:\Windows\System32\cmd.exe".into(),
            process_names: vec!["cmd.exe".into()],
        });
        registered_tool.active_instances.push(ActiveInstanceRules {
            profile_id: "profile-cmd".into(),
            process_names: vec!["cmd.exe".into()],
            helper_rules: Vec::new(),
            root_pid: 8000,
            root_start_time: 4444,
        });
        match evaluate_process(&event(r"C:\Windows\System32\cmd.exe"), &registered_tool) {
            MonitorDecision::Unauthorized { profile_id, reason } => {
                assert_eq!(profile_id.as_deref(), Some("profile-cmd"));
                assert!(reason.contains("interpreter") || reason.contains("administrative"));
            }
            other => panic!("expected registered interpreter blocked, got {other:?}"),
        }
        // Inside an active launch the same interpreter is authorized via the job.
        let mut launched = event(r"C:\Windows\System32\cmd.exe");
        launched.job_profile_id = Some("profile-cmd".into());
        assert!(matches!(
            evaluate_process(&launched, &registered_tool),
            MonitorDecision::AuthorizedActiveLaunch { .. }
        ));
    }

    #[test]
    fn failed_query_is_unverified_and_never_terminated() {
        let context = trusted_context();
        let mut failed = event(r"C:\Temp\unknown.exe");
        failed.query_failed = true;
        match evaluate_process(&failed, &context) {
            MonitorDecision::Unverified { reason } => assert!(reason.contains("could not be read")),
            other => panic!("expected unverified, got {other:?}"),
        }
        let mut missing_path = event("");
        missing_path.image_path = None;
        assert!(matches!(
            evaluate_process(&missing_path, &context),
            MonitorDecision::Unverified { .. }
        ));
        let mut missing_session = event(r"C:\Temp\unknown.exe");
        missing_session.session_id = None;
        assert!(matches!(
            evaluate_process(&missing_session, &context),
            MonitorDecision::Unverified { .. }
        ));
    }

    #[test]
    fn graceful_then_forced_termination_decisions() {
        assert_eq!(termination_step(0, false, 0), MonitorTerminationStep::Done);
        assert_eq!(
            termination_step(2, false, 0),
            MonitorTerminationStep::CloseWindows
        );
        assert_eq!(termination_step(2, true, 0), MonitorTerminationStep::Wait);
        assert_eq!(
            termination_step(2, true, MONITOR_GRACEFUL_TIMEOUT_MS - 1),
            MonitorTerminationStep::Wait
        );
        assert_eq!(
            termination_step(2, true, MONITOR_GRACEFUL_TIMEOUT_MS),
            MonitorTerminationStep::ForceTerminateTree
        );
    }
}
