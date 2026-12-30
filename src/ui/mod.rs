pub mod main_window;

use std::io::Write;

use serde_json::Value;

use crate::config::Store;
use crate::ipc::{self, ErrorBody, Request, Response};
use crate::model::{
    AppLockConfig, EndpointRule, HelperRule, IdentityMode, LaunchMode, NetworkPolicy, Profile,
};

pub const LOADING_APPLICATIONS: &str = "Loading applications…";
pub const NO_APPLICATIONS: &str = "No applications configured.";
pub const NOT_ISOLATED: &str = "Not isolated";
pub const ISOLATED: &str = "Isolated";
pub const LAUNCHER_ONLY: &str = "Launcher-only";
pub const DEDICATED_USER: &str = "Dedicated user";
pub const SHARED_IDENTITY: &str = "Shared identity";
pub const SHARED_IDENTITY_WARNING: &str =
    "Shared identity — isolation is weaker than a dedicated sandbox user.";
pub const LAUNCHER_ONLY_WARNING: &str = "This application runs without isolation. It can modify files, the registry, and the network like a normal application.";
pub const BEST_EFFORT_DISCLAIMER: &str = "Unauthorized-launch detection is best-effort and happens after launch; it cannot prevent initial file, network, or child-process actions.";
pub const LOCKED: &str = "Locked";
pub const UNLOCKED: &str = "Unlocked";
pub const LOCK: &str = "Lock";
pub const UNLOCK: &str = "Unlock";
pub const TERMINATE_SANDBOX: &str = "Terminate sandbox";
pub const UNLOCK_FAILED: &str = "Unlock failed";
pub const APPLOCK: &str = "AppLock";
pub const IDLE_TIMEOUT_MINUTES: &str = "Idle timeout (minutes)";
pub const ALLOW: &str = "Allow";
pub const BLOCK: &str = "Block";
pub const RESTRICT: &str = "Restrict";
pub const PERMITTED_DIRECTORIES: &str = "Permitted files and directories";
pub const RESET_SANDBOX_DATA: &str = "Reset sandbox data";
pub const DELETE_SANDBOX_DATA: &str = "Delete sandbox data";
pub const DELETE_WINDOWS_USER: &str = "Delete Windows user and profile";
pub const CHANGE_IDENTITY_MODE: &str = "Change identity mode";
pub const ADD_APPLICATION: &str = "Add application";

pub fn rate_limit_message(seconds: u64) -> String {
    format!("Too many attempts. Try again in {seconds} seconds.")
}

pub fn state_label(state: crate::model::InstanceState) -> &'static str {
    state.label()
}

pub fn mode_label(mode: LaunchMode) -> &'static str {
    mode.label()
}

pub fn mode_badge(mode: LaunchMode) -> &'static str {
    match mode {
        LaunchMode::Isolated => ISOLATED,
        LaunchMode::LauncherOnly => NOT_ISOLATED,
    }
}

pub fn identity_label(mode: IdentityMode) -> &'static str {
    mode.label()
}

pub fn profile_mode_badge(profile: &Profile) -> &'static str {
    match profile.launch_mode {
        LaunchMode::Isolated => ISOLATED,
        LaunchMode::LauncherOnly => NOT_ISOLATED,
    }
}

pub fn profile_identity_badge(profile: &Profile) -> Option<&'static str> {
    if profile.launch_mode == LaunchMode::Isolated {
        profile.identity_mode.map(identity_label)
    } else {
        None
    }
}

pub fn launcher_only_warning() -> &'static str {
    LAUNCHER_ONLY_WARNING
}

pub fn shared_identity_warning() -> &'static str {
    SHARED_IDENTITY_WARNING
}

pub fn network_policy_label(policy: NetworkPolicy) -> &'static str {
    policy.label()
}

/// Editable profile fields backing the Add/Edit dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileForm {
    pub id: Option<String>,
    pub sandbox_guid: Option<String>,
    pub dedicated_user_name: Option<String>,
    pub dedicated_user_sid: Option<String>,
    pub name: String,
    pub executable: String,
    pub app_id: String,
    pub process_names_text: String,
    pub helper_rules_text: String,
    pub launch_mode: Option<LaunchMode>,
    pub identity_mode: Option<IdentityMode>,
    pub network_policy: NetworkPolicy,
    pub network_endpoints_text: String,
    pub permitted_paths_text: String,
    pub runtime_dlls_text: String,
    pub applock_enabled: bool,
    pub idle_timeout_minutes: u32,
    pub cleanup_required: bool,
}

impl Default for ProfileForm {
    fn default() -> Self {
        Self::new()
    }
}

impl ProfileForm {
    pub fn new() -> Self {
        Self {
            id: None,
            sandbox_guid: None,
            dedicated_user_name: None,
            dedicated_user_sid: None,
            name: String::new(),
            executable: String::new(),
            app_id: String::new(),
            process_names_text: String::new(),
            helper_rules_text: String::new(),
            launch_mode: None,
            identity_mode: None,
            network_policy: NetworkPolicy::Allow,
            network_endpoints_text: String::new(),
            permitted_paths_text: String::new(),
            runtime_dlls_text: String::new(),
            applock_enabled: true,
            idle_timeout_minutes: 5,
            cleanup_required: false,
        }
    }

    pub fn from_profile(profile: &Profile) -> Self {
        Self {
            id: Some(profile.id.clone()),
            sandbox_guid: profile.sandbox_guid.clone(),
            dedicated_user_name: profile.dedicated_user_name.clone(),
            dedicated_user_sid: profile.dedicated_user_sid.clone(),
            name: profile.name.clone(),
            executable: profile.executable.clone(),
            app_id: profile.app_id.clone(),
            process_names_text: profile.process_names.join("\n"),
            helper_rules_text: profile
                .helper_rules
                .iter()
                .map(|rule| match &rule.path {
                    Some(path) => format!("{} = {}", rule.name, path),
                    None => rule.name.clone(),
                })
                .collect::<Vec<_>>()
                .join("\n"),
            launch_mode: Some(profile.launch_mode),
            identity_mode: profile.identity_mode,
            network_policy: profile.network_policy,
            network_endpoints_text: profile
                .network_endpoints
                .iter()
                .map(|rule| {
                    format!(
                        "{},{},{}",
                        match rule.protocol {
                            crate::model::TransportProtocol::Tcp => "tcp",
                            crate::model::TransportProtocol::Udp => "udp",
                        },
                        rule.remote,
                        rule.port
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"),
            permitted_paths_text: profile.permitted_paths.join("\n"),
            runtime_dlls_text: profile.runtime_dlls.join("\n"),
            applock_enabled: profile.applock.enabled,
            idle_timeout_minutes: (profile.applock.idle_timeout_ms / 60_000) as u32,
            cleanup_required: profile.cleanup_required,
        }
    }

    pub fn is_edit(&self) -> bool {
        self.id.is_some()
    }

    pub fn shows_identity_choice(&self) -> bool {
        self.launch_mode == Some(LaunchMode::Isolated)
    }

    pub fn process_names(&self) -> Vec<String> {
        self.process_names_text
            .split(['\n', ','])
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect()
    }

    pub fn helper_rules(&self) -> Vec<HelperRule> {
        self.helper_rules_text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| match line.split_once('=') {
                Some((name, path)) => HelperRule {
                    name: name.trim().to_owned(),
                    path: Some(path.trim().to_owned()),
                },
                None => HelperRule {
                    name: line.to_owned(),
                    path: None,
                },
            })
            .collect()
    }

    pub fn permitted_paths(&self) -> Vec<String> {
        self.permitted_paths_text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    }

    pub fn runtime_dlls(&self) -> Vec<String> {
        self.runtime_dlls_text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// Parses endpoint lines formatted as `protocol,address/port` (`tcp` or `udp`).
    pub fn network_endpoints(&self) -> Result<Vec<EndpointRule>, Vec<String>> {
        let mut rules = Vec::new();
        let mut errors = Vec::new();
        for (index, line) in self.network_endpoints_text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split(',').map(str::trim).collect();
            if parts.len() != 3 {
                errors.push(format!(
                    "Network endpoint line {} must be protocol,address,port.",
                    index + 1
                ));
                continue;
            }
            let protocol = match parts[0].to_ascii_lowercase().as_str() {
                "tcp" => crate::model::TransportProtocol::Tcp,
                "udp" => crate::model::TransportProtocol::Udp,
                _ => {
                    errors.push(format!(
                        "Network endpoint line {} protocol must be tcp or udp.",
                        index + 1
                    ));
                    continue;
                }
            };
            let Ok(port) = parts[2].parse::<u16>() else {
                errors.push(format!(
                    "Network endpoint line {} port must be 1-65535.",
                    index + 1
                ));
                continue;
            };
            let rule = EndpointRule {
                protocol,
                remote: parts[1].to_string(),
                port,
            };
            if let Err(message) = rule.validate() {
                errors.push(format!("Network endpoint line {}: {message}", index + 1));
                continue;
            }
            rules.push(rule);
        }
        if errors.is_empty() {
            Ok(rules)
        } else {
            Err(errors)
        }
    }

    /// Validation rules mirrored by the Save button state.
    pub fn validate(&self) -> Result<Profile, Vec<String>> {
        let mut errors = Vec::new();
        if self.name.trim().is_empty() {
            errors.push("Application name is required.".to_string());
        }
        if self.executable.trim().is_empty() {
            errors.push("Executable path is required.".to_string());
        }
        if self.app_id.trim().is_empty() {
            errors.push("Application identifier is required.".to_string());
        }
        if self.process_names().is_empty() {
            errors.push("At least one expected process name is required.".to_string());
        }
        let Some(launch_mode) = self.launch_mode else {
            errors.push("Select a launch mode.".to_string());
            return Err(errors);
        };
        let identity_mode = if launch_mode == LaunchMode::Isolated {
            if self.identity_mode.is_none() {
                errors.push("Select an identity mode for isolated profiles.".to_string());
            }
            self.identity_mode
        } else {
            None
        };
        if self.applock_enabled && self.idle_timeout_minutes == 0 {
            errors.push("Idle timeout must be at least 1 minute.".to_string());
        }
        let network_endpoints = match self.network_endpoints() {
            Ok(endpoints) => endpoints,
            Err(endpoint_errors) => {
                errors.extend(endpoint_errors);
                Vec::new()
            }
        };
        if !errors.is_empty() {
            return Err(errors);
        }
        let profile = Profile {
            id: self.id.clone().unwrap_or_else(|| "pending".into()),
            name: self.name.trim().to_string(),
            executable: self.executable.trim().to_string(),
            app_id: self.app_id.trim().to_string(),
            process_names: self.process_names(),
            helper_rules: self.helper_rules(),
            launch_mode,
            identity_mode,
            permitted_paths: self.permitted_paths(),
            runtime_dlls: self.runtime_dlls(),
            network_policy: self.network_policy,
            network_endpoints,
            applock: AppLockConfig {
                enabled: self.applock_enabled,
                idle_timeout_ms: u64::from(self.idle_timeout_minutes) * 60_000,
            },
            sandbox_guid: self.sandbox_guid.clone(),
            dedicated_user_name: self.dedicated_user_name.clone(),
            dedicated_user_sid: self.dedicated_user_sid.clone(),
            cleanup_required: self.cleanup_required,
        };
        match profile.validate() {
            Ok(()) => Ok(Profile {
                id: self.id.clone().unwrap_or_default(),
                ..profile
            }),
            Err(message) => Err(vec![message]),
        }
    }

    pub fn save_enabled(&self) -> bool {
        self.validate().is_ok()
    }

    /// Warnings shown persistently below the mode/identity selectors.
    pub fn warnings(&self) -> Vec<&'static str> {
        let mut warnings = Vec::new();
        match self.launch_mode {
            Some(LaunchMode::LauncherOnly) => warnings.push(LAUNCHER_ONLY_WARNING),
            Some(LaunchMode::Isolated)
                if self.identity_mode == Some(IdentityMode::ExistingUser) =>
            {
                warnings.push(SHARED_IDENTITY_WARNING);
            }
            Some(LaunchMode::Isolated) | None => {}
        }
        warnings
    }

    pub fn warning_text(&self) -> String {
        self.warnings().join("\n")
    }
}

/// Small framed-JSON client for the owner-only UI pipe.
pub struct UiClient {
    stream: crate::service::PipeStream,
    next_id: u64,
    pending_events: Vec<Value>,
}

impl UiClient {
    pub fn connect() -> Result<Self, String> {
        let stream = crate::service::connect_pipe(crate::service::UI_PIPE_NAME)
            .map_err(|error| format!("Cannot connect to the Husk service: {error}"))?;
        Ok(Self {
            stream,
            next_id: 1,
            pending_events: Vec::new(),
        })
    }

    pub fn request(&mut self, method: &str, params: Value) -> Result<Value, ErrorBody> {
        let id = self.next_id;
        self.next_id += 1;
        let request = Request::new(id, method, params);
        let frame = ipc::encode_frame(&request).map_err(|error| ErrorBody {
            code: ipc::ErrorCode::Internal,
            message: error.to_string(),
        })?;
        self.stream.write_all(&frame).map_err(|error| ErrorBody {
            code: ipc::ErrorCode::Internal,
            message: error.to_string(),
        })?;
        self.stream.flush().map_err(|error| ErrorBody {
            code: ipc::ErrorCode::Internal,
            message: error.to_string(),
        })?;
        loop {
            let frame = ipc::read_frame::<_, Value>(&mut self.stream)
                .map_err(|error| ErrorBody {
                    code: ipc::ErrorCode::Internal,
                    message: error.to_string(),
                })?
                .ok_or_else(|| ErrorBody {
                    code: ipc::ErrorCode::Internal,
                    message: "The Husk service closed the connection.".into(),
                })?;
            if frame.get("event").is_some() && frame.get("ok").is_none() {
                self.pending_events.push(frame);
                continue;
            }
            let response: Response = serde_json::from_value(frame).map_err(|error| ErrorBody {
                code: ipc::ErrorCode::Internal,
                message: error.to_string(),
            })?;
            if response.ok {
                return Ok(response.result.unwrap_or(Value::Null));
            }
            return Err(response.error.unwrap_or(ErrorBody {
                code: ipc::ErrorCode::Internal,
                message: "The Husk service returned an error without details.".into(),
            }));
        }
    }

    pub fn take_events(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.pending_events)
    }
}

pub fn error_message(error: &ErrorBody) -> String {
    match error.code {
        ipc::ErrorCode::RateLimited => error.message.clone(),
        _ => error.message.clone(),
    }
}

/// Entry point of the `husk` UI binary.
pub fn run_ui() -> Result<(), String> {
    main_window::run()
}

/// Elevated helper invoked by the launcher with `--uac-approve <nonce>`. It connects to the
/// service through the management pipe and records the one-time UAC approval for that nonce.
pub fn run_uac_approval(nonce: &str) -> Result<(), String> {
    let mut client = UiClient::connect()?;
    client
        .request("uac_approve", serde_json::json!({"nonce": nonce}))
        .map(|_| ())
        .map_err(|error| error.message)
}

/// Shows the Windows UAC prompt for the installed Husk UI and waits for the elevated helper to
/// record approval. Returns an error when UAC is cancelled or the helper fails.
#[cfg(windows)]
pub fn spawn_uac_approval(nonce: &str) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_CANCELLED, GetLastError, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let exe =
        std::env::current_exe().map_err(|error| format!("cannot locate husk.exe: {error}"))?;
    let Some(exe) = exe.to_str() else {
        return Err("husk.exe path is not valid Unicode".into());
    };
    let verb = crate::wide("runas");
    let file = crate::wide(exe);
    let directory_wide = exe.rsplit_once('\\').map(|(dir, _)| crate::wide(dir));
    let parameters = crate::wide(&format!("--uac-approve {nonce}"));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: parameters.as_ptr(),
        lpDirectory: directory_wide
            .as_ref()
            .map_or(std::ptr::null(), |value| value.as_ptr()),
        nShow: SW_HIDE,
        ..Default::default()
    };
    // SAFETY: info is initialized with valid NUL-terminated strings for the call duration.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        let error = unsafe { GetLastError() };
        if error == ERROR_CANCELLED {
            return Err("UAC approval was cancelled".into());
        }
        return Err(format!(
            "UAC elevation failed: {}",
            std::io::Error::from_raw_os_error(error as i32)
        ));
    }
    if info.hProcess.is_null() {
        return Err("UAC helper did not start".into());
    }
    // SAFETY: hProcess is a valid process handle returned by ShellExecuteExW.
    let wait = unsafe { WaitForSingleObject(info.hProcess, 15_000) };
    let mut exit_code = 1u32;
    if wait == WAIT_OBJECT_0 {
        // SAFETY: hProcess is valid and exit_code is a writable out pointer.
        unsafe {
            GetExitCodeProcess(info.hProcess, &mut exit_code);
        }
    }
    // SAFETY: hProcess is closed once after the wait/query.
    unsafe {
        CloseHandle(info.hProcess);
    }
    if wait != WAIT_OBJECT_0 {
        return Err("UAC helper did not finish".into());
    }
    if exit_code != 0 {
        return Err("UAC approval failed".into());
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn spawn_uac_approval(_nonce: &str) -> Result<(), String> {
    Err("UAC approval is only available on Windows".into())
}

pub fn default_store() -> Store {
    Store::open_default()
}

// ---------- Shared Win32 control helpers ----------

#[cfg(windows)]
pub(crate) mod win {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicIsize, Ordering};
    use std::sync::{Mutex, OnceLock};
    use std::time::{SystemTime, UNIX_EPOCH};

    use windows_sys::Win32::Foundation::{COLORREF, HMODULE, HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        BeginPaint, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, CreateFontW, CreateSolidBrush,
        DEFAULT_CHARSET, DEFAULT_GUI_FONT, DEFAULT_PITCH, EndPaint, EnumFontFamiliesExW,
        FF_DONTCARE, FW_NORMAL, FW_SEMIBOLD, FillRect, FrameRect, GetDC, GetStockObject,
        GetWindowDC, HDC, LOGFONTW, OPAQUE, OUT_DEFAULT_PRECIS, PAINTSTRUCT, RDW_FRAME,
        RDW_INVALIDATE, RDW_UPDATENOW, RedrawWindow, ReleaseDC, SetBkColor, SetBkMode,
        SetTextColor, TEXTMETRICW, TRANSPARENT,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleHandleW, GetProcAddress, LoadLibraryW,
    };
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
    use windows_sys::Win32::UI::Controls::EM_SETMARGINS;
    use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        EnableWindow, IsWindowEnabled, SetActiveWindow,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, EC_LEFTMARGIN,
        EC_RIGHTMARGIN, GW_CHILD, GW_HWNDNEXT, GW_OWNER, GWLP_USERDATA, GetClientRect,
        GetDlgCtrlID, GetDlgItem, GetMessageW, GetWindow, GetWindowLongPtrW, GetWindowRect,
        GetWindowTextLengthW, GetWindowTextW, IDC_ARROW, IsDialogMessageW, IsIconic, IsWindow,
        LoadCursorW, MSG, MoveWindow, RegisterClassExW, SW_RESTORE, SW_SHOW, SendMessageW,
        SetForegroundWindow, SetWindowLongPtrW, SetWindowTextW, ShowWindow, TranslateMessage,
        WM_CTLCOLORBTN, WM_CTLCOLORDLG, WM_CTLCOLOREDIT, WM_CTLCOLORLISTBOX, WM_CTLCOLORSCROLLBAR,
        WM_CTLCOLORSTATIC, WM_ERASEBKGND, WM_PAINT, WM_SETFONT, WNDCLASSEXW, WNDPROC,
    };

    pub const fn rgb(red: u8, green: u8, blue: u8) -> COLORREF {
        red as u32 | (green as u32) << 8 | (blue as u32) << 16
    }

    pub const THEME_BG: COLORREF = rgb(243, 244, 246);
    pub const THEME_SURFACE: COLORREF = rgb(255, 255, 255);
    pub const THEME_BORDER: COLORREF = rgb(209, 213, 219);
    pub const THEME_LINE: COLORREF = rgb(229, 231, 235);
    pub const THEME_TEXT: COLORREF = rgb(17, 24, 39);
    pub const THEME_HEADING: COLORREF = rgb(15, 23, 42);
    pub const THEME_LABEL: COLORREF = rgb(75, 85, 99);
    pub const THEME_MUTED: COLORREF = rgb(107, 114, 128);
    pub const THEME_ACCENT: COLORREF = rgb(37, 99, 235);
    pub const THEME_ACCENT_PRESSED: COLORREF = rgb(30, 64, 175);
    pub const THEME_ACCENT_SOFT: COLORREF = rgb(219, 234, 254);
    pub const THEME_DANGER: COLORREF = rgb(185, 28, 28);
    pub const THEME_DANGER_SOFT: COLORREF = rgb(254, 226, 226);
    pub const THEME_DANGER_BORDER: COLORREF = rgb(252, 165, 165);
    pub const THEME_WARNING: COLORREF = rgb(180, 83, 9);
    pub const THEME_SUCCESS: COLORREF = rgb(22, 101, 52);
    pub const THEME_SUCCESS_SOFT: COLORREF = rgb(240, 253, 244);
    pub const THEME_WARNING_SOFT: COLORREF = rgb(255, 251, 235);
    pub const THEME_DANGER_TINT: COLORREF = rgb(254, 242, 242);
    pub const THEME_DISABLED_TEXT: COLORREF = rgb(148, 163, 184);
    pub const THEME_DISABLED_BG: COLORREF = rgb(237, 239, 242);

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum IconKind {
        Play,
        Stop,
        Plus,
        Backup,
        Restore,
        Trash,
        More,
    }

    #[repr(C)]
    struct GdiplusStartupInput {
        version: u32,
        debug_event_callback: *mut core::ffi::c_void,
        suppress_background_thread: i32,
        suppress_external_codecs: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct PointF {
        x: f32,
        y: f32,
    }

    #[derive(Clone, Copy)]
    struct GdiplusApi {
        startup: unsafe extern "system" fn(
            *mut usize,
            *const GdiplusStartupInput,
            *mut core::ffi::c_void,
        ) -> i32,
        create_from_hdc: unsafe extern "system" fn(HDC, *mut *mut core::ffi::c_void) -> i32,
        delete_graphics: unsafe extern "system" fn(*mut core::ffi::c_void) -> i32,
        set_smoothing_mode: unsafe extern "system" fn(*mut core::ffi::c_void, i32) -> i32,
        create_pen: unsafe extern "system" fn(u32, f32, i32, *mut *mut core::ffi::c_void) -> i32,
        set_pen_start_cap: unsafe extern "system" fn(*mut core::ffi::c_void, i32) -> i32,
        set_pen_end_cap: unsafe extern "system" fn(*mut core::ffi::c_void, i32) -> i32,
        set_pen_line_join: unsafe extern "system" fn(*mut core::ffi::c_void, i32) -> i32,
        delete_pen: unsafe extern "system" fn(*mut core::ffi::c_void) -> i32,
        create_path: unsafe extern "system" fn(i32, *mut *mut core::ffi::c_void) -> i32,
        add_path_line2:
            unsafe extern "system" fn(*mut core::ffi::c_void, *const PointF, i32) -> i32,
        add_path_arc:
            unsafe extern "system" fn(*mut core::ffi::c_void, f32, f32, f32, f32, f32, f32) -> i32,
        close_path_figure: unsafe extern "system" fn(*mut core::ffi::c_void) -> i32,
        delete_path: unsafe extern "system" fn(*mut core::ffi::c_void) -> i32,
        draw_path: unsafe extern "system" fn(
            *mut core::ffi::c_void,
            *mut core::ffi::c_void,
            *mut core::ffi::c_void,
        ) -> i32,
        fill_path: unsafe extern "system" fn(
            *mut core::ffi::c_void,
            *mut core::ffi::c_void,
            *mut core::ffi::c_void,
        ) -> i32,
        create_solid_fill: unsafe extern "system" fn(u32, *mut *mut core::ffi::c_void) -> i32,
        fill_ellipse: unsafe extern "system" fn(
            *mut core::ffi::c_void,
            *mut core::ffi::c_void,
            f32,
            f32,
            f32,
            f32,
        ) -> i32,
        delete_brush: unsafe extern "system" fn(*mut core::ffi::c_void) -> i32,
    }

    static GDIPLUS_API: std::sync::LazyLock<Option<GdiplusApi>> =
        std::sync::LazyLock::new(load_gdiplus);

    fn load_gdiplus() -> Option<GdiplusApi> {
        // SAFETY: gdiplus.dll is an optional OS component loaded at runtime so no newer import is
        // linked into the executable; all resolved signatures match the GDI+ flat API.
        unsafe {
            let module: HMODULE = LoadLibraryW(crate::wide("gdiplus.dll").as_ptr());
            if module.is_null() {
                return None;
            }
            macro_rules! load {
                ($name:literal, $ty:ty) => {{
                    let procedure = GetProcAddress(module, windows_sys::s!($name))?;
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(procedure)
                }};
            }
            let api = GdiplusApi {
                startup: load!(
                    "GdiplusStartup",
                    unsafe extern "system" fn(
                        *mut usize,
                        *const GdiplusStartupInput,
                        *mut core::ffi::c_void,
                    ) -> i32
                ),
                create_from_hdc: load!(
                    "GdipCreateFromHDC",
                    unsafe extern "system" fn(HDC, *mut *mut core::ffi::c_void) -> i32
                ),
                delete_graphics: load!(
                    "GdipDeleteGraphics",
                    unsafe extern "system" fn(*mut core::ffi::c_void) -> i32
                ),
                set_smoothing_mode: load!(
                    "GdipSetSmoothingMode",
                    unsafe extern "system" fn(*mut core::ffi::c_void, i32) -> i32
                ),
                create_pen: load!(
                    "GdipCreatePen1",
                    unsafe extern "system" fn(u32, f32, i32, *mut *mut core::ffi::c_void) -> i32
                ),
                set_pen_start_cap: load!(
                    "GdipSetPenStartCap",
                    unsafe extern "system" fn(*mut core::ffi::c_void, i32) -> i32
                ),
                set_pen_end_cap: load!(
                    "GdipSetPenEndCap",
                    unsafe extern "system" fn(*mut core::ffi::c_void, i32) -> i32
                ),
                set_pen_line_join: load!(
                    "GdipSetPenLineJoin",
                    unsafe extern "system" fn(*mut core::ffi::c_void, i32) -> i32
                ),
                delete_pen: load!(
                    "GdipDeletePen",
                    unsafe extern "system" fn(*mut core::ffi::c_void) -> i32
                ),
                create_path: load!(
                    "GdipCreatePath",
                    unsafe extern "system" fn(i32, *mut *mut core::ffi::c_void) -> i32
                ),
                add_path_line2: load!(
                    "GdipAddPathLine2",
                    unsafe extern "system" fn(*mut core::ffi::c_void, *const PointF, i32) -> i32
                ),
                add_path_arc: load!(
                    "GdipAddPathArc",
                    unsafe extern "system" fn(
                        *mut core::ffi::c_void,
                        f32,
                        f32,
                        f32,
                        f32,
                        f32,
                        f32,
                    ) -> i32
                ),
                close_path_figure: load!(
                    "GdipClosePathFigure",
                    unsafe extern "system" fn(*mut core::ffi::c_void) -> i32
                ),
                delete_path: load!(
                    "GdipDeletePath",
                    unsafe extern "system" fn(*mut core::ffi::c_void) -> i32
                ),
                draw_path: load!(
                    "GdipDrawPath",
                    unsafe extern "system" fn(
                        *mut core::ffi::c_void,
                        *mut core::ffi::c_void,
                        *mut core::ffi::c_void,
                    ) -> i32
                ),
                fill_path: load!(
                    "GdipFillPath",
                    unsafe extern "system" fn(
                        *mut core::ffi::c_void,
                        *mut core::ffi::c_void,
                        *mut core::ffi::c_void,
                    ) -> i32
                ),
                create_solid_fill: load!(
                    "GdipCreateSolidFill",
                    unsafe extern "system" fn(u32, *mut *mut core::ffi::c_void) -> i32
                ),
                fill_ellipse: load!(
                    "GdipFillEllipse",
                    unsafe extern "system" fn(
                        *mut core::ffi::c_void,
                        *mut core::ffi::c_void,
                        f32,
                        f32,
                        f32,
                        f32,
                    ) -> i32
                ),
                delete_brush: load!(
                    "GdipDeleteBrush",
                    unsafe extern "system" fn(*mut core::ffi::c_void) -> i32
                ),
            };
            let input = GdiplusStartupInput {
                version: 1,
                debug_event_callback: std::ptr::null_mut(),
                suppress_background_thread: 0,
                suppress_external_codecs: 0,
            };
            let mut token = 0usize;
            if (api.startup)(&mut token, &input, std::ptr::null_mut()) != 0 {
                return None;
            }
            Some(api)
        }
    }

    fn gdiplus() -> Option<&'static GdiplusApi> {
        GDIPLUS_API.as_ref()
    }

    unsafe fn stroke_path(
        api: &GdiplusApi,
        graphics: *mut core::ffi::c_void,
        pen: *mut core::ffi::c_void,
        points: &[PointF],
    ) {
        let mut path = std::ptr::null_mut();
        // SAFETY: graphics and pen are live GDI+ objects; points lives for the call.
        unsafe {
            if (api.create_path)(0, &mut path) != 0 || path.is_null() {
                return;
            }
            let _ = (api.add_path_line2)(path, points.as_ptr(), points.len() as i32);
            let _ = (api.draw_path)(graphics, pen, path);
            (api.delete_path)(path);
        }
    }

    unsafe fn fill_polygon(
        api: &GdiplusApi,
        graphics: *mut core::ffi::c_void,
        brush: *mut core::ffi::c_void,
        points: &[PointF],
    ) {
        let mut path = std::ptr::null_mut();
        // SAFETY: graphics and brush are live GDI+ objects; points lives for the call.
        unsafe {
            if (api.create_path)(0, &mut path) != 0 || path.is_null() {
                return;
            }
            let _ = (api.add_path_line2)(path, points.as_ptr(), points.len() as i32);
            let _ = (api.close_path_figure)(path);
            let _ = (api.fill_path)(graphics, brush, path);
            (api.delete_path)(path);
        }
    }

    pub fn draw_icon(hdc: HDC, kind: IconKind, cx: i32, cy: i32, size: i32, color: COLORREF) {
        let Some(api) = gdiplus() else {
            return;
        };
        let size = size.max(8) as f32;
        let ox = cx as f32 - size / 2.0;
        let oy = cy as f32 - size / 2.0;
        let x = |value: f32| ox + value * size;
        let y = |value: f32| oy + value * size;
        let red = color & 0xFF;
        let green = (color >> 8) & 0xFF;
        let blue = (color >> 16) & 0xFF;
        let argb = 0xFF00_0000 | (red << 16) | (green << 8) | blue;
        let mut graphics = std::ptr::null_mut();
        // SAFETY: hdc is a live device context supplied by WM_DRAWITEM; all GDI+ objects are
        // created and deleted in this function.
        unsafe {
            if (api.create_from_hdc)(hdc, &mut graphics) != 0 || graphics.is_null() {
                return;
            }
            let _ = (api.set_smoothing_mode)(graphics, 4);
            let mut pen = std::ptr::null_mut();
            let stroke = (size * 0.095).max(1.0);
            let pen_ok = (api.create_pen)(argb, stroke, 2, &mut pen) == 0 && !pen.is_null();
            if pen_ok {
                let _ = (api.set_pen_start_cap)(pen, 2);
                let _ = (api.set_pen_end_cap)(pen, 2);
                let _ = (api.set_pen_line_join)(pen, 2);
            }
            let mut brush = std::ptr::null_mut();
            let brush_ok = (api.create_solid_fill)(argb, &mut brush) == 0 && !brush.is_null();
            match kind {
                IconKind::Play => {
                    if brush_ok {
                        let points = [
                            PointF {
                                x: x(0.34),
                                y: y(0.18),
                            },
                            PointF {
                                x: x(0.82),
                                y: y(0.50),
                            },
                            PointF {
                                x: x(0.34),
                                y: y(0.82),
                            },
                        ];
                        fill_polygon(api, graphics, brush, &points);
                    }
                }
                IconKind::Stop => {
                    if brush_ok {
                        let points = [
                            PointF {
                                x: x(0.28),
                                y: y(0.28),
                            },
                            PointF {
                                x: x(0.72),
                                y: y(0.28),
                            },
                            PointF {
                                x: x(0.72),
                                y: y(0.72),
                            },
                            PointF {
                                x: x(0.28),
                                y: y(0.72),
                            },
                        ];
                        fill_polygon(api, graphics, brush, &points);
                    }
                }
                IconKind::Plus => {
                    if pen_ok {
                        let vertical = [
                            PointF {
                                x: x(0.50),
                                y: y(0.20),
                            },
                            PointF {
                                x: x(0.50),
                                y: y(0.80),
                            },
                        ];
                        let horizontal = [
                            PointF {
                                x: x(0.20),
                                y: y(0.50),
                            },
                            PointF {
                                x: x(0.80),
                                y: y(0.50),
                            },
                        ];
                        stroke_path(api, graphics, pen, &vertical);
                        stroke_path(api, graphics, pen, &horizontal);
                    }
                }
                IconKind::Backup => {
                    if pen_ok {
                        let shaft = [
                            PointF {
                                x: x(0.50),
                                y: y(0.16),
                            },
                            PointF {
                                x: x(0.50),
                                y: y(0.58),
                            },
                        ];
                        let arrow = [
                            PointF {
                                x: x(0.34),
                                y: y(0.42),
                            },
                            PointF {
                                x: x(0.50),
                                y: y(0.58),
                            },
                            PointF {
                                x: x(0.66),
                                y: y(0.42),
                            },
                        ];
                        let tray = [
                            PointF {
                                x: x(0.20),
                                y: y(0.66),
                            },
                            PointF {
                                x: x(0.20),
                                y: y(0.82),
                            },
                            PointF {
                                x: x(0.80),
                                y: y(0.82),
                            },
                            PointF {
                                x: x(0.80),
                                y: y(0.66),
                            },
                        ];
                        stroke_path(api, graphics, pen, &shaft);
                        stroke_path(api, graphics, pen, &arrow);
                        stroke_path(api, graphics, pen, &tray);
                    }
                }
                IconKind::Restore => {
                    if pen_ok {
                        let mut path = std::ptr::null_mut();
                        if (api.create_path)(0, &mut path) == 0 && !path.is_null() {
                            let _ = (api.add_path_arc)(
                                path,
                                x(0.20),
                                y(0.20),
                                size * 0.60,
                                size * 0.60,
                                35.0,
                                290.0,
                            );
                            let _ = (api.draw_path)(graphics, pen, path);
                            (api.delete_path)(path);
                        }
                        let arrow = [
                            PointF {
                                x: x(0.746),
                                y: y(0.328),
                            },
                            PointF {
                                x: x(0.592),
                                y: y(0.265),
                            },
                            PointF {
                                x: x(0.746),
                                y: y(0.328),
                            },
                            PointF {
                                x: x(0.740),
                                y: y(0.161),
                            },
                        ];
                        stroke_path(api, graphics, pen, &arrow);
                    }
                }
                IconKind::Trash => {
                    if pen_ok {
                        let lid = [
                            PointF {
                                x: x(0.22),
                                y: y(0.28),
                            },
                            PointF {
                                x: x(0.78),
                                y: y(0.28),
                            },
                        ];
                        let handle = [
                            PointF {
                                x: x(0.38),
                                y: y(0.28),
                            },
                            PointF {
                                x: x(0.42),
                                y: y(0.17),
                            },
                            PointF {
                                x: x(0.58),
                                y: y(0.17),
                            },
                            PointF {
                                x: x(0.62),
                                y: y(0.28),
                            },
                        ];
                        let body = [
                            PointF {
                                x: x(0.29),
                                y: y(0.28),
                            },
                            PointF {
                                x: x(0.33),
                                y: y(0.82),
                            },
                            PointF {
                                x: x(0.67),
                                y: y(0.82),
                            },
                            PointF {
                                x: x(0.71),
                                y: y(0.28),
                            },
                        ];
                        let left_rib = [
                            PointF {
                                x: x(0.43),
                                y: y(0.40),
                            },
                            PointF {
                                x: x(0.44),
                                y: y(0.70),
                            },
                        ];
                        let right_rib = [
                            PointF {
                                x: x(0.57),
                                y: y(0.40),
                            },
                            PointF {
                                x: x(0.56),
                                y: y(0.70),
                            },
                        ];
                        stroke_path(api, graphics, pen, &lid);
                        stroke_path(api, graphics, pen, &handle);
                        stroke_path(api, graphics, pen, &body);
                        stroke_path(api, graphics, pen, &left_rib);
                        stroke_path(api, graphics, pen, &right_rib);
                    }
                }
                IconKind::More => {
                    if brush_ok {
                        let radius = size * 0.07;
                        for center in [0.28f32, 0.50, 0.72] {
                            let _ = (api.fill_ellipse)(
                                graphics,
                                brush,
                                x(center) - radius,
                                y(0.50) - radius,
                                radius * 2.0,
                                radius * 2.0,
                            );
                        }
                    }
                }
            }
            if pen_ok {
                (api.delete_pen)(pen);
            }
            if brush_ok {
                (api.delete_brush)(brush);
            }
            (api.delete_graphics)(graphics);
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum FontRole {
        Body = 0,
        Strong = 1,
        Small = 2,
        Mono = 3,
        Section = 4,
    }

    impl FontRole {
        fn from_u8(value: u8) -> Self {
            match value {
                1 => Self::Strong,
                2 => Self::Small,
                3 => Self::Mono,
                4 => Self::Section,
                _ => Self::Body,
            }
        }

        fn spec(self) -> (u32, i32) {
            match self {
                Self::Body => (FW_NORMAL, 12),
                Self::Strong => (FW_SEMIBOLD, 12),
                Self::Small | Self::Mono => (FW_NORMAL, 11),
                Self::Section => (FW_SEMIBOLD, 14),
            }
        }
    }

    static BRUSH_CACHE: OnceLock<Mutex<HashMap<COLORREF, isize>>> = OnceLock::new();
    static FONT_CACHE: OnceLock<Mutex<HashMap<(u32, u8), isize>>> = OnceLock::new();
    static FONT_ROLES: OnceLock<Mutex<HashMap<isize, u8>>> = OnceLock::new();
    static WINDOWS_BUILD: OnceLock<u32> = OnceLock::new();
    static LABEL_COLORS: OnceLock<Mutex<HashMap<isize, COLORREF>>> = OnceLock::new();
    type DividerList = Vec<(i32, i32, i32)>;
    static DIALOG_FOOTERS: OnceLock<Mutex<HashMap<isize, i32>>> = OnceLock::new();
    static DIALOG_DIVIDERS: OnceLock<Mutex<HashMap<isize, DividerList>>> = OnceLock::new();
    static FOCUSED_INPUT: AtomicIsize = AtomicIsize::new(0);

    pub fn solid_brush(color: COLORREF) -> isize {
        let cache = BRUSH_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = cache.lock().unwrap_or_else(|error| error.into_inner());
        *guard.entry(color).or_insert_with(|| {
            // SAFETY: CreateSolidBrush returns a GDI brush owned by this process.
            unsafe { CreateSolidBrush(color) as isize }
        })
    }

    pub fn dpi_for_window(hwnd: HWND) -> u32 {
        if hwnd.is_null() {
            return 96;
        }
        // SAFETY: hwnd is a live window; GetDpiForWindow returns 0 if not applicable.
        let dpi = unsafe { GetDpiForWindow(hwnd) };
        if dpi == 0 { 96 } else { dpi }
    }

    unsafe extern "system" fn found_font(
        _font: *const LOGFONTW,
        _metric: *const TEXTMETRICW,
        _font_type: u32,
        lparam: LPARAM,
    ) -> i32 {
        // SAFETY: lparam points to the local bool passed by font_face_exists.
        unsafe {
            *(lparam as *mut bool) = true;
        }
        0
    }

    fn font_face_exists(face: &str) -> bool {
        // SAFETY: GetDC/ReleaseDC are balanced and the callback writes a local bool.
        unsafe {
            let dc = GetDC(std::ptr::null_mut());
            if dc.is_null() {
                return false;
            }
            let mut logfont: LOGFONTW = std::mem::zeroed();
            logfont.lfCharSet = DEFAULT_CHARSET;
            for (slot, unit) in logfont.lfFaceName.iter_mut().zip(crate::wide(face).iter()) {
                *slot = *unit;
            }
            let mut found = false;
            EnumFontFamiliesExW(
                dc,
                &logfont,
                Some(found_font),
                &mut found as *mut bool as LPARAM,
                0,
            );
            ReleaseDC(std::ptr::null_mut(), dc);
            found
        }
    }

    fn create_ui_font(dpi: u32, role: FontRole) -> isize {
        let (weight, pixel_height) = role.spec();
        let height = -((pixel_height * dpi as i32 + 48) / 96).max(1);
        let face = match role {
            FontRole::Mono => ["Consolas", "Courier New", "MS Shell Dlg"],
            _ => ["Segoe UI", "Tahoma", "MS Shell Dlg"],
        }
        .into_iter()
        .find(|face| font_face_exists(face))
        .unwrap_or("MS Shell Dlg");
        let face_wide = crate::wide(face);
        // SAFETY: face_wide is NUL-terminated for the duration of the call.
        let font = unsafe {
            CreateFontW(
                height,
                0,
                0,
                0,
                weight as i32,
                0,
                0,
                0,
                DEFAULT_CHARSET as u32,
                OUT_DEFAULT_PRECIS as u32,
                CLIP_DEFAULT_PRECIS as u32,
                CLEARTYPE_QUALITY as u32,
                (DEFAULT_PITCH | FF_DONTCARE) as u32,
                face_wide.as_ptr(),
            )
        };
        if font.is_null() {
            stock_font()
        } else {
            font as isize
        }
    }

    pub fn ui_font(dpi: u32, role: FontRole) -> isize {
        let cache = FONT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = cache.lock().unwrap_or_else(|error| error.into_inner());
        *guard
            .entry((dpi, role as u8))
            .or_insert_with(|| create_ui_font(dpi, role))
    }

    pub fn set_font_role(hwnd: HWND, role: FontRole) {
        if hwnd.is_null() {
            return;
        }
        let roles = FONT_ROLES.get_or_init(|| Mutex::new(HashMap::new()));
        roles
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(hwnd as isize, role as u8);
        let font = ui_font(dpi_for_window(hwnd), role);
        // SAFETY: hwnd is a valid control; font is a live HFONT owned by the process.
        unsafe {
            SendMessageW(hwnd, WM_SETFONT, font as usize, 1);
        }
    }

    pub fn refresh_fonts(hwnd: HWND, dpi: u32) {
        let mut child = unsafe { GetWindow(hwnd, GW_CHILD) };
        while !child.is_null() {
            let role = {
                let roles = FONT_ROLES.get_or_init(|| Mutex::new(HashMap::new()));
                roles
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .get(&(child as isize))
                    .copied()
                    .unwrap_or(FontRole::Body as u8)
            };
            let font = ui_font(dpi, FontRole::from_u8(role));
            // SAFETY: child is a live window; font is a live HFONT owned by the process.
            unsafe {
                SendMessageW(child, WM_SETFONT, font as usize, 1);
                refresh_fonts(child, dpi);
                child = GetWindow(child, GW_HWNDNEXT);
            }
        }
    }

    pub fn apply_suggested_rect(hwnd: HWND, lparam: LPARAM) {
        let suggested = lparam as *const RECT;
        if suggested.is_null() {
            return;
        }
        // SAFETY: WM_DPICHANGED supplies a live RECT pointer in lparam.
        let rect = unsafe { *suggested };
        // SAFETY: hwnd is live; SetWindowPos uses the suggested DPI rectangle.
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                rect.left,
                rect.top,
                rect.right - rect.left,
                rect.bottom - rect.top,
                windows_sys::Win32::UI::WindowsAndMessaging::SWP_NOZORDER
                    | windows_sys::Win32::UI::WindowsAndMessaging::SWP_NOACTIVATE,
            );
        }
    }

    #[repr(C)]
    struct OsVersionInfoW {
        size: u32,
        major: u32,
        minor: u32,
        build: u32,
        platform: u32,
        service_pack: [u16; 128],
    }

    fn windows_build() -> u32 {
        *WINDOWS_BUILD.get_or_init(|| {
            // SAFETY: ntdll and RtlGetVersion are resolved dynamically and the struct layout
            // matches RTL_OSVERSIONINFOW; unsupported systems fall back to 0.
            unsafe {
                let module = GetModuleHandleW(crate::wide("ntdll.dll").as_ptr());
                if module.is_null() {
                    return 0;
                }
                let Some(procedure) = GetProcAddress(module, windows_sys::s!("RtlGetVersion"))
                else {
                    return 0;
                };
                let rtl_get_version: unsafe extern "system" fn(*mut OsVersionInfoW) -> i32 =
                    std::mem::transmute(procedure);
                let mut info: OsVersionInfoW = std::mem::zeroed();
                info.size = std::mem::size_of::<OsVersionInfoW>() as u32;
                if rtl_get_version(&mut info) == 0 {
                    info.build
                } else {
                    0
                }
            }
        })
    }

    fn system_prefers_dark_apps() -> bool {
        let subkey = crate::wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
        let value = crate::wide("AppsUseLightTheme");
        let mut data: u32 = 1;
        let mut size = std::mem::size_of::<u32>() as u32;
        // SAFETY: subkey/value are NUL-terminated and data/size are valid buffers.
        let result = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                &mut data as *mut u32 as *mut core::ffi::c_void,
                &mut size,
            )
        };
        result == 0 && data == 0
    }

    /// Applies the optional dark/light caption framing with a runtime build check. Server 2016
    /// (build 14393) and earlier have no immersive dark-mode attribute, so this is a no-op there;
    /// all content is painted with solid GDI brushes regardless.
    pub fn apply_window_framing(hwnd: HWND) {
        if hwnd.is_null() || windows_build() < 17763 {
            return;
        }
        let dark = system_prefers_dark_apps();
        // SAFETY: dwmapi!DwmSetWindowAttribute is resolved at runtime so no newer API is linked
        // directly into the executable; attribute 20 (DWMWA_USE_IMMERSIVE_DARK_MODE) is only
        // used on Windows 10 1809+ / Windows 11.
        unsafe {
            let module = LoadLibraryW(crate::wide("dwmapi.dll").as_ptr());
            if module.is_null() {
                return;
            }
            let Some(procedure) = GetProcAddress(module, windows_sys::s!("DwmSetWindowAttribute"))
            else {
                return;
            };
            let set_attribute: unsafe extern "system" fn(
                HWND,
                u32,
                *const core::ffi::c_void,
                u32,
            ) -> i32 = std::mem::transmute(procedure);
            let value: i32 = i32::from(dark);
            let _ = set_attribute(
                hwnd,
                20,
                &value as *const i32 as *const core::ffi::c_void,
                std::mem::size_of::<i32>() as u32,
            );
        }
    }

    pub fn hwnd_from_id(parent: HWND, id: i32) -> HWND {
        // SAFETY: parent is a live window; GetDlgItem returns null if the child is absent.
        unsafe { GetDlgItem(parent, id) }
    }

    pub fn set_text(hwnd: HWND, text: &str) {
        if !text.contains(['\r', '\n']) {
            // SAFETY: hwnd is a valid child control and text is NUL-terminated by wide().
            unsafe {
                SetWindowTextW(hwnd, crate::wide(text).as_ptr());
            }
            return;
        }
        let normalized = to_crlf(text);
        // SAFETY: hwnd is a valid child control and normalized is NUL-terminated by wide().
        unsafe {
            SetWindowTextW(hwnd, crate::wide(&normalized).as_ptr());
        }
    }

    /// Win32 multiline EDIT controls only recognize CRLF as a line break; normalize lone CR or
    /// LF input so text from LF files and form strings displays on separate lines.
    pub fn to_crlf(text: &str) -> String {
        let mut output = String::with_capacity(text.len());
        let mut characters = text.chars().peekable();
        while let Some(character) = characters.next() {
            match character {
                '\r' => {
                    if characters.peek() == Some(&'\n') {
                        characters.next();
                    }
                    output.push_str("\r\n");
                }
                '\n' => output.push_str("\r\n"),
                _ => output.push(character),
            }
        }
        output
    }

    pub fn get_text(hwnd: HWND) -> String {
        // SAFETY: hwnd is a valid control; lengths and buffers stay in bounds.
        unsafe {
            let length = GetWindowTextLengthW(hwnd).max(0) as usize;
            if length == 0 {
                return String::new();
            }
            let mut buffer = vec![0u16; length + 1];
            let written = GetWindowTextW(hwnd, buffer.as_mut_ptr(), buffer.len() as i32);
            String::from_utf16_lossy(&buffer[..written.max(0) as usize])
        }
    }

    pub fn enable(hwnd: HWND, enabled: bool) {
        // SAFETY: hwnd is a valid child control.
        unsafe {
            EnableWindow(hwnd, i32::from(enabled));
        }
    }

    pub fn stock_font() -> isize {
        // SAFETY: GetStockObject returns a process-lifetime stock object.
        unsafe { GetStockObject(DEFAULT_GUI_FONT) as isize }
    }

    pub(crate) fn module_handle() -> windows_sys::Win32::Foundation::HMODULE {
        // SAFETY: null requests the module handle of the current executable.
        unsafe { GetModuleHandleW(std::ptr::null()) }
    }

    fn register_class_with_background(
        name: &str,
        proc: WNDPROC,
        background: COLORREF,
    ) -> Result<(), String> {
        let wide_name = crate::wide(name);
        // SAFETY: resource id 1 is the embedded application icon; module_handle is this exe.
        let icon = unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::LoadIconW(
                module_handle(),
                std::ptr::without_provenance(1),
            )
        };
        let class = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: windows_sys::Win32::UI::WindowsAndMessaging::CS_HREDRAW
                | windows_sys::Win32::UI::WindowsAndMessaging::CS_VREDRAW,
            lpfnWndProc: proc,
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: module_handle(),
            hIcon: icon,
            hCursor: unsafe { LoadCursorW(std::ptr::null_mut(), IDC_ARROW) },
            hbrBackground: solid_brush(background) as _,
            lpszMenuName: std::ptr::null(),
            lpszClassName: wide_name.as_ptr(),
            hIconSm: icon,
        };
        // SAFETY: class is fully initialized with live string pointers during the call.
        let atom = unsafe { RegisterClassExW(&class) };
        if atom == 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(1410) {
                return Err(format!("cannot register window class: {error}"));
            }
        }
        Ok(())
    }

    pub fn register_class(name: &str, proc: WNDPROC) -> Result<(), String> {
        register_class_with_background(name, proc, THEME_BG)
    }

    /// Registers a modal dialog window class on the clean white dialog surface.
    pub fn register_dialog_class(name: &str, proc: WNDPROC) -> Result<(), String> {
        register_class_with_background(name, proc, THEME_SURFACE)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn child(
        parent: HWND,
        class: &str,
        text: &str,
        style: u32,
        ex_style: u32,
        id: i32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
    ) -> HWND {
        let class_wide = crate::wide(class);
        let text_wide = crate::wide(text);
        // SAFETY: styles/ids are integers and strings are live NUL-terminated buffers.
        let hwnd = unsafe {
            CreateWindowExW(
                ex_style,
                class_wide.as_ptr(),
                text_wide.as_ptr(),
                style,
                x,
                y,
                width,
                height,
                parent,
                id as usize as *mut core::ffi::c_void,
                module_handle(),
                std::ptr::null(),
            )
        };
        if !hwnd.is_null() {
            set_font_role(hwnd, FontRole::Body);
        }
        hwnd
    }

    pub fn default_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        // SAFETY: forwarding unhandled messages to DefWindowProcW.
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    pub fn static_color_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        if msg == WM_CTLCOLORSTATIC {
            // SAFETY: lparam is the STATIC control being colored; wparam is its HDC.
            let control = lparam as HWND;
            let id = unsafe { GetDlgCtrlID(control) };
            // SAFETY: control is the STATIC control being colored.
            let enabled = unsafe { IsWindowEnabled(control) } != 0;
            let (background, foreground) = match id {
                // Main window details values (130..=137), labels (140..=147), toolbar action
                // labels (150..=156), disclaimer (102), and status (101).
                130..=137 => (THEME_SURFACE, THEME_TEXT),
                140..=147 => (THEME_SURFACE, THEME_MUTED),
                150..=156 => (
                    THEME_BG,
                    if enabled {
                        THEME_TEXT
                    } else {
                        THEME_DISABLED_TEXT
                    },
                ),
                102 => (THEME_BG, THEME_MUTED),
                101 => (THEME_BG, THEME_TEXT),
                // Dialog error/warning labels.
                3 | 39 => (THEME_BG, THEME_DANGER),
                38 => (THEME_BG, THEME_WARNING),
                _ => (THEME_BG, THEME_TEXT),
            };
            // SAFETY: wparam is a valid HDC supplied by WM_CTLCOLORSTATIC.
            unsafe {
                let hdc = wparam as HDC;
                SetBkMode(hdc, TRANSPARENT as i32);
                SetTextColor(hdc, foreground);
            }
            return solid_brush(background) as LRESULT;
        }
        default_proc(hwnd, msg, wparam, lparam)
    }

    pub fn set_label_color(hwnd: HWND, color: COLORREF) {
        if hwnd.is_null() {
            return;
        }
        let colors = LABEL_COLORS.get_or_init(|| Mutex::new(HashMap::new()));
        colors
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(hwnd as isize, color);
    }

    fn label_color(hwnd: HWND) -> Option<COLORREF> {
        let colors = LABEL_COLORS.get_or_init(|| Mutex::new(HashMap::new()));
        colors
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&(hwnd as isize))
            .copied()
    }

    pub fn set_dialog_footer(hwnd: HWND, y: i32) {
        let footers = DIALOG_FOOTERS.get_or_init(|| Mutex::new(HashMap::new()));
        footers
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(hwnd as isize, y);
    }

    pub fn add_dialog_divider(hwnd: HWND, x: i32, y: i32, width: i32) {
        if hwnd.is_null() || width <= 0 {
            return;
        }
        DIALOG_DIVIDERS
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .entry(hwnd as isize)
            .or_default()
            .push((x, y, width));
    }

    fn dialog_dividers(hwnd: HWND) -> DividerList {
        DIALOG_DIVIDERS
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&(hwnd as isize))
            .cloned()
            .unwrap_or_default()
    }

    fn dialog_footer(hwnd: HWND) -> Option<i32> {
        let footers = DIALOG_FOOTERS.get_or_init(|| Mutex::new(HashMap::new()));
        footers
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&(hwnd as isize))
            .copied()
    }

    /// Shared WM_CTLCOLOR* / paint handling for every modal dialog. Returns `Some` when the
    /// message was consumed by the theme and `None` when the dialog procedure should keep going.
    pub fn dialog_theme_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> Option<LRESULT> {
        match msg {
            WM_CTLCOLORDLG | WM_CTLCOLORSTATIC | WM_CTLCOLORBTN | WM_CTLCOLOREDIT
            | WM_CTLCOLORLISTBOX | WM_CTLCOLORSCROLLBAR => {
                Some(dialog_ctlcolor_proc(msg, wparam, lparam))
            }
            WM_ERASEBKGND => Some(1),
            WM_PAINT => {
                // SAFETY: BeginPaint/EndPaint bracket a live PAINTSTRUCT for hwnd.
                unsafe {
                    let mut paint: PAINTSTRUCT = std::mem::zeroed();
                    let hdc = BeginPaint(hwnd, &mut paint);
                    if !hdc.is_null() {
                        FillRect(hdc, &paint.rcPaint, solid_brush(THEME_SURFACE) as _);
                        if let Some(top) = dialog_footer(hwnd) {
                            let mut client = RECT::default();
                            GetClientRect(hwnd, &mut client);
                            let margin = dpi_scale(hwnd, 16);
                            let line = RECT {
                                left: margin.min(client.right),
                                top,
                                right: (client.right - margin).max(margin),
                                bottom: top + 1,
                            };
                            FillRect(hdc, &line, solid_brush(THEME_LINE) as _);
                        }
                        for (x, y, width) in dialog_dividers(hwnd) {
                            if width > 0 {
                                let line = RECT {
                                    left: x,
                                    top: y,
                                    right: x + width,
                                    bottom: y + 1,
                                };
                                FillRect(hdc, &line, solid_brush(THEME_LINE) as _);
                            }
                        }
                        EndPaint(hwnd, &paint);
                    }
                }
                Some(0)
            }
            _ => None,
        }
    }

    fn dialog_ctlcolor_proc(msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        let hdc = wparam as HDC;
        match msg {
            WM_CTLCOLORDLG => {
                // SAFETY: wparam is the dialog HDC supplied by the system.
                unsafe {
                    SetBkMode(hdc, TRANSPARENT as i32);
                }
                solid_brush(THEME_SURFACE) as LRESULT
            }
            WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX => {
                let control = lparam as HWND;
                // SAFETY: control is the live EDIT/COMBO/LISTBOX control being colored.
                let enabled = unsafe { IsWindowEnabled(control) } != 0;
                // SAFETY: wparam is a valid HDC supplied by WM_CTLCOLOR*.
                unsafe {
                    SetBkMode(hdc, OPAQUE as i32);
                    SetBkColor(hdc, THEME_SURFACE);
                    SetTextColor(
                        hdc,
                        if enabled {
                            THEME_TEXT
                        } else {
                            THEME_DISABLED_TEXT
                        },
                    );
                }
                solid_brush(THEME_SURFACE) as LRESULT
            }
            WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
                let control = lparam as HWND;
                // SAFETY: control is the live STATIC/BUTTON control being colored.
                let enabled = unsafe { IsWindowEnabled(control) } != 0;
                let foreground = if !enabled {
                    THEME_DISABLED_TEXT
                } else if let Some(color) = label_color(control) {
                    color
                } else {
                    // SAFETY: control is live; fall back to ID-based error/warning colors.
                    match unsafe { GetDlgCtrlID(control) } {
                        3 | 39 => THEME_DANGER,
                        38 => THEME_WARNING,
                        _ => THEME_TEXT,
                    }
                };
                // SAFETY: wparam is a valid HDC supplied by WM_CTLCOLOR*.
                unsafe {
                    SetBkMode(hdc, TRANSPARENT as i32);
                    SetTextColor(hdc, foreground);
                }
                solid_brush(THEME_SURFACE) as LRESULT
            }
            _ => {
                // SAFETY: wparam is a valid HDC supplied by WM_CTLCOLORSCROLLBAR.
                unsafe {
                    SetBkMode(hdc, TRANSPARENT as i32);
                }
                solid_brush(THEME_SURFACE) as LRESULT
            }
        }
    }

    pub fn fix_input_margins(hwnd: HWND) {
        let margin = dpi_scale(hwnd, 6) as usize;
        let lparam = (margin << 16) | margin;
        // SAFETY: hwnd is a live EDIT control; EM_SETMARGINS only updates edit margins.
        unsafe {
            SendMessageW(
                hwnd,
                EM_SETMARGINS,
                (EC_LEFTMARGIN | EC_RIGHTMARGIN) as usize,
                lparam as isize,
            );
        }
    }

    pub fn set_input_focus(hwnd: HWND, focused: bool) {
        if focused {
            FOCUSED_INPUT.store(hwnd as isize, Ordering::SeqCst);
        } else if FOCUSED_INPUT.load(Ordering::SeqCst) == hwnd as isize {
            FOCUSED_INPUT.store(0, Ordering::SeqCst);
        }
    }

    pub fn redraw_input_frame(hwnd: HWND) {
        // SAFETY: hwnd is a live input control; RDW_FRAME triggers WM_NCPAINT.
        unsafe {
            RedrawWindow(
                hwnd,
                std::ptr::null(),
                std::ptr::null_mut(),
                RDW_FRAME | RDW_INVALIDATE | RDW_UPDATENOW,
            );
        }
    }

    pub fn paint_input_border(hwnd: HWND) {
        let mut rect = RECT::default();
        // SAFETY: hwnd is live and rect is a valid out pointer.
        unsafe {
            if GetWindowRect(hwnd, &mut rect) == 0 {
                return;
            }
        }
        let width = rect.right - rect.left;
        let height = rect.bottom - rect.top;
        if width <= 0 || height <= 0 {
            return;
        }
        // SAFETY: GetWindowDC returns a DC covering the non-client frame of this window.
        let hdc = unsafe { GetWindowDC(hwnd) };
        if hdc.is_null() {
            return;
        }
        // SAFETY: hwnd is live; window DC and brush cache are process-owned.
        let color = unsafe {
            if IsWindowEnabled(hwnd) == 0 {
                THEME_LINE
            } else if FOCUSED_INPUT.load(Ordering::SeqCst) == hwnd as isize {
                THEME_ACCENT
            } else {
                THEME_BORDER
            }
        };
        let frame = RECT {
            left: 0,
            top: 0,
            right: width,
            bottom: height,
        };
        // SAFETY: hdc is live and frame spans the window; FrameRect only draws the 1px frame.
        unsafe {
            FrameRect(hdc, &frame, solid_brush(color) as _);
            ReleaseDC(hwnd, hdc);
        }
    }

    pub fn user_data(hwnd: HWND) -> isize {
        // SAFETY: reading our own GWLP_USERDATA slot.
        unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) }
    }

    pub fn set_user_data(hwnd: HWND, value: isize) {
        // SAFETY: writing our own GWLP_USERDATA slot.
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, value);
        }
    }

    pub fn dpi_scale(hwnd: HWND, value: i32) -> i32 {
        let dpi = dpi_for_window(hwnd);
        (value * dpi as i32 + 48) / 96
    }

    pub fn client_size(hwnd: HWND) -> (i32, i32) {
        let mut rect = RECT::default();
        // SAFETY: hwnd is a live window and rect is a valid out pointer.
        unsafe {
            GetClientRect(hwnd, &mut rect);
        }
        (rect.right - rect.left, rect.bottom - rect.top)
    }

    pub fn window_rect(hwnd: HWND) -> RECT {
        let mut rect = RECT::default();
        // SAFETY: hwnd is a live window and rect is a valid out pointer.
        unsafe {
            GetWindowRect(hwnd, &mut rect);
        }
        rect
    }

    pub fn show(hwnd: HWND) {
        // SAFETY: hwnd is a live window.
        unsafe {
            ShowWindow(hwnd, SW_SHOW);
        }
    }

    pub fn place(hwnd: HWND, x: i32, y: i32, width: i32, height: i32) {
        // SAFETY: hwnd is a live child window.
        unsafe {
            MoveWindow(hwnd, x, y, width.max(1), height.max(1), 1);
        }
    }

    /// Modal message loop for a dialog window; returns after the window is destroyed.
    pub fn modal_loop(hwnd: HWND, parent: HWND) {
        enable(parent, false);
        let mut msg: MSG = unsafe { std::mem::zeroed() };
        // SAFETY: standard GetMessage/IsDialogMessage/Dispatch sequence for a modal dialog.
        unsafe {
            while IsWindow(hwnd) != 0 {
                let result = GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0);
                if result <= 0 {
                    break;
                }
                if IsDialogMessageW(hwnd, &msg) == 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        }
        enable(parent, true);
        // SAFETY: parent is the owner window of this modal dialog in our process.
        unsafe {
            if IsWindow(parent) != 0 {
                if IsIconic(parent) != 0 {
                    ShowWindow(parent, SW_RESTORE);
                }
                SetActiveWindow(parent);
                SetForegroundWindow(parent);
            }
        }
    }

    /// Closes a modal dialog and returns activation to its owner window. The owner is enabled
    /// and activated before the dialog is destroyed so Windows does not hand foreground to
    /// another application while the owner is still disabled.
    ///
    /// # Safety
    /// `hwnd` must be a live window owned by the calling thread that is safe to destroy.
    pub unsafe fn close_modal(hwnd: HWND) {
        // SAFETY: hwnd is the live dialog being closed by its own message handler.
        let owner = unsafe { GetWindow(hwnd, GW_OWNER) };
        if !owner.is_null() {
            enable(owner, true);
            // SAFETY: owner is a live window in this process.
            unsafe {
                SetActiveWindow(owner);
                SetForegroundWindow(owner);
            }
        }
        // SAFETY: hwnd is the live dialog requested to close.
        unsafe {
            DestroyWindow(hwnd);
        }
        if !owner.is_null() {
            // SAFETY: owner is a live window in this process.
            unsafe {
                SetForegroundWindow(owner);
            }
        }
    }

    pub fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0)
    }

    pub fn hi_word(value: usize) -> u32 {
        ((value >> 16) & 0xFFFF) as u32
    }

    pub fn lo_word(value: usize) -> u32 {
        (value & 0xFFFF) as u32
    }

    pub fn current_session_id() -> u32 {
        let mut session_id: u32 = 0;
        // SAFETY: ProcessIdToSessionId writes one u32 for the current UI process.
        unsafe {
            windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId(
                std::process::id(),
                &mut session_id,
            );
        }
        session_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::InstanceState;

    #[test]
    fn set_text_shows_lf_newlines_in_multiline_edit() {
        use windows_sys::Win32::UI::Controls::EM_GETLINECOUNT;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, ES_AUTOVSCROLL, ES_MULTILINE, SendMessageW, WS_CHILD,
            WS_POPUP,
        };
        let static_class = crate::wide("STATIC");
        // SAFETY: system STATIC class; hidden top-level parent for the child EDIT control.
        let parent = unsafe {
            CreateWindowExW(
                0,
                static_class.as_ptr(),
                crate::wide("p").as_ptr(),
                WS_POPUP,
                0,
                0,
                1,
                1,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win::module_handle(),
                std::ptr::null(),
            )
        };
        assert!(!parent.is_null());
        let edit_class = crate::wide("EDIT");
        // SAFETY: parent is live; hidden multiline EDIT child.
        let edit = unsafe {
            CreateWindowExW(
                0,
                edit_class.as_ptr(),
                crate::wide("").as_ptr(),
                WS_CHILD | (ES_MULTILINE | ES_AUTOVSCROLL) as u32,
                0,
                0,
                100,
                100,
                parent,
                std::ptr::null_mut(),
                win::module_handle(),
                std::ptr::null(),
            )
        };
        assert!(!edit.is_null());
        win::set_text(edit, "one\ntwo\r\nthree\rfour");
        // SAFETY: edit is a live multiline EDIT control; EM_GETLINECOUNT counts visible lines.
        assert_eq!(unsafe { SendMessageW(edit, EM_GETLINECOUNT, 0, 0) }, 4);
        assert_eq!(win::get_text(edit), "one\r\ntwo\r\nthree\r\nfour");
        // SAFETY: windows were created above.
        unsafe {
            DestroyWindow(edit);
            DestroyWindow(parent);
        }
    }

    #[test]
    fn close_modal_reenables_owner_before_destroying_dialog() {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, IsWindowEnabled};
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, GW_OWNER, GetWindow, IsWindow, WS_EX_DLGMODALFRAME,
            WS_POPUP,
        };
        win::register_class(
            "HuskCloseModalTestWindow",
            Some(windows_sys::Win32::UI::WindowsAndMessaging::DefWindowProcW),
        )
        .unwrap();
        let class_name = crate::wide("HuskCloseModalTestWindow");
        // SAFETY: class is registered; null parent/menu are valid for a hidden window.
        let owner = unsafe {
            CreateWindowExW(
                0,
                class_name.as_ptr(),
                crate::wide("owner").as_ptr(),
                WS_POPUP,
                0,
                0,
                10,
                10,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win::module_handle(),
                std::ptr::null(),
            )
        };
        assert!(!owner.is_null());
        // SAFETY: owner is live; passing it as parent makes it the popup's owner.
        let dialog = unsafe {
            CreateWindowExW(
                WS_EX_DLGMODALFRAME,
                class_name.as_ptr(),
                crate::wide("dialog").as_ptr(),
                WS_POPUP,
                0,
                0,
                10,
                10,
                owner,
                std::ptr::null_mut(),
                win::module_handle(),
                std::ptr::null(),
            )
        };
        assert!(!dialog.is_null());
        assert_eq!(unsafe { GetWindow(dialog, GW_OWNER) }, owner);
        // SAFETY: owner is live; modal_loop disables it while the dialog is open.
        unsafe {
            EnableWindow(owner, 0);
        }
        assert_eq!(unsafe { IsWindowEnabled(owner) }, 0);
        // SAFETY: dialog was created above and is no longer needed.
        unsafe {
            win::close_modal(dialog);
        }
        assert_eq!(unsafe { IsWindow(dialog) }, 0);
        assert_ne!(unsafe { IsWindowEnabled(owner) }, 0);
        // SAFETY: owner was created above and is no longer needed.
        unsafe {
            DestroyWindow(owner);
        }
    }

    #[test]
    fn mode_and_identity_labels() {
        assert_eq!(mode_badge(LaunchMode::Isolated), "Isolated");
        assert_eq!(mode_badge(LaunchMode::LauncherOnly), "Not isolated");
        assert_eq!(mode_label(LaunchMode::LauncherOnly), "Launcher-only");
        assert_eq!(
            identity_label(IdentityMode::DedicatedUser),
            "Dedicated user"
        );
        assert_eq!(
            identity_label(IdentityMode::ExistingUser),
            "Shared identity"
        );
        let profile = Profile {
            id: "p".into(),
            name: "App".into(),
            executable: r"C:\App\app.exe".into(),
            app_id: "app".into(),
            process_names: vec!["app.exe".into()],
            helper_rules: vec![],
            launch_mode: LaunchMode::LauncherOnly,
            identity_mode: None,
            permitted_paths: vec![],
            runtime_dlls: vec![],
            network_policy: NetworkPolicy::Allow,
            network_endpoints: vec![],
            applock: AppLockConfig::default(),
            sandbox_guid: None,
            dedicated_user_name: None,
            dedicated_user_sid: None,
            cleanup_required: false,
        };
        assert_eq!(profile_mode_badge(&profile), "Not isolated");
        assert_eq!(profile_identity_badge(&profile), None);
        let mut isolated = profile.clone();
        isolated.launch_mode = LaunchMode::Isolated;
        isolated.identity_mode = Some(IdentityMode::DedicatedUser);
        assert_eq!(profile_mode_badge(&isolated), "Isolated");
        assert_eq!(profile_identity_badge(&isolated), Some("Dedicated user"));
        assert_eq!(
            state_label(InstanceState::TerminatedUnauthorized),
            "Terminated as unauthorized"
        );
    }

    #[test]
    fn warning_strings_are_exact() {
        assert_eq!(
            shared_identity_warning(),
            "Shared identity — isolation is weaker than a dedicated sandbox user."
        );
        assert_eq!(
            launcher_only_warning(),
            "This application runs without isolation. It can modify files, the registry, and the network like a normal application."
        );
        assert_eq!(
            BEST_EFFORT_DISCLAIMER,
            "Unauthorized-launch detection is best-effort and happens after launch; it cannot prevent initial file, network, or child-process actions."
        );
        assert_eq!(
            rate_limit_message(30),
            "Too many attempts. Try again in 30 seconds."
        );
        assert_eq!(LOADING_APPLICATIONS, "Loading applications…");
        assert_eq!(NO_APPLICATIONS, "No applications configured.");
    }

    fn valid_isolated_form() -> ProfileForm {
        ProfileForm {
            name: "Notes".into(),
            executable: r"C:\Tools\notes.exe".into(),
            app_id: "notes.app".into(),
            process_names_text: "notes.exe\nnotes-helper.exe".into(),
            launch_mode: Some(LaunchMode::Isolated),
            identity_mode: Some(IdentityMode::DedicatedUser),
            ..ProfileForm::new()
        }
    }

    #[test]
    fn form_validation_controls_save() {
        let empty = ProfileForm::new();
        assert!(!empty.save_enabled());
        let errors = empty.validate().unwrap_err();
        assert!(errors.len() >= 5);

        let mut form = valid_isolated_form();
        assert!(form.save_enabled());
        let profile = form.validate().unwrap();
        assert_eq!(profile.process_names, vec!["notes.exe", "notes-helper.exe"]);
        assert_eq!(profile.applock.idle_timeout_ms, 300_000);

        // Isolated requires an identity mode.
        form.identity_mode = None;
        assert!(!form.save_enabled());
        assert!(
            form.validate()
                .unwrap_err()
                .iter()
                .any(|message| message.contains("identity"))
        );

        // Launcher-only clears identity and requires no identity selection.
        form.launch_mode = Some(LaunchMode::LauncherOnly);
        assert!(form.save_enabled());
        assert!(!form.shows_identity_choice());
        let profile = form.validate().unwrap();
        assert_eq!(profile.identity_mode, None);
        assert_eq!(profile.launch_mode, LaunchMode::LauncherOnly);

        // Relative executable is rejected by profile validation.
        let mut bad_path = valid_isolated_form();
        bad_path.executable = "notes.exe".into();
        assert!(!bad_path.save_enabled());
        assert!(
            bad_path
                .validate()
                .unwrap_err()
                .iter()
                .any(|message| message.contains("absolute"))
        );

        // Zero timeout with AppLock enabled is rejected; disabled is fine.
        let mut zero_timeout = valid_isolated_form();
        zero_timeout.idle_timeout_minutes = 0;
        assert!(!zero_timeout.save_enabled());
        zero_timeout.applock_enabled = false;
        assert!(zero_timeout.save_enabled());

        // No launch mode selected.
        let mut no_mode = valid_isolated_form();
        no_mode.launch_mode = None;
        assert!(!no_mode.save_enabled());

        // Network endpoints parse from text, validate, and round-trip.
        let mut endpoint_form = valid_isolated_form();
        endpoint_form.network_endpoints_text = "tcp,10.0.0.0/8,443\nudp,192.168.1.10,53".into();
        let endpoint_profile = endpoint_form.validate().unwrap();
        assert_eq!(endpoint_profile.network_endpoints.len(), 2);
        assert_eq!(endpoint_profile.network_endpoints[0].remote, "10.0.0.0/8");
        assert_eq!(endpoint_profile.network_endpoints[0].port, 443);
        assert_eq!(
            ProfileForm::from_profile(&endpoint_profile).network_endpoints_text,
            "tcp,10.0.0.0/8,443\nudp,192.168.1.10,53"
        );
        for bad in [
            "tcp,10.0.0.1,0",
            "icmp,10.0.0.1,443",
            "tcp,not-an-address,443",
            "tcp,10.0.0.1",
        ] {
            let mut invalid = valid_isolated_form();
            invalid.network_endpoints_text = bad.into();
            assert!(!invalid.save_enabled(), "endpoint text should fail: {bad}");
            assert!(
                invalid
                    .validate()
                    .unwrap_err()
                    .iter()
                    .any(|message| message.contains("Network endpoint"))
            );
        }
    }

    #[test]
    fn form_warnings_follow_selection() {
        let mut form = valid_isolated_form();
        assert!(form.warnings().is_empty());

        form.launch_mode = Some(LaunchMode::LauncherOnly);
        assert_eq!(form.warnings(), vec![LAUNCHER_ONLY_WARNING]);

        form.launch_mode = Some(LaunchMode::Isolated);
        form.identity_mode = Some(IdentityMode::ExistingUser);
        assert_eq!(form.warnings(), vec![SHARED_IDENTITY_WARNING]);
        assert_eq!(
            form.warning_text(),
            "Shared identity — isolation is weaker than a dedicated sandbox user."
        );
        assert!(form.shows_identity_choice());

        form.identity_mode = Some(IdentityMode::DedicatedUser);
        assert!(form.warnings().is_empty());
    }

    #[test]
    fn form_parses_helper_rules_and_paths_and_round_trips() {
        let mut form = valid_isolated_form();
        form.helper_rules_text = "helper.exe = C:\\Tools\\helper.exe\nsecond.exe\n".into();
        form.permitted_paths_text = "C:\\Shared\\Docs\n\nC:\\Shared\\Media".into();
        form.runtime_dlls_text =
            "C:\\Windows\\Microsoft.NET\\Framework64\\v2.0.50727\\mscorwks.dll\n\nC:\\Tools\\extra.dll".into();
        form.network_policy = NetworkPolicy::Restrict;
        form.applock_enabled = true;
        form.idle_timeout_minutes = 15;
        let mut profile = form.validate().unwrap();
        profile.id = "p1".into();
        assert_eq!(profile.helper_rules.len(), 2);
        assert_eq!(
            profile.helper_rules[0].path.as_deref(),
            Some(r"C:\Tools\helper.exe")
        );
        assert_eq!(profile.helper_rules[1].path, None);
        assert_eq!(profile.permitted_paths.len(), 2);
        assert_eq!(profile.runtime_dlls.len(), 2);
        assert_eq!(profile.network_policy, NetworkPolicy::Restrict);
        assert_eq!(profile.applock.idle_timeout_ms, 900_000);

        let round_trip = ProfileForm::from_profile(&profile);
        let again = round_trip.validate().unwrap();
        assert_eq!(again.id, profile.id);
        assert_eq!(again.process_names, profile.process_names);
        assert_eq!(again.helper_rules, profile.helper_rules);
        assert_eq!(again.permitted_paths, profile.permitted_paths);
        assert_eq!(again.runtime_dlls, profile.runtime_dlls);
        assert_eq!(again.applock, profile.applock);
        assert_eq!(again.network_policy, profile.network_policy);
    }
}
