#![windows_subsystem = "windows"]

use std::env;
use std::ffi::c_void;
use std::fs;
use std::io;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};
use windows_sys::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE, REG_DWORD, REG_SZ, RegCloseKey, RegCreateKeyExW,
    RegDeleteKeyW, RegSetValueExW,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STOPPED,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, GetCurrentProcess, GetCurrentProcessId, OpenProcess, OpenProcessToken,
    PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject,
};
use windows_sys::Win32::UI::Controls::{
    TASKDIALOG_BUTTON, TASKDIALOGCONFIG, TD_WARNING_ICON, TDCBF_CANCEL_BUTTON,
    TDF_ALLOW_DIALOG_CANCELLATION, TDF_USE_COMMAND_LINKS, TaskDialogIndirect,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MB_DEFBUTTON1, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONQUESTION, MB_ICONWARNING, MB_OK,
    MB_YESNO, MB_YESNOCANCEL, MessageBoxW,
};
use windows_sys::core::{GUID, PCWSTR, PWSTR};

const SERVICE_NAME: &str = "huskd";
const SETUP_EXE: &str = "HuskSetup.exe";
const SHORTCUT_NAME: &str = "Husk Sandbox Launcher.lnk";
const UNINSTALL_SHORTCUT_NAME: &str = "Uninstall Husk.lnk";
const UNINSTALL_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Husk";
const CLSID_SHELL_LINK: GUID = GUID::from_u128(0x00021401_0000_0000_C000_000000000046);
const IID_ISHELL_LINK_W: GUID = GUID::from_u128(0x000214F9_0000_0000_C000_000000000046);
const IID_IPERSIST_FILE: GUID = GUID::from_u128(0x0000010B_0000_0000_C000_000000000046);
const IDYES: i32 = 6;
const IDNO: i32 = 7;
const TASKDIALOG_KEEP_INSTALLATION: i32 = 101;
const TASKDIALOG_REMOVE_ALL: i32 = 102;
const SW_SHOWNORMAL: i32 = 1;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

const INSTALL_FILES: [&str; 5] = [
    "husk.exe",
    "huskd.exe",
    "husk-session.exe",
    "husk_registry.dll",
    "husk_registry_x86.dll",
];
const UPDATE_STAGING_DIR: &str = ".husk-update";

enum InstallOutcome {
    Installed,
    UpdateStaged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UninstallMode {
    InstallationOnly,
    AllData,
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn message_box(text: &str, flags: u32) -> i32 {
    message_box_titled(text, "Husk Setup", flags)
}

fn message_box_titled(text: &str, title: &str, flags: u32) -> i32 {
    // SAFETY: message and caption are live NUL-terminated UTF-16 buffers.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            wide(text).as_ptr(),
            wide(title).as_ptr(),
            flags,
        )
    }
}

fn choose_uninstall_mode() -> Option<UninstallMode> {
    match task_dialog_uninstall_mode() {
        Ok(mode) => mode,
        Err(()) => fallback_uninstall_mode(),
    }
}

fn task_dialog_uninstall_mode() -> Result<Option<UninstallMode>, ()> {
    let title = wide("Uninstall Husk Sandbox Launcher");
    let main_instruction = wide("Choose what to remove");
    let content = wide(
        "Keeping sandbox data lets you reinstall later with your sandboxes and VFS intact. \
         Removing all sandbox data is permanent.",
    );
    let keep_text = wide(
        "Remove installation only\nKeep sandboxes, VFS data, settings, and dedicated Windows users.",
    );
    let remove_all_text = wide(
        "Remove installation and all sandbox data\nPermanently delete every sandbox, VFS file, backup, log, saved setting, and dedicated Windows user.",
    );
    let buttons = [
        TASKDIALOG_BUTTON {
            nButtonID: TASKDIALOG_KEEP_INSTALLATION,
            pszButtonText: keep_text.as_ptr(),
        },
        TASKDIALOG_BUTTON {
            nButtonID: TASKDIALOG_REMOVE_ALL,
            pszButtonText: remove_all_text.as_ptr(),
        },
    ];
    let config = TASKDIALOGCONFIG {
        cbSize: std::mem::size_of::<TASKDIALOGCONFIG>() as u32,
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION | TDF_USE_COMMAND_LINKS,
        dwCommonButtons: TDCBF_CANCEL_BUTTON,
        pszWindowTitle: title.as_ptr(),
        Anonymous1: windows_sys::Win32::UI::Controls::TASKDIALOGCONFIG_0 {
            pszMainIcon: TD_WARNING_ICON,
        },
        pszMainInstruction: main_instruction.as_ptr(),
        pszContent: content.as_ptr(),
        cButtons: buttons.len() as u32,
        pButtons: buttons.as_ptr(),
        nDefaultButton: TASKDIALOG_KEEP_INSTALLATION,
        ..Default::default()
    };
    let mut selected = 0i32;
    // SAFETY: all referenced strings and button structs live across the call; no callback is set.
    let result = unsafe {
        TaskDialogIndirect(
            &config,
            &mut selected,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if result < 0 {
        return Err(());
    }
    Ok(uninstall_mode_from_selection(selected))
}

fn uninstall_mode_from_selection(selected: i32) -> Option<UninstallMode> {
    match selected {
        TASKDIALOG_KEEP_INSTALLATION => Some(UninstallMode::InstallationOnly),
        TASKDIALOG_REMOVE_ALL => Some(UninstallMode::AllData),
        _ => None,
    }
}

fn fallback_uninstall_mode() -> Option<UninstallMode> {
    let selection = message_box_titled(
        "Choose how to uninstall Husk Sandbox Launcher:\n\n\
         Yes - Remove the installation only. Keep sandboxes, VFS data, settings, and dedicated Windows users in C:\\ProgramData\\Husk.\n\n\
         No - Remove the installation and permanently delete all sandboxes, VFS data, backups, logs, saved settings, and dedicated Windows users.\n\n\
         Cancel - Keep Husk installed.",
        "Uninstall Husk Sandbox Launcher",
        MB_YESNOCANCEL | MB_ICONWARNING | MB_DEFBUTTON1,
    );
    match selection {
        IDYES => Some(UninstallMode::InstallationOnly),
        IDNO => Some(UninstallMode::AllData),
        _ => None,
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if !is_elevated() {
        if relaunch_elevated(&args) {
            return;
        }
        message_box(
            "Administrator permission is required to install or uninstall Husk.",
            MB_OK | MB_ICONERROR,
        );
        return;
    }
    if args.iter().any(|arg| arg == "--uninstall") {
        let Some(mode) = choose_uninstall_mode() else {
            return;
        };
        if let Err(error) = uninstall_inner(mode) {
            message_box_titled(
                &format!("Uninstall failed.\n\n{error}"),
                "Uninstall Husk Sandbox Launcher",
                MB_OK | MB_ICONERROR,
            );
        } else {
            let summary = match mode {
                UninstallMode::InstallationOnly => {
                    "Husk Sandbox Launcher was uninstalled.\n\nSandbox data in C:\\ProgramData\\Husk was kept."
                }
                UninstallMode::AllData => {
                    "Husk Sandbox Launcher was uninstalled.\n\nAll sandboxes, VFS data, settings, and dedicated Windows users were deleted."
                }
            };
            message_box_titled(
                summary,
                "Uninstall Husk Sandbox Launcher",
                MB_OK | MB_ICONINFORMATION,
            );
        }
        return;
    }
    if args.first().map(String::as_str) == Some("--apply-update") {
        let Some(dir) = args.get(1) else {
            return;
        };
        let Some(owner_sid) = args.get(2) else {
            return;
        };
        if let Err(error) = apply_staged_update(Path::new(dir), owner_sid) {
            let _ = fs::write(
                env::temp_dir().join("HuskUpdate-error.log"),
                format!("{error}\n"),
            );
        }
        schedule_self_delete();
        return;
    }
    if message_box(
        "Install Husk Sandbox Launcher for all users?\n\nThis installs the Husk background service, the sandbox launcher, and Start Menu shortcuts for launching and uninstalling.",
        MB_YESNO | MB_ICONQUESTION,
    ) != IDYES
    {
        return;
    }
    match install_inner() {
        Err(error) => message_box(
            &format!("Installation failed.\n\n{error}"),
            MB_OK | MB_ICONERROR,
        ),
        Ok(InstallOutcome::Installed) => message_box(
            "Husk Sandbox Launcher was installed successfully.\n\nOpen it from the Start Menu: Husk Sandbox Launcher.",
            MB_OK | MB_ICONINFORMATION,
        ),
        Ok(InstallOutcome::UpdateStaged) => message_box(
            "Husk update staged successfully.\n\nRunning sandboxes were left untouched. The service will switch to the new version automatically once no sandboxes are running; the launcher may close briefly when that happens.",
            MB_OK | MB_ICONINFORMATION,
        ),
    };
}

fn is_elevated() -> bool {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: current process pseudo-handle and token out pointer are valid.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned = 0u32;
    // SAFETY: token is open and elevation is a valid out buffer.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut TOKEN_ELEVATION as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    // SAFETY: token was opened above.
    unsafe {
        CloseHandle(token);
    }
    ok != 0 && elevation.TokenIsElevated != 0
}

fn relaunch_elevated(args: &[String]) -> bool {
    let Ok(exe) = env::current_exe() else {
        return false;
    };
    let params = args
        .iter()
        .map(|arg| {
            if arg.contains(' ') {
                format!("\"{arg}\"")
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    let verb = wide("runas");
    let file = wide(&exe.to_string_lossy());
    let params_wide = wide(&params);
    let params_ptr = if params.is_empty() {
        std::ptr::null()
    } else {
        params_wide.as_ptr()
    };
    // SAFETY: all string pointers are live NUL-terminated UTF-16 buffers.
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params_ptr,
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    result as usize > 32
}

fn embedded_files() -> [(&'static str, &'static [u8]); 5] {
    [
        ("husk.exe", include_bytes!("../../target/release/husk.exe")),
        (
            "huskd.exe",
            include_bytes!("../../target/release/huskd.exe"),
        ),
        (
            "husk-session.exe",
            include_bytes!("../../target/release/husk-session.exe"),
        ),
        (
            "husk_registry.dll",
            include_bytes!("../../target/release/husk_registry.dll"),
        ),
        (
            "husk_registry_x86.dll",
            include_bytes!("../../target/i686-pc-windows-msvc/release/husk_registry.dll"),
        ),
    ]
}

fn program_files() -> PathBuf {
    env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
}

fn install_dir() -> PathBuf {
    program_files().join("Husk")
}

fn program_data_root() -> PathBuf {
    env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("Husk")
}

fn start_menu_programs() -> PathBuf {
    env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
}

fn start_menu_shortcut() -> PathBuf {
    start_menu_programs().join(SHORTCUT_NAME)
}

fn uninstall_start_menu_shortcut() -> PathBuf {
    start_menu_programs().join(UNINSTALL_SHORTCUT_NAME)
}

fn install_inner() -> Result<InstallOutcome, String> {
    let owner_sid = interactive_owner_sid()
        .ok_or_else(|| "Could not determine the signed-in Windows user.".to_string())?;
    let exe = env::current_exe().map_err(|error| format!("cannot locate installer: {error}"))?;
    let dir = install_dir();
    let service_running = service_state(SERVICE_NAME)
        .map(|state| state != SERVICE_STOPPED)
        .unwrap_or(false);
    if service_running {
        stage_update(&dir, &exe)?;
        create_start_menu_shortcuts(&dir)?;
        write_uninstall_registry(&dir)?;
        spawn_update_helper(&dir, &owner_sid)?;
        return Ok(InstallOutcome::UpdateStaged);
    }
    stop_existing(&dir);
    fs::create_dir_all(&dir)
        .map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
    for (name, bytes) in embedded_files() {
        fs::write(dir.join(name), bytes)
            .map_err(|error| format!("cannot install {name}: {error}"))?;
    }
    let setup_path = dir.join(SETUP_EXE);
    if !same_file(&exe, &setup_path) {
        fs::copy(&exe, &setup_path)
            .map_err(|error| format!("cannot install {SETUP_EXE}: {error}"))?;
    }
    let huskd = dir.join("huskd.exe");
    run_hidden(&huskd, &["install", "--owner", &owner_sid])
        .map_err(|error| format!("service registration failed: {error}"))?;
    run_hidden(&huskd, &["start"]).map_err(|error| format!("service start failed: {error}"))?;
    if !wait_service_running(Duration::from_secs(15)) {
        return Err("the Husk service did not reach the running state".into());
    }
    create_start_menu_shortcuts(&dir)?;
    write_uninstall_registry(&dir)?;
    Ok(InstallOutcome::Installed)
}

fn stage_update(dir: &Path, installer_exe: &Path) -> Result<(), String> {
    let staging = dir.join(UPDATE_STAGING_DIR);
    if staging.exists() {
        fs::remove_dir_all(&staging)
            .map_err(|error| format!("cannot clear old update staging: {error}"))?;
    }
    fs::create_dir_all(&staging)
        .map_err(|error| format!("cannot create update staging: {error}"))?;
    for (name, bytes) in embedded_files() {
        fs::write(staging.join(name), bytes)
            .map_err(|error| format!("cannot stage {name}: {error}"))?;
    }
    fs::copy(installer_exe, staging.join(SETUP_EXE))
        .map_err(|error| format!("cannot stage {SETUP_EXE}: {error}"))?;
    Ok(())
}

fn update_helper_running() -> bool {
    let current = std::process::id();
    snapshot_processes().iter().any(|(pid, name)| {
        *pid != current && {
            let lower = name.to_ascii_lowercase();
            lower.starts_with("huskupdate-") && lower.ends_with(".exe")
        }
    })
}

fn spawn_update_helper(dir: &Path, owner_sid: &str) -> Result<(), String> {
    if update_helper_running() {
        return Ok(());
    }
    let staged = dir.join(UPDATE_STAGING_DIR).join(SETUP_EXE);
    if !staged.is_file() {
        return Err("staged update helper is missing".into());
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let helper = env::temp_dir().join(format!("HuskUpdate-{}-{nanos}.exe", std::process::id()));
    fs::copy(&staged, &helper).map_err(|error| format!("cannot create update helper: {error}"))?;
    Command::new(&helper)
        .arg("--apply-update")
        .arg(dir)
        .arg(owner_sid)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|error| format!("cannot start update helper: {error}"))?;
    Ok(())
}

fn instances_have_active(content: &str) -> bool {
    let compact: String = content
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    compact.contains("\"state\":\"running\"") || compact.contains("\"state\":\"locked\"")
}

fn update_is_idle() -> bool {
    match service_state(SERVICE_NAME) {
        Some(SERVICE_RUNNING) => {}
        Some(SERVICE_STOPPED) | None => return true,
        Some(_) => return false,
    }
    let program_data = env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    let path = program_data
        .join("Husk")
        .join("state")
        .join("instances.json");
    match fs::read_to_string(&path) {
        Ok(content) => !instances_have_active(&content),
        Err(_) => true,
    }
}

fn replace_installed_file(source: &Path, destination: &Path) -> Result<(), String> {
    let temp = PathBuf::from(format!("{}.new", destination.display()));
    if temp.exists() {
        let _ = fs::remove_file(&temp);
    }
    fs::copy(source, &temp)
        .map_err(|error| format!("cannot copy {}: {error}", source.display()))?;
    let from = wide(&temp.to_string_lossy());
    let to = wide(&destination.to_string_lossy());
    // SAFETY: both paths are live NUL-terminated UTF-16 buffers.
    let moved = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved == 0 {
        let error = io::Error::last_os_error();
        let _ = fs::remove_file(&temp);
        return Err(format!("cannot replace {}: {error}", destination.display()));
    }
    Ok(())
}

fn apply_staged_update(dir: &Path, owner_sid: &str) -> Result<(), String> {
    let staging = dir.join(UPDATE_STAGING_DIR);
    if !staging.is_dir() {
        return Err("update staging directory is missing".into());
    }
    while !update_is_idle() {
        thread::sleep(Duration::from_secs(5));
    }
    let huskd = dir.join("huskd.exe");
    if huskd.is_file() {
        let _ = run_hidden(&huskd, &["stop"]);
    }
    if !wait_service_stopped(Duration::from_secs(15)) {
        return Err("the Husk service did not stop for its update".into());
    }
    terminate_processes_by_name(&["husk-session.exe", "husk.exe"]);
    for name in INSTALL_FILES {
        replace_installed_file(&staging.join(name), &dir.join(name))?;
    }
    replace_installed_file(&staging.join(SETUP_EXE), &dir.join(SETUP_EXE))?;
    let huskd = dir.join("huskd.exe");
    run_hidden(&huskd, &["install", "--owner", owner_sid])
        .map_err(|error| format!("service registration failed: {error}"))?;
    run_hidden(&huskd, &["start"]).map_err(|error| format!("service start failed: {error}"))?;
    if !wait_service_running(Duration::from_secs(15)) {
        return Err("the updated Husk service did not reach the running state".into());
    }
    create_start_menu_shortcuts(dir)?;
    write_uninstall_registry(dir)?;
    let _ = fs::remove_dir_all(&staging);
    Ok(())
}

fn schedule_self_delete() {
    let Ok(exe) = env::current_exe() else {
        return;
    };
    let command = format!("ping -n 3 127.0.0.1 >NUL & del /Q \"{}\"", exe.display());
    let _ = Command::new("cmd.exe")
        .args(["/C", &command])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

fn uninstall_inner(mode: UninstallMode) -> Result<(), String> {
    let dir = install_dir();
    let huskd = dir.join("huskd.exe");
    if huskd.is_file() {
        let _ = run_hidden(&huskd, &["stop"]);
    }
    if !wait_service_stopped(Duration::from_secs(10)) {
        return Err("the Husk service did not stop".into());
    }
    terminate_processes_by_name(&["husk-session.exe", "husk.exe"]);
    if mode == UninstallMode::AllData {
        if huskd.is_file() {
            run_hidden(&huskd, &["purge"])
                .map_err(|error| format!("cannot delete sandbox data: {error}"))?;
        } else {
            let root = program_data_root();
            if root.exists() {
                fs::remove_dir_all(&root)
                    .map_err(|error| format!("cannot delete {}: {error}", root.display()))?;
            }
        }
    }
    if service_state(SERVICE_NAME).is_some() {
        if !huskd.is_file() {
            return Err("huskd.exe is missing; cannot remove the Husk service".into());
        }
        run_hidden(&huskd, &["uninstall"])
            .map_err(|error| format!("cannot remove the Husk service: {error}"))?;
    }
    let _ = wait_service_stopped(Duration::from_secs(10));

    for shortcut in [start_menu_shortcut(), uninstall_start_menu_shortcut()] {
        if shortcut.is_file() {
            let _ = fs::remove_file(&shortcut);
        }
    }
    let key = wide(UNINSTALL_KEY);
    // SAFETY: key path is a live NUL-terminated UTF-16 string.
    unsafe {
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, key.as_ptr());
    }

    let current = env::current_exe()
        .ok()
        .and_then(|path| fs::canonicalize(path).ok());
    let setup_path = dir.join(SETUP_EXE);
    let setup_canonical = fs::canonicalize(&setup_path).ok();
    let running_from_dir =
        current.is_some() && setup_canonical.is_some() && current == setup_canonical;
    for name in [
        "husk.exe",
        "huskd.exe",
        "husk-session.exe",
        "husk_registry.dll",
        "husk_registry_x86.dll",
        SETUP_EXE,
    ] {
        let path = dir.join(name);
        if running_from_dir && path == setup_path {
            continue;
        }
        if path.is_file() {
            let _ = fs::remove_file(&path);
        }
    }
    if running_from_dir {
        let command = format!(
            "ping -n 3 127.0.0.1 >NUL & rmdir /S /Q \"{}\"",
            dir.display()
        );
        Command::new("cmd.exe")
            .args(["/C", &command])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|error| format!("cannot schedule removal of program files: {error}"))?;
    } else if dir.exists() {
        let _ = fs::remove_dir_all(&dir);
    }
    Ok(())
}

fn same_file(left: &Path, right: &Path) -> bool {
    match (fs::canonicalize(left), fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

fn run_hidden(exe: &Path, args: &[&str]) -> Result<(), String> {
    let output = Command::new(exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|error| format!("cannot run {}: {error}", exe.display()))?;
    if output.status.success() {
        return Ok(());
    }
    let mut detail = String::new();
    if !output.stdout.is_empty() {
        detail.push_str(&String::from_utf8_lossy(&output.stdout));
    }
    if !output.stderr.is_empty() {
        if !detail.is_empty() {
            detail.push('\n');
        }
        detail.push_str(&String::from_utf8_lossy(&output.stderr));
    }
    let detail = detail.trim();
    if detail.is_empty() {
        Err(format!("{} exited with {}", exe.display(), output.status))
    } else {
        Err(detail.to_string())
    }
}

fn stop_existing(dir: &Path) {
    let huskd = dir.join("huskd.exe");
    if huskd.is_file() {
        let _ = run_hidden(&huskd, &["stop"]);
    }
    let _ = wait_service_stopped(Duration::from_secs(10));
    terminate_processes_by_name(&["husk-session.exe", "husk.exe"]);
    thread::sleep(Duration::from_millis(200));
}

fn service_state(name: &str) -> Option<u32> {
    // SAFETY: null machine/database selects the local SCM.
    let manager = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return None;
    }
    let wide_name = wide(name);
    // SAFETY: manager is open and name is a valid UTF-16 string.
    let service = unsafe { OpenServiceW(manager, wide_name.as_ptr(), SERVICE_QUERY_STATUS) };
    if service.is_null() {
        // SAFETY: manager was opened above.
        unsafe {
            CloseServiceHandle(manager);
        }
        return None;
    }
    let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    // SAFETY: service is open and status is a valid out pointer.
    let ok = unsafe { QueryServiceStatus(service, &mut status) };
    // SAFETY: service and manager are open handles.
    unsafe {
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
    }
    if ok == 0 {
        None
    } else {
        Some(status.dwCurrentState)
    }
}

fn wait_service_stopped(timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        match service_state(SERVICE_NAME) {
            None | Some(SERVICE_STOPPED) => return true,
            _ => {}
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn wait_service_running(timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if service_state(SERVICE_NAME) == Some(SERVICE_RUNNING) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn snapshot_processes() -> Vec<(u32, String)> {
    // SAFETY: snapshot flags request the process list.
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
        processes.push((
            entry.th32ProcessID,
            String::from_utf16_lossy(&entry.szExeFile[..end]),
        ));
        // SAFETY: snapshot and entry remain valid across enumeration.
        more = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    // SAFETY: snapshot was opened above.
    unsafe {
        CloseHandle(snapshot);
    }
    processes
}

fn terminate_processes_by_name(names: &[&str]) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let mut found = false;
        for (pid, name) in snapshot_processes() {
            if !names.iter().any(|wanted| name.eq_ignore_ascii_case(wanted)) {
                continue;
            }
            found = true;
            // SAFETY: pid came from a process snapshot; handle is checked below.
            let handle = unsafe { OpenProcess(PROCESS_TERMINATE | 0x0010_0000, 0, pid) };
            if !handle.is_null() {
                // SAFETY: handle is open with PROCESS_TERMINATE.
                unsafe {
                    TerminateProcess(handle, 1);
                    WaitForSingleObject(handle, 1000);
                    CloseHandle(handle);
                }
            }
        }
        if !found {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn pid_session(pid: u32) -> Option<u32> {
    let mut session = 0u32;
    // SAFETY: session is a valid out pointer.
    let ok = unsafe { ProcessIdToSessionId(pid, &mut session) };
    if ok == 0 { None } else { Some(session) }
}

fn token_user_sid(token: HANDLE) -> Option<String> {
    let mut needed = 0u32;
    // SAFETY: token is open; null buffer queries the required size.
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return None;
    }
    let mut buffer = vec![0u8; needed as usize];
    // SAFETY: buffer is writable and sized from the first call.
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        )
    } == 0
    {
        return None;
    }
    // SAFETY: TokenUser returns a TOKEN_USER at the start of the buffer.
    let user = unsafe { &*(buffer.as_ptr() as *const TOKEN_USER) };
    let mut sid_string: PWSTR = std::ptr::null_mut();
    // SAFETY: user.User.Sid is a valid SID and sid_string is an out pointer.
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_string) } == 0 {
        return None;
    }
    let sid = unsafe {
        let mut length = 0usize;
        while *sid_string.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(sid_string, length))
    };
    // SAFETY: sid_string was allocated by ConvertSidToStringSidW.
    unsafe {
        LocalFree(sid_string as *mut c_void);
    }
    Some(sid)
}

fn process_user_sid(pid: u32) -> Option<String> {
    // SAFETY: pid came from a snapshot; OpenProcess returns null on failure.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return None;
    }
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: process is open and token is an out pointer.
    let opened = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
    // SAFETY: process was opened above.
    unsafe {
        CloseHandle(process);
    }
    if opened == 0 {
        return None;
    }
    let sid = token_user_sid(token);
    // SAFETY: token was opened above.
    unsafe {
        CloseHandle(token);
    }
    sid
}

fn current_user_sid() -> Option<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: current process pseudo-handle is valid.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let sid = token_user_sid(token);
    // SAFETY: token was opened above.
    unsafe {
        CloseHandle(token);
    }
    sid
}

fn interactive_owner_sid() -> Option<String> {
    let current_pid = unsafe { GetCurrentProcessId() };
    let current_session = pid_session(current_pid);
    for (pid, name) in snapshot_processes() {
        if !name.eq_ignore_ascii_case("explorer.exe") {
            continue;
        }
        if current_session.is_some() && pid_session(pid) != current_session {
            continue;
        }
        if let Some(sid) = process_user_sid(pid) {
            return Some(sid);
        }
    }
    current_user_sid()
}

fn create_start_menu_shortcuts(dir: &Path) -> Result<(), String> {
    let programs = start_menu_programs();
    fs::create_dir_all(&programs)
        .map_err(|error| format!("cannot create Start Menu folder: {error}"))?;
    create_shortcut(
        &programs.join(SHORTCUT_NAME),
        &dir.join("husk.exe"),
        dir,
        None,
        "Launch applications in isolated sandboxes",
    )?;
    create_shortcut(
        &programs.join(UNINSTALL_SHORTCUT_NAME),
        &dir.join(SETUP_EXE),
        dir,
        Some("--uninstall"),
        "Uninstall Husk Sandbox Launcher",
    )
}

fn create_shortcut(
    shortcut: &Path,
    target_exe: &Path,
    working_dir: &Path,
    arguments: Option<&str>,
    description: &str,
) -> Result<(), String> {
    let target_text = target_exe.to_string_lossy().into_owned();
    let dir_text = working_dir.to_string_lossy().into_owned();
    let shortcut_text = shortcut.to_string_lossy().into_owned();
    let arguments_wide = arguments.map(wide);

    // SAFETY: COM is initialized for this thread; all buffers are live UTF-16 strings.
    unsafe {
        let init = CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32);
        let should_uninit = init >= 0;
        let mut shell_link: *mut c_void = std::ptr::null_mut();
        let created = CoCreateInstance(
            &CLSID_SHELL_LINK,
            std::ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_ISHELL_LINK_W,
            &mut shell_link,
        );
        if created < 0 || shell_link.is_null() {
            if should_uninit {
                CoUninitialize();
            }
            return Err(format!(
                "cannot create Windows shortcut object: 0x{created:08x}"
            ));
        }
        let vtable = *(shell_link as *const *const usize);
        type SetTextFn = unsafe extern "system" fn(*mut c_void, PCWSTR) -> i32;
        type SetIconFn = unsafe extern "system" fn(*mut c_void, PCWSTR, i32) -> i32;
        type QueryInterfaceFn =
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32;
        type ReleaseFn = unsafe extern "system" fn(*mut c_void) -> u32;
        type SaveFn = unsafe extern "system" fn(*mut c_void, PCWSTR, i32) -> i32;

        let set_description: SetTextFn = std::mem::transmute(*vtable.add(7));
        let set_working_directory: SetTextFn = std::mem::transmute(*vtable.add(9));
        let set_arguments: SetTextFn = std::mem::transmute(*vtable.add(11));
        let set_icon_location: SetIconFn = std::mem::transmute(*vtable.add(17));
        let set_path: SetTextFn = std::mem::transmute(*vtable.add(20));
        let query_interface: QueryInterfaceFn = std::mem::transmute(*vtable.add(0));
        let release: ReleaseFn = std::mem::transmute(*vtable.add(2));

        let description = wide(description);
        let dir_wide = wide(&dir_text);
        let target_wide = wide(&target_text);
        let mut error = None;
        if set_description(shell_link, description.as_ptr()) < 0
            || set_working_directory(shell_link, dir_wide.as_ptr()) < 0
            || set_icon_location(shell_link, target_wide.as_ptr(), 0) < 0
            || set_path(shell_link, target_wide.as_ptr()) < 0
            || arguments_wide
                .as_ref()
                .is_some_and(|value| set_arguments(shell_link, value.as_ptr()) < 0)
        {
            error = Some("cannot set shortcut properties".to_string());
        }
        let mut persist: *mut c_void = std::ptr::null_mut();
        if error.is_none()
            && (query_interface(shell_link, &IID_IPERSIST_FILE, &mut persist) < 0
                || persist.is_null())
        {
            error = Some("cannot save Windows shortcut".to_string());
        }
        if error.is_none() {
            let persist_vtable = *(persist as *const *const usize);
            let save: SaveFn = std::mem::transmute(*persist_vtable.add(6));
            let save_result = save(persist, wide(&shortcut_text).as_ptr(), 1);
            if save_result < 0 {
                error = Some(format!("cannot write shortcut: 0x{save_result:08x}"));
            }
        }
        if !persist.is_null() {
            let persist_vtable = *(persist as *const *const usize);
            let persist_release: ReleaseFn = std::mem::transmute(*persist_vtable.add(2));
            persist_release(persist);
        }
        release(shell_link);
        if should_uninit {
            CoUninitialize();
        }
        if let Some(error) = error {
            return Err(error);
        }
    }
    Ok(())
}

fn reg_set_string(key: HKEY, name: &str, value: &str) -> Result<(), String> {
    let name_wide = wide(name);
    let value_wide = wide(value);
    // SAFETY: key is open and both strings are live UTF-16 buffers.
    let status = unsafe {
        RegSetValueExW(
            key,
            name_wide.as_ptr(),
            0,
            REG_SZ,
            value_wide.as_ptr() as *const u8,
            (value_wide.len() * std::mem::size_of::<u16>()) as u32,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(format!(
            "cannot write registry value {name}: status {status}"
        ))
    }
}

fn reg_set_dword(key: HKEY, name: &str, value: u32) -> Result<(), String> {
    let name_wide = wide(name);
    // SAFETY: key is open and value points to a valid DWORD.
    let status = unsafe {
        RegSetValueExW(
            key,
            name_wide.as_ptr(),
            0,
            REG_DWORD,
            &value as *const u32 as *const u8,
            std::mem::size_of::<u32>() as u32,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(format!(
            "cannot write registry value {name}: status {status}"
        ))
    }
}

fn write_uninstall_registry(dir: &Path) -> Result<(), String> {
    let key_path = wide(UNINSTALL_KEY);
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: key path is valid UTF-16; key is a writable out pointer.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            key_path.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_WRITE,
            std::ptr::null(),
            &mut key,
            std::ptr::null_mut(),
        )
    };
    if status != 0 {
        return Err(format!(
            "cannot create uninstall registry entry: status {status}"
        ));
    }
    let uninstall = format!("\"{}\" --uninstall", dir.join(SETUP_EXE).display());
    let icon = format!("{},0", dir.join("husk.exe").display());
    let result = (|| {
        reg_set_string(key, "DisplayName", "Husk Sandbox Launcher")?;
        reg_set_string(key, "DisplayVersion", env!("CARGO_PKG_VERSION"))?;
        reg_set_string(key, "Publisher", "Husk")?;
        reg_set_string(key, "InstallLocation", &dir.to_string_lossy())?;
        reg_set_string(key, "DisplayIcon", &icon)?;
        reg_set_string(key, "UninstallString", &uninstall)?;
        reg_set_string(key, "QuietUninstallString", &uninstall)?;
        reg_set_dword(key, "NoModify", 1)?;
        reg_set_dword(key, "NoRepair", 1)?;
        Ok(())
    })();
    // SAFETY: key was opened above.
    unsafe {
        RegCloseKey(key);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDCANCEL: i32 = 2;

    #[test]
    fn creates_windows_shortcut() {
        let shortcut = env::temp_dir().join(format!(
            "husk-setup-shortcut-{}-{}.lnk",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let target = env::current_exe().unwrap();
        create_shortcut(
            &shortcut,
            &target,
            &env::temp_dir(),
            Some("--uninstall"),
            "Uninstall Husk Sandbox Launcher",
        )
        .unwrap();
        let bytes = fs::read(&shortcut).unwrap();
        assert!(bytes.len() > 16);
        let _ = fs::remove_file(&shortcut);
    }

    #[test]
    fn uninstall_dialog_selection_maps_modes() {
        assert_eq!(
            uninstall_mode_from_selection(TASKDIALOG_KEEP_INSTALLATION),
            Some(UninstallMode::InstallationOnly)
        );
        assert_eq!(
            uninstall_mode_from_selection(TASKDIALOG_REMOVE_ALL),
            Some(UninstallMode::AllData)
        );
        assert_eq!(uninstall_mode_from_selection(IDCANCEL), None);
    }

    #[test]
    fn update_idle_detection_checks_instance_states() {
        assert!(instances_have_active(r#"[{"record":{"state":"running"}}]"#));
        assert!(instances_have_active(
            r#"[{ "record": { "state": "locked" } }]"#
        ));
        assert!(!instances_have_active(
            r#"[{"record":{"state":"stopped"}}]"#
        ));
    }
}
