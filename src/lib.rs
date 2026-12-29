pub mod applock;
pub mod audit;
pub mod auth;
pub mod config;
pub mod identity;
pub mod ipc;
pub mod launcher;
pub mod model;
pub mod monitor;
pub mod network;
pub(crate) mod privilege;
pub mod sandbox;
pub mod service;
pub mod session;
pub mod ui;

use std::path::Path;

pub const APP_NAME: &str = "Husk";
pub const PROTOCOL_VERSION: u32 = 1;

pub fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn debug_log(message: &str) {
    use std::io::Write;
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Some(dir) = exe.parent() else {
        return;
    };
    let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("launch-debug.log"))
    else {
        return;
    };
    let _ = writeln!(file, "{message}");
}

pub fn show_error_dialog(message: &str) {
    #[cfg(windows)]
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW(
            std::ptr::null_mut(),
            wide(message).as_ptr(),
            wide(APP_NAME).as_ptr(),
            windows_sys::Win32::UI::WindowsAndMessaging::MB_OK
                | windows_sys::Win32::UI::WindowsAndMessaging::MB_ICONERROR,
        );
    }
    #[cfg(not(windows))]
    {
        eprintln!("{message}");
    }
}

pub(crate) fn wide_opt(path: &Path) -> Option<Vec<u16>> {
    path.to_str().map(wide)
}

/// Entry wiring target for the `husk` binary.
pub fn run() -> Result<(), String> {
    ui::run_ui()
}
