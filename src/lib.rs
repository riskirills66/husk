#![recursion_limit = "512"]

pub mod api;
pub mod applock;
pub mod audit;
pub mod auth;
pub mod backup;
pub mod config;
pub mod explorer;
pub mod identity;
pub mod ipc;
pub mod launcher;
pub mod model;
pub mod monitor;
pub mod network;
pub(crate) mod privilege;
pub mod remote;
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

/// Generates a random version-4 GUID via the system RNG; no COM dependency, so binaries that
/// spawn the AppContainer helper do not link ole32 (which imports user32).
pub(crate) fn random_guid() -> Result<windows_sys::core::GUID, u32> {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    let mut bytes = [0u8; 16];
    // SAFETY: bytes is a valid writable buffer and the flag selects the system RNG.
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(status as u32);
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(windows_sys::core::GUID {
        data1: u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        data2: u16::from_be_bytes([bytes[4], bytes[5]]),
        data3: u16::from_be_bytes([bytes[6], bytes[7]]),
        data4: [
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ],
    })
}

/// Entry wiring target for the `husk` binary.
pub fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 3 && args[1] == "--uac-approve" {
        return ui::run_uac_approval(&args[2]);
    }
    ui::run_ui()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_guid_is_random_version_4() {
        let first = random_guid().unwrap();
        let second = random_guid().unwrap();
        assert_ne!(
            (first.data1, first.data2, first.data3, first.data4),
            (second.data1, second.data2, second.data3, second.data4)
        );
        assert_eq!((first.data3 >> 12) & 0xf, 4);
        assert_eq!(first.data4[0] >> 6, 0b10);
    }
}
