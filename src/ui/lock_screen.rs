#![cfg(windows)]

use serde_json::json;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BN_CLICKED, BS_DEFPUSHBUTTON, BS_PUSHBUTTON, CreateWindowExW, DestroyWindow, DispatchMessageW,
    GetMessageW, GetSystemMetrics, IsDialogMessageW, SM_CXSCREEN, SM_CYSCREEN, TranslateMessage,
    WM_CLOSE, WM_COMMAND, WM_CTLCOLORSTATIC, WS_BORDER, WS_CHILD, WS_EX_CLIENTEDGE,
    WS_EX_DLGMODALFRAME, WS_EX_TOPMOST, WS_POPUP, WS_TABSTOP, WS_VISIBLE,
};

use crate::ipc::{ErrorBody, ErrorCode};
use crate::ui::win;
use crate::ui::{LOCKED, TERMINATE_SANDBOX, UiClient, error_message};

const LOCK_CLASS: &str = "HuskLockScreen";
const LOCK_PASSWORD: i32 = 10;
const LOCK_UNLOCK: i32 = 1;
const LOCK_TERMINATE: i32 = 2;
const LOCK_ERROR: i32 = 3;
const LOCK_TITLE: i32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockScreenOutcome {
    Unlocked,
    Terminated,
}

struct LockScreenState {
    client: *mut UiClient,
    profile_id: String,
    outcome: Option<LockScreenOutcome>,
}

/// Shows the full-screen lock screen owned by the launcher on the default desktop.
pub fn run_lock_screen(
    _parent: HWND,
    client: *mut UiClient,
    profile_id: &str,
    profile_name: &str,
) -> Option<LockScreenOutcome> {
    win::register_class(LOCK_CLASS, Some(lock_wndproc)).ok()?;
    let screen_width = unsafe { GetSystemMetrics(SM_CXSCREEN) };
    let screen_height = unsafe { GetSystemMetrics(SM_CYSCREEN) };
    let title_wide = crate::wide("Husk locked");
    // SAFETY: class is registered; styles make a topmost full-screen window on this desktop.
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_DLGMODALFRAME,
            crate::wide(LOCK_CLASS).as_ptr(),
            title_wide.as_ptr(),
            WS_POPUP | WS_VISIBLE,
            0,
            0,
            screen_width.max(640),
            screen_height.max(480),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            win::module_handle(),
            std::ptr::null(),
        )
    };
    if hwnd.is_null() {
        return None;
    }
    let s = |value: i32| win::dpi_scale(hwnd, value);
    let width = s(440);
    let center_x = (screen_width - width) / 2;
    let center_y = (screen_height - 420) / 2;
    let label_style = WS_CHILD | WS_VISIBLE;
    win::child(
        hwnd,
        "STATIC",
        profile_name,
        label_style,
        0,
        LOCK_TITLE,
        center_x,
        center_y.max(s(24)),
        width,
        s(30),
    );
    win::child(
        hwnd,
        "STATIC",
        LOCKED,
        label_style,
        0,
        0,
        center_x,
        center_y.max(s(24)) + s(30),
        width,
        s(24),
    );
    win::child(
        hwnd,
        "STATIC",
        "Sandbox administrator password",
        label_style,
        0,
        0,
        center_x,
        center_y.max(s(24)) + s(70),
        width,
        s(22),
    );
    win::child(
        hwnd,
        "EDIT",
        "",
        WS_CHILD
            | WS_VISIBLE
            | WS_BORDER
            | WS_TABSTOP
            | windows_sys::Win32::UI::WindowsAndMessaging::ES_PASSWORD as u32,
        WS_EX_CLIENTEDGE,
        LOCK_PASSWORD,
        center_x,
        center_y.max(s(24)) + s(94),
        width,
        s(24),
    );
    win::child(
        hwnd,
        "STATIC",
        "",
        label_style,
        0,
        LOCK_ERROR,
        center_x,
        center_y.max(s(24)) + s(132),
        width,
        s(54),
    );
    win::child(
        hwnd,
        "BUTTON",
        "Unlock",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
        0,
        LOCK_UNLOCK,
        center_x,
        center_y.max(s(24)) + s(200),
        s(200),
        s(30),
    );
    win::child(
        hwnd,
        "BUTTON",
        TERMINATE_SANDBOX,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
        0,
        LOCK_TERMINATE,
        center_x + s(220),
        center_y.max(s(24)) + s(200),
        s(220),
        s(30),
    );
    let state = Box::into_raw(Box::new(LockScreenState {
        client,
        profile_id: profile_id.to_string(),
        outcome: None,
    }));
    win::set_user_data(hwnd, state as isize);
    win::show(hwnd);
    // SAFETY: focus the password field on the lock screen.
    unsafe {
        SetFocus(win::hwnd_from_id(hwnd, LOCK_PASSWORD));
    }

    let mut msg: windows_sys::Win32::UI::WindowsAndMessaging::MSG = unsafe { std::mem::zeroed() };
    // SAFETY: modal loop for the lock screen window.
    unsafe {
        while windows_sys::Win32::UI::WindowsAndMessaging::IsWindow(hwnd) != 0 {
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
    let state = unsafe { Box::from_raw(state) };
    state.outcome
}

unsafe extern "system" fn lock_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let pointer = win::user_data(hwnd) as *mut LockScreenState;
    if pointer.is_null() {
        return win::default_proc(hwnd, msg, wparam, lparam);
    }
    match msg {
        WM_COMMAND => {
            let id = win::lo_word(wparam) as i32;
            if win::hi_word(wparam) == BN_CLICKED {
                let state = unsafe { &mut *pointer };
                match id {
                    LOCK_UNLOCK => unlock_attempt(hwnd, state),
                    LOCK_TERMINATE => terminate_attempt(hwnd, state),
                    _ => {}
                }
            }
            0
        }
        WM_CLOSE => {
            // The lock screen cannot be dismissed without a valid unlock or termination.
            0
        }
        WM_CTLCOLORSTATIC => win::static_color_proc(hwnd, msg, wparam, lparam),
        _ => win::default_proc(hwnd, msg, wparam, lparam),
    }
}

fn request(
    client: *mut UiClient,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, ErrorBody> {
    // SAFETY: the caller owns the UiClient for the whole modal lock-screen lifetime.
    let client = unsafe { &mut *client };
    client.request(method, params)
}

fn unlock_attempt(hwnd: HWND, state: &mut LockScreenState) {
    let password = win::get_text_and_wipe(win::hwnd_from_id(hwnd, LOCK_PASSWORD));
    let mut password = password;
    let result = request(
        state.client,
        "unlock",
        json!({"profile_id": state.profile_id, "password": password}),
    );
    win::wipe_string(&mut password);
    match result {
        Ok(_) => {
            state.outcome = Some(LockScreenOutcome::Unlocked);
            // SAFETY: closing the lock screen returns to the launcher.
            unsafe {
                DestroyWindow(hwnd);
            }
        }
        Err(error) => {
            let text = if error.code == ErrorCode::RateLimited {
                error_message(&error)
            } else {
                format!("Unlock failed: {}", error.message)
            };
            win::set_text(win::hwnd_from_id(hwnd, LOCK_ERROR), &text);
            // SAFETY: return focus to the password field after a failed attempt.
            unsafe {
                SetFocus(win::hwnd_from_id(hwnd, LOCK_PASSWORD));
            }
        }
    }
}

fn terminate_attempt(hwnd: HWND, state: &mut LockScreenState) {
    match request(
        state.client,
        "terminate",
        json!({"profile_id": state.profile_id}),
    ) {
        Ok(_) => {
            state.outcome = Some(LockScreenOutcome::Terminated);
            // SAFETY: closing the lock screen after terminating the sandbox.
            unsafe {
                DestroyWindow(hwnd);
            }
        }
        Err(error) => {
            win::set_text(
                win::hwnd_from_id(hwnd, LOCK_ERROR),
                &format!("Terminate sandbox failed: {}", error.message),
            );
        }
    }
}
