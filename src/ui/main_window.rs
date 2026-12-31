#![cfg(windows)]

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use serde_json::{Value, json};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, ClientToScreen, CreatePen, DT_CALCRECT, DT_CENTER, DT_NOPREFIX, DT_SINGLELINE,
    DT_VCENTER, DeleteObject, DrawFocusRect, DrawTextW, EndPaint, FillRect, GetDC, GetStockObject,
    InvalidateRect, NULL_PEN, PAINTSTRUCT, PS_SOLID, ReleaseDC, RoundRect, SelectObject, SetBkMode,
    SetTextColor, TRANSPARENT,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::SystemServices::{
    SS_CENTER, SS_CENTERIMAGE, SS_ENDELLIPSIS, SS_NOPREFIX,
};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_OVERWRITEPROMPT,
    OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Controls::{
    CDDS_ITEMPOSTPAINT, CDDS_ITEMPREPAINT, CDDS_PREPAINT, CDDS_SUBITEM, CDIS_SELECTED,
    CDRF_DODEFAULT, CDRF_NEWFONT, CDRF_NOTIFYITEMDRAW, CDRF_NOTIFYPOSTPAINT,
    CDRF_NOTIFYSUBITEMDRAW, DRAWITEMSTRUCT, EM_GETSEL, EM_SETSEL, ICC_LISTVIEW_CLASSES,
    ICC_STANDARD_CLASSES, ILC_COLOR32, INITCOMMONCONTROLSEX, ImageList_Create, ImageList_Destroy,
    InitCommonControlsEx, LVCOLUMNW, LVIF_STATE, LVIF_TEXT, LVIR_BOUNDS, LVIS_FOCUSED,
    LVIS_SELECTED, LVITEMW, LVM_DELETEALLITEMS, LVM_ENSUREVISIBLE, LVM_GETHEADER, LVM_GETITEMRECT,
    LVM_GETITEMSTATE, LVM_GETNEXTITEM, LVM_GETTOPINDEX, LVM_INSERTCOLUMNW, LVM_INSERTITEMW,
    LVM_SETBKCOLOR, LVM_SETCOLUMNWIDTH, LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETIMAGELIST,
    LVM_SETITEMSTATE, LVM_SETITEMTEXTW, LVM_SETTEXTBKCOLOR, LVM_SETTEXTCOLOR, LVN_ITEMCHANGED,
    LVNI_SELECTED, LVS_EX_DOUBLEBUFFER, LVS_EX_FULLROWSELECT, LVS_EX_INFOTIP, LVS_REPORT,
    LVS_SHOWSELALWAYS, LVS_SINGLESEL, LVSIL_SMALL, NM_CLICK, NM_CUSTOMDRAW, NM_DBLCLK, NM_RCLICK,
    NMHDR, NMITEMACTIVATE, NMLISTVIEW, NMLVCUSTOMDRAW, ODS_DISABLED, ODS_FOCUS, ODS_GRAYED,
    ODS_SELECTED, ODT_BUTTON, TOOLTIPS_CLASSW, TTF_IDISHWND, TTF_SUBCLASS, TTM_ADDTOOLW,
    TTS_ALWAYSTIP, TTS_NOPREFIX, TTTOOLINFOW,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, IsWindowEnabled, SetFocus, VK_CONTROL, VK_MENU,
};
use windows_sys::Win32::UI::Shell::{
    BIF_NEWDIALOGSTYLE, BIF_RETURNONLYFSDIRS, BROWSEINFOW, SHBrowseForFolderW, SHGetPathFromIDListW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRectEx, AppendMenuW, BM_GETCHECK, BM_GETSTATE, BM_SETCHECK, BN_CLICKED,
    BS_AUTOCHECKBOX, BS_AUTORADIOBUTTON, BS_DEFPUSHBUTTON, BS_OWNERDRAW, BS_PUSHBUTTON, BST_FOCUS,
    BST_PUSHED, BringWindowToTop, CB_ADDSTRING, CB_GETCURSEL, CB_SETCURSEL, CBN_SELCHANGE,
    CBS_DROPDOWNLIST, CW_USEDEFAULT, CallWindowProcW, CreateMenu, CreatePopupMenu, CreateWindowExW,
    DestroyMenu, DestroyWindow, DispatchMessageW, DrawMenuBar, EN_CHANGE, ES_AUTOHSCROLL,
    ES_AUTOVSCROLL, ES_MULTILINE, ES_PASSWORD, ES_READONLY, ES_WANTRETURN, EnableMenuItem,
    GW_CHILD, GW_HWNDNEXT, GWL_STYLE, GWLP_USERDATA, GWLP_WNDPROC, GetClassNameW, GetClientRect,
    GetCursorPos, GetDlgCtrlID, GetMenu, GetMessageW, GetSubMenu, GetWindow, GetWindowLongPtrW,
    GetWindowRect, GetWindowTextLengthW, IDYES, IsDialogMessageW, IsIconic, IsWindowVisible,
    KillTimer, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK, MB_SETFOREGROUND,
    MB_TOPMOST, MB_YESNO, MF_BYCOMMAND, MF_ENABLED, MF_GRAYED, MF_POPUP, MF_SEPARATOR, MF_STRING,
    MINMAXINFO, MessageBoxW, PostQuitMessage, SW_HIDE, SW_RESTORE, SW_SHOW, SWP_NOACTIVATE,
    SWP_NOZORDER, SendMessageW, SetForegroundWindow, SetMenu, SetTimer, SetWindowLongPtrW,
    SetWindowPos, ShowWindow, TPM_LEFTALIGN, TPM_NONOTIFY, TPM_RETURNCMD, TPM_TOPALIGN,
    TrackPopupMenuEx, TranslateMessage, WM_CLEAR, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU, WM_COPY,
    WM_CTLCOLORSTATIC, WM_CUT, WM_DESTROY, WM_DPICHANGED, WM_DRAWITEM, WM_ENABLE, WM_ERASEBKGND,
    WM_GETFONT, WM_GETMINMAXINFO, WM_KEYDOWN, WM_KILLFOCUS, WM_NCPAINT, WM_NOTIFY, WM_PAINT,
    WM_PASTE, WM_RBUTTONUP, WM_SETFOCUS, WM_SIZE, WM_TIMER, WM_UNDO, WS_BORDER, WS_CAPTION,
    WS_CHILD, WS_CLIPCHILDREN, WS_EX_CONTROLPARENT, WS_EX_DLGMODALFRAME, WS_GROUP,
    WS_OVERLAPPEDWINDOW, WS_POPUP, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

use crate::model::{IdentityMode, Instance, InstanceState, LaunchMode, NetworkPolicy, Profile};
use crate::remote::remote_url;
use crate::ui::win;
use crate::ui::{
    ADD_APPLICATION, APPLOCK, BEST_EFFORT_DISCLAIMER, CHANGE_IDENTITY_MODE, DEDICATED_USER,
    DELETE_SANDBOX_DATA, DELETE_WINDOWS_USER, IDLE_TIMEOUT_MINUTES, LAUNCHER_ONLY,
    LOADING_APPLICATIONS, NO_APPLICATIONS, ProfileForm, RESET_SANDBOX_DATA, SHARED_IDENTITY,
    UiClient, error_message, profile_identity_badge, profile_mode_badge,
};

const CLASS_NAME: &str = "HuskMainWindow";
const TIMER_ID: usize = 1;

const IDC_LIST: i32 = 100;
const IDC_STATUS: i32 = 101;
const IDC_DISCLAIMER: i32 = 102;
const IDC_ADD: i32 = 110;
const IDC_EDIT: i32 = 111;
const IDC_REMOVE: i32 = 112;
const IDC_VFS: i32 = 113;
const IDC_CHANGE_IDENTITY: i32 = 114;
const IDC_ALLOWED_USERS: i32 = 115;
const IDC_RESET: i32 = 116;
const IDC_DELETE: i32 = 117;
const IDC_LAUNCH: i32 = 120;
const IDC_TERMINATE: i32 = 121;
const IDC_SWITCH: i32 = 122;
const IDC_LOCK: i32 = 123;
const IDC_RETRY: i32 = 124;
const IDC_BACKUP: i32 = 125;
const IDC_RESTORE: i32 = 126;
const IDC_SETTINGS: i32 = 127;
const IDC_COPY_URL: i32 = 128;
const IDC_MORE: i32 = 129;

const IDC_DETAIL_NAME: i32 = 130;
const IDC_DETAIL_STATE: i32 = 131;
const IDC_DETAIL_ISOLATION: i32 = 132;
const IDC_DETAIL_NETWORK: i32 = 133;
const IDC_DETAIL_EXECUTABLE: i32 = 134;
const IDC_DETAIL_PATHS: i32 = 135;
const IDC_DETAIL_SANDBOX: i32 = 136;
const IDC_DETAIL_URL: i32 = 137;
const IDC_DETAIL_NAME_LABEL: i32 = 140;
const IDC_DETAIL_STATE_LABEL: i32 = 141;
const IDC_DETAIL_ISOLATION_LABEL: i32 = 142;
const IDC_DETAIL_NETWORK_LABEL: i32 = 143;
const IDC_DETAIL_EXECUTABLE_LABEL: i32 = 144;
const IDC_DETAIL_PATHS_LABEL: i32 = 145;
const IDC_DETAIL_SANDBOX_LABEL: i32 = 146;
const IDC_DETAIL_URL_LABEL: i32 = 147;

const IDC_LABEL_LAUNCH: i32 = 150;
const IDC_LABEL_TERMINATE: i32 = 151;
const IDC_LABEL_ADD: i32 = 152;
const IDC_LABEL_BACKUP: i32 = 153;
const IDC_LABEL_RESTORE: i32 = 154;
const IDC_LABEL_REMOVE: i32 = 155;
const IDC_LABEL_MORE: i32 = 156;

const COLUMN_NAME: i32 = 0;
const COLUMN_PUBLISHER: i32 = 1;
const COLUMN_EXECUTABLE: i32 = 2;
const COLUMN_ISOLATION: i32 = 3;
const COLUMN_IDENTITY: i32 = 4;
const COLUMN_NETWORK: i32 = 5;
const COLUMN_STATE: i32 = 6;
const COLUMN_ACTIONS: i32 = 7;

const STATE_COLUMN: i32 = COLUMN_STATE;
const ACTIONS_COLUMN: i32 = COLUMN_ACTIONS;

const DLG_OK: i32 = 1;
const DLG_CANCEL: i32 = 2;
const DLG_ERROR: i32 = 3;

const PF_NAME: i32 = 20;
const PF_EXECUTABLE: i32 = 21;
const PF_BROWSE: i32 = 22;
const PF_APP_ID: i32 = 23;
const PF_PROCESS_NAMES: i32 = 24;
const PF_HELPERS: i32 = 25;
const PF_MODE_ISOLATED: i32 = 30;
const PF_MODE_LAUNCHER: i32 = 31;
const PF_ID_DEDICATED: i32 = 32;
const PF_ID_SHARED: i32 = 33;
const PF_NETWORK: i32 = 34;
const PF_PERMITTED: i32 = 35;
const PF_APPLOCK: i32 = 36;
const PF_TIMEOUT: i32 = 37;
const PF_WARNING: i32 = 38;
const PF_ERROR: i32 = 39;
const PF_ENDPOINTS: i32 = 40;
const PF_RUNTIME_DLLS: i32 = 41;
const PF_DETECT_DLLS: i32 = 42;
const PF_PERMITTED_ADD_FILE: i32 = 43;
const PF_PERMITTED_ADD_FOLDER: i32 = 44;

const DESTRUCTIVE_CHECK: i32 = 50;

const IDENTITY_DEDICATED: i32 = 60;
const IDENTITY_SHARED: i32 = 61;

const SETTINGS_BIND: i32 = 80;
const SETTINGS_BASE: i32 = 81;

struct AppState {
    client: Option<UiClient>,
    owner: String,
    api_bind: String,
    remote_base_url: String,
    allowed_windows_users: Vec<String>,
    profiles: Vec<Profile>,
    instances: Vec<Instance>,
    grant_expires_at: Option<u64>,
    loading: bool,
    error: Option<String>,
    busy: bool,
    tooltip_texts: Vec<Vec<u16>>,
}

impl AppState {
    fn new() -> Self {
        Self {
            client: None,
            owner: String::new(),
            api_bind: "127.0.0.1:8765".to_string(),
            remote_base_url: String::new(),
            allowed_windows_users: Vec::new(),
            profiles: Vec::new(),
            instances: Vec::new(),
            grant_expires_at: None,
            loading: true,
            error: None,
            busy: false,
            tooltip_texts: Vec::new(),
        }
    }
}

pub fn run() -> Result<(), String> {
    #[cfg(windows)]
    {
        // ComCtl32 v6 is activated by the embedded application manifest; initialize the
        // standard and ListView control classes explicitly for Server 2016/1607 reliability.
        let common_controls = INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_STANDARD_CLASSES | ICC_LISTVIEW_CLASSES,
        };
        // SAFETY: common_controls is initialized with its size and valid class flags.
        unsafe {
            InitCommonControlsEx(&common_controls);
        }
        win::register_class(CLASS_NAME, Some(main_wndproc))?;
        let title = crate::wide("Husk");
        // SAFETY: class is registered and the remaining pointers are null or valid UTF-16.
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_CONTROLPARENT,
                crate::wide(CLASS_NAME).as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPEDWINDOW,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                680,
                450,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win::module_handle(),
                std::ptr::null(),
            )
        };
        if hwnd.is_null() {
            return Err(format!(
                "cannot create main window: {}",
                std::io::Error::last_os_error()
            ));
        }
        win::apply_window_framing(hwnd);
        let state = Box::into_raw(Box::new(AppState::new()));
        win::set_user_data(hwnd, state as isize);
        create_main_controls(hwnd, unsafe { &mut *state });
        layout_main(hwnd);
        win::show(hwnd);
        connect_and_load(hwnd, unsafe { &mut *state });
        // SAFETY: main window handle is live; timer posts WM_TIMER for service polling.
        unsafe {
            SetTimer(hwnd, TIMER_ID, 1000, None);
        }

        let mut msg: windows_sys::Win32::UI::WindowsAndMessaging::MSG =
            unsafe { std::mem::zeroed() };
        // SAFETY: standard Win32 message pump for the main window.
        unsafe {
            loop {
                let result = GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0);
                if result <= 0 {
                    break;
                }
                if IsDialogMessageW(hwnd, &msg) == 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            drop(Box::from_raw(state));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Err("husk UI is only supported on Windows".into())
    }
}

fn create_tooltip(owner: HWND) -> HWND {
    // SAFETY: the tooltips common control class was initialized by InitCommonControlsEx; owner
    // is the live main window.
    unsafe {
        CreateWindowExW(
            0,
            TOOLTIPS_CLASSW,
            std::ptr::null(),
            WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            owner,
            std::ptr::null_mut(),
            win::module_handle(),
            std::ptr::null(),
        )
    }
}

fn attach_tooltip(
    owner: HWND,
    tooltip: HWND,
    button: HWND,
    text: &str,
    storage: &mut Vec<Vec<u16>>,
) {
    if tooltip.is_null() || button.is_null() {
        return;
    }
    storage.push(crate::wide(text));
    let text_ptr = storage
        .last_mut()
        .map_or(std::ptr::null_mut(), |buffer| buffer.as_mut_ptr());
    let mut tool = TTTOOLINFOW {
        cbSize: std::mem::size_of::<TTTOOLINFOW>() as u32,
        uFlags: TTF_IDISHWND | TTF_SUBCLASS,
        hwnd: owner,
        uId: button as usize,
        lpszText: text_ptr,
        ..Default::default()
    };
    // SAFETY: tooltip and button are live controls; TTM_ADDTOOLW copies the tool description.
    unsafe {
        SendMessageW(
            tooltip,
            TTM_ADDTOOLW,
            0,
            &mut tool as *mut TTTOOLINFOW as isize,
        );
    }
}

fn create_main_controls(hwnd: HWND, app: &mut AppState) {
    let list_style = WS_CHILD
        | WS_VISIBLE
        | WS_TABSTOP
        | WS_VSCROLL
        | LVS_REPORT
        | LVS_SINGLESEL
        | LVS_SHOWSELALWAYS;
    let list = win::child(
        hwnd,
        "SysListView32",
        "",
        list_style,
        0,
        IDC_LIST,
        0,
        0,
        10,
        10,
    );
    configure_application_list(list);
    for (index, (title, width)) in [
        ("Name", 88),
        ("App ID", 80),
        ("Executable", 0),
        ("Mode", 68),
        ("Identity", 66),
        ("Net", 52),
        ("State", 72),
        ("Menu", 54),
    ]
    .iter()
    .enumerate()
    {
        list_add_column(list, index as i32, title, win::dpi_scale(hwnd, *width));
    }
    let status = win::child(
        hwnd,
        "STATIC",
        LOADING_APPLICATIONS,
        WS_CHILD | WS_VISIBLE | SS_NOPREFIX | SS_CENTERIMAGE | SS_ENDELLIPSIS,
        0,
        IDC_STATUS,
        0,
        0,
        10,
        10,
    );
    win::set_font_role(status, win::FontRole::Body);
    for (label_id, text) in [
        (IDC_DETAIL_NAME_LABEL, "Name"),
        (IDC_DETAIL_STATE_LABEL, "State"),
        (IDC_DETAIL_ISOLATION_LABEL, "Isolation"),
        (IDC_DETAIL_NETWORK_LABEL, "Network"),
        (IDC_DETAIL_EXECUTABLE_LABEL, "Executable"),
        (IDC_DETAIL_PATHS_LABEL, "Paths"),
        (IDC_DETAIL_SANDBOX_LABEL, "Sandbox ID"),
        (IDC_DETAIL_URL_LABEL, "URL"),
    ] {
        let control = win::child(
            hwnd,
            "STATIC",
            text,
            WS_CHILD | WS_VISIBLE | SS_NOPREFIX | SS_ENDELLIPSIS | SS_CENTERIMAGE,
            0,
            label_id,
            0,
            0,
            10,
            10,
        );
        win::set_font_role(control, win::FontRole::Small);
    }
    for (value_id, text, mono) in [
        (
            IDC_DETAIL_NAME,
            "Select an application to view details.",
            false,
        ),
        (IDC_DETAIL_STATE, "", false),
        (IDC_DETAIL_ISOLATION, "", false),
        (IDC_DETAIL_NETWORK, "", false),
        (IDC_DETAIL_EXECUTABLE, "", false),
        (IDC_DETAIL_PATHS, "", false),
        (IDC_DETAIL_SANDBOX, "", true),
        (IDC_DETAIL_URL, "", true),
    ] {
        let control = win::child(
            hwnd,
            "STATIC",
            text,
            WS_CHILD | WS_VISIBLE | SS_NOPREFIX | SS_ENDELLIPSIS | SS_CENTERIMAGE,
            0,
            value_id,
            0,
            0,
            10,
            10,
        );
        win::set_font_role(
            control,
            if mono {
                win::FontRole::Mono
            } else {
                win::FontRole::Small
            },
        );
    }
    let disclaimer = win::child(
        hwnd,
        "STATIC",
        BEST_EFFORT_DISCLAIMER,
        WS_CHILD | WS_VISIBLE | SS_NOPREFIX | SS_ENDELLIPSIS | SS_CENTERIMAGE,
        0,
        IDC_DISCLAIMER,
        0,
        0,
        10,
        10,
    );
    win::set_font_role(disclaimer, win::FontRole::Small);
    let tooltip = create_tooltip(hwnd);
    for (button_id, label_id, text, tip) in [
        (
            IDC_LAUNCH,
            IDC_LABEL_LAUNCH,
            "Launch",
            "Launch selected application",
        ),
        (
            IDC_TERMINATE,
            IDC_LABEL_TERMINATE,
            "Terminate",
            "Terminate running application",
        ),
        (IDC_ADD, IDC_LABEL_ADD, "Add", "Add application"),
        (IDC_BACKUP, IDC_LABEL_BACKUP, "Backup", "Backup sandbox"),
        (IDC_RESTORE, IDC_LABEL_RESTORE, "Restore", "Restore backup"),
        (IDC_REMOVE, IDC_LABEL_REMOVE, "Remove", "Remove application"),
        (
            IDC_MORE,
            IDC_LABEL_MORE,
            "More",
            "More actions: Explorer++ VFS, Copy VNC URL",
        ),
    ] {
        let label = win::child(
            hwnd,
            "STATIC",
            text,
            WS_CHILD | WS_VISIBLE | SS_CENTER | SS_NOPREFIX,
            0,
            label_id,
            0,
            0,
            10,
            10,
        );
        win::set_font_role(label, win::FontRole::Small);
        let button = action_button(hwnd, text, button_id);
        attach_tooltip(hwnd, tooltip, button, tip, &mut app.tooltip_texts);
    }
    let applications = menu_popup(&[
        (MF_STRING, IDC_ADD, "&Add application..."),
        (MF_SEPARATOR, 0, ""),
        (MF_STRING, IDC_BACKUP, "&Backup sandbox..."),
        (MF_STRING, IDC_RESTORE, "Restore &backup..."),
    ]);
    let sandbox = menu_popup(&[
        (MF_STRING, IDC_SETTINGS, "&Remote / API settings..."),
        (MF_SEPARATOR, 0, ""),
        (MF_STRING, IDC_ALLOWED_USERS, "Allowed Windows &users..."),
    ]);
    let menu = unsafe { CreateMenu() };
    if !menu.is_null() {
        let applications_wide = crate::wide("&Applications");
        let sandbox_wide = crate::wide("&Sandbox");
        // SAFETY: menu handles and strings are valid for the duration of the call.
        unsafe {
            AppendMenuW(
                menu,
                MF_POPUP,
                applications as usize,
                applications_wide.as_ptr(),
            );
            AppendMenuW(menu, MF_POPUP, sandbox as usize, sandbox_wide.as_ptr());
            SetMenu(hwnd, menu);
        }
    }
    action_button(hwnd, "Retry", IDC_RETRY);
}

fn menu_popup(items: &[(u32, i32, &str)]) -> *mut core::ffi::c_void {
    let menu = unsafe { CreatePopupMenu() };
    if menu.is_null() {
        return menu;
    }
    for (flags, id, label) in items {
        let label_wide = crate::wide(label);
        // SAFETY: popup menu is live and label is a temporary live CSS string.
        unsafe {
            AppendMenuW(
                menu,
                *flags,
                *id as usize,
                if *flags == MF_SEPARATOR {
                    std::ptr::null()
                } else {
                    label_wide.as_ptr()
                },
            );
        }
    }
    menu
}

#[derive(Clone, Copy)]
struct MainRects {
    status: RECT,
    retry: RECT,
    list: RECT,
    details_card: RECT,
    disclaimer: RECT,
    toolbar_y: i32,
    margin: i32,
}

fn main_rects(hwnd: HWND) -> MainRects {
    let (cw, ch) = win::client_size(hwnd);
    let s = |value: i32| win::dpi_scale(hwnd, value);
    let margin = s(8);
    let gap = s(6);
    let section_gap = s(4);
    let status_h = s(20);
    let toolbar_h = s(32) + s(2) + s(26);
    let details_h = s(72);
    let disclaimer_h = s(18);
    let retry_width = s(64);
    let toolbar_y = margin;
    let toolbar_bottom = toolbar_y + toolbar_h;
    let status_hwnd = win::hwnd_from_id(hwnd, IDC_STATUS);
    let retry_hwnd = win::hwnd_from_id(hwnd, IDC_RETRY);
    let status_visible = (!status_hwnd.is_null() && !win::get_text(status_hwnd).trim().is_empty())
        || (!retry_hwnd.is_null() && unsafe { IsWindowVisible(retry_hwnd) } != 0);
    let status_top = toolbar_bottom + section_gap;
    let status_bottom = status_top + if status_visible { status_h } else { 0 };
    let retry = RECT {
        left: cw - margin - retry_width,
        top: status_top,
        right: cw - margin,
        bottom: status_bottom,
    };
    let status = RECT {
        left: margin,
        top: status_top,
        right: (retry.left - gap).max(margin),
        bottom: status_top + status_h,
    };
    let list_top = if status_visible {
        status_bottom + section_gap
    } else {
        toolbar_bottom + gap
    };
    let disclaimer = RECT {
        left: margin,
        top: ch - s(6) - disclaimer_h,
        right: cw - margin,
        bottom: ch - s(6),
    };
    let details_bottom = disclaimer.top - gap;
    let details_card = RECT {
        left: margin,
        top: (details_bottom - details_h).max(list_top + s(88) + gap),
        right: cw - margin,
        bottom: details_bottom,
    };
    let list = RECT {
        left: margin,
        top: list_top,
        right: cw - margin,
        bottom: (details_card.top - gap).max(list_top + s(88)),
    };
    MainRects {
        status,
        retry,
        list,
        details_card,
        disclaimer,
        toolbar_y,
        margin,
    }
}

fn place_control(parent: HWND, id: i32, rect: RECT) {
    win::place(
        win::hwnd_from_id(parent, id),
        rect.left,
        rect.top,
        rect.right - rect.left,
        rect.bottom - rect.top,
    );
}

fn control_text_width(hwnd: HWND) -> i32 {
    if hwnd.is_null() {
        return 0;
    }
    let text = win::get_text(hwnd);
    let wide = crate::wide(&text);
    // SAFETY: hwnd is a live static control; GDI DC and font objects are restored/released.
    unsafe {
        let hdc = GetDC(hwnd);
        if hdc.is_null() {
            return 0;
        }
        let font = SendMessageW(hwnd, WM_GETFONT, 0, 0) as isize;
        let old_font = if font != 0 {
            SelectObject(hdc, font as _)
        } else {
            std::ptr::null_mut()
        };
        let mut rect = RECT::default();
        DrawTextW(
            hdc,
            wide.as_ptr(),
            -1,
            &mut rect,
            DT_SINGLELINE | DT_CALCRECT | DT_NOPREFIX,
        );
        if !old_font.is_null() {
            SelectObject(hdc, old_font);
        }
        ReleaseDC(hwnd, hdc);
        rect.right
    }
}

fn layout_main(hwnd: HWND) {
    let (cw, ch) = win::client_size(hwnd);
    if cw <= 0 || ch <= 0 {
        return;
    }
    let rects = main_rects(hwnd);
    let status_hwnd = win::hwnd_from_id(hwnd, IDC_STATUS);
    let retry_hwnd = win::hwnd_from_id(hwnd, IDC_RETRY);
    let status_visible = !status_hwnd.is_null()
        && (!win::get_text(status_hwnd).trim().is_empty()
            || (!retry_hwnd.is_null() && unsafe { IsWindowVisible(retry_hwnd) } != 0));
    show_window(status_hwnd, status_visible);
    place_control(hwnd, IDC_STATUS, rects.status);
    place_control(hwnd, IDC_RETRY, rects.retry);
    place_control(hwnd, IDC_LIST, rects.list);
    place_control(hwnd, IDC_DISCLAIMER, rects.disclaimer);
    resize_application_columns(
        win::hwnd_from_id(hwnd, IDC_LIST),
        rects.list.right - rects.list.left,
    );

    let s = |value: i32| win::dpi_scale(hwnd, value);
    let gap = s(4);
    let icon_size = s(32);
    let label_gap = s(2);
    let label_h = s(26);
    let toolbar_groups: [&[(i32, i32)]; 3] = [
        &[
            (IDC_LAUNCH, IDC_LABEL_LAUNCH),
            (IDC_TERMINATE, IDC_LABEL_TERMINATE),
        ],
        &[
            (IDC_ADD, IDC_LABEL_ADD),
            (IDC_BACKUP, IDC_LABEL_BACKUP),
            (IDC_RESTORE, IDC_LABEL_RESTORE),
            (IDC_REMOVE, IDC_LABEL_REMOVE),
        ],
        &[(IDC_MORE, IDC_LABEL_MORE)],
    ];
    let mut slot_x = rects.margin;
    for group in toolbar_groups.iter() {
        for &(button_id, label_id) in group.iter() {
            let label = win::hwnd_from_id(hwnd, label_id);
            let slot_w = (control_text_width(label) + s(4)).max(icon_size);
            win::place(
                win::hwnd_from_id(hwnd, button_id),
                slot_x + (slot_w - icon_size) / 2,
                rects.toolbar_y,
                icon_size,
                icon_size,
            );
            win::place(
                label,
                slot_x,
                rects.toolbar_y + icon_size + label_gap,
                slot_w,
                label_h,
            );
            slot_x += slot_w + gap;
        }
    }

    let detail_pairs = [
        (IDC_DETAIL_NAME_LABEL, IDC_DETAIL_NAME),
        (IDC_DETAIL_STATE_LABEL, IDC_DETAIL_STATE),
        (IDC_DETAIL_ISOLATION_LABEL, IDC_DETAIL_ISOLATION),
        (IDC_DETAIL_NETWORK_LABEL, IDC_DETAIL_NETWORK),
        (IDC_DETAIL_EXECUTABLE_LABEL, IDC_DETAIL_EXECUTABLE),
        (IDC_DETAIL_PATHS_LABEL, IDC_DETAIL_PATHS),
        (IDC_DETAIL_SANDBOX_LABEL, IDC_DETAIL_SANDBOX),
        (IDC_DETAIL_URL_LABEL, IDC_DETAIL_URL),
    ];
    let card = rects.details_card;
    let inset_x = s(10);
    let inset_y = s(6);
    let column_gap = s(12);
    let label_w = s(64);
    let value_gap = s(4);
    let row_h = s(15);
    let inner_w = card.right - card.left - inset_x * 2;
    let column_w = ((inner_w - column_gap) / 2).max(s(120));
    for (index, (label_id, value_id)) in detail_pairs.iter().enumerate() {
        let column = (index / 4) as i32;
        let row = (index % 4) as i32;
        let column_x = card.left + inset_x + column * (column_w + column_gap);
        let y = card.top + inset_y + row * row_h;
        win::place(
            win::hwnd_from_id(hwnd, *label_id),
            column_x,
            y,
            label_w,
            row_h,
        );
        win::place(
            win::hwnd_from_id(hwnd, *value_id),
            column_x + label_w + value_gap,
            y,
            column_w - label_w - value_gap,
            row_h,
        );
    }
}

fn paint_main_window(hwnd: HWND) {
    let mut paint: PAINTSTRUCT = unsafe { std::mem::zeroed() };
    // SAFETY: hwnd is live; BeginPaint/EndPaint are balanced around GDI drawing.
    let hdc = unsafe { BeginPaint(hwnd, &mut paint) };
    if hdc.is_null() {
        return;
    }
    let (cw, ch) = win::client_size(hwnd);
    let client = RECT {
        left: 0,
        top: 0,
        right: cw,
        bottom: ch,
    };
    let rects = main_rects(hwnd);
    let radius = win::dpi_scale(hwnd, 8);
    // SAFETY: cached GDI brushes/pens are live for the process; objects are restored/deleted.
    unsafe {
        FillRect(hdc, &client, win::solid_brush(win::THEME_BG) as _);
        let pen = CreatePen(PS_SOLID, 1, win::THEME_LINE);
        let old_brush = SelectObject(hdc, win::solid_brush(win::THEME_SURFACE) as _);
        let old_pen = if pen.is_null() {
            SelectObject(hdc, GetStockObject(NULL_PEN))
        } else {
            SelectObject(hdc, pen as _)
        };
        RoundRect(
            hdc,
            rects.details_card.left,
            rects.details_card.top,
            rects.details_card.right,
            rects.details_card.bottom,
            radius,
            radius,
        );
        SelectObject(hdc, old_brush);
        SelectObject(hdc, old_pen);
        if !pen.is_null() {
            DeleteObject(pen as _);
        }
        EndPaint(hwnd, &paint);
    }
}

fn configure_application_list(list: HWND) {
    // SAFETY: list is a live ListView control; all messages use documented wParam/lParam.
    unsafe {
        SendMessageW(
            list,
            LVM_SETEXTENDEDLISTVIEWSTYLE,
            0,
            (LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_INFOTIP) as isize,
        );
        SendMessageW(list, LVM_SETBKCOLOR, 0, win::THEME_SURFACE as isize);
        SendMessageW(list, LVM_SETTEXTBKCOLOR, 0, win::THEME_SURFACE as isize);
        SendMessageW(list, LVM_SETTEXTCOLOR, 0, win::THEME_TEXT as isize);
        let header = SendMessageW(list, LVM_GETHEADER, 0, 0) as HWND;
        if !header.is_null() {
            win::set_font_role(header, win::FontRole::Strong);
        }
    }
    set_list_row_height(list);
}

static LIST_IMAGES: OnceLock<Mutex<HashMap<isize, isize>>> = OnceLock::new();

fn set_list_row_height(list: HWND) {
    let height = win::dpi_scale(list, 28).max(1);
    let images = unsafe { ImageList_Create(1, height, ILC_COLOR32, 1, 1) };
    if images == 0 {
        return;
    }
    let old = {
        let map = LIST_IMAGES.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = map.lock().unwrap_or_else(|error| error.into_inner());
        guard.insert(list as isize, images)
    };
    // SAFETY: list is live and images is a live image list handle.
    unsafe {
        SendMessageW(
            list,
            LVM_SETIMAGELIST,
            LVSIL_SMALL as usize,
            images as isize,
        );
        if let Some(old) = old {
            ImageList_Destroy(old);
        }
    }
}

fn clear_list_row_height(list: HWND) {
    let old = LIST_IMAGES.get().and_then(|map| {
        map.lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&(list as isize))
    });
    if let Some(old) = old {
        // SAFETY: list is live during WM_DESTROY; image list is no longer referenced.
        unsafe {
            SendMessageW(list, LVM_SETIMAGELIST, LVSIL_SMALL as usize, 0);
            ImageList_Destroy(old);
        }
    }
}

fn resize_application_columns(list: HWND, width: i32) {
    if list.is_null() {
        return;
    }
    let s = |value: i32| win::dpi_scale(list, value);
    let fixed: [(i32, i32); 7] = [
        (COLUMN_NAME, s(88)),
        (COLUMN_PUBLISHER, s(80)),
        (COLUMN_ISOLATION, s(68)),
        (COLUMN_IDENTITY, s(66)),
        (COLUMN_NETWORK, s(52)),
        (COLUMN_STATE, s(72)),
        (COLUMN_ACTIONS, s(54)),
    ];
    let fixed_total: i32 = fixed.iter().map(|(_, column_width)| *column_width).sum();
    for (column, column_width) in fixed {
        // SAFETY: list is live and column is a valid report-view column index.
        unsafe {
            SendMessageW(
                list,
                LVM_SETCOLUMNWIDTH,
                column as usize,
                column_width as isize,
            );
        }
    }
    let executable = (width - fixed_total).max(s(96));
    // SAFETY: list is live and COLUMN_EXECUTABLE is a valid report-view column index.
    unsafe {
        SendMessageW(
            list,
            LVM_SETCOLUMNWIDTH,
            COLUMN_EXECUTABLE as usize,
            executable as isize,
        );
    }
}

fn list_add_column(list: HWND, index: i32, title: &str, width: i32) {
    let mut title_wide = crate::wide(title);
    let column = LVCOLUMNW {
        mask: windows_sys::Win32::UI::Controls::LVCF_TEXT
            | windows_sys::Win32::UI::Controls::LVCF_WIDTH,
        cx: width,
        pszText: title_wide.as_mut_ptr(),
        ..Default::default()
    };
    // SAFETY: column and title buffer stay alive for the synchronous message.
    unsafe {
        SendMessageW(
            list,
            LVM_INSERTCOLUMNW,
            index as usize,
            &column as *const LVCOLUMNW as isize,
        );
    }
}

fn list_add_row(list: HWND, row: i32, cells: &[String]) {
    if cells.is_empty() {
        return;
    }
    let mut wide_cells: Vec<Vec<u16>> = cells.iter().map(|cell| crate::wide(cell)).collect();
    let item = LVITEMW {
        mask: LVIF_TEXT,
        iItem: row,
        iSubItem: 0,
        pszText: wide_cells[0].as_mut_ptr(),
        ..Default::default()
    };
    // SAFETY: cells stay alive for the synchronous list-view messages.
    unsafe {
        SendMessageW(list, LVM_INSERTITEMW, 0, &item as *const LVITEMW as isize);
        for (sub_item, cell) in wide_cells.iter_mut().enumerate().skip(1) {
            let sub = LVITEMW {
                iSubItem: sub_item as i32,
                pszText: cell.as_mut_ptr(),
                ..Default::default()
            };
            SendMessageW(
                list,
                LVM_SETITEMTEXTW,
                row as usize,
                &sub as *const LVITEMW as isize,
            );
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActionTone {
    Primary,
    Secondary,
    Danger,
}

fn action_tone(id: i32) -> ActionTone {
    match id {
        IDC_LAUNCH => ActionTone::Primary,
        IDC_TERMINATE | IDC_REMOVE => ActionTone::Danger,
        _ => ActionTone::Secondary,
    }
}

fn button_icon(id: i32) -> Option<win::IconKind> {
    match id {
        IDC_LAUNCH => Some(win::IconKind::Play),
        IDC_TERMINATE => Some(win::IconKind::Stop),
        IDC_ADD => Some(win::IconKind::Plus),
        IDC_BACKUP => Some(win::IconKind::Backup),
        IDC_RESTORE => Some(win::IconKind::Restore),
        IDC_REMOVE => Some(win::IconKind::Trash),
        IDC_MORE => Some(win::IconKind::More),
        _ => None,
    }
}

fn action_label_id(id: i32) -> Option<i32> {
    match id {
        IDC_LAUNCH => Some(IDC_LABEL_LAUNCH),
        IDC_TERMINATE => Some(IDC_LABEL_TERMINATE),
        IDC_ADD => Some(IDC_LABEL_ADD),
        IDC_BACKUP => Some(IDC_LABEL_BACKUP),
        IDC_RESTORE => Some(IDC_LABEL_RESTORE),
        IDC_REMOVE => Some(IDC_LABEL_REMOVE),
        IDC_MORE => Some(IDC_LABEL_MORE),
        _ => None,
    }
}

fn draw_action_button(lparam: LPARAM) -> LRESULT {
    let item = lparam as *const DRAWITEMSTRUCT;
    if item.is_null() {
        return 0;
    }
    // SAFETY: lparam is a live DRAWITEMSTRUCT supplied for the owner-draw button.
    let item = unsafe { &*item };
    if item.CtlType != ODT_BUTTON {
        return 0;
    }
    let disabled = item.itemState & (ODS_DISABLED | ODS_GRAYED) != 0;
    let pressed = item.itemState & ODS_SELECTED != 0;
    let (background, border, foreground) = if disabled {
        (
            win::THEME_DISABLED_BG,
            win::THEME_LINE,
            win::THEME_DISABLED_TEXT,
        )
    } else {
        match action_tone(item.CtlID as i32) {
            ActionTone::Primary => {
                if pressed {
                    (
                        win::THEME_ACCENT_PRESSED,
                        win::THEME_ACCENT_PRESSED,
                        win::THEME_SURFACE,
                    )
                } else {
                    (win::THEME_ACCENT, win::THEME_ACCENT, win::THEME_SURFACE)
                }
            }
            ActionTone::Danger => {
                if pressed {
                    (
                        win::THEME_DANGER_SOFT,
                        win::THEME_DANGER_BORDER,
                        win::THEME_DANGER,
                    )
                } else {
                    (
                        win::THEME_SURFACE,
                        win::THEME_DANGER_BORDER,
                        win::THEME_DANGER,
                    )
                }
            }
            ActionTone::Secondary => {
                if pressed {
                    (win::THEME_LINE, win::THEME_BORDER, win::THEME_TEXT)
                } else {
                    (win::THEME_SURFACE, win::THEME_BORDER, win::THEME_TEXT)
                }
            }
        }
    };
    let radius = win::dpi_scale(item.hwndItem, 7);
    let text = win::get_text(item.hwndItem);
    let text_wide = crate::wide(&text);
    // SAFETY: item.hDC, item.rcItem, and item.hwndItem are supplied by WM_DRAWITEM.
    unsafe {
        let brush = win::solid_brush(background);
        let pen = CreatePen(PS_SOLID, 1, border);
        let old_brush = SelectObject(item.hDC, brush as _);
        let old_pen = if pen.is_null() {
            SelectObject(item.hDC, GetStockObject(NULL_PEN))
        } else {
            SelectObject(item.hDC, pen as _)
        };
        RoundRect(
            item.hDC,
            item.rcItem.left,
            item.rcItem.top,
            item.rcItem.right,
            item.rcItem.bottom,
            radius,
            radius,
        );
        SelectObject(item.hDC, old_brush);
        SelectObject(item.hDC, old_pen);
        if !pen.is_null() {
            DeleteObject(pen as _);
        }
        SetBkMode(item.hDC, TRANSPARENT as i32);
        SetTextColor(item.hDC, foreground);
        if let Some(icon) = button_icon(item.CtlID as i32) {
            let width = item.rcItem.right - item.rcItem.left;
            let height = item.rcItem.bottom - item.rcItem.top;
            let icon_size = (width.min(height) * 50 / 100).max(8);
            let center_x = (item.rcItem.left + item.rcItem.right) / 2;
            let center_y = (item.rcItem.top + item.rcItem.bottom) / 2;
            win::draw_icon(item.hDC, icon, center_x, center_y, icon_size, foreground);
        } else {
            let font = SendMessageW(item.hwndItem, WM_GETFONT, 0, 0) as isize;
            let old_font = if font != 0 {
                SelectObject(item.hDC, font as _)
            } else {
                SelectObject(
                    item.hDC,
                    win::ui_font(win::dpi_for_window(item.hwndItem), win::FontRole::Strong) as _,
                )
            };
            let mut text_rect = item.rcItem;
            if pressed {
                text_rect.top += 1;
                text_rect.bottom += 1;
            }
            DrawTextW(
                item.hDC,
                text_wide.as_ptr(),
                -1,
                &mut text_rect,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
            );
            SelectObject(item.hDC, old_font);
        }
        if item.itemState & ODS_FOCUS != 0 && !disabled {
            let mut focus = item.rcItem;
            focus.left += 3;
            focus.top += 3;
            focus.right -= 3;
            focus.bottom -= 3;
            DrawFocusRect(item.hDC, &focus);
        }
    }
    1
}

fn instance_text_color(state: &str) -> u32 {
    match state {
        "Running" => win::THEME_SUCCESS,
        "Minimized" => win::THEME_WARNING,
        "Terminated as unauthorized" => win::THEME_DANGER,
        _ => win::THEME_MUTED,
    }
}

fn instance_row_color(state: &str) -> u32 {
    match state {
        "Running" => win::THEME_SUCCESS_SOFT,
        "Minimized" => win::THEME_WARNING_SOFT,
        "Terminated as unauthorized" => win::THEME_DANGER_TINT,
        _ => win::THEME_SURFACE,
    }
}

fn list_item_selected(list: HWND, row: usize) -> bool {
    // SAFETY: list is live; LVM_GETITEMSTATE returns the requested state bits.
    let state = unsafe { SendMessageW(list, LVM_GETITEMSTATE, row, LVIS_SELECTED as isize) } as u32;
    state & LVIS_SELECTED != 0
}

fn handle_application_custom_draw(lparam: LPARAM, app: &AppState) -> LRESULT {
    // SAFETY: lparam is a live NMLVCUSTOMDRAW for the ListView's NM_CUSTOMDRAW notification.
    let draw = unsafe { &mut *(lparam as *mut NMLVCUSTOMDRAW) };
    let stage = draw.nmcd.dwDrawStage;
    if stage == CDDS_PREPAINT {
        return CDRF_NOTIFYITEMDRAW as LRESULT;
    }
    if stage == CDDS_ITEMPREPAINT {
        let list = draw.nmcd.hdr.hwndFrom;
        let row = draw.nmcd.dwItemSpec;
        let selected = draw.nmcd.uItemState & CDIS_SELECTED != 0 || list_item_selected(list, row);
        if !selected && let Some(profile) = app.profiles.get(row) {
            let state = instance_state_for(app, &profile.id);
            draw.clrTextBk = instance_row_color(state);
            return (CDRF_NEWFONT | CDRF_NOTIFYSUBITEMDRAW | CDRF_NOTIFYPOSTPAINT) as LRESULT;
        }
        return (CDRF_NOTIFYSUBITEMDRAW | CDRF_NOTIFYPOSTPAINT) as LRESULT;
    }
    if stage & CDDS_SUBITEM != 0 && stage & CDDS_ITEMPREPAINT != 0 {
        let list = draw.nmcd.hdr.hwndFrom;
        let row = draw.nmcd.dwItemSpec;
        let selected = draw.nmcd.uItemState & CDIS_SELECTED != 0 || list_item_selected(list, row);
        if !selected && let Some(profile) = app.profiles.get(row) {
            let state = instance_state_for(app, &profile.id);
            draw.clrTextBk = instance_row_color(state);
            if draw.iSubItem == STATE_COLUMN {
                draw.clrText = instance_text_color(state);
            } else if draw.iSubItem == ACTIONS_COLUMN {
                draw.clrText = win::THEME_ACCENT;
            }
            return CDRF_NEWFONT as LRESULT;
        }
        return CDRF_DODEFAULT as LRESULT;
    }
    if stage == CDDS_ITEMPOSTPAINT {
        let list = draw.nmcd.hdr.hwndFrom;
        let row = draw.nmcd.dwItemSpec as i32;
        if row >= 0 {
            let mut item_rect = RECT {
                left: LVIR_BOUNDS as i32,
                ..Default::default()
            };
            // SAFETY: list is live; item_rect is an in/out RECT for LVM_GETITEMRECT.
            let ok = unsafe {
                SendMessageW(
                    list,
                    LVM_GETITEMRECT,
                    row as usize,
                    &mut item_rect as *mut RECT as isize,
                )
            };
            if ok != 0 {
                let (width, _) = win::client_size(list);
                let line = RECT {
                    left: 0,
                    top: item_rect.bottom - 1,
                    right: width,
                    bottom: item_rect.bottom,
                };
                if line.top >= item_rect.top {
                    let selected = draw.nmcd.uItemState & CDIS_SELECTED != 0
                        || list_item_selected(list, row as usize);
                    let color = if selected {
                        win::THEME_ACCENT_SOFT
                    } else {
                        win::THEME_LINE
                    };
                    // SAFETY: hdc is supplied by the custom-draw notification.
                    unsafe {
                        FillRect(draw.nmcd.hdc, &line, win::solid_brush(color) as _);
                    }
                }
            }
        }
        return CDRF_DODEFAULT as LRESULT;
    }
    CDRF_DODEFAULT as LRESULT
}

fn message_box(parent: HWND, text: &str, caption: &str, flags: u32) -> i32 {
    // SAFETY: all pointers are valid NUL-terminated UTF-16 strings.
    unsafe {
        MessageBoxW(
            parent,
            crate::wide(text).as_ptr(),
            crate::wide(caption).as_ptr(),
            flags,
        )
    }
}

fn focus_launcher_and_warn(parent: HWND, text: &str, caption: &str, flags: u32) -> i32 {
    // SAFETY: parent is the live launcher window owned by this UI thread.
    unsafe {
        if !parent.is_null() {
            if IsIconic(parent) != 0 {
                ShowWindow(parent, SW_RESTORE);
            }
            BringWindowToTop(parent);
            SetForegroundWindow(parent);
        }
    }
    message_box(parent, text, caption, flags | MB_SETFOREGROUND | MB_TOPMOST)
}

fn connect_and_load(hwnd: HWND, app: &mut AppState) {
    app.loading = true;
    app.error = None;
    apply_list(hwnd, app);
    if app.client.is_none() {
        match UiClient::connect() {
            Ok(client) => app.client = Some(client),
            Err(message) => {
                app.loading = false;
                app.error = Some(message);
                apply_list(hwnd, app);
                return;
            }
        }
    }
    let hello = match app
        .client
        .as_mut()
        .expect("client connected above")
        .request("hello", json!({"protocol": crate::PROTOCOL_VERSION}))
    {
        Ok(value) => value,
        Err(error) => {
            app.loading = false;
            app.error = Some(error_message(&error));
            apply_list(hwnd, app);
            return;
        }
    };
    app.owner = hello["owner"].as_str().unwrap_or_default().to_string();
    app.api_bind = hello["api_bind"]
        .as_str()
        .unwrap_or("127.0.0.1:8765")
        .to_string();
    app.remote_base_url = hello["remote_base_url"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    app.allowed_windows_users =
        serde_json::from_value(hello["allowed_windows_users"].clone()).unwrap_or_default();
    app.profiles = serde_json::from_value(hello["profiles"].clone()).unwrap_or_default();
    app.instances = serde_json::from_value(hello["instances"].clone()).unwrap_or_default();
    app.loading = false;
    app.error = None;
    apply_list(hwnd, app);
    drain_ui_events(hwnd, app);
}

fn reload(hwnd: HWND, app: &mut AppState) {
    let Some(client) = app.client.as_mut() else {
        connect_and_load(hwnd, app);
        return;
    };
    match client.request("list", json!({})) {
        Ok(value) => {
            app.api_bind = value["api_bind"]
                .as_str()
                .unwrap_or("127.0.0.1:8765")
                .to_string();
            app.remote_base_url = value["remote_base_url"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            app.allowed_windows_users =
                serde_json::from_value(value["allowed_windows_users"].clone()).unwrap_or_default();
            app.profiles = serde_json::from_value(value["profiles"].clone()).unwrap_or_default();
            app.instances = serde_json::from_value(value["instances"].clone()).unwrap_or_default();
            app.error = None;
        }
        Err(error) => {
            app.error = Some(error_message(&error));
        }
    }
    app.loading = false;
    apply_list(hwnd, app);
    drain_ui_events(hwnd, app);
}

fn poll_service(hwnd: HWND, app: &mut AppState) {
    if app.busy || app.loading {
        return;
    }
    let Some(client) = app.client.as_mut() else {
        return;
    };
    let mut changed = false;
    match client.request("list", json!({})) {
        Ok(value) => {
            let profiles: Vec<Profile> =
                serde_json::from_value(value["profiles"].clone()).unwrap_or_default();
            let instances: Vec<Instance> =
                serde_json::from_value(value["instances"].clone()).unwrap_or_default();
            let api_bind = value["api_bind"]
                .as_str()
                .unwrap_or("127.0.0.1:8765")
                .to_string();
            let remote_base_url = value["remote_base_url"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let allowed_windows_users: Vec<String> =
                serde_json::from_value(value["allowed_windows_users"].clone()).unwrap_or_default();
            if profiles != app.profiles
                || instances != app.instances
                || api_bind != app.api_bind
                || remote_base_url != app.remote_base_url
                || allowed_windows_users != app.allowed_windows_users
                || app.error.is_some()
            {
                app.api_bind = api_bind;
                app.remote_base_url = remote_base_url;
                app.allowed_windows_users = allowed_windows_users;
                app.profiles = profiles;
                app.instances = instances;
                app.error = None;
                changed = true;
            }
        }
        Err(error) => {
            let message = error_message(&error);
            if app.error.as_deref() != Some(message.as_str()) {
                app.error = Some(message);
                changed = true;
            }
        }
    }
    if changed {
        apply_list(hwnd, app);
    }
    drain_ui_events(hwnd, app);
}

fn drain_ui_events(hwnd: HWND, app: &mut AppState) {
    let Some(client) = app.client.as_mut() else {
        return;
    };
    for event in client.take_events() {
        match event["event"].as_str() {
            Some("unauthorized_termination") => {
                let image = event["payload"]["process_image"]
                    .as_str()
                    .unwrap_or("unknown process");
                let pid = event["payload"]["pid"].as_u64().unwrap_or(0);
                focus_launcher_and_warn(
                    hwnd,
                    &format!("An unauthorized process was terminated: {image} (PID {pid})."),
                    "Husk",
                    MB_OK | MB_ICONWARNING,
                );
            }
            Some("audit_unavailable") => {
                message_box(
                    hwnd,
                    "The security audit log is unavailable. Management actions may be refused.",
                    "Husk",
                    MB_OK | MB_ICONERROR,
                );
            }
            _ => {}
        }
    }
}

fn instance_state_for(app: &AppState, profile_id: &str) -> &'static str {
    match app
        .instances
        .iter()
        .find(|instance| instance.record.profile_id == profile_id)
    {
        Some(instance) => match instance.record.state {
            InstanceState::Running => "Running",
            InstanceState::Locked => "Minimized",
            InstanceState::Stopped => "Stopped",
            InstanceState::TerminatedUnauthorized => "Terminated as unauthorized",
        },
        None => "Stopped",
    }
}

fn apply_list(hwnd: HWND, app: &mut AppState) {
    let list = win::hwnd_from_id(hwnd, IDC_LIST);
    let selected_id = {
        // SAFETY: list is a live ListView control; -1 means no selection.
        let index =
            unsafe { SendMessageW(list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as isize) };
        if index >= 0 {
            app.profiles
                .get(index as usize)
                .map(|profile| profile.id.clone())
        } else {
            None
        }
    };
    let top_index = unsafe { SendMessageW(list, LVM_GETTOPINDEX, 0, 0) };
    // SAFETY: list is a live ListView control.
    unsafe {
        SendMessageW(list, LVM_DELETEALLITEMS, 0, 0);
    }
    for (index, profile) in app.profiles.iter().enumerate() {
        let identity = list_identity_label(profile).to_string();
        let state = format!("\u{25CF} {}", instance_state_for(app, &profile.id));
        list_add_row(
            list,
            index as i32,
            &[
                profile.name.clone(),
                profile.app_id.clone(),
                profile.executable.clone(),
                profile_mode_badge(profile).to_string(),
                identity,
                profile.network_policy.label().to_string(),
                state,
                String::from("More \u{25BE}"),
            ],
        );
    }
    if let Some(id) = selected_id
        && let Some(index) = app.profiles.iter().position(|profile| profile.id == id)
    {
        let mut item = LVITEMW {
            stateMask: LVIS_SELECTED | LVIS_FOCUSED,
            state: LVIS_SELECTED | LVIS_FOCUSED,
            ..Default::default()
        };
        // SAFETY: list and item are live for these synchronous ListView messages.
        unsafe {
            SendMessageW(
                list,
                LVM_SETITEMSTATE,
                index,
                &mut item as *mut LVITEMW as isize,
            );
            SendMessageW(list, LVM_ENSUREVISIBLE, index, 0);
        }
    } else if top_index > 0 {
        // SAFETY: list is live; restoring the scroll position avoids list jitter.
        unsafe {
            SendMessageW(list, LVM_ENSUREVISIBLE, top_index as usize, 0);
        }
    }

    let status = win::hwnd_from_id(hwnd, IDC_STATUS);
    let retry = win::hwnd_from_id(hwnd, IDC_RETRY);
    show_window(retry, false);
    if let Some(error) = &app.error {
        win::set_text(status, error);
        win::enable(list, false);
        show_window(retry, true);
    } else if app.loading {
        win::set_text(status, LOADING_APPLICATIONS);
        win::enable(list, false);
    } else if app.profiles.is_empty() {
        win::set_text(status, NO_APPLICATIONS);
        win::enable(list, false);
    } else {
        win::set_text(status, "");
        win::enable(list, true);
    }

    update_selection_details(hwnd, app);
    layout_main(hwnd);
}

fn list_identity_label(profile: &Profile) -> &'static str {
    match profile_identity_badge(profile) {
        Some(value) if value == DEDICATED_USER => "Dedicated",
        Some(value) if value == SHARED_IDENTITY => "Shared",
        Some(value) => value,
        None => "",
    }
}

fn update_selection_details(hwnd: HWND, app: &AppState) {
    let selected = selected_profile(hwnd, app);
    let index = selected_list_index(win::hwnd_from_id(hwnd, IDC_LIST));
    let profile = index
        .ge(&0)
        .then(|| app.profiles.get(index as usize))
        .flatten();
    let details: [(i32, String); 8] = if let Some(profile) = profile {
        let state = instance_state_for(app, &profile.id);
        let identity = profile_identity_badge(profile).unwrap_or("Not isolated");
        let paths = format!(
            "{} permitted · DLLs {}",
            profile.permitted_paths.len(),
            if profile.runtime_dlls.is_empty() {
                "Auto".to_string()
            } else {
                format!("{} selected", profile.runtime_dlls.len())
            }
        );
        let network = format!(
            "{} · AppLock {}",
            profile.network_policy.label(),
            if profile.applock.enabled {
                format!("{} min", profile.applock.idle_timeout_ms / 60_000)
            } else {
                "off".to_string()
            }
        );
        [
            (IDC_DETAIL_NAME, profile.name.clone()),
            (IDC_DETAIL_STATE, format!("\u{25CF} {state}")),
            (
                IDC_DETAIL_ISOLATION,
                format!("{} · {identity}", profile_mode_badge(profile)),
            ),
            (IDC_DETAIL_NETWORK, network),
            (IDC_DETAIL_EXECUTABLE, profile.executable.clone()),
            (IDC_DETAIL_PATHS, paths),
            (
                IDC_DETAIL_SANDBOX,
                profile
                    .sandbox_guid
                    .clone()
                    .unwrap_or_else(|| "not allocated".to_string()),
            ),
            (
                IDC_DETAIL_URL,
                remote_url(&app.api_bind, &app.remote_base_url, &profile.id),
            ),
        ]
    } else {
        [
            (
                IDC_DETAIL_NAME,
                "Select an application to view details.".to_string(),
            ),
            (IDC_DETAIL_STATE, String::new()),
            (IDC_DETAIL_ISOLATION, String::new()),
            (IDC_DETAIL_NETWORK, String::new()),
            (IDC_DETAIL_EXECUTABLE, String::new()),
            (IDC_DETAIL_PATHS, String::new()),
            (IDC_DETAIL_SANDBOX, String::new()),
            (IDC_DETAIL_URL, String::new()),
        ]
    };
    for (id, text) in details {
        win::set_text(win::hwnd_from_id(hwnd, id), &text);
    }

    let connected = app.client.is_some() && app.error.is_none() && !app.loading;
    let selected_state = selected.as_ref().and_then(|profile| {
        app.instances
            .iter()
            .find(|instance| instance.record.profile_id == profile.id)
            .map(|instance| instance.record.state)
    });
    let active = matches!(
        selected_state,
        Some(InstanceState::Running | InstanceState::Locked)
    );
    let isolated = selected.as_ref().map(Profile::is_isolated).unwrap_or(false);
    let enabled = [
        (IDC_ADD, connected),
        (IDC_SETTINGS, connected),
        (IDC_ALLOWED_USERS, connected),
        (IDC_LAUNCH, connected && selected.is_some()),
        (IDC_TERMINATE, connected && selected.is_some() && active),
        (IDC_MORE, connected && selected.is_some() && isolated),
        (
            IDC_BACKUP,
            connected && selected.is_some() && isolated && !active,
        ),
        (IDC_RESTORE, connected),
        (IDC_REMOVE, connected && selected.is_some()),
    ];
    for (id, enabled) in enabled {
        win::enable(win::hwnd_from_id(hwnd, id), enabled);
        if let Some(label_id) = action_label_id(id) {
            let label = win::hwnd_from_id(hwnd, label_id);
            win::enable(label, enabled);
            // SAFETY: label is a live static control; invalidate so its color updates.
            unsafe {
                InvalidateRect(label, std::ptr::null(), 1);
            }
        }
        enable_menu_item(hwnd, id, enabled);
    }
}

fn enable_menu_item(hwnd: HWND, id: i32, enabled: bool) {
    let menu = unsafe { GetMenu(hwnd) };
    if menu.is_null() {
        return;
    }
    let flags = MF_BYCOMMAND | if enabled { MF_ENABLED } else { MF_GRAYED };
    for index in 0..2 {
        let submenu = unsafe { GetSubMenu(menu, index) };
        if !submenu.is_null() {
            unsafe {
                EnableMenuItem(submenu, id as u32, flags);
            }
        }
    }
    unsafe {
        DrawMenuBar(hwnd);
    }
}

fn show_window(hwnd: HWND, visible: bool) {
    // SAFETY: hwnd is a live child window.
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::ShowWindow(
            hwnd,
            if visible { SW_SHOW } else { SW_HIDE },
        );
    }
}

fn selected_list_index(list: HWND) -> i32 {
    // SAFETY: list is a live ListView control; -1 requests the first selected item.
    unsafe { SendMessageW(list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as isize) as i32 }
}

fn select_list_item(list: HWND, index: i32) {
    let mut clear = LVITEMW {
        stateMask: LVIS_SELECTED | LVIS_FOCUSED,
        state: 0,
        ..Default::default()
    };
    let mut select = LVITEMW {
        stateMask: LVIS_SELECTED | LVIS_FOCUSED,
        state: LVIS_SELECTED | LVIS_FOCUSED,
        ..Default::default()
    };
    // SAFETY: list is a live ListView and item structures live for the synchronous messages.
    unsafe {
        SendMessageW(
            list,
            LVM_SETITEMSTATE,
            usize::MAX,
            &mut clear as *mut LVITEMW as isize,
        );
        SendMessageW(
            list,
            LVM_SETITEMSTATE,
            index as usize,
            &mut select as *mut LVITEMW as isize,
        );
    }
}

fn selected_profile(hwnd: HWND, app: &AppState) -> Option<Profile> {
    let list = win::hwnd_from_id(hwnd, IDC_LIST);
    let index = selected_list_index(list);
    if index < 0 {
        return None;
    }
    app.profiles.get(index as usize).cloned()
}

#[derive(Clone, Copy)]
struct ContextMenuEntry {
    label: &'static str,
    id: i32,
    enabled: bool,
    separator_before: bool,
}

fn copy_text_to_clipboard(owner: HWND, text: &str) -> bool {
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock,
    };
    const CF_UNICODETEXT: u32 = 13;
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes = wide.len() * std::mem::size_of::<u16>();
    // SAFETY: the buffer is copied into an owned global allocation before being handed to the
    // clipboard, and the clipboard is opened and closed in this thread.
    unsafe {
        if OpenClipboard(owner) == 0 {
            return false;
        }
        EmptyClipboard();
        let handle = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if handle.is_null() {
            CloseClipboard();
            return false;
        }
        let ptr = GlobalLock(handle) as *mut u16;
        if ptr.is_null() {
            GlobalFree(handle);
            CloseClipboard();
            return false;
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
        GlobalUnlock(handle);
        let owned = !SetClipboardData(CF_UNICODETEXT, handle as _).is_null();
        CloseClipboard();
        if owned {
            true
        } else {
            GlobalFree(handle);
            false
        }
    }
}

fn application_context_menu_entries(
    connected: bool,
    isolated: bool,
    instance_state: Option<InstanceState>,
) -> Vec<ContextMenuEntry> {
    let active = matches!(
        instance_state,
        Some(InstanceState::Running | InstanceState::Locked)
    );
    let isolated_active = isolated && active;
    vec![
        ContextMenuEntry {
            label: "&Edit...",
            id: IDC_EDIT,
            enabled: connected,
            separator_before: false,
        },
        ContextMenuEntry {
            label: "&Remove...",
            id: IDC_REMOVE,
            enabled: connected,
            separator_before: false,
        },
        ContextMenuEntry {
            label: "&Launch",
            id: IDC_LAUNCH,
            enabled: connected,
            separator_before: true,
        },
        ContextMenuEntry {
            label: "&Terminate",
            id: IDC_TERMINATE,
            enabled: connected && active,
            separator_before: false,
        },
        ContextMenuEntry {
            label: "Swi&tch",
            id: IDC_SWITCH,
            enabled: connected && isolated_active,
            separator_before: false,
        },
        ContextMenuEntry {
            label: "&Minimize",
            id: IDC_LOCK,
            enabled: connected && isolated_active,
            separator_before: false,
        },
        ContextMenuEntry {
            label: "Open VFS in E&xplorer++...",
            id: IDC_VFS,
            enabled: connected && isolated,
            separator_before: true,
        },
        ContextMenuEntry {
            label: "Copy VNC &URL",
            id: IDC_COPY_URL,
            enabled: connected && isolated,
            separator_before: false,
        },
        ContextMenuEntry {
            label: "Change &identity mode...",
            id: IDC_CHANGE_IDENTITY,
            enabled: connected && isolated,
            separator_before: false,
        },
        ContextMenuEntry {
            label: "&Backup sandbox...",
            id: IDC_BACKUP,
            enabled: connected && isolated && !active,
            separator_before: true,
        },
        ContextMenuEntry {
            label: "Restore &backup...",
            id: IDC_RESTORE,
            enabled: connected,
            separator_before: false,
        },
        ContextMenuEntry {
            label: "&Reset sandbox data...",
            id: IDC_RESET,
            enabled: connected,
            separator_before: true,
        },
        ContextMenuEntry {
            label: "&Delete sandbox data...",
            id: IDC_DELETE,
            enabled: connected,
            separator_before: false,
        },
    ]
}

fn context_menu_anchor(list: HWND, index: i32) -> (i32, i32) {
    if index >= 0 {
        let mut rect = RECT {
            left: LVIR_BOUNDS as i32,
            ..Default::default()
        };
        // SAFETY: list is live; rect.left selects LVIR_BOUNDS and rect receives the item bounds.
        let ok = unsafe {
            SendMessageW(
                list,
                LVM_GETITEMRECT,
                index as usize,
                &mut rect as *mut RECT as isize,
            )
        };
        if ok != 0 {
            let mut point = POINT {
                x: rect.left + 8,
                y: rect.bottom,
            };
            // SAFETY: list is live and point is a valid in/out coordinate pair.
            unsafe {
                ClientToScreen(list, &mut point);
            }
            return (point.x, point.y);
        }
    }
    let mut rect = RECT::default();
    // SAFETY: list is live and rect is a valid out pointer.
    unsafe {
        GetWindowRect(list, &mut rect);
    }
    (rect.left + 24, rect.top + 24)
}

fn show_secondary_menu(hwnd: HWND, app: &mut AppState) {
    let connected = app.client.is_some() && app.error.is_none() && !app.loading;
    let selected = selected_profile(hwnd, app);
    let isolated = selected.as_ref().map(Profile::is_isolated).unwrap_or(false);
    let enabled = connected && selected.is_some() && isolated;
    // SAFETY: CreatePopupMenu returns null only on allocation failure.
    let menu = unsafe { CreatePopupMenu() };
    if menu.is_null() {
        return;
    }
    let flags = MF_STRING | if enabled { MF_ENABLED } else { MF_GRAYED };
    for (id, label) in [
        (IDC_VFS, "Explorer++ VFS..."),
        (IDC_COPY_URL, "Copy VNC URL"),
    ] {
        let label = crate::wide(label);
        // SAFETY: menu is live and label is NUL-terminated for this call.
        unsafe {
            AppendMenuW(menu, flags, id as usize, label.as_ptr());
        }
    }
    let anchor = win::hwnd_from_id(hwnd, IDC_MORE);
    let mut rect = RECT::default();
    // SAFETY: anchor is the live More button; rect receives its screen bounds.
    unsafe {
        GetWindowRect(anchor, &mut rect);
    }
    // SAFETY: menu is live; TPM_RETURNCMD returns the selected command or zero.
    let command = unsafe {
        TrackPopupMenuEx(
            menu,
            TPM_RETURNCMD | TPM_NONOTIFY | TPM_LEFTALIGN | TPM_TOPALIGN,
            rect.left,
            rect.bottom + win::dpi_scale(hwnd, 2),
            hwnd,
            std::ptr::null(),
        )
    };
    // SAFETY: menu was created by CreatePopupMenu above.
    unsafe {
        DestroyMenu(menu);
    }
    if command != 0 {
        handle_command_inner(hwnd, app, command as i32);
    }
}

fn show_application_context_menu(hwnd: HWND, app: &mut AppState, x: i32, y: i32) {
    let connected = app.client.is_some() && app.error.is_none() && !app.loading;
    if !connected || app.busy {
        return;
    }
    let Some(profile) = selected_profile(hwnd, app) else {
        return;
    };
    let instance_state = app
        .instances
        .iter()
        .find(|instance| instance.record.profile_id == profile.id)
        .map(|instance| instance.record.state);
    let entries =
        application_context_menu_entries(connected, profile.is_isolated(), instance_state);
    // SAFETY: CreatePopupMenu returns null only on allocation failure.
    let menu = unsafe { CreatePopupMenu() };
    if menu.is_null() {
        return;
    }
    for entry in &entries {
        if entry.separator_before {
            // SAFETY: menu is live; a separator uses null text.
            unsafe {
                AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            }
        }
        let flags = MF_STRING | if entry.enabled { MF_ENABLED } else { MF_GRAYED };
        let label = crate::wide(entry.label);
        // SAFETY: menu is live and label is NUL-terminated for this call.
        unsafe {
            AppendMenuW(menu, flags, entry.id as usize, label.as_ptr());
        }
    }
    app.busy = true;
    // SAFETY: menu is live; TPM_RETURNCMD returns the selected command or zero.
    let command = unsafe {
        TrackPopupMenuEx(
            menu,
            TPM_RETURNCMD | TPM_NONOTIFY | TPM_LEFTALIGN | TPM_TOPALIGN,
            x,
            y,
            hwnd,
            std::ptr::null(),
        )
    };
    // SAFETY: menu was created by CreatePopupMenu above.
    unsafe {
        DestroyMenu(menu);
    }
    app.busy = false;
    if command != 0 {
        handle_command(hwnd, app, command as i32);
    }
}

unsafe extern "system" fn main_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let pointer = win::user_data(hwnd) as *mut AppState;
    if pointer.is_null() {
        return win::default_proc(hwnd, msg, wparam, lparam);
    }
    match msg {
        WM_GETMINMAXINFO => {
            let _ = win::default_proc(hwnd, msg, wparam, lparam);
            if lparam != 0 {
                // SAFETY: lparam is a MINMAXINFO supplied by DefWindowProc.
                let info = unsafe { &mut *(lparam as *mut MINMAXINFO) };
                info.ptMinTrackSize.x = win::dpi_scale(hwnd, 640);
                info.ptMinTrackSize.y = win::dpi_scale(hwnd, 400);
            }
            0
        }
        WM_SIZE => {
            layout_main(hwnd);
            // SAFETY: hwnd is live; repaint the details card after child controls move.
            unsafe {
                InvalidateRect(hwnd, std::ptr::null(), 1);
            }
            0
        }
        WM_DPICHANGED => {
            win::apply_suggested_rect(hwnd, lparam);
            let dpi = win::dpi_for_window(hwnd);
            win::refresh_fonts(hwnd, dpi);
            let list = win::hwnd_from_id(hwnd, IDC_LIST);
            if !list.is_null() {
                set_list_row_height(list);
            }
            layout_main(hwnd);
            // SAFETY: hwnd is live; repaint the scaled details card.
            unsafe {
                InvalidateRect(hwnd, std::ptr::null(), 1);
            }
            0
        }
        WM_PAINT => {
            paint_main_window(hwnd);
            0
        }
        WM_ERASEBKGND => 1,
        WM_DRAWITEM => draw_action_button(lparam),
        WM_COMMAND => {
            let id = win::lo_word(wparam) as i32;
            let notification = win::hi_word(wparam);
            if notification == BN_CLICKED || notification == 0 {
                let app = unsafe { &mut *pointer };
                handle_command(hwnd, app, id);
            }
            0
        }
        WM_NOTIFY => {
            if lparam != 0 {
                let header = unsafe { &*(lparam as *const NMHDR) };
                let list = win::hwnd_from_id(hwnd, IDC_LIST);
                if header.hwndFrom == list && header.code == NM_CUSTOMDRAW {
                    let app = unsafe { &*pointer };
                    return handle_application_custom_draw(lparam, app);
                } else if header.hwndFrom == list && header.code == LVN_ITEMCHANGED {
                    let change = unsafe { &*(lparam as *const NMLISTVIEW) };
                    let selection_changed = change.uChanged & LVIF_STATE != 0
                        && (change.uOldState ^ change.uNewState) & LVIS_SELECTED != 0;
                    if change.iItem >= 0 && selection_changed {
                        let app = unsafe { &*pointer };
                        update_selection_details(hwnd, app);
                    }
                } else if header.hwndFrom == list && header.code == NM_DBLCLK {
                    let item = unsafe { &*(lparam as *const NMITEMACTIVATE) };
                    let app = unsafe { &mut *pointer };
                    if !app.busy
                        && !app.loading
                        && item.iSubItem != ACTIONS_COLUMN
                        && item.iItem >= 0
                        && let Some(profile) = app.profiles.get(item.iItem as usize).cloned()
                    {
                        app.busy = true;
                        activate_profile(hwnd, app, &profile);
                        app.busy = false;
                    }
                } else if header.hwndFrom == list && header.code == NM_CLICK {
                    let item = unsafe { &*(lparam as *const NMITEMACTIVATE) };
                    if item.iItem >= 0 && item.iSubItem == ACTIONS_COLUMN {
                        select_list_item(list, item.iItem);
                        let app = unsafe { &mut *pointer };
                        let mut point = item.ptAction;
                        // SAFETY: list is live and point holds client coordinates.
                        unsafe {
                            ClientToScreen(list, &mut point);
                        }
                        show_application_context_menu(hwnd, app, point.x, point.y);
                    }
                } else if header.hwndFrom == list && header.code == NM_RCLICK {
                    let item = unsafe { &*(lparam as *const NMITEMACTIVATE) };
                    if item.iItem >= 0 {
                        select_list_item(list, item.iItem);
                        let app = unsafe { &mut *pointer };
                        let mut point = item.ptAction;
                        // SAFETY: list is live and point holds client coordinates.
                        unsafe {
                            ClientToScreen(list, &mut point);
                        }
                        show_application_context_menu(hwnd, app, point.x, point.y);
                    }
                }
            }
            0
        }
        WM_CONTEXTMENU => {
            // Keyboard context menu (Shift+F10 / Apps key): mouse right-clicks arrive through
            // NM_RCLICK above, so only the (-1,-1) keyboard form is handled here.
            if lparam == -1 {
                let list = win::hwnd_from_id(hwnd, IDC_LIST);
                let app = unsafe { &mut *pointer };
                if selected_profile(hwnd, app).is_some() {
                    let index = selected_list_index(list);
                    let (x, y) = context_menu_anchor(list, index);
                    show_application_context_menu(hwnd, app, x, y);
                }
            }
            0
        }
        WM_TIMER => {
            let app = unsafe { &mut *pointer };
            poll_service(hwnd, app);
            0
        }
        WM_CTLCOLORSTATIC => win::static_color_proc(hwnd, msg, wparam, lparam),
        WM_CLOSE => {
            // SAFETY: destroying the main window ends the message loop.
            unsafe {
                DestroyWindow(hwnd);
            }
            0
        }
        WM_DESTROY => {
            let list = win::hwnd_from_id(hwnd, IDC_LIST);
            if !list.is_null() {
                clear_list_row_height(list);
            }
            // SAFETY: timer and message loop belong to this window.
            unsafe {
                KillTimer(hwnd, TIMER_ID);
                PostQuitMessage(0);
            }
            0
        }
        _ => win::default_proc(hwnd, msg, wparam, lparam),
    }
}

fn handle_command(hwnd: HWND, app: &mut AppState, id: i32) {
    if app.busy {
        return;
    }
    app.busy = true;
    handle_command_inner(hwnd, app, id);
    app.busy = false;
}

fn handle_command_inner(hwnd: HWND, app: &mut AppState, id: i32) {
    match id {
        IDC_RETRY => connect_and_load(hwnd, app),
        IDC_ADD => {
            if !ensure_admin_grant(hwnd, app) {
                return;
            }
            let form = ProfileForm::new();
            if run_profile_dialog(hwnd, app, form).is_some() {
                reload(hwnd, app);
            }
        }
        IDC_EDIT => {
            let Some(profile) = selected_profile(hwnd, app) else {
                message_box(hwnd, "Select an application first.", "Husk", MB_OK);
                return;
            };
            if !ensure_admin_grant(hwnd, app) {
                return;
            }
            let form = ProfileForm::from_profile(&profile);
            if run_profile_dialog(hwnd, app, form).is_some() {
                reload(hwnd, app);
            }
        }
        IDC_REMOVE => {
            let Some(profile) = selected_profile(hwnd, app) else {
                message_box(hwnd, "Select an application first.", "Husk", MB_OK);
                return;
            };
            if !ensure_admin_grant(hwnd, app) {
                return;
            }
            let confirmed = message_box(
                hwnd,
                &format!("Remove the profile for {}?", profile.name),
                "Husk",
                MB_YESNO | MB_ICONWARNING,
            ) == IDYES;
            if !confirmed {
                return;
            }
            match send_request(app, "remove_profile", json!({"profile_id": profile.id})) {
                Ok(_) => reload(hwnd, app),
                Err(message) => {
                    message_box(hwnd, &message, "Husk", MB_OK | MB_ICONERROR);
                }
            }
        }
        IDC_MORE => show_secondary_menu(hwnd, app),
        IDC_VFS => {
            let Some(profile) = selected_profile(hwnd, app) else {
                message_box(hwnd, "Select an application first.", "Husk", MB_OK);
                return;
            };
            if !profile.is_isolated() {
                message_box(
                    hwnd,
                    "Virtual filesystem management applies only to isolated profiles.",
                    "Husk",
                    MB_OK,
                );
                return;
            }
            if !ensure_admin_grant(hwnd, app) {
                return;
            }
            match send_request(app, "open_vfs_browser", json!({"profile_id": profile.id})) {
                Ok(value) => {
                    if let Some(pid) = value
                        .get("pid")
                        .and_then(Value::as_u64)
                        .and_then(|pid| u32::try_from(pid).ok())
                    {
                        focus_process_window(pid);
                    }
                }
                Err(message) => {
                    message_box(hwnd, &message, "Husk", MB_OK | MB_ICONERROR);
                }
            }
        }
        IDC_COPY_URL => {
            let Some(profile) = selected_profile(hwnd, app) else {
                message_box(hwnd, "Select an application first.", "Husk", MB_OK);
                return;
            };
            if !profile.is_isolated() {
                message_box(
                    hwnd,
                    "Remote display applies only to isolated profiles.",
                    "Husk",
                    MB_OK,
                );
                return;
            }
            let url = remote_url(&app.api_bind, &app.remote_base_url, &profile.id);
            if copy_text_to_clipboard(hwnd, &url) {
                message_box(
                    hwnd,
                    &format!("VNC URL copied to clipboard:\n\n{url}"),
                    "Husk",
                    MB_OK | MB_ICONINFORMATION,
                );
            } else {
                message_box(
                    hwnd,
                    &format!("Could not copy the URL. Copy it manually:\n\n{url}"),
                    "Husk",
                    MB_OK | MB_ICONERROR,
                );
            }
        }
        IDC_BACKUP => {
            let Some(profile) = selected_profile(hwnd, app) else {
                message_box(hwnd, "Select an application first.", "Husk", MB_OK);
                return;
            };
            if !profile.is_isolated() {
                message_box(
                    hwnd,
                    "Only isolated sandboxes can be backed up.",
                    "Husk",
                    MB_OK,
                );
                return;
            }
            if !ensure_admin_grant(hwnd, app) {
                return;
            }
            let filename = format!(
                "{}-{}.huskbackup",
                sanitize_filename(&profile.name),
                profile.id
            );
            let Some(path) = pick_save_file(
                hwnd,
                "Backup sandbox",
                "Husk backup (*.huskbackup)\0*.huskbackup\0All files (*.*)\0*.*\0\0",
                &filename,
            ) else {
                return;
            };
            match send_request(
                app,
                "backup_sandbox",
                json!({"profile_id": profile.id, "destination_path": path}),
            ) {
                Ok(value) => {
                    let backup = &value["backup"];
                    message_box(
                        hwnd,
                        &format!(
                            "Backup created.\n\n{}\n\n{} file(s), {} folder(s), {} byte(s).",
                            backup["path"].as_str().unwrap_or(&path),
                            backup["files"].as_u64().unwrap_or(0),
                            backup["directories"].as_u64().unwrap_or(0),
                            backup["bytes"].as_u64().unwrap_or(0)
                        ),
                        "Husk",
                        MB_OK,
                    );
                }
                Err(message) => {
                    message_box(hwnd, &message, "Husk", MB_OK | MB_ICONERROR);
                }
            }
        }
        IDC_RESTORE => {
            if !ensure_admin_grant(hwnd, app) {
                return;
            }
            let Some(path) = pick_file(
                hwnd,
                "Restore sandbox backup",
                "Husk backup (*.huskbackup)\0*.huskbackup\0All files (*.*)\0*.*\0\0",
            ) else {
                return;
            };
            match send_request(app, "restore_sandbox", json!({"backup_path": path})) {
                Ok(value) => {
                    let name = value["profile"]["name"].as_str().unwrap_or("sandbox");
                    reload(hwnd, app);
                    message_box(
                        hwnd,
                        &format!(
                            "Restored {name} from backup.\n\nLaunch the application to materialize its restored virtual filesystem."
                        ),
                        "Husk",
                        MB_OK | MB_ICONINFORMATION,
                    );
                }
                Err(message) => {
                    message_box(hwnd, &message, "Husk", MB_OK | MB_ICONERROR);
                }
            }
        }
        IDC_RESET => {
            let Some(profile) = selected_profile(hwnd, app) else {
                message_box(hwnd, "Select an application first.", "Husk", MB_OK);
                return;
            };
            if !ensure_admin_grant(hwnd, app) {
                return;
            }
            if let Some(client) = app.client.as_mut() {
                let client_ptr: *mut UiClient = client;
                if run_destructive_dialog(hwnd, client_ptr, &profile, DestructiveKind::Reset)
                    .is_some()
                {
                    reload(hwnd, app);
                }
            }
        }
        IDC_DELETE => {
            let Some(profile) = selected_profile(hwnd, app) else {
                message_box(hwnd, "Select an application first.", "Husk", MB_OK);
                return;
            };
            if !ensure_admin_grant(hwnd, app) {
                return;
            }
            if let Some(client) = app.client.as_mut() {
                let client_ptr: *mut UiClient = client;
                if run_destructive_dialog(hwnd, client_ptr, &profile, DestructiveKind::Delete)
                    .is_some()
                {
                    reload(hwnd, app);
                }
            }
        }
        IDC_CHANGE_IDENTITY => {
            let Some(profile) = selected_profile(hwnd, app) else {
                message_box(hwnd, "Select an application first.", "Husk", MB_OK);
                return;
            };
            if !profile.is_isolated() {
                message_box(
                    hwnd,
                    "Identity mode applies only to isolated profiles.",
                    "Husk",
                    MB_OK,
                );
                return;
            }
            if !ensure_admin_grant(hwnd, app) {
                return;
            }
            if let Some(client) = app.client.as_mut() {
                let client_ptr: *mut UiClient = client;
                if run_identity_dialog(hwnd, client_ptr, &profile).is_some() {
                    reload(hwnd, app);
                }
            }
        }
        IDC_SETTINGS => {
            if !ensure_admin_grant(hwnd, app) {
                return;
            }
            if let Some(client) = app.client.as_mut() {
                let client_ptr: *mut UiClient = client;
                if let Some(value) =
                    run_settings_dialog(hwnd, client_ptr, &app.api_bind, &app.remote_base_url)
                {
                    app.api_bind = value["api_bind"]
                        .as_str()
                        .unwrap_or(&app.api_bind)
                        .to_string();
                    app.remote_base_url = value["remote_base_url"]
                        .as_str()
                        .unwrap_or(&app.remote_base_url)
                        .to_string();
                    let base = if app.remote_base_url.is_empty() {
                        format!("http://{}", app.api_bind)
                    } else {
                        app.remote_base_url.clone()
                    };
                    message_box(
                        hwnd,
                        &format!(
                            "API listener address is now {}.\nCopied VNC URLs use: {}/remote/<application-id>",
                            app.api_bind, base
                        ),
                        "Husk",
                        MB_OK | MB_ICONINFORMATION,
                    );
                }
            }
        }
        IDC_ALLOWED_USERS => {
            if !ensure_admin_grant(hwnd, app) {
                return;
            }
            if let Some(client) = app.client.as_mut() {
                let client_ptr: *mut UiClient = client;
                let current = app.allowed_windows_users.join(", ");
                if let Some(value) = run_allowed_users_dialog(hwnd, client_ptr, &current) {
                    app.allowed_windows_users =
                        serde_json::from_value(value["allowed_windows_users"].clone())
                            .unwrap_or_default();
                    message_box(
                        hwnd,
                        "Allowed Windows users updated.\n\nListed accounts restrict UAC approval, API login, and remote viewer login. API and remote login require at least one listed account; a blank list leaves the API unavailable while UAC still allows any local Administrator.",
                        "Husk",
                        MB_OK | MB_ICONINFORMATION,
                    );
                }
            }
        }
        IDC_LAUNCH => {
            let Some(profile) = selected_profile(hwnd, app) else {
                message_box(hwnd, "Select an application first.", "Husk", MB_OK);
                return;
            };
            activate_profile(hwnd, app, &profile);
        }
        IDC_TERMINATE => {
            let Some(profile) = selected_profile(hwnd, app) else {
                message_box(hwnd, "Select an application first.", "Husk", MB_OK);
                return;
            };
            match send_request(app, "terminate", json!({"profile_id": profile.id})) {
                Ok(_) => reload(hwnd, app),
                Err(message) => {
                    message_box(hwnd, &message, "Husk", MB_OK | MB_ICONERROR);
                }
            }
        }
        IDC_LOCK => {
            let Some(profile) = selected_profile(hwnd, app) else {
                message_box(hwnd, "Select an application first.", "Husk", MB_OK);
                return;
            };
            match send_request(app, "minimize", json!({"profile_id": profile.id})) {
                Ok(_) => reload(hwnd, app),
                Err(message) => {
                    message_box(hwnd, &message, "Husk", MB_OK | MB_ICONERROR);
                }
            }
        }
        IDC_SWITCH => {
            let Some(profile) = selected_profile(hwnd, app) else {
                message_box(hwnd, "Select an application first.", "Husk", MB_OK);
                return;
            };
            if !ensure_admin_grant(hwnd, app) {
                return;
            }
            match send_request(app, "switch", json!({"profile_id": profile.id})) {
                Ok(_) => reload(hwnd, app),
                Err(message) => {
                    message_box(hwnd, &message, "Husk", MB_OK | MB_ICONERROR);
                }
            }
        }
        _ => {}
    }
}

fn profile_attaches_screen(app: &AppState, profile: &Profile) -> bool {
    profile.is_isolated()
        && app.instances.iter().any(|instance| {
            instance.record.profile_id == profile.id
                && matches!(
                    instance.record.state,
                    InstanceState::Running | InstanceState::Locked
                )
        })
}

/// Launches a stopped profile or switches to an already-running isolated sandbox.
fn activate_profile(hwnd: HWND, app: &mut AppState, profile: &Profile) {
    if profile_attaches_screen(app, profile) && !ensure_admin_grant(hwnd, app) {
        return;
    }
    match send_request(
        app,
        "launch",
        json!({"profile_id": profile.id, "session_id": win::current_session_id()}),
    ) {
        Ok(_) => reload(hwnd, app),
        Err(message) => {
            message_box(hwnd, &message, "Husk", MB_OK | MB_ICONERROR);
        }
    }
}

fn focus_process_window(pid: u32) -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AllowSetForegroundWindow, BringWindowToTop, EnumWindows, GetWindowThreadProcessId,
        HWND_NOTOPMOST, HWND_TOPMOST, IsWindowVisible, SW_RESTORE, SWP_NOMOVE, SWP_NOSIZE,
        SWP_SHOWWINDOW, SetForegroundWindow, ShowWindow,
    };
    struct Search {
        pid: u32,
        window: HWND,
    }
    unsafe extern "system" fn visit(window: HWND, lparam: LPARAM) -> i32 {
        // SAFETY: lparam points to the live Search value owned by focus_process_window.
        let search = unsafe { &mut *(lparam as *mut Search) };
        let mut owner_pid = 0u32;
        // SAFETY: window is supplied by EnumWindows and owner_pid is valid for the call.
        unsafe {
            GetWindowThreadProcessId(window, &mut owner_pid);
        }
        if owner_pid == search.pid
            && unsafe { IsWindowVisible(window) } != 0
            && unsafe { GetWindowTextLengthW(window) } > 0
        {
            search.window = window;
            return 0;
        }
        1
    }
    let mut search = Search {
        pid,
        window: std::ptr::null_mut(),
    };
    // The service starts Explorer++ asynchronously; allow its main window to appear before
    // retrying activation. AllowSetForegroundWindow first so Windows' foreground lock permits it.
    // SAFETY: pid belongs to the process the service just created in this interactive session.
    unsafe {
        AllowSetForegroundWindow(pid);
    }
    for _ in 0..30 {
        // SAFETY: search is a valid out-parameter for the duration of EnumWindows.
        unsafe {
            EnumWindows(Some(visit), &mut search as *mut Search as LPARAM);
        }
        if !search.window.is_null() {
            // SAFETY: search.window is a visible top-level window of the requested process.
            unsafe {
                ShowWindow(search.window, SW_RESTORE);
                BringWindowToTop(search.window);
                SetWindowPos(
                    search.window,
                    HWND_TOPMOST,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
                );
                SetForegroundWindow(search.window);
                SetWindowPos(
                    search.window,
                    HWND_NOTOPMOST,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
                );
            }
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    false
}

fn send_request(app: &mut AppState, method: &str, params: Value) -> Result<Value, String> {
    let Some(client) = app.client.as_mut() else {
        return Err("Not connected to the Husk service.".into());
    };
    client
        .request(method, params)
        .map_err(|error| error.message)
}

fn ensure_admin_grant(hwnd: HWND, app: &mut AppState) -> bool {
    let now = win::now_ms();
    if let Some(expires_at) = app.grant_expires_at
        && now < expires_at
    {
        return true;
    }
    let nonce = match crate::session::generate_nonce() {
        Ok(nonce) => nonce,
        Err(message) => {
            message_box(hwnd, &message, "Husk", MB_OK | MB_ICONERROR);
            return false;
        }
    };
    if let Err(message) = crate::ui::spawn_uac_approval(&nonce) {
        if !message.to_ascii_lowercase().contains("cancel") {
            message_box(hwnd, &message, "Husk", MB_OK | MB_ICONERROR);
        }
        return false;
    }
    let Some(client) = app.client.as_mut() else {
        return false;
    };
    match client.request("authenticate", json!({"uac_nonce": nonce})) {
        Ok(value) => {
            app.grant_expires_at = value.get("grant_expires_at").and_then(Value::as_u64);
            true
        }
        Err(error) => {
            message_box(hwnd, &error.message, "Husk", MB_OK | MB_ICONERROR);
            false
        }
    }
}

unsafe fn client_request(
    client: *mut UiClient,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    // SAFETY: the caller owns the AppState whose UiClient lives across the modal dialog.
    let client = unsafe { &mut *client };
    client
        .request(method, params)
        .map_err(|error| error.message)
}

// ---------- Dialog construction helpers ----------

const WS_LABEL: u32 = WS_CHILD | WS_VISIBLE | SS_NOPREFIX;
const WS_BUTTON: u32 = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32;
const WS_DEFAULT_BUTTON: u32 = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32;
const WS_EDIT: u32 = WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP;
const WS_RADIO: u32 = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTORADIOBUTTON as u32;
const WS_CHECK: u32 = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32;

fn register_dialog_class(
    name: &str,
    proc: unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT,
) -> Result<(), String> {
    win::register_dialog_class(name, Some(proc))
}

fn create_dialog(
    parent: HWND,
    class: &str,
    title: &str,
    width: i32,
    height: i32,
    background: i32,
) -> Result<HWND, String> {
    let style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    let ex_style = WS_EX_DLGMODALFRAME;
    let mut window_rect = RECT {
        left: 0,
        top: 0,
        right: width,
        bottom: height,
    };
    // SAFETY: style/ex_style are valid window styles and window_rect is a live RECT.
    unsafe {
        AdjustWindowRectEx(&mut window_rect, style, 0, ex_style);
    }
    let outer_width = window_rect.right - window_rect.left;
    let outer_height = window_rect.bottom - window_rect.top;
    let parent_rect = win::window_rect(parent);
    let x = parent_rect.left + ((parent_rect.right - parent_rect.left) - outer_width).max(0) / 2;
    let y = parent_rect.top + ((parent_rect.bottom - parent_rect.top) - outer_height).max(0) / 2;
    let class_wide = crate::wide(class);
    let title_wide = crate::wide(title);
    // SAFETY: class is registered; title is a valid UTF-16 string.
    let hwnd = unsafe {
        CreateWindowExW(
            ex_style,
            class_wide.as_ptr(),
            title_wide.as_ptr(),
            style,
            x.max(0),
            y.max(0),
            outer_width,
            outer_height,
            parent,
            std::ptr::null_mut(),
            win::module_handle(),
            std::ptr::null(),
        )
    };
    if hwnd.is_null() {
        return Err(format!(
            "cannot create dialog: {}",
            std::io::Error::last_os_error()
        ));
    }
    let _ = background;
    win::apply_window_framing(hwnd);
    Ok(hwnd)
}

#[allow(clippy::too_many_arguments)]
fn styled_label(
    parent: HWND,
    text: &str,
    id: i32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    role: win::FontRole,
    color: u32,
) -> HWND {
    let hwnd = win::child(parent, "STATIC", text, WS_LABEL, 0, id, x, y, width, height);
    if !hwnd.is_null() {
        win::set_font_role(hwnd, role);
        win::set_label_color(hwnd, color);
    }
    hwnd
}

fn shrink_label_to_text(hwnd: HWND, x: i32, y: i32, max_width: i32, height: i32) {
    if hwnd.is_null() || max_width <= 0 {
        return;
    }
    let text = win::get_text(hwnd);
    if text.trim().is_empty() {
        return;
    }
    let wide = crate::wide(&text);
    // SAFETY: hwnd is a live STATIC; GetDC/font selection are balanced and released.
    let measured = unsafe {
        let hdc = GetDC(hwnd);
        if hdc.is_null() {
            return;
        }
        let font = SendMessageW(hwnd, WM_GETFONT, 0, 0) as isize;
        let old_font = if font != 0 {
            SelectObject(hdc, font as _)
        } else {
            std::ptr::null_mut()
        };
        let mut rect = RECT::default();
        DrawTextW(
            hdc,
            wide.as_ptr(),
            -1,
            &mut rect,
            DT_SINGLELINE | DT_CALCRECT | DT_NOPREFIX,
        );
        if !old_font.is_null() {
            SelectObject(hdc, old_font);
        }
        ReleaseDC(hwnd, hdc);
        rect.right
    };
    if measured > 0 {
        win::place(hwnd, x, y, measured.min(max_width) + 2, height);
    }
}

fn section_label(parent: HWND, text: &str, x: i32, y: i32, width: i32, height: i32) -> HWND {
    let hwnd = styled_label(
        parent,
        text,
        0,
        x,
        y,
        width,
        height,
        win::FontRole::Section,
        win::THEME_HEADING,
    );
    shrink_label_to_text(hwnd, x, y, width, height);
    win::add_dialog_divider(parent, x, y + height + 2, width);
    hwnd
}

fn field_label(parent: HWND, text: &str, x: i32, y: i32, width: i32, height: i32) -> HWND {
    let hwnd = styled_label(
        parent,
        text,
        0,
        x,
        y,
        width,
        height,
        win::FontRole::Body,
        win::THEME_LABEL,
    );
    shrink_label_to_text(hwnd, x, y, width, height);
    hwnd
}

fn body_label(parent: HWND, text: &str, x: i32, y: i32, width: i32, height: i32) -> HWND {
    styled_label(
        parent,
        text,
        0,
        x,
        y,
        width,
        height,
        win::FontRole::Body,
        win::THEME_TEXT,
    )
}

fn hint_label(parent: HWND, text: &str, x: i32, y: i32, width: i32, height: i32) -> HWND {
    styled_label(
        parent,
        text,
        0,
        x,
        y,
        width,
        height,
        win::FontRole::Small,
        win::THEME_MUTED,
    )
}

fn error_label(
    parent: HWND,
    id: i32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    warning: bool,
) -> HWND {
    let hwnd = styled_label(
        parent,
        "",
        id,
        x,
        y,
        width,
        height,
        win::FontRole::Small,
        if warning {
            win::THEME_WARNING
        } else {
            win::THEME_DANGER
        },
    );
    if !hwnd.is_null() {
        // SAFETY: hwnd is a freshly created STATIC control; hidden until text is set.
        unsafe {
            ShowWindow(hwnd, SW_HIDE);
        }
    }
    hwnd
}

#[derive(Clone)]
struct DialogStatusSpec {
    id: i32,
    x: i32,
    width: i32,
    height: i32,
}

#[derive(Clone)]
struct DialogButtonSpec {
    id: i32,
    x: i32,
    width: i32,
}

#[derive(Clone)]
struct DialogFooterLayout {
    content_bottom: i32,
    statuses: Vec<DialogStatusSpec>,
    buttons: Vec<DialogButtonSpec>,
    button_height: i32,
    bottom_margin: i32,
}

static DIALOG_FOOTER_LAYOUTS: OnceLock<Mutex<HashMap<isize, DialogFooterLayout>>> = OnceLock::new();

fn dialog_footer_layout(hwnd: HWND) -> Option<DialogFooterLayout> {
    DIALOG_FOOTER_LAYOUTS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .get(&(hwnd as isize))
        .cloned()
}

fn configure_dialog_status(
    hwnd: HWND,
    content_bottom: i32,
    statuses: &[DialogStatusSpec],
    buttons: &[DialogButtonSpec],
    button_height: i32,
    bottom_margin: i32,
) {
    let layout = DialogFooterLayout {
        content_bottom,
        statuses: statuses.to_vec(),
        buttons: buttons.to_vec(),
        button_height,
        bottom_margin,
    };
    DIALOG_FOOTER_LAYOUTS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .insert(hwnd as isize, layout);
    recompute_dialog_footer(hwnd);
}

fn recompute_dialog_footer(hwnd: HWND) {
    let Some(layout) = dialog_footer_layout(hwnd) else {
        return;
    };
    let mut y = layout.content_bottom + 2;
    let mut visible_count = 0;
    for status in &layout.statuses {
        let control = win::hwnd_from_id(hwnd, status.id);
        if control.is_null() {
            continue;
        }
        let text = win::get_text(control);
        if text.trim().is_empty() {
            // SAFETY: control is the live status STATIC for this dialog.
            unsafe {
                ShowWindow(control, SW_HIDE);
            }
            continue;
        }
        win::place(control, status.x, y, status.width, status.height);
        // SAFETY: control is the live status STATIC for this dialog.
        unsafe {
            ShowWindow(control, SW_SHOW);
        }
        y += status.height + 2;
        visible_count += 1;
    }
    let divider = if visible_count > 0 {
        y - 2 + 6
    } else {
        layout.content_bottom + 6
    };
    let button_y = divider + 12;
    for button in &layout.buttons {
        let control = win::hwnd_from_id(hwnd, button.id);
        if !control.is_null() {
            win::place(
                control,
                button.x,
                button_y,
                button.width,
                layout.button_height,
            );
        }
    }
    win::set_dialog_footer(hwnd, divider);

    let new_client_height = button_y + layout.button_height + layout.bottom_margin;
    let outer = win::window_rect(hwnd);
    let outer_width = outer.right - outer.left;
    let outer_height = outer.bottom - outer.top;
    let (_current_width, current_client_height) = win::client_size(hwnd);
    let frame_height = (outer_height - current_client_height).max(0);
    let target_outer_height = new_client_height + frame_height;
    if outer_height != target_outer_height {
        // SAFETY: hwnd is the live modal dialog; resizing only adjusts its height.
        unsafe {
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                0,
                0,
                outer_width,
                target_outer_height,
                SWP_NOACTIVATE | SWP_NOZORDER,
            );
        }
    }
    // SAFETY: hwnd is live; repaint background/footer divider after layout changes.
    unsafe {
        InvalidateRect(hwnd, std::ptr::null(), 1);
    }
}

fn set_dialog_status_text(hwnd: HWND, id: i32, text: &str) {
    let control = win::hwnd_from_id(hwnd, id);
    if control.is_null() {
        return;
    }
    win::set_text(control, text);
    if dialog_footer_layout(hwnd).is_some() {
        recompute_dialog_footer(hwnd);
    } else {
        let visible = !text.trim().is_empty();
        // SAFETY: control is a live STATIC control.
        unsafe {
            ShowWindow(control, if visible { SW_SHOW } else { SW_HIDE });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn button(
    parent: HWND,
    text: &str,
    id: i32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    default: bool,
) -> HWND {
    let hwnd = win::child(
        parent,
        "BUTTON",
        text,
        if default {
            WS_DEFAULT_BUTTON
        } else {
            WS_BUTTON
        },
        0,
        id,
        x,
        y,
        width,
        height,
    );
    if !hwnd.is_null() {
        win::set_font_role(hwnd, win::FontRole::Body);
    }
    hwnd
}

fn action_button(parent: HWND, text: &str, id: i32) -> HWND {
    let hwnd = win::child(
        parent,
        "BUTTON",
        text,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
        0,
        id,
        0,
        0,
        10,
        10,
    );
    if !hwnd.is_null() {
        win::set_font_role(hwnd, win::FontRole::Strong);
    }
    hwnd
}

const EDIT_MENU_UNDO: usize = 1;
const EDIT_MENU_CUT: usize = 2;
const EDIT_MENU_COPY: usize = 3;
const EDIT_MENU_PASTE: usize = 4;
const EDIT_MENU_DELETE: usize = 5;
const EDIT_MENU_SELECT_ALL: usize = 6;

fn is_select_all_shortcut(msg: u32, wparam: usize, ctrl_down: bool, alt_down: bool) -> bool {
    msg == WM_KEYDOWN && ctrl_down && !alt_down && wparam == b'A' as usize
}

fn handle_edit_key(hwnd: HWND, msg: u32, wparam: usize, ctrl_down: bool, alt_down: bool) -> bool {
    if is_select_all_shortcut(msg, wparam, ctrl_down, alt_down) {
        // SAFETY: hwnd is an EDIT control.
        unsafe {
            SendMessageW(hwnd, EM_SETSEL, 0, -1);
        }
        return true;
    }
    false
}

fn install_subclass(
    hwnd: HWND,
    subclass: unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT,
) {
    // SAFETY: hwnd is a freshly created control; its previous window procedure fits isize.
    unsafe {
        let current = GetWindowLongPtrW(hwnd, GWLP_WNDPROC);
        if current == 0 || current as usize == subclass as usize {
            return;
        }
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, current);
        SetWindowLongPtrW(hwnd, GWLP_WNDPROC, subclass as usize as isize);
    }
}

fn install_edit_subclass(hwnd: HWND) {
    install_subclass(hwnd, edit_subclass_proc);
}

fn install_combo_subclass(hwnd: HWND) {
    install_subclass(hwnd, combo_subclass_proc);
}

fn install_button_subclass(hwnd: HWND) {
    install_subclass(hwnd, dialog_button_subclass_proc);
}

unsafe fn call_subclass_previous(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // SAFETY: GWLP_USERDATA holds the original control procedure stored at subclass install.
    let previous = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if previous == 0 {
        return win::default_proc(hwnd, msg, wparam, lparam);
    }
    // SAFETY: previous is the original control window procedure.
    let procedure: unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT =
        unsafe { std::mem::transmute(previous) };
    // SAFETY: forwarding the message to the original window procedure.
    unsafe { CallWindowProcW(Some(procedure), hwnd, msg, wparam, lparam) }
}

unsafe extern "system" fn edit_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_SETFOCUS => {
            win::set_input_focus(hwnd, true);
            // SAFETY: forwarding WM_SETFOCUS to the original edit procedure.
            let result = unsafe { call_subclass_previous(hwnd, msg, wparam, lparam) };
            win::redraw_input_frame(hwnd);
            return result;
        }
        WM_KILLFOCUS => {
            win::set_input_focus(hwnd, false);
            // SAFETY: forwarding WM_KILLFOCUS to the original edit procedure.
            let result = unsafe { call_subclass_previous(hwnd, msg, wparam, lparam) };
            win::redraw_input_frame(hwnd);
            return result;
        }
        WM_NCPAINT | WM_PAINT => {
            // SAFETY: forwarding paint messages to the original edit procedure, then
            // repainting our flat 1px border so the control's own frame does not cover it.
            let result = unsafe { call_subclass_previous(hwnd, msg, wparam, lparam) };
            win::paint_input_border(hwnd);
            return result;
        }
        WM_KEYDOWN => {
            // SAFETY: GetKeyState has no preconditions and reads the current key state.
            let ctrl_down = unsafe { GetKeyState(VK_CONTROL as i32) } < 0;
            let alt_down = unsafe { GetKeyState(VK_MENU as i32) } < 0;
            if handle_edit_key(hwnd, msg, wparam, ctrl_down, alt_down) {
                return 0;
            }
        }
        WM_RBUTTONUP => {
            let mut point = POINT::default();
            // SAFETY: point is a valid out pointer for GetCursorPos.
            unsafe {
                GetCursorPos(&mut point);
            }
            show_edit_context_menu(hwnd, point.x, point.y);
            return 0;
        }
        WM_CONTEXTMENU => {
            let (x, y) = if lparam == -1 {
                let mut rect = RECT::default();
                // SAFETY: hwnd is live and rect is a valid out pointer.
                unsafe {
                    GetWindowRect(hwnd, &mut rect);
                }
                (rect.left, rect.bottom)
            } else {
                (
                    ((lparam & 0xFFFF) as i16) as i32,
                    (((lparam >> 16) & 0xFFFF) as i16) as i32,
                )
            };
            show_edit_context_menu(hwnd, x, y);
            return 0;
        }
        _ => {}
    }
    // SAFETY: forwarding the remaining messages to the original edit procedure.
    unsafe { call_subclass_previous(hwnd, msg, wparam, lparam) }
}

unsafe extern "system" fn combo_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_SETFOCUS => {
            win::set_input_focus(hwnd, true);
            // SAFETY: forwarding WM_SETFOCUS to the original combo procedure.
            let result = unsafe { call_subclass_previous(hwnd, msg, wparam, lparam) };
            win::redraw_input_frame(hwnd);
            return result;
        }
        WM_KILLFOCUS => {
            win::set_input_focus(hwnd, false);
            // SAFETY: forwarding WM_KILLFOCUS to the original combo procedure.
            let result = unsafe { call_subclass_previous(hwnd, msg, wparam, lparam) };
            win::redraw_input_frame(hwnd);
            return result;
        }
        WM_NCPAINT | WM_PAINT => {
            // SAFETY: forwarding paint messages to the original combo procedure, then
            // repainting our flat 1px border so the control's own frame does not cover it.
            let result = unsafe { call_subclass_previous(hwnd, msg, wparam, lparam) };
            win::paint_input_border(hwnd);
            return result;
        }
        _ => {}
    }
    // SAFETY: forwarding the remaining messages to the original combo procedure.
    unsafe { call_subclass_previous(hwnd, msg, wparam, lparam) }
}

fn paint_dialog_button(hwnd: HWND) {
    // SAFETY: hwnd is a live push button created by the button() helper.
    let disabled = unsafe { IsWindowEnabled(hwnd) } == 0;
    // SAFETY: BM_GETSTATE returns the button's current visual state bits.
    let state = unsafe { SendMessageW(hwnd, BM_GETSTATE, 0, 0) } as u32;
    let pressed = state & BST_PUSHED != 0;
    let focused = state & BST_FOCUS != 0;
    // SAFETY: hwnd is live and has a valid control ID.
    let primary = unsafe { GetDlgCtrlID(hwnd) } == DLG_OK;
    let (fill, mut border, foreground) = if disabled {
        (
            win::THEME_DISABLED_BG,
            win::THEME_LINE,
            win::THEME_DISABLED_TEXT,
        )
    } else if primary {
        if pressed {
            (
                win::THEME_ACCENT_PRESSED,
                win::THEME_ACCENT_PRESSED,
                win::THEME_SURFACE,
            )
        } else {
            (win::THEME_ACCENT, win::THEME_ACCENT, win::THEME_SURFACE)
        }
    } else if pressed {
        (win::THEME_BG, win::THEME_BORDER, win::THEME_TEXT)
    } else {
        (win::THEME_SURFACE, win::THEME_BORDER, win::THEME_TEXT)
    };
    if disabled {
        border = win::THEME_LINE;
    } else if focused {
        border = if primary {
            win::THEME_ACCENT_PRESSED
        } else {
            win::THEME_ACCENT
        };
    }
    let text = win::get_text(hwnd);
    let text_wide = crate::wide(&text);
    let inset = win::dpi_scale(hwnd, 1);
    let radius = win::dpi_scale(hwnd, 8);
    // SAFETY: BeginPaint/EndPaint bracket a live PAINTSTRUCT; GDI objects are restored/deleted.
    unsafe {
        let mut paint: PAINTSTRUCT = std::mem::zeroed();
        let hdc = BeginPaint(hwnd, &mut paint);
        if hdc.is_null() {
            return;
        }
        let mut client = RECT::default();
        GetClientRect(hwnd, &mut client);
        FillRect(hdc, &client, win::solid_brush(win::THEME_SURFACE) as _);
        let mut button_rect = client;
        button_rect.left += inset;
        button_rect.top += inset;
        button_rect.right -= inset;
        button_rect.bottom -= inset;
        let brush = win::solid_brush(fill);
        let pen = CreatePen(PS_SOLID, 1, border);
        let old_brush = SelectObject(hdc, brush as _);
        let old_pen = if pen.is_null() {
            SelectObject(hdc, GetStockObject(NULL_PEN))
        } else {
            SelectObject(hdc, pen as _)
        };
        RoundRect(
            hdc,
            button_rect.left,
            button_rect.top,
            button_rect.right,
            button_rect.bottom,
            radius,
            radius,
        );
        SelectObject(hdc, old_brush);
        SelectObject(hdc, old_pen);
        if !pen.is_null() {
            DeleteObject(pen as _);
        }
        let font = SendMessageW(hwnd, WM_GETFONT, 0, 0) as isize;
        let old_font = if font != 0 {
            SelectObject(hdc, font as _)
        } else {
            std::ptr::null_mut()
        };
        SetBkMode(hdc, TRANSPARENT as i32);
        SetTextColor(hdc, foreground);
        let mut text_rect = button_rect;
        if pressed {
            text_rect.top += 1;
            text_rect.bottom += 1;
        }
        DrawTextW(
            hdc,
            text_wide.as_ptr(),
            -1,
            &mut text_rect,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );
        if !old_font.is_null() {
            SelectObject(hdc, old_font);
        }
        EndPaint(hwnd, &paint);
    }
}

unsafe extern "system" fn dialog_button_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            paint_dialog_button(hwnd);
            0
        }
        WM_SETFOCUS | WM_KILLFOCUS | WM_ENABLE => {
            // SAFETY: forwarding focus/enable changes keeps default-button keyboard behavior.
            let result = unsafe { call_subclass_previous(hwnd, msg, wparam, lparam) };
            // SAFETY: hwnd is live; repaint the flat button after its state changed.
            unsafe {
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            result
        }
        _ => {
            // SAFETY: forwarding remaining button messages preserves BS_DEFPUSHBUTTON handling.
            unsafe { call_subclass_previous(hwnd, msg, wparam, lparam) }
        }
    }
}

fn window_class_name(hwnd: HWND) -> String {
    let mut buffer = [0u16; 64];
    // SAFETY: buffer is writable for its full length and hwnd is a live control.
    let length = unsafe { GetClassNameW(hwnd, buffer.as_mut_ptr(), buffer.len() as i32) };
    String::from_utf16_lossy(&buffer[..length.max(0) as usize])
}

fn input_font_role(id: i32) -> win::FontRole {
    match id {
        SETTINGS_BIND | SETTINGS_BASE | ALLOWED_FIELD | PF_EXECUTABLE | PF_PERMITTED
        | PF_ENDPOINTS | PF_RUNTIME_DLLS => win::FontRole::Mono,
        _ => win::FontRole::Body,
    }
}

/// Shared theming entry point for every modal dialog: installs flat input borders, fixed input
/// margins, flat button painting, consistent input fonts, and stores the footer divider position.
fn apply_modern_dialog_theme(hwnd: HWND, footer_top: i32) {
    win::set_dialog_footer(hwnd, footer_top);
    let mut child = unsafe { GetWindow(hwnd, GW_CHILD) };
    while !child.is_null() {
        let class = window_class_name(child);
        // SAFETY: child is a live control; GetDlgCtrlID always returns an i32.
        let id = unsafe { GetDlgCtrlID(child) };
        if class.eq_ignore_ascii_case("Edit") {
            install_edit_subclass(child);
            win::fix_input_margins(child);
            win::set_font_role(child, input_font_role(id));
        } else if class.eq_ignore_ascii_case("ComboBox") {
            install_combo_subclass(child);
            win::set_font_role(child, win::FontRole::Body);
        } else if class.eq_ignore_ascii_case("Button") {
            // SAFETY: child is a live BUTTON control; style bits are stable.
            let style = unsafe { GetWindowLongPtrW(child, GWL_STYLE) } as u32;
            if style & 0xF == 0 || style & 0xF == 1 {
                install_button_subclass(child);
            } else {
                win::set_font_role(child, win::FontRole::Body);
            }
        }
        // SAFETY: child is a live window in the dialog's child chain.
        child = unsafe { GetWindow(child, GW_HWNDNEXT) };
    }
}

fn show_edit_context_menu(hwnd: HWND, x: i32, y: i32) {
    // SAFETY: hwnd is the live EDIT control receiving WM_CONTEXTMENU.
    let style = unsafe { GetWindowLongPtrW(hwnd, GWL_STYLE) } as u32;
    let password = style & ES_PASSWORD as u32 != 0;
    let readonly = style & ES_READONLY as u32 != 0;
    // SAFETY: hwnd is a live EDIT control and no out pointer is passed.
    let has_text = unsafe { GetWindowTextLengthW(hwnd) } > 0;
    // SAFETY: EM_GETSEL with null buffers returns start/end in the low/high words.
    let selection = unsafe { SendMessageW(hwnd, EM_GETSEL, 0, 0) } as usize;
    let has_selection = (selection & 0xFFFF) != ((selection >> 16) & 0xFFFF);
    // SAFETY: CreatePopupMenu returns null only on allocation failure.
    let menu = unsafe { CreatePopupMenu() };
    if menu.is_null() {
        return;
    }
    let add_item = |label: &str, id: usize, enabled: bool| {
        let flags = MF_STRING | if enabled { 0 } else { MF_GRAYED };
        let wide_label = crate::wide(label);
        // SAFETY: menu is live and wide_label is NUL-terminated for this call.
        unsafe {
            AppendMenuW(menu, flags, id, wide_label.as_ptr());
        }
    };
    add_item("Undo", EDIT_MENU_UNDO, !readonly);
    // SAFETY: menu is live; a separator uses null text.
    unsafe {
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
    }
    add_item(
        "Cut",
        EDIT_MENU_CUT,
        has_selection && !readonly && !password,
    );
    add_item("Copy", EDIT_MENU_COPY, has_selection && !password);
    add_item("Paste", EDIT_MENU_PASTE, !readonly);
    add_item("Delete", EDIT_MENU_DELETE, has_selection && !readonly);
    // SAFETY: menu is live; a separator uses null text.
    unsafe {
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
    }
    add_item("Select All\tCtrl+A", EDIT_MENU_SELECT_ALL, has_text);
    // SAFETY: menu is live; TrackPopupMenuEx returns the chosen command with TPM_RETURNCMD.
    let command = unsafe {
        TrackPopupMenuEx(
            menu,
            TPM_RETURNCMD | TPM_NONOTIFY | TPM_LEFTALIGN | TPM_TOPALIGN,
            x,
            y,
            hwnd,
            std::ptr::null(),
        )
    } as usize;
    // SAFETY: menu was created by CreatePopupMenu above.
    unsafe {
        DestroyMenu(menu);
    }
    if command == 0 {
        return;
    }
    // SAFETY: hwnd is the EDIT control that owns the menu command.
    unsafe {
        SetFocus(hwnd);
        match command {
            EDIT_MENU_UNDO => {
                SendMessageW(hwnd, WM_UNDO, 0, 0);
            }
            EDIT_MENU_CUT => {
                SendMessageW(hwnd, WM_CUT, 0, 0);
            }
            EDIT_MENU_COPY => {
                SendMessageW(hwnd, WM_COPY, 0, 0);
            }
            EDIT_MENU_PASTE => {
                SendMessageW(hwnd, WM_PASTE, 0, 0);
            }
            EDIT_MENU_DELETE => {
                SendMessageW(hwnd, WM_CLEAR, 0, 0);
            }
            EDIT_MENU_SELECT_ALL => {
                SendMessageW(hwnd, EM_SETSEL, 0, -1);
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn edit(
    parent: HWND,
    id: i32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    password: bool,
    multiline: bool,
) -> HWND {
    let mut style = WS_EDIT | WS_TABSTOP;
    if password {
        style |= ES_PASSWORD as u32;
    }
    if multiline {
        style |= (ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN) as u32 | WS_VSCROLL;
    } else {
        style |= ES_AUTOHSCROLL as u32;
    }
    win::child(parent, "EDIT", "", style, 0, id, x, y, width, height)
}

#[allow(clippy::too_many_arguments)]
fn radio(
    parent: HWND,
    text: &str,
    id: i32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    group: bool,
) -> HWND {
    let style = WS_RADIO | if group { WS_GROUP } else { 0 };
    win::child(parent, "BUTTON", text, style, 0, id, x, y, width, height)
}

fn checkbox(parent: HWND, text: &str, id: i32, x: i32, y: i32, width: i32, height: i32) -> HWND {
    win::child(parent, "BUTTON", text, WS_CHECK, 0, id, x, y, width, height)
}

fn combo(parent: HWND, id: i32, x: i32, y: i32, width: i32, height: i32, items: &[&str]) -> HWND {
    let style =
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | WS_BORDER | CBS_DROPDOWNLIST as u32;
    let hwnd = win::child(parent, "COMBOBOX", "", style, 0, id, x, y, width, height);
    for item in items {
        let item_wide = crate::wide(item);
        // SAFETY: combo is a live control and item is a NUL-terminated UTF-16 string.
        unsafe {
            SendMessageW(hwnd, CB_ADDSTRING, 0, item_wide.as_ptr() as isize);
        }
    }
    hwnd
}

fn is_checked(hwnd: HWND) -> bool {
    // SAFETY: hwnd is a live button control.
    (unsafe { SendMessageW(hwnd, BM_GETCHECK, 0, 0) })
        == windows_sys::Win32::UI::Controls::BST_CHECKED as isize
}

fn set_checked(hwnd: HWND, checked: bool) {
    let state = if checked {
        windows_sys::Win32::UI::Controls::BST_CHECKED
    } else {
        windows_sys::Win32::UI::Controls::BST_UNCHECKED
    };
    // SAFETY: hwnd is a live button control.
    unsafe {
        SendMessageW(hwnd, BM_SETCHECK, state as usize, 0);
    }
}

fn combo_selected(hwnd: HWND) -> i32 {
    // SAFETY: hwnd is a live combo box control.
    unsafe { SendMessageW(hwnd, CB_GETCURSEL, 0, 0) as i32 }
}

fn combo_select(hwnd: HWND, index: usize) {
    // SAFETY: hwnd is a live combo box control.
    unsafe {
        SendMessageW(hwnd, CB_SETCURSEL, index, 0);
    }
}

fn show_dialog_error(hwnd: HWND, error_id: i32, message: &str) {
    set_dialog_status_text(hwnd, error_id, message);
}

fn pick_file(parent: HWND, title: &str, filter: &str) -> Option<String> {
    let mut buffer = vec![0u16; 1024];
    let filter_wide: Vec<u16> = filter.encode_utf16().chain(std::iter::once(0)).collect();
    let title_wide = crate::wide(title);
    // SAFETY: OPENFILENAMEW is a plain C struct zero-initialized with live buffers.
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = parent;
    ofn.lpstrFilter = filter_wide.as_ptr();
    ofn.lpstrFile = buffer.as_mut_ptr();
    ofn.nMaxFile = buffer.len() as u32;
    ofn.lpstrTitle = title_wide.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;
    // SAFETY: GetOpenFileNameW displays the common dialog with the fields above.
    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok == 0 {
        return None;
    }
    let end = buffer.iter().position(|unit| *unit == 0).unwrap_or(0);
    Some(String::from_utf16_lossy(&buffer[..end]))
}

fn pick_folder(parent: HWND, title: &str) -> Option<String> {
    let title_wide = crate::wide(title);
    // SAFETY: BROWSEINFOW is a plain C struct zero-initialized with a live title buffer.
    let mut browse: BROWSEINFOW = unsafe { std::mem::zeroed() };
    browse.hwndOwner = parent;
    browse.lpszTitle = title_wide.as_ptr();
    browse.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    // SAFETY: browse is valid for the call and returns an owned PIDL.
    let pidl = unsafe { SHBrowseForFolderW(&browse) };
    if pidl.is_null() {
        return None;
    }
    let mut buffer = vec![0u16; 32768];
    // SAFETY: pidl is a valid PIDL and buffer is writable for its full length.
    let ok = unsafe { SHGetPathFromIDListW(pidl, buffer.as_mut_ptr()) };
    // SAFETY: pidl was allocated by the shell dialog.
    unsafe { CoTaskMemFree(pidl as *const core::ffi::c_void) };
    if ok == 0 {
        return None;
    }
    let end = buffer.iter().position(|unit| *unit == 0).unwrap_or(0);
    Some(String::from_utf16_lossy(&buffer[..end]))
}

fn append_permitted_path(hwnd: HWND, path: &str) {
    let current = win::get_text(win::hwnd_from_id(hwnd, PF_PERMITTED));
    let trimmed = current.trim();
    if trimmed
        .lines()
        .any(|line| line.trim().eq_ignore_ascii_case(path))
    {
        return;
    }
    let updated = if trimmed.is_empty() {
        path.to_string()
    } else {
        format!("{trimmed}\r\n{path}")
    };
    win::set_text(win::hwnd_from_id(hwnd, PF_PERMITTED), &updated);
}

fn sanitize_filename(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | ' ') {
                character
            } else {
                '_'
            }
        })
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        "sandbox".to_string()
    } else {
        cleaned.to_string()
    }
}

fn pick_save_file(parent: HWND, title: &str, filter: &str, default_name: &str) -> Option<String> {
    let mut buffer = vec![0u16; 1024];
    for (index, unit) in default_name
        .encode_utf16()
        .take(buffer.len().saturating_sub(1))
        .enumerate()
    {
        buffer[index] = unit;
    }
    let filter_wide: Vec<u16> = filter.encode_utf16().chain(std::iter::once(0)).collect();
    let title_wide = crate::wide(title);
    let extension = crate::wide("huskbackup");
    // SAFETY: OPENFILENAMEW is a plain C struct zero-initialized with live buffers.
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = parent;
    ofn.lpstrFilter = filter_wide.as_ptr();
    ofn.lpstrFile = buffer.as_mut_ptr();
    ofn.nMaxFile = buffer.len() as u32;
    ofn.lpstrTitle = title_wide.as_ptr();
    ofn.lpstrDefExt = extension.as_ptr();
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;
    // SAFETY: GetSaveFileNameW displays the common dialog with the fields above.
    let ok = unsafe { GetSaveFileNameW(&mut ofn) };
    if ok == 0 {
        return None;
    }
    let end = buffer.iter().position(|unit| *unit == 0).unwrap_or(0);
    Some(String::from_utf16_lossy(&buffer[..end]))
}

// ---------- Remote / API settings dialog ----------

struct SettingsDialogState {
    client: *mut UiClient,
    result: Option<Value>,
}

const SETTINGS_CLASS: &str = "HuskSettingsDialog";

fn run_settings_dialog(
    parent: HWND,
    client: *mut UiClient,
    current: &str,
    current_base_url: &str,
) -> Option<Value> {
    register_dialog_class(SETTINGS_CLASS, settings_wndproc).ok()?;
    let s = |value: i32| win::dpi_scale(parent, value);
    let hwnd = create_dialog(
        parent,
        SETTINGS_CLASS,
        "Remote / API settings",
        s(560),
        s(284),
        0,
    )
    .ok()?;
    section_label(hwnd, "Remote API", s(16), s(10), s(528), s(18));
    field_label(
        hwnd,
        "API listener address (IP:port)",
        s(16),
        s(36),
        s(528),
        s(18),
    );
    edit(
        hwnd,
        SETTINGS_BIND,
        s(16),
        s(56),
        s(528),
        s(26),
        false,
        false,
    );
    win::set_text(win::hwnd_from_id(hwnd, SETTINGS_BIND), current);
    hint_label(
        hwnd,
        "Default: 127.0.0.1:8765 (this machine only). Use 0.0.0.0:8765 or a LAN IP to open the per-container remote viewer from another device. The remote viewer and HTTP API use Windows administrator credentials; use only a trusted LAN/VPN or TLS reverse proxy. Changes apply immediately.",
        s(16),
        s(88),
        s(528),
        s(46),
    );
    field_label(
        hwnd,
        "Public VNC URL base (optional)",
        s(16),
        s(142),
        s(528),
        s(18),
    );
    edit(
        hwnd,
        SETTINGS_BASE,
        s(16),
        s(162),
        s(528),
        s(26),
        false,
        false,
    );
    win::set_text(win::hwnd_from_id(hwnd, SETTINGS_BASE), current_base_url);
    hint_label(
        hwnd,
        "Example: https://vnc.example.com. Leave blank to use the listener address. Used only for copied VNC URLs; point the domain or TLS reverse proxy at this API listener.",
        s(16),
        s(194),
        s(528),
        s(32),
    );
    error_label(hwnd, DLG_ERROR, s(16), s(232), s(528), s(34), false);
    button(hwnd, "Save", DLG_OK, s(456), s(284), s(88), s(28), true);
    button(
        hwnd,
        "Cancel",
        DLG_CANCEL,
        s(360),
        s(284),
        s(88),
        s(28),
        false,
    );
    apply_modern_dialog_theme(hwnd, s(232));
    configure_dialog_status(
        hwnd,
        s(226),
        &[DialogStatusSpec {
            id: DLG_ERROR,
            x: s(16),
            width: s(528),
            height: s(34),
        }],
        &[
            DialogButtonSpec {
                id: DLG_OK,
                x: s(456),
                width: s(88),
            },
            DialogButtonSpec {
                id: DLG_CANCEL,
                x: s(360),
                width: s(88),
            },
        ],
        s(28),
        s(12),
    );
    let state = Box::into_raw(Box::new(SettingsDialogState {
        client,
        result: None,
    }));
    win::set_user_data(hwnd, state as isize);
    win::show(hwnd);
    win::modal_loop(hwnd, parent);
    let state = unsafe { Box::from_raw(state) };
    state.result
}

unsafe extern "system" fn settings_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if let Some(result) = win::dialog_theme_proc(hwnd, msg, wparam, lparam) {
        return result;
    }
    let pointer = win::user_data(hwnd) as *mut SettingsDialogState;
    if pointer.is_null() {
        return win::default_proc(hwnd, msg, wparam, lparam);
    }
    match msg {
        WM_COMMAND => {
            let id = win::lo_word(wparam) as i32;
            if win::hi_word(wparam) == BN_CLICKED {
                match id {
                    DLG_OK => {
                        let state = unsafe { &mut *pointer };
                        let api_bind = win::get_text(win::hwnd_from_id(hwnd, SETTINGS_BIND));
                        let remote_base_url = win::get_text(win::hwnd_from_id(hwnd, SETTINGS_BASE));
                        match unsafe {
                            client_request(
                                state.client,
                                "set_api_bind",
                                json!({
                                    "api_bind": api_bind,
                                    "remote_base_url": remote_base_url,
                                }),
                            )
                        } {
                            Ok(value) => {
                                state.result = Some(value);
                                // SAFETY: closing the dialog ends its modal loop.
                                unsafe {
                                    win::close_modal(hwnd);
                                }
                            }
                            Err(message) => show_dialog_error(hwnd, DLG_ERROR, &message),
                        }
                    }
                    DLG_CANCEL => {
                        // SAFETY: closing the dialog ends its modal loop.
                        unsafe {
                            win::close_modal(hwnd);
                        }
                    }
                    _ => {}
                }
            }
            0
        }
        WM_DPICHANGED => {
            win::apply_suggested_rect(hwnd, lparam);
            win::refresh_fonts(hwnd, win::dpi_for_window(hwnd));
            0
        }
        WM_CLOSE => {
            // SAFETY: closing the dialog ends its modal loop.
            unsafe {
                win::close_modal(hwnd);
            }
            0
        }
        _ => win::default_proc(hwnd, msg, wparam, lparam),
    }
}

// ---------- Allowed Windows users dialog ----------

const ALLOWED_FIELD: i32 = 90;

struct AllowedUsersDialogState {
    client: *mut UiClient,
    result: Option<Value>,
}

const ALLOWED_USERS_CLASS: &str = "HuskAllowedUsersDialog";

fn split_allowed_users(raw: &str) -> Vec<String> {
    let mut users: Vec<String> = Vec::new();
    for part in raw.split([',', ';', '\n', '\r']) {
        let trimmed = part.trim();
        if !trimmed.is_empty()
            && !users
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(trimmed))
        {
            users.push(trimmed.to_string());
        }
    }
    users
}

fn run_allowed_users_dialog(parent: HWND, client: *mut UiClient, current: &str) -> Option<Value> {
    register_dialog_class(ALLOWED_USERS_CLASS, allowed_users_wndproc).ok()?;
    let s = |value: i32| win::dpi_scale(parent, value);
    let hwnd = create_dialog(
        parent,
        ALLOWED_USERS_CLASS,
        "Allowed Windows users",
        s(560),
        s(234),
        0,
    )
    .ok()?;
    section_label(hwnd, "Access control", s(16), s(10), s(528), s(18));
    field_label(
        hwnd,
        "Allowed Windows users (comma-separated)",
        s(16),
        s(36),
        s(528),
        s(18),
    );
    edit(
        hwnd,
        ALLOWED_FIELD,
        s(16),
        s(56),
        s(528),
        s(26),
        false,
        false,
    );
    win::set_text(win::hwnd_from_id(hwnd, ALLOWED_FIELD), current);
    hint_label(
        hwnd,
        "Use Windows account names such as PC\\Administrator or Administrator. Each listed account must be a local Administrator. Listed accounts restrict UAC approval, API login, and remote viewer login. Leave blank to allow any local Administrator for UAC only; API and remote login require at least one listed account.",
        s(16),
        s(88),
        s(528),
        s(88),
    );
    error_label(hwnd, DLG_ERROR, s(16), s(182), s(528), s(34), false);
    button(hwnd, "Save", DLG_OK, s(456), s(238), s(88), s(28), true);
    button(
        hwnd,
        "Cancel",
        DLG_CANCEL,
        s(360),
        s(238),
        s(88),
        s(28),
        false,
    );
    apply_modern_dialog_theme(hwnd, s(182));
    configure_dialog_status(
        hwnd,
        s(176),
        &[DialogStatusSpec {
            id: DLG_ERROR,
            x: s(16),
            width: s(528),
            height: s(34),
        }],
        &[
            DialogButtonSpec {
                id: DLG_OK,
                x: s(456),
                width: s(88),
            },
            DialogButtonSpec {
                id: DLG_CANCEL,
                x: s(360),
                width: s(88),
            },
        ],
        s(28),
        s(12),
    );
    let state = Box::into_raw(Box::new(AllowedUsersDialogState {
        client,
        result: None,
    }));
    win::set_user_data(hwnd, state as isize);
    win::show(hwnd);
    win::modal_loop(hwnd, parent);
    let state = unsafe { Box::from_raw(state) };
    state.result
}

unsafe extern "system" fn allowed_users_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if let Some(result) = win::dialog_theme_proc(hwnd, msg, wparam, lparam) {
        return result;
    }
    let pointer = win::user_data(hwnd) as *mut AllowedUsersDialogState;
    if pointer.is_null() {
        return win::default_proc(hwnd, msg, wparam, lparam);
    }
    match msg {
        WM_COMMAND => {
            let id = win::lo_word(wparam) as i32;
            if win::hi_word(wparam) == BN_CLICKED {
                match id {
                    DLG_OK => {
                        let state = unsafe { &mut *pointer };
                        let raw = win::get_text(win::hwnd_from_id(hwnd, ALLOWED_FIELD));
                        let users = split_allowed_users(&raw);
                        match unsafe {
                            client_request(
                                state.client,
                                "set_allowed_users",
                                json!({"users": users}),
                            )
                        } {
                            Ok(value) => {
                                state.result = Some(value);
                                // SAFETY: closing the dialog ends its modal loop.
                                unsafe {
                                    win::close_modal(hwnd);
                                }
                            }
                            Err(message) => show_dialog_error(hwnd, DLG_ERROR, &message),
                        }
                    }
                    DLG_CANCEL => {
                        // SAFETY: closing the dialog ends its modal loop.
                        unsafe {
                            win::close_modal(hwnd);
                        }
                    }
                    _ => {}
                }
            }
            0
        }
        WM_DPICHANGED => {
            win::apply_suggested_rect(hwnd, lparam);
            win::refresh_fonts(hwnd, win::dpi_for_window(hwnd));
            0
        }
        WM_CLOSE => {
            // SAFETY: closing the dialog ends its modal loop.
            unsafe {
                win::close_modal(hwnd);
            }
            0
        }
        _ => win::default_proc(hwnd, msg, wparam, lparam),
    }
}

// ---------- Profile add/edit dialog ----------

struct ProfileDialogState {
    client: *mut UiClient,
    form: ProfileForm,
    result: Option<Value>,
}

const PROFILE_CLASS: &str = "HuskProfileDialog";

fn run_profile_dialog(parent: HWND, app: &mut AppState, mut form: ProfileForm) -> Option<Value> {
    let client = app.client.as_mut()? as *mut UiClient;
    register_dialog_class(PROFILE_CLASS, profile_wndproc).ok()?;
    if form.runtime_dlls_text.trim().is_empty() && !form.executable.trim().is_empty() {
        let detected = crate::sandbox::detect_protected_runtime_dlls(&form.executable);
        if !detected.is_empty() {
            form.runtime_dlls_text = detected.join("\n");
        }
    }
    let s = |value: i32| win::dpi_scale(parent, value);
    let title = if form.is_edit() {
        "Edit application"
    } else {
        ADD_APPLICATION
    };
    let hwnd = create_dialog(parent, PROFILE_CLASS, title, s(760), s(516), 0).ok()?;
    section_label(hwnd, "Application", s(16), s(8), s(728), s(18));
    field_label(hwnd, "Application name", s(16), s(30), s(350), s(16));
    edit(hwnd, PF_NAME, s(16), s(48), s(350), s(22), false, false);
    field_label(hwnd, "Application identifier", s(390), s(30), s(354), s(16));
    edit(hwnd, PF_APP_ID, s(390), s(48), s(354), s(22), false, false);

    field_label(hwnd, "Executable", s(16), s(76), s(620), s(16));
    edit(
        hwnd,
        PF_EXECUTABLE,
        s(16),
        s(94),
        s(620),
        s(22),
        false,
        false,
    );
    button(
        hwnd,
        "Browse…",
        PF_BROWSE,
        s(644),
        s(94),
        s(100),
        s(22),
        false,
    );

    section_label(hwnd, "Process matching", s(16), s(126), s(728), s(18));
    field_label(
        hwnd,
        "Process names (one per line)",
        s(16),
        s(148),
        s(350),
        s(16),
    );
    edit(
        hwnd,
        PF_PROCESS_NAMES,
        s(16),
        s(166),
        s(350),
        s(34),
        false,
        true,
    );
    field_label(
        hwnd,
        "Helper rules (process name, or name = full path)",
        s(390),
        s(148),
        s(354),
        s(16),
    );
    edit(hwnd, PF_HELPERS, s(390), s(166), s(354), s(34), false, true);

    section_label(hwnd, "Isolation & network", s(16), s(210), s(728), s(18));
    field_label(hwnd, "Launch mode", s(16), s(232), s(96), s(16));
    radio(
        hwnd,
        "Isolated",
        PF_MODE_ISOLATED,
        s(112),
        s(250),
        s(92),
        s(22),
        true,
    );
    radio(
        hwnd,
        LAUNCHER_ONLY,
        PF_MODE_LAUNCHER,
        s(210),
        s(250),
        s(156),
        s(22),
        false,
    );
    field_label(hwnd, "Identity mode", s(390), s(232), s(100), s(16));
    radio(
        hwnd,
        "Dedicated user",
        PF_ID_DEDICATED,
        s(496),
        s(250),
        s(112),
        s(22),
        true,
    );
    radio(
        hwnd,
        SHARED_IDENTITY,
        PF_ID_SHARED,
        s(616),
        s(250),
        s(128),
        s(22),
        false,
    );

    field_label(hwnd, "Network policy", s(16), s(278), s(100), s(16));
    combo(
        hwnd,
        PF_NETWORK,
        s(120),
        s(276),
        s(160),
        s(120),
        &["Allow", "Block", "Restrict"],
    );
    checkbox(hwnd, APPLOCK, PF_APPLOCK, s(390), s(276), s(100), s(22));
    field_label(hwnd, IDLE_TIMEOUT_MINUTES, s(500), s(278), s(124), s(16));
    edit(hwnd, PF_TIMEOUT, s(632), s(276), s(72), s(22), false, false);

    section_label(
        hwnd,
        "Sandbox files & runtime",
        s(16),
        s(308),
        s(728),
        s(18),
    );
    field_label(
        hwnd,
        "Permitted files/directories (mounted read-only, one per line)",
        s(16),
        s(330),
        s(350),
        s(28),
    );
    edit(
        hwnd,
        PF_PERMITTED,
        s(16),
        s(358),
        s(246),
        s(40),
        false,
        true,
    );
    button(
        hwnd,
        "Add file…",
        PF_PERMITTED_ADD_FILE,
        s(270),
        s(358),
        s(96),
        s(19),
        false,
    );
    button(
        hwnd,
        "Add folder…",
        PF_PERMITTED_ADD_FOLDER,
        s(270),
        s(379),
        s(96),
        s(19),
        false,
    );

    field_label(
        hwnd,
        "Network endpoints (protocol,address,port per line)",
        s(390),
        s(330),
        s(354),
        s(28),
    );
    edit(
        hwnd,
        PF_ENDPOINTS,
        s(390),
        s(358),
        s(354),
        s(40),
        false,
        true,
    );

    field_label(
        hwnd,
        "Protected runtime DLLs (one per line, copied into sandbox)",
        s(16),
        s(406),
        s(620),
        s(16),
    );
    button(
        hwnd,
        "Detect DLLs",
        PF_DETECT_DLLS,
        s(644),
        s(404),
        s(100),
        s(20),
        false,
    );
    edit(
        hwnd,
        PF_RUNTIME_DLLS,
        s(16),
        s(424),
        s(728),
        s(34),
        false,
        true,
    );

    error_label(hwnd, PF_WARNING, s(16), s(460), s(728), s(28), true);
    error_label(hwnd, PF_ERROR, s(16), s(488), s(728), s(28), false);
    button(hwnd, "Save", DLG_OK, s(560), s(470), s(88), s(28), true);
    button(
        hwnd,
        "Cancel",
        DLG_CANCEL,
        s(656),
        s(470),
        s(88),
        s(28),
        false,
    );
    apply_modern_dialog_theme(hwnd, s(464));
    configure_dialog_status(
        hwnd,
        s(458),
        &[
            DialogStatusSpec {
                id: PF_WARNING,
                x: s(16),
                width: s(728),
                height: s(28),
            },
            DialogStatusSpec {
                id: PF_ERROR,
                x: s(16),
                width: s(728),
                height: s(28),
            },
        ],
        &[
            DialogButtonSpec {
                id: DLG_OK,
                x: s(560),
                width: s(88),
            },
            DialogButtonSpec {
                id: DLG_CANCEL,
                x: s(656),
                width: s(88),
            },
        ],
        s(28),
        s(12),
    );

    apply_profile_form_to_controls(hwnd, &form);
    let state = Box::into_raw(Box::new(ProfileDialogState {
        client,
        form,
        result: None,
    }));
    win::set_user_data(hwnd, state as isize);
    profile_sync_controls(hwnd, unsafe { &mut (*state).form });
    win::show(hwnd);
    win::modal_loop(hwnd, parent);
    let state = unsafe { Box::from_raw(state) };
    state.result
}

fn apply_profile_form_to_controls(hwnd: HWND, form: &ProfileForm) {
    win::set_text(win::hwnd_from_id(hwnd, PF_NAME), &form.name);
    win::set_text(win::hwnd_from_id(hwnd, PF_EXECUTABLE), &form.executable);
    win::set_text(win::hwnd_from_id(hwnd, PF_APP_ID), &form.app_id);
    win::set_text(
        win::hwnd_from_id(hwnd, PF_PROCESS_NAMES),
        &form.process_names_text,
    );
    win::set_text(win::hwnd_from_id(hwnd, PF_HELPERS), &form.helper_rules_text);
    win::set_text(
        win::hwnd_from_id(hwnd, PF_PERMITTED),
        &form.permitted_paths_text,
    );
    win::set_text(
        win::hwnd_from_id(hwnd, PF_ENDPOINTS),
        &form.network_endpoints_text,
    );
    win::set_text(
        win::hwnd_from_id(hwnd, PF_RUNTIME_DLLS),
        &form.runtime_dlls_text,
    );
    win::set_text(
        win::hwnd_from_id(hwnd, PF_TIMEOUT),
        &form.idle_timeout_minutes.to_string(),
    );
    set_checked(
        win::hwnd_from_id(hwnd, PF_MODE_ISOLATED),
        form.launch_mode == Some(LaunchMode::Isolated),
    );
    set_checked(
        win::hwnd_from_id(hwnd, PF_MODE_LAUNCHER),
        form.launch_mode == Some(LaunchMode::LauncherOnly),
    );
    set_checked(
        win::hwnd_from_id(hwnd, PF_ID_DEDICATED),
        form.identity_mode == Some(IdentityMode::DedicatedUser),
    );
    set_checked(
        win::hwnd_from_id(hwnd, PF_ID_SHARED),
        form.identity_mode == Some(IdentityMode::ExistingUser),
    );
    set_checked(win::hwnd_from_id(hwnd, PF_APPLOCK), form.applock_enabled);
    combo_select(
        win::hwnd_from_id(hwnd, PF_NETWORK),
        match form.network_policy {
            NetworkPolicy::Allow => 0,
            NetworkPolicy::Block => 1,
            NetworkPolicy::Restrict => 2,
        },
    );
}

fn profile_sync_controls(hwnd: HWND, form: &mut ProfileForm) {
    form.name = win::get_text(win::hwnd_from_id(hwnd, PF_NAME));
    form.executable = win::get_text(win::hwnd_from_id(hwnd, PF_EXECUTABLE));
    form.app_id = win::get_text(win::hwnd_from_id(hwnd, PF_APP_ID));
    form.process_names_text = win::get_text(win::hwnd_from_id(hwnd, PF_PROCESS_NAMES));
    form.helper_rules_text = win::get_text(win::hwnd_from_id(hwnd, PF_HELPERS));
    form.permitted_paths_text = win::get_text(win::hwnd_from_id(hwnd, PF_PERMITTED));
    form.network_endpoints_text = win::get_text(win::hwnd_from_id(hwnd, PF_ENDPOINTS));
    form.runtime_dlls_text = win::get_text(win::hwnd_from_id(hwnd, PF_RUNTIME_DLLS));
    form.launch_mode = if is_checked(win::hwnd_from_id(hwnd, PF_MODE_ISOLATED)) {
        Some(LaunchMode::Isolated)
    } else if is_checked(win::hwnd_from_id(hwnd, PF_MODE_LAUNCHER)) {
        Some(LaunchMode::LauncherOnly)
    } else {
        None
    };
    form.identity_mode = if is_checked(win::hwnd_from_id(hwnd, PF_ID_SHARED)) {
        Some(IdentityMode::ExistingUser)
    } else if is_checked(win::hwnd_from_id(hwnd, PF_ID_DEDICATED)) {
        Some(IdentityMode::DedicatedUser)
    } else {
        None
    };
    form.network_policy = match combo_selected(win::hwnd_from_id(hwnd, PF_NETWORK)) {
        1 => NetworkPolicy::Block,
        2 => NetworkPolicy::Restrict,
        _ => NetworkPolicy::Allow,
    };
    form.applock_enabled = is_checked(win::hwnd_from_id(hwnd, PF_APPLOCK));
    form.idle_timeout_minutes = win::get_text(win::hwnd_from_id(hwnd, PF_TIMEOUT))
        .trim()
        .parse()
        .unwrap_or(0);

    let identity_enabled = form.launch_mode == Some(LaunchMode::Isolated);
    win::enable(win::hwnd_from_id(hwnd, PF_ID_DEDICATED), identity_enabled);
    win::enable(win::hwnd_from_id(hwnd, PF_ID_SHARED), identity_enabled);
    set_dialog_status_text(hwnd, PF_WARNING, &form.warning_text());
    win::enable(win::hwnd_from_id(hwnd, DLG_OK), form.save_enabled());
}

unsafe extern "system" fn profile_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if let Some(result) = win::dialog_theme_proc(hwnd, msg, wparam, lparam) {
        return result;
    }
    let pointer = win::user_data(hwnd) as *mut ProfileDialogState;
    if pointer.is_null() {
        return win::default_proc(hwnd, msg, wparam, lparam);
    }
    match msg {
        WM_COMMAND => {
            let id = win::lo_word(wparam) as i32;
            let notification = win::hi_word(wparam);
            let state = unsafe { &mut *pointer };
            if notification == EN_CHANGE || notification == CBN_SELCHANGE {
                profile_sync_controls(hwnd, &mut state.form);
                return 0;
            }
            if notification != BN_CLICKED {
                return 0;
            }
            match id {
                DLG_OK => profile_submit(hwnd, state),
                DLG_CANCEL => {
                    // SAFETY: closing the dialog ends its modal loop.
                    unsafe {
                        win::close_modal(hwnd);
                    }
                }
                PF_BROWSE => {
                    if let Some(path) = pick_file(
                        hwnd,
                        "Select application executable",
                        "Programs (*.exe)\0*.exe\0All files (*.*)\0*.*\0\0",
                    ) {
                        win::set_text(win::hwnd_from_id(hwnd, PF_EXECUTABLE), &path);
                        if win::get_text(win::hwnd_from_id(hwnd, PF_RUNTIME_DLLS))
                            .trim()
                            .is_empty()
                        {
                            let detected = crate::sandbox::detect_protected_runtime_dlls(&path);
                            if !detected.is_empty() {
                                win::set_text(
                                    win::hwnd_from_id(hwnd, PF_RUNTIME_DLLS),
                                    &detected.join("\n"),
                                );
                            }
                        }
                        profile_sync_controls(hwnd, &mut state.form);
                    }
                }
                PF_PERMITTED_ADD_FILE => {
                    if let Some(path) =
                        pick_file(hwnd, "Select permitted file", "All files (*.*)\0*.*\0\0")
                    {
                        append_permitted_path(hwnd, &path);
                        profile_sync_controls(hwnd, &mut state.form);
                    }
                }
                PF_PERMITTED_ADD_FOLDER => {
                    if let Some(path) = pick_folder(hwnd, "Select permitted folder") {
                        append_permitted_path(hwnd, &path);
                        profile_sync_controls(hwnd, &mut state.form);
                    }
                }
                PF_DETECT_DLLS => {
                    let executable = win::get_text(win::hwnd_from_id(hwnd, PF_EXECUTABLE));
                    let detected = crate::sandbox::detect_protected_runtime_dlls(&executable);
                    win::set_text(
                        win::hwnd_from_id(hwnd, PF_RUNTIME_DLLS),
                        &detected.join("\n"),
                    );
                    profile_sync_controls(hwnd, &mut state.form);
                }
                PF_MODE_ISOLATED => {
                    set_checked(win::hwnd_from_id(hwnd, PF_MODE_ISOLATED), true);
                    set_checked(win::hwnd_from_id(hwnd, PF_MODE_LAUNCHER), false);
                    profile_sync_controls(hwnd, &mut state.form);
                }
                PF_MODE_LAUNCHER => {
                    set_checked(win::hwnd_from_id(hwnd, PF_MODE_LAUNCHER), true);
                    set_checked(win::hwnd_from_id(hwnd, PF_MODE_ISOLATED), false);
                    profile_sync_controls(hwnd, &mut state.form);
                }
                PF_ID_DEDICATED => {
                    set_checked(win::hwnd_from_id(hwnd, PF_ID_DEDICATED), true);
                    set_checked(win::hwnd_from_id(hwnd, PF_ID_SHARED), false);
                    profile_sync_controls(hwnd, &mut state.form);
                }
                PF_ID_SHARED => {
                    set_checked(win::hwnd_from_id(hwnd, PF_ID_SHARED), true);
                    set_checked(win::hwnd_from_id(hwnd, PF_ID_DEDICATED), false);
                    profile_sync_controls(hwnd, &mut state.form);
                }
                PF_APPLOCK => {
                    profile_sync_controls(hwnd, &mut state.form);
                }
                _ => {}
            }
            0
        }
        WM_DPICHANGED => {
            win::apply_suggested_rect(hwnd, lparam);
            win::refresh_fonts(hwnd, win::dpi_for_window(hwnd));
            0
        }
        WM_CLOSE => {
            // SAFETY: closing the dialog ends its modal loop.
            unsafe {
                win::close_modal(hwnd);
            }
            0
        }
        _ => win::default_proc(hwnd, msg, wparam, lparam),
    }
}

fn profile_submit(hwnd: HWND, state: &mut ProfileDialogState) {
    profile_sync_controls(hwnd, &mut state.form);
    let profile = match state.form.validate() {
        Ok(profile) => profile,
        Err(errors) => {
            show_dialog_error(hwnd, PF_ERROR, &errors.join(" "));
            return;
        }
    };
    let Ok(profile_value) = serde_json::to_value(&profile) else {
        show_dialog_error(hwnd, PF_ERROR, "Cannot serialize the profile.");
        return;
    };
    let (method, params) = if state.form.is_edit() {
        ("update_profile", json!({"profile": profile_value}))
    } else {
        ("add_profile", profile_value)
    };
    match unsafe { client_request(state.client, method, params) } {
        Ok(value) => {
            state.result = Some(value);
            // SAFETY: closing the dialog ends its modal loop.
            unsafe {
                win::close_modal(hwnd);
            }
        }
        Err(message) => show_dialog_error(hwnd, PF_ERROR, &message),
    }
}

// ---------- Reset/Delete dialog ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DestructiveKind {
    Reset,
    Delete,
}

struct DestructiveState {
    client: *mut UiClient,
    profile_id: String,
    kind: DestructiveKind,
    has_checkbox: bool,
    result: Option<Value>,
}

const DESTRUCTIVE_CLASS: &str = "HuskDestructiveDialog";

fn run_destructive_dialog(
    parent: HWND,
    client: *mut UiClient,
    profile: &Profile,
    kind: DestructiveKind,
) -> Option<Value> {
    register_dialog_class(DESTRUCTIVE_CLASS, destructive_wndproc).ok()?;
    let s = |value: i32| win::dpi_scale(parent, value);
    let title = match kind {
        DestructiveKind::Reset => RESET_SANDBOX_DATA,
        DestructiveKind::Delete => DELETE_SANDBOX_DATA,
    };
    let hwnd = create_dialog(parent, DESTRUCTIVE_CLASS, title, s(480), s(208), 0).ok()?;
    section_label(hwnd, title, s(16), s(10), s(448), s(18));
    body_label(
        hwnd,
        &format!(
            "Remove the redirected filesystem and registry data for {}?",
            profile.name
        ),
        s(16),
        s(40),
        s(448),
        s(36),
    );
    let has_checkbox = kind == DestructiveKind::Delete
        && profile.identity_mode == Some(IdentityMode::DedicatedUser);
    if has_checkbox {
        checkbox(
            hwnd,
            DELETE_WINDOWS_USER,
            DESTRUCTIVE_CHECK,
            s(16),
            s(82),
            s(448),
            s(22),
        );
    }
    error_label(hwnd, DLG_ERROR, s(16), s(112), s(448), s(34), false);
    button(hwnd, title, DLG_OK, s(224), s(166), s(140), s(28), true);
    button(
        hwnd,
        "Cancel",
        DLG_CANCEL,
        s(372),
        s(166),
        s(92),
        s(28),
        false,
    );
    let content_bottom = if has_checkbox { s(104) } else { s(76) };
    apply_modern_dialog_theme(hwnd, content_bottom + s(6));
    configure_dialog_status(
        hwnd,
        content_bottom,
        &[DialogStatusSpec {
            id: DLG_ERROR,
            x: s(16),
            width: s(448),
            height: s(34),
        }],
        &[
            DialogButtonSpec {
                id: DLG_OK,
                x: s(224),
                width: s(140),
            },
            DialogButtonSpec {
                id: DLG_CANCEL,
                x: s(372),
                width: s(92),
            },
        ],
        s(28),
        s(12),
    );
    let state = Box::into_raw(Box::new(DestructiveState {
        client,
        profile_id: profile.id.clone(),
        kind,
        has_checkbox,
        result: None,
    }));
    win::set_user_data(hwnd, state as isize);
    win::show(hwnd);
    win::modal_loop(hwnd, parent);
    let state = unsafe { Box::from_raw(state) };
    state.result
}

unsafe extern "system" fn destructive_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if let Some(result) = win::dialog_theme_proc(hwnd, msg, wparam, lparam) {
        return result;
    }
    let pointer = win::user_data(hwnd) as *mut DestructiveState;
    if pointer.is_null() {
        return win::default_proc(hwnd, msg, wparam, lparam);
    }
    match msg {
        WM_COMMAND => {
            let id = win::lo_word(wparam) as i32;
            if win::hi_word(wparam) == BN_CLICKED {
                let state = unsafe { &mut *pointer };
                match id {
                    DLG_CANCEL => {
                        // SAFETY: closing the dialog ends its modal loop.
                        unsafe {
                            win::close_modal(hwnd);
                        }
                    }
                    DLG_OK => {
                        let delete_user = state.has_checkbox
                            && is_checked(win::hwnd_from_id(hwnd, DESTRUCTIVE_CHECK));
                        let (method, params) = match state.kind {
                            DestructiveKind::Reset => {
                                ("reset_sandbox", json!({"profile_id": state.profile_id}))
                            }
                            DestructiveKind::Delete => (
                                "delete_sandbox",
                                json!({
                                    "profile_id": state.profile_id,
                                    "delete_user": delete_user,
                                }),
                            ),
                        };
                        match unsafe { client_request(state.client, method, params) } {
                            Ok(value) => {
                                state.result = Some(value);
                                // SAFETY: closing the dialog ends its modal loop.
                                unsafe {
                                    win::close_modal(hwnd);
                                }
                            }
                            Err(message) => show_dialog_error(hwnd, DLG_ERROR, &message),
                        }
                    }
                    _ => {}
                }
            }
            0
        }
        WM_DPICHANGED => {
            win::apply_suggested_rect(hwnd, lparam);
            win::refresh_fonts(hwnd, win::dpi_for_window(hwnd));
            0
        }
        WM_CLOSE => {
            // SAFETY: closing the dialog ends its modal loop.
            unsafe {
                win::close_modal(hwnd);
            }
            0
        }
        _ => win::default_proc(hwnd, msg, wparam, lparam),
    }
}

// ---------- Identity change dialog ----------

struct IdentityState {
    client: *mut UiClient,
    profile_id: String,
    result: Option<Value>,
}

const IDENTITY_CLASS: &str = "HuskIdentityDialog";

fn run_identity_dialog(parent: HWND, client: *mut UiClient, profile: &Profile) -> Option<Value> {
    register_dialog_class(IDENTITY_CLASS, identity_wndproc).ok()?;
    let s = |value: i32| win::dpi_scale(parent, value);
    let hwnd = create_dialog(
        parent,
        IDENTITY_CLASS,
        CHANGE_IDENTITY_MODE,
        s(460),
        s(182),
        0,
    )
    .ok()?;
    section_label(hwnd, CHANGE_IDENTITY_MODE, s(16), s(14), s(444), s(18));
    hint_label(
        hwnd,
        "Existing sandbox data is preserved without migrating, merging, or deleting it.",
        s(16),
        s(38),
        s(444),
        s(34),
    );
    field_label(hwnd, "Identity mode", s(16), s(80), s(444), s(16));
    let dedicated = radio(
        hwnd,
        "Dedicated user",
        IDENTITY_DEDICATED,
        s(16),
        s(102),
        s(180),
        s(22),
        true,
    );
    let shared = radio(
        hwnd,
        SHARED_IDENTITY,
        IDENTITY_SHARED,
        s(206),
        s(102),
        s(180),
        s(22),
        false,
    );
    set_checked(
        dedicated,
        profile.identity_mode == Some(IdentityMode::DedicatedUser),
    );
    set_checked(
        shared,
        profile.identity_mode == Some(IdentityMode::ExistingUser),
    );
    error_label(hwnd, DLG_ERROR, s(16), s(134), s(444), s(34), false);
    button(hwnd, "OK", DLG_OK, s(260), s(186), s(88), s(28), true);
    button(
        hwnd,
        "Cancel",
        DLG_CANCEL,
        s(356),
        s(186),
        s(88),
        s(28),
        false,
    );
    apply_modern_dialog_theme(hwnd, s(130));
    configure_dialog_status(
        hwnd,
        s(124),
        &[DialogStatusSpec {
            id: DLG_ERROR,
            x: s(16),
            width: s(444),
            height: s(34),
        }],
        &[
            DialogButtonSpec {
                id: DLG_OK,
                x: s(260),
                width: s(88),
            },
            DialogButtonSpec {
                id: DLG_CANCEL,
                x: s(356),
                width: s(88),
            },
        ],
        s(28),
        s(12),
    );
    let state = Box::into_raw(Box::new(IdentityState {
        client,
        profile_id: profile.id.clone(),
        result: None,
    }));
    win::set_user_data(hwnd, state as isize);
    win::show(hwnd);
    win::modal_loop(hwnd, parent);
    let state = unsafe { Box::from_raw(state) };
    state.result
}

unsafe extern "system" fn identity_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if let Some(result) = win::dialog_theme_proc(hwnd, msg, wparam, lparam) {
        return result;
    }
    let pointer = win::user_data(hwnd) as *mut IdentityState;
    if pointer.is_null() {
        return win::default_proc(hwnd, msg, wparam, lparam);
    }
    match msg {
        WM_COMMAND => {
            let id = win::lo_word(wparam) as i32;
            if win::hi_word(wparam) == BN_CLICKED {
                let state = unsafe { &mut *pointer };
                match id {
                    DLG_CANCEL => {
                        // SAFETY: closing the dialog ends its modal loop.
                        unsafe {
                            win::close_modal(hwnd);
                        }
                    }
                    IDENTITY_DEDICATED => {
                        set_checked(win::hwnd_from_id(hwnd, IDENTITY_DEDICATED), true);
                        set_checked(win::hwnd_from_id(hwnd, IDENTITY_SHARED), false);
                    }
                    IDENTITY_SHARED => {
                        set_checked(win::hwnd_from_id(hwnd, IDENTITY_SHARED), true);
                        set_checked(win::hwnd_from_id(hwnd, IDENTITY_DEDICATED), false);
                    }
                    DLG_OK => {
                        let identity_mode = if is_checked(win::hwnd_from_id(hwnd, IDENTITY_SHARED))
                        {
                            "existing_user"
                        } else {
                            "dedicated_user"
                        };
                        match unsafe {
                            client_request(
                                state.client,
                                "change_identity",
                                json!({
                                    "profile_id": state.profile_id,
                                    "identity_mode": identity_mode,
                                }),
                            )
                        } {
                            Ok(value) => {
                                state.result = Some(value);
                                // SAFETY: closing the dialog ends its modal loop.
                                unsafe {
                                    win::close_modal(hwnd);
                                }
                            }
                            Err(message) => show_dialog_error(hwnd, DLG_ERROR, &message),
                        }
                    }
                    _ => {}
                }
            }
            0
        }
        WM_DPICHANGED => {
            win::apply_suggested_rect(hwnd, lparam);
            win::refresh_fonts(hwnd, win::dpi_for_window(hwnd));
            0
        }
        WM_CLOSE => {
            // SAFETY: closing the dialog ends its modal loop.
            unsafe {
                win::close_modal(hwnd);
            }
            0
        }
        _ => win::default_proc(hwnd, msg, wparam, lparam),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edit_select_all_shortcut_requires_ctrl_without_alt() {
        assert!(is_select_all_shortcut(
            WM_KEYDOWN,
            b'A' as usize,
            true,
            false
        ));
        assert!(!is_select_all_shortcut(
            WM_KEYDOWN,
            b'A' as usize,
            false,
            false
        ));
        assert!(!is_select_all_shortcut(
            WM_KEYDOWN,
            b'A' as usize,
            true,
            true
        ));
        assert!(!is_select_all_shortcut(
            WM_KEYDOWN,
            b'B' as usize,
            true,
            false
        ));
        assert!(!is_select_all_shortcut(0x0102, b'A' as usize, true, false));
    }

    #[test]
    fn edit_controls_select_all_and_delete_including_password() {
        win::register_class(
            "HuskEditSelectionTestParent",
            Some(windows_sys::Win32::UI::WindowsAndMessaging::DefWindowProcW),
        )
        .unwrap();
        let parent_class = crate::wide("HuskEditSelectionTestParent");
        // SAFETY: class is registered; null parent/menu are valid for a hidden top-level window.
        let parent = unsafe {
            CreateWindowExW(
                0,
                parent_class.as_ptr(),
                crate::wide("test").as_ptr(),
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
        assert!(!parent.is_null());
        let edit_class = crate::wide("EDIT");
        for password in [false, true] {
            let mut style = WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL as u32;
            if password {
                style |= ES_PASSWORD as u32;
            }
            let text = crate::wide("secret text");
            // SAFETY: parent is live and strings are NUL-terminated for the call.
            let control = unsafe {
                CreateWindowExW(
                    0,
                    edit_class.as_ptr(),
                    text.as_ptr(),
                    style,
                    0,
                    0,
                    200,
                    24,
                    parent,
                    std::ptr::null_mut(),
                    win::module_handle(),
                    std::ptr::null(),
                )
            };
            assert!(!control.is_null());
            install_edit_subclass(control);
            assert!(handle_edit_key(
                control,
                WM_KEYDOWN,
                b'A' as usize,
                true,
                false
            ));
            // SAFETY: control is a live EDIT control; EM_GETSEL packs start/end words.
            let selection = unsafe { SendMessageW(control, EM_GETSEL, 0, 0) } as usize;
            assert_eq!(selection & 0xFFFF, 0);
            assert_eq!((selection >> 16) & 0xFFFF, "secret text".len());
            // SAFETY: deleting the selected text through the edit control.
            unsafe {
                SendMessageW(control, WM_CLEAR, 0, 0);
            }
            assert_eq!(win::get_text(control), "");
            // SAFETY: control was created above and is no longer needed.
            unsafe {
                DestroyWindow(control);
            }
        }
        // SAFETY: parent is a live window created above.
        unsafe {
            DestroyWindow(parent);
        }
    }

    #[test]
    fn remote_url_uses_configured_bind_and_escapes_profile_id() {
        assert_eq!(
            remote_url("127.0.0.1:8765", "", "aaa62c51-83d4-40b8-8022-e3ad7ed23f13"),
            "http://127.0.0.1:8765/remote/aaa62c51-83d4-40b8-8022-e3ad7ed23f13"
        );
        assert_eq!(
            remote_url("192.168.1.50:9000", "", "a/b"),
            "http://192.168.1.50:9000/remote/a%2Fb"
        );
        assert_eq!(
            remote_url(
                "127.0.0.1:8765",
                "https://vnc.example.com/",
                "aaa62c51-83d4-40b8-8022-e3ad7ed23f13"
            ),
            "https://vnc.example.com/remote/aaa62c51-83d4-40b8-8022-e3ad7ed23f13"
        );
        let unspecified = remote_url("0.0.0.0:8765", "", "profile");
        assert!(unspecified.starts_with("http://"));
        assert!(unspecified.ends_with(":8765/remote/profile"));
    }

    #[test]
    fn active_sandbox_screen_attach_is_identified() {
        let profile = Profile {
            id: "p1".into(),
            name: "App".into(),
            executable: r"C:\App\app.exe".into(),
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
            sandbox_guid: None,
            dedicated_user_name: None,
            dedicated_user_sid: None,
            cleanup_required: false,
        };
        let instance = |state| crate::model::Instance {
            record: crate::model::LaunchRecord {
                instance_id: "i1".into(),
                profile_id: "p1".into(),
                owner_sid: "S-1-5-21-1".into(),
                session_id: 1,
                pid: 1,
                start_time: "2026-01-01T00:00:00Z".into(),
                launch_mode: crate::model::LaunchMode::Isolated,
                identity_mode: Some(crate::model::IdentityMode::ExistingUser),
                identity_sid: None,
                identity_name: None,
                appcontainer_sid: None,
                desktop_name: r"WinSta0\HuskSandbox-test".into(),
                applock_idle_timeout_ms: 0,
                applock_enabled: false,
                state,
                terminal_status: None,
            },
            instance_number: 1,
            restart_required: false,
        };
        let mut app = AppState::new();
        assert!(!profile_attaches_screen(&app, &profile));
        app.instances.push(instance(InstanceState::Running));
        assert!(profile_attaches_screen(&app, &profile));
        app.instances[0].record.state = InstanceState::Locked;
        assert!(profile_attaches_screen(&app, &profile));
        app.instances[0].record.state = InstanceState::Stopped;
        assert!(!profile_attaches_screen(&app, &profile));
    }

    #[test]
    fn application_context_menu_enables_actions_by_state() {
        let enabled = |entries: &[ContextMenuEntry], id: i32| {
            entries
                .iter()
                .find(|entry| entry.id == id)
                .expect("entry present")
                .enabled
        };
        let idle = application_context_menu_entries(true, true, None);
        assert!(enabled(&idle, IDC_EDIT));
        assert!(enabled(&idle, IDC_REMOVE));
        assert!(enabled(&idle, IDC_LAUNCH));
        assert!(!enabled(&idle, IDC_TERMINATE));
        assert!(!enabled(&idle, IDC_SWITCH));
        assert!(!enabled(&idle, IDC_LOCK));
        assert!(enabled(&idle, IDC_VFS));
        assert!(enabled(&idle, IDC_COPY_URL));
        assert!(enabled(&idle, IDC_BACKUP));
        assert!(enabled(&idle, IDC_RESTORE));
        assert!(enabled(&idle, IDC_CHANGE_IDENTITY));

        let running = application_context_menu_entries(true, true, Some(InstanceState::Running));
        assert!(enabled(&running, IDC_TERMINATE));
        assert!(enabled(&running, IDC_SWITCH));
        assert!(enabled(&running, IDC_LOCK));
        assert!(!enabled(&running, IDC_BACKUP));

        let locked = application_context_menu_entries(true, true, Some(InstanceState::Locked));
        assert!(enabled(&locked, IDC_TERMINATE));
        assert!(enabled(&locked, IDC_SWITCH));
        assert!(enabled(&locked, IDC_LOCK));

        let launcher_only =
            application_context_menu_entries(true, false, Some(InstanceState::Running));
        assert!(enabled(&launcher_only, IDC_TERMINATE));
        assert!(!enabled(&launcher_only, IDC_SWITCH));
        assert!(!enabled(&launcher_only, IDC_LOCK));
        assert!(!enabled(&launcher_only, IDC_VFS));
        assert!(!enabled(&launcher_only, IDC_BACKUP));
        assert!(!enabled(&launcher_only, IDC_CHANGE_IDENTITY));

        let offline = application_context_menu_entries(false, true, Some(InstanceState::Running));
        assert!(offline.iter().all(|entry| !entry.enabled));
    }

    #[test]
    fn backup_default_filename_is_sanitized() {
        assert_eq!(sanitize_filename("My App: v1"), "My App_ v1");
        assert_eq!(sanitize_filename("   "), "sandbox");
        assert_eq!(sanitize_filename("a/b\\c"), "a_b_c");
    }

    #[test]
    fn toolbar_icons_render_with_gdiplus() {
        use windows_sys::Win32::Graphics::Gdi::{
            BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, CreateDIBSection,
            DIB_RGB_COLORS, DeleteDC, DeleteObject, SelectObject,
        };
        let mut info: BITMAPINFO = unsafe { std::mem::zeroed() };
        info.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        info.bmiHeader.biWidth = 32;
        info.bmiHeader.biHeight = -32;
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        info.bmiHeader.biCompression = BI_RGB;
        let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: info is initialized for a 32x32 top-down 32bpp DIB; bits receives the buffer.
        let bitmap = unsafe {
            CreateDIBSection(
                std::ptr::null_mut(),
                &info,
                DIB_RGB_COLORS,
                &mut bits,
                std::ptr::null_mut(),
                0,
            )
        };
        assert!(!bitmap.is_null());
        assert!(!bits.is_null());
        // SAFETY: null HDC requests a memory DC compatible with the screen.
        let dc = unsafe { CreateCompatibleDC(std::ptr::null_mut()) };
        assert!(!dc.is_null());
        // SAFETY: dc, bitmap and bits are live GDI objects.
        let old = unsafe { SelectObject(dc, bitmap as _) };
        for kind in [
            win::IconKind::Play,
            win::IconKind::Stop,
            win::IconKind::Plus,
            win::IconKind::Backup,
            win::IconKind::Restore,
            win::IconKind::Trash,
            win::IconKind::More,
        ] {
            // SAFETY: bits points to the 32x32x4 DIB buffer owned by bitmap.
            unsafe {
                std::ptr::write_bytes(bits as *mut u8, 0, 32 * 32 * 4);
            }
            win::draw_icon(dc, kind, 16, 16, 16, win::THEME_TEXT);
            // SAFETY: reading 32x32 u32 pixels from the live DIB buffer.
            let drawn = (0..32 * 32).any(|index| unsafe { *(bits as *const u32).add(index) } != 0);
            assert!(drawn, "icon {kind:?} drew nothing");
        }
        // SAFETY: restoring the old bitmap and freeing the objects created above.
        unsafe {
            SelectObject(dc, old);
            DeleteObject(bitmap as _);
            DeleteDC(dc);
        }
    }

    #[test]
    fn application_list_uses_full_row_selection() {
        use windows_sys::Win32::UI::Controls::LVM_GETEXTENDEDLISTVIEWSTYLE;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, WS_CHILD, WS_POPUP,
        };
        let static_class = crate::wide("STATIC");
        // SAFETY: system STATIC class; hidden parent for the ListView child.
        let parent = unsafe {
            CreateWindowExW(
                0,
                static_class.as_ptr(),
                crate::wide("p").as_ptr(),
                WS_POPUP,
                0,
                0,
                200,
                100,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win::module_handle(),
                std::ptr::null(),
            )
        };
        assert!(!parent.is_null());
        let list_class = crate::wide("SysListView32");
        // SAFETY: parent is live; hidden ListView child.
        let list = unsafe {
            CreateWindowExW(
                0,
                list_class.as_ptr(),
                crate::wide("").as_ptr(),
                WS_CHILD | LVS_REPORT,
                0,
                0,
                200,
                100,
                parent,
                std::ptr::null_mut(),
                win::module_handle(),
                std::ptr::null(),
            )
        };
        assert!(!list.is_null());
        configure_application_list(list);
        // SAFETY: list is a live ListView control.
        let style = unsafe { SendMessageW(list, LVM_GETEXTENDEDLISTVIEWSTYLE, 0, 0) } as u32;
        assert_ne!(style & LVS_EX_FULLROWSELECT, 0);
        assert_ne!(style & LVS_EX_DOUBLEBUFFER, 0);
        // SAFETY: windows were created above.
        unsafe {
            DestroyWindow(list);
            DestroyWindow(parent);
        }
    }

    #[test]
    fn dialog_theme_applies_flat_inputs_and_buttons() {
        let class = "HuskDialogThemeTest";
        win::register_class(
            class,
            Some(windows_sys::Win32::UI::WindowsAndMessaging::DefWindowProcW),
        )
        .unwrap();
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                crate::wide(class).as_ptr(),
                crate::wide("theme test").as_ptr(),
                WS_POPUP,
                0,
                0,
                400,
                300,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win::module_handle(),
                std::ptr::null(),
            )
        };
        assert!(!hwnd.is_null());
        let edit = edit(hwnd, PF_EXECUTABLE, 10, 10, 200, 22, false, false);
        let btn = button(hwnd, "Save", DLG_OK, 10, 40, 80, 26, true);
        let label = section_label(hwnd, "Application", 10, 70, 200, 16);
        assert!(!edit.is_null() && !btn.is_null() && !label.is_null());
        apply_modern_dialog_theme(hwnd, 100);
        let ex_style = unsafe {
            GetWindowLongPtrW(
                edit,
                windows_sys::Win32::UI::WindowsAndMessaging::GWL_EXSTYLE,
            )
        } as u32;
        assert_eq!(
            ex_style & windows_sys::Win32::UI::WindowsAndMessaging::WS_EX_CLIENTEDGE,
            0
        );
        assert_ne!(unsafe { GetWindowLongPtrW(edit, GWLP_USERDATA) }, 0);
        assert_ne!(unsafe { GetWindowLongPtrW(btn, GWLP_USERDATA) }, 0);
        let dc = unsafe { GetDC(hwnd) };
        assert!(!dc.is_null());
        assert!(
            win::dialog_theme_proc(
                hwnd,
                windows_sys::Win32::UI::WindowsAndMessaging::WM_CTLCOLORDLG,
                dc as usize,
                0,
            )
            .is_some()
        );
        unsafe {
            ReleaseDC(hwnd, dc);
            DestroyWindow(hwnd);
        }
    }

    #[test]
    fn instance_row_colors_follow_state() {
        assert_eq!(instance_row_color("Running"), win::THEME_SUCCESS_SOFT);
        assert_eq!(instance_row_color("Minimized"), win::THEME_WARNING_SOFT);
        assert_eq!(
            instance_row_color("Terminated as unauthorized"),
            win::THEME_DANGER_TINT
        );
        assert_eq!(instance_row_color("Stopped"), win::THEME_SURFACE);
    }

    #[test]
    fn status_row_hides_full_height_when_empty() {
        unsafe extern "system" fn noop_proc(
            hwnd: HWND,
            msg: u32,
            wparam: WPARAM,
            lparam: LPARAM,
        ) -> LRESULT {
            if msg == WM_SIZE {
                layout_main(hwnd);
                return 0;
            }
            win::default_proc(hwnd, msg, wparam, lparam)
        }
        let class = "HuskStatusRowTest";
        win::register_class(class, Some(noop_proc)).unwrap();
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                crate::wide(class).as_ptr(),
                crate::wide("status test").as_ptr(),
                WS_POPUP,
                0,
                0,
                680,
                450,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win::module_handle(),
                std::ptr::null(),
            )
        };
        assert!(!hwnd.is_null());
        let status = win::child(
            hwnd,
            "STATIC",
            LOADING_APPLICATIONS,
            WS_CHILD | WS_VISIBLE | SS_NOPREFIX | SS_CENTERIMAGE,
            0,
            IDC_STATUS,
            0,
            0,
            10,
            10,
        );
        win::child(
            hwnd,
            "BUTTON",
            "Retry",
            WS_CHILD | WS_TABSTOP,
            0,
            IDC_RETRY,
            0,
            0,
            10,
            10,
        );
        layout_main(hwnd);
        let mut rect = RECT::default();
        unsafe { GetWindowRect(status, &mut rect) };
        assert_eq!(rect.bottom - rect.top, win::dpi_scale(hwnd, 20));
        let visible = |hwnd: HWND| unsafe {
            GetWindowLongPtrW(hwnd, windows_sys::Win32::UI::WindowsAndMessaging::GWL_STYLE) as u32
                & WS_VISIBLE
                != 0
        };
        assert!(visible(status));
        win::set_text(status, "");
        layout_main(hwnd);
        assert!(!visible(status));
        unsafe { GetWindowRect(status, &mut rect) };
        assert_eq!(rect.bottom - rect.top, win::dpi_scale(hwnd, 20));
        win::set_text(status, NO_APPLICATIONS);
        layout_main(hwnd);
        assert!(visible(status));
        unsafe { GetWindowRect(status, &mut rect) };
        assert_eq!(rect.bottom - rect.top, win::dpi_scale(hwnd, 20));
        unsafe { DestroyWindow(hwnd) };
    }
}
