#![cfg(windows)]

use serde_json::{Value, json};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::ClientToScreen;
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Controls::{
    LVCOLUMNW, LVIF_TEXT, LVIS_FOCUSED, LVIS_SELECTED, LVITEMW, LVM_DELETEALLITEMS,
    LVM_ENSUREVISIBLE, LVM_GETNEXTITEM, LVM_GETTOPINDEX, LVM_INSERTCOLUMNW, LVM_INSERTITEMW,
    LVM_SETITEMSTATE, LVM_SETITEMTEXTW, LVNI_SELECTED, LVS_REPORT, LVS_SHOWSELALWAYS,
    LVS_SINGLESEL, NM_DBLCLK, NMHDR, NMITEMACTIVATE,
};
use windows_sys::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetKeyState, SetFocus, VK_CONTROL, VK_MENU};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRectEx, AppendMenuW, BM_GETCHECK, BM_SETCHECK, BN_CLICKED, BS_AUTOCHECKBOX,
    BS_AUTORADIOBUTTON, BS_DEFPUSHBUTTON, BS_PUSHBUTTON, CB_ADDSTRING, CB_GETCURSEL, CB_SETCURSEL,
    CBN_SELCHANGE, CBS_DROPDOWNLIST, CW_USEDEFAULT, CreateMenu, CreatePopupMenu, CreateWindowExW,
    DestroyWindow, DispatchMessageW, DrawMenuBar, EN_CHANGE, ES_AUTOVSCROLL, ES_MULTILINE,
    ES_PASSWORD, ES_WANTRETURN, EnableMenuItem, GetMenu, GetMessageW, GetSubMenu, IDYES,
    IsDialogMessageW, KillTimer, LB_ADDSTRING, LB_GETCURSEL, LB_GETTEXT, LB_GETTEXTLEN,
    LB_RESETCONTENT, LBN_DBLCLK, LBS_NOINTEGRALHEIGHT, LBS_NOTIFY, MB_ICONERROR, MB_ICONWARNING,
    MB_OK, MB_YESNO, MF_BYCOMMAND, MF_ENABLED, MF_GRAYED, MF_POPUP, MF_SEPARATOR, MF_STRING,
    MessageBoxW, PostQuitMessage, SW_HIDE, SW_SHOW, SWP_NOACTIVATE, SWP_NOZORDER, SendMessageW,
    SetMenu, SetTimer, SetWindowPos, TranslateMessage, WM_CLOSE, WM_COMMAND, WM_CTLCOLORSTATIC,
    WM_DESTROY, WM_DPICHANGED, WM_NOTIFY, WM_SIZE, WM_TIMER, WS_BORDER, WS_CAPTION, WS_CHILD,
    WS_EX_CLIENTEDGE, WS_EX_CONTROLPARENT, WS_EX_DLGMODALFRAME, WS_GROUP, WS_OVERLAPPEDWINDOW,
    WS_POPUP, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

use crate::model::{IdentityMode, Instance, InstanceState, LaunchMode, NetworkPolicy, Profile};
use crate::ui::win;
use crate::ui::{
    ADD_APPLICATION, APPLOCK, BEST_EFFORT_DISCLAIMER, CHANGE_IDENTITY_MODE, CURRENT_PASSWORD,
    DELETE_SANDBOX_DATA, DELETE_WINDOWS_USER, IDLE_TIMEOUT_MINUTES, LAUNCHER_ONLY,
    LOADING_APPLICATIONS, NEW_PASSWORD, NO_APPLICATIONS, ProfileForm, RESET_SANDBOX_DATA,
    SET_ADMIN_PASSWORD, SHARED_IDENTITY, UiClient, VIRTUAL_FILESYSTEM, error_message,
    profile_identity_badge, profile_mode_badge,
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
const IDC_CHANGE_PASSWORD: i32 = 115;
const IDC_RESET: i32 = 116;
const IDC_DELETE: i32 = 117;
const IDC_LAUNCH: i32 = 120;
const IDC_TERMINATE: i32 = 121;
const IDC_SWITCH: i32 = 122;
const IDC_LOCK: i32 = 123;
const IDC_RETRY: i32 = 124;

const ACTIONS_COLUMN: i32 = 5;

const DLG_OK: i32 = 1;
const DLG_CANCEL: i32 = 2;
const DLG_ERROR: i32 = 3;

const PW_FIELD1: i32 = 10;
const PW_FIELD2: i32 = 11;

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

const VFS_PATH: i32 = 40;
const VFS_SOURCE: i32 = 41;
const VFS_BROWSE: i32 = 42;
const VFS_REFRESH: i32 = 43;
const VFS_IMPORT: i32 = 44;
const VFS_DELETE: i32 = 45;
const VFS_LIST: i32 = 46;
const VFS_UP: i32 = 47;
const VFS_EDIT: i32 = 48;

const DESTRUCTIVE_CHECK: i32 = 50;

const IDENTITY_DEDICATED: i32 = 60;
const IDENTITY_SHARED: i32 = 61;

const EDITOR_TEXT: i32 = 70;

struct AppState {
    client: Option<UiClient>,
    owner: String,
    has_password: bool,
    profiles: Vec<Profile>,
    instances: Vec<Instance>,
    grant_expires_at: Option<u64>,
    loading: bool,
    error: Option<String>,
    busy: bool,
}

impl AppState {
    fn new() -> Self {
        Self {
            client: None,
            owner: String::new(),
            has_password: false,
            profiles: Vec::new(),
            instances: Vec::new(),
            grant_expires_at: None,
            loading: true,
            error: None,
            busy: false,
        }
    }
}

pub fn run() -> Result<(), String> {
    #[cfg(windows)]
    {
        // SAFETY: process-wide DPI awareness setting; failure means it was already set.
        unsafe {
            SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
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
                940,
                420,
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
        let state = Box::into_raw(Box::new(AppState::new()));
        win::set_user_data(hwnd, state as isize);
        create_main_controls(hwnd);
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

fn create_main_controls(hwnd: HWND) {
    let list_style = WS_CHILD
        | WS_VISIBLE
        | WS_BORDER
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
        WS_EX_CLIENTEDGE,
        IDC_LIST,
        0,
        0,
        10,
        10,
    );
    configure_application_list(list);
    for (index, (title, width)) in [
        ("Name", 140),
        ("Executable", 280),
        ("Mode", 90),
        ("Identity", 120),
        ("State", 140),
        ("Actions", 90),
    ]
    .iter()
    .enumerate()
    {
        list_add_column(list, index as i32, title, win::dpi_scale(hwnd, *width));
    }
    win::child(
        hwnd,
        "STATIC",
        LOADING_APPLICATIONS,
        WS_CHILD | WS_VISIBLE,
        0,
        IDC_STATUS,
        0,
        0,
        10,
        10,
    );
    win::child(
        hwnd,
        "STATIC",
        BEST_EFFORT_DISCLAIMER,
        WS_CHILD | WS_VISIBLE,
        0,
        IDC_DISCLAIMER,
        0,
        0,
        10,
        10,
    );
    let applications = menu_popup(&[(MF_STRING, IDC_ADD, "&Add application...")]);
    let sandbox = menu_popup(&[(
        MF_STRING,
        IDC_CHANGE_PASSWORD,
        "Sandbox &administrator password...",
    )]);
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
    win::child(
        hwnd,
        "BUTTON",
        "Retry",
        WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON as u32,
        0,
        IDC_RETRY,
        0,
        0,
        10,
        10,
    );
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

fn layout_main(hwnd: HWND) {
    let (cw, ch) = win::client_size(hwnd);
    if cw <= 0 || ch <= 0 {
        return;
    }
    let s = |value: i32| win::dpi_scale(hwnd, value);
    let margin = s(12);
    let gap = s(8);
    let status_h = s(24);
    let disclaimer_h = s(34);

    let disclaimer = win::hwnd_from_id(hwnd, IDC_DISCLAIMER);
    win::place(
        disclaimer,
        margin,
        ch - margin - disclaimer_h,
        cw - 2 * margin,
        disclaimer_h,
    );

    let retry = win::hwnd_from_id(hwnd, IDC_RETRY);
    let retry_width = s(80);
    let status = win::hwnd_from_id(hwnd, IDC_STATUS);
    let status_width = cw - 2 * margin - retry_width - gap;
    win::place(status, margin, margin, status_width, status_h);
    win::place(
        retry,
        margin + status_width + gap,
        margin,
        retry_width,
        status_h - s(2),
    );
    let list = win::hwnd_from_id(hwnd, IDC_LIST);
    let list_y = margin + status_h + gap;
    let list_bottom = ch - margin - disclaimer_h - gap;
    let list_height = (list_bottom - list_y).max(s(80));
    win::place(list, margin, list_y, cw - 2 * margin, list_height);
}

fn configure_application_list(list: HWND) {
    // SAFETY: list is a live ListView control; wParam 0 sets the supplied extended styles.
    unsafe {
        SendMessageW(
            list,
            LVM_SETEXTENDEDLISTVIEWSTYLE,
            0,
            (LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER) as isize,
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
    app.has_password = hello["has_password"].as_bool().unwrap_or(false);
    app.profiles = serde_json::from_value(hello["profiles"].clone()).unwrap_or_default();
    app.instances = serde_json::from_value(hello["instances"].clone()).unwrap_or_default();
    app.loading = false;
    app.error = None;
    apply_list(hwnd, app);
    drain_ui_events(hwnd, app);

    if !app.has_password
        && let Some(client) = app.client.as_mut()
    {
        let client_ptr: *mut UiClient = client;
        if run_password_dialog(hwnd, client_ptr, PasswordMode::Setup).is_some() {
            app.has_password = true;
        }
    }
}

fn reload(hwnd: HWND, app: &mut AppState) {
    let Some(client) = app.client.as_mut() else {
        connect_and_load(hwnd, app);
        return;
    };
    match client.request("list", json!({})) {
        Ok(value) => {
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
            if profiles != app.profiles || instances != app.instances || app.error.is_some() {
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
                message_box(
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
        let identity = profile_identity_badge(profile).unwrap_or("").to_string();
        let state = instance_state_for(app, &profile.id).to_string();
        list_add_row(
            list,
            index as i32,
            &[
                profile.name.clone(),
                profile.executable.clone(),
                profile_mode_badge(profile).to_string(),
                identity,
                state,
                String::from("Actions \u{25BE}"),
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

    let connected = app.client.is_some() && app.error.is_none() && !app.loading;
    for id in [IDC_ADD, IDC_CHANGE_PASSWORD] {
        enable_menu_item(hwnd, id, connected);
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
        WM_SIZE => {
            layout_main(hwnd);
            0
        }
        WM_DPICHANGED => {
            let suggested = lparam as *const RECT;
            if !suggested.is_null() {
                let rect = unsafe { *suggested };
                // SAFETY: suggested rect is supplied by DefWindowProc for WM_DPICHANGED.
                unsafe {
                    SetWindowPos(
                        hwnd,
                        std::ptr::null_mut(),
                        rect.left,
                        rect.top,
                        rect.right - rect.left,
                        rect.bottom - rect.top,
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
                layout_main(hwnd);
            }
            0
        }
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
                if header.hwndFrom == list && header.code == NM_DBLCLK {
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
            if let Some(client) = app.client.as_mut() {
                let client_ptr: *mut UiClient = client;
                run_vfs_dialog(hwnd, client_ptr, &profile);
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
        IDC_CHANGE_PASSWORD => {
            if !app.has_password {
                if let Some(client) = app.client.as_mut() {
                    let client_ptr: *mut UiClient = client;
                    if run_password_dialog(hwnd, client_ptr, PasswordMode::Setup).is_some() {
                        app.has_password = true;
                        apply_list(hwnd, app);
                    }
                }
                return;
            }
            if !ensure_admin_grant(hwnd, app) {
                return;
            }
            if let Some(client) = app.client.as_mut() {
                let client_ptr: *mut UiClient = client;
                if run_password_dialog(hwnd, client_ptr, PasswordMode::Change).is_some() {
                    message_box(
                        hwnd,
                        "Sandbox administrator password changed.",
                        "Husk",
                        MB_OK,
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

/// Launches a stopped profile or switches to an already-running isolated sandbox. A locked
/// sandbox prompts for the sandbox administrator password before unlocking and switching.
fn activate_profile(hwnd: HWND, app: &mut AppState, profile: &Profile) {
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
    let Some(client) = app.client.as_mut() else {
        return false;
    };
    let client_ptr: *mut UiClient = client;
    match run_password_dialog(hwnd, client_ptr, PasswordMode::Authenticate) {
        Some(value) => {
            app.grant_expires_at = value.get("grant_expires_at").and_then(Value::as_u64);
            true
        }
        None => false,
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

const WS_LABEL: u32 = WS_CHILD | WS_VISIBLE;
const WS_BUTTON: u32 = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32;
const WS_DEFAULT_BUTTON: u32 = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32;
const WS_EDIT: u32 = WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP;
const WS_RADIO: u32 = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTORADIOBUTTON as u32;
const WS_CHECK: u32 = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32;

fn register_dialog_class(
    name: &str,
    proc: unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT,
) -> Result<(), String> {
    win::register_class(name, Some(proc))
}

fn create_dialog(
    parent: HWND,
    class: &str,
    title: &str,
    width: i32,
    height: i32,
    background: i32,
) -> Result<HWND, String> {
    let style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE;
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
    Ok(hwnd)
}

fn label(parent: HWND, text: &str, x: i32, y: i32, width: i32, height: i32) -> HWND {
    win::child(parent, "STATIC", text, WS_LABEL, 0, 0, x, y, width, height)
}

fn label_id(parent: HWND, text: &str, id: i32, x: i32, y: i32, width: i32, height: i32) -> HWND {
    win::child(parent, "STATIC", text, WS_LABEL, 0, id, x, y, width, height)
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
    win::child(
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
    )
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
    let hwnd = win::child(
        parent,
        "EDIT",
        "",
        style,
        WS_EX_CLIENTEDGE,
        id,
        x,
        y,
        width,
        height,
    );
    if !hwnd.is_null() {
        install_edit_subclass(hwnd);
    }
    hwnd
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
    let style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST as u32;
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
    win::set_text(win::hwnd_from_id(hwnd, error_id), message);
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

// ---------- Password dialog ----------

#[derive(Debug, Clone, PartialEq, Eq)]
enum PasswordMode {
    Setup,
    Authenticate,
    Change,
}

struct PasswordDialogState {
    client: *mut UiClient,
    mode: PasswordMode,
    result: Option<Value>,
}

const PASSWORD_CLASS: &str = "HuskPasswordDialog";

fn run_password_dialog(parent: HWND, client: *mut UiClient, mode: PasswordMode) -> Option<Value> {
    register_dialog_class(PASSWORD_CLASS, password_wndproc).ok()?;
    let s = |value: i32| win::dpi_scale(parent, value);
    let (title, prompts): (&str, Vec<(&str, i32)>) = match &mode {
        PasswordMode::Setup => (
            SET_ADMIN_PASSWORD,
            vec![
                ("Sandbox administrator password", PW_FIELD1),
                ("Confirm password", PW_FIELD2),
            ],
        ),
        PasswordMode::Authenticate => (
            "Sandbox administrator password",
            vec![("Sandbox administrator password", PW_FIELD1)],
        ),
        PasswordMode::Change => (
            "Change sandbox administrator password",
            vec![(CURRENT_PASSWORD, PW_FIELD1), (NEW_PASSWORD, PW_FIELD2)],
        ),
    };
    let hwnd = create_dialog(parent, PASSWORD_CLASS, title, s(440), s(280), 0).ok()?;
    let mut y = s(16);
    label(hwnd, title, s(16), y, s(408), s(22));
    y += s(32);
    for (prompt, id) in &prompts {
        label(hwnd, prompt, s(16), y, s(408), s(20));
        y += s(24);
        edit(hwnd, *id, s(16), y, s(408), s(24), true, false);
        y += s(32);
    }
    label_id(hwnd, "", DLG_ERROR, s(16), s(176), s(408), s(44));
    button(hwnd, "OK", DLG_OK, s(220), s(232), s(90), s(28), true);
    button(
        hwnd,
        "Cancel",
        DLG_CANCEL,
        s(322),
        s(232),
        s(90),
        s(28),
        false,
    );
    let state = Box::into_raw(Box::new(PasswordDialogState {
        client,
        mode,
        result: None,
    }));
    win::set_user_data(hwnd, state as isize);
    win::modal_loop(hwnd, parent);
    let state = unsafe { Box::from_raw(state) };
    state.result
}

unsafe extern "system" fn password_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let pointer = win::user_data(hwnd) as *mut PasswordDialogState;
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
                        password_submit(hwnd, state);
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
        WM_CLOSE => {
            // SAFETY: closing the dialog ends its modal loop.
            unsafe {
                win::close_modal(hwnd);
            }
            0
        }
        WM_CTLCOLORSTATIC => win::static_color_proc(hwnd, msg, wparam, lparam),
        _ => win::default_proc(hwnd, msg, wparam, lparam),
    }
}

fn password_submit(hwnd: HWND, state: &mut PasswordDialogState) {
    let first = win::get_text_and_wipe(win::hwnd_from_id(hwnd, PW_FIELD1));
    let mut second = match &state.mode {
        PasswordMode::Authenticate => String::new(),
        PasswordMode::Setup | PasswordMode::Change => {
            win::get_text_and_wipe(win::hwnd_from_id(hwnd, PW_FIELD2))
        }
    };
    let result = match &state.mode {
        PasswordMode::Setup => {
            if first != second {
                Err("Passwords do not match.".to_string())
            } else {
                unsafe {
                    client_request(state.client, "setup_password", json!({"password": first}))
                }
            }
        }
        PasswordMode::Authenticate => unsafe {
            client_request(state.client, "authenticate", json!({"password": first}))
        },
        PasswordMode::Change => unsafe {
            client_request(
                state.client,
                "change_password",
                json!({"current": first, "new": second}),
            )
        },
    };
    let mut first = first;
    win::wipe_string(&mut first);
    win::wipe_string(&mut second);
    match result {
        Ok(value) => {
            state.result = Some(value);
            // SAFETY: closing the dialog ends its modal loop.
            unsafe {
                win::close_modal(hwnd);
            }
        }
        Err(message) => {
            show_dialog_error(hwnd, DLG_ERROR, &message);
            let field = win::hwnd_from_id(hwnd, PW_FIELD1);
            // SAFETY: focus returns to the first password field after a failed attempt.
            unsafe {
                SetFocus(field);
            }
        }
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
    let hwnd = create_dialog(parent, PROFILE_CLASS, title, s(780), s(536), 0).ok()?;
    label(hwnd, "Application name", s(16), s(10), s(340), s(18));
    edit(hwnd, PF_NAME, s(16), s(28), s(356), s(22), false, false);
    label(hwnd, "Application identifier", s(408), s(10), s(340), s(18));
    edit(hwnd, PF_APP_ID, s(408), s(28), s(356), s(22), false, false);

    label(hwnd, "Executable", s(16), s(56), s(400), s(18));
    edit(
        hwnd,
        PF_EXECUTABLE,
        s(16),
        s(74),
        s(632),
        s(22),
        false,
        false,
    );
    button(
        hwnd,
        "Browse…",
        PF_BROWSE,
        s(656),
        s(73),
        s(92),
        s(24),
        false,
    );

    label(
        hwnd,
        "Process names (one per line)",
        s(16),
        s(102),
        s(356),
        s(18),
    );
    edit(
        hwnd,
        PF_PROCESS_NAMES,
        s(16),
        s(121),
        s(356),
        s(42),
        false,
        true,
    );
    label(
        hwnd,
        "Helper rules (process name, or name = full path)",
        s(408),
        s(102),
        s(356),
        s(18),
    );
    edit(hwnd, PF_HELPERS, s(408), s(121), s(356), s(42), false, true);

    label(hwnd, "Launch mode", s(16), s(172), s(100), s(18));
    radio(
        hwnd,
        "Isolated",
        PF_MODE_ISOLATED,
        s(120),
        s(170),
        s(120),
        s(22),
        true,
    );
    radio(
        hwnd,
        LAUNCHER_ONLY,
        PF_MODE_LAUNCHER,
        s(250),
        s(170),
        s(140),
        s(22),
        false,
    );
    label(hwnd, "Identity mode", s(408), s(172), s(100), s(18));
    radio(
        hwnd,
        "Dedicated user",
        PF_ID_DEDICATED,
        s(512),
        s(170),
        s(140),
        s(22),
        true,
    );
    radio(
        hwnd,
        SHARED_IDENTITY,
        PF_ID_SHARED,
        s(656),
        s(170),
        s(120),
        s(22),
        false,
    );

    label(hwnd, "Network policy", s(16), s(200), s(100), s(18));
    combo(
        hwnd,
        PF_NETWORK,
        s(120),
        s(198),
        s(160),
        s(200),
        &["Allow", "Block", "Restrict"],
    );
    checkbox(hwnd, APPLOCK, PF_APPLOCK, s(408), s(198), s(100), s(22));
    label(hwnd, IDLE_TIMEOUT_MINUTES, s(508), s(200), s(130), s(18));
    edit(hwnd, PF_TIMEOUT, s(640), s(198), s(68), s(22), false, false);

    label(
        hwnd,
        "Permitted files/directories (one per line, read-only)",
        s(16),
        s(230),
        s(500),
        s(18),
    );
    edit(
        hwnd,
        PF_PERMITTED,
        s(16),
        s(248),
        s(732),
        s(40),
        false,
        true,
    );

    label(
        hwnd,
        "Network endpoints (protocol,address,port per line)",
        s(16),
        s(294),
        s(600),
        s(18),
    );
    edit(
        hwnd,
        PF_ENDPOINTS,
        s(16),
        s(312),
        s(732),
        s(40),
        false,
        true,
    );

    label(
        hwnd,
        "Protected runtime DLLs (one per line, copied into sandbox)",
        s(16),
        s(354),
        s(620),
        s(18),
    );
    button(
        hwnd,
        "Detect DLLs",
        PF_DETECT_DLLS,
        s(656),
        s(352),
        s(92),
        s(22),
        false,
    );
    edit(
        hwnd,
        PF_RUNTIME_DLLS,
        s(16),
        s(374),
        s(732),
        s(40),
        false,
        true,
    );

    label_id(hwnd, "", PF_WARNING, s(16), s(420), s(732), s(32));
    label_id(hwnd, "", PF_ERROR, s(16), s(456), s(732), s(30));
    button(hwnd, "Save", DLG_OK, s(546), s(496), s(100), s(26), true);
    button(
        hwnd,
        "Cancel",
        DLG_CANCEL,
        s(656),
        s(496),
        s(92),
        s(26),
        false,
    );

    apply_profile_form_to_controls(hwnd, &form);
    let state = Box::into_raw(Box::new(ProfileDialogState {
        client,
        form,
        result: None,
    }));
    win::set_user_data(hwnd, state as isize);
    profile_sync_controls(hwnd, unsafe { &mut (*state).form });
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
    win::set_text(win::hwnd_from_id(hwnd, PF_WARNING), &form.warning_text());
    win::enable(win::hwnd_from_id(hwnd, DLG_OK), form.save_enabled());
}

unsafe extern "system" fn profile_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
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
        WM_CLOSE => {
            // SAFETY: closing the dialog ends its modal loop.
            unsafe {
                win::close_modal(hwnd);
            }
            0
        }
        WM_CTLCOLORSTATIC => win::static_color_proc(hwnd, msg, wparam, lparam),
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

// ---------- Virtual filesystem dialog ----------

struct VfsDialogState {
    client: *mut UiClient,
    profile_id: String,
}

const VFS_CLASS: &str = "HuskVfsDialog";

fn run_vfs_dialog(parent: HWND, client: *mut UiClient, profile: &Profile) {
    if register_dialog_class(VFS_CLASS, vfs_wndproc).is_err() {
        return;
    }
    let s = |value: i32| win::dpi_scale(parent, value);
    let Ok(hwnd) = create_dialog(parent, VFS_CLASS, VIRTUAL_FILESYSTEM, s(640), s(480), 0) else {
        return;
    };
    label(hwnd, VIRTUAL_FILESYSTEM, s(16), s(12), s(300), s(22));
    label(
        hwnd,
        &format!(
            "Identity: {}",
            profile_identity_badge(profile).unwrap_or("")
        ),
        s(16),
        s(40),
        s(400),
        s(20),
    );
    label(hwnd, "Sandbox path", s(16), s(70), s(120), s(20));
    edit(hwnd, VFS_PATH, s(16), s(90), s(592), s(24), false, false);
    label(
        hwnd,
        "Host source path (import)",
        s(16),
        s(122),
        s(220),
        s(20),
    );
    edit(hwnd, VFS_SOURCE, s(16), s(142), s(500), s(24), false, false);
    button(
        hwnd,
        "Browse…",
        VFS_BROWSE,
        s(528),
        s(141),
        s(80),
        s(26),
        false,
    );
    let list = win::child(
        hwnd,
        "LISTBOX",
        "",
        WS_CHILD
            | WS_VISIBLE
            | WS_BORDER
            | WS_TABSTOP
            | WS_VSCROLL
            | (LBS_NOINTEGRALHEIGHT as u32)
            | (LBS_NOTIFY as u32),
        0,
        VFS_LIST,
        s(16),
        s(180),
        s(592),
        s(196),
    );
    let _ = list;
    let button_y = s(388);
    button(hwnd, "Up", VFS_UP, s(16), button_y, s(90), s(28), false);
    button(
        hwnd,
        "Refresh",
        VFS_REFRESH,
        s(118),
        button_y,
        s(90),
        s(28),
        false,
    );
    button(
        hwnd,
        "Import",
        VFS_IMPORT,
        s(220),
        button_y,
        s(90),
        s(28),
        false,
    );
    button(
        hwnd,
        "Delete",
        VFS_DELETE,
        s(322),
        button_y,
        s(90),
        s(28),
        false,
    );
    button(
        hwnd,
        "Edit",
        VFS_EDIT,
        s(424),
        button_y,
        s(90),
        s(28),
        false,
    );
    button(
        hwnd,
        "Close",
        DLG_CANCEL,
        s(518),
        button_y,
        s(90),
        s(28),
        true,
    );
    label_id(hwnd, "", DLG_ERROR, s(16), s(424), s(592), s(40));

    let state = Box::into_raw(Box::new(VfsDialogState {
        client,
        profile_id: profile.id.clone(),
    }));
    win::set_user_data(hwnd, state as isize);
    vfs_refresh(hwnd, unsafe { &*state });
    win::modal_loop(hwnd, parent);
    drop(unsafe { Box::from_raw(state) });
}

fn vfs_refresh(hwnd: HWND, state: &VfsDialogState) {
    let path = win::get_text(win::hwnd_from_id(hwnd, VFS_PATH));
    let result = unsafe {
        client_request(
            state.client,
            "vfs_list",
            json!({"profile_id": state.profile_id, "path": path}),
        )
    };
    let list = win::hwnd_from_id(hwnd, VFS_LIST);
    // SAFETY: list is a live list box control.
    unsafe {
        SendMessageW(list, LB_RESETCONTENT, 0, 0);
    }
    match result {
        Ok(value) => {
            show_dialog_error(hwnd, DLG_ERROR, "");
            if let Some(entries) = value.get("entries").and_then(Value::as_array) {
                for entry in entries {
                    let text = if let Some(text) = entry.as_str() {
                        text.to_string()
                    } else if let Some(object) = entry.as_object() {
                        let name = object
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        let is_dir = object
                            .get("is_dir")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        if is_dir {
                            format!("{name}/")
                        } else {
                            name.to_string()
                        }
                    } else {
                        continue;
                    };
                    let wide_text = crate::wide(&text);
                    // SAFETY: list is a live list box and wide_text is NUL-terminated.
                    unsafe {
                        SendMessageW(list, LB_ADDSTRING, 0, wide_text.as_ptr() as isize);
                    }
                }
            }
        }
        Err(message) => show_dialog_error(hwnd, DLG_ERROR, &message),
    }
}

fn vfs_join_path(base: &str, name: &str) -> String {
    let mut parts: Vec<&str> = base
        .trim()
        .split(['/', '\\'])
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    parts.push(name.trim_matches(['/', '\\']));
    parts.join("/")
}

fn vfs_parent_path(path: &str) -> String {
    let mut parts: Vec<&str> = path
        .trim()
        .split(['/', '\\'])
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    parts.pop();
    parts.join("/")
}

fn vfs_selected_entry(hwnd: HWND) -> Option<String> {
    let list = win::hwnd_from_id(hwnd, VFS_LIST);
    // SAFETY: list is a live list box control.
    let index = unsafe { SendMessageW(list, LB_GETCURSEL, 0, 0) };
    if index < 0 {
        return None;
    }
    // SAFETY: list is a live list box control.
    let length = unsafe { SendMessageW(list, LB_GETTEXTLEN, index as usize, 0) };
    if length < 0 {
        return None;
    }
    let mut buffer = vec![0u16; length as usize + 1];
    // SAFETY: list is a live list box and buffer is large enough for its text.
    let copied = unsafe {
        SendMessageW(
            list,
            LB_GETTEXT,
            index as usize,
            buffer.as_mut_ptr() as isize,
        )
    };
    if copied < 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buffer[..copied as usize]))
}

fn vfs_open_editor(hwnd: HWND, state: &VfsDialogState, path: &str) {
    let result = unsafe {
        client_request(
            state.client,
            "vfs_read",
            json!({"profile_id": state.profile_id, "path": path}),
        )
    };
    match result {
        Ok(value) => {
            let content = value
                .get("content")
                .and_then(Value::as_str)
                .unwrap_or_default();
            run_editor_dialog(hwnd, state.client, &state.profile_id, path, content);
        }
        Err(message) => show_dialog_error(hwnd, DLG_ERROR, &message),
    }
}

fn vfs_activate_selection(hwnd: HWND, state: &VfsDialogState) {
    let Some(entry) = vfs_selected_entry(hwnd) else {
        return;
    };
    let current = win::get_text(win::hwnd_from_id(hwnd, VFS_PATH));
    if let Some(name) = entry.strip_suffix('/') {
        let path = vfs_join_path(&current, name);
        win::set_text(win::hwnd_from_id(hwnd, VFS_PATH), &path);
        vfs_refresh(hwnd, state);
    } else {
        let path = vfs_join_path(&current, &entry);
        vfs_open_editor(hwnd, state, &path);
    }
}

unsafe extern "system" fn vfs_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let pointer = win::user_data(hwnd) as *mut VfsDialogState;
    if pointer.is_null() {
        return win::default_proc(hwnd, msg, wparam, lparam);
    }
    match msg {
        WM_COMMAND => {
            let id = win::lo_word(wparam) as i32;
            let notification = win::hi_word(wparam);
            if id == VFS_LIST && notification == LBN_DBLCLK {
                let state = unsafe { &*pointer };
                vfs_activate_selection(hwnd, state);
                return 0;
            }
            if notification == BN_CLICKED {
                let state = unsafe { &*pointer };
                match id {
                    DLG_CANCEL => {
                        // SAFETY: closing the dialog ends its modal loop.
                        unsafe {
                            win::close_modal(hwnd);
                        }
                    }
                    VFS_REFRESH => vfs_refresh(hwnd, state),
                    VFS_UP => {
                        let current = win::get_text(win::hwnd_from_id(hwnd, VFS_PATH));
                        let parent = vfs_parent_path(&current);
                        win::set_text(win::hwnd_from_id(hwnd, VFS_PATH), &parent);
                        vfs_refresh(hwnd, state);
                    }
                    VFS_EDIT => match vfs_selected_entry(hwnd) {
                        None => show_dialog_error(hwnd, DLG_ERROR, "Select a file to edit."),
                        Some(entry) if entry.ends_with('/') => {
                            show_dialog_error(hwnd, DLG_ERROR, "Cannot edit a directory.")
                        }
                        Some(entry) => {
                            let current = win::get_text(win::hwnd_from_id(hwnd, VFS_PATH));
                            let path = vfs_join_path(&current, &entry);
                            vfs_open_editor(hwnd, state, &path);
                        }
                    },
                    VFS_BROWSE => {
                        if let Some(path) =
                            pick_file(hwnd, "Select file to import", "All files (*.*)\0*.*\0\0")
                        {
                            win::set_text(win::hwnd_from_id(hwnd, VFS_SOURCE), &path);
                        }
                    }
                    VFS_IMPORT => {
                        let path = win::get_text(win::hwnd_from_id(hwnd, VFS_PATH));
                        let source = win::get_text(win::hwnd_from_id(hwnd, VFS_SOURCE));
                        match unsafe {
                            client_request(
                                state.client,
                                "vfs_import",
                                json!({
                                    "profile_id": state.profile_id,
                                    "path": path,
                                    "source_path": source,
                                }),
                            )
                        } {
                            Ok(_) => vfs_refresh(hwnd, state),
                            Err(message) => show_dialog_error(hwnd, DLG_ERROR, &message),
                        }
                    }
                    VFS_DELETE => {
                        let path = win::get_text(win::hwnd_from_id(hwnd, VFS_PATH));
                        match unsafe {
                            client_request(
                                state.client,
                                "vfs_delete",
                                json!({"profile_id": state.profile_id, "path": path}),
                            )
                        } {
                            Ok(_) => vfs_refresh(hwnd, state),
                            Err(message) => show_dialog_error(hwnd, DLG_ERROR, &message),
                        }
                    }
                    _ => {}
                }
            }
            0
        }
        WM_CLOSE => {
            // SAFETY: closing the dialog ends its modal loop.
            unsafe {
                win::close_modal(hwnd);
            }
            0
        }
        WM_CTLCOLORSTATIC => win::static_color_proc(hwnd, msg, wparam, lparam),
        _ => win::default_proc(hwnd, msg, wparam, lparam),
    }
}

// ---------- Virtual filesystem editor dialog ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineEnding {
    CrLf,
    Lf,
    Cr,
}

fn detect_line_ending(content: &str) -> LineEnding {
    if content.contains("\r\n") {
        LineEnding::CrLf
    } else if content.contains('\n') {
        LineEnding::Lf
    } else if content.contains('\r') {
        LineEnding::Cr
    } else {
        LineEnding::CrLf
    }
}

fn apply_line_ending(content: &str, ending: LineEnding) -> String {
    let newline = match ending {
        LineEnding::CrLf => "\r\n",
        LineEnding::Lf => "\n",
        LineEnding::Cr => "\r",
    };
    let mut output = String::with_capacity(content.len());
    let mut characters = content.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '\r' => {
                if characters.peek() == Some(&'\n') {
                    characters.next();
                }
                output.push_str(newline);
            }
            '\n' => output.push_str(newline),
            _ => output.push(character),
        }
    }
    output
}

struct EditorState {
    client: *mut UiClient,
    profile_id: String,
    path: String,
    dirty: bool,
    ready: bool,
    line_ending: LineEnding,
}

const EDITOR_CLASS: &str = "HuskVfsEditorDialog";

fn run_editor_dialog(
    parent: HWND,
    client: *mut UiClient,
    profile_id: &str,
    path: &str,
    content: &str,
) {
    if register_dialog_class(EDITOR_CLASS, editor_wndproc).is_err() {
        return;
    }
    let s = |value: i32| win::dpi_scale(parent, value);
    let Ok(hwnd) = create_dialog(parent, EDITOR_CLASS, "Edit file", s(720), s(560), 0) else {
        return;
    };
    label(
        hwnd,
        &format!("Editing: {path}"),
        s(16),
        s(12),
        s(688),
        s(22),
    );
    // shortcut: the Win32 multiline edit control may normalize line endings to CRLF; upgrade to a rich/raw editor only if a profile needs byte-exact line endings.
    let editor = edit(hwnd, EDITOR_TEXT, s(16), s(42), s(688), s(400), false, true);
    label_id(hwnd, "", DLG_ERROR, s(16), s(452), s(688), s(40));
    button(hwnd, "Save", DLG_OK, s(500), s(500), s(100), s(28), true);
    button(
        hwnd,
        "Cancel",
        DLG_CANCEL,
        s(614),
        s(500),
        s(90),
        s(28),
        false,
    );
    let state = Box::into_raw(Box::new(EditorState {
        client,
        profile_id: profile_id.to_string(),
        path: path.to_string(),
        dirty: false,
        ready: false,
        line_ending: detect_line_ending(content),
    }));
    win::set_user_data(hwnd, state as isize);
    win::set_text(editor, content);
    // SAFETY: state is the live editor state owned by this modal dialog.
    unsafe {
        (*state).ready = true;
    }
    win::modal_loop(hwnd, parent);
    drop(unsafe { Box::from_raw(state) });
}

fn editor_confirm_discard(hwnd: HWND, state: &EditorState) -> bool {
    !state.dirty
        || message_box(
            hwnd,
            "Discard unsaved changes?",
            "Husk",
            MB_YESNO | MB_ICONWARNING,
        ) == IDYES
}

unsafe extern "system" fn editor_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let pointer = win::user_data(hwnd) as *mut EditorState;
    if pointer.is_null() {
        return win::default_proc(hwnd, msg, wparam, lparam);
    }
    match msg {
        WM_COMMAND => {
            let id = win::lo_word(wparam) as i32;
            let notification = win::hi_word(wparam);
            if id == EDITOR_TEXT && notification == EN_CHANGE {
                let state = unsafe { &mut *pointer };
                if state.ready {
                    state.dirty = true;
                }
                return 0;
            }
            if notification == BN_CLICKED {
                let state = unsafe { &mut *pointer };
                match id {
                    DLG_OK => {
                        let content = apply_line_ending(
                            &win::get_text(win::hwnd_from_id(hwnd, EDITOR_TEXT)),
                            state.line_ending,
                        );
                        let result = unsafe {
                            client_request(
                                state.client,
                                "vfs_write",
                                json!({
                                    "profile_id": state.profile_id,
                                    "path": state.path,
                                    "content": content,
                                }),
                            )
                        };
                        match result {
                            Ok(_) => {
                                state.dirty = false;
                                // SAFETY: closing the dialog ends its modal loop.
                                unsafe {
                                    win::close_modal(hwnd);
                                }
                            }
                            Err(message) => show_dialog_error(hwnd, DLG_ERROR, &message),
                        }
                    }
                    DLG_CANCEL if editor_confirm_discard(hwnd, state) => {
                        state.dirty = false;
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
        WM_CLOSE => {
            let state = unsafe { &mut *pointer };
            if editor_confirm_discard(hwnd, state) {
                state.dirty = false;
                // SAFETY: closing the dialog ends its modal loop.
                unsafe {
                    win::close_modal(hwnd);
                }
            }
            0
        }
        WM_CTLCOLORSTATIC => win::static_color_proc(hwnd, msg, wparam, lparam),
        _ => win::default_proc(hwnd, msg, wparam, lparam),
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
    let hwnd = create_dialog(parent, DESTRUCTIVE_CLASS, title, s(480), s(250), 0).ok()?;
    label(hwnd, title, s(16), s(16), s(448), s(22));
    label(
        hwnd,
        &format!(
            "Remove the redirected filesystem and registry data for {}?",
            profile.name
        ),
        s(16),
        s(44),
        s(448),
        s(44),
    );
    let has_checkbox = kind == DestructiveKind::Delete
        && profile.identity_mode == Some(IdentityMode::DedicatedUser);
    if has_checkbox {
        checkbox(
            hwnd,
            DELETE_WINDOWS_USER,
            DESTRUCTIVE_CHECK,
            s(16),
            s(96),
            s(300),
            s(22),
        );
    }
    label_id(hwnd, "", DLG_ERROR, s(16), s(124), s(448), s(44));
    button(hwnd, title, DLG_OK, s(220), s(196), s(140), s(28), true);
    button(
        hwnd,
        "Cancel",
        DLG_CANCEL,
        s(372),
        s(196),
        s(92),
        s(28),
        false,
    );
    let state = Box::into_raw(Box::new(DestructiveState {
        client,
        profile_id: profile.id.clone(),
        kind,
        has_checkbox,
        result: None,
    }));
    win::set_user_data(hwnd, state as isize);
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
        WM_CLOSE => {
            // SAFETY: closing the dialog ends its modal loop.
            unsafe {
                win::close_modal(hwnd);
            }
            0
        }
        WM_CTLCOLORSTATIC => win::static_color_proc(hwnd, msg, wparam, lparam),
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
        s(240),
        0,
    )
    .ok()?;
    label(hwnd, CHANGE_IDENTITY_MODE, s(16), s(16), s(428), s(22));
    label(
        hwnd,
        "Existing sandbox data is preserved without migrating, merging, or deleting it.",
        s(16),
        s(44),
        s(428),
        s(32),
    );
    let dedicated = radio(
        hwnd,
        "Dedicated user",
        IDENTITY_DEDICATED,
        s(16),
        s(84),
        s(180),
        s(22),
        true,
    );
    let shared = radio(
        hwnd,
        SHARED_IDENTITY,
        IDENTITY_SHARED,
        s(210),
        s(84),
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
    label_id(hwnd, "", DLG_ERROR, s(16), s(128), s(428), s(40));
    button(hwnd, "OK", DLG_OK, s(220), s(190), s(100), s(28), true);
    button(
        hwnd,
        "Cancel",
        DLG_CANCEL,
        s(332),
        s(190),
        s(92),
        s(28),
        false,
    );
    let state = Box::into_raw(Box::new(IdentityState {
        client,
        profile_id: profile.id.clone(),
        result: None,
    }));
    win::set_user_data(hwnd, state as isize);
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
        WM_CLOSE => {
            // SAFETY: closing the dialog ends its modal loop.
            unsafe {
                win::close_modal(hwnd);
            }
            0
        }
        WM_CTLCOLORSTATIC => win::static_color_proc(hwnd, msg, wparam, lparam),
        _ => win::default_proc(hwnd, msg, wparam, lparam),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vfs_path_join_and_parent_stay_relative() {
        assert_eq!(vfs_join_path("", "docs"), "docs");
        assert_eq!(vfs_join_path("docs", "notes.txt"), "docs/notes.txt");
        assert_eq!(vfs_join_path("docs/", "notes.txt"), "docs/notes.txt");
        assert_eq!(vfs_join_path("a\\b", "c"), "a/b/c");
        assert_eq!(vfs_parent_path(""), "");
        assert_eq!(vfs_parent_path("docs"), "");
        assert_eq!(vfs_parent_path("docs/notes.txt"), "docs");
        assert_eq!(vfs_parent_path("docs/sub/"), "docs");
    }
}
