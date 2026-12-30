#![cfg(windows)]

use serde_json::{Value, json};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::ClientToScreen;
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_OVERWRITEPROMPT,
    OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Controls::{
    EM_GETSEL, EM_SETSEL, LVCOLUMNW, LVIF_STATE, LVIF_TEXT, LVIR_BOUNDS, LVIS_FOCUSED,
    LVIS_SELECTED, LVITEMW, LVM_DELETEALLITEMS, LVM_ENSUREVISIBLE, LVM_GETITEMRECT,
    LVM_GETNEXTITEM, LVM_GETTOPINDEX, LVM_INSERTCOLUMNW, LVM_INSERTITEMW,
    LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETITEMSTATE, LVM_SETITEMTEXTW, LVN_ITEMCHANGED,
    LVNI_SELECTED, LVS_EX_DOUBLEBUFFER, LVS_EX_FULLROWSELECT, LVS_REPORT, LVS_SHOWSELALWAYS,
    LVS_SINGLESEL, NM_CLICK, NM_DBLCLK, NM_RCLICK, NMHDR, NMITEMACTIVATE, NMLISTVIEW,
};
use windows_sys::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetKeyState, SetFocus, VK_CONTROL, VK_MENU};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRectEx, AppendMenuW, BM_GETCHECK, BM_SETCHECK, BN_CLICKED, BS_AUTOCHECKBOX,
    BS_AUTORADIOBUTTON, BS_DEFPUSHBUTTON, BS_PUSHBUTTON, CB_ADDSTRING, CB_GETCURSEL, CB_SETCURSEL,
    CBN_SELCHANGE, CBS_DROPDOWNLIST, CW_USEDEFAULT, CallWindowProcW, CreateMenu, CreatePopupMenu,
    CreateWindowExW, DestroyMenu, DestroyWindow, DispatchMessageW, DrawMenuBar, EN_CHANGE,
    ES_AUTOHSCROLL, ES_AUTOVSCROLL, ES_MULTILINE, ES_PASSWORD, ES_READONLY, ES_WANTRETURN,
    EnableMenuItem, GWL_STYLE, GWLP_USERDATA, GWLP_WNDPROC, GetCursorPos, GetMenu, GetMessageW,
    GetSubMenu, GetWindowLongPtrW, GetWindowRect, GetWindowTextLengthW, IDYES, IsDialogMessageW,
    KillTimer, LB_ADDSTRING, LB_GETCURSEL, LB_GETTEXT, LB_GETTEXTLEN, LB_RESETCONTENT, LBN_DBLCLK,
    LBS_NOINTEGRALHEIGHT, LBS_NOTIFY, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK,
    MB_YESNO, MF_BYCOMMAND, MF_ENABLED, MF_GRAYED, MF_POPUP, MF_SEPARATOR, MF_STRING, MessageBoxW,
    PostQuitMessage, SW_HIDE, SW_SHOW, SWP_NOACTIVATE, SWP_NOZORDER, SendMessageW, SetMenu,
    SetTimer, SetWindowLongPtrW, SetWindowPos, TPM_LEFTALIGN, TPM_NONOTIFY, TPM_RETURNCMD,
    TPM_TOPALIGN, TrackPopupMenuEx, TranslateMessage, WM_CLEAR, WM_CLOSE, WM_COMMAND,
    WM_CONTEXTMENU, WM_COPY, WM_CTLCOLORSTATIC, WM_CUT, WM_DESTROY, WM_DPICHANGED, WM_KEYDOWN,
    WM_NOTIFY, WM_PASTE, WM_RBUTTONUP, WM_SIZE, WM_TIMER, WM_UNDO, WS_BORDER, WS_CAPTION, WS_CHILD,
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
const IDC_DETAILS: i32 = 103;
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
const IDC_BACKUP: i32 = 125;
const IDC_RESTORE: i32 = 126;

const ACTIONS_COLUMN: i32 = 7;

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
const VFS_EXPLORER: i32 = 49;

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
                1060,
                620,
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
        ("Publisher", 110),
        ("Executable", 250),
        ("Isolation", 85),
        ("Identity", 115),
        ("Network", 75),
        ("State", 120),
        ("Actions", 80),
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
        "Select an application to view details.",
        WS_CHILD | WS_VISIBLE | WS_BORDER,
        0,
        IDC_DETAILS,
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
    button(hwnd, "Add", IDC_ADD, 0, 0, 10, 10, false);
    button(hwnd, "Launch", IDC_LAUNCH, 0, 0, 10, 10, false);
    button(hwnd, "Terminate", IDC_TERMINATE, 0, 0, 10, 10, false);
    button(hwnd, "Virtual filesystem…", IDC_VFS, 0, 0, 10, 10, false);
    button(hwnd, "Backup…", IDC_BACKUP, 0, 0, 10, 10, false);
    button(hwnd, "Restore…", IDC_RESTORE, 0, 0, 10, 10, false);
    button(hwnd, "Remove", IDC_REMOVE, 0, 0, 10, 10, false);
    let applications = menu_popup(&[
        (MF_STRING, IDC_ADD, "&Add application..."),
        (MF_SEPARATOR, 0, ""),
        (MF_STRING, IDC_BACKUP, "&Backup sandbox..."),
        (MF_STRING, IDC_RESTORE, "Restore &backup..."),
    ]);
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
    let toolbar_h = s(28);
    let details_h = s(84);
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
    let toolbar_y = margin + status_h + gap;
    let toolbar_widths = [
        (IDC_ADD, s(72)),
        (IDC_LAUNCH, s(72)),
        (IDC_TERMINATE, s(90)),
        (IDC_VFS, s(138)),
        (IDC_BACKUP, s(82)),
        (IDC_RESTORE, s(82)),
        (IDC_REMOVE, s(82)),
    ];
    let mut toolbar_x = margin;
    for (id, width) in toolbar_widths {
        win::place(
            win::hwnd_from_id(hwnd, id),
            toolbar_x,
            toolbar_y,
            width,
            toolbar_h,
        );
        toolbar_x += width + gap;
    }
    let list = win::hwnd_from_id(hwnd, IDC_LIST);
    let list_y = toolbar_y + toolbar_h + gap;
    let list_bottom = ch - margin - disclaimer_h - gap - details_h - gap;
    let list_height = (list_bottom - list_y).max(s(80));
    win::place(list, margin, list_y, cw - 2 * margin, list_height);
    win::place(
        win::hwnd_from_id(hwnd, IDC_DETAILS),
        margin,
        list_y + list_height + gap,
        cw - 2 * margin,
        details_h,
    );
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
                profile.app_id.clone(),
                profile.executable.clone(),
                profile_mode_badge(profile).to_string(),
                identity,
                profile.network_policy.label().to_string(),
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

    update_selection_details(hwnd, app);
}

fn update_selection_details(hwnd: HWND, app: &AppState) {
    let selected = selected_profile(hwnd, app);
    let text = if selected.is_some() {
        let list = win::hwnd_from_id(hwnd, IDC_LIST);
        let index = selected_list_index(list);
        let profile = index
            .ge(&0)
            .then(|| app.profiles.get(index as usize))
            .flatten();
        if let Some(profile) = profile {
            let state = instance_state_for(app, &profile.id);
            let identity = profile_identity_badge(profile).unwrap_or("Not isolated");
            format!(
                "{}  ({})\nExecutable: {}\nIsolation: {}   Identity: {}   Network: {}   AppLock: {}\nPermitted paths: {}   Runtime DLLs: {}   Sandbox ID: {}\nState: {}",
                profile.name,
                profile.id,
                profile.executable,
                profile_mode_badge(profile),
                identity,
                profile.network_policy.label(),
                if profile.applock.enabled {
                    format!("{} min idle", profile.applock.idle_timeout_ms / 60_000)
                } else {
                    "Disabled".to_string()
                },
                profile.permitted_paths.len(),
                if profile.runtime_dlls.is_empty() {
                    "Auto".to_string()
                } else {
                    format!("{} selected", profile.runtime_dlls.len())
                },
                profile.sandbox_guid.as_deref().unwrap_or("not allocated"),
                state,
            )
        } else {
            "Select an application to view details.".to_string()
        }
    } else {
        "Select an application to view details.".to_string()
    };
    win::set_text(win::hwnd_from_id(hwnd, IDC_DETAILS), &text);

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
        (IDC_CHANGE_PASSWORD, connected),
        (IDC_LAUNCH, connected && selected.is_some()),
        (IDC_TERMINATE, connected && selected.is_some() && active),
        (IDC_VFS, connected && selected.is_some() && isolated),
        (
            IDC_BACKUP,
            connected && selected.is_some() && isolated && !active,
        ),
        (IDC_RESTORE, connected),
        (IDC_REMOVE, connected && selected.is_some()),
    ];
    for (id, enabled) in enabled {
        win::enable(win::hwnd_from_id(hwnd, id), enabled);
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
            label: "&Virtual filesystem...",
            id: IDC_VFS,
            enabled: connected && isolated,
            separator_before: true,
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
                if header.hwndFrom == list && header.code == LVN_ITEMCHANGED {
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

fn install_edit_subclass(hwnd: HWND) {
    // SAFETY: hwnd is a freshly created EDIT control; the previous class procedure fits isize.
    unsafe {
        let previous = GetWindowLongPtrW(hwnd, GWLP_WNDPROC);
        if previous == 0 {
            return;
        }
        let subclass: unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT =
            edit_subclass_proc;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, previous);
        SetWindowLongPtrW(hwnd, GWLP_WNDPROC, subclass as usize as isize);
    }
}

unsafe extern "system" fn edit_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_KEYDOWN {
        // SAFETY: GetKeyState has no preconditions and reads the current key state.
        let ctrl_down = unsafe { GetKeyState(VK_CONTROL as i32) } < 0;
        let alt_down = unsafe { GetKeyState(VK_MENU as i32) } < 0;
        if handle_edit_key(hwnd, msg, wparam, ctrl_down, alt_down) {
            return 0;
        }
    } else if msg == WM_RBUTTONUP {
        let mut point = POINT::default();
        // SAFETY: point is a valid out pointer for GetCursorPos.
        unsafe {
            GetCursorPos(&mut point);
        }
        show_edit_context_menu(hwnd, point.x, point.y);
        return 0;
    } else if msg == WM_CONTEXTMENU {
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
    // SAFETY: GWLP_USERDATA holds the original EDIT class procedure stored at subclass install.
    let previous = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if previous == 0 {
        return win::default_proc(hwnd, msg, wparam, lparam);
    }
    // SAFETY: previous is the original EDIT window procedure.
    let procedure: unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT =
        unsafe { std::mem::transmute(previous) };
    // SAFETY: forwarding the message to the original window procedure.
    unsafe { CallWindowProcW(Some(procedure), hwnd, msg, wparam, lparam) }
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
    edit(hwnd, VFS_PATH, s(16), s(90), s(496), s(24), false, false);
    button(
        hwnd,
        "Explorer++",
        VFS_EXPLORER,
        s(520),
        s(89),
        s(88),
        s(26),
        false,
    );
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
                    VFS_EXPLORER => {
                        let path = win::get_text(win::hwnd_from_id(hwnd, VFS_PATH));
                        match unsafe {
                            client_request(
                                state.client,
                                "open_vfs_browser",
                                json!({
                                    "profile_id": state.profile_id,
                                    "path": path,
                                }),
                            )
                        } {
                            Ok(_) => show_dialog_error(hwnd, DLG_ERROR, ""),
                            Err(message) => show_dialog_error(hwnd, DLG_ERROR, &message),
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
    fn editor_preserves_file_line_endings() {
        assert_eq!(detect_line_ending("a\r\nb"), LineEnding::CrLf);
        assert_eq!(detect_line_ending("a\nb"), LineEnding::Lf);
        assert_eq!(detect_line_ending("a\rb"), LineEnding::Cr);
        assert_eq!(detect_line_ending("plain"), LineEnding::CrLf);
        assert_eq!(apply_line_ending("a\r\nb\r\n", LineEnding::Lf), "a\nb\n");
        assert_eq!(
            apply_line_ending("a\r\nb\r\n", LineEnding::CrLf),
            "a\r\nb\r\n"
        );
        assert_eq!(apply_line_ending("a\r\nb", LineEnding::Cr), "a\rb");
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
