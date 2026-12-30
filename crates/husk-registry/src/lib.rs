//! Injected HKCU registry proxy shim for isolated sandbox processes.
//!
//! It intercepts the common Win32 `HKCU` registry APIs and forwards them to the
//! per-sandbox registry broker over the package-SID-ACL'd pipe. All handles
//! returned to the application are synthetic tokens, never real host handles;
//! unknown handles fail closed. AppContainer itself denies host registry writes,
//! so this shim is a compatibility layer, not the security boundary.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::path::Path;
use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock};

use detour::RawDetour;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HMODULE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_GEN_FAILURE, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_HANDLE,
    ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, ERROR_NO_MORE_FILES, ERROR_NO_MORE_ITEMS,
    ERROR_SUCCESS, SetLastError,
};
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
use windows_sys::Win32::Security::Credentials::{
    CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW, CredWriteW,
};
use windows_sys::Win32::Security::{GetTokenInformation, TokenIsAppContainer};
use windows_sys::Win32::Storage::FileSystem::{
    CopyFileExW, CopyFileW, CreateDirectoryW, DeleteFileW, FindClose, FindFirstFileExW,
    FindFirstFileW, FindNextFileW, GetFinalPathNameByHandleW, MoveFileExW, MoveFileW,
    RemoveDirectoryW, SetFileAttributesW, WIN32_FIND_DATAW,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileAttributesExW, GetFileAttributesW, OPEN_EXISTING, ReadFile, WriteFile,
};
use windows_sys::Win32::System::Com::{CoTaskMemAlloc, CoTaskMemFree};
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Environment::{GetCurrentDirectoryW, SetCurrentDirectoryW};
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    GetModuleFileNameW, GetModuleHandleExW, GetModuleHandleW, GetProcAddress, LoadLibraryExW,
    LoadLibraryW,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, PAGE_READWRITE, VirtualAllocEx,
    VirtualFreeEx,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_PERFORMANCE_DATA, REG_BINARY, RegCloseKey,
    RegCreateKeyExW, RegDeleteKeyExW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CreateProcessAsUserW, CreateProcessW, CreateRemoteThread, GetExitCodeThread,
    IsWow64Process, PROCESS_INFORMATION, ResumeThread, STARTF_USESHOWWINDOW, STARTUPINFOW,
    TerminateProcess, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{
    CSIDL_APPDATA, CSIDL_LOCAL_APPDATA, CSIDL_PROFILE, FOLDERID_LocalAppData, FOLDERID_Profile,
    FOLDERID_RoamingAppData, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, SHGetFolderPathW,
    SHGetKnownFolderPath, ShellExecuteExW,
};
use windows_sys::core::{PCWSTR, PWSTR};

const SYNTHETIC_TAG_SHIFT: usize = usize::BITS as usize - 16;
const SYNTHETIC_ID_MASK: usize = usize::MAX >> 16;
const SYNTHETIC_BASE: usize = 0x4855usize << SYNTHETIC_TAG_SHIFT;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_BROKEN_PIPE: u32 = 109;
const ERROR_PIPE_BUSY: u32 = 231;

static TRAMPOLINES: [AtomicPtr<c_void>; 40] = [const { AtomicPtr::new(std::ptr::null_mut()) }; 40];
static HOOKS: OnceLock<Mutex<Vec<RawDetour>>> = OnceLock::new();
static TOKENS: LazyLock<Mutex<HashMap<usize, u64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);
static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);
static PIPE_NAME: LazyLock<Option<String>> = LazyLock::new(|| {
    std::env::var("HUSK_REGISTRY_PIPE")
        .ok()
        .filter(|value| !value.is_empty())
});

const TRAMP_OPEN: usize = 0;
const TRAMP_CREATE: usize = 1;
const TRAMP_QUERY: usize = 2;
const TRAMP_SET: usize = 3;
const TRAMP_DELETE_KEY: usize = 4;
const TRAMP_DELETE_VALUE: usize = 5;
const TRAMP_ENUM_KEY: usize = 6;
const TRAMP_ENUM_VALUE: usize = 7;
const TRAMP_CLOSE: usize = 8;
const TRAMP_KNOWN_FOLDER: usize = 9;
const TRAMP_FOLDER_PATH: usize = 10;
const TRAMP_CRED_WRITE: usize = 11;
const TRAMP_CRED_READ: usize = 12;
const TRAMP_CRED_DELETE: usize = 13;
const TRAMP_CRED_FREE: usize = 14;
const TRAMP_LOAD_EX: usize = 15;
const TRAMP_LOAD: usize = 16;
const TRAMP_CREATE_FILE: usize = 17;
const TRAMP_FILE_ATTRIBUTES: usize = 18;
const TRAMP_FILE_ATTRIBUTES_EX: usize = 19;
const TRAMP_TOKEN_INFO: usize = 20;
const TRAMP_CREATE_PROCESS: usize = 21;
const TRAMP_CREATE_PROCESS_AS_USER: usize = 22;
const TRAMP_CREATE_DIRECTORY: usize = 23;
const TRAMP_REMOVE_DIRECTORY: usize = 24;
const TRAMP_DELETE_FILE: usize = 25;
const TRAMP_MOVE_FILE: usize = 26;
const TRAMP_MOVE_FILE_EX: usize = 27;
const TRAMP_COPY_FILE: usize = 28;
const TRAMP_COPY_FILE_EX: usize = 29;
const TRAMP_SET_FILE_ATTRIBUTES: usize = 30;
const TRAMP_FIND_FIRST_FILE: usize = 31;
const TRAMP_FIND_FIRST_FILE_EX: usize = 32;
const TRAMP_GET_CURRENT_DIRECTORY: usize = 33;
const TRAMP_SET_CURRENT_DIRECTORY: usize = 34;
const TRAMP_GET_MODULE_FILE_NAME: usize = 35;
const TRAMP_GET_FINAL_PATH_NAME: usize = 36;
const TRAMP_FIND_NEXT_FILE: usize = 37;
const TRAMP_FIND_CLOSE: usize = 38;
const TRAMP_SHELL_EXECUTE_EX: usize = 39;
thread_local! {
    static CHILD_PROCESS_HOOK_ACTIVE: Cell<bool> = const { Cell::new(false) };
}
static CRED_BUFFERS: LazyLock<Mutex<HashSet<usize>>> = LazyLock::new(|| Mutex::new(HashSet::new()));
const ERROR_NOT_FOUND: u32 = 1168;
const S_OK: i32 = 0;
const E_OUTOFMEMORY: i32 = 0x8007_000E_u32 as i32;

type ShGetKnownFolderPathFn = unsafe extern "system" fn(
    rfid: *const windows_sys::core::GUID,
    dwflags: u32,
    htoken: HANDLE,
    ppszpath: *mut PWSTR,
) -> i32;
type ShGetFolderPathWFn = unsafe extern "system" fn(
    hwnd: windows_sys::Win32::Foundation::HWND,
    csidl: i32,
    htoken: HANDLE,
    dwflags: u32,
    pszpath: PWSTR,
) -> i32;

type LoadLibraryExWFn =
    unsafe extern "system" fn(PCWSTR, HANDLE, u32) -> windows_sys::Win32::Foundation::HMODULE;
type LoadLibraryWFn = unsafe extern "system" fn(PCWSTR) -> windows_sys::Win32::Foundation::HMODULE;
type CreateFileWFn =
    unsafe extern "system" fn(PCWSTR, u32, u32, *const c_void, u32, u32, HANDLE) -> HANDLE;
type GetFileAttributesWFn = unsafe extern "system" fn(PCWSTR) -> u32;
type GetFileAttributesExWFn =
    unsafe extern "system" fn(PCWSTR, i32, *mut c_void) -> windows_sys::core::BOOL;
type CreateDirectoryWFn =
    unsafe extern "system" fn(PCWSTR, *const c_void) -> windows_sys::core::BOOL;
type OnePathBoolFn = unsafe extern "system" fn(PCWSTR) -> windows_sys::core::BOOL;
type MoveFileWFn = unsafe extern "system" fn(PCWSTR, PCWSTR) -> windows_sys::core::BOOL;
type MoveFileExWFn = unsafe extern "system" fn(PCWSTR, PCWSTR, u32) -> windows_sys::core::BOOL;
type CopyFileWFn =
    unsafe extern "system" fn(PCWSTR, PCWSTR, windows_sys::core::BOOL) -> windows_sys::core::BOOL;
type CopyFileExWFn = unsafe extern "system" fn(
    PCWSTR,
    PCWSTR,
    *const c_void,
    *const c_void,
    *mut windows_sys::core::BOOL,
    u32,
) -> windows_sys::core::BOOL;
type SetFileAttributesWFn = unsafe extern "system" fn(PCWSTR, u32) -> windows_sys::core::BOOL;
type FindFirstFileWFn = unsafe extern "system" fn(PCWSTR, *mut WIN32_FIND_DATAW) -> HANDLE;
type FindFirstFileExWFn =
    unsafe extern "system" fn(PCWSTR, i32, *mut c_void, i32, *const c_void, u32) -> HANDLE;
type GetCurrentDirectoryWFn = unsafe extern "system" fn(u32, PWSTR) -> u32;
type SetCurrentDirectoryWFn = unsafe extern "system" fn(PCWSTR) -> windows_sys::core::BOOL;
type GetModuleFileNameWFn = unsafe extern "system" fn(HMODULE, PWSTR, u32) -> u32;
type GetFinalPathNameByHandleWFn = unsafe extern "system" fn(HANDLE, PWSTR, u32, u32) -> u32;
type FindNextFileWFn =
    unsafe extern "system" fn(HANDLE, *mut WIN32_FIND_DATAW) -> windows_sys::core::BOOL;
type FindCloseFn = unsafe extern "system" fn(HANDLE) -> windows_sys::core::BOOL;
type GetTokenInformationFn =
    unsafe extern "system" fn(HANDLE, i32, *mut c_void, u32, *mut u32) -> windows_sys::core::BOOL;
type CreateProcessWFn = unsafe extern "system" fn(
    PCWSTR,
    PWSTR,
    *const c_void,
    *const c_void,
    windows_sys::core::BOOL,
    u32,
    *const c_void,
    PCWSTR,
    *const STARTUPINFOW,
    *mut PROCESS_INFORMATION,
) -> windows_sys::core::BOOL;
type CreateProcessAsUserWFn = unsafe extern "system" fn(
    HANDLE,
    PCWSTR,
    PWSTR,
    *const c_void,
    *const c_void,
    windows_sys::core::BOOL,
    u32,
    *const c_void,
    PCWSTR,
    *const STARTUPINFOW,
    *mut PROCESS_INFORMATION,
) -> windows_sys::core::BOOL;
type ShellExecuteExWFn =
    unsafe extern "system" fn(*mut SHELLEXECUTEINFOW) -> windows_sys::core::BOOL;
type RegOpenKeyExWFn = unsafe extern "system" fn(HKEY, PCWSTR, u32, u32, *mut HKEY) -> u32;
type RegCreateKeyExWFn = unsafe extern "system" fn(
    HKEY,
    PCWSTR,
    u32,
    PCWSTR,
    u32,
    u32,
    *const c_void,
    *mut HKEY,
    *mut u32,
) -> u32;
type RegQueryValueExWFn =
    unsafe extern "system" fn(HKEY, PCWSTR, *const u32, *mut u32, *mut u8, *mut u32) -> u32;
type RegSetValueExWFn = unsafe extern "system" fn(HKEY, PCWSTR, u32, u32, *const u8, u32) -> u32;
type RegDeleteKeyExWFn = unsafe extern "system" fn(HKEY, PCWSTR, u32, u32) -> u32;
type RegDeleteValueWFn = unsafe extern "system" fn(HKEY, PCWSTR) -> u32;
type RegEnumKeyExWFn = unsafe extern "system" fn(
    HKEY,
    u32,
    PWSTR,
    *mut u32,
    *const u32,
    PWSTR,
    *mut u32,
    *mut c_void,
) -> u32;
type RegEnumValueWFn = unsafe extern "system" fn(
    HKEY,
    u32,
    PWSTR,
    *mut u32,
    *const u32,
    *mut u32,
    *mut u8,
    *mut u32,
) -> u32;
type RegCloseKeyFn = unsafe extern "system" fn(HKEY) -> u32;

fn token_table() -> &'static Mutex<HashMap<usize, u64>> {
    &TOKENS
}

fn pipe_name() -> Option<&'static str> {
    PIPE_NAME.as_deref()
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        out.push(((high << 4) | low) as u8);
    }
    Some(out)
}

unsafe fn pwstr_to_string(pointer: PCWSTR) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let mut length = 0usize;
    // SAFETY: caller passes a NUL-terminated UTF-16 string or null.
    unsafe {
        while *pointer.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(pointer, length))
    }
}

fn is_synthetic(handle: HKEY) -> bool {
    ((handle as usize) >> SYNTHETIC_TAG_SHIFT) == (SYNTHETIC_BASE >> SYNTHETIC_TAG_SHIFT)
}

fn map_token(token: u64) -> HKEY {
    let id = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed) as usize;
    let handle = SYNTHETIC_BASE | (id & SYNTHETIC_ID_MASK);
    if let Ok(mut table) = token_table().lock() {
        table.insert(handle, token);
    }
    handle as HKEY
}

/// `Ok(None)` means a non-managed real handle that passes through unchanged.
fn managed_token(handle: HKEY) -> Result<Option<u64>, u32> {
    if handle == HKEY_CURRENT_USER {
        return Ok(Some(0));
    }
    let Ok(table) = token_table().lock() else {
        return Err(ERROR_ACCESS_DENIED);
    };
    if let Some(token) = table.get(&(handle as usize)) {
        return Ok(Some(*token));
    }
    if is_synthetic(handle) {
        return Err(ERROR_INVALID_HANDLE);
    }
    Ok(None)
}

fn map_broker_error(code: &str) -> u32 {
    match code {
        "not_found" => ERROR_FILE_NOT_FOUND,
        "invalid" => ERROR_INVALID_PARAMETER,
        "policy_failed" | "vfs_denied" | "auth_required" | "auth_failed" => ERROR_ACCESS_DENIED,
        _ => ERROR_GEN_FAILURE,
    }
}

unsafe fn read_exact(handle: HANDLE, buffer: &mut [u8]) -> Result<(), u32> {
    let mut offset = 0usize;
    while offset < buffer.len() {
        let mut read: u32 = 0;
        // SAFETY: remaining buffer slice is valid and read is an out pointer.
        let ok = unsafe {
            ReadFile(
                handle,
                buffer[offset..].as_mut_ptr(),
                (buffer.len() - offset) as u32,
                &mut read,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let error = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
            return Err(if error == 0 { ERROR_BROKEN_PIPE } else { error });
        }
        if read == 0 {
            return Err(ERROR_BROKEN_PIPE);
        }
        offset += read as usize;
    }
    Ok(())
}

unsafe fn write_all(handle: HANDLE, buffer: &[u8]) -> Result<(), u32> {
    let mut offset = 0usize;
    while offset < buffer.len() {
        let mut written: u32 = 0;
        // SAFETY: remaining buffer slice is valid and written is an out pointer.
        let ok = unsafe {
            WriteFile(
                handle,
                buffer[offset..].as_ptr(),
                (buffer.len() - offset) as u32,
                &mut written,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || written == 0 {
            let error = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
            return Err(if error == 0 { ERROR_BROKEN_PIPE } else { error });
        }
        offset += written as usize;
    }
    Ok(())
}

/// Sends one request to the per-sandbox broker and returns its result or a Win32 error.
fn broker_request(method: &str, params: Value) -> Result<Value, u32> {
    let Some(name) = pipe_name() else {
        return Err(ERROR_ACCESS_DENIED);
    };
    // SAFETY: CreateFileW is called with a valid NUL-terminated UTF-16 pipe name.
    let handle = unsafe { open_broker_pipe(name) }?;
    let id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    let request = json!({"id": id, "method": method, "params": params});
    let payload = serde_json::to_vec(&request).map_err(|_| ERROR_GEN_FAILURE)?;
    if payload.len() > 1024 * 1024 {
        // SAFETY: handle was opened above and is closed once.
        unsafe {
            CloseHandle(handle);
        }
        return Err(ERROR_INVALID_PARAMETER);
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);
    let result = (|| {
        // SAFETY: handle is an open pipe connection and frame is valid.
        unsafe {
            write_all(handle, &frame)?;
        }
        let mut header = [0u8; 4];
        // SAFETY: handle is open and header is a writable 4-byte buffer.
        unsafe {
            read_exact(handle, &mut header)?;
        }
        let length = u32::from_le_bytes(header) as usize;
        if length > 1024 * 1024 {
            return Err(ERROR_GEN_FAILURE);
        }
        let mut body = vec![0u8; length];
        // SAFETY: handle is open and body is writable for length bytes.
        unsafe {
            read_exact(handle, &mut body)?;
        }
        let response: Value = serde_json::from_slice(&body).map_err(|_| ERROR_GEN_FAILURE)?;
        if response["ok"].as_bool() == Some(true) {
            Ok(response["result"].clone())
        } else {
            let code = response["error"]["code"].as_str().unwrap_or("internal");
            Err(map_broker_error(code))
        }
    })();
    // SAFETY: handle was opened above and is closed once.
    unsafe {
        CloseHandle(handle);
    }
    result
}

unsafe fn open_broker_pipe(name: &str) -> Result<HANDLE, u32> {
    let name_wide = wide(name);
    for _ in 0..20 {
        // SAFETY: name_wide is NUL-terminated UTF-16; null security/template are valid.
        let handle = unsafe {
            CreateFileW(
                name_wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            return Ok(handle);
        }
        let error = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
        if error != ERROR_PIPE_BUSY && error != 2 {
            return Err(ERROR_ACCESS_DENIED);
        }
        // SAFETY: WaitNamedPipeW takes a valid NUL-terminated pipe name.
        unsafe {
            windows_sys::Win32::System::Pipes::WaitNamedPipeW(name_wide.as_ptr(), 200);
        }
    }
    Err(ERROR_ACCESS_DENIED)
}

fn original<T: Copy>(index: usize) -> T {
    let pointer = TRAMPOLINES[index].load(Ordering::SeqCst);
    // SAFETY: the trampoline pointer was produced by RawDetour for this exact function type.
    unsafe { std::mem::transmute_copy(&pointer) }
}

unsafe fn query_original(
    hkey: HKEY,
    subkey: PCWSTR,
    options: u32,
    access: u32,
    result: *mut HKEY,
) -> u32 {
    let original: RegOpenKeyExWFn = original(TRAMP_OPEN);
    // SAFETY: forwarding identical arguments to the original function.
    unsafe { original(hkey, subkey, options, access, result) }
}

fn is_service_performance_key(subkey: &str) -> bool {
    let normalized = subkey
        .trim()
        .trim_matches('\\')
        .replace('/', "\\")
        .to_ascii_lowercase();
    normalized.starts_with(r"system\currentcontrolset\services\")
        && normalized.ends_with(r"\performance")
}

fn synthetic_global_perf_data() -> [u8; 120] {
    let mut data = [0u8; 120];
    for (index, unit) in "PERF".encode_utf16().enumerate() {
        data[index * 2..index * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
    data[8..12].copy_from_slice(&1u32.to_le_bytes());
    data[12..16].copy_from_slice(&1u32.to_le_bytes());
    data[16..20].copy_from_slice(&1u32.to_le_bytes());
    data[20..24].copy_from_slice(&120u32.to_le_bytes());
    data[24..28].copy_from_slice(&120u32.to_le_bytes());
    data
}

fn write_registry_binary(value: &[u8], kind: *mut u32, data: *mut u8, data_size: *mut u32) -> u32 {
    // SAFETY: caller supplied kind/data/data_size pointers per the Win32 contract.
    unsafe {
        if !kind.is_null() {
            *kind = REG_BINARY;
        }
        if !data_size.is_null() {
            let capacity = *data_size;
            if data.is_null() || capacity < value.len() as u32 {
                *data_size = value.len() as u32;
                return if data.is_null() {
                    ERROR_SUCCESS
                } else {
                    ERROR_MORE_DATA
                };
            }
            std::ptr::copy_nonoverlapping(value.as_ptr(), data, value.len());
            *data_size = value.len() as u32;
        }
    }
    ERROR_SUCCESS
}

unsafe extern "system" fn hook_reg_open_key_ex(
    hkey: HKEY,
    subkey: PCWSTR,
    options: u32,
    access: u32,
    result: *mut HKEY,
) -> u32 {
    // SAFETY: managed_token is safe to call from any thread.
    let token = match managed_token(hkey) {
        Ok(Some(token)) => token,
        Ok(None) => {
            if hkey == HKEY_LOCAL_MACHINE
                && !subkey.is_null()
                // SAFETY: subkey is NUL-terminated.
                && is_service_performance_key(&unsafe { pwstr_to_string(subkey) })
            {
                // SAFETY: result is an out pointer supplied by the caller.
                if !result.is_null() {
                    unsafe { *result = std::ptr::null_mut() };
                }
                return ERROR_FILE_NOT_FOUND;
            }
            // SAFETY: pass-through to the original function.
            return unsafe { query_original(hkey, subkey, options, access, result) };
        }
        Err(code) => return code,
    };
    // SAFETY: subkey is either null or a valid NUL-terminated UTF-16 string.
    let path = unsafe { pwstr_to_string(subkey) };
    match broker_request("reg_open", json!({"token": token, "subkey": path})) {
        Ok(value) => match value["token"].as_u64() {
            Some(token) => {
                // SAFETY: result is a valid out pointer provided by the caller.
                unsafe {
                    *result = map_token(token);
                }
                ERROR_SUCCESS
            }
            None => ERROR_GEN_FAILURE,
        },
        Err(code) => code,
    }
}

#[allow(clippy::too_many_arguments)]
unsafe extern "system" fn hook_reg_create_key_ex(
    hkey: HKEY,
    subkey: PCWSTR,
    reserved: u32,
    class: PCWSTR,
    options: u32,
    access: u32,
    attributes: *const c_void,
    result: *mut HKEY,
    disposition: *mut u32,
) -> u32 {
    let token = match managed_token(hkey) {
        Ok(Some(token)) => token,
        Ok(None) => {
            let original: RegCreateKeyExWFn = original(TRAMP_CREATE);
            // SAFETY: pass-through to the original function with identical arguments.
            return unsafe {
                original(
                    hkey,
                    subkey,
                    reserved,
                    class,
                    options,
                    access,
                    attributes,
                    result,
                    disposition,
                )
            };
        }
        Err(code) => return code,
    };
    // SAFETY: subkey is null or NUL-terminated UTF-16.
    let path = unsafe { pwstr_to_string(subkey) };
    match broker_request("reg_create", json!({"token": token, "subkey": path})) {
        Ok(value) => match value["token"].as_u64() {
            Some(token) => {
                // SAFETY: result/disposition are optional out pointers from the caller.
                unsafe {
                    *result = map_token(token);
                    if !disposition.is_null() {
                        *disposition = 1;
                    }
                }
                ERROR_SUCCESS
            }
            None => ERROR_GEN_FAILURE,
        },
        Err(code) => code,
    }
}

#[derive(Default)]
struct RuntimeRedirects {
    exact: HashMap<String, String>,
    basenames: HashMap<String, String>,
    ambiguous: HashSet<String>,
}

fn normalize_module_path(path: &str) -> String {
    let mut value = path.trim().trim_matches('"').replace('/', "\\");
    if let Some(stripped) = value.strip_prefix(r"\\?\") {
        value = stripped.to_string();
    }
    value.to_ascii_lowercase()
}

fn parse_runtime_redirects(text: &str) -> RuntimeRedirects {
    let mut redirects = RuntimeRedirects::default();
    for line in text.lines() {
        let Some((original, target)) = line.split_once('|') else {
            continue;
        };
        if original.is_empty() || target.is_empty() {
            continue;
        }
        let key = normalize_module_path(original);
        let basename = key.rsplit('\\').next().unwrap_or("").to_string();
        redirects.exact.insert(key, target.to_string());
        if let Some(existing) = redirects.basenames.get(&basename) {
            if !existing.eq_ignore_ascii_case(target) {
                redirects.ambiguous.insert(basename);
            }
        } else {
            redirects.basenames.insert(basename, target.to_string());
        }
    }
    for basename in &redirects.ambiguous {
        redirects.basenames.remove(basename);
    }
    redirects
}

impl RuntimeRedirects {
    fn resolve(&self, path: &str) -> Option<String> {
        let normalized = normalize_module_path(path);
        if let Some(target) = self.exact.get(&normalized) {
            return Some(target.clone());
        }
        let basename = normalized.rsplit('\\').next().unwrap_or("");
        if let Some(target) = self.basenames.get(basename) {
            return Some(target.clone());
        }
        if !basename.contains('.') {
            return self.basenames.get(&format!("{basename}.dll")).cloned();
        }
        None
    }
}

fn load_runtime_redirects() -> RuntimeRedirects {
    std::env::var("HUSK_RUNTIME_DLL_MAP")
        .map(|text| parse_runtime_redirects(&text))
        .unwrap_or_default()
}

static RUNTIME_REDIRECTS: LazyLock<RuntimeRedirects> = LazyLock::new(load_runtime_redirects);

fn redirect_module_path(path: &str) -> Option<String> {
    RUNTIME_REDIRECTS.resolve(path)
}

fn normalize_vfs_path(path: &str) -> Option<String> {
    let mut value = path.trim().replace('/', "\\");
    if let Some(stripped) = value.strip_prefix(r"\\?\") {
        value = stripped.to_string();
    }
    let bytes = value.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in value[3..].split('\\') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            segment => parts.push(segment),
        }
    }
    let mut result = String::with_capacity(value.len());
    result.push(bytes[0] as char);
    result.push(':');
    result.push('\\');
    result.push_str(&parts.join("\\"));
    Some(result)
}

fn strip_prefix_ci<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let mut value_chars = value.char_indices();
    for prefix_char in prefix.chars() {
        let (_, value_char) = value_chars.next()?;
        if !value_char.eq_ignore_ascii_case(&prefix_char) {
            return None;
        }
    }
    match value_chars.next() {
        Some((index, _)) => Some(&value[index..]),
        None => Some(""),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct VfsMap {
    source: String,
    target: String,
}

impl VfsMap {
    fn new(source: &str, target: &str) -> Option<Self> {
        let mut source = normalize_vfs_path(source)?;
        let mut target = normalize_vfs_path(target)?;
        while source.len() > 3 && source.ends_with('\\') {
            source.pop();
        }
        while target.len() > 3 && target.ends_with('\\') {
            target.pop();
        }
        Some(Self { source, target })
    }

    fn translate_pair(from: &str, to: &str, path: &str) -> Option<(String, String)> {
        let normalized = normalize_vfs_path(path)?;
        let rest = strip_prefix_ci(&normalized, from)?;
        if !rest.is_empty() && !rest.starts_with('\\') {
            return None;
        }
        let mapped = if rest.is_empty() {
            to.to_string()
        } else {
            format!("{to}{rest}")
        };
        Some((normalized, mapped))
    }

    fn map_pair(&self, path: &str) -> Option<(String, String)> {
        Self::translate_pair(&self.source, &self.target, path)
    }

    fn map_path(&self, path: &str) -> Option<String> {
        self.map_pair(path).map(|(_, target)| target)
    }

    fn unmap_path(&self, path: &str) -> Option<String> {
        Self::translate_pair(&self.target, &self.source, path).map(|(_, source)| source)
    }
}

fn load_vfs_map() -> Option<VfsMap> {
    let source = std::env::var("HUSK_VFS_SOURCE_ROOT").ok()?;
    let target = std::env::var("HUSK_VFS_TARGET_ROOT").ok()?;
    VfsMap::new(&source, &target)
}

static VFS_MAP: LazyLock<Option<VfsMap>> = LazyLock::new(load_vfs_map);
static VFS_READ_THROUGH: LazyLock<bool> = LazyLock::new(|| {
    std::env::var("HUSK_VFS_READ_THROUGH")
        .map(|value| value == "1")
        .unwrap_or(false)
});
const VFS_WRITE_ACCESS_MASK: u32 = 0x1000_0000
    | 0x4000_0000
    | 0x0200_0000
    | 0x0000_0002
    | 0x0000_0004
    | 0x0000_0010
    | 0x0000_0100
    | 0x0001_0000
    | 0x0004_0000
    | 0x0008_0000
    | 0x0100_0000;
const CREATE_ALWAYS: u32 = 2;
const CREATE_NEW: u32 = 1;

fn map_vfs_path(path: &str) -> Option<String> {
    VFS_MAP.as_ref()?.map_path(path)
}

fn mapped_pair(path: PCWSTR) -> Option<(String, String)> {
    if path.is_null() {
        return None;
    }
    // SAFETY: path is a NUL-terminated UTF-16 string from the caller.
    let name = unsafe { pwstr_to_string(path) };
    VFS_MAP.as_ref()?.map_pair(&name)
}

fn real_attributes(path: &str) -> u32 {
    let original: GetFileAttributesWFn = original(TRAMP_FILE_ATTRIBUTES);
    let wide_path = wide(path);
    // SAFETY: original is the unhooked GetFileAttributesW and wide_path is NUL-terminated.
    unsafe { original(wide_path.as_ptr()) }
}

fn real_path_exists(path: &str) -> bool {
    real_attributes(path) != u32::MAX
}

fn ensure_copy_up(host: &str, target: &str) -> bool {
    if real_path_exists(target) {
        return true;
    }
    if !real_path_exists(host) {
        return false;
    }
    if let Some(parent) = std::path::Path::new(target).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let from = wide(host);
    let to = wide(target);
    let original_copy: CopyFileWFn = original(TRAMP_COPY_FILE);
    // SAFETY: from and to are NUL-terminated UTF-16 real paths.
    unsafe { original_copy(from.as_ptr(), to.as_ptr(), 1) != 0 }
}

fn resolve_read_target(path: PCWSTR) -> Option<Vec<u16>> {
    let (virtual_path, target_path) = mapped_pair(path)?;
    if *VFS_READ_THROUGH && !real_path_exists(&target_path) && real_path_exists(&virtual_path) {
        return Some(wide(&virtual_path));
    }
    Some(wide(&target_path))
}

fn resolve_create_target(
    filename: PCWSTR,
    desired_access: u32,
    creation_disposition: u32,
) -> Option<Vec<u16>> {
    let (virtual_path, target_path) = mapped_pair(filename)?;
    let write_intent =
        desired_access & VFS_WRITE_ACCESS_MASK != 0 || creation_disposition != OPEN_EXISTING;
    if *VFS_READ_THROUGH {
        if write_intent {
            if creation_disposition != CREATE_ALWAYS && creation_disposition != CREATE_NEW {
                let _ = ensure_copy_up(&virtual_path, &target_path);
            }
            return Some(wide(&target_path));
        }
        if real_path_exists(&target_path) {
            return Some(wide(&target_path));
        }
        if real_path_exists(&virtual_path) {
            return Some(wide(&virtual_path));
        }
    }
    Some(wide(&target_path))
}

fn unmap_vfs_path(path: &str) -> Option<String> {
    VFS_MAP.as_ref()?.unmap_path(path)
}

fn rewrite_path_wide(rewrite: impl Fn(&str) -> Option<String>, path: PCWSTR) -> Option<Vec<u16>> {
    if path.is_null() {
        return None;
    }
    // SAFETY: path is a NUL-terminated UTF-16 string from the caller.
    let name = unsafe { pwstr_to_string(path) };
    rewrite(&name).map(|value| wide(&value))
}

fn mapped_path_wide(path: PCWSTR) -> Option<Vec<u16>> {
    rewrite_path_wide(map_vfs_path, path)
}

fn resolve_module_wide(path: PCWSTR) -> Option<Vec<u16>> {
    if let Some(resolved) = resolve_read_target(path) {
        return Some(resolved);
    }
    if path.is_null() {
        return None;
    }
    // SAFETY: path is a NUL-terminated UTF-16 string from the caller.
    let name = unsafe { pwstr_to_string(path) };
    redirect_module_path(&name).map(|value| wide(&value))
}

fn resolve_executable_wide(path: PCWSTR) -> Option<Vec<u16>> {
    if let Some((virtual_path, target_path)) = mapped_pair(path) {
        if *VFS_READ_THROUGH && !real_path_exists(&target_path) && real_path_exists(&virtual_path) {
            return Some(wide(&virtual_path));
        }
        return Some(wide(&target_path));
    }
    resolve_module_wide(path)
}

fn resolve_directory_wide(path: PCWSTR) -> Option<Vec<u16>> {
    let (virtual_path, target_path) = mapped_pair(path)?;
    if *VFS_READ_THROUGH && real_path_exists(&virtual_path) {
        return Some(wide(&virtual_path));
    }
    Some(wide(&target_path))
}

fn virtual_current_directory() -> Option<String> {
    let mut buffer = vec![0u16; 32768];
    // SAFETY: buffer is writable for its full length.
    let length =
        unsafe { hook_get_current_directory_w(buffer.len() as u32, buffer.as_mut_ptr()) } as usize;
    if length == 0 || length >= buffer.len() {
        return None;
    }
    buffer.truncate(length);
    Some(String::from_utf16_lossy(&buffer))
}

fn normalized_absolute_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if Path::new(trimmed).is_absolute() {
        trimmed.to_string()
    } else {
        let cwd = virtual_current_directory()?;
        Path::new(&cwd).join(trimmed).to_string_lossy().into_owned()
    };
    normalize_vfs_path(&candidate).or(Some(candidate))
}

fn host_or_overlay_path(path: &str) -> String {
    let Some((virtual_path, target_path)) = VFS_MAP.as_ref().and_then(|map| map.map_pair(path))
    else {
        return path.to_string();
    };
    if *VFS_READ_THROUGH && !real_path_exists(&target_path) && real_path_exists(&virtual_path) {
        return virtual_path;
    }
    target_path
}

fn shell_executable_path(raw_file: &str) -> Option<String> {
    let resolved = host_or_overlay_path(&normalized_absolute_path(raw_file)?);
    if !real_path_exists(&resolved) {
        return None;
    }
    let lower = resolved.to_ascii_lowercase();
    if !(lower.ends_with(".exe") || lower.ends_with(".com")) {
        return None;
    }
    Some(resolved)
}

const FIND_SYNTHETIC_TAG: usize = 0x4857usize << SYNTHETIC_TAG_SHIFT;
const FIND_SYNTHETIC_MASK: usize = !SYNTHETIC_ID_MASK;
type SyntheticFindTable = Mutex<HashMap<usize, (Vec<WIN32_FIND_DATAW>, usize)>>;
static SYNTHETIC_FINDS: LazyLock<SyntheticFindTable> = LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT_FIND_ID: AtomicU64 = AtomicU64::new(1);
thread_local! {
    static VFS_ENUM_INTERNAL: Cell<bool> = const { Cell::new(false) };
}

fn is_synthetic_find(handle: HANDLE) -> bool {
    ((handle as usize) & FIND_SYNTHETIC_MASK) == FIND_SYNTHETIC_TAG
}

fn new_synthetic_find(entries: Vec<WIN32_FIND_DATAW>) -> HANDLE {
    let id = NEXT_FIND_ID.fetch_add(1, Ordering::Relaxed) as usize;
    let handle = FIND_SYNTHETIC_TAG | (id & SYNTHETIC_ID_MASK);
    if let Ok(mut table) = SYNTHETIC_FINDS.lock() {
        table.insert(handle, (entries, 1));
    }
    handle as HANDLE
}

fn with_enum_guard<T>(run: impl FnOnce() -> T) -> T {
    VFS_ENUM_INTERNAL.with(|flag| {
        let previous = flag.replace(true);
        let result = run();
        flag.set(previous);
        result
    })
}

fn find_entry_key(entry: &WIN32_FIND_DATAW) -> String {
    let end = entry
        .cFileName
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(entry.cFileName.len());
    String::from_utf16_lossy(&entry.cFileName[..end]).to_ascii_lowercase()
}

fn has_wildcard_final_component(path: &str) -> bool {
    path.rsplit(['\\', '/'])
        .next()
        .is_some_and(|part| part.contains('*') || part.contains('?'))
}

fn collect_find_entries(pattern: &str, out: &mut Vec<WIN32_FIND_DATAW>) {
    let original_first: FindFirstFileWFn = original(TRAMP_FIND_FIRST_FILE);
    let original_next: FindNextFileWFn = original(TRAMP_FIND_NEXT_FILE);
    let original_close: FindCloseFn = original(TRAMP_FIND_CLOSE);
    let wide_pattern = wide(pattern);
    let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    // SAFETY: original functions are the unhooked Win32 implementations and wide_pattern is valid.
    let handle = unsafe { original_first(wide_pattern.as_ptr(), &mut data) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return;
    }
    loop {
        out.push(data);
        let mut next: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
        // SAFETY: handle came from original FindFirstFileW and next is a valid out buffer.
        let ok = unsafe { original_next(handle, &mut next) };
        if ok == 0 {
            break;
        }
        data = next;
    }
    // SAFETY: handle came from original FindFirstFileW.
    unsafe { original_close(handle) };
}

fn merged_find_entries(virtual_pattern: &str, target_pattern: &str) -> Vec<WIN32_FIND_DATAW> {
    with_enum_guard(|| {
        let mut entries = Vec::new();
        collect_find_entries(target_pattern, &mut entries);
        let mut host = Vec::new();
        collect_find_entries(virtual_pattern, &mut host);
        let mut seen: HashSet<String> = entries.iter().map(find_entry_key).collect();
        for entry in host {
            if seen.insert(find_entry_key(&entry)) {
                entries.push(entry);
            }
        }
        entries
    })
}

fn resolve_create_wide(
    path: PCWSTR,
    desired_access: u32,
    creation_disposition: u32,
) -> Option<Vec<u16>> {
    if let Some(resolved) = resolve_create_target(path, desired_access, creation_disposition) {
        return Some(resolved);
    }
    if path.is_null() {
        return None;
    }
    // SAFETY: path is a NUL-terminated UTF-16 string from the caller.
    let name = unsafe { pwstr_to_string(path) };
    redirect_module_path(&name).map(|value| wide(&value))
}

unsafe extern "system" fn hook_load_library_ex(
    filename: PCWSTR,
    file: HANDLE,
    flags: u32,
) -> windows_sys::Win32::Foundation::HMODULE {
    let original: LoadLibraryExWFn = original(TRAMP_LOAD_EX);
    let mapped = resolve_module_wide(filename);
    let filename = mapped.as_ref().map_or(filename, |value| value.as_ptr());
    // SAFETY: forwarded to the original function with a valid UTF-16 path or pass-through.
    unsafe { original(filename, file, flags) }
}

unsafe extern "system" fn hook_load_library(
    filename: PCWSTR,
) -> windows_sys::Win32::Foundation::HMODULE {
    let original: LoadLibraryWFn = original(TRAMP_LOAD);
    let mapped = resolve_module_wide(filename);
    let filename = mapped.as_ref().map_or(filename, |value| value.as_ptr());
    // SAFETY: forwarded to the original function with a valid UTF-16 path or pass-through.
    unsafe { original(filename) }
}

unsafe extern "system" fn hook_create_file_w(
    filename: PCWSTR,
    desired_access: u32,
    share_mode: u32,
    security_attributes: *const c_void,
    creation_disposition: u32,
    flags_and_attributes: u32,
    template_file: HANDLE,
) -> HANDLE {
    let original: CreateFileWFn = original(TRAMP_CREATE_FILE);
    let mapped = resolve_create_wide(filename, desired_access, creation_disposition);
    let filename = mapped.as_ref().map_or(filename, |value| value.as_ptr());
    // SAFETY: forwarded to the original function with a valid UTF-16 path or pass-through.
    unsafe {
        original(
            filename,
            desired_access,
            share_mode,
            security_attributes,
            creation_disposition,
            flags_and_attributes,
            template_file,
        )
    }
}

unsafe extern "system" fn hook_get_file_attributes_w(filename: PCWSTR) -> u32 {
    let original: GetFileAttributesWFn = original(TRAMP_FILE_ATTRIBUTES);
    let mapped = resolve_create_wide(filename, 0, OPEN_EXISTING);
    let filename = mapped.as_ref().map_or(filename, |value| value.as_ptr());
    // SAFETY: forwarded to the original function with a valid UTF-16 path or pass-through.
    unsafe { original(filename) }
}

unsafe extern "system" fn hook_get_file_attributes_ex_w(
    filename: PCWSTR,
    info_level: i32,
    info: *mut c_void,
) -> windows_sys::core::BOOL {
    let original: GetFileAttributesExWFn = original(TRAMP_FILE_ATTRIBUTES_EX);
    let mapped = resolve_create_wide(filename, 0, OPEN_EXISTING);
    let filename = mapped.as_ref().map_or(filename, |value| value.as_ptr());
    // SAFETY: forwarded to the original function with a valid UTF-16 path or pass-through.
    unsafe { original(filename, info_level, info) }
}

unsafe extern "system" fn hook_create_directory_w(
    path: PCWSTR,
    security_attributes: *const c_void,
) -> windows_sys::core::BOOL {
    let original: CreateDirectoryWFn = original(TRAMP_CREATE_DIRECTORY);
    let mapped = mapped_path_wide(path);
    let path = mapped.as_ref().map_or(path, |value| value.as_ptr());
    // SAFETY: forwarded to the original function with a valid UTF-16 path or pass-through.
    unsafe { original(path, security_attributes) }
}

unsafe extern "system" fn hook_remove_directory_w(path: PCWSTR) -> windows_sys::core::BOOL {
    let original: OnePathBoolFn = original(TRAMP_REMOVE_DIRECTORY);
    let mapped = mapped_path_wide(path);
    let path = mapped.as_ref().map_or(path, |value| value.as_ptr());
    // SAFETY: forwarded to the original function with a valid UTF-16 path or pass-through.
    unsafe { original(path) }
}

unsafe extern "system" fn hook_delete_file_w(path: PCWSTR) -> windows_sys::core::BOOL {
    let original: OnePathBoolFn = original(TRAMP_DELETE_FILE);
    let mapped = mapped_path_wide(path);
    let path = mapped.as_ref().map_or(path, |value| value.as_ptr());
    // SAFETY: forwarded to the original function with a valid UTF-16 path or pass-through.
    unsafe { original(path) }
}

unsafe extern "system" fn hook_move_file_w(
    existing: PCWSTR,
    new: PCWSTR,
) -> windows_sys::core::BOOL {
    let original: MoveFileWFn = original(TRAMP_MOVE_FILE);
    let mapped_existing = mapped_path_wide(existing);
    let mapped_new = mapped_path_wide(new);
    let existing = mapped_existing
        .as_ref()
        .map_or(existing, |value| value.as_ptr());
    let new = mapped_new.as_ref().map_or(new, |value| value.as_ptr());
    // SAFETY: forwarded to the original function with valid UTF-16 paths or pass-through.
    unsafe { original(existing, new) }
}

unsafe extern "system" fn hook_move_file_ex_w(
    existing: PCWSTR,
    new: PCWSTR,
    flags: u32,
) -> windows_sys::core::BOOL {
    let original: MoveFileExWFn = original(TRAMP_MOVE_FILE_EX);
    let mapped_existing = mapped_path_wide(existing);
    let mapped_new = mapped_path_wide(new);
    let existing = mapped_existing
        .as_ref()
        .map_or(existing, |value| value.as_ptr());
    let new = mapped_new.as_ref().map_or(new, |value| value.as_ptr());
    // SAFETY: forwarded to the original function with valid UTF-16 paths or pass-through.
    unsafe { original(existing, new, flags) }
}

unsafe extern "system" fn hook_copy_file_w(
    existing: PCWSTR,
    new: PCWSTR,
    fail_if_exists: windows_sys::core::BOOL,
) -> windows_sys::core::BOOL {
    let original: CopyFileWFn = original(TRAMP_COPY_FILE);
    let mapped_existing =
        resolve_create_wide(existing, 0, OPEN_EXISTING).or_else(|| mapped_path_wide(existing));
    let mapped_new = mapped_path_wide(new);
    let existing = mapped_existing
        .as_ref()
        .map_or(existing, |value| value.as_ptr());
    let new = mapped_new.as_ref().map_or(new, |value| value.as_ptr());
    // SAFETY: forwarded to the original function with valid UTF-16 paths or pass-through.
    unsafe { original(existing, new, fail_if_exists) }
}

unsafe extern "system" fn hook_copy_file_ex_w(
    existing: PCWSTR,
    new: PCWSTR,
    progress_routine: *const c_void,
    data: *const c_void,
    cancel: *mut windows_sys::core::BOOL,
    flags: u32,
) -> windows_sys::core::BOOL {
    let original: CopyFileExWFn = original(TRAMP_COPY_FILE_EX);
    let mapped_existing =
        resolve_create_wide(existing, 0, OPEN_EXISTING).or_else(|| mapped_path_wide(existing));
    let mapped_new = mapped_path_wide(new);
    let existing = mapped_existing
        .as_ref()
        .map_or(existing, |value| value.as_ptr());
    let new = mapped_new.as_ref().map_or(new, |value| value.as_ptr());
    // SAFETY: forwarded to the original function with valid UTF-16 paths or pass-through.
    unsafe { original(existing, new, progress_routine, data, cancel, flags) }
}

unsafe extern "system" fn hook_set_file_attributes_w(
    path: PCWSTR,
    attributes: u32,
) -> windows_sys::core::BOOL {
    let original: SetFileAttributesWFn = original(TRAMP_SET_FILE_ATTRIBUTES);
    let mapped = mapped_path_wide(path);
    let path = mapped.as_ref().map_or(path, |value| value.as_ptr());
    // SAFETY: forwarded to the original function with a valid UTF-16 path or pass-through.
    unsafe { original(path, attributes) }
}

unsafe extern "system" fn hook_find_first_file_w(
    pattern: PCWSTR,
    data: *mut WIN32_FIND_DATAW,
) -> HANDLE {
    let original: FindFirstFileWFn = original(TRAMP_FIND_FIRST_FILE);
    if VFS_ENUM_INTERNAL.with(|flag| flag.get()) {
        return unsafe { original(pattern, data) };
    }
    if let Some((virtual_path, target_path)) = mapped_pair(pattern) {
        if *VFS_READ_THROUGH && has_wildcard_final_component(&target_path) {
            let entries = merged_find_entries(&virtual_path, &target_path);
            if !entries.is_empty() {
                if !data.is_null() {
                    // SAFETY: caller supplied a WIN32_FIND_DATAW output buffer.
                    unsafe { *data = entries[0] };
                }
                return new_synthetic_find(entries);
            }
        }
        let chosen = if *VFS_READ_THROUGH
            && !real_path_exists(&target_path)
            && real_path_exists(&virtual_path)
        {
            virtual_path
        } else {
            target_path
        };
        let mapped = wide(&chosen);
        return with_enum_guard(|| unsafe { original(mapped.as_ptr(), data) });
    }
    // SAFETY: pass-through with the caller's pattern.
    unsafe { original(pattern, data) }
}

unsafe extern "system" fn hook_find_first_file_ex_w(
    pattern: PCWSTR,
    info_level: i32,
    data: *mut c_void,
    search_op: i32,
    filter: *const c_void,
    flags: u32,
) -> HANDLE {
    let original: FindFirstFileExWFn = original(TRAMP_FIND_FIRST_FILE_EX);
    if VFS_ENUM_INTERNAL.with(|flag| flag.get()) {
        return unsafe { original(pattern, info_level, data, search_op, filter, flags) };
    }
    if let Some((virtual_path, target_path)) = mapped_pair(pattern) {
        if *VFS_READ_THROUGH && has_wildcard_final_component(&target_path) {
            let entries = merged_find_entries(&virtual_path, &target_path);
            if !entries.is_empty() {
                if !data.is_null() {
                    // SAFETY: caller supplied a WIN32_FIND_DATAW-sized output buffer.
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            entries.as_ptr() as *const c_void,
                            data,
                            std::mem::size_of::<WIN32_FIND_DATAW>(),
                        );
                    }
                }
                return new_synthetic_find(entries);
            }
        }
        let chosen = if *VFS_READ_THROUGH
            && !real_path_exists(&target_path)
            && real_path_exists(&virtual_path)
        {
            virtual_path
        } else {
            target_path
        };
        let mapped = wide(&chosen);
        return with_enum_guard(|| unsafe {
            original(mapped.as_ptr(), info_level, data, search_op, filter, flags)
        });
    }
    // SAFETY: pass-through with the caller's pattern.
    unsafe { original(pattern, info_level, data, search_op, filter, flags) }
}

unsafe extern "system" fn hook_find_next_file_w(
    handle: HANDLE,
    data: *mut WIN32_FIND_DATAW,
) -> windows_sys::core::BOOL {
    if is_synthetic_find(handle) {
        let key = handle as usize;
        let Ok(mut table) = SYNTHETIC_FINDS.lock() else {
            unsafe { SetLastError(ERROR_INVALID_HANDLE) };
            return 0;
        };
        let Some((entries, index)) = table.get_mut(&key) else {
            unsafe { SetLastError(ERROR_INVALID_HANDLE) };
            return 0;
        };
        if *index >= entries.len() {
            table.remove(&key);
            unsafe { SetLastError(ERROR_NO_MORE_FILES) };
            return 0;
        }
        if !data.is_null() {
            // SAFETY: caller supplied a WIN32_FIND_DATAW output buffer.
            unsafe { *data = entries[*index] };
        }
        *index += 1;
        return 1;
    }
    let original: FindNextFileWFn = original(TRAMP_FIND_NEXT_FILE);
    // SAFETY: pass-through for real enumeration handles.
    unsafe { original(handle, data) }
}

unsafe extern "system" fn hook_find_close(handle: HANDLE) -> windows_sys::core::BOOL {
    if is_synthetic_find(handle) {
        if let Ok(mut table) = SYNTHETIC_FINDS.lock() {
            table.remove(&(handle as usize));
        }
        return 1;
    }
    let original: FindCloseFn = original(TRAMP_FIND_CLOSE);
    // SAFETY: pass-through for real enumeration handles.
    unsafe { original(handle) }
}

unsafe extern "system" fn hook_set_current_directory_w(path: PCWSTR) -> windows_sys::core::BOOL {
    let original: SetCurrentDirectoryWFn = original(TRAMP_SET_CURRENT_DIRECTORY);
    let mapped = mapped_path_wide(path);
    let path = mapped.as_ref().map_or(path, |value| value.as_ptr());
    // SAFETY: forwarded to the original function with a valid UTF-16 path or pass-through.
    unsafe { original(path) }
}

unsafe extern "system" fn hook_get_current_directory_w(buffer_length: u32, buffer: PWSTR) -> u32 {
    let original: GetCurrentDirectoryWFn = original(TRAMP_GET_CURRENT_DIRECTORY);
    // SAFETY: pass-through with the caller's buffer.
    let length = unsafe { original(buffer_length, buffer) };
    if length == 0 || buffer.is_null() || buffer_length == 0 || length >= buffer_length {
        return length;
    }
    // SAFETY: original succeeded and wrote a NUL-terminated string within the buffer.
    let current = unsafe { pwstr_to_string(buffer) };
    let Some(virtual_path) = unmap_vfs_path(&current) else {
        return length;
    };
    let wide_path = wide(&virtual_path);
    let needed = wide_path.len();
    if needed <= buffer_length as usize {
        // SAFETY: needed fits in the caller-provided buffer.
        unsafe { std::ptr::copy_nonoverlapping(wide_path.as_ptr(), buffer, needed) };
        (needed - 1) as u32
    } else {
        // SAFETY: buffer_length >= 1; the write stays within the buffer.
        unsafe {
            std::ptr::copy_nonoverlapping(wide_path.as_ptr(), buffer, buffer_length as usize - 1);
            *buffer.add(buffer_length as usize - 1) = 0;
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
        }
        needed as u32
    }
}

unsafe extern "system" fn hook_get_final_path_name_by_handle_w(
    handle: HANDLE,
    buffer: PWSTR,
    buffer_length: u32,
    flags: u32,
) -> u32 {
    let original: GetFinalPathNameByHandleWFn = original(TRAMP_GET_FINAL_PATH_NAME);
    // SAFETY: pass-through with the caller's buffer.
    let length = unsafe { original(handle, buffer, buffer_length, flags) };
    if length == 0 || buffer.is_null() || buffer_length == 0 || length >= buffer_length {
        return length;
    }
    // SAFETY: original succeeded and wrote a NUL-terminated string within the buffer.
    let current = unsafe { pwstr_to_string(buffer) };
    let Some(virtual_path) = unmap_vfs_path(&current) else {
        return length;
    };
    let wide_path = wide(&virtual_path);
    let needed = wide_path.len();
    if needed <= buffer_length as usize {
        // SAFETY: needed fits in the caller-provided buffer.
        unsafe { std::ptr::copy_nonoverlapping(wide_path.as_ptr(), buffer, needed) };
        (needed - 1) as u32
    } else {
        // SAFETY: buffer_length >= 1; the write stays within the buffer.
        unsafe {
            std::ptr::copy_nonoverlapping(wide_path.as_ptr(), buffer, buffer_length as usize - 1);
            *buffer.add(buffer_length as usize - 1) = 0;
        }
        needed as u32
    }
}

unsafe extern "system" fn hook_get_module_file_name_w(
    module: HMODULE,
    buffer: PWSTR,
    size: u32,
) -> u32 {
    let original: GetModuleFileNameWFn = original(TRAMP_GET_MODULE_FILE_NAME);
    // SAFETY: pass-through with the caller's buffer.
    let length = unsafe { original(module, buffer, size) };
    if length == 0 || buffer.is_null() || size == 0 || length >= size {
        return length;
    }
    // SAFETY: original succeeded and wrote a NUL-terminated string within the buffer.
    let current = unsafe { pwstr_to_string(buffer) };
    let Some(virtual_path) = unmap_vfs_path(&current) else {
        return length;
    };
    let wide_path = wide(&virtual_path);
    let needed = wide_path.len();
    if needed <= size as usize {
        // SAFETY: needed fits in the caller-provided buffer.
        unsafe { std::ptr::copy_nonoverlapping(wide_path.as_ptr(), buffer, needed) };
        (needed - 1) as u32
    } else {
        // SAFETY: size >= 1; the write stays within the buffer.
        unsafe {
            std::ptr::copy_nonoverlapping(wide_path.as_ptr(), buffer, size as usize - 1);
            *buffer.add(size as usize - 1) = 0;
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
        }
        size
    }
}

unsafe extern "system" fn hook_get_token_information(
    token: HANDLE,
    information_class: i32,
    information: *mut c_void,
    information_length: u32,
    return_length: *mut u32,
) -> windows_sys::core::BOOL {
    if information_class == TokenIsAppContainer {
        if information.is_null() || information_length < std::mem::size_of::<u32>() as u32 {
            // SAFETY: return_length is an optional out pointer per the Win32 contract.
            if !return_length.is_null() {
                unsafe { *return_length = std::mem::size_of::<u32>() as u32 };
            }
            // SAFETY: sets the thread last-error for the caller.
            unsafe { SetLastError(ERROR_INSUFFICIENT_BUFFER) };
            return 0;
        }
        // SAFETY: caller supplied a writable DWORD buffer. Report false so .NET Framework
        // compatibility checks do not disable writable performance counters; the OS token
        // remains an AppContainer token, and the registry/file hooks still enforce isolation.
        unsafe {
            *(information as *mut u32) = 0;
        }
        if !return_length.is_null() {
            // SAFETY: return_length is invalid only when null, checked above.
            unsafe { *return_length = std::mem::size_of::<u32>() as u32 };
        }
        return 1;
    }
    let original: GetTokenInformationFn = original(TRAMP_TOKEN_INFO);
    // SAFETY: pass-through with identical arguments.
    unsafe {
        original(
            token,
            information_class,
            information,
            information_length,
            return_length,
        )
    }
}

fn shim_module_path() -> Option<Vec<u16>> {
    let mut module: HMODULE = std::ptr::null_mut();
    // SAFETY: the flags query the module containing our hook without incrementing refcount.
    let found = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            hook_create_process_w as *const () as PCWSTR,
            &mut module,
        )
    };
    if found == 0 || module.is_null() {
        return None;
    }
    let mut buffer = vec![0u16; 32768];
    // SAFETY: buffer is writable for its full length.
    let length =
        unsafe { GetModuleFileNameW(module, buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if length == 0 || length >= buffer.len() {
        return None;
    }
    buffer.truncate(length);
    buffer.push(0);
    Some(buffer)
}

fn child_shim_file_name(child_is_32: bool) -> &'static str {
    if child_is_32 {
        "husk_registry_x86.dll"
    } else {
        "husk_registry.dll"
    }
}

fn child_shim_path(module_path: &[u16], child_is_32: bool) -> Option<Vec<u16>> {
    let length = module_path
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(module_path.len());
    let path = &module_path[..length];
    let separator = path
        .iter()
        .rposition(|unit| *unit == b'\\' as u16 || *unit == b'/' as u16)?;
    let mut sibling = path[..=separator].to_vec();
    sibling.extend(child_shim_file_name(child_is_32).encode_utf16());
    sibling.push(0);
    Some(sibling)
}

fn local_load_library_w() -> Option<usize> {
    let kernel32_name = crate::wide("kernel32.dll");
    // SAFETY: kernel32 is loaded in every process.
    let kernel32 = unsafe { GetModuleHandleW(kernel32_name.as_ptr()) };
    if kernel32.is_null() {
        return None;
    }
    // SAFETY: GetProcAddress receives a NUL-terminated export name.
    let procedure = unsafe { GetProcAddress(kernel32, c"LoadLibraryW".as_ptr() as *const u8) }?;
    Some(procedure as usize)
}

type NtQueryInformationProcessFn =
    unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;

fn read_remote_bytes(process: HANDLE, address: usize, buffer: &mut [u8]) -> bool {
    let mut read = 0usize;
    // SAFETY: buffer is writable for its length and address is a target process address.
    let ok = unsafe {
        ReadProcessMemory(
            process,
            address as *const c_void,
            buffer.as_mut_ptr() as *mut c_void,
            buffer.len(),
            &mut read,
        )
    };
    ok != 0 && read == buffer.len()
}

fn read_remote_u16(process: HANDLE, address: usize) -> Option<u16> {
    let mut buffer = [0u8; 2];
    if !read_remote_bytes(process, address, &mut buffer) {
        return None;
    }
    Some(u16::from_ne_bytes(buffer))
}

fn read_remote_u32(process: HANDLE, address: usize) -> Option<u32> {
    let mut buffer = [0u8; 4];
    if !read_remote_bytes(process, address, &mut buffer) {
        return None;
    }
    Some(u32::from_ne_bytes(buffer))
}

fn read_remote_u64(process: HANDLE, address: usize) -> Option<u64> {
    let mut buffer = [0u8; 8];
    if !read_remote_bytes(process, address, &mut buffer) {
        return None;
    }
    Some(u64::from_ne_bytes(buffer))
}

fn read_remote_pointer(process: HANDLE, address: usize, child_is_32: bool) -> Option<usize> {
    if child_is_32 {
        return Some(read_remote_u32(process, address)? as usize);
    }
    Some(read_remote_u64(process, address)? as usize)
}

fn read_remote_c_string(process: HANDLE, address: usize) -> Option<String> {
    let mut bytes = Vec::new();
    for offset in 0..256 {
        let mut byte = [0u8; 1];
        if !read_remote_bytes(process, address.checked_add(offset)?, &mut byte) {
            return None;
        }
        if byte[0] == 0 {
            return String::from_utf8(bytes).ok();
        }
        bytes.push(byte[0]);
    }
    None
}

fn remote_peb(process: HANDLE, child_is_32: bool) -> Option<usize> {
    let ntdll_name = crate::wide("ntdll.dll");
    // SAFETY: ntdll is loaded in every Win32 process.
    let ntdll = unsafe { GetModuleHandleW(ntdll_name.as_ptr()) };
    if ntdll.is_null() {
        return None;
    }
    // SAFETY: GetProcAddress receives a NUL-terminated export name.
    let procedure =
        unsafe { GetProcAddress(ntdll, c"NtQueryInformationProcess".as_ptr() as *const u8) }?;
    // SAFETY: the export has the standard NtQueryInformationProcess signature.
    let query: NtQueryInformationProcessFn = unsafe { std::mem::transmute(procedure) };
    if child_is_32 {
        let mut peb = 0usize;
        // SAFETY: ProcessWow64Information writes one pointer-sized PEB32 address.
        let status = unsafe {
            query(
                process,
                26,
                &mut peb as *mut usize as *mut c_void,
                std::mem::size_of::<usize>() as u32,
                std::ptr::null_mut(),
            )
        };
        return (status >= 0 && peb != 0).then_some(peb);
    }
    let mut buffer = [0u8; 48];
    // SAFETY: ProcessBasicInformation writes a PROCESS_BASIC_INFORMATION into the buffer.
    let status = unsafe {
        query(
            process,
            0,
            buffer.as_mut_ptr() as *mut c_void,
            buffer.len() as u32,
            std::ptr::null_mut(),
        )
    };
    if status < 0 {
        return None;
    }
    let peb = u64::from_ne_bytes(buffer[8..16].try_into().ok()?) as usize;
    (peb != 0).then_some(peb)
}

fn remote_module_base(
    process: HANDLE,
    child_is_32: bool,
    peb: usize,
    module_name: &str,
) -> Option<usize> {
    let ldr_offset = if child_is_32 { 0x0C } else { 0x18 };
    let in_memory_offset = if child_is_32 { 0x14 } else { 0x20 };
    let entry_links_offset = if child_is_32 { 0x08 } else { 0x10 };
    let dll_base_offset = if child_is_32 { 0x18 } else { 0x30 };
    let base_name_offset = if child_is_32 { 0x2C } else { 0x58 };
    let unicode_buffer_offset = if child_is_32 { 4 } else { 8 };
    let ldr = read_remote_pointer(process, peb.checked_add(ldr_offset)?, child_is_32)?;
    let head = ldr.checked_add(in_memory_offset)?;
    let mut current = read_remote_pointer(process, head, child_is_32)?;
    for _ in 0..512 {
        if current == 0 || current == head {
            break;
        }
        let entry = current.checked_sub(entry_links_offset)?;
        let base = read_remote_pointer(process, entry.checked_add(dll_base_offset)?, child_is_32)?;
        if let Some(length) =
            read_remote_u16(process, entry.checked_add(base_name_offset)?).map(usize::from)
            && length > 0
            && length <= 520
            && length.is_multiple_of(2)
        {
            let name_buffer = read_remote_pointer(
                process,
                entry
                    .checked_add(base_name_offset)?
                    .checked_add(unicode_buffer_offset)?,
                child_is_32,
            );
            if let Some(name_buffer) = name_buffer {
                let mut name_bytes = vec![0u8; length];
                if read_remote_bytes(process, name_buffer, &mut name_bytes) {
                    let units: Vec<u16> = name_bytes
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|pair| u16::from_ne_bytes(*pair))
                        .collect();
                    if String::from_utf16_lossy(&units).eq_ignore_ascii_case(module_name) {
                        return Some(base);
                    }
                }
            }
        }
        current = read_remote_pointer(process, current, child_is_32)?;
    }
    None
}

fn resolve_remote_export(
    process: HANDLE,
    child_is_32: bool,
    peb: usize,
    module_base: usize,
    export_name: &str,
    depth: u8,
) -> Option<usize> {
    if depth > 4 {
        return None;
    }
    let e_lfanew = read_remote_u32(process, module_base.checked_add(0x3C)?)? as usize;
    let pe = module_base.checked_add(e_lfanew)?;
    let magic = read_remote_u16(process, pe.checked_add(0x18)?)?;
    let directory_offset = if magic == 0x20B { 0x88 } else { 0x78 };
    let export_rva = read_remote_u32(process, pe.checked_add(directory_offset)?)? as usize;
    if export_rva == 0 {
        return None;
    }
    let export_size = read_remote_u32(process, pe.checked_add(directory_offset + 4)?)? as usize;
    let export_dir = module_base.checked_add(export_rva)?;
    let name_count = read_remote_u32(process, export_dir.checked_add(0x18)?)?;
    let functions = module_base
        .checked_add(read_remote_u32(process, export_dir.checked_add(0x1C)?)? as usize)?;
    let names = module_base
        .checked_add(read_remote_u32(process, export_dir.checked_add(0x20)?)? as usize)?;
    let ordinals = module_base
        .checked_add(read_remote_u32(process, export_dir.checked_add(0x24)?)? as usize)?;
    for index in 0..name_count.min(65536) as usize {
        let name_rva = read_remote_u32(process, names.checked_add(index * 4)?)? as usize;
        let name = read_remote_c_string(process, module_base.checked_add(name_rva)?)?;
        if name != export_name {
            continue;
        }
        let ordinal = read_remote_u16(process, ordinals.checked_add(index * 2)?)? as usize;
        let function_rva = read_remote_u32(process, functions.checked_add(ordinal * 4)?)? as usize;
        if function_rva >= export_rva && function_rva < export_rva + export_size {
            let forwarder = read_remote_c_string(process, module_base.checked_add(function_rva)?)?;
            let (module, exported) = forwarder.split_once('.')?;
            let module_name = if module.starts_with("api-ms-win-") || module.starts_with("ext-ms-")
            {
                "kernelbase.dll".to_string()
            } else if module.to_ascii_lowercase().ends_with(".dll") {
                module.to_ascii_lowercase()
            } else {
                format!("{}.dll", module.to_ascii_lowercase())
            };
            let forward_base = remote_module_base(process, child_is_32, peb, &module_name)?;
            return resolve_remote_export(
                process,
                child_is_32,
                peb,
                forward_base,
                exported,
                depth + 1,
            );
        }
        return module_base.checked_add(function_rva);
    }
    None
}

fn remote_load_library_w(process: HANDLE, child_is_32: bool) -> Option<usize> {
    let peb = remote_peb(process, child_is_32)?;
    let module_base = remote_module_base(process, child_is_32, peb, "kernelbase.dll")
        .or_else(|| remote_module_base(process, child_is_32, peb, "kernel32.dll"))?;
    resolve_remote_export(process, child_is_32, peb, module_base, "LoadLibraryW", 0)
}

fn initialize_child_loader(process: HANDLE) -> bool {
    // A suspended child's PEB has no loader list until its first user thread runs, so a
    // one-byte return stub initializes the loader without executing application code.
    // SAFETY: process is a newly created suspended child process handle.
    let stub = unsafe {
        VirtualAllocEx(
            process,
            std::ptr::null(),
            1,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        )
    };
    if stub.is_null() {
        return false;
    }
    let code = [0xC3u8];
    let mut written = 0usize;
    // SAFETY: stub is allocated for one byte and code is a valid readable slice.
    let wrote = unsafe {
        WriteProcessMemory(
            process,
            stub,
            code.as_ptr() as *const c_void,
            code.len(),
            &mut written,
        )
    };
    if wrote == 0 || written != code.len() {
        // SAFETY: stub was allocated by VirtualAllocEx above.
        unsafe { VirtualFreeEx(process, stub, 0, MEM_RELEASE) };
        return false;
    }
    // SAFETY: stub holds a return instruction in the child address space.
    let start_routine: unsafe extern "system" fn(*mut c_void) -> u32 =
        unsafe { std::mem::transmute(stub as usize) };
    let mut thread_id = 0u32;
    // SAFETY: process is suspended and stub is executable in the child.
    let thread = unsafe {
        CreateRemoteThread(
            process,
            std::ptr::null(),
            0,
            Some(start_routine),
            std::ptr::null_mut(),
            0,
            &mut thread_id,
        )
    };
    let mut initialized = false;
    if !thread.is_null() {
        // SAFETY: thread is a valid remote thread handle.
        initialized = unsafe { WaitForSingleObject(thread, 15000) } == 0;
        // SAFETY: thread handle came from CreateRemoteThread.
        unsafe { CloseHandle(thread) };
    }
    // SAFETY: stub was allocated by VirtualAllocEx above.
    unsafe { VirtualFreeEx(process, stub, 0, MEM_RELEASE) };
    initialized
}

fn run_remote_load_library(
    process: HANDLE,
    library_path: &[u16],
    start_address: usize,
) -> Option<u32> {
    let byte_len = std::mem::size_of_val(library_path);
    // SAFETY: process is a newly created suspended child process handle.
    let remote = unsafe {
        VirtualAllocEx(
            process,
            std::ptr::null(),
            byte_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    if remote.is_null() {
        return None;
    }
    let mut written = 0usize;
    // SAFETY: remote is allocated for byte_len bytes and library_path is valid UTF-16.
    let wrote = unsafe {
        WriteProcessMemory(
            process,
            remote,
            library_path.as_ptr() as *const c_void,
            byte_len,
            &mut written,
        )
    };
    if wrote == 0 || written != byte_len {
        // SAFETY: remote was allocated by VirtualAllocEx above.
        unsafe { VirtualFreeEx(process, remote, 0, MEM_RELEASE) };
        return None;
    }
    // SAFETY: start_address points to LoadLibraryW in the child process.
    let start_routine: unsafe extern "system" fn(*mut c_void) -> u32 =
        unsafe { std::mem::transmute(start_address) };
    let mut thread_id = 0u32;
    // SAFETY: process is suspended and remote holds a NUL-terminated UTF-16 path.
    let thread = unsafe {
        CreateRemoteThread(
            process,
            std::ptr::null(),
            0,
            Some(start_routine),
            remote,
            0,
            &mut thread_id,
        )
    };
    let mut exit_code = None;
    if !thread.is_null() {
        // SAFETY: thread is a valid remote thread handle.
        let waited = unsafe { WaitForSingleObject(thread, 15000) };
        let mut code = 0u32;
        // SAFETY: code is a valid out pointer.
        let got_exit_code = unsafe { GetExitCodeThread(thread, &mut code) };
        if waited == 0 && got_exit_code != 0 {
            exit_code = Some(code);
        }
        // SAFETY: thread handle came from CreateRemoteThread.
        unsafe { CloseHandle(thread) };
    }
    // SAFETY: remote was allocated by VirtualAllocEx above.
    unsafe { VirtualFreeEx(process, remote, 0, MEM_RELEASE) };
    exit_code
}

fn inject_cross_bitness(process: HANDLE, library_path: &[u16], child_is_32: bool) -> Option<u32> {
    if !initialize_child_loader(process) {
        return None;
    }
    let load_library = remote_load_library_w(process, child_is_32)?;
    run_remote_load_library(process, library_path, load_library)
}

fn inject_shim_into_child(process: HANDLE) -> bool {
    let mut wow64 = 0;
    // SAFETY: process is a newly created suspended child process handle.
    let classified = unsafe { IsWow64Process(process, &mut wow64) };
    if classified == 0 {
        return false;
    }
    let child_is_32 = wow64 != 0;
    let Some(module_path) = shim_module_path() else {
        return false;
    };
    let Some(shim_path) = child_shim_path(&module_path, child_is_32) else {
        return false;
    };
    let host_is_32 = cfg!(target_pointer_width = "32");
    if child_is_32 == host_is_32 {
        let Some(start_address) = local_load_library_w() else {
            return false;
        };
        return matches!(
            run_remote_load_library(process, &shim_path, start_address),
            Some(exit_code) if exit_code != 0
        );
    }
    if host_is_32 {
        // A 32-bit process cannot create a thread in a 64-bit child process.
        return false;
    }
    matches!(
        inject_cross_bitness(process, &shim_path, child_is_32),
        Some(exit_code) if exit_code != 0
    )
}

unsafe fn finish_child_process(
    info: *mut PROCESS_INFORMATION,
    caller_suspended: bool,
) -> windows_sys::core::BOOL {
    if info.is_null() {
        return 0;
    }
    // SAFETY: CreateProcess succeeded and info is a valid out structure.
    let process = unsafe { (*info).hProcess };
    if !inject_shim_into_child(process) {
        // SAFETY: process was created by this call; do not leave an uninjected child running.
        unsafe { TerminateProcess(process, 1) };
        return 0;
    }
    if !caller_suspended {
        // SAFETY: info points to the newly created thread handle.
        let resumed = unsafe { ResumeThread((*info).hThread) };
        if resumed == u32::MAX {
            return 0;
        }
    }
    1
}

#[allow(clippy::too_many_arguments)]
unsafe extern "system" fn hook_create_process_w(
    application_name: PCWSTR,
    command_line: PWSTR,
    process_attributes: *const c_void,
    thread_attributes: *const c_void,
    inherit_handles: windows_sys::core::BOOL,
    creation_flags: u32,
    environment: *const c_void,
    current_directory: PCWSTR,
    startup_info: *const STARTUPINFOW,
    process_information: *mut PROCESS_INFORMATION,
) -> windows_sys::core::BOOL {
    let original: CreateProcessWFn = original(TRAMP_CREATE_PROCESS);
    let mapped_application = resolve_executable_wide(application_name);
    let application_name = mapped_application
        .as_ref()
        .map_or(application_name, |value| value.as_ptr());
    let mapped_directory = resolve_directory_wide(current_directory);
    let current_directory = mapped_directory
        .as_ref()
        .map_or(current_directory, |value| value.as_ptr());
    if CHILD_PROCESS_HOOK_ACTIVE.with(|active| active.get()) {
        // SAFETY: pass-through with identical arguments.
        return unsafe {
            original(
                application_name,
                command_line,
                process_attributes,
                thread_attributes,
                inherit_handles,
                creation_flags,
                environment,
                current_directory,
                startup_info,
                process_information,
            )
        };
    }
    let caller_suspended = creation_flags & CREATE_SUSPENDED != 0;
    CHILD_PROCESS_HOOK_ACTIVE.with(|active| active.set(true));
    // SAFETY: forwarded to the original function with CREATE_SUSPENDED added.
    let created = unsafe {
        original(
            application_name,
            command_line,
            process_attributes,
            thread_attributes,
            inherit_handles,
            creation_flags | CREATE_SUSPENDED,
            environment,
            current_directory,
            startup_info,
            process_information,
        )
    };
    CHILD_PROCESS_HOOK_ACTIVE.with(|active| active.set(false));
    if created == 0 {
        return 0;
    }
    // SAFETY: process_information was filled by the successful call.
    unsafe { finish_child_process(process_information, caller_suspended) }
}

#[allow(clippy::too_many_arguments)]
unsafe extern "system" fn hook_create_process_as_user_w(
    token: HANDLE,
    application_name: PCWSTR,
    command_line: PWSTR,
    process_attributes: *const c_void,
    thread_attributes: *const c_void,
    inherit_handles: windows_sys::core::BOOL,
    creation_flags: u32,
    environment: *const c_void,
    current_directory: PCWSTR,
    startup_info: *const STARTUPINFOW,
    process_information: *mut PROCESS_INFORMATION,
) -> windows_sys::core::BOOL {
    let original: CreateProcessAsUserWFn = original(TRAMP_CREATE_PROCESS_AS_USER);
    let mapped_application = resolve_executable_wide(application_name);
    let application_name = mapped_application
        .as_ref()
        .map_or(application_name, |value| value.as_ptr());
    let mapped_directory = resolve_directory_wide(current_directory);
    let current_directory = mapped_directory
        .as_ref()
        .map_or(current_directory, |value| value.as_ptr());
    if CHILD_PROCESS_HOOK_ACTIVE.with(|active| active.get()) {
        // SAFETY: pass-through with identical arguments.
        return unsafe {
            original(
                token,
                application_name,
                command_line,
                process_attributes,
                thread_attributes,
                inherit_handles,
                creation_flags,
                environment,
                current_directory,
                startup_info,
                process_information,
            )
        };
    }
    let caller_suspended = creation_flags & CREATE_SUSPENDED != 0;
    CHILD_PROCESS_HOOK_ACTIVE.with(|active| active.set(true));
    // SAFETY: forwarded to the original function with CREATE_SUSPENDED added.
    let created = unsafe {
        original(
            token,
            application_name,
            command_line,
            process_attributes,
            thread_attributes,
            inherit_handles,
            creation_flags | CREATE_SUSPENDED,
            environment,
            current_directory,
            startup_info,
            process_information,
        )
    };
    CHILD_PROCESS_HOOK_ACTIVE.with(|active| active.set(false));
    if created == 0 {
        return 0;
    }
    // SAFETY: process_information was filled by the successful call.
    unsafe { finish_child_process(process_information, caller_suspended) }
}

unsafe extern "system" fn hook_shell_execute_ex_w(
    info: *mut SHELLEXECUTEINFOW,
) -> windows_sys::core::BOOL {
    let original: ShellExecuteExWFn = original(TRAMP_SHELL_EXECUTE_EX);
    if info.is_null() {
        // SAFETY: pass-through with the caller's pointer.
        return unsafe { original(info) };
    }
    // SAFETY: info is the caller-provided SHELLEXECUTEINFOW.
    let info_ref = unsafe { &mut *info };
    let open_verb = info_ref.lpVerb.is_null() || {
        // SAFETY: lpVerb is NUL-terminated when non-null.
        let verb = unsafe { pwstr_to_string(info_ref.lpVerb) };
        verb.eq_ignore_ascii_case("open")
    };
    if open_verb && !info_ref.lpFile.is_null() && info_ref.lpIDList.is_null() {
        // SAFETY: lpFile is NUL-terminated when non-null.
        let raw_file = unsafe { pwstr_to_string(info_ref.lpFile) };
        if let Some(exe_path) = shell_executable_path(&raw_file) {
            let exe_wide = wide(&exe_path);
            let mut command_line = Vec::new();
            command_line.push(b'"' as u16);
            command_line.extend(exe_path.encode_utf16());
            command_line.push(b'"' as u16);
            if !info_ref.lpParameters.is_null() {
                // SAFETY: lpParameters is NUL-terminated when non-null.
                let parameters = unsafe { pwstr_to_string(info_ref.lpParameters) };
                if !parameters.is_empty() {
                    command_line.push(b' ' as u16);
                    command_line.extend(parameters.encode_utf16());
                }
            }
            command_line.push(0);
            let mapped_directory = if info_ref.lpDirectory.is_null() {
                None
            } else {
                resolve_directory_wide(info_ref.lpDirectory)
            };
            let directory = mapped_directory
                .as_ref()
                .map_or(info_ref.lpDirectory, |value| value.as_ptr());
            let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
            startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            if info_ref.nShow != 0 {
                startup.dwFlags = STARTF_USESHOWWINDOW;
                startup.wShowWindow = info_ref.nShow as u16;
            }
            let mut process_info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: all pointers and out buffers are valid for the call.
            let created = unsafe {
                hook_create_process_w(
                    exe_wide.as_ptr(),
                    command_line.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    0,
                    std::ptr::null(),
                    directory,
                    &startup,
                    &mut process_info,
                )
            };
            if created != 0 {
                // SAFETY: process_info was filled by the successful create call.
                unsafe {
                    CloseHandle(process_info.hThread);
                    if info_ref.fMask & SEE_MASK_NOCLOSEPROCESS != 0 {
                        info_ref.hProcess = process_info.hProcess;
                    } else {
                        CloseHandle(process_info.hProcess);
                        info_ref.hProcess = std::ptr::null_mut();
                    }
                }
                info_ref.hInstApp = 33usize as *mut c_void;
                return 1;
            }
            return 0;
        }
    }
    let mapped_file = if info_ref.lpFile.is_null() {
        None
    } else {
        // SAFETY: lpFile is NUL-terminated when non-null.
        let raw = unsafe { pwstr_to_string(info_ref.lpFile) };
        normalized_absolute_path(&raw)
            .map(|absolute| host_or_overlay_path(&absolute))
            .filter(|resolved| real_path_exists(resolved))
            .map(|resolved| wide(&resolved))
    };
    let mapped_directory = if info_ref.lpDirectory.is_null() {
        None
    } else {
        resolve_directory_wide(info_ref.lpDirectory)
    };
    let mut fallback = *info_ref;
    if let Some(file) = &mapped_file {
        fallback.lpFile = file.as_ptr();
    }
    if let Some(directory) = &mapped_directory {
        fallback.lpDirectory = directory.as_ptr();
    }
    // SAFETY: fallback carries valid mapped pointers for the caller's structure.
    let result = unsafe { original(&mut fallback) };
    info_ref.hInstApp = fallback.hInstApp;
    info_ref.hProcess = fallback.hProcess;
    result
}

unsafe extern "system" fn hook_reg_query_value_ex(
    hkey: HKEY,
    value_name: PCWSTR,
    reserved: *const u32,
    kind: *mut u32,
    data: *mut u8,
    data_size: *mut u32,
) -> u32 {
    if hkey == HKEY_PERFORMANCE_DATA
        && !value_name.is_null()
        // SAFETY: value_name is NUL-terminated.
        && unsafe { pwstr_to_string(value_name) }.eq_ignore_ascii_case("Global")
    {
        return write_registry_binary(&synthetic_global_perf_data(), kind, data, data_size);
    }
    let token = match managed_token(hkey) {
        Ok(Some(token)) => token,
        Ok(None) => {
            let original: RegQueryValueExWFn = original(TRAMP_QUERY);
            // SAFETY: pass-through to the original function.
            return unsafe { original(hkey, value_name, reserved, kind, data, data_size) };
        }
        Err(code) => return code,
    };
    // SAFETY: value_name is null or NUL-terminated UTF-16.
    let name = unsafe { pwstr_to_string(value_name) };
    match broker_request("reg_query_value", json!({"token": token, "name": name})) {
        Ok(value) => {
            if value["found"].as_bool() != Some(true) {
                return ERROR_FILE_NOT_FOUND;
            }
            let value_kind = value["kind"].as_u64().unwrap_or(1) as u32;
            let bytes = value["data_hex"]
                .as_str()
                .and_then(hex_decode)
                .unwrap_or_default();
            // SAFETY: caller supplied kind/data/data_size pointers per the Win32 contract.
            unsafe {
                if !kind.is_null() {
                    *kind = value_kind;
                }
                if !data_size.is_null() {
                    let capacity = *data_size;
                    if data.is_null() || capacity < bytes.len() as u32 {
                        *data_size = bytes.len() as u32;
                        return if data.is_null() {
                            ERROR_SUCCESS
                        } else {
                            ERROR_MORE_DATA
                        };
                    }
                    if !bytes.is_empty() {
                        std::ptr::copy_nonoverlapping(bytes.as_ptr(), data, bytes.len());
                    }
                    *data_size = bytes.len() as u32;
                }
            }
            ERROR_SUCCESS
        }
        Err(code) => code,
    }
}

unsafe extern "system" fn hook_reg_set_value_ex(
    hkey: HKEY,
    value_name: PCWSTR,
    reserved: u32,
    kind: u32,
    data: *const u8,
    data_size: u32,
) -> u32 {
    let token = match managed_token(hkey) {
        Ok(Some(token)) => token,
        Ok(None) => {
            let original: RegSetValueExWFn = original(TRAMP_SET);
            // SAFETY: pass-through to the original function.
            return unsafe { original(hkey, value_name, reserved, kind, data, data_size) };
        }
        Err(code) => return code,
    };
    // SAFETY: value_name is null or NUL-terminated UTF-16; data is valid for data_size bytes.
    let name = unsafe { pwstr_to_string(value_name) };
    let bytes = if data.is_null() || data_size == 0 {
        Vec::new()
    } else {
        // SAFETY: caller supplied data pointer and data_size per the Win32 contract.
        unsafe { std::slice::from_raw_parts(data, data_size as usize).to_vec() }
    };
    match broker_request(
        "reg_set_value",
        json!({
            "token": token,
            "name": name,
            "kind": kind,
            "data_hex": hex_encode(&bytes),
        }),
    ) {
        Ok(_) => ERROR_SUCCESS,
        Err(code) => code,
    }
}

unsafe extern "system" fn hook_reg_delete_key_ex(
    hkey: HKEY,
    subkey: PCWSTR,
    access: u32,
    reserved: u32,
) -> u32 {
    let token = match managed_token(hkey) {
        Ok(Some(token)) => token,
        Ok(None) => {
            let original: RegDeleteKeyExWFn = original(TRAMP_DELETE_KEY);
            // SAFETY: pass-through to the original function.
            return unsafe { original(hkey, subkey, access, reserved) };
        }
        Err(code) => return code,
    };
    // SAFETY: subkey is null or NUL-terminated UTF-16.
    let path = unsafe { pwstr_to_string(subkey) };
    match broker_request("reg_delete_key", json!({"token": token, "subkey": path})) {
        Ok(_) => ERROR_SUCCESS,
        Err(code) => code,
    }
}

unsafe extern "system" fn hook_reg_delete_value_w(hkey: HKEY, value_name: PCWSTR) -> u32 {
    let token = match managed_token(hkey) {
        Ok(Some(token)) => token,
        Ok(None) => {
            let original: RegDeleteValueWFn = original(TRAMP_DELETE_VALUE);
            // SAFETY: pass-through to the original function.
            return unsafe { original(hkey, value_name) };
        }
        Err(code) => return code,
    };
    // SAFETY: value_name is null or NUL-terminated UTF-16.
    let name = unsafe { pwstr_to_string(value_name) };
    match broker_request("reg_delete_value", json!({"token": token, "name": name})) {
        Ok(_) => ERROR_SUCCESS,
        Err(code) => code,
    }
}

unsafe fn write_name_output(name: &str, buffer: PWSTR, length: *mut u32) -> u32 {
    let units: Vec<u16> = name.encode_utf16().collect();
    // SAFETY: length is a valid pointer provided by the caller.
    let capacity = unsafe { *length } as usize;
    if capacity < units.len() + 1 || buffer.is_null() {
        // SAFETY: length is valid.
        unsafe {
            *length = (units.len() + 1) as u32;
        }
        return ERROR_MORE_DATA;
    }
    // SAFETY: buffer is writable for capacity UTF-16 units.
    unsafe {
        for (index, unit) in units.iter().enumerate() {
            *buffer.add(index) = *unit;
        }
        *buffer.add(units.len()) = 0;
        *length = units.len() as u32;
    }
    ERROR_SUCCESS
}

#[allow(clippy::too_many_arguments)]
unsafe extern "system" fn hook_reg_enum_key_ex(
    hkey: HKEY,
    index: u32,
    name: PWSTR,
    name_length: *mut u32,
    reserved: *const u32,
    class: PWSTR,
    class_length: *mut u32,
    last_write: *mut c_void,
) -> u32 {
    let token = match managed_token(hkey) {
        Ok(Some(token)) => token,
        Ok(None) => {
            let original: RegEnumKeyExWFn = original(TRAMP_ENUM_KEY);
            // SAFETY: pass-through to the original function.
            return unsafe {
                original(
                    hkey,
                    index,
                    name,
                    name_length,
                    reserved,
                    class,
                    class_length,
                    last_write,
                )
            };
        }
        Err(code) => return code,
    };
    match broker_request("reg_enum_key", json!({"token": token, "index": index})) {
        Ok(value) => {
            if value["done"].as_bool() == Some(true) {
                return ERROR_NO_MORE_ITEMS;
            }
            let entry = value["name"].as_str().unwrap_or("");
            // SAFETY: name/name_length are caller-supplied outputs.
            unsafe { write_name_output(entry, name, name_length) }
        }
        Err(code) => code,
    }
}

#[allow(clippy::too_many_arguments)]
unsafe extern "system" fn hook_reg_enum_value_w(
    hkey: HKEY,
    index: u32,
    value_name: PWSTR,
    name_length: *mut u32,
    reserved: *const u32,
    kind: *mut u32,
    data: *mut u8,
    data_size: *mut u32,
) -> u32 {
    let token = match managed_token(hkey) {
        Ok(Some(token)) => token,
        Ok(None) => {
            let original: RegEnumValueWFn = original(TRAMP_ENUM_VALUE);
            // SAFETY: pass-through to the original function.
            return unsafe {
                original(
                    hkey,
                    index,
                    value_name,
                    name_length,
                    reserved,
                    kind,
                    data,
                    data_size,
                )
            };
        }
        Err(code) => return code,
    };
    match broker_request("reg_enum_value", json!({"token": token, "index": index})) {
        Ok(value) => {
            if value["done"].as_bool() == Some(true) {
                return ERROR_NO_MORE_ITEMS;
            }
            let entry = value["name"].as_str().unwrap_or("");
            // SAFETY: value_name/name_length are caller-supplied outputs.
            let status = unsafe { write_name_output(entry, value_name, name_length) };
            if status != ERROR_SUCCESS {
                return status;
            }
            let value_kind = value["kind"].as_u64().unwrap_or(1) as u32;
            let bytes = value["data_hex"]
                .as_str()
                .and_then(hex_decode)
                .unwrap_or_default();
            // SAFETY: kind/data/data_size are caller-supplied optional outputs.
            unsafe {
                if !kind.is_null() {
                    *kind = value_kind;
                }
                if !data_size.is_null() {
                    let capacity = *data_size;
                    if data.is_null() || capacity < bytes.len() as u32 {
                        *data_size = bytes.len() as u32;
                        if data.is_null() {
                            return ERROR_SUCCESS;
                        }
                        return ERROR_MORE_DATA;
                    }
                    if !bytes.is_empty() {
                        std::ptr::copy_nonoverlapping(bytes.as_ptr(), data, bytes.len());
                    }
                    *data_size = bytes.len() as u32;
                }
            }
            ERROR_SUCCESS
        }
        Err(code) => code,
    }
}

unsafe extern "system" fn hook_reg_close_key(hkey: HKEY) -> u32 {
    if hkey == HKEY_CURRENT_USER {
        return ERROR_SUCCESS;
    }
    if is_synthetic(hkey) {
        let Some(token) = token_table()
            .lock()
            .ok()
            .and_then(|mut table| table.remove(&(hkey as usize)))
        else {
            return ERROR_INVALID_HANDLE;
        };
        match broker_request("reg_close", json!({"token": token})) {
            Ok(_) => ERROR_SUCCESS,
            Err(code) => code,
        }
    } else {
        let original: RegCloseKeyFn = original(TRAMP_CLOSE);
        // SAFETY: pass-through to the original function for non-managed handles.
        unsafe { original(hkey) }
    }
}

fn same_guid(left: &windows_sys::core::GUID, right: &windows_sys::core::GUID) -> bool {
    left.data1 == right.data1
        && left.data2 == right.data2
        && left.data3 == right.data3
        && left.data4 == right.data4
}

fn redirected_known_folder(rfid: *const windows_sys::core::GUID) -> Option<String> {
    if rfid.is_null() {
        return None;
    }
    // SAFETY: rfid is a valid pointer supplied by the caller.
    let id = unsafe { *rfid };
    let variable = if same_guid(&id, &FOLDERID_RoamingAppData) {
        "APPDATA"
    } else if same_guid(&id, &FOLDERID_LocalAppData) {
        "LOCALAPPDATA"
    } else if same_guid(&id, &FOLDERID_Profile) {
        "USERPROFILE"
    } else {
        return None;
    };
    std::env::var(variable)
        .ok()
        .filter(|value| !value.is_empty())
}

fn write_wide_path(path: &str, destination: *mut u16, capacity: usize) -> bool {
    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    if wide.len() > capacity || destination.is_null() {
        return false;
    }
    // SAFETY: caller-provided destination has room for wide.len() UTF-16 code units.
    unsafe {
        std::ptr::copy_nonoverlapping(wide.as_ptr(), destination, wide.len());
    }
    true
}

/// Redirects shell known-folder lookups to the sandbox environment paths. Many applications
/// (including eframe/dirs based apps) ignore APPDATA and call SHGetKnownFolderPath directly;
/// without this the AppContainer token is denied when it tries to write under the host profile.
unsafe extern "system" fn hook_get_known_folder_path(
    rfid: *const windows_sys::core::GUID,
    dwflags: u32,
    htoken: HANDLE,
    ppszpath: *mut PWSTR,
) -> i32 {
    if !ppszpath.is_null()
        && let Some(path) = redirected_known_folder(rfid)
    {
        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: caller frees the returned string with CoTaskMemFree; allocate with the matching allocator.
        let buffer = unsafe { CoTaskMemAlloc(wide.len() * std::mem::size_of::<u16>()) } as *mut u16;
        if buffer.is_null() {
            return E_OUTOFMEMORY;
        }
        // SAFETY: buffer has room for wide.len() code units.
        unsafe {
            std::ptr::copy_nonoverlapping(wide.as_ptr(), buffer, wide.len());
            *ppszpath = buffer;
        }
        return S_OK;
    }
    let original: ShGetKnownFolderPathFn = original(TRAMP_KNOWN_FOLDER);
    // SAFETY: forwarding identical arguments to the original function.
    unsafe { original(rfid, dwflags, htoken, ppszpath) }
}

#[allow(clippy::too_many_arguments)]
unsafe extern "system" fn hook_get_folder_path_w(
    hwnd: windows_sys::Win32::Foundation::HWND,
    csidl: i32,
    htoken: HANDLE,
    dwflags: u32,
    pszpath: PWSTR,
) -> i32 {
    let folder = match (csidl & 0xff) as u32 {
        CSIDL_APPDATA => std::env::var("APPDATA").ok(),
        CSIDL_LOCAL_APPDATA => std::env::var("LOCALAPPDATA").ok(),
        CSIDL_PROFILE => std::env::var("USERPROFILE").ok(),
        _ => None,
    };
    if let Some(path) = folder
        && !path.is_empty()
        && write_wide_path(&path, pszpath, 260)
    {
        return S_OK;
    }
    let original: ShGetFolderPathWFn = original(TRAMP_FOLDER_PATH);
    // SAFETY: forwarding identical arguments to the original function.
    unsafe { original(hwnd, csidl, htoken, dwflags, pszpath) }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredCredential {
    username: String,
    secret_hex: String,
    persist: u32,
}

fn credential_store_path() -> Option<std::path::PathBuf> {
    let base = std::env::var("LOCALAPPDATA")
        .or_else(|_| std::env::var("APPDATA"))
        .ok()?;
    if base.is_empty() {
        return None;
    }
    Some(
        std::path::PathBuf::from(base)
            .join("Husk")
            .join("credentials.json"),
    )
}

fn load_credential_store() -> HashMap<String, StoredCredential> {
    let Some(path) = credential_store_path() else {
        return HashMap::new();
    };
    std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn save_credential_store(store: &HashMap<String, StoredCredential>) -> bool {
    let Some(path) = credential_store_path() else {
        return false;
    };
    if let Some(parent) = path.parent()
        && std::fs::create_dir_all(parent).is_err()
    {
        return false;
    }
    let Ok(bytes) = serde_json::to_vec_pretty(store) else {
        return false;
    };
    std::fs::write(path, bytes).is_ok()
}

fn set_last_error(code: u32) {
    // SAFETY: SetLastError stores the thread's last Win32 error code.
    unsafe {
        windows_sys::Win32::Foundation::SetLastError(code);
    }
}

unsafe extern "system" fn hook_cred_write(credential: *const CREDENTIALW, _flags: u32) -> i32 {
    if credential.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: caller passes a valid credential pointer.
    let credential = unsafe { &*credential };
    let target = unsafe { pwstr_to_string(credential.TargetName) };
    if target.is_empty() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let username = unsafe { pwstr_to_string(credential.UserName) };
    let secret = if credential.CredentialBlob.is_null() || credential.CredentialBlobSize == 0 {
        Vec::new()
    } else {
        // SAFETY: blob pointer/size are supplied by the caller.
        unsafe {
            std::slice::from_raw_parts(
                credential.CredentialBlob,
                credential.CredentialBlobSize as usize,
            )
        }
        .to_vec()
    };
    let Ok(_guard) = CRED_STORE_LOCK.lock() else {
        set_last_error(ERROR_ACCESS_DENIED);
        return 0;
    };
    let mut store = load_credential_store();
    store.insert(
        target,
        StoredCredential {
            username,
            secret_hex: hex_encode(&secret),
            persist: credential.Persist,
        },
    );
    if !save_credential_store(&store) {
        set_last_error(ERROR_ACCESS_DENIED);
        return 0;
    }
    1
}

fn align_up(value: usize, alignment: usize) -> usize {
    (value + alignment - 1) & !(alignment - 1)
}

fn build_credential(target: &str, entry: &StoredCredential) -> Option<*mut CREDENTIALW> {
    let secret = hex_decode(&entry.secret_hex).unwrap_or_default();
    let target_wide = wide(target);
    let user_wide = wide(&entry.username);
    let header = std::mem::size_of::<CREDENTIALW>();
    let target_offset = align_up(header, 2);
    let user_offset = align_up(target_offset + target_wide.len() * 2, 2);
    let blob_offset = align_up(user_offset + user_wide.len() * 2, 1);
    let total = blob_offset + secret.len();
    let allocation = unsafe { CoTaskMemAlloc(total) } as *mut u8;
    if allocation.is_null() {
        return None;
    }
    // SAFETY: allocation is zeroed before fields are populated.
    unsafe {
        std::ptr::write_bytes(allocation, 0, total);
        let credential = allocation as *mut CREDENTIALW;
        std::ptr::write(credential, CREDENTIALW::default());
        (*credential).Type = CRED_TYPE_GENERIC;
        (*credential).Persist = entry.persist.max(1);
        let target_ptr = allocation.add(target_offset) as *mut u16;
        std::ptr::copy_nonoverlapping(target_wide.as_ptr(), target_ptr, target_wide.len());
        (*credential).TargetName = target_ptr;
        let user_ptr = allocation.add(user_offset) as *mut u16;
        std::ptr::copy_nonoverlapping(user_wide.as_ptr(), user_ptr, user_wide.len());
        (*credential).UserName = user_ptr;
        if !secret.is_empty() {
            let blob_ptr = allocation.add(blob_offset);
            std::ptr::copy_nonoverlapping(secret.as_ptr(), blob_ptr, secret.len());
            (*credential).CredentialBlob = blob_ptr;
            (*credential).CredentialBlobSize = secret.len() as u32;
        }
        if let Ok(mut buffers) = CRED_BUFFERS.lock() {
            buffers.insert(allocation as usize);
        }
        Some(credential)
    }
}

unsafe extern "system" fn hook_cred_read(
    target_name: PCWSTR,
    _cred_type: u32,
    _flags: u32,
    credential: *mut *mut CREDENTIALW,
) -> i32 {
    if credential.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: out pointer is valid.
    unsafe {
        *credential = std::ptr::null_mut();
    }
    let target = unsafe { pwstr_to_string(target_name) };
    let Ok(_guard) = CRED_STORE_LOCK.lock() else {
        set_last_error(ERROR_ACCESS_DENIED);
        return 0;
    };
    let store = load_credential_store();
    let Some(entry) = store.get(&target) else {
        set_last_error(ERROR_NOT_FOUND);
        return 0;
    };
    let Some(built) = build_credential(&target, entry) else {
        set_last_error(ERROR_NOT_FOUND);
        return 0;
    };
    // SAFETY: built credential is valid until CredFree.
    unsafe {
        *credential = built;
    }
    1
}

unsafe extern "system" fn hook_cred_delete(
    target_name: PCWSTR,
    _cred_type: u32,
    _flags: u32,
) -> i32 {
    let target = unsafe { pwstr_to_string(target_name) };
    let Ok(_guard) = CRED_STORE_LOCK.lock() else {
        set_last_error(ERROR_ACCESS_DENIED);
        return 0;
    };
    let mut store = load_credential_store();
    if store.remove(&target).is_none() {
        set_last_error(ERROR_NOT_FOUND);
        return 0;
    }
    if !save_credential_store(&store) {
        set_last_error(ERROR_ACCESS_DENIED);
        return 0;
    }
    1
}

unsafe extern "system" fn hook_cred_free(buffer: *const c_void) {
    if buffer.is_null() {
        return;
    }
    let owned = CRED_BUFFERS
        .lock()
        .ok()
        .map(|mut buffers| buffers.remove(&(buffer as usize)))
        .unwrap_or(false);
    if owned {
        // SAFETY: buffer was allocated with CoTaskMemAlloc in build_credential.
        unsafe {
            CoTaskMemFree(buffer);
        }
    } else {
        let original: unsafe extern "system" fn(*const c_void) = original(TRAMP_CRED_FREE);
        // SAFETY: pass-through for buffers returned by the system API.
        unsafe { original(buffer) }
    }
}

static CRED_STORE_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

fn hook_target(module_name: &str, function_name: &str, fallback: *const ()) -> *const () {
    let module_wide = wide(module_name);
    // SAFETY: module_wide is a NUL-terminated UTF-16 module name.
    let module = unsafe { GetModuleHandleW(module_wide.as_ptr()) };
    if module.is_null() {
        return fallback;
    }
    let mut name = Vec::with_capacity(function_name.len() + 1);
    name.extend_from_slice(function_name.as_bytes());
    name.push(0);
    // SAFETY: module is loaded and name is NUL-terminated ASCII.
    let procedure = unsafe { GetProcAddress(module, name.as_ptr()) };
    match procedure {
        Some(function) => function as *const (),
        None => fallback,
    }
}

fn kernelbase_target(function_name: &str, fallback: *const ()) -> *const () {
    hook_target("kernelbase.dll", function_name, fallback)
}

fn install_hooks() -> bool {
    if HOOKS.get().is_some() {
        return true;
    }
    let entries: [(*const (), *const (), usize); 40] = [
        (
            RegOpenKeyExW as *const (),
            hook_reg_open_key_ex as *const (),
            TRAMP_OPEN,
        ),
        (
            RegCreateKeyExW as *const (),
            hook_reg_create_key_ex as *const (),
            TRAMP_CREATE,
        ),
        (
            RegQueryValueExW as *const (),
            hook_reg_query_value_ex as *const (),
            TRAMP_QUERY,
        ),
        (
            RegSetValueExW as *const (),
            hook_reg_set_value_ex as *const (),
            TRAMP_SET,
        ),
        (
            RegDeleteKeyExW as *const (),
            hook_reg_delete_key_ex as *const (),
            TRAMP_DELETE_KEY,
        ),
        (
            RegDeleteValueW as *const (),
            hook_reg_delete_value_w as *const (),
            TRAMP_DELETE_VALUE,
        ),
        (
            RegEnumKeyExW as *const (),
            hook_reg_enum_key_ex as *const (),
            TRAMP_ENUM_KEY,
        ),
        (
            RegEnumValueW as *const (),
            hook_reg_enum_value_w as *const (),
            TRAMP_ENUM_VALUE,
        ),
        (
            RegCloseKey as *const (),
            hook_reg_close_key as *const (),
            TRAMP_CLOSE,
        ),
        (
            SHGetKnownFolderPath as *const (),
            hook_get_known_folder_path as *const (),
            TRAMP_KNOWN_FOLDER,
        ),
        (
            SHGetFolderPathW as *const (),
            hook_get_folder_path_w as *const (),
            TRAMP_FOLDER_PATH,
        ),
        (
            CredWriteW as *const (),
            hook_cred_write as *const (),
            TRAMP_CRED_WRITE,
        ),
        (
            CredReadW as *const (),
            hook_cred_read as *const (),
            TRAMP_CRED_READ,
        ),
        (
            CredDeleteW as *const (),
            hook_cred_delete as *const (),
            TRAMP_CRED_DELETE,
        ),
        (
            CredFree as *const (),
            hook_cred_free as *const (),
            TRAMP_CRED_FREE,
        ),
        (
            kernelbase_target("LoadLibraryExW", LoadLibraryExW as *const ()),
            hook_load_library_ex as *const (),
            TRAMP_LOAD_EX,
        ),
        (
            kernelbase_target("LoadLibraryW", LoadLibraryW as *const ()),
            hook_load_library as *const (),
            TRAMP_LOAD,
        ),
        (
            kernelbase_target("CreateFileW", CreateFileW as *const ()),
            hook_create_file_w as *const (),
            TRAMP_CREATE_FILE,
        ),
        (
            kernelbase_target("GetFileAttributesW", GetFileAttributesW as *const ()),
            hook_get_file_attributes_w as *const (),
            TRAMP_FILE_ATTRIBUTES,
        ),
        (
            kernelbase_target("GetFileAttributesExW", GetFileAttributesExW as *const ()),
            hook_get_file_attributes_ex_w as *const (),
            TRAMP_FILE_ATTRIBUTES_EX,
        ),
        (
            GetTokenInformation as *const (),
            hook_get_token_information as *const (),
            TRAMP_TOKEN_INFO,
        ),
        (
            kernelbase_target("CreateProcessW", CreateProcessW as *const ()),
            hook_create_process_w as *const (),
            TRAMP_CREATE_PROCESS,
        ),
        (
            CreateProcessAsUserW as *const (),
            hook_create_process_as_user_w as *const (),
            TRAMP_CREATE_PROCESS_AS_USER,
        ),
        (
            kernelbase_target("CreateDirectoryW", CreateDirectoryW as *const ()),
            hook_create_directory_w as *const (),
            TRAMP_CREATE_DIRECTORY,
        ),
        (
            kernelbase_target("RemoveDirectoryW", RemoveDirectoryW as *const ()),
            hook_remove_directory_w as *const (),
            TRAMP_REMOVE_DIRECTORY,
        ),
        (
            kernelbase_target("DeleteFileW", DeleteFileW as *const ()),
            hook_delete_file_w as *const (),
            TRAMP_DELETE_FILE,
        ),
        (
            kernelbase_target("MoveFileW", MoveFileW as *const ()),
            hook_move_file_w as *const (),
            TRAMP_MOVE_FILE,
        ),
        (
            kernelbase_target("MoveFileExW", MoveFileExW as *const ()),
            hook_move_file_ex_w as *const (),
            TRAMP_MOVE_FILE_EX,
        ),
        (
            kernelbase_target("CopyFileW", CopyFileW as *const ()),
            hook_copy_file_w as *const (),
            TRAMP_COPY_FILE,
        ),
        (
            kernelbase_target("CopyFileExW", CopyFileExW as *const ()),
            hook_copy_file_ex_w as *const (),
            TRAMP_COPY_FILE_EX,
        ),
        (
            kernelbase_target("SetFileAttributesW", SetFileAttributesW as *const ()),
            hook_set_file_attributes_w as *const (),
            TRAMP_SET_FILE_ATTRIBUTES,
        ),
        (
            kernelbase_target("FindFirstFileW", FindFirstFileW as *const ()),
            hook_find_first_file_w as *const (),
            TRAMP_FIND_FIRST_FILE,
        ),
        (
            kernelbase_target("FindFirstFileExW", FindFirstFileExW as *const ()),
            hook_find_first_file_ex_w as *const (),
            TRAMP_FIND_FIRST_FILE_EX,
        ),
        (
            kernelbase_target("FindNextFileW", FindNextFileW as *const ()),
            hook_find_next_file_w as *const (),
            TRAMP_FIND_NEXT_FILE,
        ),
        (
            kernelbase_target("FindClose", FindClose as *const ()),
            hook_find_close as *const (),
            TRAMP_FIND_CLOSE,
        ),
        (
            kernelbase_target("GetCurrentDirectoryW", GetCurrentDirectoryW as *const ()),
            hook_get_current_directory_w as *const (),
            TRAMP_GET_CURRENT_DIRECTORY,
        ),
        (
            kernelbase_target("SetCurrentDirectoryW", SetCurrentDirectoryW as *const ()),
            hook_set_current_directory_w as *const (),
            TRAMP_SET_CURRENT_DIRECTORY,
        ),
        (
            kernelbase_target("GetModuleFileNameW", GetModuleFileNameW as *const ()),
            hook_get_module_file_name_w as *const (),
            TRAMP_GET_MODULE_FILE_NAME,
        ),
        (
            kernelbase_target(
                "GetFinalPathNameByHandleW",
                GetFinalPathNameByHandleW as *const (),
            ),
            hook_get_final_path_name_by_handle_w as *const (),
            TRAMP_GET_FINAL_PATH_NAME,
        ),
        (
            hook_target(
                "shell32.dll",
                "ShellExecuteExW",
                ShellExecuteExW as *const (),
            ),
            hook_shell_execute_ex_w as *const (),
            TRAMP_SHELL_EXECUTE_EX,
        ),
    ];
    let mut detours = Vec::with_capacity(entries.len());
    for (target, hook, index) in entries {
        // SAFETY: target and hook have matching Win32 signatures.
        let detour = match unsafe { RawDetour::new(target, hook) } {
            Ok(detour) => detour,
            Err(_) => return false,
        };
        TRAMPOLINES[index].store(detour.trampoline() as *mut c_void, Ordering::SeqCst);
        detours.push(detour);
    }
    for detour in &detours {
        // SAFETY: the process is single-threaded during shim initialization.
        if unsafe { detour.enable() }.is_err() {
            return false;
        }
    }
    let _ = HOOKS.set(Mutex::new(detours));
    true
}

/// Injection entry point; returns 1 when every hook installed, 0 otherwise.
#[unsafe(no_mangle)]
pub extern "system" fn HuskRegistryInit() -> i32 {
    i32::from(install_hooks())
}

#[unsafe(no_mangle)]
pub extern "system" fn DllMain(_module: *mut c_void, reason: u32, _reserved: *mut c_void) -> i32 {
    if reason == 1 {
        // Loader attach fails closed when hooks cannot be installed.
        return i32::from(install_hooks());
    }
    1
}

// shortcut: VFS remapping covers common Win32 file, enumeration, directory, module, current
// directory, and child-process entry points; direct NT syscalls and unhooked APIs bypass it, so
// AppContainer remains the write boundary. Permitted executable roots read through to the host
// overlay-first with copy-up on write; host-side deletes under a permitted root are not tombstoned.
// Upgrade to a minifilter or ntdll hooks if an app's filesystem path cannot be expressed through
// the Win32 APIs above.
// shortcut: only common Win32 registry, known-folder, Credential Manager, file metadata/open, and
// LoadLibrary calls are shimmed; children are injected for CreateProcessW/CreateProcessAsUserW/
// ShellExecuteExW; a 32-bit shim cannot create a thread in a 64-bit child, and direct
// ntdll/NtCreateProcess children fail closed. Upgrade to ntdll hooks if a registered app needs
// another launch or API path.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appcontainer_token_query_is_reported_false() {
        let mut value = 1u32;
        let mut returned = 0u32;
        // SAFETY: buffer is a valid writable DWORD for the call.
        let ok = unsafe {
            hook_get_token_information(
                std::ptr::null_mut(),
                TokenIsAppContainer,
                &mut value as *mut u32 as *mut c_void,
                std::mem::size_of::<u32>() as u32,
                &mut returned,
            )
        };
        assert_ne!(ok, 0);
        assert_eq!(value, 0);
        assert_eq!(returned, std::mem::size_of::<u32>() as u32);
        // SAFETY: null buffer with zero length must only report the required size.
        let ok = unsafe {
            hook_get_token_information(
                std::ptr::null_mut(),
                TokenIsAppContainer,
                std::ptr::null_mut(),
                0,
                &mut returned,
            )
        };
        assert_eq!(ok, 0);
        assert_eq!(returned, std::mem::size_of::<u32>() as u32);
    }

    #[test]
    fn service_performance_keys_match() {
        assert!(is_service_performance_key(
            r"SYSTEM\CurrentControlSet\Services\SQL Server\Performance"
        ));
        assert!(!is_service_performance_key(
            r"SYSTEM\CurrentControlSet\Services\SQL Server"
        ));
    }

    #[test]
    fn synthetic_global_perf_data_is_a_zero_object_block() {
        let data = synthetic_global_perf_data();
        assert_eq!(&data[0..8], b"P\0E\0R\0F\0");
        assert_eq!(u32::from_le_bytes(data[8..12].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(data[20..24].try_into().unwrap()), 120);
        assert_eq!(u32::from_le_bytes(data[24..28].try_into().unwrap()), 120);
        assert_eq!(u32::from_le_bytes(data[28..32].try_into().unwrap()), 0);
    }

    #[test]
    fn vfs_map_translates_virtual_root_and_rejects_siblings() {
        let map = VfsMap::new(r"D:\Rizki", r"C:\vfs\app").unwrap();
        assert_eq!(
            map.map_path(r"D:\Rizki\saldo_monitor.exe"),
            Some(r"C:\vfs\app\saldo_monitor.exe".to_string())
        );
        assert_eq!(
            map.map_path(r"D:\Rizki\config\app.ini"),
            Some(r"C:\vfs\app\config\app.ini".to_string())
        );
        assert_eq!(
            map.map_path(r"\\?\D:\Rizki\config\app.ini"),
            Some(r"C:\vfs\app\config\app.ini".to_string())
        );
        assert_eq!(map.map_path(r"D:\Rizki"), Some(r"C:\vfs\app".to_string()));
        assert_eq!(map.map_path(r"D:\RizkiSibling\x.txt"), None);
        assert_eq!(map.map_path(r"D:\Other\x.txt"), None);
        assert_eq!(map.map_path(r"relative.txt"), None);
        assert_eq!(
            map.unmap_path(r"C:\vfs\app\saldo_monitor.exe"),
            Some(r"D:\Rizki\saldo_monitor.exe".to_string())
        );
        assert_eq!(map.unmap_path(r"C:\vfs\other\x.txt"), None);
    }

    #[test]
    fn vfs_map_normalizes_dots_and_separators() {
        let map = VfsMap::new(r"E:/Rizki/", r"C:\vfs\app").unwrap();
        assert_eq!(
            map.map_path(r"E:\Rizki\sub\..\config.ini"),
            Some(r"C:\vfs\app\config.ini".to_string())
        );
        assert_eq!(
            map.map_path(r"e:/rizki/config.ini"),
            Some(r"C:\vfs\app\config.ini".to_string())
        );
    }

    #[test]
    fn runtime_redirect_map_resolves_exact_and_unique_basenames() {
        let redirects = parse_runtime_redirects(
            "C:\\Windows\\Framework64\\mscorwks.dll|C:\\sandbox\\mscorwks.dll\nC:\\Windows\\System32\\dpnet.dll|C:\\sandbox\\dpnet.dll\n",
        );
        assert_eq!(
            redirects.resolve("C:/WINDOWS/framework64/MSCORWKS.DLL"),
            Some(r"C:\sandbox\mscorwks.dll".to_string())
        );
        assert_eq!(
            redirects.resolve("dpnet"),
            Some(r"C:\sandbox\dpnet.dll".to_string())
        );
        assert_eq!(redirects.resolve("C:\\other\\kernel32.dll"), None);
    }

    #[test]
    fn runtime_redirect_map_ignores_ambiguous_basenames() {
        let redirects = parse_runtime_redirects(
            "C:\\a\\mscorwks.dll|C:\\sandbox\\a.dll\nC:\\b\\mscorwks.dll|C:\\sandbox\\b.dll\n",
        );
        assert_eq!(
            redirects.resolve("C:\\a\\mscorwks.dll"),
            Some(r"C:\sandbox\a.dll".to_string())
        );
        assert_eq!(redirects.resolve("C:\\c\\mscorwks.dll"), None);
    }

    #[test]
    fn credential_buffer_roundtrips_target_user_and_secret() {
        let entry = StoredCredential {
            username: "alice".into(),
            secret_hex: hex_encode(b"s3cr3t"),
            persist: 2,
        };
        let pointer = build_credential("com.test/target", &entry).unwrap();
        // SAFETY: pointer was constructed by build_credential in this test.
        unsafe {
            let credential = &*pointer;
            assert_eq!(pwstr_to_string(credential.TargetName), "com.test/target");
            assert_eq!(pwstr_to_string(credential.UserName), "alice");
            assert_eq!(credential.CredentialBlobSize, 6);
            let blob = std::slice::from_raw_parts(credential.CredentialBlob, 6);
            assert_eq!(blob, b"s3cr3t");
            hook_cred_free(pointer as *const c_void);
        }
    }

    #[test]
    fn synthetic_handle_tags_use_the_top_16_bits() {
        assert_eq!(SYNTHETIC_BASE >> SYNTHETIC_TAG_SHIFT, 0x4855);
        assert_eq!(FIND_SYNTHETIC_TAG >> SYNTHETIC_TAG_SHIFT, 0x4857);
        assert_eq!(SYNTHETIC_ID_MASK, usize::MAX >> 16);
        assert_eq!(FIND_SYNTHETIC_MASK, !(usize::MAX >> 16));
    }

    #[test]
    fn child_shim_file_name_matches_child_architecture() {
        assert_eq!(child_shim_file_name(true), "husk_registry_x86.dll");
        assert_eq!(child_shim_file_name(false), "husk_registry.dll");
    }

    #[test]
    fn child_shim_path_replaces_the_file_name_beside_the_current_shim() {
        let module: Vec<u16> = "C:\\Husk\\husk_registry.dll\0".encode_utf16().collect();
        let sibling = child_shim_path(&module, true).unwrap();
        let text = String::from_utf16(&sibling[..sibling.len() - 1]).unwrap();
        assert_eq!(text, "C:\\Husk\\husk_registry_x86.dll");
    }

    // Cross-bitness injection is verified by a manual 32-bit launch hand-check; never add a test
    // that spawns and injects a process, because Windows Defender flags that pattern.
    #[test]
    fn synthetic_handles_are_never_real_and_tokens_round_trip() {
        let handle = map_token(7);
        assert!(is_synthetic(handle));
        assert_ne!(handle, HKEY_CURRENT_USER);
        assert_eq!(managed_token(HKEY_CURRENT_USER), Ok(Some(0)));
        assert_eq!(managed_token(handle), Ok(Some(7)));
        assert_eq!(
            managed_token(SYNTHETIC_BASE as HKEY),
            Err(ERROR_INVALID_HANDLE)
        );
        let unknown_real = 0x1234 as HKEY;
        assert_eq!(managed_token(unknown_real), Ok(None));
    }

    #[test]
    fn hex_codec_round_trips() {
        assert_eq!(hex_encode(&[0x0a, 0xff, 0x00]), "0aff00");
        assert_eq!(hex_decode("0aff00"), Some(vec![0x0a, 0xff, 0x00]));
        assert_eq!(hex_decode("0"), None);
        assert_eq!(hex_decode("zz"), None);
    }
}
