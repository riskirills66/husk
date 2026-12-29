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
use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock};

use detour::RawDetour;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HMODULE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_GEN_FAILURE, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_HANDLE,
    ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, SetLastError,
};
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
use windows_sys::Win32::Security::Credentials::{
    CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW, CredWriteW,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileAttributesExW, GetFileAttributesW, OPEN_EXISTING, ReadFile, WriteFile,
};
use windows_sys::Win32::System::Com::{CoTaskMemAlloc, CoTaskMemFree};
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    GetModuleFileNameW, GetModuleHandleExW, GetModuleHandleW, GetProcAddress, LoadLibraryExW,
    LoadLibraryW,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAllocEx, VirtualFreeEx,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, RegCloseKey, RegCreateKeyExW, RegDeleteKeyExW, RegDeleteValueW,
    RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::UI::Shell::{
    CSIDL_APPDATA, CSIDL_LOCAL_APPDATA, CSIDL_PROFILE, FOLDERID_LocalAppData, FOLDERID_Profile,
    FOLDERID_RoamingAppData, SHGetFolderPathW, SHGetKnownFolderPath,
};
use windows_sys::core::{PCWSTR, PWSTR};

const SYNTHETIC_BASE: usize = 0x4855_0000_0000_0000;
const SYNTHETIC_TAG_SHIFT: usize = 48;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_BROKEN_PIPE: u32 = 109;
const ERROR_PIPE_BUSY: u32 = 231;

static TRAMPOLINES: [AtomicPtr<c_void>; 23] = [const { AtomicPtr::new(std::ptr::null_mut()) }; 23];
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
    for pair in bytes.chunks_exact(2) {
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
    let handle = SYNTHETIC_BASE | (id & 0x0000_FFFF_FFFF_FFFF);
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

fn install_hooks() -> bool {
    if HOOKS.get().is_some() {
        return true;
    }
    let entries: [(*const (), *const (), usize); 23] = [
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
            LoadLibraryExW as *const (),
            hook_load_library_ex as *const (),
            TRAMP_LOAD_EX,
        ),
        (
            LoadLibraryW as *const (),
            hook_load_library as *const (),
            TRAMP_LOAD,
        ),
        (
            CreateFileW as *const (),
            hook_create_file_w as *const (),
            TRAMP_CREATE_FILE,
        ),
        (
            GetFileAttributesW as *const (),
            hook_get_file_attributes_w as *const (),
            TRAMP_FILE_ATTRIBUTES,
        ),
        (
            GetFileAttributesExW as *const (),
            hook_get_file_attributes_ex_w as *const (),
            TRAMP_FILE_ATTRIBUTES_EX,
        ),
        (
            GetTokenInformation as *const (),
            hook_get_token_information as *const (),
            TRAMP_TOKEN_INFO,
        ),
        (
            CreateProcessW as *const (),
            hook_create_process_w as *const (),
            TRAMP_CREATE_PROCESS,
        ),
        (
            CreateProcessAsUserW as *const (),
            hook_create_process_as_user_w as *const (),
            TRAMP_CREATE_PROCESS_AS_USER,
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

// shortcut: only common Win32 registry, known-folder, Credential Manager, file metadata/open, and
// LoadLibrary calls are shimmed; children are injected for CreateProcessW/CreateProcessAsUserW,
// and cross-bitness or direct ntdll/NtCreateProcess children fail closed. Upgrade to ntdll hooks
// if a registered app needs another launch or API path.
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
