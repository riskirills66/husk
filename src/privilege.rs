use std::fmt;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, SetLastError};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::core::PCWSTR;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PrivilegeError {
    pub status: u32,
}

impl fmt::Display for PrivilegeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "status {}", self.status)
    }
}

/// Enables a privilege on the current process token and restores the prior state on drop.
pub(crate) struct EnabledPrivilege {
    token: HANDLE,
    previous: TOKEN_PRIVILEGES,
}

impl Drop for EnabledPrivilege {
    fn drop(&mut self) {
        // SAFETY: token is open and previous was returned by AdjustTokenPrivileges.
        unsafe {
            AdjustTokenPrivileges(
                self.token,
                0,
                &self.previous,
                std::mem::size_of::<TOKEN_PRIVILEGES>() as u32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            CloseHandle(self.token);
        }
    }
}

pub(crate) fn enable(name: PCWSTR) -> Result<EnabledPrivilege, PrivilegeError> {
    fn last_status() -> u32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
    }

    let mut token = std::ptr::null_mut();
    // SAFETY: current process pseudo-handle and token out pointer are valid.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    } == 0
    {
        return Err(PrivilegeError {
            status: last_status(),
        });
    }
    let mut luid = windows_sys::Win32::Foundation::LUID {
        LowPart: 0,
        HighPart: 0,
    };
    // SAFETY: luid is a writable pointer and name is a static UTF-16 string.
    if unsafe { LookupPrivilegeValueW(std::ptr::null(), name, &mut luid) } == 0 {
        let status = last_status();
        // SAFETY: token was opened above.
        unsafe { CloseHandle(token) };
        return Err(PrivilegeError { status });
    }
    let requested = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    let mut previous = TOKEN_PRIVILEGES::default();
    let mut previous_len = 0u32;
    // SAFETY: token is open and both state buffers are valid for one privilege.
    unsafe { SetLastError(0) };
    let ok = unsafe {
        AdjustTokenPrivileges(
            token,
            0,
            &requested,
            std::mem::size_of::<TOKEN_PRIVILEGES>() as u32,
            &mut previous,
            &mut previous_len,
        )
    };
    // SAFETY: GetLastError is only read after AdjustTokenPrivileges.
    let last_error = unsafe { GetLastError() };
    if ok == 0 || last_error != 0 {
        // SAFETY: token was opened above.
        unsafe { CloseHandle(token) };
        return Err(PrivilegeError {
            status: if last_error != 0 {
                last_error
            } else {
                last_status()
            },
        });
    }
    Ok(EnabledPrivilege { token, previous })
}
