use std::fs::{self, OpenOptions};
use std::io::{self, Cursor};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::Store;
use crate::ipc::ErrorCode;

pub const EXPLORER_RELEASE_VERSION: &str = "1.4.0";
pub const EXPLORER_EXE_NAME: &str = "Explorer++.exe";
const EXPLORER_HOST: &str = "github.com";
const EXPLORER_X64_URL_PATH: &str =
    "/derceg/explorerplusplus/releases/download/version-1.4.0/explorerpp_x64.zip";
const EXPLORER_X86_URL_PATH: &str =
    "/derceg/explorerplusplus/releases/download/version-1.4.0/explorerpp_x86.zip";
// SHA-256 of the official release archives. Update both the URL tag and these hashes together
// when upgrading Explorer++; never extract an archive before this check succeeds.
const EXPLORER_X64_SHA256: &str =
    "81ec54586dfef888b886d409afa22e31f22d4f6ba35d52d93074b4ee64b79b0c";
const EXPLORER_X86_SHA256: &str =
    "39e70f86895568138ab509d5965e104cbca56dda05ac1925fd7e65a57da7bc40";
const MAX_ARCHIVE_BYTES: usize = 16 * 1024 * 1024;
const MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_EXTRACTED_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplorerError {
    pub code: ErrorCode,
    pub message: String,
}

impl ExplorerError {
    fn internal(message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::Internal,
            message: message.into(),
        }
    }

    fn policy(message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::PolicyFailed,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExplorerAsset {
    arch: &'static str,
    sha256: &'static str,
    url_path: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplorerInstallation {
    pub executable: PathBuf,
    pub downloaded: bool,
}

fn asset_for_arch(arch: &str) -> Result<ExplorerAsset, ExplorerError> {
    match arch {
        "x86_64" => Ok(ExplorerAsset {
            arch: "x64",
            sha256: EXPLORER_X64_SHA256,
            url_path: EXPLORER_X64_URL_PATH,
        }),
        // Explorer++ 1.4.0 ships x86 and x64 only. x86 runs through Windows emulation on
        // ARM64; native x64 covers every normal 64-bit Windows install.
        "x86" | "arm64" | "aarch64" => Ok(ExplorerAsset {
            arch: "x86",
            sha256: EXPLORER_X86_SHA256,
            url_path: EXPLORER_X86_URL_PATH,
        }),
        other => Err(ExplorerError::policy(format!(
            "Explorer++ {EXPLORER_RELEASE_VERSION} has no build for architecture {other}"
        ))),
    }
}

fn selected_asset() -> Result<ExplorerAsset, ExplorerError> {
    asset_for_arch(std::env::consts::ARCH)
}

fn install_directory(store: &Store, asset: &ExplorerAsset) -> PathBuf {
    store
        .root()
        .join("third-party")
        .join("explorerplusplus")
        .join(EXPLORER_RELEASE_VERSION)
        .join(asset.arch)
}

/// Downloads the pinned official Explorer++ release zip over HTTPS and extracts it into
/// ProgramData on first use. No Explorer++ source or binaries are embedded in Husk.
pub fn ensure_explorer_installed(store: &Store) -> Result<ExplorerInstallation, ExplorerError> {
    let asset = selected_asset()?;
    let directory = install_directory(store, &asset);
    let executable = directory.join(EXPLORER_EXE_NAME);
    if executable.is_file() {
        return Ok(ExplorerInstallation {
            executable,
            downloaded: false,
        });
    }
    let parent = directory
        .parent()
        .ok_or_else(|| ExplorerError::internal("Explorer++ install directory has no parent"))?;
    fs::create_dir_all(parent).map_err(|error| {
        ExplorerError::internal(format!("cannot create Explorer++ cache: {error}"))
    })?;
    let archive = download_archive(&asset)?;
    let actual = sha256_hex(&archive)?;
    if !actual.eq_ignore_ascii_case(asset.sha256) {
        return Err(ExplorerError::policy(format!(
            "Explorer++ download checksum mismatch: expected {}, got {actual}",
            asset.sha256
        )));
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let staging = parent.join(format!(
        ".extract-{}-{}-{nanos}",
        asset.arch,
        std::process::id()
    ));
    if staging.exists() {
        let _ = fs::remove_dir_all(&staging);
    }
    let extract_result = (|| -> Result<(), ExplorerError> {
        fs::create_dir_all(&staging).map_err(|error| {
            ExplorerError::internal(format!(
                "cannot create Explorer++ staging directory: {error}"
            ))
        })?;
        extract_archive(&archive, &staging)?;
        let staged_exe = staging.join(EXPLORER_EXE_NAME);
        if !staged_exe.is_file() {
            return Err(ExplorerError::policy(
                "Explorer++ archive does not contain Explorer++.exe",
            ));
        }
        Ok(())
    })();
    if let Err(error) = extract_result {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    if directory.exists() {
        fs::remove_dir_all(&directory).map_err(|error| {
            let _ = fs::remove_dir_all(&staging);
            ExplorerError::internal(format!("cannot replace Explorer++ cache: {error}"))
        })?;
    }
    if let Err(error) = fs::rename(&staging, &directory) {
        let _ = fs::remove_dir_all(&staging);
        return Err(ExplorerError::internal(format!(
            "cannot install Explorer++ cache: {error}"
        )));
    }
    Ok(ExplorerInstallation {
        executable,
        downloaded: true,
    })
}

fn download_archive(asset: &ExplorerAsset) -> Result<Vec<u8>, ExplorerError> {
    use windows_sys::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen,
        WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
        WinHttpSendRequest,
    };
    use windows_sys::core::PCWSTR;

    struct Handle(*mut core::ffi::c_void);
    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: handle was returned by a WinHTTP create/open call.
                unsafe {
                    WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    let agent = crate::wide("Husk/1.0");
    // SAFETY: agent is a NUL-terminated UTF-16 string; optional proxy pointers are null.
    let session = unsafe {
        WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    };
    if session.is_null() {
        return Err(ExplorerError::internal(format!(
            "cannot initialize WinHTTP: {}",
            io::Error::last_os_error()
        )));
    }
    let session = Handle(session);
    let host = crate::wide(EXPLORER_HOST);
    // SAFETY: host is a NUL-terminated UTF-16 string and session is open.
    let connection = unsafe { WinHttpConnect(session.0, host.as_ptr(), 443, 0) };
    if connection.is_null() {
        return Err(ExplorerError::internal(format!(
            "cannot connect to {EXPLORER_HOST}: {}",
            io::Error::last_os_error()
        )));
    }
    let connection = Handle(connection);
    let method = crate::wide("GET");
    let url_path = crate::wide(asset.url_path);
    let version = crate::wide("HTTP/1.1");
    // SAFETY: all strings are live NUL-terminated UTF-16; null accept-types requests defaults.
    let request: *mut core::ffi::c_void = unsafe {
        WinHttpOpenRequest(
            connection.0,
            method.as_ptr(),
            url_path.as_ptr(),
            version.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        )
    };
    if request.is_null() {
        return Err(ExplorerError::internal(format!(
            "cannot create Explorer++ download request: {}",
            io::Error::last_os_error()
        )));
    }
    let request = Handle(request);
    // SAFETY: request is open and no optional request body is supplied.
    let sent =
        unsafe { WinHttpSendRequest(request.0, std::ptr::null(), 0, std::ptr::null(), 0, 0, 0) };
    if sent == 0 {
        return Err(ExplorerError::internal(format!(
            "cannot send Explorer++ download request: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: request is open and reserved pointer may be null.
    if unsafe { WinHttpReceiveResponse(request.0, std::ptr::null_mut()) } == 0 {
        return Err(ExplorerError::internal(format!(
            "cannot receive Explorer++ download response: {}",
            io::Error::last_os_error()
        )));
    }
    let status_name: PCWSTR = std::ptr::null();
    let mut status: u32 = 0;
    let mut status_len = std::mem::size_of::<u32>() as u32;
    // SAFETY: status and status_len are valid for the query; status is a numeric header.
    let status_ok = unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            status_name,
            &mut status as *mut u32 as *mut core::ffi::c_void,
            &mut status_len,
            std::ptr::null_mut(),
        )
    };
    if status_ok == 0 || status != 200 {
        return Err(ExplorerError::policy(format!(
            "Explorer++ download failed with HTTP status {status}"
        )));
    }
    let mut output = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let mut read: u32 = 0;
        // SAFETY: chunk is writable and read receives the byte count.
        let ok = unsafe {
            WinHttpReadData(
                request.0,
                chunk.as_mut_ptr() as *mut core::ffi::c_void,
                chunk.len() as u32,
                &mut read,
            )
        };
        if ok == 0 {
            return Err(ExplorerError::internal(format!(
                "cannot read Explorer++ download: {}",
                io::Error::last_os_error()
            )));
        }
        if read == 0 {
            break;
        }
        let read = read as usize;
        if output.len().saturating_add(read) > MAX_ARCHIVE_BYTES {
            return Err(ExplorerError::policy(
                "Explorer++ download exceeds the maximum archive size",
            ));
        }
        output.extend_from_slice(&chunk[..read]);
    }
    Ok(output)
}

fn safe_archive_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.contains("..")
        && !name.contains(['/', '\\', ':', '\0'])
}

fn extract_archive(bytes: &[u8], destination: &Path) -> Result<(), ExplorerError> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|error| ExplorerError::internal(format!("invalid Explorer++ archive: {error}")))?;
    let mut total = 0u64;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|error| {
            ExplorerError::internal(format!("cannot read Explorer++ archive entry: {error}"))
        })?;
        let name = entry.name().to_string();
        if entry.is_dir() {
            continue;
        }
        if !safe_archive_file_name(&name) {
            return Err(ExplorerError::policy(format!(
                "Explorer++ archive contains an unsafe entry name: {name}"
            )));
        }
        if entry.size() > MAX_ENTRY_BYTES
            || total
                .checked_add(entry.size())
                .is_none_or(|next| next > MAX_EXTRACTED_BYTES)
        {
            return Err(ExplorerError::policy(
                "Explorer++ archive exceeds extraction limits",
            ));
        }
        let target = destination.join(&name);
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .map_err(|error| {
                ExplorerError::internal(format!("cannot create extracted file {name}: {error}"))
            })?;
        let copied = io::copy(&mut entry, &mut output)
            .map_err(|error| ExplorerError::internal(format!("cannot extract {name}: {error}")))?;
        if copied != entry.size() {
            return Err(ExplorerError::policy(format!(
                "Explorer++ archive entry has unexpected size: {name}"
            )));
        }
        total = total.saturating_add(copied);
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> Result<String, ExplorerError> {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE, BCRYPT_SHA256_ALGORITHM,
        BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash,
        BCryptHashData, BCryptOpenAlgorithmProvider,
    };
    let mut algorithm: BCRYPT_ALG_HANDLE = std::ptr::null_mut();
    // SAFETY: output handle pointer is valid; implementation null selects Windows provider.
    let status = unsafe {
        BCryptOpenAlgorithmProvider(&mut algorithm, BCRYPT_SHA256_ALGORITHM, std::ptr::null(), 0)
    };
    if status < 0 {
        return Err(ExplorerError::internal(format!(
            "cannot open SHA-256 provider: {status:#x}"
        )));
    }
    let mut hash: BCRYPT_HASH_HANDLE = std::ptr::null_mut();
    // SAFETY: algorithm is open; null hash object lets BCrypt allocate it.
    let status = unsafe {
        BCryptCreateHash(
            algorithm,
            &mut hash,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
            0,
            0,
        )
    };
    if status < 0 {
        // SAFETY: algorithm was opened above.
        unsafe {
            BCryptCloseAlgorithmProvider(algorithm, 0);
        }
        return Err(ExplorerError::internal(format!(
            "cannot create SHA-256 hash: {status:#x}"
        )));
    }
    let mut digest = [0u8; 32];
    let length = u32::try_from(bytes.len())
        .map_err(|_| ExplorerError::internal("archive is too large to hash"))?;
    // SAFETY: hash is open, bytes is valid for length bytes, digest is 32 bytes.
    let data_status = unsafe { BCryptHashData(hash, bytes.as_ptr(), length, 0) };
    let finish_status = if data_status >= 0 {
        // SAFETY: hash is open and digest is a 32-byte writable buffer.
        unsafe { BCryptFinishHash(hash, digest.as_mut_ptr(), digest.len() as u32, 0) }
    } else {
        data_status
    };
    // SAFETY: handles were opened/created above and are closed exactly once.
    unsafe {
        BCryptDestroyHash(hash);
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }
    if finish_status < 0 {
        return Err(ExplorerError::internal(format!(
            "SHA-256 hashing failed: {finish_status:#x}"
        )));
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(64);
    for byte in digest {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_known_vectors() {
        assert_eq!(
            sha256_hex(b"abc").unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"").unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn asset_selection_pins_official_x64_and_x86_archives() {
        let x64 = asset_for_arch("x86_64").unwrap();
        assert_eq!(x64.arch, "x64");
        assert_eq!(x64.sha256, EXPLORER_X64_SHA256);
        assert!(x64.url_path.ends_with("explorerpp_x64.zip"));
        let x86 = asset_for_arch("x86").unwrap();
        assert_eq!(x86.arch, "x86");
        assert_eq!(x86.sha256, EXPLORER_X86_SHA256);
        assert_eq!(asset_for_arch("aarch64").unwrap().arch, "x86");
        assert!(asset_for_arch("mips").is_err());
    }

    #[test]
    fn archive_entry_names_reject_separators_and_traversal() {
        assert!(safe_archive_file_name("Explorer++.exe"));
        assert!(safe_archive_file_name("Explorer++ Help.chm"));
        assert!(!safe_archive_file_name(".."));
        assert!(!safe_archive_file_name("../Explorer++.exe"));
        assert!(!safe_archive_file_name("sub/Explorer++.exe"));
        assert!(!safe_archive_file_name(r"sub\Explorer++.exe"));
        assert!(!safe_archive_file_name(r"C:\Explorer++.exe"));
        assert!(!safe_archive_file_name("bad\0name"));
    }
}
