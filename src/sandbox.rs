use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::Store;
use crate::identity::{SandboxEnvironmentPaths, environment_overrides};
use crate::ipc::ErrorCode;
use crate::model::{IdentityMode, Profile};

pub const APPCONTAINER_PREFIX: &str = "HuskSandbox.";
pub const SYSTEM_SID: &str = "S-1-5-18";
pub const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
pub const LOW_INTEGRITY_SDDL: &str = "S:(ML;OICI;NW;;;LW)";
pub const SANDBOX_METADATA_FILE: &str = "sandbox.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxError {
    pub code: ErrorCode,
    pub message: String,
}

impl SandboxError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn vfs_denied(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::VfsDenied, message)
    }

    pub fn policy(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::PolicyFailed, message)
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Invalid, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, message)
    }
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for SandboxError {}

// ---------- Naming and paths ----------

pub fn normalize_profile_guid(profile: &Profile) -> String {
    profile
        .sandbox_guid
        .as_deref()
        .filter(|guid| !guid.trim().is_empty())
        .unwrap_or(&profile.id)
        .trim()
        .to_string()
}

/// Stable AppContainer profile name for a sandbox GUID.
pub fn appcontainer_profile_name(profile_guid: &str) -> String {
    let mut sanitized = String::new();
    for character in profile_guid.trim().to_ascii_lowercase().chars() {
        if character.is_ascii_alphanumeric() || character == '-' || character == '_' {
            sanitized.push(character);
        } else if !sanitized.ends_with('-') {
            sanitized.push('-');
        }
    }
    let sanitized = sanitized.trim_matches('-');
    let sanitized = if sanitized.is_empty() {
        "profile"
    } else {
        sanitized
    };
    let mut name = format!("{APPCONTAINER_PREFIX}{sanitized}");
    if name.len() > 64 {
        name.truncate(64);
        name = name.trim_end_matches('-').to_string();
    }
    name
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPaths {
    pub package_root: PathBuf,
    pub app_dir: PathBuf,
    pub home: PathBuf,
    pub appdata: PathBuf,
    pub local_appdata: PathBuf,
    pub temp: PathBuf,
    pub metadata_root: PathBuf,
    pub registry_dir: PathBuf,
    pub registry_hive: PathBuf,
}

pub fn sandbox_paths_from_package_root(package_root: &Path, metadata_root: &Path) -> SandboxPaths {
    SandboxPaths {
        package_root: package_root.to_path_buf(),
        app_dir: package_root.join("app"),
        home: package_root.join("home"),
        appdata: package_root.join("appdata").join("roaming"),
        local_appdata: package_root.join("appdata").join("local"),
        temp: package_root.join("temp"),
        metadata_root: metadata_root.to_path_buf(),
        registry_dir: metadata_root.join("registry"),
        registry_hive: metadata_root.join("registry").join("husk.hiv"),
    }
}

pub fn environment_paths_for_package_root(package_root: &Path) -> SandboxEnvironmentPaths {
    let paths = sandbox_paths_from_package_root(package_root, package_root);
    SandboxEnvironmentPaths {
        user_profile: paths.home.to_string_lossy().into_owned(),
        appdata: paths.appdata.to_string_lossy().into_owned(),
        local_appdata: paths.local_appdata.to_string_lossy().into_owned(),
        temp: paths.temp.to_string_lossy().into_owned(),
    }
}

pub fn sandbox_environment_overrides(package_root: &Path) -> Vec<(String, String)> {
    environment_overrides(&environment_paths_for_package_root(package_root))
}

// ---------- Path confinement (VFS) ----------

pub fn has_reparse_attribute(attributes: u32) -> bool {
    attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn is_reparse_path(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            has_reparse_attribute(metadata.file_attributes()) || metadata.file_type().is_symlink()
        }
        Err(_) => false,
    }
}

/// Validates a VFS relative path, rejecting parent traversal, absolute, drive, and UNC paths.
pub fn validate_vfs_relative_path(requested: &str) -> Result<Vec<String>, SandboxError> {
    let trimmed = requested.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(SandboxError::vfs_denied(
            "absolute and UNC paths are not allowed in sandbox storage",
        ));
    }
    if trimmed.contains(':') {
        return Err(SandboxError::vfs_denied(
            "drive-qualified paths are not allowed in sandbox storage",
        ));
    }
    let mut parts = Vec::new();
    for part in trimmed.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(SandboxError::vfs_denied(
                "parent directory traversal is not allowed",
            ));
        }
        if part.contains('\0') {
            return Err(SandboxError::vfs_denied("invalid sandbox path"));
        }
        parts.push(part.to_string());
    }
    Ok(parts)
}

/// Resolves a VFS relative path inside the sandbox root, rejecting escapes and reparse points.
pub fn confine_sandbox_path(root: &Path, requested: &str) -> Result<PathBuf, SandboxError> {
    if !root.is_absolute() {
        return Err(SandboxError::internal("sandbox root must be absolute"));
    }
    if is_reparse_path(root) {
        return Err(SandboxError::vfs_denied(
            "sandbox root must not be a reparse point",
        ));
    }
    let parts = validate_vfs_relative_path(requested)?;
    let mut current = root.to_path_buf();
    for part in &parts {
        current.push(part);
        if !current.starts_with(root) {
            return Err(SandboxError::vfs_denied(
                "path escapes the sandbox storage root",
            ));
        }
        if is_reparse_path(&current) {
            return Err(SandboxError::vfs_denied(
                "reparse points are not allowed in sandbox storage",
            ));
        }
    }
    Ok(current)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
}

pub fn vfs_list(root: &Path, requested: &str) -> Result<Vec<VfsEntry>, SandboxError> {
    let path = confine_sandbox_path(root, requested)?;
    if !path.exists() {
        return Err(SandboxError::not_found("sandbox path not found"));
    }
    if !path.is_dir() {
        return Err(SandboxError::vfs_denied("sandbox path is not a directory"));
    }
    let mut entries = Vec::new();
    let read_dir =
        fs::read_dir(&path).map_err(|error| SandboxError::internal(error.to_string()))?;
    for entry in read_dir {
        let entry = entry.map_err(|error| SandboxError::internal(error.to_string()))?;
        let entry_path = entry.path();
        if is_reparse_path(&entry_path) {
            // Reparse points are never surfaced as sandbox contents.
            continue;
        }
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        entries.push(VfsEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            is_dir: metadata.is_dir(),
            size: metadata.len(),
        });
    }
    entries.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(entries)
}

pub fn vfs_import(root: &Path, requested: &str, source: &Path) -> Result<(), SandboxError> {
    if !source.is_absolute() {
        return Err(SandboxError::invalid("source path must be absolute"));
    }
    let source_metadata = fs::metadata(source)
        .map_err(|error| SandboxError::invalid(format!("source file is not readable: {error}")))?;
    if !source_metadata.is_file() {
        return Err(SandboxError::invalid("source must be a regular file"));
    }
    let destination = confine_sandbox_path(root, requested)?;
    if destination == root || requested.trim().is_empty() {
        return Err(SandboxError::vfs_denied(
            "a destination file path is required",
        ));
    }
    if destination.is_dir() {
        return Err(SandboxError::vfs_denied("cannot import over a directory"));
    }
    if let Some(parent) = destination.parent() {
        let relative_parent = parent
            .strip_prefix(root)
            .map_err(|_| SandboxError::vfs_denied("path escapes the sandbox storage root"))?;
        let mut current = root.to_path_buf();
        for component in relative_parent.components() {
            current.push(component);
            if is_reparse_path(&current) {
                return Err(SandboxError::vfs_denied(
                    "reparse points are not allowed in sandbox storage",
                ));
            }
            if !current.exists() {
                fs::create_dir(&current)
                    .map_err(|error| SandboxError::internal(error.to_string()))?;
            }
        }
    }
    fs::copy(source, &destination).map_err(|error| SandboxError::internal(error.to_string()))?;
    Ok(())
}

pub fn vfs_delete(root: &Path, requested: &str) -> Result<(), SandboxError> {
    let parts = validate_vfs_relative_path(requested)?;
    if parts.is_empty() {
        return Err(SandboxError::vfs_denied(
            "the sandbox storage root cannot be deleted through the virtual filesystem",
        ));
    }
    let path = confine_sandbox_path(root, requested)?;
    if !path.exists() {
        return Err(SandboxError::not_found("sandbox path not found"));
    }
    if path.is_dir() {
        fs::remove_dir_all(&path).map_err(|error| SandboxError::internal(error.to_string()))?;
    } else {
        fs::remove_file(&path).map_err(|error| SandboxError::internal(error.to_string()))?;
    }
    Ok(())
}

/// Keeps worst-case JSON-escaped content comfortably below the IPC frame cap.
pub const VFS_EDIT_MAX_BYTES: usize = 128 * 1024;

fn vfs_text_file_path(root: &Path, requested: &str) -> Result<PathBuf, SandboxError> {
    let parts = validate_vfs_relative_path(requested)?;
    if parts.is_empty() {
        return Err(SandboxError::vfs_denied("a file path is required"));
    }
    let path = confine_sandbox_path(root, requested)?;
    if path.is_dir() {
        return Err(SandboxError::vfs_denied(
            "directories cannot be opened as text files",
        ));
    }
    Ok(path)
}

pub fn vfs_read_text(root: &Path, requested: &str) -> Result<String, SandboxError> {
    let path = vfs_text_file_path(root, requested)?;
    let metadata = match fs::metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(SandboxError::not_found("sandbox path not found"));
        }
        Err(error) => return Err(SandboxError::internal(error.to_string())),
    };
    if metadata.is_dir() {
        return Err(SandboxError::vfs_denied(
            "directories cannot be opened as text files",
        ));
    }
    if !metadata.is_file() {
        return Err(SandboxError::vfs_denied(
            "sandbox path is not a regular file",
        ));
    }
    if metadata.len() > VFS_EDIT_MAX_BYTES as u64 {
        return Err(SandboxError::vfs_denied(
            "file exceeds the maximum editable size",
        ));
    }
    let file = fs::File::open(&path).map_err(|error| SandboxError::internal(error.to_string()))?;
    let mut bytes = Vec::new();
    file.take(VFS_EDIT_MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| SandboxError::internal(error.to_string()))?;
    if bytes.len() > VFS_EDIT_MAX_BYTES {
        return Err(SandboxError::vfs_denied(
            "file exceeds the maximum editable size",
        ));
    }
    if bytes.contains(&0) {
        return Err(SandboxError::vfs_denied(
            "file contains NUL bytes and cannot be edited",
        ));
    }
    String::from_utf8(bytes).map_err(|_| SandboxError::vfs_denied("file is not valid UTF-8 text"))
}

pub fn vfs_write_text(root: &Path, requested: &str, content: &str) -> Result<(), SandboxError> {
    if content.len() > VFS_EDIT_MAX_BYTES {
        return Err(SandboxError::vfs_denied(
            "content exceeds the maximum editable size",
        ));
    }
    if content.contains('\0') {
        return Err(SandboxError::vfs_denied("content contains NUL bytes"));
    }
    let path = vfs_text_file_path(root, requested)?;
    if path.exists() && !path.is_file() {
        return Err(SandboxError::vfs_denied("only regular files can be saved"));
    }
    let parent = path
        .parent()
        .ok_or_else(|| SandboxError::vfs_denied("a file path is required"))?;
    if !parent.is_dir() {
        return Err(SandboxError::not_found("parent directory not found"));
    }
    static NEXT_TEMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let temp = parent.join(format!(
        ".husk-tmp-{}-{}",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let write_result = (|| -> io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp);
        return Err(SandboxError::internal(error.to_string()));
    }
    if let Err(error) = fs::rename(&temp, &path) {
        let _ = fs::remove_file(&temp);
        return Err(SandboxError::internal(error.to_string()));
    }
    Ok(())
}

// ---------- Restricted roots and permitted read grants ----------

pub fn default_restricted_roots(user_profile: &str, other_users_root: &str) -> Vec<String> {
    let user = user_profile.trim_end_matches(['\\', '/']).to_string();
    let mut roots = vec![
        format!("{user}\\AppData"),
        format!("{user}\\Documents"),
        format!("{user}\\Desktop"),
        format!("{user}\\Downloads"),
        other_users_root.trim_end_matches(['\\', '/']).to_string(),
        r"C:\Windows\System32\config".to_string(),
        r"C:\ProgramData\Microsoft\Credentials".to_string(),
        r"C:\ProgramData\Microsoft\Vault".to_string(),
    ];
    roots.retain(|root| !root.is_empty());
    roots
}

fn normalize_compare_path(path: &str) -> String {
    let mut normalized = path.trim().replace('/', "\\").to_ascii_lowercase();
    while normalized.len() > 3 && normalized.ends_with('\\') {
        normalized.pop();
    }
    normalized
}

/// True when a proposed read grant equals, contains, or sits inside a restricted root.
pub fn grant_covers_restricted(path: &str, restricted_roots: &[String]) -> bool {
    let candidate = normalize_compare_path(path);
    if candidate.is_empty() {
        return false;
    }
    restricted_roots.iter().any(|root| {
        let root = normalize_compare_path(root);
        if root.is_empty() {
            return false;
        }
        candidate == root
            || root.starts_with(&format!("{candidate}\\"))
            || candidate.starts_with(&format!("{root}\\"))
            || candidate == "c:\\"
    })
}

fn canonical_path_string(path: &Path) -> String {
    match fs::canonicalize(path) {
        Ok(canonical) => {
            let text = canonical.to_string_lossy().into_owned();
            text.strip_prefix(r"\\?\")
                .map(str::to_string)
                .unwrap_or(text)
        }
        Err(_) => path.to_string_lossy().into_owned(),
    }
}

fn path_has_reparse_component(path: &Path) -> bool {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        if is_reparse_path(&current) {
            return true;
        }
    }
    false
}

fn has_trailing_dot_or_space_component(path: &str) -> bool {
    path.split(['\\', '/']).any(|segment| {
        !segment.is_empty()
            && (segment.ends_with('.') || segment.ends_with(' '))
            && segment != "."
            && segment != ".."
    })
}

pub fn validate_permitted_path(
    path: &str,
    restricted_roots: &[String],
) -> Result<(), SandboxError> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(SandboxError::invalid("permitted path is empty"));
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err(SandboxError::policy(
            "permitted paths must not be UNC paths",
        ));
    }
    if !Path::new(trimmed).is_absolute() {
        return Err(SandboxError::invalid(
            "permitted paths must be absolute paths",
        ));
    }
    if trimmed.split(['/', '\\']).any(|part| part == "..") {
        return Err(SandboxError::policy(
            "permitted paths must not contain parent traversal",
        ));
    }
    if has_trailing_dot_or_space_component(trimmed) {
        return Err(SandboxError::policy(
            "permitted paths must not contain trailing dots or spaces",
        ));
    }
    if grant_covers_restricted(trimmed, restricted_roots) {
        return Err(SandboxError::policy(
            "permitted path is restricted or covers a restricted root",
        ));
    }
    let path_ref = Path::new(trimmed);
    if path_has_reparse_component(path_ref) {
        return Err(SandboxError::policy(
            "permitted path must not contain reparse points, junctions, or symlinks",
        ));
    }
    let metadata = fs::symlink_metadata(path_ref).map_err(|error| {
        SandboxError::invalid(format!(
            "permitted path does not exist or is inaccessible: {error}"
        ))
    })?;
    if !metadata.is_dir() && !metadata.is_file() {
        return Err(SandboxError::invalid(
            "permitted path must be a regular file or directory",
        ));
    }
    let canonical = canonical_path_string(path_ref);
    let mut expanded_roots: Vec<String> = restricted_roots.to_vec();
    for root in restricted_roots {
        expanded_roots.push(canonical_path_string(Path::new(root)));
    }
    if grant_covers_restricted(&canonical, &expanded_roots) {
        return Err(SandboxError::policy(
            "permitted path resolves to a restricted location",
        ));
    }
    Ok(())
}

/// Validates an approved application's directory. Normal installed locations are checked like
/// any permitted directory; per-user installs under `<profile>\AppData\Local\Programs` are the
/// one approved read-only exception inside AppData. Reparse points and non-directories still fail.
pub fn validate_executable_directory(
    path: &str,
    restricted_roots: &[String],
    user_profile: &str,
) -> Result<(), SandboxError> {
    if Path::new(path.trim()).parent().is_none() {
        return Err(SandboxError::policy(
            "executable directory must not be a drive root",
        ));
    }
    validate_permitted_path(path, &[])?;
    if validate_permitted_path(path, restricted_roots).is_ok() {
        return Ok(());
    }
    let profile = user_profile.trim_end_matches(['\\', '/']);
    if profile.is_empty() {
        return Err(SandboxError::policy(
            "executable directory is in a restricted location",
        ));
    }
    let programs = canonical_path_string(
        &Path::new(profile)
            .join("AppData")
            .join("Local")
            .join("Programs"),
    );
    let programs = normalize_compare_path(&programs);
    let candidate = normalize_compare_path(&canonical_path_string(Path::new(path.trim())));
    if candidate == programs || candidate.starts_with(&format!("{programs}\\")) {
        Ok(())
    } else {
        Err(SandboxError::policy(
            "executable directory is in a restricted location",
        ))
    }
}

/// Launch-time fail-closed check: no permitted read grant may cover a restricted root.
pub fn validate_no_restricted_grants(
    permitted_paths: &[String],
    restricted_roots: &[String],
) -> Result<(), SandboxError> {
    for path in permitted_paths {
        validate_permitted_path(path, restricted_roots)?;
    }
    Ok(())
}

// ---------- ACL plans ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclRights {
    FullControl,
    ReadExecute,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclInheritance {
    None,
    ContainerAndObject,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclEntry {
    pub principal: String,
    pub rights: AclRights,
    pub inheritance: AclInheritance,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclPlan {
    pub path: PathBuf,
    pub owner_sid: Option<String>,
    pub protected: bool,
    pub entries: Vec<AclEntry>,
    pub low_integrity: bool,
}

fn valid_sddl_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    !rest.is_empty()
        && sid.len() <= 184
        && rest
            .chars()
            .all(|character| character.is_ascii_digit() || character == '-')
}

fn sandbox_storage_acl_plan(
    path: &Path,
    package_sid: &str,
    identity_sid: &str,
    owner_sid: &str,
    inheritance: AclInheritance,
) -> AclPlan {
    let mut entries = vec![
        AclEntry {
            principal: SYSTEM_SID.to_string(),
            rights: AclRights::FullControl,
            inheritance,
        },
        AclEntry {
            principal: identity_sid.to_string(),
            rights: AclRights::FullControl,
            inheritance,
        },
        AclEntry {
            principal: package_sid.to_string(),
            rights: AclRights::FullControl,
            inheritance,
        },
    ];
    // The interactive owner may manage the sandbox's VFS directly (Explorer++ browser) while
    // still never receiving host ACL changes; the sandboxed process only runs as identity_sid.
    if !entries
        .iter()
        .any(|entry| entry.principal.eq_ignore_ascii_case(owner_sid))
    {
        entries.push(AclEntry {
            principal: owner_sid.to_string(),
            rights: AclRights::FullControl,
            inheritance,
        });
    }
    AclPlan {
        path: path.to_path_buf(),
        owner_sid: Some(SYSTEM_SID.to_string()),
        protected: true,
        entries,
        low_integrity: true,
    }
}

pub fn storage_acl_plan(
    paths: &SandboxPaths,
    package_sid: &str,
    identity_sid: &str,
    owner_sid: &str,
) -> Vec<AclPlan> {
    let directories = [
        &paths.package_root,
        &paths.app_dir,
        &paths.home,
        &paths.appdata,
        &paths.local_appdata,
        &paths.temp,
    ];
    directories
        .iter()
        .map(|directory| {
            sandbox_storage_acl_plan(
                directory,
                package_sid,
                identity_sid,
                owner_sid,
                AclInheritance::ContainerAndObject,
            )
        })
        .collect()
}

/// Applies the sandbox storage DACL and low-integrity label explicitly to a storage subtree
/// created after `prepare_sandbox`, so the AppContainer can always access it regardless of
/// inheritance quirks.
pub fn secure_storage_tree_acl(
    root: &Path,
    package_sid: &str,
    identity_sid: &str,
    owner_sid: &str,
) -> Result<(), SandboxError> {
    if !root.exists() {
        return Ok(());
    }
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        if is_reparse_path(&path) {
            continue;
        }
        let metadata = fs::symlink_metadata(&path).map_err(|error| {
            SandboxError::internal(format!(
                "cannot inspect sandbox storage {}: {error}",
                path.display()
            ))
        })?;
        let is_dir = metadata.is_dir();
        let inheritance = if is_dir {
            AclInheritance::ContainerAndObject
        } else {
            AclInheritance::None
        };
        apply_sddl_plan(&sandbox_storage_acl_plan(
            &path,
            package_sid,
            identity_sid,
            owner_sid,
            inheritance,
        ))?;
        if is_dir {
            let entries = fs::read_dir(&path).map_err(|error| {
                SandboxError::internal(format!(
                    "cannot inspect sandbox storage {}: {error}",
                    path.display()
                ))
            })?;
            for entry in entries.flatten() {
                pending.push(entry.path());
            }
        }
    }
    Ok(())
}

pub fn metadata_acl_plan(path: &Path) -> AclPlan {
    AclPlan {
        path: path.to_path_buf(),
        owner_sid: Some(SYSTEM_SID.to_string()),
        protected: true,
        entries: vec![
            AclEntry {
                principal: SYSTEM_SID.to_string(),
                rights: AclRights::FullControl,
                inheritance: AclInheritance::ContainerAndObject,
            },
            AclEntry {
                principal: ADMINISTRATORS_SID.to_string(),
                rights: AclRights::FullControl,
                inheritance: AclInheritance::ContainerAndObject,
            },
        ],
        low_integrity: false,
    }
}

pub fn permitted_read_acl_plan(path: &str, package_sid: &str) -> Result<AclPlan, SandboxError> {
    if !valid_sddl_sid(package_sid) {
        return Err(SandboxError::internal("package SID is invalid"));
    }
    Ok(AclPlan {
        path: PathBuf::from(path),
        owner_sid: None,
        protected: false,
        entries: vec![AclEntry {
            principal: package_sid.to_string(),
            rights: AclRights::ReadExecute,
            inheritance: AclInheritance::ContainerAndObject,
        }],
        low_integrity: false,
    })
}

pub fn acl_plan_to_sddl(plan: &AclPlan) -> Result<String, SandboxError> {
    let mut sddl = String::new();
    if let Some(owner) = &plan.owner_sid {
        if !valid_sddl_sid(owner) {
            return Err(SandboxError::internal("ACL owner SID is invalid"));
        }
        sddl.push_str(&format!("O:{owner}"));
    }
    sddl.push_str(if plan.protected { "D:P" } else { "D:" });
    for entry in &plan.entries {
        if !valid_sddl_sid(&entry.principal) {
            return Err(SandboxError::internal("ACL entry SID is invalid"));
        }
        let rights = match entry.rights {
            AclRights::FullControl => "FA",
            AclRights::ReadExecute => "GRGX",
        };
        let flags = match entry.inheritance {
            AclInheritance::None => "",
            AclInheritance::ContainerAndObject => "OICI",
        };
        sddl.push_str(&format!("(A;{flags};{rights};;;{})", entry.principal));
    }
    if plan.low_integrity {
        sddl.push_str(LOW_INTEGRITY_SDDL);
    }
    Ok(sddl)
}

fn apply_sddl_plan(plan: &AclPlan) -> Result<(), SandboxError> {
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
        SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
        GetSecurityDescriptorSacl, LABEL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_RESTORE_NAME,
        UNPROTECTED_DACL_SECURITY_INFORMATION,
    };
    let sddl = acl_plan_to_sddl(plan)?;
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: sddl is NUL-terminated UTF-16 and descriptor is an out pointer.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            crate::wide(&sddl).as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(SandboxError::internal(format!(
            "cannot build security descriptor: {}",
            io::Error::last_os_error()
        )));
    }
    let mut owner: PSID = std::ptr::null_mut();
    let mut owner_defaulted = 0;
    let mut dacl_present = 0;
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut dacl_defaulted = 0;
    let mut sacl_present = 0;
    let mut sacl: *mut ACL = std::ptr::null_mut();
    let mut sacl_defaulted = 0;
    let mut result = Ok(());
    let mut owner_privilege = None;
    if plan.owner_sid.is_some() {
        match crate::privilege::enable(SE_RESTORE_NAME) {
            Ok(privilege) => owner_privilege = Some(privilege),
            Err(error) => {
                result = Err(SandboxError::internal(format!(
                    "cannot enable SeRestorePrivilege for {}: {error}",
                    plan.path.display()
                )));
            }
        }
    }
    // SAFETY: descriptor is a valid security descriptor from ConvertStringSecurityDescriptor.
    unsafe {
        if plan.owner_sid.is_some()
            && GetSecurityDescriptorOwner(descriptor, &mut owner, &mut owner_defaulted) == 0
        {
            result = Err(SandboxError::internal("cannot read ACL owner"));
        }
        if result.is_ok()
            && GetSecurityDescriptorDacl(
                descriptor,
                &mut dacl_present,
                &mut dacl,
                &mut dacl_defaulted,
            ) == 0
        {
            result = Err(SandboxError::internal("cannot read ACL DACL"));
        }
        if result.is_ok()
            && plan.low_integrity
            && GetSecurityDescriptorSacl(
                descriptor,
                &mut sacl_present,
                &mut sacl,
                &mut sacl_defaulted,
            ) == 0
        {
            result = Err(SandboxError::internal("cannot read ACL label"));
        }
        if result.is_ok() {
            let mut info = DACL_SECURITY_INFORMATION
                | if plan.protected {
                    PROTECTED_DACL_SECURITY_INFORMATION
                } else {
                    UNPROTECTED_DACL_SECURITY_INFORMATION
                };
            let owner_param = if plan.owner_sid.is_some() {
                info |= OWNER_SECURITY_INFORMATION;
                owner
            } else {
                std::ptr::null_mut()
            };
            let sacl_param = if plan.low_integrity && sacl_present != 0 {
                info |= LABEL_SECURITY_INFORMATION;
                sacl
            } else {
                std::ptr::null()
            };
            let path_wide = crate::wide(&plan.path.to_string_lossy());
            let status = SetNamedSecurityInfoW(
                path_wide.as_ptr(),
                SE_FILE_OBJECT,
                info,
                owner_param,
                std::ptr::null_mut(),
                dacl,
                sacl_param,
            );
            if status != ERROR_SUCCESS {
                result = Err(SandboxError::internal(format!(
                    "cannot apply ACL to {}: status {status}",
                    plan.path.display()
                )));
            }
        }
        LocalFree(descriptor);
    }
    drop(owner_privilege);
    result
}

/// Applies only the inherit-low mandatory label to one path without touching its DACL.
fn apply_low_integrity_label(path: &Path) -> Result<(), SandboxError> {
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
        SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, GetSecurityDescriptorSacl, LABEL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: LOW_INTEGRITY_SDDL is NUL-terminated UTF-16 and descriptor is an out pointer.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            crate::wide(LOW_INTEGRITY_SDDL).as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(SandboxError::internal(format!(
            "cannot build low integrity label: {}",
            io::Error::last_os_error()
        )));
    }
    let mut sacl_present = 0;
    let mut sacl: *mut ACL = std::ptr::null_mut();
    let mut sacl_defaulted = 0;
    let mut result = Ok(());
    // SAFETY: descriptor and out pointers are valid; descriptor is freed below.
    unsafe {
        if GetSecurityDescriptorSacl(
            descriptor,
            &mut sacl_present,
            &mut sacl,
            &mut sacl_defaulted,
        ) == 0
        {
            result = Err(SandboxError::internal(
                "cannot read low integrity label descriptor",
            ));
        } else if sacl_present != 0 {
            let path_wide = crate::wide(&path.to_string_lossy());
            let status = SetNamedSecurityInfoW(
                path_wide.as_ptr(),
                SE_FILE_OBJECT,
                LABEL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                sacl,
            );
            if status != ERROR_SUCCESS {
                result = Err(SandboxError::internal(format!(
                    "cannot apply low integrity label to {}: status {status}",
                    path.display()
                )));
            }
        }
        LocalFree(descriptor);
    }
    result
}

/// Repairs existing sandbox descendants after the label gained inheritance flags; previously
/// created child directories/files had no label and low-integrity AppContainer writes failed.
fn repair_low_integrity_descendants(root: &Path) -> Result<(), SandboxError> {
    use std::os::windows::fs::MetadataExt;
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(SandboxError::internal(format!(
                    "cannot inspect sandbox storage {}: {error}",
                    directory.display()
                )));
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                continue;
            }
            apply_low_integrity_label(&path)?;
            if metadata.is_dir() {
                pending.push(path);
            }
        }
    }
    Ok(())
}

fn modify_permitted_dacl(
    path: &Path,
    package_sid: &str,
    revoke: bool,
    inherit: bool,
    access_mask: u32,
) -> Result<(), SandboxError> {
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSidToSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW,
        REVOKE_ACCESS, SE_FILE_OBJECT, SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID,
        TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    let path_wide = crate::wide(&path.to_string_lossy());
    let mut old_dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: out pointers are valid and old_dacl/descriptor are freed below.
    let status = unsafe {
        GetNamedSecurityInfoW(
            path_wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut old_dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(SandboxError::internal(format!(
            "cannot read ACL of {}: status {status}",
            path.display()
        )));
    }
    let sid_wide = crate::wide(package_sid);
    let mut sid: windows_sys::Win32::Security::PSID = std::ptr::null_mut();
    // SAFETY: sid_wide is NUL-terminated UTF-16 and sid is an out pointer.
    if unsafe { ConvertStringSidToSidW(sid_wide.as_ptr(), &mut sid) } == 0 {
        // SAFETY: descriptor came from GetNamedSecurityInfoW.
        unsafe {
            LocalFree(descriptor);
        }
        return Err(SandboxError::internal("cannot convert package SID"));
    }
    let trustee = TRUSTEE_W {
        pMultipleTrustee: std::ptr::null_mut(),
        MultipleTrusteeOperation: 0,
        TrusteeForm: TRUSTEE_IS_SID,
        TrusteeType: TRUSTEE_IS_UNKNOWN,
        ptstrName: sid as windows_sys::core::PWSTR,
    };
    let access = EXPLICIT_ACCESS_W {
        grfAccessPermissions: access_mask,
        grfAccessMode: if revoke { REVOKE_ACCESS } else { GRANT_ACCESS },
        grfInheritance: if inherit {
            windows_sys::Win32::Security::SUB_CONTAINERS_AND_OBJECTS_INHERIT
        } else {
            windows_sys::Win32::Security::NO_INHERITANCE
        },
        Trustee: trustee,
    };
    let mut new_dacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: access, old_dacl, and new_dacl are valid for the call.
    let status = unsafe { SetEntriesInAclW(1, &access, old_dacl, &mut new_dacl) };
    let mut result = Ok(());
    if status != ERROR_SUCCESS {
        result = Err(SandboxError::internal(format!(
            "cannot build ACL for {}: status {status}",
            path.display()
        )));
    } else if inherit {
        // SAFETY: new_dacl is valid and path_wide is NUL-terminated UTF-16.
        let status = unsafe {
            SetNamedSecurityInfoW(
                path_wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                new_dacl,
                std::ptr::null(),
            )
        };
        if status != ERROR_SUCCESS {
            result = Err(SandboxError::internal(format!(
                "cannot update ACL of {}: status {status}",
                path.display()
            )));
        }
    } else {
        use windows_sys::Win32::Security::{
            InitializeSecurityDescriptor, SECURITY_DESCRIPTOR, SetFileSecurityW,
            SetSecurityDescriptorDacl,
        };
        let mut descriptor = unsafe { std::mem::zeroed::<SECURITY_DESCRIPTOR>() };
        // SAFETY: descriptor is writable and new_dacl is a valid ACL.
        let ok = unsafe {
            InitializeSecurityDescriptor(
                &mut descriptor as *mut SECURITY_DESCRIPTOR as *mut core::ffi::c_void,
                windows_sys::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION,
            )
        };
        let ok = ok != 0
            && unsafe {
                SetSecurityDescriptorDacl(
                    &mut descriptor as *mut SECURITY_DESCRIPTOR as *mut core::ffi::c_void,
                    1,
                    new_dacl,
                    0,
                )
            } != 0
            && unsafe {
                SetFileSecurityW(
                    path_wide.as_ptr(),
                    DACL_SECURITY_INFORMATION,
                    &mut descriptor as *mut SECURITY_DESCRIPTOR as *mut core::ffi::c_void,
                )
            } != 0;
        if !ok {
            result = Err(SandboxError::internal(format!(
                "cannot update ACL of {}: status {}",
                path.display(),
                io::Error::last_os_error()
            )));
        }
    }
    // SAFETY: all allocations came from Win32 LocalAlloc paths.
    unsafe {
        if !new_dacl.is_null() {
            LocalFree(new_dacl as *mut core::ffi::c_void);
        }
        LocalFree(sid);
        LocalFree(descriptor);
    }
    result
}

/// Grants read/execute to the AppContainer package SID and, for a dedicated sandbox user, to
/// its identity SID: an AppContainer access check requires a normal SID ACE as well as the
/// package SID, and user-only host directories do not grant the dedicated account on their own.
pub fn apply_permitted_read_grant(
    path: &str,
    package_sid: &str,
    identity_sid: Option<&str>,
) -> Result<(), SandboxError> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_EXECUTE, FILE_GENERIC_READ};
    let plan = permitted_read_acl_plan(path, package_sid)?;
    let path_ref = Path::new(&plan.path);
    let metadata = fs::symlink_metadata(path_ref).map_err(|error| {
        SandboxError::invalid(format!(
            "permitted path does not exist: {}: {error}",
            plan.path.display()
        ))
    })?;
    let rights = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    if metadata.is_file() {
        // A single-file permission grants read/execute only on that file, plus the directory
        // traversal needed to reach it. Sibling files in the same directory get no access.
        apply_executable_read_grant_for_sid(path_ref, package_sid)?;
        if let Some(identity_sid) = identity_sid
            && let Err(error) = apply_executable_read_grant_for_sid(path_ref, identity_sid)
        {
            let _ = revoke_executable_read_grant_for_sid(path_ref, package_sid);
            return Err(error);
        }
        return Ok(());
    }
    if !metadata.is_dir() {
        return Err(SandboxError::invalid(format!(
            "permitted path must be a regular file or directory: {}",
            plan.path.display()
        )));
    }
    modify_permitted_dacl(path_ref, package_sid, false, true, rights)?;
    if let Some(identity_sid) = identity_sid
        && let Err(error) = modify_permitted_dacl(path_ref, identity_sid, false, true, rights)
    {
        let _ = modify_permitted_dacl(path_ref, package_sid, true, true, rights);
        return Err(error);
    }
    Ok(())
}

pub fn revoke_permitted_read_grant(
    path: &str,
    package_sid: &str,
    identity_sid: Option<&str>,
) -> Result<(), SandboxError> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_EXECUTE, FILE_GENERIC_READ};
    let path_ref = Path::new(path);
    let Ok(metadata) = fs::symlink_metadata(path_ref) else {
        return Ok(());
    };
    if metadata.is_file() {
        let package_result = revoke_executable_read_grant_for_sid(path_ref, package_sid);
        let identity_result = match identity_sid {
            Some(identity_sid) => revoke_executable_read_grant_for_sid(path_ref, identity_sid),
            None => Ok(()),
        };
        return package_result.and(identity_result);
    }
    let rights = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    let package_result = modify_permitted_dacl(path_ref, package_sid, true, true, rights);
    let identity_result = match identity_sid {
        Some(identity_sid) => modify_permitted_dacl(path_ref, identity_sid, true, true, rights),
        None => Ok(()),
    };
    package_result.and(identity_result)
}

fn windows_directory() -> PathBuf {
    std::env::var_os("SystemRoot")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

fn file_allows_appcontainer_read(path: &Path) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSidToSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_EXECUTE, FILE_GENERIC_READ};
    use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;
    let wide_path = crate::wide(&path.to_string_lossy());
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: wide_path is NUL-terminated and out pointers are valid.
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return false;
    }
    let mut allowed_sid: PSID = std::ptr::null_mut();
    let mut restricted_sid: PSID = std::ptr::null_mut();
    let allowed_wide = crate::wide("S-1-15-2-1");
    let restricted_wide = crate::wide("S-1-15-2-2");
    // SAFETY: SID strings are NUL-terminated and out pointers are valid.
    let converted = unsafe {
        ConvertStringSidToSidW(allowed_wide.as_ptr(), &mut allowed_sid) != 0
            && ConvertStringSidToSidW(restricted_wide.as_ptr(), &mut restricted_sid) != 0
    };
    let mut provides = false;
    if converted && !dacl.is_null() {
        // SAFETY: zeroed ACL_SIZE_INFORMATION is valid output memory.
        let mut info = unsafe { std::mem::zeroed::<ACL_SIZE_INFORMATION>() };
        // SAFETY: dacl is valid and info is an out pointer.
        let ok = unsafe {
            GetAclInformation(
                dacl,
                &mut info as *mut ACL_SIZE_INFORMATION as *mut core::ffi::c_void,
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        };
        if ok != 0 {
            for index in 0..info.AceCount {
                let mut ace_pointer: *mut core::ffi::c_void = std::ptr::null_mut();
                // SAFETY: dacl is valid and ace_pointer is an out pointer.
                if unsafe { GetAce(dacl, index, &mut ace_pointer) } == 0 {
                    continue;
                }
                // SAFETY: GetAce returned a valid ACE pointer.
                let ace = unsafe { &*(ace_pointer as *const ACCESS_ALLOWED_ACE) };
                if u32::from(ace.Header.AceType) != ACCESS_ALLOWED_ACE_TYPE {
                    continue;
                }
                // SAFETY: SidStart begins the ACE's SID.
                let ace_sid = &ace.SidStart as *const u32 as PSID;
                // SAFETY: both are valid SIDs.
                let matched = unsafe {
                    EqualSid(ace_sid, allowed_sid) != 0 || EqualSid(ace_sid, restricted_sid) != 0
                };
                if matched
                    && (ace.Mask & FILE_GENERIC_READ) == FILE_GENERIC_READ
                    && (ace.Mask & FILE_GENERIC_EXECUTE) == FILE_GENERIC_EXECUTE
                {
                    provides = true;
                    break;
                }
            }
        }
    }
    // SAFETY: allocations came from Win32 LocalAlloc APIs.
    unsafe {
        if !allowed_sid.is_null() {
            LocalFree(allowed_sid);
        }
        if !restricted_sid.is_null() {
            LocalFree(restricted_sid);
        }
        LocalFree(descriptor);
    }
    provides
}

#[derive(Debug, Default)]
struct PeInfo {
    machine: u16,
    requires_32bit: bool,
    clr_version: Option<String>,
    imports: Vec<String>,
    delay_imports: Vec<String>,
}

fn pe_read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn pe_read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn read_file_at(file: &mut fs::File, offset: u64, buffer: &mut [u8]) -> Option<()> {
    file.seek(SeekFrom::Start(offset)).ok()?;
    file.read_exact(buffer).ok()?;
    Some(())
}

fn read_pe_name(
    file: &mut fs::File,
    rva_to_offset: &dyn Fn(u32) -> Option<u64>,
    rva: u32,
) -> Option<String> {
    if rva == 0 {
        return None;
    }
    let name_offset = rva_to_offset(rva)?;
    let mut name = [0u8; 256];
    read_file_at(file, name_offset, &mut name)?;
    let end = name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name.len());
    if end == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&name[..end]).to_string())
}

fn parse_pe_info(path: &Path) -> Option<PeInfo> {
    let mut file = fs::File::open(path).ok()?;
    let mut dos = [0u8; 64];
    read_file_at(&mut file, 0, &mut dos)?;
    if &dos[..2] != b"MZ" {
        return None;
    }
    let pe_offset = pe_read_u32(&dos, 0x3c)? as u64;
    let mut coff = [0u8; 24];
    read_file_at(&mut file, pe_offset, &mut coff)?;
    if &coff[..4] != b"PE\0\0" {
        return None;
    }
    let machine = pe_read_u16(&coff, 4)?;
    let section_count = pe_read_u16(&coff, 6)? as usize;
    let optional_size = pe_read_u16(&coff, 20)? as usize;
    let mut optional = vec![0u8; optional_size];
    read_file_at(&mut file, pe_offset + 24, &mut optional)?;
    let magic = pe_read_u16(&optional, 0)?;
    let (rva_count, directory_offset) = match magic {
        0x10b => (pe_read_u32(&optional, 92)?, 96usize),
        0x20b => (pe_read_u32(&optional, 108)?, 112usize),
        _ => return None,
    };
    let clr_rva = if rva_count > 14 {
        pe_read_u32(&optional, directory_offset + 14 * 8).unwrap_or(0)
    } else {
        0
    };
    let import_rva = if rva_count > 1 {
        pe_read_u32(&optional, directory_offset + 8).unwrap_or(0)
    } else {
        0
    };
    let delay_import_rva = if rva_count > 13 {
        pe_read_u32(&optional, directory_offset + 13 * 8).unwrap_or(0)
    } else {
        0
    };
    let image_base = match magic {
        0x10b => u64::from(pe_read_u32(&optional, 28)?),
        0x20b => {
            u64::from(pe_read_u32(&optional, 24)?) | (u64::from(pe_read_u32(&optional, 28)?) << 32)
        }
        _ => return None,
    };
    let sections_offset = pe_offset + 24 + optional_size as u64;
    let mut sections = Vec::with_capacity(section_count);
    for index in 0..section_count {
        let mut header = [0u8; 40];
        read_file_at(&mut file, sections_offset + index as u64 * 40, &mut header)?;
        let virtual_size = pe_read_u32(&header, 8)?;
        let virtual_address = pe_read_u32(&header, 12)?;
        let raw_size = pe_read_u32(&header, 16)?;
        let raw_pointer = pe_read_u32(&header, 20)?;
        sections.push((virtual_address, virtual_size.max(raw_size), raw_pointer));
    }
    let rva_to_offset = |rva: u32| -> Option<u64> {
        for (virtual_address, span, raw_pointer) in &sections {
            let Some(delta) = rva.checked_sub(*virtual_address) else {
                continue;
            };
            if delta < *span {
                return u64::from(*raw_pointer).checked_add(u64::from(delta));
            }
        }
        None
    };
    let mut info = PeInfo {
        machine,
        ..Default::default()
    };
    if clr_rva != 0 {
        let cor_offset = rva_to_offset(clr_rva)?;
        let mut cor = [0u8; 72];
        read_file_at(&mut file, cor_offset, &mut cor)?;
        info.requires_32bit = pe_read_u32(&cor, 16)? & 0x2 != 0;
        let metadata_rva = pe_read_u32(&cor, 8)?;
        if metadata_rva != 0 {
            let metadata_offset = rva_to_offset(metadata_rva)?;
            let mut metadata = [0u8; 16];
            read_file_at(&mut file, metadata_offset, &mut metadata)?;
            if pe_read_u32(&metadata, 0)? == 0x424a_5342 {
                let version_length = pe_read_u32(&metadata, 12)? as usize;
                if version_length > 0 && version_length <= 256 {
                    let mut version_bytes = vec![0u8; version_length];
                    read_file_at(&mut file, metadata_offset + 16, &mut version_bytes)?;
                    let version = String::from_utf8_lossy(&version_bytes);
                    info.clr_version = Some(version.trim_end_matches('\0').to_string());
                }
            }
        }
    }
    if import_rva != 0
        && let Some(mut descriptor_offset) = rva_to_offset(import_rva)
    {
        for _ in 0..4096 {
            let mut descriptor = [0u8; 20];
            if read_file_at(&mut file, descriptor_offset, &mut descriptor).is_none() {
                break;
            }
            if descriptor.iter().all(|byte| *byte == 0) {
                break;
            }
            let name_rva = pe_read_u32(&descriptor, 12).unwrap_or(0);
            if let Some(name) = read_pe_name(&mut file, &rva_to_offset, name_rva) {
                info.imports.push(name);
            }
            descriptor_offset += 20;
        }
    }
    if delay_import_rva != 0
        && let Some(mut descriptor_offset) = rva_to_offset(delay_import_rva)
    {
        for _ in 0..4096 {
            let mut descriptor = [0u8; 32];
            if read_file_at(&mut file, descriptor_offset, &mut descriptor).is_none() {
                break;
            }
            if descriptor.iter().all(|byte| *byte == 0) {
                break;
            }
            let attributes = pe_read_u32(&descriptor, 0).unwrap_or(0);
            let name_field = pe_read_u32(&descriptor, 4).unwrap_or(0);
            let name_rva = if attributes & 1 != 0 {
                Some(name_field)
            } else {
                u64::from(name_field)
                    .checked_sub(image_base)
                    .and_then(|rva| u32::try_from(rva).ok())
            };
            if let Some(name_rva) = name_rva
                && let Some(name) = read_pe_name(&mut file, &rva_to_offset, name_rva)
            {
                info.delay_imports.push(name);
            }
            descriptor_offset += 32;
        }
    }
    Some(info)
}

fn collect_pe_files_in_tree(directory: &Path, output: &mut Vec<PathBuf>) {
    use std::os::windows::fs::MetadataExt;
    if output.len() >= 4096 {
        return;
    }
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    paths.sort();
    for path in paths {
        if output.len() >= 4096 {
            break;
        }
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() || has_reparse_attribute(metadata.file_attributes()) {
            continue;
        }
        if metadata.is_dir() {
            collect_pe_files_in_tree(&path, output);
            continue;
        }
        if !metadata.is_file() {
            continue;
        }
        let extension = path
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or("");
        if extension.eq_ignore_ascii_case("dll") || extension.eq_ignore_ascii_case("exe") {
            output.push(path);
        }
    }
}

fn push_unique_worklist(worklist: &mut Vec<PathBuf>, visited: &mut HashSet<String>, path: PathBuf) {
    let key = canonical_path_string(&path).to_ascii_lowercase();
    if visited.insert(key) {
        worklist.push(path);
    }
}

fn resolve_import_path(name: &str, search_directories: &[PathBuf]) -> Option<PathBuf> {
    if name.is_empty() || name.contains('/') || name.contains('\\') {
        return None;
    }
    let has_extension = Path::new(name).extension().is_some();
    for directory in search_directories {
        let candidate = directory.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        if !has_extension {
            let with_extension = directory.join(format!("{name}.dll"));
            if with_extension.is_file() {
                return Some(with_extension);
            }
        }
    }
    None
}

fn path_is_within_directory(path: &Path, directory: &Path) -> bool {
    let candidate = canonical_path_string(path).to_ascii_lowercase();
    let mut root = canonical_path_string(directory).to_ascii_lowercase();
    if root.is_empty() {
        return false;
    }
    if root.ends_with('\\') {
        return candidate == root || candidate.starts_with(&root);
    }
    root.push('\\');
    candidate == root.trim_end_matches('\\') || candidate.starts_with(&root)
}

fn detect_protected_runtime_dependencies(
    executable: &Path,
    allows_read: &dyn Fn(&Path) -> bool,
) -> Vec<String> {
    if !executable.is_file() {
        return Vec::new();
    }
    let Some(executable_pe) = parse_pe_info(executable) else {
        return Vec::new();
    };
    let executable_directory = executable.parent().unwrap_or(Path::new(""));
    let windows = windows_directory();
    let system_directory = if executable_pe.machine == 0x14c {
        windows.join("SysWOW64")
    } else {
        windows.join("System32")
    };
    let search_directories = [
        executable_directory.to_path_buf(),
        system_directory,
        windows.clone(),
    ];
    let clr_directory = executable_pe.clr_version.as_ref().and_then(|version| {
        let framework = if cfg!(target_pointer_width = "64") && !executable_pe.requires_32bit {
            "Framework64"
        } else {
            "Framework"
        };
        let runtime_directory = windows.join("Microsoft.NET").join(framework).join(version);
        runtime_directory.is_dir().then_some(runtime_directory)
    });
    let mut worklist = Vec::new();
    let mut visited = HashSet::new();
    let mut protected = Vec::new();
    push_unique_worklist(&mut worklist, &mut visited, executable.to_path_buf());
    // shortcut: dependency walking is static and scans at most 4096 PE files in the install tree, upgrade to shim-reported load failures if an app ships a protected DLL reachable only dynamically
    let mut tree_files = Vec::new();
    collect_pe_files_in_tree(executable_directory, &mut tree_files);
    for path in tree_files {
        push_unique_worklist(&mut worklist, &mut visited, path);
    }
    if let Some(directory) = &clr_directory {
        let mut clr_files = Vec::new();
        collect_pe_files_in_tree(directory, &mut clr_files);
        for path in clr_files {
            if !allows_read(&path) {
                protected.push(canonical_path_string(&path));
            }
            push_unique_worklist(&mut worklist, &mut visited, path);
        }
    }
    let mut cursor = 0;
    while cursor < worklist.len() {
        let image_path = worklist[cursor].clone();
        cursor += 1;
        let Some(pe) = parse_pe_info(&image_path) else {
            continue;
        };
        for name in pe.imports.iter().chain(pe.delay_imports.iter()) {
            let Some(resolved) = resolve_import_path(name, &search_directories) else {
                continue;
            };
            if !allows_read(&resolved) {
                protected.push(canonical_path_string(&resolved));
                push_unique_worklist(&mut worklist, &mut visited, resolved);
            } else if path_is_within_directory(&resolved, executable_directory)
                || clr_directory
                    .as_ref()
                    .is_some_and(|directory| path_is_within_directory(&resolved, directory))
            {
                push_unique_worklist(&mut worklist, &mut visited, resolved);
            }
            // shortcut: readable Windows system DLLs are not recursively walked, recurse there only if a real app shows a protected System32 dependency behind a readable DLL
        }
    }
    protected.sort_by(|left, right| {
        left.to_ascii_lowercase()
            .cmp(&right.to_ascii_lowercase())
            .then_with(|| left.cmp(right))
    });
    protected.dedup_by(|left, right| left.eq_ignore_ascii_case(right));
    protected
}

/// Returns runtime DLLs the sandboxed process would not be allowed to read from their
/// original Windows location. The result is used to preselect the profile's runtime DLL
/// list; nothing on the host is modified.
pub fn detect_protected_runtime_dlls(executable: &str) -> Vec<String> {
    detect_protected_runtime_dependencies(Path::new(executable), &file_allows_appcontainer_read)
}

fn copy_file_for_staging(source: &Path, destination: &Path) -> Result<(), SandboxError> {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            SandboxError::internal(format!("cannot create runtime staging directory: {error}"))
        })?;
    }
    let mut input = fs::File::open(source).map_err(|error| {
        SandboxError::invalid(format!(
            "cannot read runtime DLL {}: {error}",
            source.display()
        ))
    })?;
    let mut output = fs::File::create(destination).map_err(|error| {
        SandboxError::internal(format!(
            "cannot create staged runtime DLL {}: {error}",
            destination.display()
        ))
    })?;
    io::copy(&mut input, &mut output)
        .map_err(|error| SandboxError::internal(format!("cannot copy runtime DLL: {error}")))?;
    Ok(())
}

pub fn validate_runtime_dlls(paths: &[String]) -> Result<(), SandboxError> {
    for path in paths {
        let trimmed = path.trim();
        validate_permitted_path(trimmed, &[])?;
        let metadata = fs::symlink_metadata(Path::new(trimmed)).map_err(|error| {
            SandboxError::invalid(format!("runtime DLL does not exist: {trimmed}: {error}"))
        })?;
        if !metadata.is_file() {
            return Err(SandboxError::invalid(format!(
                "runtime DLL must be a regular file: {trimmed}"
            )));
        }
    }
    Ok(())
}

pub struct RuntimeDllStaging {
    pub map_file: Option<PathBuf>,
}

/// Copies selected protected runtime DLLs into sandbox storage and returns the shim redirect
/// map. Unselected runtime files are never copied or linked.
pub fn stage_runtime_dlls(
    package_root: &Path,
    runtime_dlls: &[String],
) -> Result<RuntimeDllStaging, SandboxError> {
    if runtime_dlls.is_empty() {
        return Ok(RuntimeDllStaging { map_file: None });
    }
    validate_runtime_dlls(runtime_dlls)?;
    let mut selected = Vec::new();
    for path in runtime_dlls {
        let canonical = canonical_path_string(Path::new(path.trim()));
        if !selected
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(&canonical))
        {
            selected.push(canonical);
        }
    }
    let staging_root = package_root.join(".husk-runtime");
    let dll_root = staging_root.join("dlls");
    let mut map_entries: Vec<(String, PathBuf)> = Vec::new();
    let mut names: HashSet<String> = HashSet::new();
    for original in &selected {
        let source = Path::new(original);
        let file_name = source
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "runtime.dll".to_string());
        let mut name = file_name.clone();
        let mut counter = 1u32;
        // shortcut: a collided staged base name is prefixed and not discoverable by name through the search path, upgrade only if a real app hits a collision
        while !names.insert(name.to_ascii_lowercase()) {
            name = format!("{counter}-{file_name}");
            counter += 1;
        }
        map_entries.push((original.clone(), dll_root.join(name)));
    }
    let mut manifest = String::new();
    for (original, target) in &map_entries {
        let metadata = fs::metadata(original).map_err(|error| {
            SandboxError::invalid(format!("cannot read runtime DLL {original}: {error}"))
        })?;
        let modified = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        let target_name = target
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        manifest.push_str(&format!(
            "dll|{original}|{}|{modified}|{target_name}\n",
            metadata.len()
        ));
    }
    let manifest_path = staging_root.join(".manifest");
    let map_path = staging_root.join("dll-map.txt");
    let needs_rebuild = fs::read_to_string(&manifest_path)
        .map(|existing| existing != manifest)
        .unwrap_or(true)
        || !map_path.is_file()
        || map_entries.iter().any(|(_, target)| !target.is_file());
    if needs_rebuild {
        if staging_root.exists() {
            fs::remove_dir_all(&staging_root).map_err(|error| {
                SandboxError::internal(format!("cannot reset runtime staging: {error}"))
            })?;
        }
        fs::create_dir_all(&dll_root).map_err(|error| {
            SandboxError::internal(format!("cannot create runtime staging: {error}"))
        })?;
        let mut map_text = String::new();
        for (original, target) in &map_entries {
            copy_file_for_staging(Path::new(original), target)?;
            map_text.push_str(original);
            map_text.push('|');
            map_text.push_str(&target.to_string_lossy());
            map_text.push('\n');
        }
        fs::write(&map_path, map_text).map_err(|error| {
            SandboxError::internal(format!("cannot write runtime DLL map: {error}"))
        })?;
        fs::write(&manifest_path, &manifest).map_err(|error| {
            SandboxError::internal(format!("cannot write runtime staging manifest: {error}"))
        })?;
    }
    Ok(RuntimeDllStaging {
        map_file: Some(map_path),
    })
}

fn executable_ancestor_directories(executable_path: &Path) -> Vec<PathBuf> {
    let mut ancestors = Vec::new();
    let mut current = executable_path.parent().and_then(|parent| parent.parent());
    while let Some(directory) = current {
        ancestors.push(directory.to_path_buf());
        current = directory.parent();
    }
    ancestors
}

/// Grants an AppContainer read/execute access to the executable and its whole directory tree, and
/// traverse to every ancestor up to the drive root without inheriting down trees. The dedicated
/// sandbox user's identity SID is granted alongside the package SID because the AppContainer
/// access check needs a normal SID ACE as well as the package SID.
pub fn apply_executable_read_grant(
    executable: &str,
    package_sid: &str,
    identity_sid: Option<&str>,
) -> Result<(), SandboxError> {
    let executable_path = Path::new(executable);
    if !executable_path.is_file() {
        return Err(SandboxError::invalid(format!(
            "approved executable does not exist: {executable}"
        )));
    }
    for sid in std::iter::once(package_sid).chain(identity_sid) {
        apply_executable_read_grant_for_sid(executable_path, sid)?;
    }
    Ok(())
}

fn apply_executable_read_grant_for_sid(
    executable_path: &Path,
    sid: &str,
) -> Result<(), SandboxError> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_READ_ATTRIBUTES, FILE_TRAVERSE,
    };
    let read_execute = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    modify_permitted_dacl(executable_path, sid, false, false, read_execute)?;
    if let Some(parent) = executable_path.parent() {
        modify_permitted_dacl(parent, sid, false, true, read_execute)?;
    }
    for ancestor in executable_ancestor_directories(executable_path) {
        modify_permitted_dacl(
            &ancestor,
            sid,
            false,
            false,
            FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
        )?;
    }
    Ok(())
}

pub fn apply_executable_read_grant_cleanup(
    executable: &str,
    package_sid: &str,
    identity_sid: Option<&str>,
) {
    let _ = revoke_executable_read_grant(executable, package_sid, identity_sid);
}

pub fn revoke_executable_read_grant(
    executable: &str,
    package_sid: &str,
    identity_sid: Option<&str>,
) -> Result<(), SandboxError> {
    let executable_path = Path::new(executable);
    let package_result = revoke_executable_read_grant_for_sid(executable_path, package_sid);
    let identity_result = match identity_sid {
        Some(identity_sid) => revoke_executable_read_grant_for_sid(executable_path, identity_sid),
        None => Ok(()),
    };
    package_result.and(identity_result)
}

fn revoke_executable_read_grant_for_sid(
    executable_path: &Path,
    sid: &str,
) -> Result<(), SandboxError> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_READ_ATTRIBUTES, FILE_TRAVERSE,
    };
    let read_execute = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    if executable_path.is_file() {
        modify_permitted_dacl(executable_path, sid, true, false, read_execute)?;
    }
    if let Some(parent) = executable_path.parent()
        && parent.is_dir()
    {
        modify_permitted_dacl(parent, sid, true, true, read_execute)?;
    }
    for ancestor in executable_ancestor_directories(executable_path) {
        if ancestor.is_dir() {
            modify_permitted_dacl(
                &ancestor,
                sid,
                true,
                false,
                FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
            )?;
        }
    }
    Ok(())
}

pub fn store_acl_plan(path: &Path) -> AclPlan {
    AclPlan {
        path: path.to_path_buf(),
        owner_sid: Some(SYSTEM_SID.to_string()),
        protected: true,
        entries: vec![
            AclEntry {
                principal: SYSTEM_SID.to_string(),
                rights: AclRights::FullControl,
                inheritance: AclInheritance::ContainerAndObject,
            },
            AclEntry {
                principal: ADMINISTRATORS_SID.to_string(),
                rights: AclRights::FullControl,
                inheritance: AclInheritance::ContainerAndObject,
            },
        ],
        low_integrity: false,
    }
}

/// Applies a protected SYSTEM + Administrators DACL to the store and its subdirectories.
pub fn secure_store_directories(store: &Store) -> Result<(), SandboxError> {
    store
        .ensure_layout()
        .map_err(|error| SandboxError::internal(format!("cannot create store layout: {error}")))?;
    for path in [
        store.root().to_path_buf(),
        store.root().join("state"),
        store.root().join("logs"),
        store.root().join("sandboxes"),
    ] {
        apply_sddl_plan(&store_acl_plan(&path))?;
    }
    // Existing files at the store root and inside state/logs must not keep inherited ACLs.
    for directory in [
        store.root().to_path_buf(),
        store.root().join("state"),
        store.root().join("logs"),
    ] {
        let Ok(entries) = fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.is_file() {
                apply_sddl_plan(&store_acl_plan(&path))?;
            }
        }
    }
    Ok(())
}

// ---------- AppContainer profile and sandbox preparation ----------

pub(crate) fn sid_to_string_for_check(
    sid: windows_sys::Win32::Security::PSID,
) -> Result<String, crate::launcher::LaunchError> {
    if sid.is_null() {
        return Err(crate::launcher::LaunchError::identity(
            "process AppContainer SID is missing",
        ));
    }
    sid_to_string(sid).map_err(|error| crate::launcher::LaunchError::identity(error.message))
}

fn sid_to_string(sid: windows_sys::Win32::Security::PSID) -> Result<String, SandboxError> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    let mut pointer: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: sid is a valid PSID and pointer is an out pointer.
    if unsafe { ConvertSidToStringSidW(sid, &mut pointer) } == 0 {
        return Err(SandboxError::internal("cannot format SID"));
    }
    let mut length = 0usize;
    // SAFETY: pointer is a NUL-terminated UTF-16 allocation from LocalAlloc.
    let text = unsafe {
        while *pointer.add(length) != 0 {
            length += 1;
        }
        let value = String::from_utf16_lossy(std::slice::from_raw_parts(pointer, length));
        LocalFree(pointer as *mut core::ffi::c_void);
        value
    };
    Ok(text)
}

pub(crate) fn string_sid_to_psid(
    sid: &str,
) -> Result<windows_sys::Win32::Security::PSID, SandboxError> {
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    let wide = crate::wide(sid);
    let mut pointer: windows_sys::Win32::Security::PSID = std::ptr::null_mut();
    // SAFETY: wide is NUL-terminated UTF-16 and pointer is an out pointer.
    if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut pointer) } == 0 {
        return Err(SandboxError::internal("cannot convert SID string"));
    }
    Ok(pointer)
}

pub(crate) fn capability_sids(
    capabilities: &[String],
) -> Result<Vec<windows_sys::Win32::Security::PSID>, SandboxError> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::DeriveCapabilitySidsFromName;
    let mut sids = Vec::new();
    for capability in capabilities {
        let wide = crate::wide(capability);
        let mut group_array: *mut windows_sys::Win32::Security::PSID = std::ptr::null_mut();
        let mut group_count: u32 = 0;
        let mut sid_array: *mut windows_sys::Win32::Security::PSID = std::ptr::null_mut();
        let mut sid_count: u32 = 0;
        // SAFETY: capability is a NUL-terminated name and out pointers are valid.
        if unsafe {
            DeriveCapabilitySidsFromName(
                wide.as_ptr(),
                &mut group_array,
                &mut group_count,
                &mut sid_array,
                &mut sid_count,
            )
        } == 0
        {
            return Err(SandboxError::internal(format!(
                "cannot derive capability SID for {capability}"
            )));
        }
        if !sid_array.is_null() && sid_count > 0 {
            // SAFETY: sid_array contains sid_count SIDs owned by this result.
            let first = unsafe { *sid_array };
            sids.push(first);
        }
        // Free the returned arrays without freeing SIDs that are now referenced in `sids`.
        // SAFETY: arrays were allocated by DeriveCapabilitySidsFromName.
        unsafe {
            if !group_array.is_null() && group_count > 0 {
                for index in 0..group_count as usize {
                    LocalFree(*group_array.add(index));
                }
                LocalFree(group_array as *mut core::ffi::c_void);
            }
            if !sid_array.is_null() {
                if sid_count == 0 {
                    LocalFree(sid_array as *mut core::ffi::c_void);
                } else {
                    for index in 1..sid_count as usize {
                        LocalFree(*sid_array.add(index));
                    }
                    LocalFree(sid_array as *mut core::ffi::c_void);
                }
            }
        }
    }
    Ok(sids)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppContainerProfile {
    pub name: String,
    pub package_sid: String,
    pub folder: PathBuf,
}

pub const APPCONTAINER_HELPER_FLAG: &str = "--appcontainer-helper";

/// Creates or derives the AppContainer profile for the current user. The caller must already be
/// running under the selected identity (or be that user); this is the helper-process entry point.
pub fn create_appcontainer_profile_current_user(
    profile_guid: &str,
    capabilities: &[String],
) -> Result<AppContainerProfile, SandboxError> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::SID_AND_ATTRIBUTES;

    let cap_sids = capability_sids(capabilities)?;
    let mut cap_entries: Vec<SID_AND_ATTRIBUTES> = cap_sids
        .iter()
        .map(|sid| SID_AND_ATTRIBUTES {
            Sid: *sid,
            Attributes: 0,
        })
        .collect();
    let base = appcontainer_profile_name(profile_guid);
    let mut last_error = None;
    let mut result = None;
    for candidate in appcontainer_name_candidates(&base) {
        match create_named_appcontainer_profile(&candidate, &mut cap_entries) {
            Ok(profile) => {
                result = Some(profile);
                break;
            }
            Err(error) => {
                // A failed earlier provision can leave an inaccessible per-user profile under the
                // deterministic name; try a bounded fallback suffix before giving up.
                let retryable = error.message.contains("0x80070005");
                last_error = Some(error);
                if !retryable {
                    break;
                }
            }
        }
    }
    for cap_sid in &cap_sids {
        // SAFETY: capability SID came from DeriveCapabilitySidsFromName.
        unsafe {
            LocalFree(*cap_sid);
        }
    }
    match result {
        Some(profile) => Ok(profile),
        None => Err(last_error.unwrap_or_else(|| {
            SandboxError::policy("cannot create or derive AppContainer profile")
        })),
    }
}

fn appcontainer_name_candidates(base: &str) -> Vec<String> {
    let mut names = vec![base.to_string()];
    for index in 1..=4u32 {
        let suffix = format!("-r{index}");
        let limit = 64usize.saturating_sub(suffix.len());
        let mut name = base.chars().take(limit).collect::<String>();
        while name.ends_with('-') {
            name.pop();
        }
        name.push_str(&suffix);
        names.push(name);
    }
    names
}

/// Frees task memory through `combase.dll` directly: `ole32.dll` (where windows-sys binds
/// `CoTaskMemFree`) statically imports user32, which fails to initialize in the non-interactive
/// AppContainer helper process.
fn free_task_memory(pointer: *const core::ffi::c_void) {
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    type CoTaskMemFreeFn = unsafe extern "system" fn(*const core::ffi::c_void);

    if pointer.is_null() {
        return;
    }
    let combase_name = crate::wide("combase.dll");
    // SAFETY: name is NUL-terminated UTF-16.
    let combase = unsafe { LoadLibraryW(combase_name.as_ptr()) };
    if combase.is_null() {
        return;
    }
    // SAFETY: the export has the CoTaskMemFree signature and pointer came from CoTaskMemAlloc.
    unsafe {
        if let Some(free) = GetProcAddress(combase, c"CoTaskMemFree".as_ptr() as *const u8) {
            let free =
                std::mem::transmute::<unsafe extern "system" fn() -> isize, CoTaskMemFreeFn>(free);
            free(pointer);
        }
        FreeLibrary(combase);
    }
}

fn create_named_appcontainer_profile(
    name: &str,
    cap_entries: &mut [windows_sys::Win32::Security::SID_AND_ATTRIBUTES],
) -> Result<AppContainerProfile, SandboxError> {
    use windows_sys::Win32::Security::Isolation::{
        CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
        GetAppContainerFolderPath,
    };
    use windows_sys::Win32::Security::{FreeSid, PSID};

    let name_wide = crate::wide(name);
    let display_wide = crate::wide(name);
    let description_wide = crate::wide("Husk sandbox");
    let mut sid: PSID = std::ptr::null_mut();
    // SAFETY: names are NUL-terminated UTF-16; capability array stays alive for the call.
    let result = unsafe {
        CreateAppContainerProfile(
            name_wide.as_ptr(),
            display_wide.as_ptr(),
            description_wide.as_ptr(),
            if cap_entries.is_empty() {
                std::ptr::null()
            } else {
                cap_entries.as_mut_ptr()
            },
            cap_entries.len() as u32,
            &mut sid,
        )
    };
    let already_exists = (0x8007_00B7u32) as i32;
    let access_denied = (0x8007_0005u32) as i32;
    if result < 0 {
        if result == already_exists || result == access_denied {
            // SAFETY: name_wide is NUL-terminated and sid is an out pointer.
            let derive =
                unsafe { DeriveAppContainerSidFromAppContainerName(name_wide.as_ptr(), &mut sid) };
            if derive < 0 {
                return Err(SandboxError::policy(format!(
                    "cannot derive AppContainer SID for {name}: {derive:#x}"
                )));
            }
        } else {
            return Err(SandboxError::policy(format!(
                "cannot create AppContainer profile {name}: {result:#x}"
            )));
        }
    }
    let package_sid = sid_to_string(sid)?;
    // SAFETY: sid was allocated by the AppContainer profile APIs.
    unsafe {
        FreeSid(sid);
    }

    let sid_wide = crate::wide(&package_sid);
    let mut folder_pointer: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: sid_wide is NUL-terminated UTF-16 and folder_pointer is an out pointer.
    let folder_result =
        unsafe { GetAppContainerFolderPath(sid_wide.as_ptr(), &mut folder_pointer) };
    if folder_result < 0 || folder_pointer.is_null() {
        if result == access_denied {
            // The AppContainer folder can exist and be registered while its protected ACL denies
            // the user token. Keep the retryable E_ACCESSDENIED error so the name fallback runs.
            return Err(SandboxError::policy(format!(
                "cannot create AppContainer profile {name}: {result:#x}"
            )));
        }
        return Err(SandboxError::policy(format!(
            "cannot resolve AppContainer folder for {name}: {folder_result:#x}"
        )));
    }
    let mut length = 0usize;
    // SAFETY: folder_pointer is a NUL-terminated UTF-16 string from CoTaskMemAlloc.
    let folder_text = unsafe {
        while *folder_pointer.add(length) != 0 {
            length += 1;
        }
        let value = String::from_utf16_lossy(std::slice::from_raw_parts(folder_pointer, length));
        free_task_memory(folder_pointer as *const core::ffi::c_void);
        value
    };
    Ok(AppContainerProfile {
        name: name.to_string(),
        package_sid,
        folder: PathBuf::from(folder_text),
    })
}

/// Creates the AppContainer profile in a helper process running as the selected identity. Creating
/// it from the LocalSystem service under impersonation fails firewall registration with
/// E_ACCESSDENIED; running the helper as the user avoids the cross-user impersonation path.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn ensure_appcontainer_profile(
    identity_token: windows_sys::Win32::Foundation::HANDLE,
    profile_guid: &str,
    capabilities: &[String],
) -> Result<AppContainerProfile, SandboxError> {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GENERIC_READ, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Environment::DestroyEnvironmentBlock;
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, GetExitCodeProcess,
        STARTF_USESTDHANDLES, STARTUPINFOW, WaitForSingleObject,
    };

    let helper = std::env::current_exe().map_err(|error| {
        SandboxError::internal(format!(
            "cannot locate AppContainer helper executable: {error}"
        ))
    })?;
    let capability_args = capabilities
        .iter()
        .map(|capability| format!("\"{}\"", capability.replace('"', "")))
        .collect::<Vec<_>>()
        .join(" ");
    let command_line = format!(
        "\"{}\" {} \"{}\" {}",
        helper.display(),
        APPCONTAINER_HELPER_FLAG,
        profile_guid.replace('"', ""),
        capability_args
    );
    let mut command_wide = crate::wide(command_line.trim_end());

    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };
    let mut read_handle = INVALID_HANDLE_VALUE;
    let mut write_handle = INVALID_HANDLE_VALUE;
    // SAFETY: attributes are valid and both handles are out pointers.
    if unsafe { CreatePipe(&mut read_handle, &mut write_handle, &attributes, 0) } == 0 {
        return Err(SandboxError::internal(format!(
            "cannot create AppContainer helper pipe: {}",
            io::Error::last_os_error()
        )));
    }
    // Keep the read end inside the service; the helper only inherits the write end.
    // SAFETY: read_handle was returned by CreatePipe.
    unsafe {
        SetHandleInformation(read_handle, HANDLE_FLAG_INHERIT, 0);
    }
    let nul_wide = crate::wide("NUL");
    // SAFETY: NUL path is NUL-terminated; attributes allow the child to inherit stdin.
    let nul = unsafe {
        CreateFileW(
            nul_wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &attributes,
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if nul == INVALID_HANDLE_VALUE {
        // SAFETY: pipe handles were created above.
        unsafe {
            CloseHandle(read_handle);
            CloseHandle(write_handle);
        }
        return Err(SandboxError::internal(format!(
            "cannot open NUL for AppContainer helper: {}",
            io::Error::last_os_error()
        )));
    }

    let environment_block = match crate::launcher::token_environment_block(identity_token) {
        Ok(block) => block,
        Err(error) => {
            // SAFETY: pipe/NUL handles were created above.
            unsafe {
                CloseHandle(read_handle);
                CloseHandle(write_handle);
                CloseHandle(nul);
            }
            return Err(SandboxError::internal(format!(
                "cannot build identity environment for AppContainer helper: {}",
                error.message
            )));
        }
    };
    let desktop = crate::wide(r"WinSta0\Default");
    let _assign_token =
        crate::privilege::enable(windows_sys::Win32::Security::SE_ASSIGNPRIMARYTOKEN_NAME).ok();
    let _increase_quota =
        crate::privilege::enable(windows_sys::Win32::Security::SE_INCREASE_QUOTA_NAME).ok();
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = nul;
    startup.hStdOutput = write_handle;
    startup.hStdError = write_handle;
    startup.lpDesktop = desktop.as_ptr() as *mut u16;
    let mut process_info: windows_sys::Win32::System::Threading::PROCESS_INFORMATION =
        unsafe { std::mem::zeroed() };
    // SAFETY: token, command line, environment, and startup struct are valid for the call.
    let created = unsafe {
        CreateProcessAsUserW(
            identity_token,
            std::ptr::null(),
            command_wide.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            environment_block,
            std::ptr::null(),
            &startup,
            &mut process_info,
        )
    };
    let creation_error = io::Error::last_os_error();
    // SAFETY: resources were created above.
    unsafe {
        DestroyEnvironmentBlock(environment_block);
        CloseHandle(write_handle);
        CloseHandle(nul);
    }
    if created == 0 {
        // SAFETY: read handle was created above.
        unsafe {
            CloseHandle(read_handle);
        }
        return Err(SandboxError::policy(format!(
            "cannot start AppContainer helper as selected identity: {creation_error}"
        )));
    }
    // SAFETY: process/thread handles were returned by CreateProcessAsUserW.
    unsafe {
        CloseHandle(process_info.hThread);
    }
    let wait_result = unsafe { WaitForSingleObject(process_info.hProcess, 30_000) };
    if wait_result != 0 {
        // SAFETY: process handle is open; terminate a stuck helper before giving up.
        unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(process_info.hProcess, 1);
            CloseHandle(process_info.hProcess);
            CloseHandle(read_handle);
        }
        return Err(SandboxError::policy(
            "AppContainer helper did not finish in time",
        ));
    }
    let mut exit_code: u32 = 0;
    // SAFETY: process handle is open.
    unsafe {
        GetExitCodeProcess(process_info.hProcess, &mut exit_code);
        CloseHandle(process_info.hProcess);
    }
    let mut output = Vec::new();
    let mut buffer = [0u8; 1024];
    loop {
        let mut read = 0u32;
        // SAFETY: read_handle and buffer are valid for the call.
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::ReadFile(
                read_handle,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &mut read,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || read == 0 {
            break;
        }
        output.extend_from_slice(&buffer[..read as usize]);
    }
    // SAFETY: read_handle was created above.
    unsafe {
        CloseHandle(read_handle);
    }
    let text = String::from_utf8_lossy(&output).trim().to_string();
    if exit_code != 0 {
        return Err(SandboxError::policy(if text.is_empty() {
            format!("AppContainer helper exited with status {exit_code}")
        } else {
            format!("AppContainer helper failed: {text}")
        }));
    }
    serde_json::from_str::<AppContainerProfile>(&text).map_err(|error| {
        SandboxError::internal(format!(
            "AppContainer helper returned invalid data ({error}): {text}"
        ))
    })
}

pub fn delete_appcontainer_profile(profile_guid: &str) -> Result<(), SandboxError> {
    delete_appcontainer_profile_by_name(&appcontainer_profile_name(profile_guid))
}

pub fn delete_appcontainer_profile_by_name(name: &str) -> Result<(), SandboxError> {
    use windows_sys::Win32::Security::Isolation::DeleteAppContainerProfile;
    let wide = crate::wide(name);
    // SAFETY: wide is NUL-terminated UTF-16.
    let result = unsafe { DeleteAppContainerProfile(wide.as_ptr()) };
    let not_found = (0x8007_0002u32) as i32;
    if result < 0 && result != not_found {
        return Err(SandboxError::internal(format!(
            "cannot delete AppContainer profile {name}: {result:#x}"
        )));
    }
    Ok(())
}

#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn apply_low_integrity(
    token: windows_sys::Win32::Foundation::HANDLE,
) -> Result<(), SandboxError> {
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, GetLengthSid, SID_AND_ATTRIBUTES, SetTokenInformation,
        TOKEN_MANDATORY_LABEL, TokenIntegrityLevel, WinLowLabelSid,
    };
    use windows_sys::Win32::System::SystemServices::SE_GROUP_INTEGRITY;
    let mut sid_buffer = [0u8; 68];
    let mut sid_size: u32 = sid_buffer.len() as u32;
    // SAFETY: sid_buffer is writable for sid_size bytes.
    if unsafe {
        CreateWellKnownSid(
            WinLowLabelSid,
            std::ptr::null_mut(),
            sid_buffer.as_mut_ptr() as *mut core::ffi::c_void,
            &mut sid_size,
        )
    } == 0
    {
        return Err(SandboxError::internal("cannot create Low integrity SID"));
    }
    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: sid_buffer.as_mut_ptr() as *mut core::ffi::c_void,
            Attributes: SE_GROUP_INTEGRITY as u32,
        },
    };
    let size = std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32
        + unsafe { GetLengthSid(sid_buffer.as_mut_ptr() as *mut core::ffi::c_void) };
    // SAFETY: token is open and label/size describe a valid TOKEN_MANDATORY_LABEL.
    if unsafe {
        SetTokenInformation(
            token,
            TokenIntegrityLevel,
            &label as *const TOKEN_MANDATORY_LABEL as *const core::ffi::c_void,
            size,
        )
    } == 0
    {
        return Err(SandboxError::policy(format!(
            "cannot set Low integrity on the sandbox token: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxMetadata {
    pub schema_version: u32,
    pub appcontainer_name: String,
    pub package_sid: String,
    pub package_root: String,
    /// Dedicated identity SID that was granted alongside the package SID on executable and
    /// permitted paths; `None` for shared-identity sandboxes, whose owner SID is never modified.
    #[serde(default)]
    pub identity_sid: Option<String>,
    #[serde(default)]
    pub granted_paths: Vec<String>,
    #[serde(default)]
    pub executable_grants: Vec<String>,
}

/// Creates the protected metadata root and returns it; used to stage pending restores before
/// an AppContainer package exists.
pub fn ensure_metadata_root(store: &Store, profile_guid: &str) -> Result<PathBuf, SandboxError> {
    let root = store.sandbox_dir(profile_guid);
    let existed = root.is_dir();
    fs::create_dir_all(&root).map_err(|error| SandboxError::internal(error.to_string()))?;
    if !existed {
        apply_sddl_plan(&metadata_acl_plan(&root))?;
    }
    Ok(root)
}

pub fn write_sandbox_metadata(
    store: &Store,
    profile_guid: &str,
    metadata: &SandboxMetadata,
) -> Result<(), SandboxError> {
    let root = store.sandbox_dir(profile_guid);
    fs::create_dir_all(&root).map_err(|error| SandboxError::internal(error.to_string()))?;
    store
        .save_json(&root.join(SANDBOX_METADATA_FILE), metadata)
        .map_err(|error| SandboxError::internal(error.to_string()))
}

pub fn read_sandbox_metadata(
    store: &Store,
    profile_guid: &str,
) -> Result<Option<SandboxMetadata>, SandboxError> {
    let path = store.sandbox_dir(profile_guid).join(SANDBOX_METADATA_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let metadata: SandboxMetadata = store
        .load_json(&path)
        .map_err(|error| SandboxError::internal(error.to_string()))?;
    Ok(Some(metadata))
}

pub struct SandboxStorage {
    pub appcontainer: AppContainerProfile,
    pub paths: SandboxPaths,
}

/// Creates the per-sandbox AppContainer profile, storage directories, ACLs, and metadata.
pub fn prepare_sandbox(
    store: &Store,
    profile: &Profile,
    identity_token: windows_sys::Win32::Foundation::HANDLE,
    owner_sid: &str,
    capabilities: &[String],
) -> Result<SandboxStorage, SandboxError> {
    let profile_guid = normalize_profile_guid(profile);
    let appcontainer = ensure_appcontainer_profile(identity_token, &profile_guid, capabilities)?;
    let metadata_root = store.sandbox_dir(&profile_guid);
    let paths = sandbox_paths_from_package_root(&appcontainer.folder, &metadata_root);
    for directory in [
        &paths.package_root,
        &paths.app_dir,
        &paths.home,
        &paths.appdata,
        &paths.local_appdata,
        &paths.temp,
        &paths.metadata_root,
        &paths.registry_dir,
    ] {
        fs::create_dir_all(directory).map_err(|error| {
            SandboxError::internal(format!(
                "cannot create sandbox directory {}: {error}",
                directory.display()
            ))
        })?;
    }
    let identity_sid = crate::launcher::token_sid(identity_token)
        .map_err(|error| SandboxError::internal(error.message))?;
    for plan in storage_acl_plan(&paths, &appcontainer.package_sid, &identity_sid, owner_sid) {
        apply_sddl_plan(&plan)?;
    }
    apply_sddl_plan(&metadata_acl_plan(&paths.metadata_root))?;
    repair_low_integrity_descendants(&paths.package_root)?;
    let metadata = SandboxMetadata {
        schema_version: 1,
        appcontainer_name: appcontainer.name.clone(),
        package_sid: appcontainer.package_sid.clone(),
        package_root: appcontainer.folder.to_string_lossy().into_owned(),
        identity_sid: (profile.identity_mode == Some(IdentityMode::DedicatedUser))
            .then(|| identity_sid.clone()),
        granted_paths: Vec::new(),
        executable_grants: Vec::new(),
    };
    write_sandbox_metadata(store, &profile_guid, &metadata)?;
    Ok(SandboxStorage {
        appcontainer,
        paths,
    })
}

// ---------- Registry isolation helpers ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryHiveLocation {
    /// Dedicated user mode reads and writes the dedicated user's own hive.
    DedicatedUser { user_sid: String, root_path: String },
    /// Existing user mode uses a per-sandbox virtual hive file overlaid on host reads.
    VirtualHive { hive_file: String },
}

pub fn registry_hive_location(
    store: &Store,
    profile: &Profile,
) -> Result<RegistryHiveLocation, SandboxError> {
    match profile.identity_mode {
        Some(IdentityMode::DedicatedUser) => {
            if !profile.is_isolated() {
                return Err(SandboxError::policy(
                    "launcher-only profiles do not have isolated registry storage",
                ));
            }
            let user_sid = profile.dedicated_user_sid.clone().ok_or_else(|| {
                SandboxError::policy("dedicated user SID is not recorded for the profile")
            })?;
            let root_path = format!(r"HKU\{user_sid}");
            Ok(RegistryHiveLocation::DedicatedUser {
                user_sid,
                root_path,
            })
        }
        Some(IdentityMode::ExistingUser) => {
            if !profile.is_isolated() {
                return Err(SandboxError::policy(
                    "launcher-only profiles do not have isolated registry storage",
                ));
            }
            let profile_guid = normalize_profile_guid(profile);
            let hive_file = store.sandbox_registry_hive(&profile_guid);
            Ok(RegistryHiveLocation::VirtualHive {
                hive_file: hive_file.to_string_lossy().into_owned(),
            })
        }
        None => Err(SandboxError::policy(
            "launcher-only profiles do not have isolated registry storage",
        )),
    }
}

pub fn registry_broker_pipe_name(profile_guid: &str) -> String {
    let sanitized: String = profile_guid
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || character == '-' || character == '_' {
                character
            } else {
                '-'
            }
        })
        .collect();
    let sanitized = sanitized.trim_matches('-');
    let sanitized = if sanitized.is_empty() {
        "profile"
    } else {
        sanitized
    };
    format!(r"\\.\pipe\husk-registry-{sanitized}")
}

pub fn registry_broker_pipe_sddl(
    package_sid: &str,
    identity_sid: &str,
) -> Result<String, SandboxError> {
    if !valid_sddl_sid(package_sid) {
        return Err(SandboxError::internal("package SID is invalid"));
    }
    if !valid_sddl_sid(identity_sid) {
        return Err(SandboxError::internal("identity SID is invalid"));
    }
    Ok(format!(
        "D:PAI(A;;GA;;;S-1-5-18)(A;;GA;;;{identity_sid})(A;;GA;;;{package_sid})"
    ))
}

/// Deletes all virtual registry hive files for one sandbox. Idempotent.
pub fn delete_registry_hive_files(store: &Store, profile_guid: &str) -> Result<bool, SandboxError> {
    let registry_dir = store.sandbox_dir(profile_guid).join("registry");
    if !registry_dir.exists() {
        return Ok(false);
    }
    fs::remove_dir_all(&registry_dir).map_err(|error| {
        SandboxError::internal(format!("cannot delete registry hive files: {error}"))
    })?;
    Ok(true)
}

// ---------- Reset/delete cleanup ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupMode {
    Reset,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupStep {
    TerminateProcessTree,
    StopRegistryBroker,
    RevokeReadGrants,
    DeleteRegistryHive,
    DeletePackageFolder,
    DeleteAppContainerProfile,
    DeleteDedicatedUserProfile,
    DeleteWindowsUser,
}

pub fn cleanup_steps(
    mode: CleanupMode,
    identity_mode: Option<IdentityMode>,
    has_dedicated_account: bool,
    delete_user: bool,
) -> Vec<CleanupStep> {
    let _ = identity_mode;
    let mut steps = vec![
        CleanupStep::TerminateProcessTree,
        CleanupStep::StopRegistryBroker,
        CleanupStep::RevokeReadGrants,
        CleanupStep::DeleteRegistryHive,
        CleanupStep::DeletePackageFolder,
        CleanupStep::DeleteAppContainerProfile,
    ];
    if has_dedicated_account && mode == CleanupMode::Delete && delete_user {
        steps.push(CleanupStep::DeleteDedicatedUserProfile);
        steps.push(CleanupStep::DeleteWindowsUser);
    }
    steps
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CleanupReport {
    pub completed: Vec<CleanupStep>,
    pub failed: Option<(CleanupStep, String)>,
    pub cleanup_required: bool,
    pub success: bool,
}

/// Runs cleanup steps in order. Any failure leaves cleanup_required set and reports no success.
pub fn execute_cleanup<F>(steps: &[CleanupStep], mut run: F) -> CleanupReport
where
    F: FnMut(CleanupStep) -> Result<(), String>,
{
    let mut report = CleanupReport {
        success: false,
        cleanup_required: true,
        ..CleanupReport::default()
    };
    for step in steps {
        match run(*step) {
            Ok(()) => report.completed.push(*step),
            Err(message) => {
                report.failed = Some((*step, message));
                return report;
            }
        }
    }
    report.success = true;
    report.cleanup_required = false;
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir()
                .join(format!("husk-sandbox-{tag}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_le_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn write_le_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_le_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn write_pe_name(section: &mut [u8], cursor: &mut usize, base_rva: u32, name: &str) -> u32 {
        let rva = base_rva + *cursor as u32;
        section[*cursor..*cursor + name.len()].copy_from_slice(name.as_bytes());
        section[*cursor + name.len()] = 0;
        *cursor += name.len() + 1;
        rva
    }

    fn write_pe_fixture(
        path: &Path,
        pe32_plus: bool,
        imports: &[&str],
        delay_imports: &[(&str, bool)],
    ) {
        let pe_offset = 0x40usize;
        let (magic, machine, optional_size, rva_count_offset, directory_offset, image_base_offset) =
            if pe32_plus {
                (0x20bu16, 0x8664u16, 240usize, 108usize, 112usize, 24usize)
            } else {
                (0x10bu16, 0x014cu16, 224usize, 92usize, 96usize, 28usize)
            };
        let image_base = 0x1000_0000u64;
        let section_rva = 0x1000u32;
        let section_raw = 0x400usize;
        let mut section = vec![0u8; 0x1000];
        let import_table_size = (imports.len() + 1) * 20;
        let delay_table_offset = import_table_size;
        let delay_table_size = (delay_imports.len() + 1) * 32;
        let mut name_cursor = delay_table_offset + delay_table_size;
        for (index, name) in imports.iter().enumerate() {
            let rva = write_pe_name(&mut section, &mut name_cursor, section_rva, name);
            write_le_u32(&mut section, index * 20 + 12, rva);
        }
        for (index, (name, rva_form)) in delay_imports.iter().enumerate() {
            let rva = write_pe_name(&mut section, &mut name_cursor, section_rva, name);
            let descriptor = delay_table_offset + index * 32;
            if *rva_form {
                write_le_u32(&mut section, descriptor, 1);
                write_le_u32(&mut section, descriptor + 4, rva);
            } else {
                write_le_u32(&mut section, descriptor + 4, image_base as u32 + rva);
            }
        }
        let mut file = vec![0u8; section_raw + section.len()];
        file[..2].copy_from_slice(b"MZ");
        write_le_u32(&mut file, 0x3c, pe_offset as u32);
        file[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
        let coff = pe_offset + 4;
        write_le_u16(&mut file, coff, machine);
        write_le_u16(&mut file, coff + 2, 1);
        write_le_u16(&mut file, coff + 16, optional_size as u16);
        let optional = pe_offset + 24;
        write_le_u16(&mut file, optional, magic);
        if pe32_plus {
            write_le_u64(&mut file, optional + image_base_offset, image_base);
        } else {
            write_le_u32(&mut file, optional + image_base_offset, image_base as u32);
        }
        write_le_u32(&mut file, optional + rva_count_offset, 16);
        if !imports.is_empty() {
            write_le_u32(&mut file, optional + directory_offset + 8, section_rva);
            write_le_u32(
                &mut file,
                optional + directory_offset + 12,
                import_table_size as u32,
            );
        }
        if !delay_imports.is_empty() {
            write_le_u32(
                &mut file,
                optional + directory_offset + 13 * 8,
                section_rva + delay_table_offset as u32,
            );
            write_le_u32(
                &mut file,
                optional + directory_offset + 13 * 8 + 4,
                delay_table_size as u32,
            );
        }
        let section_header = optional + optional_size;
        write_le_u32(&mut file, section_header + 8, section.len() as u32);
        write_le_u32(&mut file, section_header + 12, section_rva);
        write_le_u32(&mut file, section_header + 16, section.len() as u32);
        write_le_u32(&mut file, section_header + 20, section_raw as u32);
        file[section_raw..].copy_from_slice(&section);
        fs::write(path, file).unwrap();
    }

    fn fake_read_predicate(protected: Vec<PathBuf>) -> impl Fn(&Path) -> bool {
        let protected: HashSet<String> = protected
            .iter()
            .map(|path| canonical_path_string(path).to_ascii_lowercase())
            .collect();
        move |path: &Path| !protected.contains(&canonical_path_string(path).to_ascii_lowercase())
    }

    fn expected_protected(paths: &[&Path]) -> Vec<String> {
        let mut values: Vec<String> = paths
            .iter()
            .map(|path| canonical_path_string(path))
            .collect();
        values.sort_by(|left, right| {
            left.to_ascii_lowercase()
                .cmp(&right.to_ascii_lowercase())
                .then_with(|| left.cmp(right))
        });
        values.dedup_by(|left, right| left.eq_ignore_ascii_case(right));
        values
    }

    #[test]
    fn pe_parser_reads_delay_imports() {
        for pe32_plus in [false, true] {
            let temp = TempDir::new("delay-parse");
            let path = temp.0.join(if pe32_plus { "plus.dll" } else { "pe32.dll" });
            write_pe_fixture(
                &path,
                pe32_plus,
                &["static.dll"],
                &[("rva-delay.dll", true), ("va-delay.dll", false)],
            );
            let info = parse_pe_info(&path).expect("synthetic fixture parses");
            assert_eq!(info.imports, vec!["static.dll".to_string()]);
            assert_eq!(
                info.delay_imports,
                vec!["rva-delay.dll".to_string(), "va-delay.dll".to_string()]
            );
        }
    }

    #[test]
    fn detection_finds_static_import_in_app_directory() {
        let temp = TempDir::new("static-import");
        let executable = temp.0.join("app.exe");
        let dependency = temp.0.join("husk-static-dep.dll");
        write_pe_fixture(&executable, false, &["husk-static-dep.dll"], &[]);
        write_pe_fixture(&dependency, false, &[], &[]);
        let allows_read = fake_read_predicate(vec![dependency.clone()]);
        let result = detect_protected_runtime_dependencies(&executable, &allows_read);
        assert_eq!(result, expected_protected(&[&dependency]));
    }

    #[test]
    fn detection_finds_delay_import_in_app_directory() {
        let temp = TempDir::new("delay-import");
        let executable = temp.0.join("app.exe");
        let dependency = temp.0.join("husk-delay-dep.dll");
        write_pe_fixture(&executable, false, &[], &[("husk-delay-dep.dll", true)]);
        write_pe_fixture(&dependency, false, &[], &[]);
        let allows_read = fake_read_predicate(vec![dependency.clone()]);
        let result = detect_protected_runtime_dependencies(&executable, &allows_read);
        assert_eq!(result, expected_protected(&[&dependency]));
    }

    #[test]
    fn detection_follows_transitive_import_through_app_directory_dll() {
        let temp = TempDir::new("transitive-import");
        let executable = temp.0.join("app.exe");
        let middle = temp.0.join("husk-middle.dll");
        let leaf = temp.0.join("husk-leaf.dll");
        write_pe_fixture(&executable, false, &["husk-middle.dll"], &[]);
        write_pe_fixture(&middle, false, &["husk-leaf.dll"], &[]);
        write_pe_fixture(&leaf, false, &[], &[]);
        let allows_read = fake_read_predicate(vec![leaf.clone()]);
        let result = detect_protected_runtime_dependencies(&executable, &allows_read);
        assert_eq!(result, expected_protected(&[&leaf]));
    }

    #[test]
    fn detection_parses_imports_of_protected_dll() {
        let temp = TempDir::new("protected-import");
        let executable = temp.0.join("app.exe");
        let protected = temp.0.join("husk-protected");
        let hidden = temp.0.join("husk-hidden");
        write_pe_fixture(&executable, false, &["husk-protected"], &[]);
        write_pe_fixture(&protected, false, &["husk-hidden"], &[]);
        write_pe_fixture(&hidden, false, &[], &[]);
        let allows_read = fake_read_predicate(vec![protected.clone(), hidden.clone()]);
        let result = detect_protected_runtime_dependencies(&executable, &allows_read);
        assert_eq!(result, expected_protected(&[&protected, &hidden]));
    }

    #[test]
    fn appcontainer_profile_naming_is_stable_and_bounded() {
        assert_eq!(appcontainer_profile_name("ABC-123"), "HuskSandbox.abc-123");
        assert_eq!(appcontainer_profile_name("my guid"), "HuskSandbox.my-guid");
        assert_eq!(appcontainer_profile_name(""), "HuskSandbox.profile");
        assert_eq!(appcontainer_profile_name("..."), "HuskSandbox.profile");
        let long = appcontainer_profile_name(&"a".repeat(100));
        assert!(long.len() <= 64);
        assert!(long.starts_with("HuskSandbox."));
        // Deterministic for the same input.
        assert_eq!(
            appcontainer_profile_name("guid-1"),
            appcontainer_profile_name("guid-1")
        );
        let candidates =
            appcontainer_name_candidates("HuskSandbox.fbaad2ad-8247-455d-b43e-70677d68e664");
        assert_eq!(
            candidates[0],
            "HuskSandbox.fbaad2ad-8247-455d-b43e-70677d68e664"
        );
        assert_eq!(
            candidates[1],
            "HuskSandbox.fbaad2ad-8247-455d-b43e-70677d68e664-r1"
        );
        let long_candidates =
            appcontainer_name_candidates(&appcontainer_profile_name(&"a".repeat(100)));
        assert!(long_candidates.iter().all(|name| name.len() <= 64));
    }

    #[test]
    fn vfs_path_confinement_rejects_traversal_unc_and_reparse() {
        let root = Path::new(r"C:\ProgramData\Husk\sandboxes\g1\home");

        // Allowed relative paths resolve under the root.
        assert_eq!(
            confine_sandbox_path(root, "docs/report.txt").unwrap(),
            root.join("docs").join("report.txt")
        );
        assert_eq!(confine_sandbox_path(root, "").unwrap(), root);
        assert_eq!(
            confine_sandbox_path(root, r"docs\report.txt").unwrap(),
            root.join("docs").join("report.txt")
        );

        // Parent traversal in any form is denied.
        for bad in [
            "..",
            "../outside",
            r"..\outside",
            "docs/../../outside",
            "docs/../..",
        ] {
            let error = confine_sandbox_path(root, bad).unwrap_err();
            assert_eq!(error.code, ErrorCode::VfsDenied, "path: {bad}");
        }

        // Absolute, drive-qualified, and UNC paths are denied.
        for bad in [
            "/etc/passwd",
            r"\Windows\System32",
            r"\\server\share\file",
            r"C:\Windows\System32\config\SAM",
            "C:/Users/owner/Documents",
        ] {
            let error = confine_sandbox_path(root, bad).unwrap_err();
            assert_eq!(error.code, ErrorCode::VfsDenied, "path: {bad}");
        }

        assert!(has_reparse_attribute(FILE_ATTRIBUTE_REPARSE_POINT));
        assert!(!has_reparse_attribute(0));
        assert!(!has_reparse_attribute(0x20));
    }

    #[test]
    fn vfs_list_import_delete_and_outside_root_rejection() {
        let temp = TempDir::new("vfs");
        let root = temp.0.join("sandbox");
        fs::create_dir_all(&root).unwrap();
        let outside = temp.0.join("outside.txt");
        fs::write(&outside, b"host secret").unwrap();

        // Import bytes into nested sandbox storage.
        vfs_import(&root, "docs/hello.txt", &outside).unwrap();
        assert_eq!(
            fs::read(root.join("docs").join("hello.txt")).unwrap(),
            b"host secret"
        );
        let entries = vfs_list(&root, "docs").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "hello.txt");
        assert!(!entries[0].is_dir);
        assert_eq!(entries[0].size, 11);

        // Outside-root and traversal targets are rejected for every operation.
        let escape = "../outside.txt";
        assert_eq!(
            vfs_list(&root, escape).unwrap_err().code,
            ErrorCode::VfsDenied
        );
        assert_eq!(
            vfs_import(&root, escape, &outside).unwrap_err().code,
            ErrorCode::VfsDenied
        );
        assert_eq!(
            vfs_delete(&root, escape).unwrap_err().code,
            ErrorCode::VfsDenied
        );
        // The root itself cannot be deleted through the VFS.
        assert_eq!(
            vfs_delete(&root, "").unwrap_err().code,
            ErrorCode::VfsDenied
        );
        // A relative source path is rejected and the host file stays unchanged.
        assert!(vfs_import(&root, "a.txt", Path::new("outside.txt")).is_err());
        assert_eq!(fs::read(&outside).unwrap(), b"host secret");

        // Delete removes only the sandbox entry.
        vfs_delete(&root, "docs/hello.txt").unwrap();
        assert!(!root.join("docs").join("hello.txt").exists());
        assert!(vfs_delete(&root, "docs/hello.txt").is_err());
        assert!(outside.exists());
    }

    #[test]
    fn vfs_text_read_write_and_validation() {
        let temp = TempDir::new("vfs-text");
        let root = temp.0.join("sandbox");
        fs::create_dir_all(root.join("docs")).unwrap();
        fs::write(root.join("docs").join("old.txt"), b"old content").unwrap();

        // UTF-8 read/write round trip.
        vfs_write_text(&root, "docs/notes.txt", "héllo\r\nworld").unwrap();
        assert_eq!(
            vfs_read_text(&root, "docs/notes.txt").unwrap(),
            "héllo\r\nworld"
        );

        // Empty, directory, traversal, root, and outside targets are rejected.
        for bad in ["", "   ", "docs", ".", "..", "../outside.txt", r"C:\x.txt"] {
            assert_eq!(
                vfs_read_text(&root, bad).unwrap_err().code,
                ErrorCode::VfsDenied,
                "read {bad}"
            );
            assert_eq!(
                vfs_write_text(&root, bad, "x").unwrap_err().code,
                ErrorCode::VfsDenied,
                "write {bad}"
            );
        }
        vfs_write_text(&root, "docs/new.txt", "new").unwrap();
        assert_eq!(vfs_read_text(&root, "docs/new.txt").unwrap(), "new");

        // Missing parent directory is not created.
        let error = vfs_write_text(&root, "missing/file.txt", "x").unwrap_err();
        assert_eq!(error.code, ErrorCode::NotFound);
        assert!(!root.join("missing").exists());

        // Oversized, NUL, and invalid UTF-8 content are rejected.
        let big = "a".repeat(VFS_EDIT_MAX_BYTES + 1);
        assert_eq!(
            vfs_write_text(&root, "docs/big.txt", &big)
                .unwrap_err()
                .code,
            ErrorCode::VfsDenied
        );
        assert!(!root.join("docs").join("big.txt").exists());
        assert_eq!(
            vfs_write_text(&root, "docs/nul.txt", "a\0b")
                .unwrap_err()
                .code,
            ErrorCode::VfsDenied
        );
        fs::write(root.join("docs").join("nul.bin"), b"a\0b").unwrap();
        assert_eq!(
            vfs_read_text(&root, "docs/nul.bin").unwrap_err().code,
            ErrorCode::VfsDenied
        );
        fs::write(root.join("docs").join("bad.bin"), [0xff, 0xfe]).unwrap();
        assert_eq!(
            vfs_read_text(&root, "docs/bad.bin").unwrap_err().code,
            ErrorCode::VfsDenied
        );
        fs::write(
            root.join("docs").join("big.txt"),
            vec![b'a'; VFS_EDIT_MAX_BYTES + 1],
        )
        .unwrap();
        assert_eq!(
            vfs_read_text(&root, "docs/big.txt").unwrap_err().code,
            ErrorCode::VfsDenied
        );
        // A file at the limit is still readable.
        let max = "b".repeat(VFS_EDIT_MAX_BYTES);
        vfs_write_text(&root, "docs/max.txt", &max).unwrap();
        assert_eq!(
            vfs_read_text(&root, "docs/max.txt").unwrap().len(),
            VFS_EDIT_MAX_BYTES
        );
    }

    #[test]
    fn vfs_text_failed_save_keeps_original_and_cleans_temp() {
        let temp = TempDir::new("vfs-text-atomic");
        let root = temp.0.join("sandbox");
        fs::create_dir_all(&root).unwrap();
        vfs_write_text(&root, "config.json", "original").unwrap();
        let destination = root.join("config.json");
        let original_permissions = fs::metadata(&destination).unwrap().permissions();
        let mut permissions = original_permissions.clone();
        permissions.set_readonly(true);
        fs::set_permissions(&destination, permissions).unwrap();

        // Replacing a read-only file fails, leaving the original and no temp file behind.
        let error = vfs_write_text(&root, "config.json", "changed").unwrap_err();
        assert_eq!(error.code, ErrorCode::Internal);
        assert_eq!(fs::read_to_string(&destination).unwrap(), "original");
        let leftovers: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".husk-tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "temp files left: {leftovers:?}");

        fs::set_permissions(&destination, original_permissions).unwrap();
    }

    #[test]
    fn vfs_text_limit_fits_ipc_frame() {
        use crate::ipc::{MAX_FRAME_BYTES, Request, Response, encode_frame};
        use serde_json::json;

        let worst_case = "\u{1}".repeat(VFS_EDIT_MAX_BYTES);
        let request = Request::new(
            1,
            "vfs_write",
            json!({"profile_id": "p", "path": "config.env", "content": worst_case.clone()}),
        );
        let response = Response::ok(1, json!({"content": worst_case}));
        assert!(encode_frame(&request).unwrap().len() <= MAX_FRAME_BYTES + 4);
        assert!(encode_frame(&response).unwrap().len() <= MAX_FRAME_BYTES + 4);
    }

    #[test]
    fn restricted_root_grants_are_rejected() {
        let restricted = default_restricted_roots(r"C:\Users\owner", r"C:\Users\other");
        // Restricted locations themselves and anything inside them are rejected.
        for path in [
            r"C:\Users\owner\AppData",
            r"C:\Users\owner\AppData\Roaming\Browser",
            r"C:\Users\owner\Documents",
            r"C:\Users\owner\Desktop",
            r"C:\Users\owner\Downloads",
            r"C:\Users\other\Documents",
            r"C:\Windows\System32\config",
            r"C:\ProgramData\Microsoft\Credentials",
        ] {
            let error = validate_permitted_path(path, &restricted).unwrap_err();
            assert_eq!(error.code, ErrorCode::PolicyFailed, "path: {path}");
        }
        // An ancestor that covers restricted roots is also rejected.
        for path in [
            r"C:\Users",
            r"C:\Users\owner",
            r"C:\Windows\System32",
            r"C:\",
        ] {
            assert!(
                validate_permitted_path(path, &restricted).is_err(),
                "path: {path}"
            );
        }
        // Approved read-only app/data directories outside restricted roots are accepted.
        let temp = TempDir::new("permitted");
        let allowed = temp.0.join("vendor").join("shared");
        fs::create_dir_all(&allowed).unwrap();
        let allowed_text = allowed.to_string_lossy().into_owned();
        validate_permitted_path(&allowed_text, &restricted).unwrap();
        let trailing = format!("{}/", allowed.to_string_lossy());
        validate_permitted_path(&trailing, &restricted).unwrap();
        // A single existing file is also a valid read-only grant, but files inside a
        // restricted root are still rejected.
        let file = temp.0.join("single.bin");
        fs::write(&file, b"x").unwrap();
        validate_permitted_path(&file.to_string_lossy(), &restricted).unwrap();
        let restricted_file = r"C:\Users\owner\Documents\secret.txt";
        let error = validate_permitted_path(restricted_file, &restricted).unwrap_err();
        assert_eq!(error.code, ErrorCode::PolicyFailed);
        let missing = temp.0.join("missing");
        assert!(validate_permitted_path(&missing.to_string_lossy(), &restricted).is_err());
        assert!(
            validate_permitted_path(&format!("{}.", temp.0.join("dot").display()), &restricted)
                .is_err()
        );
        // Relative and UNC paths are never permitted.
        assert!(validate_permitted_path(r"Shared\Docs", &restricted).is_err());
        assert!(validate_permitted_path(r"\\server\share", &restricted).is_err());
        assert!(
            validate_permitted_path(r"C:\Program Files\..\Users\owner\Documents", &restricted)
                .is_err()
        );

        // Launch-time verification fails closed for any restricted grant.
        let grants = vec![
            allowed_text.clone(),
            r"C:\Users\owner\Documents".to_string(),
        ];
        let error = validate_no_restricted_grants(&grants, &restricted).unwrap_err();
        assert_eq!(error.code, ErrorCode::PolicyFailed);
        validate_no_restricted_grants(&[allowed_text], &restricted).unwrap();
    }

    #[test]
    fn runtime_staging_copies_only_selected_dll_and_maps_it() {
        let temp = TempDir::new("runtime-stage");
        let package_root = temp.0.join("package");
        let runtime = temp.0.join("runtime").join("v2.0.50727");
        fs::create_dir_all(&runtime).unwrap();
        fs::write(runtime.join("mscorwks.dll"), b"clr").unwrap();
        fs::write(runtime.join("other.dll"), b"other").unwrap();
        let selected = vec![runtime.join("mscorwks.dll").to_string_lossy().into_owned()];
        let staging = stage_runtime_dlls(&package_root, &selected).unwrap();
        let map = fs::read_to_string(staging.map_file.unwrap()).unwrap();
        let lines: Vec<&str> = map.lines().collect();
        assert_eq!(lines.len(), 1);
        let (original, staged) = lines[0].split_once('|').unwrap();
        assert!(original.eq_ignore_ascii_case(&selected[0]));
        assert_eq!(fs::read(staged).unwrap(), b"clr");
        assert!(staged.ends_with("mscorwks.dll"));
        let staged_files: Vec<_> = fs::read_dir(package_root.join(".husk-runtime").join("dlls"))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(staged_files.len(), 1);
    }

    #[test]
    fn runtime_staging_disambiguates_duplicate_file_names() {
        let temp = TempDir::new("runtime-names");
        let package_root = temp.0.join("package");
        let first = temp.0.join("a").join("same.dll");
        let second = temp.0.join("b").join("same.dll");
        fs::create_dir_all(first.parent().unwrap()).unwrap();
        fs::create_dir_all(second.parent().unwrap()).unwrap();
        fs::write(&first, b"a").unwrap();
        fs::write(&second, b"b").unwrap();
        let selected = vec![
            first.to_string_lossy().into_owned(),
            second.to_string_lossy().into_owned(),
        ];
        let staging = stage_runtime_dlls(&package_root, &selected).unwrap();
        let map = fs::read_to_string(staging.map_file.unwrap()).unwrap();
        let targets: Vec<String> = map
            .lines()
            .map(|line| line.split_once('|').unwrap().1.to_string())
            .collect();
        assert_eq!(targets.len(), 2);
        assert_ne!(
            targets[0].to_ascii_lowercase(),
            targets[1].to_ascii_lowercase()
        );
        assert_eq!(fs::read(&targets[0]).unwrap(), b"a");
        assert_eq!(fs::read(&targets[1]).unwrap(), b"b");
    }

    #[test]
    fn pe_parser_reads_current_test_binary() {
        let executable = std::env::current_exe().unwrap();
        let info = parse_pe_info(&executable).expect("test binary is a PE image");
        assert_ne!(info.machine, 0);
    }

    #[test]
    fn executable_ancestors_cover_drive_root_without_the_immediate_parent() {
        let ancestors = executable_ancestor_directories(Path::new(r"E:\Rizki\saldo_monitor.exe"));
        assert_eq!(ancestors, vec![PathBuf::from(r"E:\")]);
        let ancestors = executable_ancestor_directories(Path::new(r"C:\Apps\Tool\tool.exe"));
        assert_eq!(
            ancestors,
            vec![PathBuf::from(r"C:\Apps"), PathBuf::from(r"C:\")]
        );
    }

    #[test]
    fn acl_grant_plans_grant_minimal_rights() {
        let metadata = Path::new(r"C:\ProgramData\Husk\sandboxes\g1");
        let package_root = Path::new(r"C:\Users\owner\AppData\Local\Packages\S-1-15-2-1\AC");
        let paths = sandbox_paths_from_package_root(package_root, metadata);
        let package_sid = "S-1-15-2-1-2-3";
        let identity_sid = "S-1-5-21-1-2-3-1001";
        let owner_sid = "S-1-5-21-9-8-7-2002";
        let plans = storage_acl_plan(&paths, package_sid, identity_sid, owner_sid);
        assert_eq!(plans.len(), 6);
        for plan in &plans {
            assert!(plan.protected);
            assert!(plan.low_integrity);
            assert_eq!(plan.owner_sid.as_deref(), Some(SYSTEM_SID));
            assert_eq!(plan.entries.len(), 4);
            assert!(
                plan.entries
                    .iter()
                    .any(|entry| entry.principal == identity_sid
                        && entry.rights == AclRights::FullControl)
            );
            assert!(plan.entries.iter().any(
                |entry| entry.principal == owner_sid && entry.rights == AclRights::FullControl
            ));
            let package_entry = plan
                .entries
                .iter()
                .find(|entry| entry.principal == package_sid)
                .unwrap();
            assert_eq!(package_entry.rights, AclRights::FullControl);
            assert_eq!(
                package_entry.inheritance,
                AclInheritance::ContainerAndObject
            );
            assert!(plan.entries.iter().any(
                |entry| entry.principal == SYSTEM_SID && entry.rights == AclRights::FullControl
            ));
            let sddl = acl_plan_to_sddl(plan).unwrap();
            assert!(sddl.starts_with("O:S-1-5-18D:P"));
            assert!(sddl.contains(package_sid));
            assert!(sddl.contains("(A;OICI;FA;;;S-1-5-18)"));
            assert!(sddl.ends_with(LOW_INTEGRITY_SDDL));
            assert!(sddl.contains("ML;OICI;NW;;;LW"));
            assert!(!sddl.contains("GW"));
        }

        let shared = storage_acl_plan(&paths, package_sid, identity_sid, identity_sid);
        assert_eq!(shared[0].entries.len(), 3);

        let metadata_plan = metadata_acl_plan(metadata);
        let sddl = acl_plan_to_sddl(&metadata_plan).unwrap();
        assert!(sddl.contains(ADMINISTRATORS_SID));
        assert!(!metadata_plan.low_integrity);
        assert!(!sddl.contains("S:(ML"));

        let permitted =
            permitted_read_acl_plan(r"C:\Program Files\Vendor\Shared", package_sid).unwrap();
        assert!(!permitted.protected);
        assert!(!permitted.low_integrity);
        assert_eq!(permitted.owner_sid, None);
        assert_eq!(permitted.entries.len(), 1);
        assert_eq!(permitted.entries[0].rights, AclRights::ReadExecute);
        assert_ne!(permitted.entries[0].rights, AclRights::FullControl);
        let sddl = acl_plan_to_sddl(&permitted).unwrap();
        assert_eq!(sddl, format!("D:(A;OICI;GRGX;;;{package_sid})"));
        assert!(!sddl.contains("FA"));
        assert!(!sddl.contains("GW"));

        // Invalid SIDs never reach SDDL.
        assert!(permitted_read_acl_plan(r"C:\Shared", "not-a-sid").is_err());
    }

    #[test]
    fn environment_path_mapping_uses_package_folders() {
        let package_root = Path::new(r"C:\Users\owner\AppData\Local\Packages\S-1-15-2-1\AC");
        let paths = sandbox_paths_from_package_root(
            package_root,
            Path::new(r"C:\ProgramData\Husk\sandboxes\g1"),
        );
        assert_eq!(paths.app_dir, package_root.join("app"));
        assert_eq!(paths.home, package_root.join("home"));
        assert_eq!(paths.appdata, package_root.join("appdata").join("roaming"));
        assert_eq!(
            paths.local_appdata,
            package_root.join("appdata").join("local")
        );
        assert_eq!(paths.temp, package_root.join("temp"));
        assert_eq!(
            paths.registry_hive,
            Path::new(r"C:\ProgramData\Husk\sandboxes\g1")
                .join("registry")
                .join("husk.hiv")
        );
        let env = environment_paths_for_package_root(package_root);
        assert_eq!(env.user_profile, paths.home.to_string_lossy());
        assert_eq!(env.appdata, paths.appdata.to_string_lossy());
        assert_eq!(env.local_appdata, paths.local_appdata.to_string_lossy());
        assert_eq!(env.temp, paths.temp.to_string_lossy());
        let overrides = sandbox_environment_overrides(package_root);
        assert_eq!(
            overrides
                .iter()
                .map(|(key, _)| key.as_str())
                .collect::<Vec<_>>(),
            vec!["USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"]
        );
        assert_eq!(overrides[0].1, env.user_profile);
        assert_eq!(overrides[1].1, env.appdata);
        assert_eq!(overrides[2].1, env.local_appdata);
        assert_eq!(overrides[3].1, env.temp);
        assert_eq!(overrides[4].1, env.temp);
    }

    #[test]
    fn registry_hive_selection_matches_identity_mode() {
        let temp = TempDir::new("hive");
        let store = Store::new(&temp.0);
        let mut dedicated = Profile {
            id: "p1".into(),
            name: "App".into(),
            executable: r"C:\App\app.exe".into(),
            app_id: "app".into(),
            process_names: vec!["app.exe".into()],
            helper_rules: vec![],
            launch_mode: crate::model::LaunchMode::Isolated,
            identity_mode: Some(IdentityMode::DedicatedUser),
            permitted_paths: vec![],
            runtime_dlls: vec![],
            network_policy: crate::model::NetworkPolicy::Allow,
            network_endpoints: vec![],
            applock: crate::model::AppLockConfig::default(),
            sandbox_guid: Some("guid-dedicated".into()),
            dedicated_user_name: Some("HuskSbx0aff007b".into()),
            dedicated_user_sid: Some("S-1-5-21-500".into()),
            cleanup_required: false,
        };
        let location = registry_hive_location(&store, &dedicated).unwrap();
        assert_eq!(
            location,
            RegistryHiveLocation::DedicatedUser {
                user_sid: "S-1-5-21-500".into(),
                root_path: r"HKU\S-1-5-21-500".into(),
            }
        );

        dedicated.identity_mode = Some(IdentityMode::ExistingUser);
        dedicated.sandbox_guid = Some("guid-shared".into());
        let location = registry_hive_location(&store, &dedicated).unwrap();
        match location {
            RegistryHiveLocation::VirtualHive { hive_file } => {
                assert!(hive_file.ends_with(r"guid-shared\registry\husk.hiv"));
                assert!(hive_file.starts_with(store.root().to_string_lossy().as_ref()));
            }
            other => panic!("expected virtual hive, got {other:?}"),
        }

        // Dedicated mode requires a recorded SID and never falls back to shared mode.
        dedicated.identity_mode = Some(IdentityMode::DedicatedUser);
        dedicated.dedicated_user_sid = None;
        let error = registry_hive_location(&store, &dedicated).unwrap_err();
        assert_eq!(error.code, ErrorCode::PolicyFailed);

        // Launcher-only profiles have no isolated registry storage.
        dedicated.launch_mode = crate::model::LaunchMode::LauncherOnly;
        dedicated.identity_mode = None;
        assert!(registry_hive_location(&store, &dedicated).is_err());

        // Broker pipe names are deterministic; the DACL must grant SYSTEM, the sandbox
        // identity (normal token SID), and the package SID (restricted token SID).
        assert_eq!(
            registry_broker_pipe_name("GUID-Shared"),
            r"\\.\pipe\husk-registry-guid-shared"
        );
        let sddl = registry_broker_pipe_sddl("S-1-15-2-1", "S-1-5-21-1-2-3-1001").unwrap();
        assert!(sddl.contains("(A;;GA;;;S-1-5-18)"));
        assert!(sddl.contains("(A;;GA;;;S-1-5-21-1-2-3-1001)"));
        assert!(sddl.contains("(A;;GA;;;S-1-15-2-1)"));
        assert!(!sddl.contains("BA"));
        assert!(registry_broker_pipe_sddl("bad)", "S-1-5-21-1").is_err());
        assert!(registry_broker_pipe_sddl("S-1-15-2-1", "bad)").is_err());
    }

    #[test]
    fn registry_hive_files_are_removed_on_cleanup() {
        let temp = TempDir::new("hive-cleanup");
        let store = Store::new(&temp.0);
        let registry = store.sandbox_dir("g1").join("registry");
        fs::create_dir_all(&registry).unwrap();
        fs::write(registry.join("husk.hiv"), b"hive").unwrap();
        fs::write(registry.join("husk.hiv.LOG"), b"log").unwrap();
        fs::write(store.sandbox_dir("g1").join("sandbox.json"), b"{}").unwrap();

        assert!(delete_registry_hive_files(&store, "g1").unwrap());
        assert!(!registry.exists());
        // Metadata directory itself is preserved here; reset/delete removes it separately.
        assert!(store.sandbox_dir("g1").join("sandbox.json").exists());
        // Idempotent when already absent.
        assert!(!delete_registry_hive_files(&store, "g1").unwrap());
    }

    #[test]
    fn reset_and_delete_step_lists_and_rollback() {
        let reset_dedicated = cleanup_steps(
            CleanupMode::Reset,
            Some(IdentityMode::DedicatedUser),
            true,
            false,
        );
        assert!(!reset_dedicated.contains(&CleanupStep::DeleteDedicatedUserProfile));
        assert!(!reset_dedicated.contains(&CleanupStep::DeleteWindowsUser));
        assert!(reset_dedicated.contains(&CleanupStep::DeleteRegistryHive));
        assert!(reset_dedicated.contains(&CleanupStep::DeletePackageFolder));

        let delete_dedicated = cleanup_steps(
            CleanupMode::Delete,
            Some(IdentityMode::DedicatedUser),
            true,
            true,
        );
        assert!(delete_dedicated.contains(&CleanupStep::DeleteWindowsUser));
        assert!(delete_dedicated.windows(2).any(|pair| pair
            == [
                CleanupStep::DeleteDedicatedUserProfile,
                CleanupStep::DeleteWindowsUser
            ]));

        // Delete without the explicit delete_user request preserves the Windows user.
        let delete_keep_user = cleanup_steps(
            CleanupMode::Delete,
            Some(IdentityMode::DedicatedUser),
            true,
            false,
        );
        assert!(!delete_keep_user.contains(&CleanupStep::DeleteWindowsUser));
        assert!(!delete_keep_user.contains(&CleanupStep::DeleteDedicatedUserProfile));

        // No dedicated account provisioned: no dedicated profile removal or user deletion.
        let reset_shared = cleanup_steps(
            CleanupMode::Reset,
            Some(IdentityMode::ExistingUser),
            false,
            false,
        );
        assert!(!reset_shared.contains(&CleanupStep::DeleteDedicatedUserProfile));
        assert!(!reset_shared.contains(&CleanupStep::DeleteWindowsUser));

        let shared = cleanup_steps(
            CleanupMode::Delete,
            Some(IdentityMode::ExistingUser),
            false,
            true,
        );
        assert!(!shared.contains(&CleanupStep::DeleteWindowsUser));
        assert!(!shared.contains(&CleanupStep::DeleteDedicatedUserProfile));
        assert!(shared.contains(&CleanupStep::DeleteAppContainerProfile));

        // A failure midway sets cleanup_required and reports no success.
        let mut seen = Vec::new();
        let report = execute_cleanup(&reset_dedicated, |step| {
            seen.push(step);
            if step == CleanupStep::DeletePackageFolder {
                Err("folder in use".to_string())
            } else {
                Ok(())
            }
        });
        assert!(!report.success);
        assert!(report.cleanup_required);
        assert_eq!(
            report.failed,
            Some((
                CleanupStep::DeletePackageFolder,
                "folder in use".to_string()
            ))
        );
        assert!(report.completed.contains(&CleanupStep::DeleteRegistryHive));
        assert!(
            !report
                .completed
                .contains(&CleanupStep::DeleteAppContainerProfile)
        );
        assert_eq!(seen.last().copied(), Some(CleanupStep::DeletePackageFolder));

        // Retrying all steps succeeds and clears cleanup_required.
        let retry = execute_cleanup(&reset_dedicated, |_| Ok(()));
        assert!(retry.success);
        assert!(!retry.cleanup_required);
        assert_eq!(retry.completed.len(), reset_dedicated.len());
        assert!(retry.failed.is_none());
    }

    fn file_dacl_sddl(path: &Path) -> String {
        use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
        use windows_sys::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
            SDDL_REVISION_1, SE_FILE_OBJECT,
        };
        use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
        let path_wide = crate::wide(&path.to_string_lossy());
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: valid path and out pointer; only the security descriptor is requested.
        let status = unsafe {
            GetNamedSecurityInfoW(
                path_wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut descriptor,
            )
        };
        assert_eq!(status, ERROR_SUCCESS);
        let mut text: windows_sys::core::PWSTR = std::ptr::null_mut();
        let mut length = 0u32;
        // SAFETY: descriptor came from GetNamedSecurityInfoW and text is an out pointer.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                &mut length,
            )
        };
        assert_ne!(ok, 0);
        let mut chars = 0usize;
        // SAFETY: text is a NUL-terminated UTF-16 allocation from LocalAlloc.
        let value = unsafe {
            while *text.add(chars) != 0 {
                chars += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(text, chars))
        };
        // SAFETY: allocations came from Win32 LocalAlloc APIs.
        unsafe {
            LocalFree(text as *mut core::ffi::c_void);
            LocalFree(descriptor);
        }
        value
    }

    #[test]
    fn permitted_file_acl_grant_does_not_touch_siblings() {
        use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_EXECUTE, FILE_GENERIC_READ};
        let temp = TempDir::new("file-grant");
        let target = temp.0.join("license.dat");
        let sibling = temp.0.join("sibling.txt");
        fs::write(&target, b"x").unwrap();
        fs::write(&sibling, b"y").unwrap();
        let package_sid = "S-1-15-2-9999-2";
        let rights = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        modify_permitted_dacl(&target, package_sid, false, false, rights).unwrap();
        let target_acl = file_dacl_sddl(&target);
        assert!(target_acl.contains(package_sid), "{target_acl}");
        let sibling_acl = file_dacl_sddl(&sibling);
        assert!(!sibling_acl.contains(package_sid), "{sibling_acl}");
        modify_permitted_dacl(&target, package_sid, true, false, rights).unwrap();
        let target_acl = file_dacl_sddl(&target);
        assert!(!target_acl.contains(package_sid), "{target_acl}");
        assert!(target.exists());
    }

    #[test]
    fn permitted_read_grant_covers_identity_sid_and_revokes_it() {
        let temp = TempDir::new("grant-sids");
        let permitted = temp.0.join("shared");
        fs::create_dir_all(&permitted).unwrap();
        let package_sid = "S-1-15-2-9999-1";
        let identity_sid = "S-1-5-21-1111111111-2222222222-3333333333-4444";
        apply_permitted_read_grant(
            &permitted.to_string_lossy(),
            package_sid,
            Some(identity_sid),
        )
        .unwrap();
        let sddl = file_dacl_sddl(&permitted);
        assert!(sddl.contains(package_sid), "{sddl}");
        assert!(sddl.contains(identity_sid), "{sddl}");
        revoke_permitted_read_grant(
            &permitted.to_string_lossy(),
            package_sid,
            Some(identity_sid),
        )
        .unwrap();
        let sddl = file_dacl_sddl(&permitted);
        assert!(!sddl.contains(package_sid), "{sddl}");
        assert!(!sddl.contains(identity_sid), "{sddl}");
    }

    #[test]
    fn directory_acl_grant_propagates_to_siblings_and_revokes() {
        use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_EXECUTE, FILE_GENERIC_READ};
        let temp = TempDir::new("executable-dir-grant");
        let app_dir = temp.0.join("app");
        fs::create_dir_all(&app_dir).unwrap();
        let executable = app_dir.join("App.exe");
        let sibling = app_dir.join("sibling.dll");
        fs::write(&executable, b"exe").unwrap();
        fs::write(&sibling, b"dll").unwrap();
        let package_sid = "S-1-15-2-9999-3";
        let rights = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        modify_permitted_dacl(&app_dir, package_sid, false, true, rights).unwrap();
        assert!(file_dacl_sddl(&executable).contains(package_sid));
        assert!(file_dacl_sddl(&sibling).contains(package_sid));
        modify_permitted_dacl(&app_dir, package_sid, true, true, rights).unwrap();
        assert!(!file_dacl_sddl(&executable).contains(package_sid));
        assert!(!file_dacl_sddl(&sibling).contains(package_sid));
    }

    #[test]
    fn metadata_without_identity_sid_deserializes_none() {
        let json = r#"{"schema_version":1,"appcontainer_name":"n","package_sid":"S-1-15-2-1","package_root":"C:\\p"}"#;
        let metadata: SandboxMetadata = serde_json::from_str(json).unwrap();
        assert_eq!(metadata.identity_sid, None);
        assert!(metadata.granted_paths.is_empty());
        assert!(metadata.executable_grants.is_empty());
    }

    #[test]
    fn executable_directory_allows_per_user_programs_only() {
        let temp = TempDir::new("execdir");
        let profile = temp.0.to_string_lossy().into_owned();
        let programs = temp
            .0
            .join("AppData")
            .join("Local")
            .join("Programs")
            .join("App");
        let documents = temp.0.join("Documents");
        fs::create_dir_all(&programs).unwrap();
        fs::create_dir_all(&documents).unwrap();
        let restricted = default_restricted_roots(&profile, r"C:\Users");
        assert!(
            validate_executable_directory(&programs.to_string_lossy(), &restricted, &profile)
                .is_ok()
        );
        assert!(
            validate_executable_directory(&documents.to_string_lossy(), &restricted, &profile)
                .is_err()
        );
    }
}
