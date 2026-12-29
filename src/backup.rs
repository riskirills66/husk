use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::{Store, replace_file};
use crate::model::Profile;
use crate::sandbox::{self, SandboxError, SandboxMetadata};

pub const BACKUP_MAGIC: &[u8; 8] = b"HUSKBKP1";
pub const BACKUP_SCHEMA_VERSION: u32 = 1;
pub const BACKUP_EXTENSION: &str = "huskbackup";
pub const PENDING_RESTORE_FILE: &str = "pending-restore.huskbackup";
const MAX_ENTRIES: usize = 200_000;
const RUNTIME_STAGING_DIR: &str = ".husk-runtime";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupEntry {
    /// Relative path from the sandbox package root, using `/` separators.
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    pub schema_version: u32,
    pub created_at: String,
    pub profile: Profile,
    #[serde(default)]
    pub metadata: Option<SandboxMetadata>,
    #[serde(default)]
    pub entries: Vec<BackupEntry>,
    #[serde(default)]
    pub registry_hive: bool,
    /// DPAPI LocalMachine blob for a dedicated sandbox user, never a plaintext password.
    #[serde(default)]
    pub secret_blob: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupSummary {
    pub path: String,
    pub profile_id: String,
    pub files: usize,
    pub directories: usize,
    pub bytes: u64,
    pub registry_hive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupExtraction {
    pub files: usize,
    pub directories: usize,
    pub bytes: u64,
    pub registry_hive: bool,
}

#[derive(Debug, Clone)]
pub struct BackupSpec<'a> {
    pub profile: &'a Profile,
    pub metadata: Option<&'a SandboxMetadata>,
    pub package_root: &'a Path,
    pub registry_hive: Option<&'a Path>,
    pub secret_blob: Option<String>,
}

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

fn temp_path(parent: &Path, stem: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    parent.join(format!(
        ".{stem}.{}.{}.tmp",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed) + nanos as u64
    ))
}

fn error(message: impl Into<String>) -> SandboxError {
    SandboxError::invalid(message)
}

fn invalid_archive(message: impl Into<String>) -> SandboxError {
    SandboxError::invalid(format!("invalid Husk backup: {}", message.into()))
}

fn is_reparse(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    fs::symlink_metadata(path)
        .map(|metadata| metadata.file_attributes() & sandbox::FILE_ATTRIBUTE_REPARSE_POINT != 0)
        .unwrap_or(false)
}

fn relative_entry_path(root: &Path, path: &Path) -> Result<String, SandboxError> {
    let relative = path.strip_prefix(root).map_err(|_| {
        SandboxError::internal(format!(
            "backup path escapes the sandbox root: {}",
            path.display()
        ))
    })?;
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
            Component::CurDir => {}
            _ => {
                return Err(SandboxError::vfs_denied(
                    "sandbox storage contains an unsupported path component",
                ));
            }
        }
    }
    if parts.is_empty() {
        return Err(SandboxError::internal(
            "cannot archive the sandbox root itself",
        ));
    }
    Ok(parts.join("/"))
}

fn collect_entries(
    root: &Path,
    directory: &Path,
    output: &mut Vec<BackupEntry>,
) -> Result<(), SandboxError> {
    let mut children: Vec<PathBuf> = fs::read_dir(directory)
        .map_err(|error| {
            SandboxError::internal(format!(
                "cannot list sandbox directory {}: {error}",
                directory.display()
            ))
        })?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()
        .map_err(|error| SandboxError::internal(error.to_string()))?;
    children.sort_by(|left, right| {
        left.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase()
            .cmp(
                &right
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_ascii_lowercase(),
            )
    });
    for path in children {
        if directory == root
            && path
                .file_name()
                .map(|name| name.eq_ignore_ascii_case(RUNTIME_STAGING_DIR))
                .unwrap_or(false)
        {
            continue;
        }
        if is_reparse(&path) {
            continue;
        }
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| SandboxError::internal(error.to_string()))?;
        let relative = relative_entry_path(root, &path)?;
        if metadata.is_dir() {
            output.push(BackupEntry {
                path: relative,
                is_dir: true,
                size: 0,
            });
            collect_entries(root, &path, output)?;
        } else if metadata.is_file() {
            output.push(BackupEntry {
                path: relative,
                is_dir: false,
                size: metadata.len(),
            });
        }
    }
    Ok(())
}

fn validate_manifest(manifest: &BackupManifest) -> Result<(), SandboxError> {
    if manifest.schema_version != BACKUP_SCHEMA_VERSION {
        return Err(invalid_archive(format!(
            "unsupported schema version {}",
            manifest.schema_version
        )));
    }
    manifest.profile.validate().map_err(error)?;
    if !manifest.profile.is_isolated() {
        return Err(error("only isolated sandboxes can be backed up"));
    }
    if manifest.entries.len() > MAX_ENTRIES {
        return Err(invalid_archive("too many entries"));
    }
    let mut seen = HashSet::with_capacity(manifest.entries.len());
    for entry in &manifest.entries {
        let parts = sandbox::validate_vfs_relative_path(&entry.path)?;
        if parts.is_empty() {
            return Err(invalid_archive("entry path is empty"));
        }
        if entry.is_dir && entry.size != 0 {
            return Err(invalid_archive("directory entry has a non-zero size"));
        }
        if !seen.insert(entry.path.to_ascii_lowercase()) {
            return Err(invalid_archive(format!(
                "duplicate entry path: {}",
                entry.path
            )));
        }
    }
    Ok(())
}

fn validate_backup_destination(path: &Path) -> Result<(), SandboxError> {
    if !path.is_absolute() {
        return Err(error("backup destination must be an absolute path"));
    }
    if path.is_dir() {
        return Err(error("backup destination must be a file path"));
    }
    if is_reparse(path) {
        return Err(error("backup destination must not be a reparse point"));
    }
    let parent = path
        .parent()
        .ok_or_else(|| error("backup destination has no parent directory"))?;
    if !parent.is_dir() {
        return Err(error("backup destination directory does not exist"));
    }
    Ok(())
}

/// Writes one `.huskbackup` VFS image containing the live sandbox tree, optional virtual
/// registry hive, profile definition, and dedicated-user DPAPI blob.
pub fn write_backup(
    spec: &BackupSpec<'_>,
    destination: &Path,
) -> Result<BackupSummary, SandboxError> {
    validate_backup_destination(destination)?;
    if !spec.package_root.is_absolute() || !spec.package_root.is_dir() {
        return Err(error(
            "sandbox storage is not initialized; launch the application once first",
        ));
    }
    if is_reparse(spec.package_root) {
        return Err(error("sandbox storage root must not be a reparse point"));
    }
    let mut entries = Vec::new();
    collect_entries(spec.package_root, spec.package_root, &mut entries)?;
    let registry_hive = spec.registry_hive.filter(|path| path.is_file());
    let manifest = BackupManifest {
        schema_version: BACKUP_SCHEMA_VERSION,
        created_at: crate::audit::rfc3339_utc(SystemTime::now()),
        profile: spec.profile.clone(),
        metadata: spec.metadata.cloned(),
        entries: entries.clone(),
        registry_hive: registry_hive.is_some(),
        secret_blob: spec.secret_blob.clone(),
    };
    validate_manifest(&manifest)?;
    let manifest_bytes = serde_json::to_vec(&manifest).map_err(|error| {
        SandboxError::internal(format!("cannot encode backup manifest: {error}"))
    })?;
    let parent = destination
        .parent()
        .ok_or_else(|| error("backup destination has no parent directory"))?;
    let temp = temp_path(parent, "husk-backup");
    let write_result = (|| -> Result<(usize, u64), SandboxError> {
        let file = File::create(&temp).map_err(|error| {
            SandboxError::internal(format!(
                "cannot create backup file {}: {error}",
                temp.display()
            ))
        })?;
        let mut writer = BufWriter::new(file);
        writer
            .write_all(BACKUP_MAGIC)
            .and_then(|_| writer.write_all(&(manifest_bytes.len() as u32).to_le_bytes()))
            .and_then(|_| writer.write_all(&manifest_bytes))
            .map_err(|error| SandboxError::internal(error.to_string()))?;
        let registry_len = registry_hive
            .map(|path| fs::metadata(path).map(|metadata| metadata.len()))
            .transpose()
            .map_err(|error| SandboxError::internal(error.to_string()))?
            .unwrap_or(0);
        writer
            .write_all(&registry_len.to_le_bytes())
            .map_err(|error| SandboxError::internal(error.to_string()))?;
        if let Some(registry_path) = registry_hive {
            let mut registry = File::open(registry_path)
                .map_err(|error| SandboxError::internal(error.to_string()))?;
            let copied = io::copy(&mut registry, &mut writer)
                .map_err(|error| SandboxError::internal(error.to_string()))?;
            if copied != registry_len {
                return Err(SandboxError::internal(
                    "virtual registry hive changed while backing up",
                ));
            }
        }
        let mut files = 0usize;
        let mut bytes = 0u64;
        for entry in &entries {
            if entry.is_dir {
                continue;
            }
            let source = sandbox::confine_sandbox_path(spec.package_root, &entry.path)?;
            let mut input = File::open(&source).map_err(|error| {
                SandboxError::internal(format!(
                    "cannot read sandbox file {}: {error}",
                    source.display()
                ))
            })?;
            let copied = io::copy(&mut (&mut input).take(entry.size), &mut writer)
                .map_err(|error| SandboxError::internal(error.to_string()))?;
            if copied != entry.size {
                return Err(SandboxError::internal(format!(
                    "sandbox file changed while backing up: {}",
                    entry.path
                )));
            }
            files += 1;
            bytes = bytes
                .checked_add(entry.size)
                .ok_or_else(|| SandboxError::internal("backup size overflow"))?;
        }
        writer
            .flush()
            .map_err(|error| SandboxError::internal(error.to_string()))?;
        if let Ok(file) = writer.into_inner() {
            let _ = file.sync_all();
        }
        Ok((files, bytes))
    })();
    match write_result {
        Ok((files, bytes)) => {
            replace_file(&temp, destination)
                .map_err(|error| SandboxError::internal(error.to_string()))?;
            Ok(BackupSummary {
                path: destination.to_string_lossy().into_owned(),
                profile_id: spec.profile.id.clone(),
                files,
                directories: entries.iter().filter(|entry| entry.is_dir).count(),
                bytes,
                registry_hive: manifest.registry_hive,
            })
        }
        Err(error) => {
            let _ = fs::remove_file(&temp);
            Err(error)
        }
    }
}

fn read_header(path: &Path) -> Result<(BufReader<File>, BackupManifest, u64), SandboxError> {
    if !path.is_absolute() {
        return Err(error("backup path must be absolute"));
    }
    if !path.is_file() {
        return Err(SandboxError::not_found("backup file not found"));
    }
    if is_reparse(path) {
        return Err(invalid_archive("backup path must not be a reparse point"));
    }
    let file = File::open(path)
        .map_err(|error| SandboxError::invalid(format!("cannot open backup file: {error}")))?;
    let mut reader = BufReader::new(file);
    let mut magic = [0u8; 8];
    reader
        .read_exact(&mut magic)
        .map_err(|_| invalid_archive("file is too short"))?;
    if &magic != BACKUP_MAGIC {
        return Err(invalid_archive("unrecognized magic header"));
    }
    let mut length = [0u8; 4];
    reader
        .read_exact(&mut length)
        .map_err(|_| invalid_archive("missing manifest length"))?;
    let manifest_len = u32::from_le_bytes(length) as usize;
    if manifest_len == 0 || manifest_len > 4 * 1024 * 1024 {
        return Err(invalid_archive("manifest length is out of range"));
    }
    let mut manifest_bytes = vec![0u8; manifest_len];
    reader
        .read_exact(&mut manifest_bytes)
        .map_err(|_| invalid_archive("manifest is truncated"))?;
    let manifest: BackupManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|error| invalid_archive(format!("manifest JSON is invalid: {error}")))?;
    validate_manifest(&manifest)?;
    let mut registry_length = [0u8; 8];
    reader
        .read_exact(&mut registry_length)
        .map_err(|_| invalid_archive("missing registry length"))?;
    let registry_len = u64::from_le_bytes(registry_length);
    if !manifest.registry_hive && registry_len != 0 {
        return Err(invalid_archive(
            "registry hive bytes present without manifest flag",
        ));
    }
    Ok((reader, manifest, registry_len))
}

fn expected_file_len(
    reader: &mut BufReader<File>,
    manifest: &BackupManifest,
    registry_len: u64,
) -> Result<u64, SandboxError> {
    let position = reader
        .stream_position()
        .map_err(|error| SandboxError::internal(error.to_string()))?;
    let mut total = position
        .checked_add(registry_len)
        .ok_or_else(|| invalid_archive("archive length overflow"))?;
    for entry in &manifest.entries {
        if !entry.is_dir {
            total = total
                .checked_add(entry.size)
                .ok_or_else(|| invalid_archive("archive length overflow"))?;
        }
    }
    Ok(total)
}

/// Validates the archive header, manifest, paths, and exact file length without extracting it.
pub fn read_manifest(path: &Path) -> Result<BackupManifest, SandboxError> {
    let (mut reader, manifest, registry_len) = read_header(path)?;
    let expected = expected_file_len(&mut reader, &manifest, registry_len)?;
    let actual = fs::metadata(path)
        .map_err(|error| SandboxError::invalid(error.to_string()))?
        .len();
    if actual != expected {
        return Err(invalid_archive("archive length does not match manifest"));
    }
    Ok(manifest)
}

fn extract_to_path(
    reader: &mut BufReader<File>,
    size: u64,
    destination: &Path,
) -> Result<(), SandboxError> {
    let destination_parent = destination
        .parent()
        .ok_or_else(|| error("extraction destination has no parent directory"))?;
    fs::create_dir_all(destination_parent).map_err(|error| {
        SandboxError::internal(format!(
            "cannot create extraction directory {}: {error}",
            destination_parent.display()
        ))
    })?;
    let temp = temp_path(destination_parent, "husk-restore");
    let result = (|| -> Result<(), SandboxError> {
        let mut output = File::create(&temp).map_err(|error| {
            SandboxError::internal(format!(
                "cannot create restored file {}: {error}",
                temp.display()
            ))
        })?;
        let copied = io::copy(&mut reader.by_ref().take(size), &mut output)
            .map_err(|error| SandboxError::internal(error.to_string()))?;
        if copied != size {
            return Err(invalid_archive("file data is truncated"));
        }
        output
            .sync_all()
            .map_err(|error| SandboxError::internal(error.to_string()))?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    replace_file(&temp, destination).map_err(|error| {
        let _ = fs::remove_file(&temp);
        SandboxError::internal(error.to_string())
    })
}

/// Extracts a backup's VFS tree into an empty/prepared sandbox package root and optionally its
/// virtual registry hive to a dedicated destination path.
pub fn extract_backup(
    backup_path: &Path,
    destination_root: &Path,
    registry_destination: Option<&Path>,
) -> Result<BackupExtraction, SandboxError> {
    let (mut reader, manifest, registry_len) = read_header(backup_path)?;
    let expected = expected_file_len(&mut reader, &manifest, registry_len)?;
    let actual = fs::metadata(backup_path)
        .map_err(|error| SandboxError::invalid(error.to_string()))?
        .len();
    if actual != expected {
        return Err(invalid_archive("archive length does not match manifest"));
    }
    if !destination_root.is_absolute() {
        return Err(error("extraction destination must be absolute"));
    }
    if is_reparse(destination_root) {
        return Err(SandboxError::vfs_denied(
            "extraction destination must not be a reparse point",
        ));
    }
    fs::create_dir_all(destination_root).map_err(|error| {
        SandboxError::internal(format!(
            "cannot create sandbox storage {}: {error}",
            destination_root.display()
        ))
    })?;
    if registry_len > 0 {
        let registry_destination = registry_destination.ok_or_else(|| {
            invalid_archive(
                "backup contains a registry hive but no registry destination was provided",
            )
        })?;
        extract_to_path(&mut reader, registry_len, registry_destination)?;
    }
    let mut files = 0usize;
    let mut directories = 0usize;
    let mut bytes = 0u64;
    for entry in &manifest.entries {
        let target = sandbox::confine_sandbox_path(destination_root, &entry.path)?;
        if entry.is_dir {
            if target.exists() && !target.is_dir() {
                return Err(SandboxError::vfs_denied(format!(
                    "restore target is not a directory: {}",
                    entry.path
                )));
            }
            if is_reparse(&target) {
                return Err(SandboxError::vfs_denied(format!(
                    "restore target is a reparse point: {}",
                    entry.path
                )));
            }
            fs::create_dir_all(&target).map_err(|error| {
                SandboxError::internal(format!(
                    "cannot create restored directory {}: {error}",
                    target.display()
                ))
            })?;
            directories += 1;
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)
                    .map_err(|error| SandboxError::internal(error.to_string()))?;
            }
            let target = sandbox::confine_sandbox_path(destination_root, &entry.path)?;
            if target.is_dir() {
                return Err(SandboxError::vfs_denied(format!(
                    "restore target is a directory: {}",
                    entry.path
                )));
            }
            if is_reparse(&target) {
                return Err(SandboxError::vfs_denied(format!(
                    "restore target is a reparse point: {}",
                    entry.path
                )));
            }
            extract_to_path(&mut reader, entry.size, &target)?;
            files += 1;
            bytes = bytes
                .checked_add(entry.size)
                .ok_or_else(|| invalid_archive("archive size overflow"))?;
        }
    }
    Ok(BackupExtraction {
        files,
        directories,
        bytes,
        registry_hive: registry_len > 0,
    })
}

pub fn pending_restore_path(store: &Store, profile_guid: &str) -> PathBuf {
    store.sandbox_dir(profile_guid).join(PENDING_RESTORE_FILE)
}

/// Copies a verified backup archive into the sandbox metadata root so the next launch can
/// materialize VFS files after `prepare_sandbox` creates the AppContainer package folder.
pub fn stage_pending_restore(
    store: &Store,
    profile_guid: &str,
    backup_path: &Path,
) -> Result<BackupManifest, SandboxError> {
    let manifest = read_manifest(backup_path)?;
    let root = sandbox::ensure_metadata_root(store, profile_guid)?;
    let destination = root.join(PENDING_RESTORE_FILE);
    if is_reparse(&destination) {
        return Err(SandboxError::vfs_denied(
            "pending restore path must not be a reparse point",
        ));
    }
    let temp = temp_path(&root, "pending-restore");
    if let Err(error) = fs::copy(backup_path, &temp) {
        let _ = fs::remove_file(&temp);
        return Err(SandboxError::internal(format!(
            "cannot stage backup for restore: {error}"
        )));
    }
    if let Err(error) = replace_file(&temp, &destination) {
        let _ = fs::remove_file(&temp);
        return Err(SandboxError::internal(error.to_string()));
    }
    Ok(manifest)
}

/// Applies a staged restore after the package root exists; returns the manifest when applied.
pub fn apply_pending_restore(
    store: &Store,
    profile: &Profile,
    package_root: &Path,
) -> Result<Option<BackupManifest>, SandboxError> {
    let profile_guid = sandbox::normalize_profile_guid(profile);
    let pending = pending_restore_path(store, &profile_guid);
    if !pending.is_file() {
        return Ok(None);
    }
    let manifest = read_manifest(&pending)?;
    if manifest.profile.id != profile.id {
        return Err(invalid_archive(format!(
            "pending restore belongs to profile {} not {}",
            manifest.profile.id, profile.id
        )));
    }
    let registry_destination = manifest
        .registry_hive
        .then(|| store.sandbox_registry_hive(&profile_guid));
    if let Some(path) = &registry_destination
        && let Some(parent) = path.parent()
    {
        fs::create_dir_all(parent).map_err(|error| SandboxError::internal(error.to_string()))?;
    }
    extract_backup(&pending, package_root, registry_destination.as_deref())?;
    fs::remove_file(&pending).map_err(|error| {
        SandboxError::internal(format!("cannot clear pending restore archive: {error}"))
    })?;
    Ok(Some(manifest))
}

pub fn default_backup_destination(store: &Store, profile: &Profile) -> PathBuf {
    let safe_id: String = profile
        .id
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || character == '-' || character == '_' {
                character
            } else {
                '-'
            }
        })
        .collect();
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    store
        .root()
        .join("backups")
        .join(format!("{safe_id}-{stamp}.{BACKUP_EXTENSION}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AppLockConfig, IdentityMode, LaunchMode, NetworkPolicy};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "husk-backup-test-{tag}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn profile() -> Profile {
        Profile {
            id: "app1".into(),
            name: "App".into(),
            executable: r"C:\Apps\App\app.exe".into(),
            app_id: "app".into(),
            process_names: vec!["app.exe".into()],
            helper_rules: Vec::new(),
            launch_mode: LaunchMode::Isolated,
            identity_mode: Some(IdentityMode::ExistingUser),
            permitted_paths: Vec::new(),
            runtime_dlls: Vec::new(),
            network_policy: NetworkPolicy::Allow,
            network_endpoints: Vec::new(),
            applock: AppLockConfig::default(),
            sandbox_guid: Some("guid-1".into()),
            dedicated_user_name: None,
            dedicated_user_sid: None,
            cleanup_required: false,
        }
    }

    #[test]
    fn backup_round_trip_preserves_files_directories_and_hive() {
        let temp = TempDir::new("roundtrip");
        let package = temp.0.join("package");
        fs::create_dir_all(package.join("app").join("empty")).unwrap();
        fs::create_dir_all(package.join(".husk-runtime")).unwrap();
        fs::write(package.join("app").join("config.con"), b"line=1\r\n").unwrap();
        fs::write(package.join(".husk-runtime").join("skip.dll"), b"skip").unwrap();
        let hive = temp.0.join("husk.hiv");
        fs::write(&hive, b"hive-bytes").unwrap();
        let backup = temp.0.join("app.huskbackup");
        let summary = write_backup(
            &BackupSpec {
                profile: &profile(),
                metadata: None,
                package_root: &package,
                registry_hive: Some(&hive),
                secret_blob: Some("00ff".into()),
            },
            &backup,
        )
        .unwrap();
        assert_eq!(summary.files, 1);
        assert_eq!(summary.directories, 2);
        assert_eq!(summary.bytes, 8);
        assert!(summary.registry_hive);
        let manifest = read_manifest(&backup).unwrap();
        assert_eq!(manifest.profile.id, "app1");
        assert_eq!(manifest.secret_blob.as_deref(), Some("00ff"));
        assert!(
            manifest
                .entries
                .iter()
                .all(|entry| !entry.path.starts_with(".husk-runtime"))
        );

        let restored = temp.0.join("restored");
        let restored_hive = temp.0.join("restored.hiv");
        let result = extract_backup(&backup, &restored, Some(&restored_hive)).unwrap();
        assert_eq!(result.files, 1);
        assert_eq!(result.directories, 2);
        assert_eq!(
            fs::read(restored.join("app").join("config.con")).unwrap(),
            b"line=1\r\n"
        );
        assert!(restored.join("app").join("empty").is_dir());
        assert_eq!(fs::read(&restored_hive).unwrap(), b"hive-bytes");
    }

    #[test]
    fn malformed_or_traversal_archives_are_rejected() {
        let temp = TempDir::new("invalid");
        let bad = temp.0.join("bad.huskbackup");
        fs::write(&bad, b"not a backup").unwrap();
        assert!(read_manifest(&bad).is_err());

        let package = temp.0.join("package");
        fs::create_dir_all(&package).unwrap();
        fs::write(package.join("file.txt"), b"x").unwrap();
        let backup = temp.0.join("ok.huskbackup");
        write_backup(
            &BackupSpec {
                profile: &profile(),
                metadata: None,
                package_root: &package,
                registry_hive: None,
                secret_blob: None,
            },
            &backup,
        )
        .unwrap();
        let mut bytes = fs::read(&backup).unwrap();
        let truncated = temp.0.join("truncated.huskbackup");
        bytes.pop();
        fs::write(&truncated, bytes).unwrap();
        assert!(read_manifest(&truncated).is_err());

        let mut manifest = read_manifest(&backup).unwrap();
        manifest.entries[0].path = "../escape".into();
        assert!(validate_manifest(&manifest).is_err());
    }

    #[test]
    fn pending_restore_is_staged_and_applied_for_matching_profile() {
        let temp = TempDir::new("pending");
        let store = Store::new(temp.0.join("store"));
        fs::create_dir_all(store.sandbox_dir("guid-1")).unwrap();
        let package = temp.0.join("package");
        fs::create_dir_all(package.join("app")).unwrap();
        fs::write(package.join("app").join("data.txt"), b"restored").unwrap();
        let backup = temp.0.join("app.huskbackup");
        write_backup(
            &BackupSpec {
                profile: &profile(),
                metadata: None,
                package_root: &package,
                registry_hive: None,
                secret_blob: None,
            },
            &backup,
        )
        .unwrap();
        let manifest = stage_pending_restore(&store, "guid-1", &backup).unwrap();
        assert_eq!(manifest.profile.id, "app1");
        assert!(pending_restore_path(&store, "guid-1").is_file());

        let fresh_package = temp.0.join("fresh");
        fs::create_dir_all(&fresh_package).unwrap();
        let applied = apply_pending_restore(&store, &profile(), &fresh_package)
            .unwrap()
            .expect("pending restore applied");
        assert_eq!(applied.profile.id, "app1");
        assert_eq!(
            fs::read(fresh_package.join("app").join("data.txt")).unwrap(),
            b"restored"
        );
        assert!(!pending_restore_path(&store, "guid-1").exists());
    }
}
