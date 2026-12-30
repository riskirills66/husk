use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::model::{Config, SCHEMA_VERSION};

pub const CONFIG_FILE: &str = "config.json";
pub const AUTH_FILE: &str = "auth.json";
pub const SECRETS_FILE: &str = "secrets.bin";
pub const INSTANCES_FILE: &str = "instances.json";
pub const HISTORY_FILE: &str = "history.jsonl";
pub const AUDIT_FILE: &str = "audit.jsonl";

#[derive(Debug)]
pub enum ConfigError {
    Io(io::Error),
    Json(serde_json::Error),
    Validation(String),
    UnsupportedSchema(u32),
    Missing(PathBuf),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Io(error) => write!(f, "io error: {error}"),
            ConfigError::Json(error) => write!(f, "json error: {error}"),
            ConfigError::Validation(message) => write!(f, "validation error: {message}"),
            ConfigError::UnsupportedSchema(version) => {
                write!(f, "unsupported config schema version {version}")
            }
            ConfigError::Missing(path) => write!(f, "missing file: {}", path.display()),
        }
    }
}

impl std::error::Error for ConfigError {}

impl From<io::Error> for ConfigError {
    fn from(value: io::Error) -> Self {
        ConfigError::Io(value)
    }
}

impl From<serde_json::Error> for ConfigError {
    fn from(value: serde_json::Error) -> Self {
        ConfigError::Json(value)
    }
}

/// `%ProgramData%\Husk`.
pub fn default_store_root() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("Husk")
}

#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn open_default() -> Self {
        Self::new(default_store_root())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn config_path(&self) -> PathBuf {
        self.root.join(CONFIG_FILE)
    }

    pub fn auth_path(&self) -> PathBuf {
        self.root.join(AUTH_FILE)
    }

    pub fn secrets_path(&self) -> PathBuf {
        self.root.join(SECRETS_FILE)
    }

    pub fn instances_path(&self) -> PathBuf {
        self.root.join("state").join(INSTANCES_FILE)
    }

    pub fn history_path(&self) -> PathBuf {
        self.root.join("state").join(HISTORY_FILE)
    }

    pub fn audit_path(&self) -> PathBuf {
        self.root.join("logs").join(AUDIT_FILE)
    }

    pub fn sandbox_dir(&self, profile_id: &str) -> PathBuf {
        self.root.join("sandboxes").join(profile_id)
    }

    pub fn sandbox_registry_hive(&self, profile_id: &str) -> PathBuf {
        self.sandbox_dir(profile_id)
            .join("registry")
            .join("husk.hiv")
    }

    pub fn ensure_layout(&self) -> io::Result<()> {
        fs::create_dir_all(&self.root)?;
        fs::create_dir_all(self.root.join("state"))?;
        fs::create_dir_all(self.root.join("logs"))?;
        fs::create_dir_all(self.root.join("sandboxes"))?;
        Ok(())
    }

    pub fn load_config(&self) -> Result<Config, ConfigError> {
        let path = self.config_path();
        if !path.exists() {
            return Err(ConfigError::Missing(path));
        }
        let config: Config = self.load_json(&path)?;
        if config.schema_version != SCHEMA_VERSION {
            return Err(ConfigError::UnsupportedSchema(config.schema_version));
        }
        config.validate().map_err(ConfigError::Validation)?;
        Ok(config)
    }

    pub fn save_config(&self, config: &Config) -> Result<(), ConfigError> {
        if config.schema_version != SCHEMA_VERSION {
            return Err(ConfigError::UnsupportedSchema(config.schema_version));
        }
        config.validate().map_err(ConfigError::Validation)?;
        self.save_json(&self.config_path(), config)
    }

    pub fn load_json<T: DeserializeOwned>(&self, path: &Path) -> Result<T, ConfigError> {
        let bytes = fs::read(path)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn save_json<T: Serialize>(&self, path: &Path, value: &T) -> Result<(), ConfigError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut bytes = serde_json::to_vec_pretty(value)?;
        bytes.push(b'\n');
        write_atomic(path, &bytes)?;
        Ok(())
    }
}

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn temp_sibling(path: &Path) -> PathBuf {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("husk");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(
        ".{name}.{}.{}.{}.tmp",
        std::process::id(),
        nanos,
        sequence
    ))
}

/// Write through a sibling temp file and replace atomically (crash-safe profile writes).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temp = temp_sibling(path);
    if let Err(error) = fs::write(&temp, bytes) {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    if let Err(error) = replace_file(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn replace_file(temp: &Path, destination: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    let from = crate::wide_opt(temp).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "temp path is not valid UTF-16")
    })?;
    let to = crate::wide_opt(destination).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination path is not valid UTF-16",
        )
    })?;
    // SAFETY: both paths are NUL-terminated UTF-16 buffers alive for the call.
    let result = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
pub(crate) fn replace_file(temp: &Path, destination: &Path) -> io::Result<()> {
    fs::rename(temp, destination)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AppLockConfig, IdentityMode, LaunchMode, NetworkPolicy, Profile};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir()
                .join(format!("husk-test-{tag}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn profile(id: &str) -> Profile {
        Profile {
            id: id.into(),
            name: "Notes".into(),
            executable: r"C:\Tools\notes.exe".into(),
            app_id: "notes.app".into(),
            process_names: vec!["notes.exe".into()],
            helper_rules: vec![],
            launch_mode: LaunchMode::Isolated,
            identity_mode: Some(IdentityMode::ExistingUser),
            permitted_paths: vec![],
            runtime_dlls: vec![],
            network_policy: NetworkPolicy::Allow,
            network_endpoints: vec![],
            applock: AppLockConfig::default(),
            sandbox_guid: None,
            dedicated_user_name: None,
            dedicated_user_sid: None,
            cleanup_required: false,
        }
    }

    #[test]
    fn layout_and_config_atomic_round_trip() {
        let temp = TempDir::new("config");
        let store = Store::new(&temp.0);
        store.ensure_layout().unwrap();
        assert!(store.audit_path().parent().unwrap().is_dir());
        assert!(
            store
                .sandbox_dir("p1")
                .starts_with(temp.0.join("sandboxes"))
        );

        let mut config = Config::new("S-1-5-21-42".into());
        config.profiles.push(profile("p1"));
        store.save_config(&config).unwrap();
        let loaded = store.load_config().unwrap();
        assert_eq!(loaded, config);

        config.profiles.push(profile("p2"));
        store.save_config(&config).unwrap();
        assert_eq!(store.load_config().unwrap().profiles.len(), 2);

        // No temp siblings left behind after atomic replace.
        let leftovers: Vec<_> = fs::read_dir(&temp.0)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn invalid_or_future_schema_is_refused() {
        let temp = TempDir::new("schema");
        let store = Store::new(&temp.0);
        fs::write(
            store.config_path(),
            br#"{"schema_version":99,"owner_sid":"S-1-5-21-42","profiles":[]}"#,
        )
        .unwrap();
        match store.load_config() {
            Err(ConfigError::UnsupportedSchema(99)) => {}
            other => panic!("expected unsupported schema, got {other:?}"),
        }

        let mut config = Config::new("S-1-5-21-42".into());
        config.schema_version = 99;
        assert!(matches!(
            store.save_config(&config),
            Err(ConfigError::UnsupportedSchema(99))
        ));

        let mut bad_profile = profile("p1");
        bad_profile.identity_mode = None;
        config.schema_version = SCHEMA_VERSION;
        config.profiles.push(bad_profile);
        assert!(matches!(
            store.save_config(&config),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_bind = Config::new("S-1-5-21-42".into());
        bad_bind.api_bind = "not-an-address".into();
        assert!(matches!(
            store.save_config(&bad_bind),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_base = Config::new("S-1-5-21-42".into());
        bad_base.remote_base_url = "vnc.example.com".into();
        assert!(matches!(
            store.save_config(&bad_base),
            Err(ConfigError::Validation(_))
        ));
        bad_base.remote_base_url = "https://vnc.example.com/path".into();
        assert!(matches!(
            store.save_config(&bad_base),
            Err(ConfigError::Validation(_))
        ));
        bad_base.remote_base_url = "https://vnc.example.com".into();
        assert!(store.save_config(&bad_base).is_ok());

        let mut bad_users = Config::new("S-1-5-21-42".into());
        bad_users.allowed_windows_users = vec!["".into()];
        assert!(matches!(
            store.save_config(&bad_users),
            Err(ConfigError::Validation(_))
        ));
        bad_users.allowed_windows_users = vec!["Admin".into(), "admin".into()];
        assert!(matches!(
            store.save_config(&bad_users),
            Err(ConfigError::Validation(_))
        ));
        bad_users.allowed_windows_users = vec!["PC\\Admin".into()];
        assert!(store.save_config(&bad_users).is_ok());
    }

    #[test]
    fn missing_config_reports_missing() {
        let temp = TempDir::new("missing");
        let store = Store::new(&temp.0);
        assert!(matches!(store.load_config(), Err(ConfigError::Missing(_))));
    }
}
