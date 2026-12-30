use serde::{Deserialize, Serialize};

use std::path::Path;

/// Version written by this build. Unknown future versions are refused, never guessed.
pub const SCHEMA_VERSION: u32 = 1;

/// Profile IDs and sandbox GUIDs become directory names; require one safe component.
pub fn is_safe_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value != "."
        && value != ".."
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric() || character == '-' || character == '_'
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchMode {
    Isolated,
    LauncherOnly,
}

impl LaunchMode {
    pub fn label(self) -> &'static str {
        match self {
            LaunchMode::Isolated => "Isolated",
            LaunchMode::LauncherOnly => "Launcher-only",
        }
    }

    pub fn is_isolated(self) -> bool {
        matches!(self, LaunchMode::Isolated)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityMode {
    DedicatedUser,
    ExistingUser,
}

impl IdentityMode {
    pub fn label(self) -> &'static str {
        match self {
            IdentityMode::DedicatedUser => "Dedicated user",
            IdentityMode::ExistingUser => "Shared identity",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkPolicy {
    #[default]
    Allow,
    Block,
    Restrict,
}

impl NetworkPolicy {
    pub fn label(self) -> &'static str {
        match self {
            NetworkPolicy::Allow => "Allow",
            NetworkPolicy::Block => "Block",
            NetworkPolicy::Restrict => "Restrict",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointRule {
    pub protocol: TransportProtocol,
    /// IPv4/IPv6 address or CIDR prefix, validated when the profile is registered.
    pub remote: String,
    pub port: u16,
}

impl EndpointRule {
    pub fn validate(&self) -> Result<(), String> {
        let remote = self.remote.trim();
        if remote.is_empty() {
            return Err("network endpoint remote address is required".into());
        }
        if self.port == 0 {
            return Err("network endpoint port must be between 1 and 65535".into());
        }
        let address = remote.split('/').next().unwrap_or(remote);
        let ok = if let Some((prefix, bits)) = remote.split_once('/') {
            prefix.parse::<std::net::IpAddr>().is_ok()
                && bits
                    .parse::<u8>()
                    .map(|value| value <= if prefix.contains(':') { 128 } else { 32 })
                    .unwrap_or(false)
        } else {
            address.parse::<std::net::IpAddr>().is_ok()
        };
        if !ok {
            return Err(format!("network endpoint address is invalid: {remote}"));
        }
        Ok(())
    }
}

pub const DEFAULT_APPLOCK_TIMEOUT_MS: u64 = 5 * 60 * 1000;

fn default_applock_enabled_bool() -> bool {
    true
}

fn default_applock_enabled() -> bool {
    true
}

fn default_applock_timeout() -> u64 {
    DEFAULT_APPLOCK_TIMEOUT_MS
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppLockConfig {
    #[serde(default = "default_applock_enabled")]
    pub enabled: bool,
    #[serde(default = "default_applock_timeout")]
    pub idle_timeout_ms: u64,
}

impl Default for AppLockConfig {
    fn default() -> Self {
        Self {
            enabled: default_applock_enabled(),
            idle_timeout_ms: default_applock_timeout(),
        }
    }
}

impl AppLockConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.enabled && self.idle_timeout_ms == 0 {
            return Err("AppLock idle timeout must be greater than zero".into());
        }
        Ok(())
    }

    pub fn timeout_minutes(&self) -> u64 {
        self.idle_timeout_ms / 60_000
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperRule {
    pub name: String,
    #[serde(default)]
    pub path: Option<String>,
}

impl HelperRule {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("helper rule name is required".into());
        }
        if let Some(path) = &self.path
            && !Path::new(path).is_absolute()
        {
            return Err(format!("helper rule path must be absolute: {path}"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub executable: String,
    pub app_id: String,
    pub process_names: Vec<String>,
    #[serde(default)]
    pub helper_rules: Vec<HelperRule>,
    pub launch_mode: LaunchMode,
    #[serde(default)]
    pub identity_mode: Option<IdentityMode>,
    #[serde(default)]
    pub permitted_paths: Vec<String>,
    /// Protected runtime DLLs copied into sandbox storage and redirected by the shim.
    #[serde(default)]
    pub runtime_dlls: Vec<String>,
    #[serde(default)]
    pub network_policy: NetworkPolicy,
    #[serde(default)]
    pub network_endpoints: Vec<EndpointRule>,
    #[serde(default)]
    pub applock: AppLockConfig,
    /// Stable per-profile GUID used for sandbox storage, desktop, and AppContainer profiles.
    #[serde(default)]
    pub sandbox_guid: Option<String>,
    #[serde(default)]
    pub dedicated_user_name: Option<String>,
    #[serde(default)]
    pub dedicated_user_sid: Option<String>,
    #[serde(default)]
    pub cleanup_required: bool,
}

impl Profile {
    /// Registration gate (R1, R2, R6).
    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() {
            return Err("profile identifier is required".into());
        }
        if !is_safe_component(&self.id) {
            return Err("profile identifier must be a safe single path component".into());
        }
        if let Some(guid) = &self.sandbox_guid
            && !is_safe_component(guid)
        {
            return Err("sandbox GUID must be a safe single path component".into());
        }
        if self.name.trim().is_empty() {
            return Err("profile name is required".into());
        }
        if self.executable.trim().is_empty() {
            return Err("executable path is required".into());
        }
        if !Path::new(&self.executable).is_absolute() {
            return Err("executable path must be absolute".into());
        }
        if self.app_id.trim().is_empty() {
            return Err("application identifier is required".into());
        }
        if self.process_names.is_empty() {
            return Err("at least one expected process name is required".into());
        }
        if self.process_names.iter().any(|name| name.trim().is_empty()) {
            return Err("process names must not be empty".into());
        }
        for helper in &self.helper_rules {
            helper.validate()?;
        }
        match self.launch_mode {
            LaunchMode::Isolated => {
                if self.identity_mode.is_none() {
                    return Err("isolated profiles require an explicit identity mode".into());
                }
            }
            LaunchMode::LauncherOnly => {
                if self.identity_mode.is_some() {
                    return Err("launcher-only profiles must not select an identity mode".into());
                }
            }
        }
        for path in &self.permitted_paths {
            if !Path::new(path).is_absolute() {
                return Err(format!("permitted path must be absolute: {path}"));
            }
        }
        for path in &self.runtime_dlls {
            if !Path::new(path).is_absolute() {
                return Err(format!("runtime DLL must be absolute: {path}"));
            }
        }
        for endpoint in &self.network_endpoints {
            endpoint.validate()?;
        }
        self.applock.validate()?;
        Ok(())
    }

    pub fn is_isolated(&self) -> bool {
        self.launch_mode.is_isolated()
    }

    pub fn mode_badge(&self) -> &'static str {
        match self.launch_mode {
            LaunchMode::Isolated => "Isolated",
            LaunchMode::LauncherOnly => "Not isolated",
        }
    }

    pub fn identity_badge(&self) -> Option<&'static str> {
        if self.is_isolated() {
            self.identity_mode.map(IdentityMode::label)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceState {
    Running,
    Locked,
    Stopped,
    TerminatedUnauthorized,
}

impl InstanceState {
    pub fn label(self) -> &'static str {
        match self {
            InstanceState::Running => "Running",
            InstanceState::Locked => "Locked",
            InstanceState::Stopped => "Stopped",
            InstanceState::TerminatedUnauthorized => "Terminated as unauthorized",
        }
    }
}

/// Launch record persisted in `state/instances.json` and later appended to history (R28).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchRecord {
    pub instance_id: String,
    pub profile_id: String,
    pub owner_sid: String,
    pub session_id: u32,
    pub pid: u32,
    pub start_time: String,
    pub launch_mode: LaunchMode,
    pub identity_mode: Option<IdentityMode>,
    pub identity_sid: Option<String>,
    pub identity_name: Option<String>,
    pub appcontainer_sid: Option<String>,
    pub desktop_name: String,
    pub applock_idle_timeout_ms: u64,
    #[serde(default = "default_applock_enabled_bool")]
    pub applock_enabled: bool,
    pub state: InstanceState,
    #[serde(default)]
    pub terminal_status: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Instance {
    pub record: LaunchRecord,
    #[serde(default)]
    pub instance_number: u32,
    #[serde(default)]
    pub restart_required: bool,
}

impl Instance {
    pub fn is_locked(&self) -> bool {
        self.record.state == InstanceState::Locked
    }
}

/// Process-name memory of a removed profile so later launches are still unauthorized (R32).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovedProfile {
    pub profile_id: String,
    pub executable: String,
    pub process_names: Vec<String>,
}

fn default_system_components_version() -> String {
    "1".into()
}

fn default_api_bind() -> String {
    "127.0.0.1:8765".to_string()
}

fn validate_allowed_windows_users(users: &[String]) -> Result<(), String> {
    let mut normalized: Vec<String> = Vec::with_capacity(users.len());
    for user in users {
        let trimmed = user.trim();
        if trimmed.is_empty() {
            return Err("allowed Windows user names must not be empty".into());
        }
        if trimmed.len() > 256 || trimmed.chars().any(|c| c.is_control()) {
            return Err(format!("invalid allowed Windows user name: {trimmed}"));
        }
        if normalized
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(trimmed))
        {
            return Err(format!("duplicate allowed Windows user name: {trimmed}"));
        }
        normalized.push(trimmed.to_string());
    }
    Ok(())
}

pub fn validate_remote_base_url(value: &str) -> Result<(), String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(());
    }
    let Some(rest) = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
    else {
        return Err(
            "remote base URL must start with http:// or https://, for example https://vnc.example.com"
                .into(),
        );
    };
    if rest.is_empty()
        || rest
            .contains(|c: char| c.is_whitespace() || c.is_control() || matches!(c, '?' | '#' | '@'))
    {
        return Err(
            "remote base URL must be scheme://host[:port] without credentials, query, or fragment"
                .into(),
        );
    }
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() {
        return Err("remote base URL must include a host".into());
    }
    if authority.starts_with(':') || authority.ends_with(':') {
        return Err("remote base URL has an invalid port".into());
    }
    if rest.len() != authority.len() && !rest[authority.len() + 1..].trim_matches('/').is_empty() {
        return Err("remote base URL must not include a path".into());
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub schema_version: u32,
    pub owner_sid: String,
    #[serde(default)]
    pub profiles: Vec<Profile>,
    #[serde(default)]
    pub permitted_read_only_resources: Vec<String>,
    #[serde(default = "default_system_components_version")]
    pub system_components_version: String,
    #[serde(default = "default_api_bind")]
    pub api_bind: String,
    #[serde(default)]
    pub remote_base_url: String,
    #[serde(default)]
    pub allowed_windows_users: Vec<String>,
    #[serde(default)]
    pub remote_access_token: String,
    #[serde(default)]
    pub removed_profiles: Vec<RemovedProfile>,
}

impl Config {
    pub fn new(owner_sid: String) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            owner_sid,
            profiles: Vec::new(),
            permitted_read_only_resources: Vec::new(),
            system_components_version: default_system_components_version(),
            api_bind: default_api_bind(),
            remote_base_url: String::new(),
            allowed_windows_users: Vec::new(),
            remote_access_token: String::new(),
            removed_profiles: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(format!(
                "unsupported config schema version {}",
                self.schema_version
            ));
        }
        if self.owner_sid.trim().is_empty() {
            return Err("owner SID is required".into());
        }
        if crate::monitor::system_components_for_version(&self.system_components_version).is_none()
        {
            return Err(format!(
                "unsupported system component allowlist version {}",
                self.system_components_version
            ));
        }
        if self.api_bind.parse::<std::net::SocketAddr>().is_err() {
            return Err(
                "api_bind must be an IP address and port, for example 127.0.0.1:8765".into(),
            );
        }
        validate_remote_base_url(&self.remote_base_url)?;
        validate_allowed_windows_users(&self.allowed_windows_users)?;
        if !self.remote_access_token.is_empty()
            && (self.remote_access_token.len() < 32
                || !self
                    .remote_access_token
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err("remote_access_token must be at least 32 hexadecimal characters".into());
        }
        for profile in &self.profiles {
            profile.validate()?;
        }
        Ok(())
    }

    pub fn find_profile(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|profile| profile.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn isolated_profile() -> Profile {
        Profile {
            id: "p1".into(),
            name: "Browser".into(),
            executable: r"C:\Program Files\Browser\browser.exe".into(),
            app_id: "browser.app".into(),
            process_names: vec!["browser.exe".into()],
            helper_rules: vec![],
            launch_mode: LaunchMode::Isolated,
            identity_mode: Some(IdentityMode::DedicatedUser),
            permitted_paths: vec![],
            runtime_dlls: vec![],
            network_policy: NetworkPolicy::Block,
            network_endpoints: vec![],
            applock: AppLockConfig::default(),
            sandbox_guid: None,
            dedicated_user_name: None,
            dedicated_user_sid: None,
            cleanup_required: false,
        }
    }

    #[test]
    fn validates_required_registration_fields() {
        let mut profile = isolated_profile();
        profile.executable.clear();
        assert!(profile.validate().unwrap_err().contains("executable"));

        let mut profile = isolated_profile();
        profile.executable = "relative.exe".into();
        assert!(profile.validate().unwrap_err().contains("absolute"));

        let mut profile = isolated_profile();
        profile.app_id = "  ".into();
        assert!(
            profile
                .validate()
                .unwrap_err()
                .contains("application identifier")
        );

        let mut profile = isolated_profile();
        profile.process_names.clear();
        assert!(profile.validate().unwrap_err().contains("process name"));

        let mut profile = isolated_profile();
        profile.identity_mode = None;
        assert!(profile.validate().unwrap_err().contains("identity mode"));

        let mut profile = isolated_profile();
        profile.launch_mode = LaunchMode::LauncherOnly;
        profile.identity_mode = Some(IdentityMode::ExistingUser);
        assert!(profile.validate().unwrap_err().contains("launcher-only"));
    }

    #[test]
    fn validates_launcher_only_profile_and_defaults() {
        let mut profile = isolated_profile();
        profile.launch_mode = LaunchMode::LauncherOnly;
        profile.identity_mode = None;
        profile.validate().unwrap();
        assert_eq!(profile.mode_badge(), "Not isolated");
        assert_eq!(profile.identity_badge(), None);
        assert!(profile.applock.enabled);
        assert_eq!(profile.applock.idle_timeout_ms, 300_000);
        assert_eq!(profile.applock.timeout_minutes(), 5);
    }

    #[test]
    fn validates_identity_and_mode_labels() {
        let profile = isolated_profile();
        profile.validate().unwrap();
        assert_eq!(profile.mode_badge(), "Isolated");
        assert_eq!(profile.identity_badge(), Some("Dedicated user"));
        assert_eq!(IdentityMode::ExistingUser.label(), "Shared identity");
        assert_eq!(LaunchMode::LauncherOnly.label(), "Launcher-only");
        assert_eq!(NetworkPolicy::Restrict.label(), "Restrict");
    }

    #[test]
    fn validates_network_endpoints() {
        let rule = EndpointRule {
            protocol: TransportProtocol::Tcp,
            remote: "10.0.0.0/8".into(),
            port: 443,
        };
        rule.validate().unwrap();
        let bad = EndpointRule {
            protocol: TransportProtocol::Udp,
            remote: "not-an-address".into(),
            port: 53,
        };
        assert!(bad.validate().is_err());
        let bad_port = EndpointRule {
            protocol: TransportProtocol::Tcp,
            remote: "127.0.0.1".into(),
            port: 0,
        };
        assert!(bad_port.validate().is_err());
    }

    #[test]
    fn profile_and_config_json_round_trip() {
        let profile = isolated_profile();
        let json = serde_json::to_string(&profile).unwrap();
        let back: Profile = serde_json::from_str(&json).unwrap();
        assert_eq!(profile, back);

        let mut config = Config::new("S-1-5-21-1".into());
        config.profiles.push(profile);
        config.profiles[0].launch_mode = LaunchMode::LauncherOnly;
        config.profiles[0].identity_mode = None;
        config.removed_profiles.push(RemovedProfile {
            profile_id: "old".into(),
            executable: r"C:\Tools\old.exe".into(),
            process_names: vec!["old.exe".into()],
        });
        config.validate().unwrap();
        let json = serde_json::to_string(&config).unwrap();
        let back: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(config, back);
    }

    #[test]
    fn launch_record_json_round_trip() {
        let record = LaunchRecord {
            instance_id: "i1".into(),
            profile_id: "p1".into(),
            owner_sid: "S-1-5-21-1".into(),
            session_id: 1,
            pid: 4242,
            start_time: "2026-12-28T00:00:00Z".into(),
            launch_mode: LaunchMode::Isolated,
            identity_mode: Some(IdentityMode::ExistingUser),
            identity_sid: Some("S-1-5-21-1".into()),
            identity_name: Some("owner".into()),
            appcontainer_sid: Some("S-1-15-2-1".into()),
            desktop_name: "HuskSandbox-abc-1".into(),
            applock_idle_timeout_ms: 300_000,
            applock_enabled: true,
            state: InstanceState::Locked,
            terminal_status: None,
        };
        let json = serde_json::to_string(&record).unwrap();
        let back: LaunchRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(record, back);
    }
}
