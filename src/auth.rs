use std::collections::HashMap;
use std::fmt;
use std::io;

use argon2::password_hash::{
    PasswordHash, PasswordHasher, PasswordVerifier, SaltString, errors::Error as PhcError,
};
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};

use crate::config::{ConfigError, Store};

/// Password bounds from the design: at least 12 Unicode scalar values, at most 256 bytes.
pub const MIN_PASSWORD_CHARS: usize = 12;
pub const MAX_PASSWORD_BYTES: usize = 256;

/// Argon2id parameters fixed by the design.
pub const ARGON2_MEMORY_KIB: u32 = 64 * 1024;
pub const ARGON2_TIME_COST: u32 = 3;
pub const ARGON2_PARALLELISM: u32 = 1;
pub const SALT_LEN: usize = 16;

pub const RATE_LIMIT_MAX_FAILURES: usize = 5;
pub const RATE_LIMIT_WINDOW_MS: u64 = 5 * 60 * 1000;
pub const RATE_LIMIT_BASE_COOLDOWN_MS: u64 = 30 * 1000;
pub const RATE_LIMIT_MAX_COOLDOWN_MS: u64 = 300 * 1000;

pub const AUTH_SCHEMA_VERSION: u32 = 1;

#[derive(Debug)]
pub enum AuthError {
    InvalidPassword(String),
    WrongPassword,
    NoPasswordConfigured,
    AlreadyConfigured,
    Phc(String),
    Io(io::Error),
    Config(ConfigError),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::InvalidPassword(message) => write!(f, "{message}"),
            AuthError::WrongPassword => write!(f, "password is incorrect"),
            AuthError::NoPasswordConfigured => {
                write!(f, "sandbox administrator password is not configured")
            }
            AuthError::AlreadyConfigured => {
                write!(f, "sandbox administrator password is already configured")
            }
            AuthError::Phc(error) => write!(f, "password hash error: {error}"),
            AuthError::Io(error) => write!(f, "io error: {error}"),
            AuthError::Config(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for AuthError {}

impl From<io::Error> for AuthError {
    fn from(value: io::Error) -> Self {
        AuthError::Io(value)
    }
}

impl From<ConfigError> for AuthError {
    fn from(value: ConfigError) -> Self {
        AuthError::Config(value)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthFile {
    pub schema_version: u32,
    /// Argon2id PHC string carrying the algorithm, parameters, 16-byte salt, and verifier.
    pub phc: String,
}

pub fn validate_password(password: &str) -> Result<(), AuthError> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(AuthError::InvalidPassword(format!(
            "password must contain at least {MIN_PASSWORD_CHARS} characters"
        )));
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(AuthError::InvalidPassword(format!(
            "password must not exceed {MAX_PASSWORD_BYTES} bytes"
        )));
    }
    Ok(())
}

fn random_bytes(buffer: &mut [u8]) -> Result<(), AuthError> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Security::Cryptography::{
            BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
        };
        // SAFETY: buffer is valid for writes of buffer.len() bytes and the flag requests the
        // system-preferred RNG, which accepts a null algorithm handle.
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status < 0 {
            return Err(AuthError::Phc(format!(
                "BCryptGenRandom failed with status {status:#x}"
            )));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        use std::io::Read;
        let mut file = std::fs::File::open("/dev/urandom")?;
        file.read_exact(buffer)?;
        Ok(())
    }
}

fn argon2() -> Result<Argon2<'static>, AuthError> {
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_TIME_COST,
        ARGON2_PARALLELISM,
        Some(32),
    )
    .map_err(|error| AuthError::Phc(error.to_string()))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

pub fn hash_password(password: &str) -> Result<String, AuthError> {
    validate_password(password)?;
    let mut salt = [0u8; SALT_LEN];
    random_bytes(&mut salt)?;
    let salt = SaltString::encode_b64(&salt).map_err(|error| AuthError::Phc(error.to_string()))?;
    let hash = argon2()?
        .hash_password(password.as_bytes(), &salt)
        .map_err(|error| AuthError::Phc(error.to_string()))?;
    Ok(hash.to_string())
}

pub fn verify_password(password: &str, phc: &str) -> Result<bool, AuthError> {
    let parsed =
        PasswordHash::new(phc).map_err(|error: PhcError| AuthError::Phc(error.to_string()))?;
    match Argon2::default().verify_password(password.as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(PhcError::Password) => Ok(false),
        Err(error) => Err(AuthError::Phc(error.to_string())),
    }
}

pub fn has_password(store: &Store) -> bool {
    store.auth_path().is_file()
}

pub fn load_auth(store: &Store) -> Result<Option<AuthFile>, AuthError> {
    let path = store.auth_path();
    if !path.exists() {
        return Ok(None);
    }
    let auth: AuthFile = store.load_json(&path)?;
    if auth.schema_version != AUTH_SCHEMA_VERSION {
        return Err(AuthError::Phc(format!(
            "unsupported auth schema version {}",
            auth.schema_version
        )));
    }
    Ok(Some(auth))
}

fn save_auth(store: &Store, phc: String) -> Result<(), AuthError> {
    store.save_json(
        &store.auth_path(),
        &AuthFile {
            schema_version: AUTH_SCHEMA_VERSION,
            phc,
        },
    )?;
    Ok(())
}

/// First-run setup: refused after `auth.json` exists.
pub fn setup_password(store: &Store, password: &str) -> Result<(), AuthError> {
    if store.auth_path().exists() {
        return Err(AuthError::AlreadyConfigured);
    }
    let phc = hash_password(password)?;
    store.ensure_layout()?;
    save_auth(store, phc)
}

/// Change requires the current password; the new verifier replaces the old one only on success.
pub fn change_password(store: &Store, current: &str, new: &str) -> Result<(), AuthError> {
    let auth = load_auth(store)?.ok_or(AuthError::NoPasswordConfigured)?;
    validate_password(new)?;
    if !verify_password(current, &auth.phc)? {
        return Err(AuthError::WrongPassword);
    }
    let phc = hash_password(new)?;
    save_auth(store, phc)
}

pub fn verify_stored_password(store: &Store, password: &str) -> Result<bool, AuthError> {
    let auth = load_auth(store)?.ok_or(AuthError::NoPasswordConfigured)?;
    verify_password(password, &auth.phc)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthPurpose {
    Management,
    Unlock,
}

#[derive(Debug, Clone)]
struct PurposeState {
    failures: Vec<u64>,
    cooldown_until: Option<u64>,
    next_cooldown_ms: u64,
}

impl PurposeState {
    fn new() -> Self {
        Self {
            failures: Vec::new(),
            cooldown_until: None,
            next_cooldown_ms: RATE_LIMIT_BASE_COOLDOWN_MS,
        }
    }
}

/// In-memory failure counter shared by management authentication and unlock.
#[derive(Debug, Clone)]
pub struct RateLimiter {
    states: HashMap<AuthPurpose, PurposeState>,
    max_failures: usize,
    window_ms: u64,
    max_cooldown_ms: u64,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            states: HashMap::new(),
            max_failures: RATE_LIMIT_MAX_FAILURES,
            window_ms: RATE_LIMIT_WINDOW_MS,
            max_cooldown_ms: RATE_LIMIT_MAX_COOLDOWN_MS,
        }
    }

    /// Returns `Err(remaining_seconds)` while a cooldown is active.
    pub fn check(&self, purpose: AuthPurpose, now_ms: u64) -> Result<(), u64> {
        let Some(state) = self.states.get(&purpose) else {
            return Ok(());
        };
        match state.cooldown_until {
            Some(until) if now_ms < until => Err(remaining_seconds(until, now_ms)),
            _ => Ok(()),
        }
    }

    /// Records a failed check. The fifth failure within the window starts a cooldown.
    pub fn record_failure(&mut self, purpose: AuthPurpose, now_ms: u64) -> Result<(), u64> {
        let max_cooldown_ms = self.max_cooldown_ms;
        let max_failures = self.max_failures;
        let window_ms = self.window_ms;
        let state = self.states.entry(purpose).or_insert_with(PurposeState::new);
        if let Some(until) = state.cooldown_until
            && now_ms < until
        {
            return Err(remaining_seconds(until, now_ms));
        }
        state.cooldown_until = None;
        state
            .failures
            .retain(|failed_at| now_ms.saturating_sub(*failed_at) <= window_ms);
        state.failures.push(now_ms);
        if state.failures.len() >= max_failures {
            let cooldown = state.next_cooldown_ms.min(max_cooldown_ms);
            state.failures.clear();
            state.cooldown_until = Some(now_ms.saturating_add(cooldown));
            state.next_cooldown_ms = cooldown.saturating_mul(2).min(max_cooldown_ms);
            return Err(cooldown / 1000);
        }
        Ok(())
    }

    /// A successful authentication of that purpose clears its counter and cooldown.
    pub fn record_success(&mut self, purpose: AuthPurpose) {
        self.states.remove(&purpose);
    }
}

fn remaining_seconds(until_ms: u64, now_ms: u64) -> u64 {
    until_ms.saturating_sub(now_ms).div_ceil(1000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Store;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir()
                .join(format!("husk-auth-{tag}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn password_length_rules() {
        assert!(validate_password("short").is_err());
        assert!(validate_password("elevenchars").is_err());
        assert!(validate_password("twelve chars").is_ok());
        let too_long = "a".repeat(MAX_PASSWORD_BYTES + 1);
        assert!(validate_password(&too_long).is_err());
        let max = "a".repeat(MAX_PASSWORD_BYTES);
        assert!(validate_password(&max).is_ok());
        // 12 Unicode scalar values, even with multi-byte characters.
        assert!(validate_password("éééééééééééé").is_ok());
    }

    #[test]
    fn argon2id_hash_and_verify() {
        let password = "correct horse battery";
        let phc = hash_password(password).unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"));
        // 16-byte salt encodes to 22 base64 characters without padding.
        let salt_part = phc.split('$').nth(4).unwrap();
        assert_eq!(salt_part.len(), 22);
        assert!(verify_password(password, &phc).unwrap());
        assert!(!verify_password("wrong password!!", &phc).unwrap());

        // Fresh salt each time.
        let other = hash_password(password).unwrap();
        assert_ne!(phc, other);
    }

    #[test]
    fn setup_once_and_change_requires_current() {
        let temp = TempDir::new("change");
        let store = Store::new(&temp.0);
        assert!(!has_password(&store));

        let first = "first password 123";
        setup_password(&store, first).unwrap();
        assert!(has_password(&store));
        assert!(matches!(
            setup_password(&store, "another password 1"),
            Err(AuthError::AlreadyConfigured)
        ));

        let raw = fs::read_to_string(store.auth_path()).unwrap();
        assert!(!raw.contains(first));
        assert!(!raw.contains("another password"));
        assert!(raw.contains("$argon2id$"));

        let second = "second password 456";
        assert!(matches!(
            change_password(&store, "wrong current pass", second),
            Err(AuthError::WrongPassword)
        ));
        assert!(verify_stored_password(&store, first).unwrap());

        change_password(&store, first, second).unwrap();
        assert!(!verify_stored_password(&store, first).unwrap());
        assert!(verify_stored_password(&store, second).unwrap());
        let raw = fs::read_to_string(store.auth_path()).unwrap();
        assert!(!raw.contains(second));
    }

    #[test]
    fn rate_limiter_cooldown_doubles_to_cap() {
        let mut limiter = RateLimiter::new();
        let now = 1_000_000u64;
        for attempt in 0..4 {
            assert!(
                limiter
                    .record_failure(AuthPurpose::Management, now + attempt)
                    .is_ok()
            );
            assert!(limiter.check(AuthPurpose::Management, now).is_ok());
        }
        // Fifth failure starts a 30-second cooldown.
        assert_eq!(
            limiter.record_failure(AuthPurpose::Management, now + 4),
            Err(30)
        );
        assert_eq!(limiter.check(AuthPurpose::Management, now + 4), Err(30));
        assert_eq!(
            limiter.check(AuthPurpose::Management, now + 4 + 9_999),
            Err(21)
        );
        assert!(
            limiter
                .check(AuthPurpose::Management, now + 4 + 30_000)
                .is_ok()
        );
        // Unlock purpose has its own independent counter.
        assert!(limiter.check(AuthPurpose::Unlock, now + 4).is_ok());

        // Next round doubles to 60 seconds.
        let mut t = now + 40_000;
        for _ in 0..4 {
            assert!(limiter.record_failure(AuthPurpose::Management, t).is_ok());
            t += 1;
        }
        assert_eq!(limiter.record_failure(AuthPurpose::Management, t), Err(60));

        // A success clears both the counter and the cooldown.
        limiter.record_success(AuthPurpose::Management);
        assert!(limiter.check(AuthPurpose::Management, t + 1).is_ok());

        // Keep failing rounds until the 300-second cap.
        let mut now = t + 10;
        let mut cooldowns = Vec::new();
        for _ in 0..8 {
            for _ in 0..4 {
                limiter
                    .record_failure(AuthPurpose::Management, now)
                    .unwrap();
                now += 1;
            }
            let remaining = limiter
                .record_failure(AuthPurpose::Management, now)
                .unwrap_err();
            cooldowns.push(remaining);
            now += remaining * 1000;
        }
        assert_eq!(cooldowns[0], 30);
        assert_eq!(cooldowns[1], 60);
        assert_eq!(cooldowns[2], 120);
        assert_eq!(cooldowns[3], 240);
        assert_eq!(cooldowns[4], 300);
        assert_eq!(*cooldowns.last().unwrap(), 300);
    }

    #[test]
    fn rate_limiter_window_expires() {
        let mut limiter = RateLimiter::new();
        let now = 0;
        for i in 0..4 {
            limiter
                .record_failure(AuthPurpose::Unlock, now + i)
                .unwrap();
        }
        // The old failures fall out of the 5-minute window before the fifth arrives.
        assert!(
            limiter
                .record_failure(AuthPurpose::Unlock, now + RATE_LIMIT_WINDOW_MS + 100)
                .is_ok()
        );
    }
}
