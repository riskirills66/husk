use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const AUDIT_MAX_BYTES: u64 = 10 * 1024 * 1024;
pub const AUDIT_KEEP_FILES: usize = 5;

const SECRET_KEYS: [&str; 8] = [
    "password",
    "current_password",
    "new_password",
    "passwd",
    "secret",
    "token",
    "contents",
    "file_contents",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventKind {
    Launch,
    Terminate,
    UnauthorizedTermination,
    AuthFailure,
    AuthSuccess,
    ProfileChange,
    IdentityChange,
    Backup,
    Restore,
    VfsBrowser,
    Remote,
    Cleanup,
    Lock,
    Unlock,
    SessionLock,
    Recovery,
    PolicyFailure,
    Unverified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp: String,
    pub actor: String,
    pub event: AuditEventKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub result: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_ms: Option<u64>,
}

impl AuditEvent {
    pub fn new(event: AuditEventKind, actor: impl Into<String>, result: impl Into<String>) -> Self {
        Self {
            timestamp: rfc3339_utc(SystemTime::now()),
            actor: actor.into(),
            event,
            profile_id: None,
            session_id: None,
            pid: None,
            result: result.into(),
            detail: None,
            idle_ms: None,
        }
    }

    pub fn profile(mut self, profile_id: impl Into<String>) -> Self {
        self.profile_id = Some(profile_id.into());
        self
    }

    pub fn session(mut self, session_id: u32) -> Self {
        self.session_id = Some(session_id);
        self
    }

    pub fn pid(mut self, pid: u32) -> Self {
        self.pid = Some(pid);
        self
    }

    pub fn detail(mut self, detail: impl AsRef<str>) -> Self {
        self.detail = Some(sanitize_detail(detail.as_ref()));
        self
    }

    pub fn idle_ms(mut self, idle_ms: u64) -> Self {
        self.idle_ms = Some(idle_ms);
        self
    }

    /// Applies redaction again so a manually built event can never persist secrets.
    pub fn sanitized(mut self) -> Self {
        self.detail = self.detail.map(|detail| sanitize_detail(&detail));
        self
    }
}

/// Removes password, token, and file-content values from free-form audit detail.
pub fn sanitize_detail(detail: &str) -> String {
    let flat = detail.replace(['\r', '\n'], " ");
    let mut parts: Vec<String> = Vec::new();
    let mut redact_next = false;
    for word in flat.split_whitespace() {
        if redact_next {
            parts.push("[redacted]".into());
            redact_next = false;
            if word.ends_with(':') {
                redact_next = true;
            }
            continue;
        }
        let lower = word.to_ascii_lowercase();
        let cleaned = lower.trim_matches(['"', '{', ',', '}']);
        let key = cleaned
            .split(['=', ':'])
            .next()
            .unwrap_or("")
            .trim_matches('"');
        if SECRET_KEYS.contains(&key) {
            let separator = if word.contains('=') {
                '='
            } else if word.contains(':') {
                ':'
            } else {
                parts.push("[redacted]".into());
                continue;
            };
            let trimmed = word.trim_end_matches([',', '}']);
            let suffix = &word[trimmed.len()..];
            let has_value = trimmed
                .rsplit_once(separator)
                .map(|(_, value)| !value.is_empty() && value != "\"")
                .unwrap_or(false);
            let key_text = trimmed
                .split_once(separator)
                .map(|(key_part, _)| key_part)
                .unwrap_or(key);
            if has_value {
                parts.push(format!("{key_text}{separator}[redacted]{suffix}"));
            } else {
                parts.push(word.to_string());
                if word.ends_with(':') {
                    redact_next = true;
                }
            }
        } else {
            parts.push(word.to_string());
        }
    }
    parts.join(" ")
}

/// UTC RFC 3339 timestamp without an external date/time crate.
pub fn rfc3339_utc(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let days = (seconds / 86_400) as i64;
    let time_of_day = seconds % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = if month <= 2 { year + 1 } else { year };
    let hour = time_of_day / 3_600;
    let minute = (time_of_day % 3_600) / 60;
    let second = time_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[derive(Debug)]
pub enum AuditError {
    Io(io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuditError::Io(error) => write!(f, "audit io error: {error}"),
            AuditError::Json(error) => write!(f, "audit json error: {error}"),
        }
    }
}

impl std::error::Error for AuditError {}

impl From<io::Error> for AuditError {
    fn from(value: io::Error) -> Self {
        AuditError::Io(value)
    }
}

impl From<serde_json::Error> for AuditError {
    fn from(value: serde_json::Error) -> Self {
        AuditError::Json(value)
    }
}

#[derive(Debug, Clone)]
pub struct AuditLog {
    path: PathBuf,
    max_bytes: u64,
    keep_files: usize,
}

impl AuditLog {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            max_bytes: AUDIT_MAX_BYTES,
            keep_files: AUDIT_KEEP_FILES,
        }
    }

    pub fn with_limits(path: impl Into<PathBuf>, max_bytes: u64, keep_files: usize) -> Self {
        Self {
            path: path.into(),
            max_bytes,
            keep_files: keep_files.max(1),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append-only, synchronized JSONL write with rotation. Never accepts secrets in detail.
    pub fn append(&self, event: &AuditEvent) -> Result<(), AuditError> {
        let event = event.clone().sanitized();
        let mut line = serde_json::to_vec(&event)?;
        line.push(b'\n');
        append_jsonl_rotated(&self.path, &line, self.max_bytes, self.keep_files)?;
        Ok(())
    }
}

/// Appends one complete JSONL line with size-based rotation, keeping `keep_files` rotated
/// files beside the active path. Used for the audit log and instance history.
pub fn append_jsonl_rotated(
    path: &Path,
    line: &[u8],
    max_bytes: u64,
    keep_files: usize,
) -> io::Result<()> {
    let keep_files = keep_files.max(1);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    rotate_if_needed(path, line.len() as u64, max_bytes, keep_files)?;
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line)?;
    file.sync_data()?;
    Ok(())
}

fn rotate_if_needed(
    path: &Path,
    incoming: u64,
    max_bytes: u64,
    keep_files: usize,
) -> io::Result<()> {
    let Ok(metadata) = fs::metadata(path) else {
        return Ok(());
    };
    if metadata.len().saturating_add(incoming) <= max_bytes {
        return Ok(());
    }
    let rotated_path = |index: usize| -> PathBuf {
        let mut name = path
            .file_name()
            .map(|name| name.to_os_string())
            .unwrap_or_default();
        name.push(format!(".{index}"));
        path.with_file_name(name)
    };
    let oldest = rotated_path(keep_files - 1);
    if oldest.exists() {
        let _ = fs::remove_file(&oldest);
    }
    for index in (1..keep_files.saturating_sub(1)).rev() {
        let from = rotated_path(index);
        let to = rotated_path(index + 1);
        if from.exists() {
            let _ = fs::remove_file(&to);
            fs::rename(&from, &to)?;
        }
    }
    if keep_files > 1 {
        let first = rotated_path(1);
        if first.exists() {
            let _ = fs::remove_file(&first);
        }
        fs::rename(path, &first)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir()
                .join(format!("husk-audit-{tag}-{}-{nanos}", std::process::id()));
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
    fn timestamp_is_rfc3339_utc() {
        assert_eq!(
            rfc3339_utc(UNIX_EPOCH + Duration::from_secs(0)),
            "1970-01-01T00:00:00Z"
        );
        assert_eq!(
            rfc3339_utc(UNIX_EPOCH + Duration::from_secs(1_767_000_000)),
            "2025-12-29T09:20:00Z"
        );
        // Leap day boundary.
        assert_eq!(
            rfc3339_utc(UNIX_EPOCH + Duration::from_secs(1_709_164_800)),
            "2024-02-29T00:00:00Z"
        );
    }

    #[test]
    fn detail_redaction_strips_secrets_and_file_contents() {
        let detail = sanitize_detail(
            "password=hunter2 file_contents=SECRET_DATA current_password: otherpass",
        );
        assert!(!detail.contains("hunter2"));
        assert!(!detail.contains("SECRET_DATA"));
        assert!(!detail.contains("otherpass"));
        assert!(detail.contains("password=[redacted]"));
        assert!(detail.contains("file_contents=[redacted]"));

        assert_eq!(
            sanitize_detail("launch blocked by policy"),
            "launch blocked by policy"
        );
        assert!(!sanitize_detail("line1\npassword=x\nline2").contains('\n'));

        // A manually constructed event is sanitized on append as well.
        let mut event = AuditEvent::new(AuditEventKind::AuthFailure, "system", "failed");
        event.detail = Some("password=leaked-secret".into());
        assert_eq!(event.sanitized().detail.unwrap(), "password=[redacted]");
    }

    #[test]
    fn append_writes_jsonl_fields() {
        let temp = TempDir::new("append");
        let log = AuditLog::new(temp.0.join("logs").join("audit.jsonl"));
        let event = AuditEvent::new(AuditEventKind::Launch, "S-1-5-21-1", "ok")
            .profile("p1")
            .session(1)
            .pid(4242)
            .detail("started")
            .idle_ms(0);
        log.append(&event).unwrap();
        log.append(
            &AuditEvent::new(AuditEventKind::AuthFailure, "S-1-5-21-1", "failed")
                .detail("password=secret"),
        )
        .unwrap();

        let content = fs::read_to_string(log.path()).unwrap();
        assert!(!content.contains("secret"));
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);
        let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["event"], "launch");
        assert_eq!(first["actor"], "S-1-5-21-1");
        assert_eq!(first["profile_id"], "p1");
        assert_eq!(first["session_id"], 1);
        assert_eq!(first["pid"], 4242);
        assert_eq!(first["result"], "ok");
        assert_eq!(first["detail"], "started");
        assert_eq!(first["idle_ms"], 0);
        assert!(first["timestamp"].as_str().unwrap().ends_with('Z'));
    }

    #[test]
    fn rotation_keeps_five_files_and_drops_oldest() {
        let temp = TempDir::new("rotate");
        let log = AuditLog::with_limits(temp.0.join("audit.jsonl"), 120, 5);
        for index in 0..12 {
            log.append(
                &AuditEvent::new(AuditEventKind::Cleanup, "system", "ok")
                    .detail(format!("event-number-{index:02}")),
            )
            .unwrap();
        }
        let mut files: Vec<String> = fs::read_dir(&temp.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        files.sort();
        assert_eq!(files.len(), 5, "current plus four rotated files: {files:?}");
        assert!(files.contains(&"audit.jsonl".to_string()));
        assert!(files.contains(&"audit.jsonl.4".to_string()));
        assert!(!files.contains(&"audit.jsonl.5".to_string()));
        let current = fs::read_to_string(temp.0.join("audit.jsonl")).unwrap();
        assert!(current.contains("event-number-11"));
        let oldest = fs::read_to_string(temp.0.join("audit.jsonl.4")).unwrap();
        assert!(!oldest.contains("event-number-11"));
    }

    #[test]
    fn jsonl_rotation_helper_rotates_and_trims_history() {
        let temp = TempDir::new("history-rotate");
        let path = temp.0.join("history.jsonl");
        for index in 0..10 {
            let line = format!("{{\"index\":{index}}}\n");
            append_jsonl_rotated(&path, line.as_bytes(), 40, 3).unwrap();
        }
        let mut files: Vec<String> = fs::read_dir(&temp.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        files.sort();
        assert_eq!(
            files,
            vec!["history.jsonl", "history.jsonl.1", "history.jsonl.2"]
        );
        assert!(fs::read_to_string(&path).unwrap().contains("\"index\":9"));
    }

    #[test]
    fn append_failure_is_reported() {
        let temp = TempDir::new("failure");
        // The path is an existing directory, so appending must fail rather than panic.
        let directory = temp.0.join("audit.jsonl");
        fs::create_dir_all(&directory).unwrap();
        let log = AuditLog::new(directory);
        let result = log.append(&AuditEvent::new(AuditEventKind::Recovery, "system", "ok"));
        assert!(matches!(result, Err(AuditError::Io(_))));
    }
}
