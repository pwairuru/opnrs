//! Append-only audit trail with an in-memory implementation for tests.
//!
//! A failed write to the on-disk JSON-lines log is logged at error level with
//! the target path. Event fields are not repeated in the log line.

use crate::error::{Error, Result};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const MAX_AUDIT_FILE_BYTES: u64 = 16 * 1024 * 1024;
const AUDIT_NO_FOLLOW_FLAGS: i32 = libc::O_NOFOLLOW | libc::O_CLOEXEC;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Failure,
    Denied,
}

/// One security-relevant action. Never put plaintext secrets in `detail`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub outcome: AuditOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_addr: Option<String>,
}

impl AuditEvent {
    pub fn new(
        actor: impl Into<String>,
        action: impl Into<String>,
        target: impl Into<String>,
        outcome: AuditOutcome,
    ) -> Self {
        AuditEvent {
            timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            actor: actor.into(),
            action: action.into(),
            target: target.into(),
            outcome,
            detail: None,
            remote_addr: None,
        }
    }

    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn remote(mut self, remote_addr: impl Into<String>) -> Self {
        self.remote_addr = Some(remote_addr.into());
        self
    }
}

pub trait AuditSink: Send + Sync {
    fn record(&self, event: AuditEvent);
}

#[derive(Debug, Default)]
pub struct MemoryAuditLog {
    events: Mutex<Vec<AuditEvent>>,
}

impl MemoryAuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn events(&self) -> Vec<AuditEvent> {
        self.events.lock().expect("audit lock").clone()
    }

    /// Return up to the `limit` most recent events, oldest first.
    pub fn recent(&self, limit: usize) -> Vec<AuditEvent> {
        let events = self.events.lock().expect("audit lock");
        let skip = events.len().saturating_sub(limit);
        events[skip..].to_vec()
    }
}

impl AuditSink for MemoryAuditLog {
    fn record(&self, event: AuditEvent) {
        self.events.lock().expect("audit lock").push(event);
    }
}

/// JSON-lines audit log on disk. Created with mode 0600.
#[derive(Debug)]
pub struct JsonlAuditLog {
    path: PathBuf,
    lock: Mutex<()>,
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no pointers and has no failure mode.
    unsafe { libc::geteuid() }
}

fn audit_parent_error(path: &Path, message: impl Into<String>) -> Error {
    Error::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("{}: {}", path.display(), message.into()),
    ))
}

fn ensure_audit_parent_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(audit_parent_error(
                    path,
                    "audit directory path is not a real directory",
                ));
            }
            if meta.uid() != effective_uid() {
                return Err(audit_parent_error(
                    path,
                    format!(
                        "audit directory is owned by uid {}, expected uid {}",
                        meta.uid(),
                        effective_uid()
                    ),
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                ensure_audit_parent_dir(parent)?;
            }
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(path) {
                Ok(()) => {
                    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
                    Ok(())
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    ensure_audit_parent_dir(path)
                }
                Err(e) => Err(Error::Io(e)),
            }
        }
        Err(e) => Err(Error::Io(e)),
    }
}

fn prepare_audit_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_audit_parent_dir(parent)?;
        let meta = fs::symlink_metadata(parent)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(audit_parent_error(
                parent,
                "audit directory path is not a real directory",
            ));
        }
        // Tighten only the immediate audit directory when it is safe to do so;
        // ancestors are validated but never chmod'd.
        if meta.permissions().mode() & 0o777 != 0o700 {
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

fn open_audit_append(path: &Path) -> Result<File> {
    prepare_audit_parent(path)?;
    let mut options = OpenOptions::new();
    options
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(AUDIT_NO_FOLLOW_FLAGS);
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "audit path is not a regular file",
        )));
    }
    if meta.uid() != effective_uid() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "audit file {} is owned by uid {}, expected uid {}",
                path.display(),
                meta.uid(),
                effective_uid()
            ),
        )));
    }
    if meta.permissions().mode() & 0o777 != 0o600 {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

fn open_audit_read(path: &Path) -> Result<Option<File>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::Io(e)),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "audit path must be a regular file",
        )));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(AUDIT_NO_FOLLOW_FLAGS)
        .open(path)?;
    let file_meta = file.metadata()?;
    if !file_meta.file_type().is_file() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "audit path must be a regular file",
        )));
    }
    if file_meta.uid() != effective_uid() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "audit file {} is owned by uid {}, expected uid {}",
                path.display(),
                file_meta.uid(),
                effective_uid()
            ),
        )));
    }
    Ok(Some(file))
}

fn parse_events(reader: impl BufRead) -> Result<Vec<AuditEvent>> {
    let mut events = Vec::new();
    for (no, line) in reader.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let event: AuditEvent = serde_json::from_str(&line)
            .map_err(|e| Error::Serialization(format!("audit log line {}: {e}", no + 1)))?;
        events.push(event);
    }
    Ok(events)
}

impl JsonlAuditLog {
    pub fn new(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let _ = open_audit_append(&path)?;
        Ok(JsonlAuditLog {
            path,
            lock: Mutex::new(()),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn read_events(&self) -> Result<Vec<AuditEvent>> {
        let _guard = self.lock.lock().expect("audit lock");
        match open_audit_read(&self.path)? {
            Some(file) => parse_events(BufReader::new(file)),
            None => Ok(Vec::new()),
        }
    }

    /// Read only the newest `limit` valid events while counting all lines
    /// without materializing the whole audit file in memory.
    pub fn read_recent_with_total(&self, limit: usize) -> Result<(Vec<AuditEvent>, usize)> {
        let _guard = self.lock.lock().expect("audit lock");
        let Some(file) = open_audit_read(&self.path)? else {
            return Ok((Vec::new(), 0));
        };
        let mut reader = BufReader::new(file);
        let mut recent = VecDeque::with_capacity(limit.min(1000));
        let mut total = 0usize;
        let mut line = String::new();
        let mut no = 0usize;
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            no += 1;
            if line.trim().is_empty() {
                continue;
            }
            let event: AuditEvent = serde_json::from_str(line.trim())
                .map_err(|e| Error::Serialization(format!("audit log line {no}: {e}")))?;
            total += 1;
            if limit > 0 {
                recent.push_back(event);
                while recent.len() > limit {
                    recent.pop_front();
                }
            }
        }
        Ok((recent.into_iter().collect(), total))
    }

    pub fn read_recent(&self, limit: usize) -> Result<Vec<AuditEvent>> {
        Ok(self.read_recent_with_total(limit)?.0)
    }

    fn rotate_if_needed(&self) {
        let Ok(meta) = fs::symlink_metadata(&self.path) else {
            return;
        };
        if meta.file_type().is_symlink() || meta.len() < MAX_AUDIT_FILE_BYTES {
            return;
        }
        let mut rotated_name = self.path.as_os_str().to_os_string();
        rotated_name.push(".1");
        let rotated = PathBuf::from(rotated_name);
        let _ = fs::remove_file(&rotated);
        if let Err(e) = fs::rename(&self.path, &rotated) {
            tracing::warn!(
                path = %self.path.display(),
                error = %e,
                "could not rotate audit log"
            );
        }
    }
}

impl AuditSink for JsonlAuditLog {
    fn record(&self, event: AuditEvent) {
        let _guard = self.lock.lock().expect("audit lock");
        let result = (|| -> Result<()> {
            self.rotate_if_needed();
            let line = serde_json::to_string(&event)?;
            let mut file = open_audit_append(&self.path)?;
            file.write_all(line.as_bytes())?;
            file.write_all(b"\n")?;
            file.flush()?;
            Ok(())
        })();
        if let Err(e) = result {
            tracing::error!(
                event = "audit.write_failed",
                path = %self.path.display(),
                error = %e,
                "failed to write audit event"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_is_utc() {
        let ev = AuditEvent::new("a", "b", "c", AuditOutcome::Denied);
        assert!(ev.timestamp.ends_with('Z'));
    }

    #[test]
    fn jsonl_read_events_reports_bad_line_number() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        std::fs::write(&path, "not json\n").unwrap();
        let log = JsonlAuditLog::new(&path).unwrap();
        let err = log.read_events().unwrap_err().to_string();
        assert!(err.contains("line 1"), "unexpected: {err}");
        assert_eq!(log.path(), path.as_path());
    }

    #[test]
    fn jsonl_skips_blank_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let ev = AuditEvent::new("a", "b", "c", AuditOutcome::Success);
        let text = format!("{}\n\n", serde_json::to_string(&ev).unwrap());
        std::fs::write(&path, text).unwrap();
        let log = JsonlAuditLog::new(&path).unwrap();
        assert_eq!(log.read_events().unwrap().len(), 1);
    }

    #[test]
    fn jsonl_read_recent_returns_tail_and_total() {
        let dir = tempfile::tempdir().unwrap();
        let log = JsonlAuditLog::new(dir.path().join("audit.jsonl")).unwrap();
        for i in 0..5 {
            log.record(AuditEvent::new(
                "admin",
                "test",
                format!("target-{i}"),
                AuditOutcome::Success,
            ));
        }
        let (recent, total) = log.read_recent_with_total(2).unwrap();
        assert_eq!(total, 5);
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].target, "target-3");
        assert_eq!(recent[1].target, "target-4");
    }

    #[test]
    fn jsonl_rejects_symlink_and_directory_paths() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.jsonl");
        std::fs::write(&real, "").unwrap();
        let link = dir.path().join("audit-link.jsonl");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(JsonlAuditLog::new(&link).is_err());

        let path = dir.path().join("audit.jsonl");
        let log = JsonlAuditLog::new(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        log.record(AuditEvent::new("a", "b", "c", AuditOutcome::Success));
        // The directory was not replaced or written as a regular file.
        assert!(path.is_dir());
    }

    #[test]
    fn jsonl_rotates_at_size_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = JsonlAuditLog::new(&path).unwrap();
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(MAX_AUDIT_FILE_BYTES + 1).unwrap();
        drop(file);
        log.record(AuditEvent::new("a", "rotate", "c", AuditOutcome::Success));
        let rotated = dir.path().join("audit.jsonl.1");
        assert!(rotated.exists());
        let events = log.read_events().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].action, "rotate");
    }
}
