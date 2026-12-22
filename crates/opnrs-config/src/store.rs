//! Atomic persistence with timestamped revisions and rollback.
//!
//! Load, save, rollback and retention pruning events are logged with paths,
//! revision ids and counts. Configuration bodies and revision notes are never
//! logged.

use crate::Config;
use chrono::{DateTime, SecondsFormat, Utc};
use opnrs_core::crypto::{random_token, sha256_hex};
use opnrs_core::error::{Error, Result};
use opnrs_core::fs::atomic_write;
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Public metadata of a stored configuration revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revision {
    pub id: String,
    pub created_at: String,
    pub note: String,
    pub sha256: String,
}

/// Source used to recover a missing or corrupt configuration at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoverySource {
    LastGood,
    Revision(String),
}

/// Details of an automatic configuration recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadRecovery {
    pub source: RecoverySource,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredRevision {
    meta: Revision,
    toml: String,
}

/// Manages `config.toml` and its revision history directory.
#[derive(Debug, Clone)]
pub struct ConfigStore {
    config_path: PathBuf,
    history_dir: PathBuf,
    retain_revisions: usize,
}

impl ConfigStore {
    pub fn new(config_path: impl AsRef<Path>, history_dir: impl AsRef<Path>) -> Self {
        ConfigStore {
            config_path: config_path.as_ref().to_path_buf(),
            history_dir: history_dir.as_ref().to_path_buf(),
            retain_revisions: 50,
        }
    }

    pub fn with_retain(mut self, retain: usize) -> Self {
        self.retain_revisions = retain;
        self
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub fn history_dir(&self) -> &Path {
        &self.history_dir
    }

    /// Path of the atomically updated last-known-good copy of the configuration.
    pub fn last_good_path(&self) -> PathBuf {
        let file_name = self
            .config_path
            .file_name()
            .map(|name| name.to_os_string())
            .unwrap_or_else(|| "config.toml".into());
        let mut backup_name = file_name;
        backup_name.push(".last-good");
        self.config_path.with_file_name(backup_name)
    }

    pub fn exists(&self) -> bool {
        self.config_path.exists()
    }

    fn parse_stored(&self, text: &str, path: &Path) -> Result<Config> {
        let cfg = Config::from_toml(text).inspect_err(|e| {
            tracing::warn!(
                event = "config.load_failed",
                path = %path.display(),
                error_code = e.code(),
                "failed to parse configuration file"
            );
        })?;
        if let Err(e) = cfg.validate_active_admin().into_result() {
            tracing::warn!(
                event = "config.load_failed",
                path = %path.display(),
                error_code = e.code(),
                "stored configuration has no active administrator"
            );
            return Err(e);
        }
        Ok(cfg)
    }

    /// Load and migrate the current configuration. Returns `Error::NotFound` if
    /// the file does not exist.
    ///
    /// Loading logs at debug level with the path and schema version, and at
    /// warn level with the path and error code on failure. A parse failure
    /// does not log the error text because TOML errors can quote source lines.
    pub fn load(&self) -> Result<Config> {
        let text = match fs::read_to_string(&self.config_path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tracing::debug!(
                    event = "config.load_missing",
                    path = %self.config_path.display(),
                    "configuration file not found"
                );
                return Err(Error::NotFound(format!(
                    "configuration file {}",
                    self.config_path.display()
                )));
            }
            Err(e) => {
                tracing::warn!(
                    event = "config.load_failed",
                    path = %self.config_path.display(),
                    error = %e,
                    "failed to read configuration file"
                );
                return Err(Error::Io(e));
            }
        };
        let cfg = self.parse_stored(&text, &self.config_path)?;
        tracing::debug!(
            event = "config.loaded",
            path = %self.config_path.display(),
            version = cfg.version,
            "loaded configuration"
        );
        Ok(cfg)
    }

    /// Load the current configuration, or restore it from the last-known-good
    /// copy or newest valid revision when the current file is missing, corrupt,
    /// or lacks an active administrator.
    ///
    /// A successful recovery atomically rewrites `config.toml` and the
    /// last-known-good copy with mode 0600. The original load error is only
    /// returned when no valid recovery source exists, allowing callers such as
    /// `serve` to distinguish a missing fresh installation from corruption.
    pub fn load_or_recover(&self) -> Result<(Config, Option<LoadRecovery>)> {
        let primary_err = match self.load() {
            Ok(cfg) => {
                if let Ok(text) = fs::read_to_string(&self.config_path) {
                    self.sync_last_good(&text);
                }
                return Ok((cfg, None));
            }
            Err(e) => e,
        };

        let last_good_path = self.last_good_path();
        if let Ok(text) = fs::read_to_string(&last_good_path) {
            match self.parse_stored(&text, &last_good_path) {
                Ok(cfg) => {
                    self.restore_recovered_files(&text);
                    tracing::warn!(
                        event = "config.recovered",
                        path = %self.config_path.display(),
                        source = "last_good",
                        previous_error = primary_err.code(),
                        "restored configuration from last-known-good snapshot"
                    );
                    return Ok((
                        cfg,
                        Some(LoadRecovery {
                            source: RecoverySource::LastGood,
                        }),
                    ));
                }
                Err(e) => {
                    tracing::debug!(
                        event = "config.last_good_unusable",
                        path = %last_good_path.display(),
                        error_code = e.code(),
                        "last-known-good configuration could not be used"
                    );
                }
            }
        }

        if let Ok(revisions) = self.list_revisions() {
            for revision in revisions {
                let path = match self.revision_path(&revision.id) {
                    Ok(path) => path,
                    Err(e) => {
                        tracing::debug!(
                            event = "config.revision_skipped",
                            revision_id = %revision.id,
                            error_code = e.code(),
                            "skipping invalid revision id during recovery"
                        );
                        continue;
                    }
                };
                let stored = match self.read_stored_revision(&revision.id) {
                    Ok(stored) => stored,
                    Err(e) => {
                        tracing::debug!(
                            event = "config.revision_unusable",
                            path = %path.display(),
                            error_code = e.code(),
                            "skipping unusable revision during recovery"
                        );
                        continue;
                    }
                };
                match self.parse_stored(&stored.toml, &path) {
                    Ok(cfg) => {
                        self.restore_recovered_files(&stored.toml);
                        tracing::warn!(
                            event = "config.recovered",
                            path = %self.config_path.display(),
                            source = "revision",
                            revision_id = %revision.id,
                            previous_error = primary_err.code(),
                            "restored configuration from revision history"
                        );
                        return Ok((
                            cfg,
                            Some(LoadRecovery {
                                source: RecoverySource::Revision(revision.id),
                            }),
                        ));
                    }
                    Err(e) => {
                        tracing::debug!(
                            event = "config.revision_unusable",
                            path = %path.display(),
                            error_code = e.code(),
                            "skipping unparsable revision during recovery"
                        );
                    }
                }
            }
        }

        Err(primary_err)
    }

    fn sync_last_good(&self, text: &str) {
        if fs::read_to_string(self.last_good_path()).ok().as_deref() == Some(text) {
            return;
        }
        if let Err(e) = self.write_last_good(text) {
            tracing::warn!(
                event = "config.last_good_write_failed",
                path = %self.last_good_path().display(),
                error_code = e.code(),
                "could not refresh last-known-good configuration"
            );
        }
    }

    fn restore_recovered_files(&self, text: &str) {
        if let Err(e) = atomic_write(&self.config_path, text.as_bytes(), 0o600) {
            tracing::error!(
                event = "config.recovery_write_failed",
                path = %self.config_path.display(),
                error_code = e.code(),
                "recovered configuration could not be written to the live config path; continuing with the in-memory copy"
            );
        }
        if let Err(e) = self.write_last_good(text) {
            tracing::warn!(
                event = "config.last_good_write_failed",
                path = %self.last_good_path().display(),
                error_code = e.code(),
                "could not refresh last-known-good configuration after recovery"
            );
        }
    }

    fn write_last_good(&self, toml: &str) -> Result<()> {
        atomic_write(&self.last_good_path(), toml.as_bytes(), 0o600)
    }

    /// Validate, record a revision and atomically publish `config.toml` (mode 0600).
    ///
    /// The revision is written before the current configuration is published,
    /// so a revision write failure leaves the existing configuration intact.
    /// If publishing the current file fails, the newly created revision is
    /// removed and the old configuration and revisions remain in place.
    /// Retention pruning runs after publication and is best effort.
    ///
    /// Saving into a new store with no configuration yet is treated as initial
    /// bootstrap and may record a configuration with no users. Once a
    /// configuration exists, at least one enabled administrator is required so
    /// imports, restores and rollbacks cannot lock out local administration.
    pub fn save(&self, config: &Config, note: &str) -> Result<Revision> {
        let report = if self.exists() {
            config.validate_installed()
        } else {
            config.validate()
        };
        report.into_result()?;
        let toml = config.to_toml()?;
        let revision = self.record_revision(&toml, note)?;
        if let Err(e) = self.write_current(&toml) {
            self.remove_revision_file(&revision.id);
            return Err(e);
        }
        if let Err(e) = self.write_last_good(&toml) {
            tracing::warn!(
                event = "config.last_good_write_failed",
                path = %self.last_good_path().display(),
                error_code = e.code(),
                "could not refresh last-known-good configuration after save"
            );
        }
        if let Err(e) = self.prune() {
            // The new configuration and revision are already published; a
            // pruning failure must not report the save as failed or remove
            // the revision that matches the live config file.
            tracing::warn!(
                event = "config.revision_prune_failed",
                error = %e,
                "could not prune old configuration revisions after save"
            );
        }
        tracing::info!(
            event = "config.saved",
            path = %self.config_path.display(),
            revision_id = %revision.id,
            version = config.version,
            bytes = toml.len(),
            "saved configuration"
        );
        Ok(revision)
    }

    fn remove_revision_file(&self, id: &str) {
        let Ok(path) = self.revision_path(id) else {
            return;
        };
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(
                event = "config.revision_rollback_failed",
                revision_id = %id,
                path = %path.display(),
                error = %e,
                "failed to remove revision after unsuccessful save"
            ),
        }
    }

    fn write_current(&self, toml: &str) -> Result<()> {
        if let Some(parent) = self.config_path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent)?;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
            }
        }
        atomic_write(&self.config_path, toml.as_bytes(), 0o600)?;
        Ok(())
    }

    fn record_revision(&self, toml: &str, note: &str) -> Result<Revision> {
        fs::create_dir_all(&self.history_dir)?;
        let now = Utc::now();
        let id =
            format!("{}-{}", now.format("%Y%m%dT%H%M%S%.9fZ"), random_token(4)).replace('.', "");
        let meta = Revision {
            id: id.clone(),
            created_at: now.to_rfc3339_opts(SecondsFormat::Nanos, true),
            note: sanitize_note(note),
            sha256: sha256_hex(toml.as_bytes()),
        };
        let stored = StoredRevision {
            meta: meta.clone(),
            toml: toml.to_string(),
        };
        let body = serde_json::to_vec_pretty(&stored)?;
        let path = self.revision_path(&meta.id)?;
        atomic_write(&path, &body, 0o600)?;
        tracing::debug!(
            event = "config.revision_created",
            revision_id = %meta.id,
            path = %path.display(),
            bytes = body.len(),
            "recorded configuration revision"
        );
        Ok(meta)
    }

    fn revision_path(&self, id: &str) -> Result<PathBuf> {
        if !valid_revision_id(id) {
            return Err(Error::InvalidInput(format!("invalid revision id: {id:?}")));
        }
        Ok(self.history_dir.join(format!("{id}.json")))
    }

    /// List revisions newest first.
    pub fn list_revisions(&self) -> Result<Vec<Revision>> {
        let entries = match fs::read_dir(&self.history_dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Error::Io(e)),
        };
        let mut revisions = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            match fs::read_to_string(&path)
                .ok()
                .and_then(|t| serde_json::from_str::<StoredRevision>(&t).ok())
            {
                Some(stored) => revisions.push(stored.meta),
                None => tracing::warn!(path = %path.display(), "ignoring unreadable revision file"),
            }
        }
        revisions.sort_by(|a, b| {
            let ta = DateTime::parse_from_rfc3339(&a.created_at).ok();
            let tb = DateTime::parse_from_rfc3339(&b.created_at).ok();
            match (ta, tb) {
                (Some(ta), Some(tb)) => tb.cmp(&ta).then_with(|| b.id.cmp(&a.id)),
                _ => b
                    .created_at
                    .cmp(&a.created_at)
                    .then_with(|| b.id.cmp(&a.id)),
            }
        });
        Ok(revisions)
    }

    fn read_stored_revision(&self, id: &str) -> Result<StoredRevision> {
        let path = self.revision_path(id)?;
        let text = fs::read_to_string(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Error::NotFound(format!("revision {id}"))
            } else {
                Error::Io(e)
            }
        })?;
        let stored: StoredRevision = serde_json::from_str(&text)?;
        if stored.meta.id != id {
            return Err(Error::Config(format!(
                "revision id mismatch: expected {id}, found {}",
                stored.meta.id
            )));
        }
        let actual_sha256 = sha256_hex(stored.toml.as_bytes());
        if stored.meta.sha256 != actual_sha256 {
            return Err(Error::Config(format!(
                "revision {id} content hash mismatch"
            )));
        }
        Ok(stored)
    }

    /// Load the configuration stored in a revision.
    ///
    /// Verifies the embedded revision id and content hash before parsing and
    /// rejects revisions without an enabled administrator.
    pub fn load_revision(&self, id: &str) -> Result<Config> {
        let stored = self.read_stored_revision(id)?;
        let cfg = Config::from_toml(&stored.toml)?;
        cfg.validate_active_admin().into_result()?;
        tracing::debug!(
            event = "config.revision_loaded",
            revision_id = id,
            version = cfg.version,
            "loaded configuration revision"
        );
        Ok(cfg)
    }

    /// Restore a previous revision as the current configuration (recorded as a new revision).
    ///
    /// A successful rollback logs at info level with the source and new
    /// revision ids and the configuration path.
    pub fn rollback_to(&self, id: &str) -> Result<Config> {
        let cfg = self.load_revision(id)?;
        let revision = self.save(&cfg, &format!("rollback to revision {id}"))?;
        tracing::info!(
            event = "config.rolled_back",
            source_revision_id = id,
            new_revision_id = %revision.id,
            path = %self.config_path.display(),
            "rolled back configuration to previous revision"
        );
        Ok(cfg)
    }

    /// Read revision metadata after verifying the stored content hash and id.
    pub fn revision(&self, id: &str) -> Result<Revision> {
        Ok(self.read_stored_revision(id)?.meta)
    }

    fn prune(&self) -> Result<()> {
        if self.retain_revisions == 0 {
            return Ok(());
        }
        let revisions = self.list_revisions()?;
        let mut removed = 0usize;
        for old in revisions.iter().skip(self.retain_revisions) {
            if let Ok(path) = self.revision_path(&old.id) {
                match fs::remove_file(&path) {
                    Ok(()) => removed += 1,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        tracing::warn!(
                            event = "config.revision_prune_failed",
                            revision_id = %old.id,
                            path = %path.display(),
                            error = %e,
                            "failed to delete old configuration revision"
                        );
                    }
                }
            }
        }
        if removed > 0 {
            tracing::debug!(
                event = "config.revisions_pruned",
                removed = removed,
                retained = self.retain_revisions,
                "pruned old configuration revisions"
            );
        }
        Ok(())
    }
}

fn valid_revision_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn sanitize_note(note: &str) -> String {
    let cleaned: String = note.chars().filter(|c| !c.is_control()).take(200).collect();
    cleaned
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revision_ids_reject_traversal() {
        assert!(valid_revision_id("20260101T000000000Z-abcd"));
        for bad in [
            "",
            "../x",
            "a/b",
            "a.json",
            &"x".repeat(65),
            "id with space",
        ] {
            assert!(!valid_revision_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn notes_are_sanitized() {
        let note = format!("hello\nworld\t{}", "x".repeat(300));
        let out = sanitize_note(&note);
        assert!(!out.contains('\n') && !out.contains('\t'));
        assert_eq!(out.chars().count(), 200);
    }
}
