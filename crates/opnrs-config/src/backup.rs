//! Automatic encrypted configuration backup settings.

use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};

fn default_interval() -> u32 {
    86_400
}

/// Automatic encrypted backup configuration.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupConfig {
    /// Enable periodic encrypted backups.
    pub enabled: bool,
    /// Passphrase used to encrypt scheduled/remote backups.
    pub passphrase: Option<String>,
    /// Interval in seconds between automatic backups.
    pub interval_secs: u32,
    /// Optional HTTP(S) endpoint that receives the encrypted backup envelope.
    pub remote_url: Option<String>,
    /// Optional bearer token for the remote endpoint.
    pub remote_token: Option<String>,
    /// Number of automatic backup files to keep below /var/db/opnrs/backups/auto.
    pub keep: u16,
}

impl std::fmt::Debug for BackupConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupConfig")
            .field("enabled", &self.enabled)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "<redacted>"),
            )
            .field("interval_secs", &self.interval_secs)
            .field(
                "remote_url",
                &self.remote_url.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "remote_token",
                &self.remote_token.as_ref().map(|_| "<redacted>"),
            )
            .field("keep", &self.keep)
            .finish()
    }
}

impl Default for BackupConfig {
    fn default() -> Self {
        BackupConfig {
            enabled: false,
            passphrase: None,
            interval_secs: default_interval(),
            remote_url: None,
            remote_token: None,
            keep: 14,
        }
    }
}

impl BackupConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();
        if self.interval_secs < 60 || self.interval_secs > 604_800 {
            report.error(
                "interval_secs",
                "out_of_range",
                "backup interval must be between 60 and 604800 seconds",
            );
        }
        if self.keep == 0 || self.keep > 365 {
            report.error(
                "keep",
                "out_of_range",
                "backup retention must be between 1 and 365 files",
            );
        }
        if self.enabled {
            match self.passphrase.as_deref() {
                Some(p) if (8..=256).contains(&p.chars().count()) => {}
                _ => report.error(
                    "passphrase",
                    "backup_passphrase_required",
                    "an 8-256 character passphrase is required when automatic backups are enabled",
                ),
            }
        }
        if let Some(url) = &self.remote_url {
            if url.starts_with("http://") {
                report.error(
                    "remote_url",
                    "https_required",
                    "remote_url must use https:// so the bearer token and backup envelope are not sent in plaintext",
                );
            } else if !(url.starts_with("https://")
                && url.len() <= 1024
                && !url.chars().any(|c| c.is_control() || c.is_whitespace()))
            {
                report.error(
                    "remote_url",
                    "invalid_url",
                    "remote_url must be an https:// URL without whitespace or control characters",
                );
            }
        }
        if let Some(token) = &self.remote_token {
            if token
                .chars()
                .any(|c| c.is_control() || c == '\r' || c == '\n')
                || token.len() > 512
            {
                report.error(
                    "remote_token",
                    "invalid_token",
                    "remote_token must not contain control characters and must be at most 512 characters",
                );
            }
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_and_disabled() {
        let b = BackupConfig::default();
        assert!(!b.enabled);
        assert!(b.validate().is_valid());
    }

    #[test]
    fn enabled_requires_passphrase_and_valid_url() {
        let mut b = BackupConfig {
            enabled: true,
            passphrase: Some("short".into()),
            ..BackupConfig::default()
        };
        assert!(!b.validate().is_valid());
        b.passphrase = Some("Long-Enough-Passphrase".into());
        assert!(b.validate().is_valid());
        b.remote_url = Some("ftp://example.test/backup".into());
        assert!(!b.validate().is_valid());
        b.remote_url = Some("http://backup.example.test/upload".into());
        let report = b.validate();
        assert!(report
            .issues()
            .iter()
            .any(|i| i.path == "remote_url" && i.code == "https_required"));
        b.remote_url = Some("https://backup.example.test/upload".into());
        assert!(b.validate().is_valid());
        b.interval_secs = 10;
        assert!(!b.validate().is_valid());
        b.interval_secs = 3600;
        b.keep = 0;
        assert!(!b.validate().is_valid());
    }
}
