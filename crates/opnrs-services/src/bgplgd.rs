//! BGP looking glass daemon (`bgplgd(8)`) FastCGI server configuration model,
//! validation and rc flag renderer.
//!
//! `BgplgdConfig` models `-s socket`, `-S bgpd_socket`, `-p bgpctl_path`,
//! `-U user` and `-d` foreground mode. Paths are validated as safe absolute
//! paths and `user` as a safe OpenBSD login name.

use crate::util::valid_abs_path;
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BgplgdConfig {
    pub enabled: bool,
    #[serde(default)]
    pub socket: Option<String>,
    #[serde(default)]
    pub bgpd_socket: Option<String>,
    #[serde(default)]
    pub bgpctl_path: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub foreground: bool,
}

fn valid_user(user: &str) -> bool {
    let bytes = user.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0] == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'_' | b'-'))
}

impl BgplgdConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if let Some(socket) = &self.socket {
            if !valid_abs_path(socket) {
                report.error(
                    "socket",
                    "invalid_socket",
                    "bgplgd socket must be a safe absolute path",
                );
            }
        }
        if let Some(socket) = &self.bgpd_socket {
            if !valid_abs_path(socket) {
                report.error(
                    "bgpd_socket",
                    "invalid_bgpd_socket",
                    "bgpd control socket must be a safe absolute path",
                );
            }
        }
        if let Some(path) = &self.bgpctl_path {
            if !valid_abs_path(path) {
                report.error(
                    "bgpctl_path",
                    "invalid_bgpctl_path",
                    "bgpctl path must be a safe absolute path",
                );
            }
        }
        if let Some(user) = &self.user {
            if !valid_user(user) {
                report.error(
                    "user",
                    "invalid_user",
                    "user must match ^[a-z_][a-z0-9_-]*$ (max 32 chars)",
                );
            }
        }

        crate::util::log_validation("bgplgd", &report);
        report
    }

    pub fn render_bgplgd_flags(&self) -> Vec<String> {
        render_bgplgd_flags(self)
    }
}

/// Render `bgplgd(8)` command-line flags in a deterministic order: `-s socket`,
/// `-S bgpd_socket`, `-p bgpctl_path`, `-U user`, then `-d`. Logs only the
/// flag count at `debug`.
pub fn render_bgplgd_flags(config: &BgplgdConfig) -> Vec<String> {
    let mut flags: Vec<String> = Vec::new();
    if let Some(socket) = &config.socket {
        flags.push("-s".to_string());
        flags.push(socket.clone());
    }
    if let Some(socket) = &config.bgpd_socket {
        flags.push("-S".to_string());
        flags.push(socket.clone());
    }
    if let Some(path) = &config.bgpctl_path {
        flags.push("-p".to_string());
        flags.push(path.clone());
    }
    if let Some(user) = &config.user {
        flags.push("-U".to_string());
        flags.push(user.clone());
    }
    if config.foreground {
        flags.push("-d".to_string());
    }

    tracing::debug!(flags = flags.len(), "rendered bgplgd flags");
    flags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_validation() {
        let cfg = BgplgdConfig::default();
        assert!(!cfg.enabled);
        assert!(cfg.socket.is_none());
        assert!(cfg.validate().is_valid());
        assert!(render_bgplgd_flags(&cfg).is_empty());

        let cfg = BgplgdConfig {
            socket: Some("/var/www/run/bgplgd.sock".to_string()),
            bgpd_socket: Some("/var/run/bgpd.rsock".to_string()),
            bgpctl_path: Some("/usr/sbin/bgpctl".to_string()),
            user: Some("www".to_string()),
            foreground: true,
            ..BgplgdConfig::default()
        };
        assert!(cfg.validate().is_valid());
        assert_eq!(
            render_bgplgd_flags(&cfg),
            vec![
                "-s".to_string(),
                "/var/www/run/bgplgd.sock".to_string(),
                "-S".to_string(),
                "/var/run/bgpd.rsock".to_string(),
                "-p".to_string(),
                "/usr/sbin/bgpctl".to_string(),
                "-U".to_string(),
                "www".to_string(),
                "-d".to_string(),
            ]
        );

        let mut bad = cfg.clone();
        bad.socket = Some("relative.sock".to_string());
        assert!(!bad.validate().is_valid());
        bad = cfg.clone();
        bad.bgpd_socket = Some("/var/run/../bgpd.rsock".to_string());
        assert!(!bad.validate().is_valid());
        bad = cfg.clone();
        bad.bgpctl_path = Some("/usr/sbin/bgp ctl".to_string());
        assert!(!bad.validate().is_valid());
        bad = cfg.clone();
        bad.user = Some("BAD".to_string());
        assert!(!bad.validate().is_valid());
    }
}
