//! Trivial File Transfer Protocol daemon (`tftpd(8)`) configuration model,
//! validation and rc flag renderer.
//!
//! # Options
//!
//! `TftpdConfig` models every option in the `tftpd(8)` synopsis: `-4`, `-6`,
//! `-c`, `-d`, `-i`, `-l address`, `-p port`, `-r socket`, `-v`, `-w` and the
//! final `directory` argument. `-c` implies `-w`, so [`render_tftpd_flags`]
//! emits `-c` when `create_files` is set and only emits `-w` when `write` is
//! set without `create_files`. The `-d` foreground flag is modeled separately
//! and leaves daemonization to the service manager when unset.

use crate::util::valid_abs_path;
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

fn default_directory() -> String {
    "/tftpboot".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TftpdConfig {
    pub enabled: bool,
    #[serde(default = "default_directory")]
    pub directory: String,
    #[serde(default)]
    pub listen_address: Option<IpAddr>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub ipv4_only: bool,
    #[serde(default)]
    pub ipv6_only: bool,
    #[serde(default)]
    pub create_files: bool,
    #[serde(default)]
    pub write: bool,
    #[serde(default)]
    pub ip_subdirs: bool,
    #[serde(default)]
    pub rewrite_socket: Option<String>,
    #[serde(default)]
    pub verbose: bool,
    #[serde(default)]
    pub foreground: bool,
}

impl Default for TftpdConfig {
    fn default() -> Self {
        TftpdConfig {
            enabled: false,
            directory: default_directory(),
            listen_address: None,
            port: None,
            ipv4_only: false,
            ipv6_only: false,
            create_files: false,
            write: false,
            ip_subdirs: false,
            rewrite_socket: None,
            verbose: false,
            foreground: false,
        }
    }
}

fn valid_listen_address(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => !(v4.is_multicast() || v4.is_broadcast()),
        IpAddr::V6(v6) => !v6.is_multicast(),
    }
}

impl TftpdConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if !valid_abs_path(&self.directory) {
            report.error(
                "directory",
                "invalid_directory",
                "tftpd directory must be a safe absolute path such as /tftpboot",
            );
        }
        if self.ipv4_only && self.ipv6_only {
            report.error(
                "ipv6_only",
                "conflicting_address_family",
                "-4 and -6 cannot be used together",
            );
        }
        if self.port == Some(0) {
            report.error("port", "invalid_port", "tftpd listen port must not be 0");
        }
        if let Some(address) = self.listen_address {
            if !valid_listen_address(address) {
                report.error(
                    "listen_address",
                    "invalid_listen_address",
                    format!("{address} is not a usable tftpd listen address"),
                );
            }
            if (self.ipv4_only && address.is_ipv6()) || (self.ipv6_only && address.is_ipv4()) {
                report.error(
                    "listen_address",
                    "address_family_mismatch",
                    format!(
                        "listen address {address} conflicts with the configured address family"
                    ),
                );
            }
        }
        if self.ip_subdirs && self.rewrite_socket.is_some() {
            report.error(
                "rewrite_socket",
                "conflicting_ip_subdirs",
                "-i (ip_subdirs) cannot be combined with -r (rewrite_socket)",
            );
        }
        if let Some(socket) = &self.rewrite_socket {
            if !valid_abs_path(socket) {
                report.error(
                    "rewrite_socket",
                    "invalid_rewrite_socket",
                    "rewrite socket must be a safe absolute path",
                );
            }
        }

        crate::util::log_validation("tftpd", &report);
        report
    }

    pub fn render_tftpd_flags(&self) -> Vec<String> {
        render_tftpd_flags(self)
    }
}

/// Render `tftpd(8)` command-line flags in a deterministic order:
/// `-4`, `-6`, `-c`, `-d`, `-i`, `-l address`, `-p port`, `-r socket`, `-v`,
/// `-w`, followed by the positional `directory` argument. `-w` is omitted when
/// `-c` is present because `-c` implies `-w`. Logs only the flag count at
/// `debug`.
pub fn render_tftpd_flags(config: &TftpdConfig) -> Vec<String> {
    let mut flags: Vec<String> = Vec::new();
    if config.ipv4_only {
        flags.push("-4".to_string());
    }
    if config.ipv6_only {
        flags.push("-6".to_string());
    }
    if config.create_files {
        flags.push("-c".to_string());
    }
    if config.foreground {
        flags.push("-d".to_string());
    }
    if config.ip_subdirs {
        flags.push("-i".to_string());
    }
    if let Some(address) = config.listen_address {
        flags.push("-l".to_string());
        flags.push(address.to_string());
    }
    if let Some(port) = config.port {
        flags.push("-p".to_string());
        flags.push(port.to_string());
    }
    if let Some(socket) = &config.rewrite_socket {
        flags.push("-r".to_string());
        flags.push(socket.clone());
    }
    if config.verbose {
        flags.push("-v".to_string());
    }
    if config.write && !config.create_files {
        flags.push("-w".to_string());
    }
    flags.push(config.directory.clone());

    tracing::debug!(flags = flags.len(), "rendered tftpd flags");
    flags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_validation() {
        let cfg = TftpdConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(cfg.directory, "/tftpboot");
        assert!(cfg.validate().is_valid());
        assert_eq!(render_tftpd_flags(&cfg), vec!["/tftpboot".to_string()]);

        let mut bad = cfg.clone();
        bad.ipv4_only = true;
        bad.ipv6_only = true;
        assert!(!bad.validate().is_valid());
        bad = cfg.clone();
        bad.ip_subdirs = true;
        bad.rewrite_socket = Some("/var/run/tftpd.sock".to_string());
        assert!(!bad.validate().is_valid());
        bad = cfg.clone();
        bad.port = Some(0);
        assert!(!bad.validate().is_valid());
        bad = cfg.clone();
        bad.rewrite_socket = Some("relative.sock".to_string());
        assert!(!bad.validate().is_valid());
        bad = cfg.clone();
        bad.directory = "relative".to_string();
        assert!(!bad.validate().is_valid());
        bad = cfg.clone();
        bad.listen_address = Some("ff02::1".parse().unwrap());
        assert!(!bad.validate().is_valid());
    }
}
