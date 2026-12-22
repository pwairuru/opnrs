//! RPKI-to-Router (RTR) daemon (`rtrd(8)`) configuration model, validation
//! and rc flag renderer.
//!
//! # Flags
//!
//! `RtrdConfig` models `-b bind_address`, `-m max_version`, `-p port`,
//! `-s socket`, `-v` and `-f`. [`render_rtrd_flags`] emits `-b`, `-m` and `-p`
//! with their effective defaults so the rendered service configuration is
//! explicit, emits `-s` when `socket` is `Some`, and emits `-v`/`-f` only when
//! requested. The default socket is `/var/run/rtrd.sock`.

use crate::util::valid_abs_path;
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};

fn default_bind_address() -> IpAddr {
    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
}

fn default_max_version() -> u8 {
    2
}

fn default_port() -> u16 {
    323
}

fn default_socket() -> Option<String> {
    Some("/var/run/rtrd.sock".to_string())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RtrdConfig {
    pub enabled: bool,
    #[serde(default = "default_bind_address")]
    pub bind_address: IpAddr,
    #[serde(default = "default_max_version")]
    pub max_version: u8,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_socket")]
    pub socket: Option<String>,
    #[serde(default)]
    pub verbose: bool,
    #[serde(default)]
    pub foreground: bool,
}

impl Default for RtrdConfig {
    fn default() -> Self {
        RtrdConfig {
            enabled: false,
            bind_address: default_bind_address(),
            max_version: default_max_version(),
            port: default_port(),
            socket: default_socket(),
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

impl RtrdConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if !valid_listen_address(self.bind_address) {
            report.error(
                "bind_address",
                "invalid_bind_address",
                format!("{} is not a usable rtrd bind address", self.bind_address),
            );
        }
        if self.max_version > 2 {
            report.error(
                "max_version",
                "invalid_max_version",
                format!(
                    "rtrd max_version must be 0, 1 or 2, got {}",
                    self.max_version
                ),
            );
        }
        if self.port == 0 {
            report.error("port", "invalid_port", "rtrd listen port must not be 0");
        }
        if let Some(socket) = &self.socket {
            if !valid_abs_path(socket) {
                report.error(
                    "socket",
                    "invalid_socket",
                    "rtrd control socket must be a safe absolute path",
                );
            }
        }

        crate::util::log_validation("rtrd", &report);
        report
    }

    pub fn render_rtrd_flags(&self) -> Vec<String> {
        render_rtrd_flags(self)
    }
}

/// Render `rtrd(8)` command-line flags in a deterministic order: `-b address`,
/// `-m version`, `-p port`, optional `-s socket`, then `-v` and `-f`. Logs only
/// the flag count and negotiated maximum version at `debug`.
pub fn render_rtrd_flags(config: &RtrdConfig) -> Vec<String> {
    let mut flags: Vec<String> = vec![
        "-b".to_string(),
        config.bind_address.to_string(),
        "-m".to_string(),
        config.max_version.to_string(),
        "-p".to_string(),
        config.port.to_string(),
    ];
    if let Some(socket) = &config.socket {
        flags.push("-s".to_string());
        flags.push(socket.clone());
    }
    if config.verbose {
        flags.push("-v".to_string());
    }
    if config.foreground {
        flags.push("-f".to_string());
    }

    tracing::debug!(
        flags = flags.len(),
        max_version = config.max_version,
        "rendered rtrd flags"
    );
    flags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_flags() {
        let cfg = RtrdConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(cfg.bind_address, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(cfg.max_version, 2);
        assert_eq!(cfg.port, 323);
        assert_eq!(cfg.socket.as_deref(), Some("/var/run/rtrd.sock"));
        assert!(cfg.validate().is_valid());
        assert_eq!(
            render_rtrd_flags(&cfg),
            vec![
                "-b".to_string(),
                "0.0.0.0".to_string(),
                "-m".to_string(),
                "2".to_string(),
                "-p".to_string(),
                "323".to_string(),
                "-s".to_string(),
                "/var/run/rtrd.sock".to_string(),
            ]
        );

        let mut bad = cfg.clone();
        bad.max_version = 3;
        assert!(!bad.validate().is_valid());
        bad = cfg.clone();
        bad.port = 0;
        assert!(!bad.validate().is_valid());
        bad = cfg.clone();
        bad.socket = Some("relative.sock".to_string());
        assert!(!bad.validate().is_valid());
        bad = cfg.clone();
        bad.bind_address = "ff02::1".parse().unwrap();
        assert!(!bad.validate().is_valid());
    }
}
