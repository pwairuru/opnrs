//! OpenBSD FTP server (`ftpd(8)`) configuration model, validation, flag
//! rendering and pf(4) anchor helper.
//!
//! OpenBSD 8.0 ships `/usr/libexec/ftpd` plus `/etc/rc.d/ftpd` whose daemon
//! command already includes `-D`. This model renders both the standalone rc.d
//! flags and an `inetd.conf(5)` entry for inetd mode, and generates PF rules
//! for FTP control and passive data ports scoped to `allowed_networks`.
//!
//! # Security
//!
//! FTP is cleartext. [`FtpdConfig::default`] is disabled, and enabling the
//! server with anonymous logins permitted requires `confirm_anonymous` to be
//! set. The `permit_port` option (`-P`) defaults to false and produces a
//! validation warning when enabled.

use crate::util::{cidr_network, valid_abs_path, valid_description};
use ipnet::IpNet;
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

const DEFAULT_MIN_UID: u32 = 1000;
const DEFAULT_MAX_TIMEOUT_SECS: u32 = 7200;
const DEFAULT_IDLE_TIMEOUT_SECS: u32 = 900;
const DEFAULT_ANONYMOUS_ROOT: &str = "/var/ftp";
const MIN_PASSIVE_PORT: u16 = 1024;

fn default_standalone() -> bool {
    true
}

fn default_min_uid() -> u32 {
    DEFAULT_MIN_UID
}

fn default_max_timeout_secs() -> u32 {
    DEFAULT_MAX_TIMEOUT_SECS
}

fn default_idle_timeout_secs() -> u32 {
    DEFAULT_IDLE_TIMEOUT_SECS
}

fn default_anonymous_root() -> String {
    DEFAULT_ANONYMOUS_ROOT.to_string()
}

/// Typed configuration for the OpenBSD `ftpd(8)` FTP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FtpdConfig {
    pub enabled: bool,
    /// Run as a standalone daemon (`-D`). When false an inetd entry is used.
    #[serde(default = "default_standalone")]
    pub standalone: bool,
    /// Force IPv4 only (`-4`).
    pub ipv4_only: bool,
    /// Force IPv6 only (`-6`).
    pub ipv6_only: bool,
    /// Anonymous logins only (`-A`), unless `no_anonymous` is also given.
    pub anonymous_only: bool,
    /// Disable anonymous logins (`-n`).
    pub no_anonymous: bool,
    /// Explicit confirmation that anonymous access is intended.
    pub confirm_anonymous: bool,
    /// Debug logging to syslog (`-d`).
    pub debug: bool,
    /// Number of `-l` flags (0, 1 or 2). Twice logs file operations.
    pub log_sessions: u8,
    /// Multihomed mode using per-address directories under `~ftp` (`-M`).
    pub multihomed: bool,
    /// Reject accounts below this UID (`-m minuid`, default 1000).
    #[serde(default = "default_min_uid")]
    pub min_uid: u32,
    /// Allow reserved ports and foreign addresses in PORT commands (`-P`).
    pub permit_port: bool,
    /// Log anonymous downloads to `/var/log/ftpd` (`-S`).
    pub log_anonymous_downloads: bool,
    /// Maximum client-requested timeout in seconds (`-T`, default 7200).
    #[serde(default = "default_max_timeout_secs")]
    pub max_timeout_secs: u32,
    /// Inactivity timeout in seconds (`-t`, default 900).
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u32,
    /// Log concurrent sessions to `utmp` (`-U`).
    pub log_utmp: bool,
    /// Do not write `wtmp` records (`-W`).
    pub no_wtmp: bool,
    /// Forced umask and disable chmod (`-u mask`), numeric octal mask.
    pub umask: Option<u16>,
    /// Anonymous FTP root directory (`~ftp` home).
    #[serde(default = "default_anonymous_root")]
    pub anonymous_root: String,
    /// First port in the passive data connection range.
    pub passive_port_first: Option<u16>,
    /// Last port in the passive data connection range.
    pub passive_port_last: Option<u16>,
    /// Client networks allowed to reach FTP, as CIDR strings.
    pub allowed_networks: Vec<String>,
    /// Free-form description shown in the UI.
    pub description: String,
}

impl Default for FtpdConfig {
    fn default() -> Self {
        FtpdConfig {
            enabled: false,
            standalone: true,
            ipv4_only: false,
            ipv6_only: false,
            anonymous_only: false,
            no_anonymous: false,
            confirm_anonymous: false,
            debug: false,
            log_sessions: 0,
            multihomed: false,
            min_uid: DEFAULT_MIN_UID,
            permit_port: false,
            log_anonymous_downloads: false,
            max_timeout_secs: DEFAULT_MAX_TIMEOUT_SECS,
            idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
            log_utmp: false,
            no_wtmp: false,
            umask: None,
            anonymous_root: default_anonymous_root(),
            passive_port_first: None,
            passive_port_last: None,
            allowed_networks: Vec::new(),
            description: String::new(),
        }
    }
}

impl FtpdConfig {
    /// True when the flag combination permits anonymous FTP logins.
    pub fn anonymous_allowed(&self) -> bool {
        !self.no_anonymous || self.anonymous_only
    }

    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if self.ipv4_only && self.ipv6_only {
            report.error(
                "ipv6_only",
                "conflicting_address_family",
                "-4 and -6 cannot be used together",
            );
        }
        if self.log_utmp && self.no_wtmp {
            report.error(
                "no_wtmp",
                "conflicting_session_logging",
                "-U (log_utmp) and -W (no_wtmp) conflict",
            );
        }
        if self.anonymous_only && self.no_anonymous {
            report.error(
                "anonymous_only",
                "conflicting_anonymous_mode",
                "-A (anonymous_only) and -n (no_anonymous) conflict",
            );
        }
        if self.enabled && self.anonymous_allowed() && !self.confirm_anonymous {
            report.error(
                "confirm_anonymous",
                "anonymous_confirmation_required",
                "anonymous FTP logins are enabled; set confirm_anonymous to acknowledge the risk or set no_anonymous",
            );
        }
        if self.log_sessions > 2 {
            report.error(
                "log_sessions",
                "invalid_log_sessions",
                "log_sessions must be 0, 1 or 2",
            );
        }
        if self.min_uid < DEFAULT_MIN_UID {
            report.warning(
                "min_uid",
                "min_uid_below_default",
                "min_uid below 1000 may allow low-privilege system accounts to use FTP",
            );
        }
        if self.permit_port {
            report.warning(
                "permit_port",
                "permit_port_security_warning",
                "-P allows reserved ports and foreign source addresses in PORT commands, reopening FTP bounce attacks",
            );
        }
        if self.max_timeout_secs == 0 {
            report.error(
                "max_timeout_secs",
                "invalid_timeout",
                "maximum timeout must be greater than 0",
            );
        }
        if self.idle_timeout_secs == 0 {
            report.error(
                "idle_timeout_secs",
                "invalid_timeout",
                "inactivity timeout must be greater than 0",
            );
        }
        if self.max_timeout_secs > 0
            && self.idle_timeout_secs > 0
            && self.max_timeout_secs < self.idle_timeout_secs
        {
            report.error(
                "max_timeout_secs",
                "invalid_timeout_order",
                "maximum timeout must be greater than or equal to the inactivity timeout",
            );
        }
        if let Some(mask) = self.umask {
            if mask > 0o777 {
                report.error(
                    "umask",
                    "invalid_umask",
                    "umask must be no broader than 0777",
                );
            }
        }
        match (self.passive_port_first, self.passive_port_last) {
            (Some(first), Some(last)) => {
                if first > last {
                    report.error(
                        "passive_port_first",
                        "invalid_passive_port_range",
                        "passive port range start must not be greater than the end",
                    );
                }
                if first < MIN_PASSIVE_PORT {
                    report.error(
                        "passive_port_first",
                        "reserved_passive_port",
                        "passive port range must start at 1024 or above",
                    );
                }
                if last < MIN_PASSIVE_PORT {
                    report.error(
                        "passive_port_last",
                        "reserved_passive_port",
                        "passive port range must end at 1024 or above",
                    );
                }
            }
            (Some(_), None) => report.error(
                "passive_port_last",
                "passive_port_range_incomplete",
                "passive_port_last is required when passive_port_first is set",
            ),
            (None, Some(_)) => report.error(
                "passive_port_first",
                "passive_port_range_incomplete",
                "passive_port_first is required when passive_port_last is set",
            ),
            (None, None) => {}
        }
        if !valid_abs_path(&self.anonymous_root) {
            report.error(
                "anonymous_root",
                "invalid_anonymous_root",
                "anonymous_root must be a safe absolute path such as /var/ftp",
            );
        }
        for (i, raw) in self.allowed_networks.iter().enumerate() {
            match raw.parse::<IpNet>() {
                Ok(net) => {
                    if (self.ipv4_only && net.addr().is_ipv6())
                        || (self.ipv6_only && net.addr().is_ipv4())
                    {
                        report.error(
                            format!("allowed_networks[{i}]"),
                            "address_family_mismatch",
                            format!("{raw} conflicts with the configured address family"),
                        );
                    }
                }
                Err(_) => report.error(
                    format!("allowed_networks[{i}]"),
                    "invalid_network",
                    "allowed network must be a valid CIDR prefix",
                ),
            }
        }
        if !valid_description(&self.description) {
            report.error(
                "description",
                "invalid_description",
                "description must be at most 128 characters without control characters",
            );
        }

        crate::util::log_validation("ftpd", &report);
        report
    }

    pub fn render_ftpd_flags(&self) -> Vec<String> {
        render_ftpd_flags(self)
    }

    pub fn render_ftpd_anchor(&self) -> String {
        render_ftpd_anchor(self)
    }
}

/// Render `ftpd(8)` flags in deterministic synopsis order:
/// `-4 -6 -A -D -d -l... -M -m minuid -n -P -S -T timeout -t timeout -U -W -u mask`.
/// Default-valued numeric options and `-D` when not standalone are omitted.
pub fn render_ftpd_flags(config: &FtpdConfig) -> Vec<String> {
    let mut flags = Vec::new();
    if config.ipv4_only {
        flags.push("-4".to_string());
    }
    if config.ipv6_only {
        flags.push("-6".to_string());
    }
    if config.anonymous_only {
        flags.push("-A".to_string());
    }
    if config.standalone {
        flags.push("-D".to_string());
    }
    if config.debug {
        flags.push("-d".to_string());
    }
    for _ in 0..config.log_sessions {
        flags.push("-l".to_string());
    }
    if config.multihomed {
        flags.push("-M".to_string());
    }
    if config.min_uid != DEFAULT_MIN_UID {
        flags.push("-m".to_string());
        flags.push(config.min_uid.to_string());
    }
    if config.no_anonymous {
        flags.push("-n".to_string());
    }
    if config.permit_port {
        flags.push("-P".to_string());
    }
    if config.log_anonymous_downloads {
        flags.push("-S".to_string());
    }
    if config.max_timeout_secs != DEFAULT_MAX_TIMEOUT_SECS {
        flags.push("-T".to_string());
        flags.push(config.max_timeout_secs.to_string());
    }
    if config.idle_timeout_secs != DEFAULT_IDLE_TIMEOUT_SECS {
        flags.push("-t".to_string());
        flags.push(config.idle_timeout_secs.to_string());
    }
    if config.log_utmp {
        flags.push("-U".to_string());
    }
    if config.no_wtmp {
        flags.push("-W".to_string());
    }
    if let Some(mask) = config.umask {
        flags.push("-u".to_string());
        flags.push(format!("{mask:o}"));
    }

    tracing::debug!(flags = flags.len(), "rendered ftpd flags");
    flags
}

/// Render one `inetd.conf(5)` line for `ftpd`. `-D` is never included because
/// inetd starts the daemon on demand. IPv6-only service uses `tcp6`.
pub fn render_inetd_entry(config: &FtpdConfig) -> String {
    let mut inetd_config = config.clone();
    inetd_config.standalone = false;
    let flags = render_ftpd_flags(&inetd_config);
    let protocol = if config.ipv6_only { "tcp6" } else { "tcp" };
    let mut line = format!("ftp stream {protocol} nowait root /usr/libexec/ftpd ftpd");
    if !flags.is_empty() {
        line.push(' ');
        line.push_str(&flags.join(" "));
    }
    line.push('\n');
    tracing::debug!(
        bytes = line.len(),
        ipv6 = config.ipv6_only,
        "rendered ftpd inetd entry"
    );
    line
}

/// Render the pf(4) anchor body allowing FTP control port 21 and the configured
/// passive data port range from each allowed client network. Returns only the
/// managed header when FTP is disabled or no networks are allowed.
pub fn render_ftpd_anchor(config: &FtpdConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    if !config.enabled || config.allowed_networks.is_empty() {
        return out;
    }
    let mut rules = 0usize;
    for raw in &config.allowed_networks {
        let Ok(net) = raw.parse::<IpNet>() else {
            continue;
        };
        let network = cidr_network(&net);
        let family = if net.addr().is_ipv6() {
            "inet6"
        } else {
            "inet"
        };
        let _ = writeln!(
            out,
            "pass in quick {family} proto tcp from {network} to any port 21 keep state"
        );
        rules += 1;
        if let (Some(first), Some(last)) = (config.passive_port_first, config.passive_port_last) {
            let _ = writeln!(
                out,
                "pass in quick {family} proto tcp from {network} to any port {first}:{last} keep state"
            );
            rules += 1;
        }
    }
    tracing::debug!(rules = rules, bytes = out.len(), "rendered ftpd pf anchor");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_render_standalone_without_anonymous_confirmation_error() {
        let cfg = FtpdConfig::default();
        assert!(!cfg.enabled);
        assert!(cfg.standalone);
        assert_eq!(cfg.min_uid, 1000);
        assert_eq!(cfg.max_timeout_secs, 7200);
        assert_eq!(cfg.idle_timeout_secs, 900);
        assert_eq!(cfg.anonymous_root, "/var/ftp");
        assert!(cfg.validate().is_valid());
        assert_eq!(render_ftpd_flags(&cfg), vec!["-D".to_string()]);
        assert_eq!(
            render_inetd_entry(&cfg),
            "ftp stream tcp nowait root /usr/libexec/ftpd ftpd\n"
        );
    }

    #[test]
    fn anonymous_confirmation_required_when_enabled() {
        let mut cfg = FtpdConfig {
            enabled: true,
            ..FtpdConfig::default()
        };
        let report = cfg.validate();
        assert!(report.errors().any(|i| i.path == "confirm_anonymous"));
        cfg.confirm_anonymous = true;
        assert!(cfg.validate().is_valid());
        cfg.no_anonymous = true;
        cfg.confirm_anonymous = false;
        assert!(cfg.validate().is_valid());
    }

    #[test]
    fn flags_and_anchor_render() {
        let cfg = FtpdConfig {
            enabled: true,
            standalone: true,
            ipv4_only: true,
            anonymous_only: true,
            confirm_anonymous: true,
            debug: true,
            log_sessions: 2,
            multihomed: true,
            min_uid: 2000,
            permit_port: true,
            log_anonymous_downloads: true,
            max_timeout_secs: 3600,
            idle_timeout_secs: 300,
            log_utmp: true,
            umask: Some(0o22),
            passive_port_first: Some(50000),
            passive_port_last: Some(50100),
            allowed_networks: vec!["192.168.100.0/24".into()],
            ..FtpdConfig::default()
        };
        assert_eq!(
            render_ftpd_flags(&cfg),
            vec![
                "-4", "-A", "-D", "-d", "-l", "-l", "-M", "-m", "2000", "-P", "-S", "-T", "3600",
                "-t", "300", "-U", "-u", "22"
            ]
        );
        let entry = render_inetd_entry(&cfg);
        assert!(!entry.contains(" -D"));
        assert!(entry.starts_with("ftp stream tcp nowait root /usr/libexec/ftpd ftpd -4 -A -d"));
        let anchor = render_ftpd_anchor(&cfg);
        assert!(anchor.contains(
            "pass in quick inet proto tcp from 192.168.100.0/24 to any port 21 keep state"
        ));
        assert!(anchor.contains(
            "pass in quick inet proto tcp from 192.168.100.0/24 to any port 50000:50100 keep state"
        ));
    }
}
