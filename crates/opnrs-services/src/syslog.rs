//! `syslogd(8)` configuration model, validation and `syslog.conf(5)`
//! renderer.
//!
//! Remote forwarding syntax follows the OpenBSD 8.0 `syslog.conf(5)` man
//! page: UDP uses `@host[:port]` (port optional, IPv6 addresses bracketed),
//! while TCP uses the `@tcp://host:port` prefix form and requires an explicit
//! port because OpenBSD has no well-known TCP syslog port. `@@host` is not
//! part of the OpenBSD syntax.

use crate::util::{valid_dns_name, valid_usable_ip};
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv6Addr};

fn default_true() -> bool {
    true
}

fn default_filter() -> String {
    "*.*".to_string()
}

const DEFAULT_RULES: &str = "\
*.notice;auth,authpriv,cron,ftp,kern,lpr,mail,user.none\t/var/log/messages
kern.debug;syslog,user.info\t\t\t\t/var/log/messages
auth.info\t\t\t\t\t\t/var/log/authlog
authpriv.debug\t\t\t\t\t\t/var/log/secure
cron.info\t\t\t\t\t\t/var/cron/log
daemon.info\t\t\t\t\t\t/var/log/daemon
ftp.info\t\t\t\t\t\t/var/log/xferlog
lpr.debug\t\t\t\t\t\t/var/log/lpd-errs
mail.info\t\t\t\t\t\t/var/log/maillog
";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SyslogProtocol {
    #[default]
    #[serde(alias = "Udp")]
    Udp,
    #[serde(alias = "Tcp")]
    Tcp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyslogServer {
    pub host: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub protocol: SyslogProtocol,
    #[serde(default)]
    pub facility: Option<String>,
    #[serde(default = "default_filter")]
    pub filter: String,
}

impl Default for SyslogServer {
    fn default() -> Self {
        SyslogServer {
            host: String::new(),
            port: None,
            protocol: SyslogProtocol::Udp,
            facility: None,
            filter: default_filter(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyslogConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub include_default: bool,
    #[serde(default)]
    pub remote_servers: Vec<SyslogServer>,
}

impl Default for SyslogConfig {
    fn default() -> Self {
        SyslogConfig {
            enabled: false,
            include_default: true,
            remote_servers: Vec::new(),
        }
    }
}

fn valid_facility_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == "*" || lower == "mark" {
        return true;
    }
    if matches!(
        lower.as_str(),
        "kern"
            | "user"
            | "mail"
            | "daemon"
            | "auth"
            | "authpriv"
            | "syslog"
            | "lpr"
            | "news"
            | "uucp"
            | "cron"
            | "ftp"
            | "ntp"
            | "security"
            | "console"
    ) {
        return true;
    }
    match lower.strip_prefix("local") {
        Some(digit) => digit.len() == 1 && matches!(digit.as_bytes()[0], b'0'..=b'7'),
        None => false,
    }
}

fn valid_facility_list(value: &str) -> bool {
    if value.is_empty() || value.len() > 128 || value.chars().any(|c| c.is_control()) {
        return false;
    }
    value
        .split(',')
        .all(|part| !part.is_empty() && valid_facility_name(part))
}

fn valid_filter(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'*' | b'.' | b',' | b';' | b'_' | b'-')
        })
}

impl SyslogConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        for (i, server) in self.remote_servers.iter().enumerate() {
            let base = format!("remote_servers[{i}]");
            let host_ok = match server.host.parse::<IpAddr>() {
                Ok(addr) => valid_usable_ip(addr),
                Err(_) => valid_dns_name(&server.host),
            };
            if !host_ok {
                report.error(
                    format!("{base}.host"),
                    "invalid_host",
                    format!(
                        "remote syslog host must be a usable IP address or DNS hostname: {:?}",
                        server.host
                    ),
                );
            }
            if let Some(port) = server.port {
                if port == 0 {
                    report.error(
                        format!("{base}.port"),
                        "invalid_port",
                        "remote syslog port must not be 0",
                    );
                }
            }
            if server.protocol == SyslogProtocol::Tcp && server.port.is_none() {
                report.error(
                    format!("{base}.port"),
                    "tcp_port_required",
                    "a port is required for remote syslog over TCP",
                );
            }
            if let Some(facility) = &server.facility {
                if !valid_facility_list(facility) {
                    report.error(
                        format!("{base}.facility"),
                        "invalid_facility",
                        format!(
                            "facility must be a standard syslog facility or comma-separated list: {facility:?}"
                        ),
                    );
                }
            }
            if !valid_filter(&server.filter) {
                report.error(
                    format!("{base}.filter"),
                    "invalid_filter",
                    "filter selector contains invalid characters or is empty",
                );
            }
        }

        crate::util::log_validation("syslog", &report);
        report
    }

    pub fn render(&self) -> String {
        render_syslog_conf(self)
    }
}

fn effective_selector(server: &SyslogServer) -> String {
    let Some(facility) = &server.facility else {
        return server.filter.clone();
    };
    let facility = facility.to_ascii_lowercase();
    server
        .filter
        .split(';')
        .map(|clause| {
            let clause = clause.trim();
            let priority = if clause == "*" {
                "*"
            } else if let Some(rest) = clause.strip_prefix("*.") {
                rest
            } else if let Some((_, priority)) = clause.rsplit_once('.') {
                priority
            } else {
                clause
            };
            format!("{facility}.{priority}")
        })
        .collect::<Vec<_>>()
        .join(";")
}

fn render_host(host: &str) -> String {
    if host.parse::<Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// Render an OpenBSD `syslog.conf(5)` file. When `include_default` is set the
/// canonical OpenBSD 8.0 local logging rules from `/etc/syslog.conf` are
/// emitted before the remote server lines. Logs server and default-rule
/// counts plus output size at `debug` without hostnames.
pub fn render_syslog_conf(config: &SyslogConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    if config.include_default {
        out.push_str(DEFAULT_RULES);
    }
    for server in &config.remote_servers {
        let selector = effective_selector(server);
        let host = render_host(&server.host);
        let action = match server.protocol {
            SyslogProtocol::Udp => match server.port {
                Some(port) => format!("@{host}:{port}"),
                None => format!("@{host}"),
            },
            SyslogProtocol::Tcp => {
                let port = server.port.unwrap_or(514);
                format!("@tcp://{host}:{port}")
            }
        };
        let _ = writeln!(out, "{selector} {action}");
    }
    tracing::debug!(
        artifact = "syslog.conf",
        include_default = config.include_default,
        remote_servers = config.remote_servers.len(),
        bytes = out.len(),
        "rendered syslog configuration"
    );
    out
}
