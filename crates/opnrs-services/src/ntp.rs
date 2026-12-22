//! NTP daemon (`ntpd(8)`) configuration model and renderer.

use crate::util::{escape_quoted, valid_dns_name, valid_ifname};
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct NtpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default)]
    pub listen: Vec<String>,
    #[serde(default)]
    pub constraints: Vec<String>,
}

fn valid_ntp_server(server: &str) -> bool {
    if server.is_empty() || server.len() > 253 {
        return false;
    }
    if server.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    server.parse::<IpAddr>().is_ok() || valid_dns_name(server)
}

fn server_key(server: &str) -> String {
    match server.parse::<IpAddr>() {
        Ok(addr) => addr.to_string(),
        Err(_) => server.to_ascii_lowercase(),
    }
}

fn valid_ntp_listen(listen: &str) -> bool {
    listen == "*" || listen.parse::<IpAddr>().is_ok() || valid_ifname(listen)
}

fn listen_key(listen: &str) -> String {
    match listen.parse::<IpAddr>() {
        Ok(addr) => addr.to_string(),
        Err(_) => listen.to_ascii_lowercase(),
    }
}

fn valid_port_str(port: &str) -> bool {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(port.parse::<u16>(), Ok(p) if p != 0)
}

/// Validate an `ntpd.conf` constraint URL: HTTPS only, printable URL-safe
/// ASCII, no quotes/whitespace/control characters and a valid host.
fn valid_constraint(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    if url.chars().any(|c| {
        !c.is_ascii_graphic()
            || matches!(
                c,
                '"' | '\'' | '\\' | '<' | '>' | '`' | '^' | '{' | '|' | '}'
            )
    }) {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    if host_port.is_empty() {
        return false;
    }
    if let Some(after_bracket) = host_port.strip_prefix('[') {
        let Some((inner, tail)) = after_bracket.split_once(']') else {
            return false;
        };
        if inner.parse::<Ipv6Addr>().is_err() {
            return false;
        }
        if tail.is_empty() {
            return true;
        }
        return tail.strip_prefix(':').map(valid_port_str).unwrap_or(false);
    }
    if host_port.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    if let Some((host, port)) = host_port.rsplit_once(':') {
        if host.contains(':') {
            return false;
        }
        return valid_dns_name(host) && valid_port_str(port);
    }
    valid_dns_name(host_port)
}

impl NtpConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        let mut seen_servers: HashSet<String> = HashSet::new();
        for (i, server) in self.servers.iter().enumerate() {
            if !valid_ntp_server(server) {
                report.error(
                    format!("servers[{i}]"),
                    "invalid_server",
                    format!("invalid NTP server: {server:?}"),
                );
            }
            if !seen_servers.insert(server_key(server)) {
                report.error(
                    format!("servers[{i}]"),
                    "duplicate_server",
                    format!("duplicate NTP server: {server:?}"),
                );
            }
        }

        let mut seen_listen: HashSet<String> = HashSet::new();
        for (i, listen) in self.listen.iter().enumerate() {
            if !valid_ntp_listen(listen) {
                report.error(
                    format!("listen[{i}]"),
                    "invalid_listen",
                    format!("listen must be '*', an IP address or an interface name: {listen:?}"),
                );
            }
            if !seen_listen.insert(listen_key(listen)) {
                report.error(
                    format!("listen[{i}]"),
                    "duplicate_listen",
                    format!("duplicate listen entry: {listen:?}"),
                );
            }
        }

        let mut seen_constraints: HashSet<&str> = HashSet::new();
        for (i, constraint) in self.constraints.iter().enumerate() {
            if !valid_constraint(constraint) {
                report.error(
                    format!("constraints[{i}]"),
                    "invalid_constraint",
                    format!("invalid HTTPS constraint URL: {constraint:?}"),
                );
            }
            if !seen_constraints.insert(constraint.as_str()) {
                report.error(
                    format!("constraints[{i}]"),
                    "duplicate_constraint",
                    format!("duplicate constraint: {constraint:?}"),
                );
            }
        }

        if self.enabled && self.servers.is_empty() {
            report.error(
                "servers",
                "servers_required",
                "at least one NTP server is required when NTP is enabled",
            );
        }

        crate::util::log_validation("ntp", &report);
        report
    }

    pub fn render(&self) -> String {
        render_ntpd_conf(self)
    }

    /// Alias for [`NtpConfig::render`] mirroring the free function name.
    pub fn render_ntpd_conf(&self) -> String {
        render_ntpd_conf(self)
    }
}

/// Render an OpenBSD `ntpd.conf(5)` file. Logs entry counts and the output
/// size at `debug` without logging server or constraint values.
pub fn render_ntpd_conf(config: &NtpConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    for server in &config.servers {
        let _ = writeln!(out, "servers {server}");
    }
    for listen in &config.listen {
        let _ = writeln!(out, "listen on {listen}");
    }
    for constraint in &config.constraints {
        let _ = writeln!(out, "constraint from \"{}\"", escape_quoted(constraint));
    }
    tracing::debug!(
        artifact = "ntpd.conf",
        servers = config.servers.len(),
        listen = config.listen.len(),
        constraints = config.constraints.len(),
        bytes = out.len(),
        "rendered ntpd configuration"
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostname_and_ip_helpers() {
        assert!(valid_ntp_server("0.pool.ntp.org"));
        assert!(valid_ntp_server("192.0.2.1"));
        assert!(valid_ntp_server("2001:db8::1"));
        assert!(!valid_ntp_server("bad host"));
        assert!(valid_ntp_listen("*"));
        assert!(valid_ntp_listen("em0"));
        assert!(valid_ntp_listen("2001:db8::1"));
        assert!(!valid_ntp_listen("em0.1"));
        assert!(valid_constraint("https://www.google.com/"));
        assert!(!valid_constraint("http://www.google.com/"));
        assert!(!valid_constraint("https://"));
        assert!(!valid_constraint("https://exa\"mple.com"));
        assert!(valid_constraint("https://[2620:fe::9]/"));
        assert!(!valid_constraint("https://[not-ipv6]/"));
    }
}
