//! PPP access concentrator (`npppd(8)`) configuration model, validation and
//! rendering.
//!
//! `npppd(8)` is restricted to reading its configuration and user database
//! from under `/etc/npppd/` (see `npppd.conf(5)` and the `pushfile` pledge),
//! so the rendered artifacts are targeted at `/etc/npppd/opnrs.conf` and
//! `/etc/npppd/opnrs-users`.

use crate::util::{valid_ifname, valid_unicast_ipv4, valid_usable_ip};
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

/// Path written by the plugin for the rendered `npppd.conf(5)` file.
pub const NPPPD_CONFIG_FILE: &str = "/etc/npppd/opnrs.conf";
/// Path written by the plugin for the rendered `npppd-users(5)` file.
///
/// This path is referenced by the rendered `users-file` statement and must
/// remain under `/etc/npppd/` so `npppd(8)` is allowed to open it.
pub const NPPPD_USERS_FILE: &str = "/etc/npppd/opnrs-users";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum NpppdProtocol {
    #[default]
    L2tp,
    Pptp,
}

impl NpppdProtocol {
    fn keyword(self) -> &'static str {
        match self {
            NpppdProtocol::L2tp => "l2tp",
            NpppdProtocol::Pptp => "pptp",
        }
    }

    fn tunnel_name(self) -> &'static str {
        match self {
            NpppdProtocol::L2tp => "L2TP",
            NpppdProtocol::Pptp => "PPTP",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NpppdUser {
    /// Login name: a safe token (no colon, pipe or whitespace).
    pub name: String,
    /// Secret password. Validated to printable ASCII excluding `:`/controls;
    /// backslash and caret are escaped on render for `cgetent(3)`.
    pub password: String,
    #[serde(default)]
    pub framed_ip: Option<Ipv4Addr>,
}

impl fmt::Debug for NpppdUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NpppdUser")
            .field("name", &self.name)
            .field("password", &"<redacted>")
            .field("framed_ip", &self.framed_ip)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NpppdConfig {
    pub enabled: bool,
    pub protocol: NpppdProtocol,
    pub listen: Vec<IpAddr>,
    pub max_sessions: Option<u32>,
    pub pool_start: Option<Ipv4Addr>,
    pub pool_end: Option<Ipv4Addr>,
    pub local_address: Option<Ipv4Addr>,
    pub dns_servers: Vec<IpAddr>,
    pub pppx_interface: String,
    pub users: Vec<NpppdUser>,
}

impl Default for NpppdConfig {
    fn default() -> Self {
        NpppdConfig {
            enabled: false,
            protocol: NpppdProtocol::L2tp,
            listen: Vec::new(),
            max_sessions: None,
            pool_start: None,
            pool_end: None,
            local_address: None,
            dns_servers: Vec::new(),
            pppx_interface: "pppx0".to_string(),
            users: Vec::new(),
        }
    }
}

impl fmt::Debug for NpppdConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NpppdConfig")
            .field("enabled", &self.enabled)
            .field("protocol", &self.protocol)
            .field("listen", &self.listen)
            .field("max_sessions", &self.max_sessions)
            .field("pool_start", &self.pool_start)
            .field("pool_end", &self.pool_end)
            .field("local_address", &self.local_address)
            .field("dns_servers", &self.dns_servers)
            .field("pppx_interface", &self.pppx_interface)
            .field("users", &self.users)
            .finish()
    }
}

fn valid_listen_address(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => !(v4.is_multicast() || v4.is_broadcast()),
        IpAddr::V6(v6) => !v6.is_multicast(),
    }
}

fn valid_user_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphanumeric() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b'-' | b'+' | b'@'))
}

fn valid_password(password: &str) -> bool {
    !password.is_empty()
        && password
            .chars()
            .all(|c| (c.is_ascii_graphic() || c == ' ') && c != ':')
}

fn escape_cgetent_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '^' => out.push_str("\\^"),
            other => out.push(other),
        }
    }
    out
}

impl NpppdConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        let mut seen_listen: HashSet<IpAddr> = HashSet::new();
        for (i, addr) in self.listen.iter().enumerate() {
            if !valid_listen_address(*addr) {
                report.error(
                    format!("listen[{i}]"),
                    "invalid_listen",
                    format!("invalid listen address: {addr}"),
                );
            } else if self.protocol == NpppdProtocol::Pptp && addr.is_ipv6() {
                report.error(
                    format!("listen[{i}]"),
                    "invalid_listen",
                    format!("PPTP only supports IPv4 listen addresses, got {addr}"),
                );
            }
            if !seen_listen.insert(*addr) {
                report.error(
                    format!("listen[{i}]"),
                    "duplicate_listen",
                    format!("duplicate listen address: {addr}"),
                );
            }
        }

        if self.enabled && self.listen.is_empty() {
            report.error(
                "listen",
                "listen_required",
                "at least one listen address is required when npppd is enabled",
            );
        }

        if let Some(max) = self.max_sessions {
            if !(1..=100_000).contains(&max) {
                report.error(
                    "max_sessions",
                    "invalid_max_sessions",
                    format!("max_sessions must be between 1 and 100000, got {max}"),
                );
            }
        }

        match (self.pool_start, self.pool_end) {
            (Some(start), Some(end)) => {
                if !valid_unicast_ipv4(start) {
                    report.error(
                        "pool_start",
                        "invalid_pool_address",
                        format!("{start} is not a usable unicast IPv4 pool address"),
                    );
                }
                if !valid_unicast_ipv4(end) {
                    report.error(
                        "pool_end",
                        "invalid_pool_address",
                        format!("{end} is not a usable unicast IPv4 pool address"),
                    );
                }
                if start > end {
                    report.error(
                        "pool_start",
                        "invalid_pool_range",
                        format!("pool start {start} is after pool end {end}"),
                    );
                }
            }
            (Some(_), None) => report.error(
                "pool_end",
                "pool_range_incomplete",
                "pool_end is required when pool_start is set",
            ),
            (None, Some(_)) => report.error(
                "pool_start",
                "pool_range_incomplete",
                "pool_start is required when pool_end is set",
            ),
            (None, None) => {}
        }

        if let Some(local) = self.local_address {
            if !valid_unicast_ipv4(local) {
                report.error(
                    "local_address",
                    "invalid_local_address",
                    format!("{local} is not a usable unicast IPv4 local address"),
                );
            }
        }

        if self.dns_servers.len() > 2 {
            report.error(
                "dns_servers",
                "too_many_dns_servers",
                "IPCP supports at most a primary and a secondary DNS server",
            );
        }
        let mut seen_dns: HashSet<IpAddr> = HashSet::new();
        for (i, addr) in self.dns_servers.iter().enumerate() {
            if !valid_usable_ip(*addr) {
                report.error(
                    format!("dns_servers[{i}]"),
                    "invalid_dns_server",
                    format!("{addr} is not a usable unicast DNS server address"),
                );
            }
            if !seen_dns.insert(*addr) {
                report.error(
                    format!("dns_servers[{i}]"),
                    "duplicate_dns_server",
                    format!("duplicate DNS server address: {addr}"),
                );
            }
        }

        if !valid_ifname(&self.pppx_interface) {
            report.error(
                "pppx_interface",
                "invalid_ifname",
                format!("invalid OpenBSD interface name: {:?}", self.pppx_interface),
            );
        }

        let mut seen_names: HashSet<&str> = HashSet::new();
        let mut seen_framed: HashSet<Ipv4Addr> = HashSet::new();
        for (i, user) in self.users.iter().enumerate() {
            let base = format!("users[{i}]");

            if !valid_user_name(&user.name) {
                report.error(
                    format!("{base}.name"),
                    "invalid_username",
                    format!("invalid npppd username: {:?}", user.name),
                );
            }
            if !seen_names.insert(user.name.as_str()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_user",
                    format!("duplicate npppd username: {:?}", user.name),
                );
            }

            if !valid_password(&user.password) {
                report.error(
                    format!("{base}.password"),
                    "invalid_password",
                    "password must be non-empty printable ASCII without ':' or control characters",
                );
            }

            if let Some(ip) = user.framed_ip {
                if !valid_unicast_ipv4(ip) {
                    report.error(
                        format!("{base}.framed_ip"),
                        "invalid_framed_ip",
                        format!("{ip} is not a usable unicast IPv4 framed IP address"),
                    );
                }
                if !seen_framed.insert(ip) {
                    report.error(
                        format!("{base}.framed_ip"),
                        "duplicate_framed_ip",
                        format!("duplicate framed IP address: {ip}"),
                    );
                }
            }
        }

        crate::util::log_validation("npppd", &report);
        report
    }

    pub fn render_npppd_conf(&self) -> String {
        render_npppd_conf(self)
    }

    pub fn render_npppd_users(&self) -> String {
        render_npppd_users(self)
    }

    pub fn bind_tunnel_name(&self) -> &'static str {
        self.protocol.tunnel_name()
    }
}

/// Render an OpenBSD `npppd.conf(5)` file. Logs listen address and output
/// byte counts at `debug`.
pub fn render_npppd_conf(config: &NpppdConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    if let Some(max) = config.max_sessions {
        let _ = writeln!(out, "set max-session {max}");
    }

    out.push_str("authentication LOCAL type local {\n");
    let _ = writeln!(out, "  users-file \"{NPPPD_USERS_FILE}\"");
    out.push_str("}\n");

    let tunnel = config.bind_tunnel_name();
    let protocol = config.protocol.keyword();
    if config.listen.is_empty() {
        let _ = writeln!(out, "tunnel {tunnel} protocol {protocol}");
    } else {
        let _ = writeln!(out, "tunnel {tunnel} protocol {protocol} {{");
        for addr in &config.listen {
            let _ = writeln!(out, "  listen on {addr}");
        }
        out.push_str("}\n");
    }

    let has_ipcp = config.local_address.is_some()
        || config.pool_start.is_some()
        || config.pool_end.is_some()
        || !config.dns_servers.is_empty();
    if has_ipcp {
        out.push_str("ipcp IPCP {\n");
        if let (Some(start), Some(end)) = (config.pool_start, config.pool_end) {
            let _ = writeln!(out, "  pool-address {start}-{end}");
        }
        if !config.dns_servers.is_empty() {
            let servers: Vec<String> = config.dns_servers.iter().map(ToString::to_string).collect();
            let _ = writeln!(out, "  dns-servers {}", servers.join(" "));
        }
        out.push_str("}\n");
    }

    if let Some(local) = config.local_address {
        let _ = writeln!(
            out,
            "interface {} address {} ipcp IPCP",
            config.pppx_interface, local
        );
        let _ = writeln!(
            out,
            "bind tunnel from {tunnel} authenticated by LOCAL to {}",
            config.pppx_interface
        );
    }

    tracing::debug!(
        artifact = "npppd.conf",
        listen = config.listen.len(),
        users = config.users.len(),
        bytes = out.len(),
        "rendered npppd configuration"
    );
    out
}

/// Render an OpenBSD `npppd-users(5)` file in `cgetent(3)` capability format.
/// Logs user count and output size at `debug`; passwords are never logged.
pub fn render_npppd_users(config: &NpppdConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    for user in &config.users {
        let password = escape_cgetent_value(&user.password);
        let _ = writeln!(out, "{}:\\", user.name);
        match user.framed_ip {
            Some(ip) => {
                let _ = writeln!(out, "\t:password={password}:\\");
                let _ = writeln!(out, "\t:framed-ip-address={ip}:");
            }
            None => {
                let _ = writeln!(out, "\t:password={password}:");
            }
        }
    }
    tracing::debug!(
        artifact = "npppd-users",
        users = config.users.len(),
        bytes = out.len(),
        "rendered npppd users file"
    );
    out
}
