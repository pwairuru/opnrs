//! RIP routing daemons: `ripd(8)` (RIPv2 IPv4) and `route6d(8)` (RIPng IPv6).

use crate::util::valid_ifname;
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RipFamily {
    #[default]
    Inet,
    Inet6,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RipInterface {
    pub name: String,
    #[serde(default)]
    pub family: RipFamily,
    #[serde(default)]
    pub cost: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RipConfig {
    pub enabled: bool,
    pub interfaces: Vec<RipInterface>,
    pub fib_update: bool,
    pub redistribute_connected: bool,
    pub split_horizon: bool,
    pub ipv6_ignore_interfaces: Vec<String>,
    pub ipv6_advertise_statics: bool,
    pub ipv6_log_updates: bool,
    /// Routing table (`rdomain <tableid>`) rendered in `ripd.conf`, when set.
    /// `route6d(8)` has no native rdomain configuration keyword; its flags are
    /// rendered separately and this field is not translated.
    pub rdomain: Option<u8>,
}

impl Default for RipConfig {
    fn default() -> Self {
        RipConfig {
            enabled: false,
            interfaces: Vec::new(),
            fib_update: true,
            redistribute_connected: true,
            split_horizon: true,
            ipv6_ignore_interfaces: Vec::new(),
            ipv6_advertise_statics: true,
            ipv6_log_updates: false,
            rdomain: None,
        }
    }
}

impl RipConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if self.enabled && self.interfaces.is_empty() {
            report.error(
                "interfaces",
                "interfaces_required",
                "at least one RIP interface is required when RIP is enabled",
            );
        }

        let mut seen_v4: HashSet<&str> = HashSet::new();
        let mut seen_v6: HashSet<&str> = HashSet::new();
        for (i, iface) in self.interfaces.iter().enumerate() {
            let base = format!("interfaces[{i}]");

            if !valid_ifname(&iface.name) {
                report.error(
                    format!("{base}.name"),
                    "invalid_ifname",
                    format!("invalid OpenBSD interface name: {:?}", iface.name),
                );
            }

            let (seen, family_label) = match iface.family {
                RipFamily::Inet => (&mut seen_v4, "inet"),
                RipFamily::Inet6 => (&mut seen_v6, "inet6"),
            };
            if !seen.insert(iface.name.as_str()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_interface",
                    format!("duplicate {family_label} interface entry: {:?}", iface.name),
                );
            }

            match (iface.family, iface.cost) {
                (RipFamily::Inet6, Some(_)) => report.error(
                    format!("{base}.cost"),
                    "cost_not_allowed",
                    "cost is only supported for inet (ripd) interfaces",
                ),
                (RipFamily::Inet, Some(cost)) if !(1..=16).contains(&cost) => report.error(
                    format!("{base}.cost"),
                    "invalid_cost",
                    format!("RIP cost must be between 1 and 16, got {cost}"),
                ),
                _ => {}
            }
        }

        let mut seen_ignored: HashSet<&str> = HashSet::new();
        for (i, name) in self.ipv6_ignore_interfaces.iter().enumerate() {
            if !valid_ifname(name) {
                report.error(
                    format!("ipv6_ignore_interfaces[{i}]"),
                    "invalid_ifname",
                    format!("invalid OpenBSD interface name: {name:?}"),
                );
            }
            if !seen_ignored.insert(name.as_str()) {
                report.error(
                    format!("ipv6_ignore_interfaces[{i}]"),
                    "duplicate_ignore_interface",
                    format!("duplicate ignored IPv6 interface: {name:?}"),
                );
            }
        }

        crate::util::log_validation("rip", &report);
        report
    }

    pub fn render(&self) -> String {
        render_ripd_conf(self)
    }

    pub fn render_ripd_conf(&self) -> String {
        render_ripd_conf(self)
    }

    pub fn render_route6d_flags(&self) -> Vec<String> {
        render_route6d_flags(self)
    }

    pub fn has_ipv4(&self) -> bool {
        self.interfaces
            .iter()
            .any(|iface| iface.family == RipFamily::Inet)
    }

    pub fn has_ipv6(&self) -> bool {
        self.interfaces
            .iter()
            .any(|iface| iface.family == RipFamily::Inet6)
    }
}

/// Render an OpenBSD `ripd.conf(5)` file (IPv4 RIPv2 only). Logs IPv4
/// interface count and output size at `debug`.
pub fn render_ripd_conf(config: &RipConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    let _ = writeln!(
        out,
        "fib-update {}",
        if config.fib_update { "yes" } else { "no" }
    );
    if let Some(rdomain) = config.rdomain {
        let _ = writeln!(out, "rdomain {rdomain}");
    }
    if config.redistribute_connected {
        out.push_str("redistribute connected\n");
    }
    let _ = writeln!(
        out,
        "split-horizon {}",
        if config.split_horizon {
            "poisoned"
        } else {
            "none"
        }
    );
    for iface in self::ipv4_interfaces(config) {
        let _ = writeln!(out, "interface {} {{", iface.name);
        if let Some(cost) = iface.cost {
            let _ = writeln!(out, "    cost {cost}");
        }
        out.push_str("}\n");
    }
    tracing::debug!(
        artifact = "ripd.conf",
        ipv4_interfaces = ipv4_interfaces(config).count(),
        bytes = out.len(),
        "rendered ripd configuration"
    );
    out
}

fn ipv4_interfaces(config: &RipConfig) -> impl Iterator<Item = &RipInterface> {
    config
        .interfaces
        .iter()
        .filter(|iface| iface.family == RipFamily::Inet)
}

/// Render command-line flags for OpenBSD `route6d(8)` (RIPng IPv6 only).
/// `route6d` has no native rdomain configuration keyword, so `rdomain` is not
/// translated to flags. Logs flag and ignored interface counts at `debug`.
pub fn render_route6d_flags(config: &RipConfig) -> Vec<String> {
    let mut flags: Vec<String> = Vec::new();
    if !config.ipv6_ignore_interfaces.is_empty() {
        flags.push("-N".to_string());
        flags.push(config.ipv6_ignore_interfaces.join(","));
    }
    if config.ipv6_advertise_statics {
        flags.push("-s".to_string());
    }
    if config.ipv6_log_updates {
        flags.push("-u".to_string());
    }
    tracing::debug!(
        flags = flags.len(),
        ignored_interfaces = config.ipv6_ignore_interfaces.len(),
        "rendered route6d flags"
    );
    flags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_spec() {
        let cfg = RipConfig::default();
        assert!(!cfg.enabled);
        assert!(cfg.fib_update);
        assert!(cfg.redistribute_connected);
        assert!(cfg.split_horizon);
        assert!(cfg.ipv6_advertise_statics);
        assert!(!cfg.ipv6_log_updates);
        assert!(cfg.interfaces.is_empty());
        assert!(cfg.ipv6_ignore_interfaces.is_empty());
        assert!(cfg.validate().is_valid());
    }
}
