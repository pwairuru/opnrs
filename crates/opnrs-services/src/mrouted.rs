//! Multicast routing daemon (`mrouted(8)`) configuration model and renderer.

use crate::util::{valid_ifname, valid_usable_ip};
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MroutedInterface {
    pub name: String,
    #[serde(default)]
    pub metric: Option<u8>,
    #[serde(default)]
    pub threshold: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MroutedTunnel {
    pub local: Ipv4Addr,
    pub remote: Ipv4Addr,
    #[serde(default)]
    pub metric: Option<u8>,
    #[serde(default)]
    pub threshold: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MroutedConfig {
    pub enabled: bool,
    pub cache_lifetime: Option<u32>,
    pub pruning: bool,
    pub interfaces: Vec<MroutedInterface>,
    pub tunnels: Vec<MroutedTunnel>,
}

impl Default for MroutedConfig {
    fn default() -> Self {
        MroutedConfig {
            enabled: false,
            cache_lifetime: None,
            pruning: true,
            interfaces: Vec::new(),
            tunnels: Vec::new(),
        }
    }
}

fn valid_cost(value: u8) -> bool {
    (1..=31).contains(&value)
}

impl MroutedConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if self.enabled && self.interfaces.len() + self.tunnels.len() < 2 {
            report.error(
                "interfaces",
                "insufficient_vifs",
                "mrouted requires at least two interfaces or tunnels when enabled",
            );
        }

        if let Some(lifetime) = self.cache_lifetime {
            if !(300..=86400).contains(&lifetime) {
                report.error(
                    "cache_lifetime",
                    "invalid_cache_lifetime",
                    format!("cache_lifetime must be between 300 and 86400 seconds, got {lifetime}"),
                );
            }
        }

        let mut seen_ifnames: HashSet<&str> = HashSet::new();
        for (i, iface) in self.interfaces.iter().enumerate() {
            let base = format!("interfaces[{i}]");

            if !valid_ifname(&iface.name) {
                report.error(
                    format!("{base}.name"),
                    "invalid_ifname",
                    format!("invalid OpenBSD interface name: {:?}", iface.name),
                );
            }
            if !seen_ifnames.insert(iface.name.as_str()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_interface",
                    format!("duplicate interface entry: {:?}", iface.name),
                );
            }
            if let Some(metric) = iface.metric {
                if !valid_cost(metric) {
                    report.error(
                        format!("{base}.metric"),
                        "invalid_metric",
                        format!("metric must be between 1 and 31, got {metric}"),
                    );
                }
            }
            if let Some(threshold) = iface.threshold {
                if !valid_cost(threshold) {
                    report.error(
                        format!("{base}.threshold"),
                        "invalid_threshold",
                        format!("threshold must be between 1 and 31, got {threshold}"),
                    );
                }
            }
        }

        let mut seen_tunnels: HashSet<(Ipv4Addr, Ipv4Addr)> = HashSet::new();
        for (i, tunnel) in self.tunnels.iter().enumerate() {
            let base = format!("tunnels[{i}]");

            if !valid_usable_ip(IpAddr::V4(tunnel.local)) {
                report.error(
                    format!("{base}.local"),
                    "invalid_tunnel_local",
                    format!(
                        "tunnel local address {} is not a usable unicast address",
                        tunnel.local
                    ),
                );
            }
            if !valid_usable_ip(IpAddr::V4(tunnel.remote)) {
                report.error(
                    format!("{base}.remote"),
                    "invalid_tunnel_remote",
                    format!(
                        "tunnel remote address {} is not a usable unicast address",
                        tunnel.remote
                    ),
                );
            }
            if tunnel.local == tunnel.remote {
                report.error(
                    format!("{base}.remote"),
                    "tunnel_endpoints_equal",
                    format!(
                        "tunnel local and remote addresses must differ: {}",
                        tunnel.local
                    ),
                );
            }
            if !seen_tunnels.insert((tunnel.local, tunnel.remote)) {
                report.error(
                    base.clone(),
                    "duplicate_tunnel",
                    format!(
                        "duplicate tunnel from {} to {}",
                        tunnel.local, tunnel.remote
                    ),
                );
            }
            if let Some(metric) = tunnel.metric {
                if !valid_cost(metric) {
                    report.error(
                        format!("{base}.metric"),
                        "invalid_metric",
                        format!("metric must be between 1 and 31, got {metric}"),
                    );
                }
            }
            if let Some(threshold) = tunnel.threshold {
                if !valid_cost(threshold) {
                    report.error(
                        format!("{base}.threshold"),
                        "invalid_threshold",
                        format!("threshold must be between 1 and 31, got {threshold}"),
                    );
                }
            }
        }

        crate::util::log_validation("mrouted", &report);
        report
    }

    pub fn render(&self) -> String {
        render_mrouted_conf(self)
    }

    pub fn render_mrouted_conf(&self) -> String {
        render_mrouted_conf(self)
    }
}

/// Render an OpenBSD `mrouted.conf(5)` file. Logs interface, tunnel and
/// output byte counts at `debug`.
pub fn render_mrouted_conf(config: &MroutedConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    if let Some(lifetime) = config.cache_lifetime {
        let _ = writeln!(out, "cache_lifetime {lifetime}");
    }
    let _ = writeln!(out, "pruning {}", if config.pruning { "on" } else { "off" });
    for iface in &config.interfaces {
        let _ = write!(out, "phyint {}", iface.name);
        if let Some(metric) = iface.metric {
            let _ = write!(out, " metric {metric}");
        }
        if let Some(threshold) = iface.threshold {
            let _ = write!(out, " threshold {threshold}");
        }
        out.push('\n');
    }
    for tunnel in &config.tunnels {
        let _ = write!(out, "tunnel {} {}", tunnel.local, tunnel.remote);
        if let Some(metric) = tunnel.metric {
            let _ = write!(out, " metric {metric}");
        }
        if let Some(threshold) = tunnel.threshold {
            let _ = write!(out, " threshold {threshold}");
        }
        out.push('\n');
    }
    tracing::debug!(
        artifact = "mrouted.conf",
        interfaces = config.interfaces.len(),
        tunnels = config.tunnels.len(),
        bytes = out.len(),
        "rendered mrouted configuration"
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_spec() {
        let cfg = MroutedConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(cfg.cache_lifetime, None);
        assert!(cfg.pruning);
        assert!(cfg.interfaces.is_empty());
        assert!(cfg.tunnels.is_empty());
        assert!(cfg.validate().is_valid());
    }
}
