//! DHCPv4, DHCPv6 prefix-delegation, SLAAC and resolvd client daemons
//! (`dhcpleased(8)`, `dhcp6leased(8)`, `slaacd(8)`, `resolvd(8)`).

use crate::util::{escape_quoted, valid_dns_label, valid_ifname};
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::Write as _;

fn default_true() -> bool {
    true
}

fn default_prefix_len() -> u8 {
    64
}

fn valid_safe_text(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.bytes().all(|b| (0x20..=0x7e).contains(&b))
        && !value.bytes().any(|b| b == b'"' || b == b'\\' || b == b'\'')
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DhcpV4ClientInterface {
    pub name: String,
    #[serde(default)]
    pub ignore_dns: bool,
    #[serde(default)]
    pub ignore_routes: bool,
    #[serde(default)]
    pub prefer_ipv6: bool,
    #[serde(default)]
    pub send_hostname: Option<String>,
    #[serde(default)]
    pub no_hostname: bool,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub vendor_class_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dhcp6Downstream {
    pub interface: String,
    #[serde(default = "default_prefix_len")]
    pub prefix_len: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dhcp6PrefixDelegation {
    pub upstream_interface: String,
    pub downstream_interfaces: Vec<Dhcp6Downstream>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpClientConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub rapid_commit: bool,
    #[serde(default)]
    pub v4_interfaces: Vec<DhcpV4ClientInterface>,
    #[serde(default)]
    pub prefix_delegation: Vec<Dhcp6PrefixDelegation>,
    #[serde(default = "default_true")]
    pub slaacd: bool,
    #[serde(default = "default_true")]
    pub resolvd: bool,
}

impl Default for DhcpClientConfig {
    fn default() -> Self {
        DhcpClientConfig {
            enabled: false,
            rapid_commit: false,
            v4_interfaces: Vec::new(),
            prefix_delegation: Vec::new(),
            slaacd: true,
            resolvd: true,
        }
    }
}

impl DhcpClientConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        let mut v4_names = HashSet::new();
        for (i, iface) in self.v4_interfaces.iter().enumerate() {
            let base = format!("v4_interfaces[{i}]");
            if !valid_ifname(&iface.name) {
                report.error(
                    format!("{base}.name"),
                    "invalid_ifname",
                    format!("invalid OpenBSD interface name: {:?}", iface.name),
                );
            }
            if !v4_names.insert(iface.name.clone()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_interface",
                    format!("duplicate DHCPv4 client interface: {:?}", iface.name),
                );
            }
            if let Some(host) = &iface.send_hostname {
                if !valid_dns_label(host) {
                    report.error(
                        format!("{base}.send_hostname"),
                        "invalid_hostname",
                        format!("host name must be a single DNS label: {:?}", host),
                    );
                }
            }
            if iface.send_hostname.is_some() && iface.no_hostname {
                report.error(
                    format!("{base}.no_hostname"),
                    "conflicting_hostname",
                    "send_hostname and no_hostname are mutually exclusive",
                );
            }
            if let Some(id) = &iface.client_id {
                if !valid_safe_text(id, 128) {
                    report.error(
                        format!("{base}.client_id"),
                        "invalid_client_id",
                        "client_id must be 1-128 printable characters without quotes",
                    );
                }
            }
            if let Some(vendor) = &iface.vendor_class_id {
                if !valid_safe_text(vendor, 128) {
                    report.error(
                        format!("{base}.vendor_class_id"),
                        "invalid_vendor_class_id",
                        "vendor_class_id must be 1-128 printable characters without quotes",
                    );
                }
            }
        }
        if self.v4_interfaces.len() > 64 {
            report.error(
                "v4_interfaces",
                "too_many_interfaces",
                "at most 64 DHCPv4 client interfaces are supported",
            );
        }

        let mut upstreams = HashSet::new();
        for (i, pd) in self.prefix_delegation.iter().enumerate() {
            let base = format!("prefix_delegation[{i}]");
            if !valid_ifname(&pd.upstream_interface) {
                report.error(
                    format!("{base}.upstream_interface"),
                    "invalid_ifname",
                    format!("invalid upstream interface: {:?}", pd.upstream_interface),
                );
            }
            if !upstreams.insert(pd.upstream_interface.clone()) {
                report.error(
                    format!("{base}.upstream_interface"),
                    "duplicate_upstream",
                    format!(
                        "duplicate prefix-delegation upstream: {:?}",
                        pd.upstream_interface
                    ),
                );
            }
            if pd.downstream_interfaces.is_empty() {
                report.error(
                    format!("{base}.downstream_interfaces"),
                    "downstream_required",
                    "at least one downstream interface is required for prefix delegation",
                );
            }
            if pd.downstream_interfaces.len() > 32 {
                report.error(
                    format!("{base}.downstream_interfaces"),
                    "too_many_downstreams",
                    "at most 32 downstream interfaces are supported",
                );
            }
            let mut downstreams = HashSet::new();
            for (j, down) in pd.downstream_interfaces.iter().enumerate() {
                let dbase = format!("{base}.downstream_interfaces[{j}]");
                if !valid_ifname(&down.interface) {
                    report.error(
                        format!("{dbase}.interface"),
                        "invalid_ifname",
                        format!("invalid downstream interface: {:?}", down.interface),
                    );
                }
                if down.interface == pd.upstream_interface {
                    report.error(
                        format!("{dbase}.interface"),
                        "upstream_as_downstream",
                        "an upstream interface cannot also be a downstream prefix-delegation target",
                    );
                }
                if !downstreams.insert(down.interface.clone()) {
                    report.error(
                        format!("{dbase}.interface"),
                        "duplicate_interface",
                        format!("duplicate downstream interface: {:?}", down.interface),
                    );
                }
                if down.prefix_len == 0 || down.prefix_len > 128 {
                    report.error(
                        format!("{dbase}.prefix_len"),
                        "invalid_prefix_len",
                        "prefix_len must be between 1 and 128",
                    );
                }
            }
        }
        if self.prefix_delegation.len() > 16 {
            report.error(
                "prefix_delegation",
                "too_many_prefix_delegations",
                "at most 16 prefix-delegation rules are supported",
            );
        }

        crate::util::log_validation("dhcpclient", &report);
        report
    }

    pub fn render_dhcpleased_conf(&self) -> String {
        render_dhcpleased_conf(self)
    }

    pub fn render_dhcp6leased_conf(&self) -> String {
        render_dhcp6leased_conf(self)
    }
}

/// Render an OpenBSD `dhcpleased.conf(5)` file.
pub fn render_dhcpleased_conf(config: &DhcpClientConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    for (idx, iface) in config.v4_interfaces.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let _ = writeln!(out, "interface {} {{", iface.name);
        if iface.ignore_dns {
            out.push_str("    ignore dns\n");
        }
        if iface.ignore_routes {
            out.push_str("    ignore routes\n");
        }
        if iface.prefer_ipv6 {
            out.push_str("    prefer ipv6\n");
        }
        if let Some(host) = &iface.send_hostname {
            let _ = writeln!(out, "    send host name \"{}\"", escape_quoted(host));
        }
        if iface.no_hostname {
            out.push_str("    send no host name\n");
        }
        if let Some(id) = &iface.client_id {
            let _ = writeln!(out, "    send client id \"{}\"", escape_quoted(id));
        }
        if let Some(vendor) = &iface.vendor_class_id {
            let _ = writeln!(
                out,
                "    send vendor class id \"{}\"",
                escape_quoted(vendor)
            );
        }
        out.push_str("}\n");
    }
    tracing::debug!(
        artifact = "dhcpleased.conf",
        interfaces = config.v4_interfaces.len(),
        bytes = out.len(),
        "rendered dhcpleased configuration"
    );
    out
}

/// Render an OpenBSD `dhcp6leased.conf(5)` file.
pub fn render_dhcp6leased_conf(config: &DhcpClientConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    if config.rapid_commit {
        out.push_str("request rapid commit\n");
    }
    for pd in &config.prefix_delegation {
        let targets: Vec<String> = pd
            .downstream_interfaces
            .iter()
            .map(|d| format!("{}/{}", d.interface, d.prefix_len))
            .collect();
        let _ = writeln!(
            out,
            "request prefix delegation on {} for {{ {} }}",
            pd.upstream_interface,
            targets.join(" ")
        );
    }
    tracing::debug!(
        artifact = "dhcp6leased.conf",
        delegations = config.prefix_delegation.len(),
        bytes = out.len(),
        "rendered dhcp6leased configuration"
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_v4_options_and_v6_prefix_delegation() {
        let cfg = DhcpClientConfig {
            enabled: true,
            rapid_commit: true,
            v4_interfaces: vec![DhcpV4ClientInterface {
                name: "em0".into(),
                ignore_dns: true,
                ignore_routes: false,
                prefer_ipv6: true,
                send_hostname: Some("edge".into()),
                no_hostname: false,
                client_id: Some("01:aa:bb:cc:dd:ee:ff".into()),
                vendor_class_id: Some("opnrs".into()),
            }],
            prefix_delegation: vec![Dhcp6PrefixDelegation {
                upstream_interface: "em0".into(),
                downstream_interfaces: vec![
                    Dhcp6Downstream {
                        interface: "em1".into(),
                        prefix_len: 64,
                    },
                    Dhcp6Downstream {
                        interface: "em2".into(),
                        prefix_len: 60,
                    },
                ],
            }],
            slaacd: true,
            resolvd: true,
        };
        assert!(
            cfg.validate().is_valid(),
            "{:?}",
            cfg.validate().errors().collect::<Vec<_>>()
        );
        let v4 = cfg.render_dhcpleased_conf();
        assert!(v4.contains("interface em0 {\n"));
        assert!(v4.contains("    ignore dns\n"));
        assert!(v4.contains("    prefer ipv6\n"));
        assert!(v4.contains("    send host name \"edge\"\n"));
        assert!(v4.contains("    send client id \"01:aa:bb:cc:dd:ee:ff\"\n"));
        assert!(v4.contains("    send vendor class id \"opnrs\"\n"));
        let v6 = cfg.render_dhcp6leased_conf();
        assert!(v6.contains("request rapid commit\n"));
        assert!(v6.contains("request prefix delegation on em0 for { em1/64 em2/60 }\n"));
    }

    #[test]
    fn rejects_conflicting_and_duplicate_client_settings() {
        let cfg = DhcpClientConfig {
            enabled: true,
            v4_interfaces: vec![DhcpV4ClientInterface {
                name: "em0".into(),
                send_hostname: Some("x".into()),
                no_hostname: true,
                ..Default::default()
            }],
            prefix_delegation: vec![Dhcp6PrefixDelegation {
                upstream_interface: "em0".into(),
                downstream_interfaces: vec![Dhcp6Downstream {
                    interface: "em0".into(),
                    prefix_len: 64,
                }],
            }],
            ..Default::default()
        };
        let codes: Vec<String> = cfg.validate().errors().map(|i| i.code.clone()).collect();
        assert!(codes.contains(&"conflicting_hostname".to_string()));
        assert!(codes.contains(&"upstream_as_downstream".to_string()));
    }
}
