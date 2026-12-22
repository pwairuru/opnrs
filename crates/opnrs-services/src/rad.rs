//! Router Advertisement daemon (`rad(8)`) configuration model and renderer.

use crate::util::{valid_dns_name, valid_ifname, valid_usable_ipv6};
use ipnet::Ipv6Net;
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::Ipv6Addr;

fn default_router_lifetime() -> u16 {
    1800
}

fn default_true() -> bool {
    true
}

fn default_preferred() -> u32 {
    2700
}

fn default_valid() -> u32 {
    3600
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct RadConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub interfaces: Vec<RadInterface>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RadInterface {
    pub interface: String,
    #[serde(default)]
    pub prefixes: Vec<RadPrefix>,
    #[serde(default)]
    pub rdnss: Vec<Ipv6Addr>,
    #[serde(default)]
    pub dnssl: Vec<String>,
    #[serde(default = "default_router_lifetime")]
    pub router_lifetime: u16,
    #[serde(default)]
    pub managed: bool,
    #[serde(default)]
    pub other: bool,
    #[serde(default)]
    pub auto_prefix: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RadPrefix {
    pub prefix: Ipv6Net,
    #[serde(default = "default_true")]
    pub autonomous: bool,
    #[serde(default = "default_true")]
    pub on_link: bool,
    #[serde(default = "default_preferred")]
    pub preferred_lifetime: u32,
    #[serde(default = "default_valid")]
    pub valid_lifetime: u32,
}

fn yes_no(flag: bool) -> &'static str {
    if flag {
        "yes"
    } else {
        "no"
    }
}

impl RadConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if self.enabled && self.interfaces.is_empty() {
            report.error(
                "interfaces",
                "interfaces_required",
                "at least one interface is required when RA is enabled",
            );
        }

        let mut seen_ifnames: HashSet<&str> = HashSet::new();
        for (i, iface) in self.interfaces.iter().enumerate() {
            let base = format!("interfaces[{i}]");

            if !valid_ifname(&iface.interface) {
                report.error(
                    format!("{base}.interface"),
                    "invalid_ifname",
                    format!("invalid OpenBSD interface name: {:?}", iface.interface),
                );
            }
            if !seen_ifnames.insert(iface.interface.as_str()) {
                report.error(
                    format!("{base}.interface"),
                    "duplicate_interface",
                    format!("duplicate interface entry: {:?}", iface.interface),
                );
            }

            if iface.router_lifetime > 9000 {
                report.error(
                    format!("{base}.router_lifetime"),
                    "invalid_router_lifetime",
                    format!(
                        "router lifetime must be at most 9000 seconds, got {}",
                        iface.router_lifetime
                    ),
                );
            }

            if !iface.auto_prefix && iface.prefixes.is_empty() {
                report.error(
                    format!("{base}.prefixes"),
                    "prefix_required",
                    "at least one prefix is required when auto prefix is disabled",
                );
            }

            let mut seen_prefixes: HashSet<Ipv6Net> = HashSet::new();
            for (j, entry) in iface.prefixes.iter().enumerate() {
                let pbase = format!("{base}.prefixes[{j}]");
                let addr = entry.prefix.addr();
                if entry.prefix.prefix_len() == 0 {
                    report.error(
                        format!("{pbase}.prefix"),
                        "invalid_prefix",
                        "prefix length must be at least 1",
                    );
                } else if addr.is_multicast() {
                    report.error(
                        format!("{pbase}.prefix"),
                        "invalid_prefix",
                        format!("{} is a multicast prefix", entry.prefix),
                    );
                }
                if entry.preferred_lifetime > entry.valid_lifetime {
                    report.error(
                        format!("{pbase}.preferred_lifetime"),
                        "invalid_lifetime",
                        format!(
                            "preferred lifetime {} exceeds valid lifetime {}",
                            entry.preferred_lifetime, entry.valid_lifetime
                        ),
                    );
                }
                if !seen_prefixes.insert(entry.prefix.trunc()) {
                    report.error(
                        format!("{pbase}.prefix"),
                        "duplicate_prefix",
                        format!("duplicate prefix: {}", entry.prefix),
                    );
                }
            }

            let mut seen_rdnss: HashSet<Ipv6Addr> = HashSet::new();
            for (j, addr) in iface.rdnss.iter().enumerate() {
                if !valid_usable_ipv6(*addr) {
                    report.error(
                        format!("{base}.rdnss[{j}]"),
                        "invalid_ipv6",
                        format!("{addr} is not a usable unicast IPv6 address"),
                    );
                }
                if !seen_rdnss.insert(*addr) {
                    report.error(
                        format!("{base}.rdnss[{j}]"),
                        "duplicate_rdnss",
                        format!("duplicate RDNSS server: {addr}"),
                    );
                }
            }

            let mut seen_domains: HashSet<String> = HashSet::new();
            for (j, domain) in iface.dnssl.iter().enumerate() {
                if !valid_dns_name(domain) {
                    report.error(
                        format!("{base}.dnssl[{j}]"),
                        "invalid_domain",
                        format!("invalid DNS search domain: {domain:?}"),
                    );
                }
                if !seen_domains.insert(domain.to_ascii_lowercase()) {
                    report.error(
                        format!("{base}.dnssl[{j}]"),
                        "duplicate_domain",
                        format!("duplicate search domain: {domain:?}"),
                    );
                }
            }
        }

        crate::util::log_validation("rad", &report);
        report
    }

    pub fn render(&self) -> String {
        render_rad_conf(self)
    }

    /// Alias for [`RadConfig::render`] mirroring the free function name.
    pub fn render_rad_conf(&self) -> String {
        render_rad_conf(self)
    }
}

/// Render an OpenBSD `rad.conf(5)` file. Logs interface and prefix counts
/// plus the output size at `debug`.
pub fn render_rad_conf(config: &RadConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    for (idx, iface) in config.interfaces.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let _ = writeln!(out, "interface {} {{", iface.interface);
        if !iface.auto_prefix {
            out.push_str("    no auto prefix\n");
        }
        for entry in &iface.prefixes {
            let _ = writeln!(out, "    prefix {} {{", entry.prefix);
            let _ = writeln!(
                out,
                "        autonomous address-configuration {}",
                yes_no(entry.autonomous)
            );
            let _ = writeln!(out, "        on-link {}", yes_no(entry.on_link));
            let _ = writeln!(
                out,
                "        preferred lifetime {}",
                entry.preferred_lifetime
            );
            let _ = writeln!(out, "        valid lifetime {}", entry.valid_lifetime);
            out.push_str("    }\n");
        }
        let _ = writeln!(out, "    router lifetime {}", iface.router_lifetime);
        let _ = writeln!(
            out,
            "    managed address configuration {}",
            yes_no(iface.managed)
        );
        let _ = writeln!(out, "    other configuration {}", yes_no(iface.other));
        if !iface.rdnss.is_empty() || !iface.dnssl.is_empty() {
            out.push_str("    dns {\n");
            for addr in &iface.rdnss {
                let _ = writeln!(out, "        nameserver {addr}");
            }
            for domain in &iface.dnssl {
                let _ = writeln!(out, "        search {domain}");
            }
            out.push_str("    }\n");
        }
        out.push_str("}\n");
    }
    let prefixes: usize = config
        .interfaces
        .iter()
        .map(|iface| iface.prefixes.len())
        .sum();
    tracing::debug!(
        artifact = "rad.conf",
        interfaces = config.interfaces.len(),
        prefixes = prefixes,
        bytes = out.len(),
        "rendered rad configuration"
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_spec() {
        fn assert_defaults(prefix: RadPrefix) {
            assert!(prefix.autonomous);
            assert!(prefix.on_link);
            assert_eq!(prefix.preferred_lifetime, 2700);
            assert_eq!(prefix.valid_lifetime, 3600);
        }
        let cfg: RadConfig = toml::from_str(
            "[[interfaces]]\ninterface = \"em0\"\n[[interfaces.prefixes]]\nprefix = \"2001:db8::/64\"\n",
        )
        .unwrap();
        assert_defaults(cfg.interfaces[0].prefixes[0].clone());
        assert_eq!(cfg.interfaces[0].router_lifetime, 1800);
    }
}
