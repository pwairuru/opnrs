//! Enhanced Interior Gateway Routing Protocol daemon (`eigrpd(8)`) configuration
//! model and renderer.

use crate::util::{valid_ifname, valid_router_id};
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct EigrpConfig {
    pub enabled: bool,
    pub router_id: Option<Ipv4Addr>,
    pub ipv4_asn: Option<u32>,
    pub ipv4_interfaces: Vec<String>,
    pub ipv4_redistribute_connected: bool,
    pub ipv6_asn: Option<u32>,
    pub ipv6_interfaces: Vec<String>,
    pub ipv6_redistribute_connected: bool,
    /// Routing table selector (`rdomain <tableid>`), when set.
    pub rdomain: Option<u8>,
}

impl EigrpConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if let Some(router_id) = self.router_id {
            if !valid_router_id(router_id) {
                report.error(
                    "router_id",
                    "invalid_router_id",
                    format!("{router_id} is not a valid unicast router ID"),
                );
            }
        }

        match self.ipv4_asn {
            Some(asn) => {
                if !(1..=65535).contains(&asn) {
                    report.error(
                        "ipv4_asn",
                        "invalid_asn",
                        format!("IPv4 EIGRP ASN must be between 1 and 65535, got {asn}"),
                    );
                }
                if self.ipv4_interfaces.is_empty() {
                    report.error(
                        "ipv4_interfaces",
                        "interfaces_required",
                        "IPv4 autonomous system requires at least one interface",
                    );
                }
            }
            None => {
                if !self.ipv4_interfaces.is_empty() {
                    report.error(
                        "ipv4_asn",
                        "asn_required",
                        "IPv4 interfaces require an autonomous system number",
                    );
                }
            }
        }

        match self.ipv6_asn {
            Some(asn) => {
                if !(1..=65535).contains(&asn) {
                    report.error(
                        "ipv6_asn",
                        "invalid_asn",
                        format!("IPv6 EIGRP ASN must be between 1 and 65535, got {asn}"),
                    );
                }
                if self.ipv6_interfaces.is_empty() {
                    report.error(
                        "ipv6_interfaces",
                        "interfaces_required",
                        "IPv6 autonomous system requires at least one interface",
                    );
                }
            }
            None => {
                if !self.ipv6_interfaces.is_empty() {
                    report.error(
                        "ipv6_asn",
                        "asn_required",
                        "IPv6 interfaces require an autonomous system number",
                    );
                }
            }
        }

        if self.enabled && !self.has_ipv4() && !self.has_ipv6() {
            report.error(
                "address_families",
                "address_family_required",
                "at least one complete address family (ASN and interface) is required when EIGRP is enabled",
            );
        }

        let mut seen_v4_ifnames: HashSet<&str> = HashSet::new();
        for (i, iface) in self.ipv4_interfaces.iter().enumerate() {
            let path = format!("ipv4_interfaces[{i}]");
            if !valid_ifname(iface) {
                report.error(
                    path.clone(),
                    "invalid_ifname",
                    format!("invalid OpenBSD interface name: {iface:?}"),
                );
            }
            if !seen_v4_ifnames.insert(iface.as_str()) {
                report.error(
                    path,
                    "duplicate_interface",
                    format!("duplicate IPv4 interface: {iface:?}"),
                );
            }
        }

        let mut seen_v6_ifnames: HashSet<&str> = HashSet::new();
        for (i, iface) in self.ipv6_interfaces.iter().enumerate() {
            let path = format!("ipv6_interfaces[{i}]");
            if !valid_ifname(iface) {
                report.error(
                    path.clone(),
                    "invalid_ifname",
                    format!("invalid OpenBSD interface name: {iface:?}"),
                );
            }
            if !seen_v6_ifnames.insert(iface.as_str()) {
                report.error(
                    path,
                    "duplicate_interface",
                    format!("duplicate IPv6 interface: {iface:?}"),
                );
            }
        }

        crate::util::log_validation("eigrp", &report);
        report
    }

    pub fn render_eigrpd_conf(&self) -> String {
        render_eigrpd_conf(self)
    }

    pub fn has_ipv4(&self) -> bool {
        self.ipv4_asn.is_some() && !self.ipv4_interfaces.is_empty()
    }

    pub fn has_ipv6(&self) -> bool {
        self.ipv6_asn.is_some() && !self.ipv6_interfaces.is_empty()
    }
}

/// Render an OpenBSD `eigrpd.conf(5)` file. Logs IPv4 and IPv6 interface
/// counts and output size at `debug`.
pub fn render_eigrpd_conf(config: &EigrpConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    if let Some(router_id) = config.router_id {
        let _ = writeln!(out, "router-id {router_id}");
    }
    if let Some(rdomain) = config.rdomain {
        let _ = writeln!(out, "rdomain {rdomain}");
    }
    if let Some(asn) = config.ipv4_asn {
        out.push_str("address-family ipv4 {\n");
        let _ = writeln!(out, "    autonomous-system {asn} {{");
        for iface in &config.ipv4_interfaces {
            let _ = writeln!(out, "        interface {iface}");
        }
        if config.ipv4_redistribute_connected {
            out.push_str("        redistribute connected\n");
        }
        out.push_str("    }\n}\n");
    }
    if let Some(asn) = config.ipv6_asn {
        out.push_str("address-family ipv6 {\n");
        let _ = writeln!(out, "    autonomous-system {asn} {{");
        for iface in &config.ipv6_interfaces {
            let _ = writeln!(out, "        interface {iface}");
        }
        if config.ipv6_redistribute_connected {
            out.push_str("        redistribute connected\n");
        }
        out.push_str("    }\n}\n");
    }
    tracing::debug!(
        artifact = "eigrpd.conf",
        ipv4_interfaces = config.ipv4_interfaces.len(),
        ipv6_interfaces = config.ipv6_interfaces.len(),
        bytes = out.len(),
        "rendered eigrpd configuration"
    );
    out
}
