//! Dynamic routing daemons: BGP (`bgpd(8)`) and OSPF (`ospfd(8)`).

use crate::util::{cidr_network, escape_quoted, valid_ifname, valid_router_id, valid_usable_ip};
use ipnet::IpNet;
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

fn default_true() -> bool {
    true
}

// ---------------------------------------------------------------------------
// BGP
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct BgpNeighbor {
    pub address: IpAddr,
    pub remote_as: u32,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub multihop: Option<u8>,
    #[serde(default)]
    pub passive: bool,
    #[serde(default)]
    pub password: Option<String>,
}

impl std::fmt::Debug for BgpNeighbor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BgpNeighbor")
            .field("address", &self.address)
            .field("remote_as", &self.remote_as)
            .field("description", &self.description)
            .field("enabled", &self.enabled)
            .field("multihop", &self.multihop)
            .field("passive", &self.passive)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BgpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub asn: u32,
    #[serde(default)]
    pub router_id: Option<Ipv4Addr>,
    #[serde(default)]
    pub neighbors: Vec<BgpNeighbor>,
    #[serde(default)]
    pub networks: Vec<IpNet>,
    #[serde(default)]
    pub log_updates: bool,
    /// Kernel routing table (`rtable <number>`), when set.
    #[serde(default)]
    pub rtable: Option<u8>,
    /// Emit `fib-update yes|no`. Defaults to `true`.
    #[serde(default = "default_true")]
    pub fib_update: bool,
}

impl Default for BgpConfig {
    fn default() -> Self {
        BgpConfig {
            enabled: false,
            asn: 0,
            router_id: None,
            neighbors: Vec::new(),
            networks: Vec::new(),
            log_updates: false,
            rtable: None,
            fib_update: true,
        }
    }
}

/// Quoted bgpd strings (descriptions, passwords): non-empty (when required),
/// at most 128 characters, no control characters, double quotes or backslashes.
fn valid_quoted_attr(value: &str) -> bool {
    value.chars().count() <= 128
        && !value
            .chars()
            .any(|c| c.is_control() || c == '"' || c == '\\')
}

impl BgpConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if self.enabled {
            if self.asn == 0 || self.asn == 23456 {
                report.error(
                    "asn",
                    "invalid_asn",
                    format!(
                        "ASN must be a valid public or private AS (not 0 or 23456), got {}",
                        self.asn
                    ),
                );
            }
            match self.router_id {
                None => report.error(
                    "router_id",
                    "router_id_required",
                    "router_id is required when BGP is enabled",
                ),
                Some(id) => {
                    if !valid_router_id(id) {
                        report.error(
                            "router_id",
                            "invalid_router_id",
                            format!("{id} is not a valid unicast router ID"),
                        );
                    }
                }
            }
            if self.neighbors.is_empty() {
                report.warning(
                    "neighbors",
                    "no_neighbors",
                    "BGP is enabled but no neighbors are configured",
                );
            }
        } else if let Some(id) = self.router_id {
            if !valid_router_id(id) {
                report.error(
                    "router_id",
                    "invalid_router_id",
                    format!("{id} is not a valid unicast router ID"),
                );
            }
        }

        let mut seen_addresses: HashSet<IpAddr> = HashSet::new();
        for (i, neighbor) in self.neighbors.iter().enumerate() {
            let base = format!("neighbors[{i}]");

            if !valid_usable_ip(neighbor.address) {
                report.error(
                    format!("{base}.address"),
                    "invalid_neighbor_address",
                    format!("{} is not a usable unicast address", neighbor.address),
                );
            }
            if !seen_addresses.insert(neighbor.address) {
                report.error(
                    format!("{base}.address"),
                    "duplicate_neighbor",
                    format!("duplicate neighbor address: {}", neighbor.address),
                );
            }
            if neighbor.remote_as == 0 {
                report.error(
                    format!("{base}.remote_as"),
                    "invalid_remote_as",
                    "remote AS must not be 0",
                );
            }
            if neighbor.multihop == Some(0) {
                report.error(
                    format!("{base}.multihop"),
                    "invalid_multihop",
                    "multihop must be at least 1",
                );
            }
            if !valid_quoted_attr(&neighbor.description) {
                report.error(
                    format!("{base}.description"),
                    "invalid_description",
                    "description must be at most 128 characters without control characters, quotes or backslashes",
                );
            }
            if let Some(password) = &neighbor.password {
                if password.is_empty() || !valid_quoted_attr(password) {
                    report.error(
                        format!("{base}.password"),
                        "invalid_password",
                        "password must be 1..=128 characters without control characters, quotes or backslashes",
                    );
                }
            }
        }

        let mut seen_networks: HashSet<IpNet> = HashSet::new();
        for (i, network) in self.networks.iter().enumerate() {
            if network.prefix_len() == 0 {
                report.error(
                    format!("networks[{i}]"),
                    "default_route_not_allowed",
                    "default routes (prefix length 0) must not be announced",
                );
            }
            if !seen_networks.insert(network.trunc()) {
                report.error(
                    format!("networks[{i}]"),
                    "duplicate_network",
                    format!("duplicate network: {}", cidr_network(network)),
                );
            }
        }

        crate::util::log_validation("bgp", &report);
        report
    }

    pub fn render(&self) -> String {
        render_bgpd_conf(self)
    }

    /// Alias for [`BgpConfig::render`] mirroring the free function name.
    pub fn render_bgpd_conf(&self) -> String {
        render_bgpd_conf(self)
    }
}

/// Render an OpenBSD `bgpd.conf(5)` file. Logs neighbor and network counts
/// plus the output size at `debug`; neighbor passwords and descriptions are
/// never logged.
pub fn render_bgpd_conf(config: &BgpConfig) -> String {
    let mut sections: Vec<String> = Vec::new();

    let mut global = String::new();
    let _ = writeln!(global, "AS {}", config.asn);
    if let Some(router_id) = config.router_id {
        let _ = writeln!(global, "router-id {router_id}");
    }
    let _ = writeln!(
        global,
        "fib-update {}",
        if config.fib_update { "yes" } else { "no" }
    );
    if let Some(rtable) = config.rtable {
        let _ = writeln!(global, "rtable {rtable}");
    }
    if config.log_updates {
        global.push_str("log updates\n");
    }
    sections.push(global);

    if !config.networks.is_empty() {
        let mut networks = String::new();
        networks.push_str("prefix-set opnrs_networks {\n");
        for network in &config.networks {
            let _ = writeln!(networks, "    {}", cidr_network(network));
        }
        networks.push_str("}\n");
        networks.push_str("network prefix-set opnrs_networks\n");
        sections.push(networks);
    }

    for neighbor in config.neighbors.iter().filter(|n| n.enabled) {
        let mut block = String::new();
        let _ = writeln!(block, "neighbor {} {{", neighbor.address);
        let _ = writeln!(block, "    remote-as {}", neighbor.remote_as);
        if !neighbor.description.is_empty() {
            let _ = writeln!(
                block,
                "    descr \"{}\"",
                escape_quoted(&neighbor.description)
            );
        }
        if let Some(multihop) = neighbor.multihop {
            let _ = writeln!(block, "    multihop {multihop}");
        }
        if neighbor.passive {
            block.push_str("    passive\n");
        }
        if let Some(password) = &neighbor.password {
            let _ = writeln!(
                block,
                "    tcp md5sig password \"{}\"",
                escape_quoted(password)
            );
        }
        block.push_str("}\n");
        sections.push(block);
    }

    let mut filters = String::new();
    filters.push_str("allow from any inet prefixlen 8 - 24\n");
    filters.push_str("allow from any inet6 prefixlen 16 - 48\n");
    if config.networks.is_empty() {
        filters.push_str("# no networks configured for announcement\n");
    } else {
        filters.push_str("allow to any prefix-set opnrs_networks\n");
    }
    sections.push(filters);

    let output = format!("# Managed by opnrs - do not edit\n{}", sections.join("\n"));
    tracing::debug!(
        artifact = "bgpd.conf",
        neighbors = config.neighbors.len(),
        enabled_neighbors = config.neighbors.iter().filter(|n| n.enabled).count(),
        networks = config.networks.len(),
        bytes = output.len(),
        "rendered bgpd configuration"
    );
    output
}

// ---------------------------------------------------------------------------
// OSPF
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OspfAddressFamily {
    #[default]
    Inet,
    Inet6,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OspfInterface {
    pub name: String,
    #[serde(default)]
    pub family: OspfAddressFamily,
    #[serde(default)]
    pub passive: bool,
    #[serde(default)]
    pub metric: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OspfArea {
    pub area_id: Ipv4Addr,
    #[serde(default)]
    pub interfaces: Vec<OspfInterface>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OspfConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub router_id: Option<Ipv4Addr>,
    #[serde(default)]
    pub areas: Vec<OspfArea>,
    #[serde(default = "default_true")]
    pub fib_update: bool,
    /// Routing domain selector (`rdomain <tableid>`) rendered in both
    /// `ospfd.conf` and `ospf6d.conf`, when set.
    #[serde(default)]
    pub rdomain: Option<u8>,
}

impl Default for OspfConfig {
    fn default() -> Self {
        OspfConfig {
            enabled: false,
            router_id: None,
            areas: Vec::new(),
            fib_update: true,
            rdomain: None,
        }
    }
}

impl OspfConfig {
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
        if self.enabled {
            if self.router_id.is_none() {
                report.error(
                    "router_id",
                    "router_id_required",
                    "router_id is required when OSPF is enabled",
                );
            }
            if self.areas.is_empty() {
                report.error(
                    "areas",
                    "areas_required",
                    "at least one OSPF area is required when enabled",
                );
            }
        }

        let mut seen_area_ids: HashSet<Ipv4Addr> = HashSet::new();
        let mut interface_area: HashMap<(OspfAddressFamily, &str), usize> = HashMap::new();
        for (i, area) in self.areas.iter().enumerate() {
            let base = format!("areas[{i}]");

            if !seen_area_ids.insert(area.area_id) {
                report.error(
                    format!("{base}.area_id"),
                    "duplicate_area",
                    format!("duplicate OSPF area: {}", area.area_id),
                );
            }
            if self.enabled && area.interfaces.is_empty() {
                report.error(
                    format!("{base}.interfaces"),
                    "interfaces_required",
                    "every OSPF area requires at least one interface",
                );
            }

            let mut seen_in_area: HashSet<(OspfAddressFamily, &str)> = HashSet::new();
            for (j, iface) in area.interfaces.iter().enumerate() {
                let ibase = format!("{base}.interfaces[{j}]");
                if !valid_ifname(&iface.name) {
                    report.error(
                        format!("{ibase}.name"),
                        "invalid_ifname",
                        format!("invalid OpenBSD interface name: {:?}", iface.name),
                    );
                }
                let key = (iface.family, iface.name.as_str());
                if !seen_in_area.insert(key) {
                    report.error(
                        format!("{ibase}.name"),
                        "duplicate_interface",
                        format!(
                            "duplicate interface {:?} in area {}",
                            iface.name, area.area_id
                        ),
                    );
                } else if let Some(previous_area) = interface_area.get(&key) {
                    report.error(
                        format!("{ibase}.name"),
                        "interface_in_multiple_areas",
                        format!(
                            "interface {:?} is already configured in area index {previous_area}",
                            iface.name
                        ),
                    );
                } else {
                    interface_area.insert(key, i);
                }
                if iface.metric == Some(0) {
                    report.error(
                        format!("{ibase}.metric"),
                        "invalid_metric",
                        "metric must be between 1 and 65535",
                    );
                }
            }
        }

        crate::util::log_validation("ospf", &report);
        report
    }

    /// True when any configured interface belongs to the IPv4 address family.
    pub fn has_ipv4(&self) -> bool {
        self.has_family(OspfAddressFamily::Inet)
    }

    /// True when any configured interface belongs to the IPv6 address family.
    pub fn has_ipv6(&self) -> bool {
        self.has_family(OspfAddressFamily::Inet6)
    }

    fn has_family(&self, family: OspfAddressFamily) -> bool {
        self.areas
            .iter()
            .any(|area| area.interfaces.iter().any(|iface| iface.family == family))
    }

    pub fn render(&self) -> String {
        render_ospfd_conf(self)
    }

    /// Alias for [`OspfConfig::render`] mirroring the free function name.
    pub fn render_ospfd_conf(&self) -> String {
        render_ospfd_conf(self)
    }

    pub fn render_ospf6d_conf(&self) -> String {
        render_ospf6d_conf(self)
    }
}

fn render_ospf_conf(config: &OspfConfig, family: OspfAddressFamily) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    if let Some(router_id) = config.router_id {
        let _ = writeln!(out, "router-id {router_id}");
    }
    if let Some(rdomain) = config.rdomain {
        let _ = writeln!(out, "rdomain {rdomain}");
    }
    let _ = writeln!(
        out,
        "fib-update {}",
        if config.fib_update { "yes" } else { "no" }
    );
    let mut first = true;
    for area in &config.areas {
        if !area.interfaces.iter().any(|iface| iface.family == family) {
            continue;
        }
        if !first {
            out.push('\n');
        }
        first = false;
        let _ = writeln!(out, "area {} {{", area.area_id);
        for iface in area
            .interfaces
            .iter()
            .filter(|iface| iface.family == family)
        {
            let _ = writeln!(out, "    interface {} {{", iface.name);
            if iface.passive {
                out.push_str("        passive\n");
            }
            if let Some(metric) = iface.metric {
                let _ = writeln!(out, "        metric {metric}");
            }
            out.push_str("    }\n");
        }
        out.push_str("}\n");
    }
    let artifact = match family {
        OspfAddressFamily::Inet => "ospfd.conf",
        OspfAddressFamily::Inet6 => "ospf6d.conf",
    };
    let areas = config
        .areas
        .iter()
        .filter(|area| area.interfaces.iter().any(|iface| iface.family == family))
        .count();
    let interfaces: usize = config
        .areas
        .iter()
        .map(|area| {
            area.interfaces
                .iter()
                .filter(|iface| iface.family == family)
                .count()
        })
        .sum();
    tracing::debug!(
        artifact = artifact,
        areas = areas,
        interfaces = interfaces,
        bytes = out.len(),
        "rendered OSPF configuration"
    );
    out
}

/// Render an OpenBSD `ospfd.conf(5)` file (IPv4 interfaces only). Logs area
/// and interface counts plus the output size at `debug`.
pub fn render_ospfd_conf(config: &OspfConfig) -> String {
    render_ospf_conf(config, OspfAddressFamily::Inet)
}

/// Render an OpenBSD `ospf6d.conf(5)` file (IPv6 interfaces only). Logs area
/// and interface counts plus the output size at `debug`.
pub fn render_ospf6d_conf(config: &OspfConfig) -> String {
    render_ospf_conf(config, OspfAddressFamily::Inet6)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_attribute_rules() {
        assert!(valid_quoted_attr(""));
        assert!(valid_quoted_attr("upstream 1"));
        assert!(!valid_quoted_attr("say \"hi\""));
        assert!(!valid_quoted_attr("back\\slash"));
        assert!(!valid_quoted_attr(&"x".repeat(129)));
        assert!(!valid_quoted_attr("line\nbreak"));
    }
}
