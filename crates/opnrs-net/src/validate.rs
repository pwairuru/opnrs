//! Validation of network configuration.
//!
//! [`validate_network`] logs a warning with error and warning counts when the
//! configuration is invalid, and a debug summary with section counts when it
//! is valid.

use crate::advanced::{GatewayGroupMode, MplsKind, TunnelKind, TunnelPrio};
use crate::model::{
    Ipv4Config, Ipv4Mode, Ipv6Config, Ipv6Mode, NetFamily, NetworkConfig, VlanRxPrio, VlanTxPrio,
};
use ipnet::{Ipv4Net, Ipv6Net};
use opnrs_core::ValidationReport;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

/// Maximum length of an OpenBSD interface name (IFNAMSIZ - 1).
const MAX_IFNAME_LEN: usize = 15;
const MAX_DESCRIPTION_LEN: usize = 128;
const MIN_MPLS_LABEL: u32 = 16;
const MAX_MPLS_LABEL: u32 = 1_048_575;
const MAX_VXLAN_VNI: u32 = 16_777_215;

/// Returns true if `name` is a valid OpenBSD interface name: 1–15 characters,
/// starting with a lowercase ASCII letter, followed by lowercase ASCII
/// alphanumerics or `_`.
pub fn valid_ifname(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_IFNAME_LEN {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

fn valid_gateway_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 31 {
        return false;
    }
    if !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// True for characters that are inert in an `ifconfig`/hostname token without
/// shell evaluation, allowing them in device descriptions and PPPoE arguments.
fn valid_hostname_inert(value: &str, allow_space: bool, allow_single_quote: bool) -> bool {
    value.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '-' | '_' | '.' | ':' | '@' | '+' | '/' | ',' | '=')
            || (allow_space && c == ' ')
            || (allow_single_quote && c == '\'')
    })
}

/// Validate a description: at most 128 characters, no control characters.
/// Device descriptions are rendered into `hostname.if(5)`, which `netstart(8)`
/// evaluates with `eval`, so they are restricted to a strict allowlist that
/// excludes shell metacharacters.
fn validate_description(
    report: &mut ValidationReport,
    path: &str,
    description: &str,
    device_style: bool,
) {
    if description.chars().count() > MAX_DESCRIPTION_LEN {
        report.error(
            path,
            "invalid_description",
            format!("description must be at most {MAX_DESCRIPTION_LEN} characters"),
        );
        return;
    }
    if description.chars().any(char::is_control) {
        report.error(
            path,
            "invalid_description",
            "description must not contain control characters",
        );
        return;
    }
    if device_style && !valid_hostname_inert(description, true, false) {
        report.error(
            path,
            "invalid_description",
            "description contains characters that are not safe in a hostname file",
        );
    }
}

fn validate_mtu(report: &mut ValidationReport, path: &str, mtu: Option<u16>) {
    if let Some(mtu) = mtu {
        if !(576..=9000).contains(&mtu) {
            report.error(
                path,
                "invalid_mtu",
                format!("MTU {mtu} is outside the allowed range 576..=9000"),
            );
        }
    }
}

fn check_device_name(
    report: &mut ValidationReport,
    seen: &mut HashSet<String>,
    path: &str,
    name: &str,
) {
    if !valid_ifname(name) {
        report.error(
            path,
            "invalid_ifname",
            format!("invalid interface name {name:?}"),
        );
    }
    if !seen.insert(name.to_string()) {
        report.error(
            path,
            "duplicate_device",
            format!("device name {name:?} is used more than once"),
        );
    }
}

/// Device name for a driver-specific pseudo-device: lowercase prefix followed
/// by one or more digits, within the OpenBSD interface name limit.
fn valid_prefixed_device_name(name: &str, prefix: &str) -> bool {
    let Some(rest) = name.strip_prefix(prefix) else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) && name.len() <= MAX_IFNAME_LEN
}

fn check_typed_device_name(
    report: &mut ValidationReport,
    seen: &mut HashSet<String>,
    path: &str,
    name: &str,
    correct_driver: bool,
    code: &str,
    message: String,
) {
    if !valid_ifname(name) {
        report.error(
            path,
            "invalid_ifname",
            format!("invalid interface name {name:?}"),
        );
    } else if !correct_driver {
        report.error(path, code, message);
    }
    if !seen.insert(name.to_string()) {
        report.error(
            path,
            "duplicate_device",
            format!("device name {name:?} is used more than once"),
        );
    }
}

/// PPPoE client credentials are passed as single tokens in hostname.if(5) and
/// ifconfig(8). Restrict them to characters that cannot trigger shell
/// evaluation.
fn valid_safe_token(value: &str) -> bool {
    !value.is_empty() && value.chars().count() <= 255 && valid_hostname_inert(value, false, false)
}

/// Service names and access concentrators can contain spaces or single quotes;
/// hostname.if(5) renders safe values inside double quotes and single-quotes
/// everything else. Reject shell metacharacters and control characters.
fn valid_hostname_arg(value: &str) -> bool {
    !value.is_empty() && value.chars().count() <= 255 && valid_hostname_inert(value, true, true)
}

fn valid_group_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    if !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn valid_rdomain_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
}

fn validate_rdomain_ref(
    report: &mut ValidationReport,
    path: String,
    cfg: &NetworkConfig,
    value: Option<u8>,
) {
    let Some(id) = value else {
        return;
    };
    if id == 0 {
        return;
    }
    match cfg.rdomain_by_id(id) {
        None => report.error(
            path,
            "unknown_rdomain",
            format!("routing domain {id} is not defined in network.rdomains"),
        ),
        Some(rdomain) if !rdomain.enabled => report.error(
            path,
            "disabled_rdomain",
            format!("routing domain {id} ({}) is disabled", rdomain.name),
        ),
        Some(_) => {}
    }
}

fn valid_mac_address(mac: &str) -> bool {
    if mac.len() != 17 {
        return false;
    }
    for (index, byte) in mac.bytes().enumerate() {
        if index % 3 == 2 {
            if byte != b':' {
                return false;
            }
        } else if !byte.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn valid_tunnel_local(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => {
            !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast())
        }
        IpAddr::V6(a) => !(a.is_unspecified() || a.is_loopback() || a.is_multicast()),
    }
}

fn valid_tunnel_unicast_remote(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => {
            !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast())
        }
        IpAddr::V6(a) => !(a.is_unspecified() || a.is_loopback() || a.is_multicast()),
    }
}

fn validate_tunnel_parent(
    report: &mut ValidationReport,
    base: &str,
    parent: &str,
    device: &str,
    device_names: &HashSet<String>,
) {
    if !valid_ifname(parent) {
        report.error(
            format!("{base}.parent"),
            "invalid_parent",
            format!("invalid parent interface name {:?}", parent),
        );
    } else if parent == device {
        report.error(
            format!("{base}.parent"),
            "self_parent",
            "tunnel parent must differ from its device name",
        );
    } else if !device_names.contains(parent) {
        report.error(
            format!("{base}.parent"),
            "unknown_parent",
            format!("tunnel parent interface {:?} does not exist", parent),
        );
    }
}

fn vlan_parent_has_cycle(cfg: &NetworkConfig, start: usize) -> bool {
    let start_device = cfg.vlans[start].device.as_str();
    let mut current = cfg.vlans[start].parent.as_str();
    let mut visited: HashSet<&str> = HashSet::new();
    loop {
        if current == start_device {
            return true;
        }
        if !visited.insert(current) {
            return true;
        }
        match cfg.vlans.iter().find(|vlan| vlan.device == current) {
            Some(vlan) => {
                if vlan.parent == vlan.device {
                    return true;
                }
                current = vlan.parent.as_str();
            }
            None => return false,
        }
    }
}

#[derive(Default)]
struct IpTracker {
    v4: HashMap<std::net::Ipv4Addr, String>,
    v6: HashMap<std::net::Ipv6Addr, String>,
}

fn validate_ip_configs(
    report: &mut ValidationReport,
    base: &str,
    ipv4: &Ipv4Config,
    ipv6: &Ipv6Config,
    tracker: &mut IpTracker,
) {
    let p4 = format!("{base}.ipv4");
    match ipv4.mode {
        Ipv4Mode::None | Ipv4Mode::Dhcp => {
            if ipv4.address.is_some() || ipv4.subnet_bits.is_some() {
                report.error(
                    &p4,
                    "ipv4_unexpected_config",
                    "address and subnet_bits must not be set unless mode is static",
                );
            }
        }
        Ipv4Mode::Static => {
            if ipv4.address.is_none() || ipv4.subnet_bits.is_none() {
                report.error(
                    &p4,
                    "ipv4_static_incomplete",
                    "static IPv4 requires both address and subnet_bits",
                );
            }
            if let Some(addr) = ipv4.address {
                if addr.is_unspecified()
                    || addr.is_loopback()
                    || addr.is_multicast()
                    || addr.is_broadcast()
                {
                    report.error(
                        &p4,
                        "ipv4_invalid_address",
                        format!("invalid static IPv4 address {addr}"),
                    );
                }
                if let Some(first) = tracker.v4.get(&addr) {
                    report.error(
                        &p4,
                        "duplicate_ipv4",
                        format!("duplicate static IPv4 address {addr} (already used by {first})"),
                    );
                } else {
                    tracker.v4.insert(addr, base.to_string());
                }
            }
            if let Some(bits) = ipv4.subnet_bits {
                if !(1..=32).contains(&bits) {
                    report.error(
                        &p4,
                        "ipv4_invalid_prefix",
                        format!("IPv4 subnet_bits {bits} must be between 1 and 32"),
                    );
                }
            }
        }
    }

    let p6 = format!("{base}.ipv6");
    match ipv6.mode {
        Ipv6Mode::None | Ipv6Mode::Autoconf => {
            if ipv6.address.is_some() || ipv6.prefix_len.is_some() {
                report.error(
                    &p6,
                    "ipv6_unexpected_config",
                    "address and prefix_len must not be set unless mode is static",
                );
            }
        }
        Ipv6Mode::Dhcp6 => {
            report.error(
                &p6,
                "ipv6_dhcp6_unsupported",
                "OpenBSD has no DHCPv6 address client in the base system; use SLAAC (autoconf), a static address, or dhcp6leased prefix delegation",
            );
        }
        Ipv6Mode::Static => {
            if ipv6.address.is_none() || ipv6.prefix_len.is_none() {
                report.error(
                    &p6,
                    "ipv6_static_incomplete",
                    "static IPv6 requires both address and prefix_len",
                );
            }
            if let Some(addr) = ipv6.address {
                if addr.is_unspecified() || addr.is_loopback() || addr.is_multicast() {
                    report.error(
                        &p6,
                        "ipv6_invalid_address",
                        format!("invalid static IPv6 address {addr}"),
                    );
                }
                if let Some(first) = tracker.v6.get(&addr) {
                    report.error(
                        &p6,
                        "duplicate_ipv6",
                        format!("duplicate static IPv6 address {addr} (already used by {first})"),
                    );
                } else {
                    tracker.v6.insert(addr, base.to_string());
                }
            }
            if let Some(len) = ipv6.prefix_len {
                if !(1..=128).contains(&len) {
                    report.error(
                        &p6,
                        "ipv6_invalid_prefix",
                        format!("IPv6 prefix_len {len} must be between 1 and 128"),
                    );
                }
            }
        }
    }
}

fn iface_ip_configs<'a>(
    cfg: &'a NetworkConfig,
    name: &str,
) -> Option<(&'a Ipv4Config, &'a Ipv6Config)> {
    if let Some(i) = cfg.interfaces.iter().find(|i| i.name == name) {
        return Some((&i.ipv4, &i.ipv6));
    }
    if let Some(v) = cfg.vlans.iter().find(|v| v.device == name) {
        return Some((&v.ipv4, &v.ipv6));
    }
    if let Some(b) = cfg.bridges.iter().find(|b| b.device == name) {
        return Some((&b.ipv4, &b.ipv6));
    }
    if let Some(t) = cfg.trunks.iter().find(|t| t.device == name) {
        return Some((&t.ipv4, &t.ipv6));
    }
    if let Some(a) = cfg.aggr.iter().find(|a| a.device == name) {
        return Some((&a.ipv4, &a.ipv6));
    }
    if let Some(t) = cfg.tunnels.iter().find(|t| t.device == name) {
        return Some((&t.ipv4, &t.ipv6));
    }
    if let Some(m) = cfg.mpls_interfaces.iter().find(|m| m.device == name) {
        return Some((&m.ipv4, &m.ipv6));
    }
    // PPPoE interfaces negotiate their addresses with the peer.
    None
}

fn ipv4_off_link(ipv4: &Ipv4Config, addr: &std::net::Ipv4Addr) -> bool {
    if ipv4.mode != Ipv4Mode::Static {
        return false;
    }
    let (Some(iface_addr), Some(bits)) = (ipv4.address, ipv4.subnet_bits) else {
        return false;
    };
    if !(1..=32).contains(&bits) {
        return false;
    }
    Ipv4Net::new(iface_addr, bits)
        .map(|net| !net.contains(addr))
        .unwrap_or(false)
}

fn ipv6_off_link(ipv6: &Ipv6Config, addr: &std::net::Ipv6Addr) -> bool {
    if ipv6.mode != Ipv6Mode::Static {
        return false;
    }
    let (Some(iface_addr), Some(len)) = (ipv6.address, ipv6.prefix_len) else {
        return false;
    };
    if !(1..=128).contains(&len) {
        return false;
    }
    Ipv6Net::new(iface_addr, len)
        .map(|net| !net.contains(addr))
        .unwrap_or(false)
}

fn valid_gateway_address(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => {
            !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast())
        }
        IpAddr::V6(a) => !(a.is_unspecified() || a.is_loopback() || a.is_multicast()),
    }
}

/// Validate an entire network configuration.
pub fn validate_network(cfg: &NetworkConfig) -> ValidationReport {
    let mut report = ValidationReport::new();

    // Routing domain definitions.
    let mut rdomain_ids: HashSet<u8> = HashSet::new();
    let mut rdomain_names: HashSet<String> = HashSet::new();
    for (i, rdomain) in cfg.rdomains.iter().enumerate() {
        let base = format!("rdomains[{i}]");
        if rdomain.id == 0 {
            report.error(
                format!("{base}.id"),
                "invalid_rdomain_id",
                "routing domain id must be between 1 and 255; 0 is the default routing domain",
            );
        }
        if !rdomain_ids.insert(rdomain.id) {
            report.error(
                format!("{base}.id"),
                "duplicate_id",
                format!("duplicate routing domain id {}", rdomain.id),
            );
        }
        if !valid_rdomain_name(&rdomain.name) {
            report.error(
                format!("{base}.name"),
                "invalid_rdomain_name",
                format!("invalid routing domain name {:?}", rdomain.name),
            );
        }
        if !rdomain_names.insert(rdomain.name.to_ascii_lowercase()) {
            report.error(
                format!("{base}.name"),
                "duplicate_rdomain_name",
                format!("routing domain name {:?} is already in use", rdomain.name),
            );
        }
        validate_description(
            &mut report,
            &format!("{base}.description"),
            &rdomain.description,
            false,
        );
    }

    // Device names are a single namespace shared by interfaces and all
    // pseudo-devices.
    let mut device_names: HashSet<String> = HashSet::new();
    for (i, iface) in cfg.interfaces.iter().enumerate() {
        check_device_name(
            &mut report,
            &mut device_names,
            &format!("interfaces[{i}].name"),
            &iface.name,
        );
    }
    for (i, vlan) in cfg.vlans.iter().enumerate() {
        let path = format!("vlans[{i}].device");
        let correct_driver = valid_prefixed_device_name(&vlan.device, "vlan")
            || valid_prefixed_device_name(&vlan.device, "svlan");
        check_typed_device_name(
            &mut report,
            &mut device_names,
            &path,
            &vlan.device,
            correct_driver,
            "invalid_vlan_device",
            format!(
                "VLAN device {:?} must match vlan<digits> or svlan<digits>",
                vlan.device
            ),
        );
    }
    for (i, bridge) in cfg.bridges.iter().enumerate() {
        check_device_name(
            &mut report,
            &mut device_names,
            &format!("bridges[{i}].device"),
            &bridge.device,
        );
    }
    for (i, trunk) in cfg.trunks.iter().enumerate() {
        check_device_name(
            &mut report,
            &mut device_names,
            &format!("trunks[{i}].device"),
            &trunk.device,
        );
    }
    for (i, aggr) in cfg.aggr.iter().enumerate() {
        let path = format!("aggr[{i}].device");
        let correct_driver = valid_prefixed_device_name(&aggr.device, "aggr");
        check_typed_device_name(
            &mut report,
            &mut device_names,
            &path,
            &aggr.device,
            correct_driver,
            "invalid_aggr_device",
            format!("aggr device {:?} must match aggr<digits>", aggr.device),
        );
    }
    for (i, pppoe) in cfg.pppoe_interfaces.iter().enumerate() {
        let path = format!("pppoe_interfaces[{i}].device");
        let correct_driver = valid_prefixed_device_name(&pppoe.device, "pppoe");
        check_typed_device_name(
            &mut report,
            &mut device_names,
            &path,
            &pppoe.device,
            correct_driver,
            "invalid_pppoe_device",
            format!("PPPoE device {:?} must match pppoe<digits>", pppoe.device),
        );
    }
    for (i, tunnel) in cfg.tunnels.iter().enumerate() {
        let path = format!("tunnels[{i}].device");
        let prefix = tunnel.kind.device_prefix();
        let correct_driver = valid_prefixed_device_name(&tunnel.device, prefix);
        check_typed_device_name(
            &mut report,
            &mut device_names,
            &path,
            &tunnel.device,
            correct_driver,
            "invalid_tunnel_device",
            format!(
                "tunnel device {:?} must match {}<digits> for kind {}",
                tunnel.device,
                prefix,
                tunnel.kind.as_str()
            ),
        );
    }
    for (i, mpls) in cfg.mpls_interfaces.iter().enumerate() {
        let path = format!("mpls_interfaces[{i}].device");
        let prefix = mpls.kind.device_prefix();
        let correct_driver = valid_prefixed_device_name(&mpls.device, prefix);
        check_typed_device_name(
            &mut report,
            &mut device_names,
            &path,
            &mpls.device,
            correct_driver,
            "invalid_mpls_device",
            format!(
                "MPLS device {:?} must match {}<digits> for kind {}",
                mpls.device,
                prefix,
                mpls.kind.as_str()
            ),
        );
    }

    let interface_names: HashSet<&str> = cfg.interfaces.iter().map(|i| i.name.as_str()).collect();
    let vlan_names: HashSet<&str> = cfg.vlans.iter().map(|v| v.device.as_str()).collect();
    let bridge_names: HashSet<&str> = cfg.bridges.iter().map(|b| b.device.as_str()).collect();
    let trunk_names: HashSet<&str> = cfg.trunks.iter().map(|t| t.device.as_str()).collect();
    let aggr_names: HashSet<&str> = cfg.aggr.iter().map(|a| a.device.as_str()).collect();
    let mpls_names: HashSet<&str> = cfg
        .mpls_interfaces
        .iter()
        .map(|m| m.device.as_str())
        .collect();
    let mut alias_parent_names: HashSet<&str> = interface_names.clone();
    alias_parent_names.extend(vlan_names.iter().copied());
    alias_parent_names.extend(bridge_names.iter().copied());
    alias_parent_names.extend(trunk_names.iter().copied());
    alias_parent_names.extend(aggr_names.iter().copied());
    alias_parent_names.extend(mpls_names.iter().copied());

    let mut vlan_parent_names: HashSet<&str> = interface_names.clone();
    vlan_parent_names.extend(trunk_names.iter().copied());
    vlan_parent_names.extend(aggr_names.iter().copied());
    vlan_parent_names.extend(vlan_names.iter().copied());

    let mut bridge_member_pool: HashSet<&str> = interface_names.clone();
    bridge_member_pool.extend(vlan_names.iter().copied());
    bridge_member_pool.extend(trunk_names.iter().copied());
    bridge_member_pool.extend(aggr_names.iter().copied());

    let mut tracker = IpTracker::default();

    // Interfaces.
    for (i, iface) in cfg.interfaces.iter().enumerate() {
        let base = format!("interfaces[{i}]");
        validate_description(
            &mut report,
            &format!("{base}.description"),
            &iface.description,
            true,
        );
        validate_mtu(&mut report, &format!("{base}.mtu"), iface.mtu);
        validate_rdomain_ref(&mut report, format!("{base}.rdomain"), cfg, iface.rdomain);
        validate_ip_configs(&mut report, &base, &iface.ipv4, &iface.ipv6, &mut tracker);
    }

    // VLANs.
    let mut vlan_ids: HashSet<&str> = HashSet::new();
    let mut parent_tags: HashSet<(&'static str, &str, u16)> = HashSet::new();
    for (i, vlan) in cfg.vlans.iter().enumerate() {
        let base = format!("vlans[{i}]");
        if !vlan_ids.insert(vlan.id.as_str()) {
            report.error(
                format!("{base}.id"),
                "duplicate_id",
                format!("duplicate VLAN id {}", vlan.id),
            );
        }
        if !(1..=4094).contains(&vlan.tag) {
            report.error(
                format!("{base}.tag"),
                "invalid_vlan_tag",
                format!("VLAN tag {} must be between 1 and 4094", vlan.tag),
            );
        }
        if !valid_ifname(&vlan.parent) {
            report.error(
                format!("{base}.parent"),
                "invalid_parent",
                format!("invalid parent interface name {:?}", vlan.parent),
            );
        } else if vlan.parent == vlan.device {
            report.error(
                format!("{base}.parent"),
                "self_parent",
                "VLAN parent must differ from its device name",
            );
        } else if !vlan_parent_names.contains(vlan.parent.as_str()) {
            report.error(
                format!("{base}.parent"),
                "unknown_parent",
                format!(
                    "parent interface {:?} does not exist as an interface, trunk, aggr or VLAN",
                    vlan.parent
                ),
            );
        } else if vlan_parent_has_cycle(cfg, i) {
            report.error(
                format!("{base}.parent"),
                "vlan_parent_cycle",
                format!("VLAN parent chain for {:?} contains a cycle", vlan.device),
            );
        }
        let driver = if vlan.is_svlan() { "svlan" } else { "vlan" };
        if !parent_tags.insert((driver, vlan.parent.as_str(), vlan.tag)) {
            report.error(
                format!("{base}.tag"),
                "duplicate_vlan_tag",
                format!(
                    "{} tag {} on parent {:?} is already defined",
                    driver, vlan.tag, vlan.parent
                ),
            );
        }
        if matches!(vlan.rxprio, Some(VlanRxPrio::Prio(value)) if value > 7) {
            report.error(
                format!("{base}.rxprio"),
                "invalid_rxprio",
                "VLAN rxprio must be between 0 and 7, packet or outer",
            );
        }
        if matches!(vlan.txprio, Some(VlanTxPrio::Prio(value)) if value > 7) {
            report.error(
                format!("{base}.txprio"),
                "invalid_txprio",
                "VLAN txprio must be between 0 and 7 or packet",
            );
        }
        validate_rdomain_ref(&mut report, format!("{base}.rdomain"), cfg, vlan.rdomain);
        validate_description(
            &mut report,
            &format!("{base}.description"),
            &vlan.description,
            true,
        );
        validate_mtu(&mut report, &format!("{base}.mtu"), vlan.mtu);
        validate_ip_configs(&mut report, &base, &vlan.ipv4, &vlan.ipv6, &mut tracker);
    }

    // Bridges.
    let mut bridge_ids: HashSet<&str> = HashSet::new();
    let mut member_bridge: HashMap<&str, &str> = HashMap::new();
    for (i, bridge) in cfg.bridges.iter().enumerate() {
        let base = format!("bridges[{i}]");
        if !bridge_ids.insert(bridge.id.as_str()) {
            report.error(
                format!("{base}.id"),
                "duplicate_id",
                format!("duplicate bridge id {}", bridge.id),
            );
        }
        if bridge.members.is_empty() {
            report.error(
                format!("{base}.members"),
                "empty_members",
                "bridge must have at least one member",
            );
        }
        let mut local: HashSet<&str> = HashSet::new();
        for member in &bridge.members {
            if !valid_ifname(member) {
                report.error(
                    format!("{base}.members"),
                    "invalid_member",
                    format!("invalid bridge member name {member:?}"),
                );
            }
            if member == &bridge.device {
                report.error(
                    format!("{base}.members"),
                    "self_member",
                    format!("bridge {:?} cannot be its own member", bridge.device),
                );
                continue;
            }
            if !local.insert(member.as_str()) {
                report.error(
                    format!("{base}.members"),
                    "duplicate_member",
                    format!("member {member:?} is listed more than once"),
                );
                continue;
            }
            if valid_ifname(member) && !bridge_member_pool.contains(member.as_str()) {
                report.error(
                    format!("{base}.members"),
                    "unknown_member",
                    format!("bridge member {member:?} does not exist"),
                );
            }
            if let Some(first) = member_bridge.get(member.as_str()) {
                report.error(
                    format!("{base}.members"),
                    "member_in_multiple_bridges",
                    format!("member {member:?} is already used by bridge {first:?}"),
                );
            } else {
                member_bridge.insert(member.as_str(), bridge.device.as_str());
            }
        }
        validate_description(
            &mut report,
            &format!("{base}.description"),
            &bridge.description,
            true,
        );
        validate_mtu(&mut report, &format!("{base}.mtu"), bridge.mtu);
        validate_rdomain_ref(&mut report, format!("{base}.rdomain"), cfg, bridge.rdomain);
        validate_ip_configs(&mut report, &base, &bridge.ipv4, &bridge.ipv6, &mut tracker);
    }

    // Trunks.
    let bridge_members_all: HashSet<&str> = cfg
        .bridges
        .iter()
        .flat_map(|b| b.members.iter().map(String::as_str))
        .collect();
    let aggr_members_all: HashSet<&str> = cfg
        .aggr
        .iter()
        .flat_map(|a| a.members.iter().map(String::as_str))
        .collect();
    let mut trunk_ids: HashSet<&str> = HashSet::new();
    let mut trunk_member_owner: HashMap<&str, &str> = HashMap::new();
    for (i, trunk) in cfg.trunks.iter().enumerate() {
        let base = format!("trunks[{i}]");
        if !trunk_ids.insert(trunk.id.as_str()) {
            report.error(
                format!("{base}.id"),
                "duplicate_id",
                format!("duplicate trunk id {}", trunk.id),
            );
        }
        if !trunk.protocol.is_supported_on_trunk() {
            report.error(
                format!("{base}.protocol"),
                "lacp_not_supported",
                "LACP is not supported by trunk(4) on OpenBSD 7.9 and later; configure an aggr(4) interface with lacpmode instead",
            );
        }
        if trunk.members.is_empty() {
            report.error(
                format!("{base}.members"),
                "empty_members",
                "trunk must have at least one member",
            );
        }
        let mut local: HashSet<&str> = HashSet::new();
        for member in &trunk.members {
            if !valid_ifname(member) {
                report.error(
                    format!("{base}.members"),
                    "invalid_member",
                    format!("invalid trunk member name {member:?}"),
                );
            }
            if member == &trunk.device {
                report.error(
                    format!("{base}.members"),
                    "self_member",
                    format!("trunk {:?} cannot be its own member", trunk.device),
                );
                continue;
            }
            if !local.insert(member.as_str()) {
                report.error(
                    format!("{base}.members"),
                    "duplicate_member",
                    format!("member {member:?} is listed more than once"),
                );
                continue;
            }
            if valid_ifname(member) && !interface_names.contains(member.as_str()) {
                report.error(
                    format!("{base}.members"),
                    "unknown_member",
                    format!("trunk member {member:?} must be a physical interface"),
                );
            }
            if bridge_members_all.contains(member.as_str()) {
                report.error(
                    format!("{base}.members"),
                    "member_in_bridge_and_trunk",
                    format!("member {member:?} is already used by a bridge"),
                );
            }
            if aggr_members_all.contains(member.as_str()) {
                report.error(
                    format!("{base}.members"),
                    "member_in_trunk_and_aggr",
                    format!("member {member:?} is already used by an aggr interface"),
                );
            }
            if let Some(first) = trunk_member_owner.get(member.as_str()) {
                report.error(
                    format!("{base}.members"),
                    "member_in_multiple_trunks",
                    format!("member {member:?} is already used by trunk {first:?}"),
                );
            } else {
                trunk_member_owner.insert(member.as_str(), trunk.device.as_str());
            }
        }
        validate_description(
            &mut report,
            &format!("{base}.description"),
            &trunk.description,
            true,
        );
        validate_mtu(&mut report, &format!("{base}.mtu"), trunk.mtu);
        validate_rdomain_ref(&mut report, format!("{base}.rdomain"), cfg, trunk.rdomain);
        validate_ip_configs(&mut report, &base, &trunk.ipv4, &trunk.ipv6, &mut tracker);
    }

    // Aggr (IEEE 802.1AX LACP) interfaces.
    let mut aggr_ids: HashSet<&str> = HashSet::new();
    let mut aggr_member_owner: HashMap<&str, &str> = HashMap::new();
    for (i, aggr) in cfg.aggr.iter().enumerate() {
        let base = format!("aggr[{i}]");
        if !aggr_ids.insert(aggr.id.as_str()) {
            report.error(
                format!("{base}.id"),
                "duplicate_id",
                format!("duplicate aggr id {}", aggr.id),
            );
        }
        if aggr.members.is_empty() {
            report.error(
                format!("{base}.members"),
                "empty_members",
                "aggr interface must have at least one member",
            );
        }
        let mut local: HashSet<&str> = HashSet::new();
        for member in &aggr.members {
            if !valid_ifname(member) {
                report.error(
                    format!("{base}.members"),
                    "invalid_member",
                    format!("invalid aggr member name {member:?}"),
                );
            }
            if member == &aggr.device {
                report.error(
                    format!("{base}.members"),
                    "self_member",
                    format!("aggr {:?} cannot be its own member", aggr.device),
                );
                continue;
            }
            if !local.insert(member.as_str()) {
                report.error(
                    format!("{base}.members"),
                    "duplicate_member",
                    format!("member {member:?} is listed more than once"),
                );
                continue;
            }
            if valid_ifname(member) && !interface_names.contains(member.as_str()) {
                report.error(
                    format!("{base}.members"),
                    "unknown_member",
                    format!("aggr member {member:?} must be a physical interface"),
                );
            }
            if bridge_members_all.contains(member.as_str()) {
                report.error(
                    format!("{base}.members"),
                    "member_in_bridge_and_aggr",
                    format!("member {member:?} is already used by a bridge"),
                );
            }
            if let Some(first) = trunk_member_owner.get(member.as_str()) {
                report.error(
                    format!("{base}.members"),
                    "member_in_trunk_and_aggr",
                    format!("member {member:?} is already used by trunk {first:?}"),
                );
            }
            if let Some(first) = aggr_member_owner.get(member.as_str()) {
                report.error(
                    format!("{base}.members"),
                    "member_in_multiple_aggrs",
                    format!("member {member:?} is already used by aggr {first:?}"),
                );
            } else {
                aggr_member_owner.insert(member.as_str(), aggr.device.as_str());
            }
        }
        validate_description(
            &mut report,
            &format!("{base}.description"),
            &aggr.description,
            true,
        );
        validate_mtu(&mut report, &format!("{base}.mtu"), aggr.mtu);
        validate_rdomain_ref(&mut report, format!("{base}.rdomain"), cfg, aggr.rdomain);
        validate_ip_configs(&mut report, &base, &aggr.ipv4, &aggr.ipv6, &mut tracker);
    }

    // IP aliases on existing devices.
    let mut alias_ids: HashSet<&str> = HashSet::new();
    let mut alias_addresses: HashSet<(&str, IpAddr)> = HashSet::new();
    for (i, alias) in cfg.ip_aliases.iter().enumerate() {
        let base = format!("ip_aliases[{i}]");
        if !alias_ids.insert(alias.id.as_str()) {
            report.error(
                format!("{base}.id"),
                "duplicate_id",
                format!("duplicate IP alias id {}", alias.id),
            );
        }
        if !valid_ifname(&alias.interface) {
            report.error(
                format!("{base}.interface"),
                "invalid_interface",
                format!("invalid alias interface name {:?}", alias.interface),
            );
        } else if !alias_parent_names.contains(alias.interface.as_str()) {
            report.error(
                format!("{base}.interface"),
                "unknown_interface",
                format!(
                    "alias interface {:?} does not exist as an interface, VLAN, bridge or trunk",
                    alias.interface
                ),
            );
        }
        if !valid_gateway_address(&alias.address) {
            report.error(
                format!("{base}.address"),
                "invalid_alias_address",
                format!("invalid alias address {}", alias.address),
            );
        }
        if !alias_addresses.insert((alias.interface.as_str(), alias.address)) {
            report.error(
                format!("{base}.address"),
                "duplicate_alias",
                format!(
                    "address {} is already assigned as an alias on interface {:?}",
                    alias.address, alias.interface
                ),
            );
        }
        validate_description(
            &mut report,
            &format!("{base}.description"),
            &alias.description,
            false,
        );
    }

    // PPPoE interfaces.
    let mut pppoe_ids: HashSet<&str> = HashSet::new();
    for (i, pppoe) in cfg.pppoe_interfaces.iter().enumerate() {
        let base = format!("pppoe_interfaces[{i}]");
        if !pppoe_ids.insert(pppoe.id.as_str()) {
            report.error(
                format!("{base}.id"),
                "duplicate_id",
                format!("duplicate PPPoE interface id {}", pppoe.id),
            );
        }
        if !valid_ifname(&pppoe.parent) {
            report.error(
                format!("{base}.parent"),
                "invalid_parent",
                format!("invalid parent interface name {:?}", pppoe.parent),
            );
        } else if pppoe.parent == pppoe.device {
            report.error(
                format!("{base}.parent"),
                "self_parent",
                "PPPoE parent must differ from its device name",
            );
        } else if !device_names.contains(&pppoe.parent) {
            report.error(
                format!("{base}.parent"),
                "unknown_parent",
                format!("PPPoE parent interface {:?} does not exist", pppoe.parent),
            );
        }
        validate_description(
            &mut report,
            &format!("{base}.description"),
            &pppoe.description,
            true,
        );
        validate_mtu(&mut report, &format!("{base}.mtu"), pppoe.mtu);
        validate_rdomain_ref(&mut report, format!("{base}.rdomain"), cfg, pppoe.rdomain);
        let needs_credentials = pppoe.auth_proto.requires_credentials();
        if needs_credentials {
            if pppoe.auth_name.is_empty() {
                report.error(
                    format!("{base}.auth_name"),
                    "auth_name_required",
                    "PPPoE PAP/CHAP authentication requires auth_name",
                );
            }
            let has_key = matches!(pppoe.auth_key.as_deref(), Some(key) if !key.is_empty());
            if !has_key {
                report.error(
                    format!("{base}.auth_key"),
                    "auth_key_required",
                    "PPPoE PAP/CHAP authentication requires auth_key",
                );
            }
        }
        if !pppoe.auth_name.is_empty() && !valid_safe_token(&pppoe.auth_name) {
            report.error(
                format!("{base}.auth_name"),
                "invalid_auth_name",
                "auth_name must not contain control characters, whitespace, quotes or backslashes",
            );
        }
        if let Some(key) = &pppoe.auth_key {
            if !key.is_empty() && !valid_safe_token(key) {
                report.error(
                    format!("{base}.auth_key"),
                    "invalid_auth_key",
                    "auth_key must not contain control characters, whitespace, quotes or backslashes",
                );
            } else if key.is_empty() && !needs_credentials {
                report.error(
                    format!("{base}.auth_key"),
                    "invalid_auth_key",
                    "auth_key must not be empty when set",
                );
            }
        }
        if let Some(service) = &pppoe.service {
            if !valid_hostname_arg(service) {
                report.error(
                    format!("{base}.service"),
                    "invalid_service",
                    "service must not be empty or contain control characters, double quotes or backslashes",
                );
            }
        }
        if let Some(ac) = &pppoe.ac {
            if !valid_hostname_arg(ac) {
                report.error(
                    format!("{base}.ac"),
                    "invalid_ac",
                    "ac must not be empty or contain control characters, double quotes or backslashes",
                );
            }
        }
        let needs_peer_credentials = pppoe
            .peer_proto
            .is_some_and(|proto| proto.requires_credentials());
        if needs_peer_credentials {
            if pppoe.peer_name.is_empty() {
                report.error(
                    format!("{base}.peer_name"),
                    "peer_name_required",
                    "PPPoE peer PAP/CHAP authentication requires peer_name",
                );
            }
            let has_peer_key = matches!(pppoe.peer_key.as_deref(), Some(key) if !key.is_empty());
            if !has_peer_key {
                report.error(
                    format!("{base}.peer_key"),
                    "peer_key_required",
                    "PPPoE peer PAP/CHAP authentication requires peer_key",
                );
            }
        }
        if !pppoe.peer_name.is_empty() && !valid_safe_token(&pppoe.peer_name) {
            report.error(
                format!("{base}.peer_name"),
                "invalid_peer_name",
                "peer_name must not contain control characters, whitespace, quotes or backslashes",
            );
        }
        if let Some(key) = &pppoe.peer_key {
            if !key.is_empty() && !valid_safe_token(key) {
                report.error(
                    format!("{base}.peer_key"),
                    "invalid_peer_key",
                    "peer_key must not contain control characters, whitespace, quotes or backslashes",
                );
            } else if key.is_empty() && !needs_peer_credentials {
                report.error(
                    format!("{base}.peer_key"),
                    "invalid_peer_key",
                    "peer_key must not be empty when set",
                );
            }
        }
        let mut seen_peer_flags: HashSet<crate::advanced::PppoePeerFlag> = HashSet::new();
        for flag in &pppoe.peer_flags {
            if !seen_peer_flags.insert(*flag) {
                report.error(
                    format!("{base}.peer_flags"),
                    "duplicate_peer_flag",
                    format!(
                        "peer flag {} is listed more than once",
                        flag.as_ifconfig_str()
                    ),
                );
            }
        }
    }

    // Tunnel interfaces.
    let mut tunnel_ids: HashSet<&str> = HashSet::new();
    for (i, tunnel) in cfg.tunnels.iter().enumerate() {
        let base = format!("tunnels[{i}]");
        if !tunnel_ids.insert(tunnel.id.as_str()) {
            report.error(
                format!("{base}.id"),
                "duplicate_id",
                format!("duplicate tunnel id {}", tunnel.id),
            );
        }
        validate_description(
            &mut report,
            &format!("{base}.description"),
            &tunnel.description,
            true,
        );
        validate_mtu(&mut report, &format!("{base}.mtu"), tunnel.mtu);
        validate_rdomain_ref(&mut report, format!("{base}.rdomain"), cfg, tunnel.rdomain);
        validate_rdomain_ref(
            &mut report,
            format!("{base}.tunneldomain"),
            cfg,
            tunnel.tunneldomain,
        );

        // Parent validation depends on the tunnel driver and mode.
        match tunnel.kind {
            TunnelKind::Vxlan => {
                if let Some(parent) = &tunnel.parent {
                    let learning = tunnel.remote.as_ref().is_some_and(IpAddr::is_multicast);
                    if learning {
                        validate_tunnel_parent(
                            &mut report,
                            &base,
                            parent,
                            &tunnel.device,
                            &device_names,
                        );
                    } else {
                        report.error(
                            format!("{base}.parent"),
                            "parent_not_supported",
                            "parent is only supported for vxlan multicast learning mode",
                        );
                    }
                }
            }
            TunnelKind::Nvgre => match &tunnel.parent {
                Some(parent) => validate_tunnel_parent(
                    &mut report,
                    &base,
                    parent,
                    &tunnel.device,
                    &device_names,
                ),
                None => report.error(
                    format!("{base}.parent"),
                    "parent_required",
                    "nvgre tunnels require a parent interface",
                ),
            },
            _ => {
                if tunnel.parent.is_some() {
                    report.error(
                        format!("{base}.parent"),
                        "parent_not_supported",
                        "parent is only supported for vxlan learning mode and nvgre tunnels",
                    );
                }
            }
        }

        if !valid_tunnel_local(&tunnel.local) {
            report.error(
                format!("{base}.local"),
                "invalid_local",
                format!("invalid tunnel local address {}", tunnel.local),
            );
        }

        match tunnel.kind {
            TunnelKind::Gif | TunnelKind::Gre | TunnelKind::Egre => match &tunnel.remote {
                None => report.error(
                    format!("{base}.remote"),
                    "remote_required",
                    format!("{} tunnels require a remote address", tunnel.kind.as_str()),
                ),
                Some(remote) => {
                    if NetFamily::of_ip(remote) != NetFamily::of_ip(&tunnel.local) {
                        report.error(
                            format!("{base}.remote"),
                            "tunnel_family_mismatch",
                            "tunnel local and remote addresses must have the same family",
                        );
                    }
                    if !valid_tunnel_unicast_remote(remote) {
                        report.error(
                            format!("{base}.remote"),
                            "invalid_remote",
                            format!("invalid tunnel remote address {}", remote),
                        );
                    }
                }
            },
            TunnelKind::Mgre => {
                if tunnel.remote.is_some() {
                    report.error(
                        format!("{base}.remote"),
                        "remote_not_allowed",
                        "mgre tunnels use tunneladdr and must not set remote",
                    );
                }
            }
            TunnelKind::Nvgre => match &tunnel.remote {
                None => report.error(
                    format!("{base}.remote"),
                    "remote_required",
                    "nvgre tunnels require a multicast remote address",
                ),
                Some(remote) => {
                    if NetFamily::of_ip(remote) != NetFamily::of_ip(&tunnel.local) {
                        report.error(
                            format!("{base}.remote"),
                            "tunnel_family_mismatch",
                            "tunnel local and remote addresses must have the same family",
                        );
                    }
                    if !remote.is_multicast() {
                        report.error(
                            format!("{base}.remote"),
                            "invalid_remote",
                            format!("nvgre remote address {remote} must be multicast"),
                        );
                    }
                }
            },
            TunnelKind::Vxlan => {
                if let Some(remote) = &tunnel.remote {
                    if NetFamily::of_ip(remote) != NetFamily::of_ip(&tunnel.local) {
                        report.error(
                            format!("{base}.remote"),
                            "tunnel_family_mismatch",
                            "tunnel local and remote addresses must have the same family",
                        );
                    }
                    if !remote.is_multicast() && !valid_tunnel_unicast_remote(remote) {
                        report.error(
                            format!("{base}.remote"),
                            "invalid_remote",
                            format!("invalid tunnel remote address {}", remote),
                        );
                    }
                }
            }
        }

        if let Some(port) = tunnel.remote_port {
            if tunnel.kind != TunnelKind::Vxlan {
                report.error(
                    format!("{base}.remote_port"),
                    "remote_port_not_supported",
                    "remote_port is only supported for vxlan tunnels",
                );
            } else if tunnel.remote.is_none() {
                report.error(
                    format!("{base}.remote_port"),
                    "remote_port_requires_remote",
                    "remote_port requires a vxlan remote address",
                );
            } else if port == 0 {
                report.error(
                    format!("{base}.remote_port"),
                    "invalid_remote_port",
                    "remote_port must be between 1 and 65535",
                );
            }
        }

        if let Some(vnetid) = tunnel.vnetid {
            match tunnel.kind {
                TunnelKind::Gif => report.error(
                    format!("{base}.vnetid"),
                    "vnetid_not_supported",
                    "vnetid is not supported for gif tunnels",
                ),
                TunnelKind::Gre | TunnelKind::Mgre | TunnelKind::Egre => {}
                TunnelKind::Nvgre | TunnelKind::Vxlan => {
                    if vnetid > MAX_VXLAN_VNI {
                        report.error(
                            format!("{base}.vnetid"),
                            "invalid_vnetid",
                            format!("vnetid {vnetid} must be between 0 and 16777215"),
                        );
                    }
                }
            }
        }
        if tunnel.kind == TunnelKind::Nvgre && tunnel.vnetid.is_none() {
            report.error(
                format!("{base}.vnetid"),
                "vnetid_required",
                "nvgre tunnels require a vnetid",
            );
        }

        if let Some(keepalive) = &tunnel.keepalive {
            match tunnel.kind {
                TunnelKind::Gre | TunnelKind::Mgre | TunnelKind::Egre | TunnelKind::Nvgre => {
                    if keepalive.period == 0 {
                        report.error(
                            format!("{base}.keepalive.period"),
                            "invalid_keepalive",
                            "keepalive period must be at least 1",
                        );
                    }
                    if keepalive.count < 2 {
                        report.error(
                            format!("{base}.keepalive.count"),
                            "invalid_keepalive",
                            "keepalive count must be at least 2",
                        );
                    }
                }
                _ => report.error(
                    format!("{base}.keepalive"),
                    "keepalive_not_supported",
                    "keepalive is only supported for gre, mgre, egre and nvgre tunnels",
                ),
            }
        }

        let vxlan_endpoint_mode = tunnel.kind == TunnelKind::Vxlan && tunnel.remote.is_none();
        if !tunnel.endpoints.is_empty() {
            if !vxlan_endpoint_mode {
                report.error(
                    format!("{base}.endpoints"),
                    "endpoints_not_supported",
                    "endpoint entries are only supported for vxlan endpoint mode (no remote address)",
                );
            } else {
                for (j, endpoint) in tunnel.endpoints.iter().enumerate() {
                    if !valid_gateway_address(&endpoint.dest_address) {
                        report.error(
                            format!("{base}.endpoints[{j}].dest_address"),
                            "invalid_endpoint_address",
                            format!(
                                "endpoint destination address {} must be a unicast address",
                                endpoint.dest_address
                            ),
                        );
                    }
                    if !valid_mac_address(&endpoint.dest_mac) {
                        report.error(
                            format!("{base}.endpoints[{j}].dest_mac"),
                            "invalid_endpoint_mac",
                            format!(
                                "endpoint destination MAC {:?} must have the form xx:xx:xx:xx:xx:xx",
                                endpoint.dest_mac
                            ),
                        );
                    }
                }
            }
        }

        if let Some(prio) = tunnel.rxprio {
            if matches!(prio, TunnelPrio::Prio(value) if value > 7) {
                report.error(
                    format!("{base}.rxprio"),
                    "invalid_rxprio",
                    "tunnel rxprio must be between 0 and 7, packet, outer or payload",
                );
            }
        }
        if let Some(prio) = tunnel.txprio {
            match prio {
                TunnelPrio::Prio(value) if value > 7 => report.error(
                    format!("{base}.txprio"),
                    "invalid_txprio",
                    "tunnel txprio must be between 0 and 7, packet or payload",
                ),
                TunnelPrio::Outer => report.error(
                    format!("{base}.txprio"),
                    "invalid_txprio",
                    "tunnel txprio must be between 0 and 7, packet or payload",
                ),
                _ => {}
            }
        }
        if tunnel.vnetflowid && tunnel.kind == TunnelKind::Gif {
            report.error(
                format!("{base}.vnetflowid"),
                "vnetflowid_not_supported",
                "vnetflowid is not supported for gif tunnels",
            );
        }
        if tunnel.ttl == Some(0) {
            report.error(
                format!("{base}.ttl"),
                "invalid_ttl",
                "tunnel TTL must be between 1 and 255",
            );
        }
        validate_ip_configs(&mut report, &base, &tunnel.ipv4, &tunnel.ipv6, &mut tracker);
    }

    // MPLS interfaces.
    let mut mpls_ids: HashSet<&str> = HashSet::new();
    for (i, mpls) in cfg.mpls_interfaces.iter().enumerate() {
        let base = format!("mpls_interfaces[{i}]");
        if !mpls_ids.insert(mpls.id.as_str()) {
            report.error(
                format!("{base}.id"),
                "duplicate_id",
                format!("duplicate MPLS interface id {}", mpls.id),
            );
        }
        validate_description(
            &mut report,
            &format!("{base}.description"),
            &mpls.description,
            true,
        );
        validate_mtu(&mut report, &format!("{base}.mtu"), mpls.mtu);
        validate_rdomain_ref(&mut report, format!("{base}.rdomain"), cfg, mpls.rdomain);
        validate_rdomain_ref(
            &mut report,
            format!("{base}.tunneldomain"),
            cfg,
            mpls.tunneldomain,
        );
        if mpls.kind == MplsKind::Mpw && mpls.tunneldomain.is_some() {
            report.error(
                format!("{base}.tunneldomain"),
                "unsupported_tunneldomain",
                "tunneldomain on mpw(4) hangs the OpenBSD 8.0 kernel; use mpe/mpip for tunneldomain or set rdomain on mpw",
            );
        }
        if let Some(label) = mpls.mplslabel {
            if !(MIN_MPLS_LABEL..=MAX_MPLS_LABEL).contains(&label) {
                report.error(
                    format!("{base}.mplslabel"),
                    "invalid_mplslabel",
                    format!(
                        "MPLS label {label} must be between {MIN_MPLS_LABEL} and {MAX_MPLS_LABEL}"
                    ),
                );
            }
        }
        if mpls.kind == MplsKind::Mpe {
            if mpls.pwecw {
                report.error(
                    format!("{base}.pwecw"),
                    "mpls_option_not_supported",
                    "pwecw is only supported for mpw and mpip interfaces",
                );
            }
            if mpls.pwefat {
                report.error(
                    format!("{base}.pwefat"),
                    "mpls_option_not_supported",
                    "pwefat is only supported for mpw and mpip interfaces",
                );
            }
            if mpls.pweneighbor.is_some() {
                report.error(
                    format!("{base}.pweneighbor"),
                    "mpls_option_not_supported",
                    "pweneighbor is only supported for mpw and mpip interfaces",
                );
            }
        } else if let Some(neighbor) = &mpls.pweneighbor {
            if !(MIN_MPLS_LABEL..=MAX_MPLS_LABEL).contains(&neighbor.label) {
                report.error(
                    format!("{base}.pweneighbor.label"),
                    "invalid_pweneighbor_label",
                    format!(
                        "pseudowire neighbor label {} must be between {} and {}",
                        neighbor.label, MIN_MPLS_LABEL, MAX_MPLS_LABEL
                    ),
                );
            }
            if !valid_gateway_address(&neighbor.neighbor) {
                report.error(
                    format!("{base}.pweneighbor.neighbor"),
                    "invalid_pweneighbor",
                    format!(
                        "pseudowire neighbor address {} must be a unicast address",
                        neighbor.neighbor
                    ),
                );
            }
        }
        validate_ip_configs(&mut report, &base, &mpls.ipv4, &mpls.ipv6, &mut tracker);
    }

    // Gateways. Gateway and gateway-group names share one case-insensitive
    // namespace because both are route-to target identifiers.
    let mut gateway_ids: HashSet<&str> = HashSet::new();
    let mut gateway_names: HashSet<String> = HashSet::new();
    let gateway_group_names: HashSet<String> = cfg
        .gateway_groups
        .iter()
        .map(|group| group.name.to_ascii_lowercase())
        .collect();
    let mut default_gateways: HashMap<NetFamily, &str> = HashMap::new();
    for (i, gw) in cfg.gateways.iter().enumerate() {
        let base = format!("gateways[{i}]");
        if !gateway_ids.insert(gw.id.as_str()) {
            report.error(
                format!("{base}.id"),
                "duplicate_id",
                format!("duplicate gateway id {}", gw.id),
            );
        }
        if !valid_gateway_name(&gw.name) {
            report.error(
                format!("{base}.name"),
                "invalid_gateway_name",
                format!("invalid gateway name {:?}", gw.name),
            );
        }
        let gw_name_folded = gw.name.to_ascii_lowercase();
        if !gateway_names.insert(gw_name_folded.clone()) {
            report.error(
                format!("{base}.name"),
                "duplicate_gateway_name",
                format!("gateway name {:?} is already in use", gw.name),
            );
        } else if gateway_group_names.contains(&gw_name_folded) {
            report.error(
                format!("{base}.name"),
                "duplicate_gateway_name",
                format!(
                    "gateway name {:?} conflicts with a gateway group name",
                    gw.name
                ),
            );
        }
        let iface_name_ok = valid_ifname(&gw.interface);
        if !iface_name_ok {
            report.error(
                format!("{base}.interface"),
                "invalid_gateway_interface",
                format!("invalid gateway interface name {:?}", gw.interface),
            );
        } else if !device_names.contains(gw.interface.as_str()) {
            report.error(
                format!("{base}.interface"),
                "unknown_gateway_interface",
                format!("gateway interface {:?} does not exist", gw.interface),
            );
        }
        if NetFamily::of_ip(&gw.address) != gw.family {
            report.error(
                format!("{base}.address"),
                "gateway_family_mismatch",
                format!("gateway address {} does not match family", gw.address),
            );
        }
        if !valid_gateway_address(&gw.address) {
            report.error(
                format!("{base}.address"),
                "invalid_gateway_address",
                format!("invalid gateway address {}", gw.address),
            );
        }
        validate_description(
            &mut report,
            &format!("{base}.description"),
            &gw.description,
            false,
        );
        validate_rdomain_ref(&mut report, format!("{base}.rtable"), cfg, gw.rtable);

        if gw.enabled {
            if gw.far {
                report.error(
                    format!("{base}.far"),
                    "far_gateway_enabled",
                    "enabled gateway must not set far",
                );
            }
            if gw.default_gateway {
                if let Some(first) = default_gateways.get(&gw.family) {
                    report.error(
                        format!("{base}.default_gateway"),
                        "duplicate_default_gateway",
                        format!("default gateway for this family is already set by {first:?}"),
                    );
                } else {
                    default_gateways.insert(gw.family, gw.name.as_str());
                }
            }
            if iface_name_ok {
                if let Some((ipv4, ipv6)) = iface_ip_configs(cfg, &gw.interface) {
                    let off_link = match (gw.family, gw.address) {
                        (NetFamily::Inet, IpAddr::V4(addr)) => ipv4_off_link(ipv4, &addr),
                        (NetFamily::Inet6, IpAddr::V6(addr)) => ipv6_off_link(ipv6, &addr),
                        _ => false,
                    };
                    if off_link {
                        report.warning(
                            &base,
                            "gateway_off_link",
                            format!(
                                "gateway {} is not within the subnet of interface {:?}",
                                gw.address, gw.interface
                            ),
                        );
                    }
                }
            }
        }
    }

    // Gateway groups.
    let mut group_ids: HashSet<&str> = HashSet::new();
    for (i, group) in cfg.gateway_groups.iter().enumerate() {
        let base = format!("gateway_groups[{i}]");
        if !group_ids.insert(group.id.as_str()) {
            report.error(
                format!("{base}.id"),
                "duplicate_id",
                format!("duplicate gateway group id {}", group.id),
            );
        }
        if !valid_group_name(&group.name) {
            report.error(
                format!("{base}.name"),
                "invalid_group_name",
                format!("invalid gateway group name {:?}", group.name),
            );
        }
        if !gateway_names.insert(group.name.to_ascii_lowercase()) {
            report.error(
                format!("{base}.name"),
                "duplicate_group_name",
                format!(
                    "gateway group name {:?} conflicts with an existing gateway or gateway group name",
                    group.name
                ),
            );
        }
        if group.members.is_empty() {
            report.error(
                format!("{base}.members"),
                "empty_members",
                "gateway group must have at least one member",
            );
        }
        let mut seen_members: HashSet<&str> = HashSet::new();
        let mut group_family: Option<(NetFamily, &str)> = None;
        for (j, member) in group.members.iter().enumerate() {
            let mbase = format!("{base}.members[{j}]");
            if !seen_members.insert(member.gateway.as_str()) {
                report.error(
                    format!("{mbase}.gateway"),
                    "duplicate_member",
                    format!("gateway {:?} is listed more than once", member.gateway),
                );
            }
            match cfg.gateways.iter().find(|gw| gw.name == member.gateway) {
                None => {
                    report.error(
                        format!("{mbase}.gateway"),
                        "unknown_gateway",
                        format!("gateway {:?} does not exist", member.gateway),
                    );
                }
                Some(gateway) => {
                    if !gateway.enabled {
                        report.error(
                            format!("{mbase}.gateway"),
                            "disabled_gateway",
                            format!("gateway {:?} is disabled", member.gateway),
                        );
                    }
                    match group_family {
                        None => group_family = Some((gateway.family, gateway.name.as_str())),
                        Some((family, first)) if family != gateway.family => {
                            report.error(
                                format!("{mbase}.gateway"),
                                "mixed_gateway_families",
                                format!(
                                    "gateway {:?} family differs from member {:?}",
                                    member.gateway, first
                                ),
                            );
                        }
                        Some(_) => {}
                    }
                }
            }
            if let Some(weight) = member.weight {
                if weight == 0 {
                    report.error(
                        format!("{mbase}.weight"),
                        "invalid_weight",
                        "gateway weight must be between 1 and 65535",
                    );
                }
                if group.mode != GatewayGroupMode::LoadBalance {
                    report.error(
                        format!("{mbase}.weight"),
                        "weight_not_allowed",
                        "weights are only allowed for load_balance gateway groups",
                    );
                }
            }
        }
        for (k, target) in group.check_targets.iter().enumerate() {
            if !valid_gateway_address(target) {
                report.error(
                    format!("{base}.check_targets[{k}]"),
                    "invalid_check_target",
                    format!("check target {target} must be a unicast address"),
                );
            }
        }
        if !(1..=3600).contains(&group.check_interval_secs) {
            report.error(
                format!("{base}.check_interval_secs"),
                "invalid_check_interval",
                "check_interval_secs must be between 1 and 3600",
            );
        }
        if !(100..=10000).contains(&group.check_timeout_ms) {
            report.error(
                format!("{base}.check_timeout_ms"),
                "invalid_check_timeout",
                "check_timeout_ms must be between 100 and 10000",
            );
        }
        if !(1..=100).contains(&group.failures_threshold) {
            report.error(
                format!("{base}.failures_threshold"),
                "invalid_failures_threshold",
                "failures_threshold must be between 1 and 100",
            );
        }
        if !(1..=100).contains(&group.successes_threshold) {
            report.error(
                format!("{base}.successes_threshold"),
                "invalid_successes_threshold",
                "successes_threshold must be between 1 and 100",
            );
        }
        validate_description(
            &mut report,
            &format!("{base}.description"),
            &group.description,
            false,
        );
    }

    // Static routes.
    let mut route_ids: HashSet<&str> = HashSet::new();
    let mut route_nets: HashSet<ipnet::IpNet> = HashSet::new();
    for (i, route) in cfg.static_routes.iter().enumerate() {
        let base = format!("static_routes[{i}]");
        if !route_ids.insert(route.id.as_str()) {
            report.error(
                format!("{base}.id"),
                "duplicate_id",
                format!("duplicate static route id {}", route.id),
            );
        }
        validate_description(
            &mut report,
            &format!("{base}.description"),
            &route.description,
            false,
        );
        validate_rdomain_ref(&mut report, format!("{base}.rtable"), cfg, route.rtable);
        if route.network.prefix_len() == 0 {
            report.error(
                format!("{base}.network"),
                "default_route_use_gateway",
                "use gateway default_gateway instead",
            );
        }
        if !route_nets.insert(route.network) {
            report.error(
                format!("{base}.network"),
                "duplicate_route",
                format!("static route for {} is already defined", route.network),
            );
        }
        match cfg.gateways.iter().find(|g| g.name == route.gateway) {
            None => {
                report.error(
                    format!("{base}.gateway"),
                    "unknown_gateway",
                    format!("gateway {:?} does not exist", route.gateway),
                );
            }
            Some(gw) => {
                if !gw.enabled {
                    report.error(
                        format!("{base}.gateway"),
                        "disabled_gateway",
                        format!("gateway {:?} is disabled", route.gateway),
                    );
                }
                if NetFamily::of_net(&route.network) != gw.family {
                    report.error(
                        format!("{base}.gateway"),
                        "route_family_mismatch",
                        format!("route family does not match gateway {:?}", route.gateway),
                    );
                }
            }
        }
    }

    let errors = report.error_count();
    let warnings = report.warning_count();
    let rdomains = cfg.rdomains.len();
    let interfaces = cfg.interfaces.len();
    let vlans = cfg.vlans.len();
    let bridges = cfg.bridges.len();
    let trunks = cfg.trunks.len();
    let aggr = cfg.aggr.len();
    let ip_aliases = cfg.ip_aliases.len();
    let pppoe_interfaces = cfg.pppoe_interfaces.len();
    let tunnels = cfg.tunnels.len();
    let mpls_interfaces = cfg.mpls_interfaces.len();
    let gateways = cfg.gateways.len();
    let gateway_groups = cfg.gateway_groups.len();
    let static_routes = cfg.static_routes.len();
    if errors > 0 {
        tracing::warn!(
            event = "net.validation_failed",
            errors = errors,
            warnings = warnings,
            rdomains = rdomains,
            interfaces = interfaces,
            vlans = vlans,
            bridges = bridges,
            trunks = trunks,
            aggr = aggr,
            ip_aliases = ip_aliases,
            pppoe_interfaces = pppoe_interfaces,
            tunnels = tunnels,
            mpls_interfaces = mpls_interfaces,
            gateways = gateways,
            gateway_groups = gateway_groups,
            static_routes = static_routes,
            "network configuration validation failed"
        );
    } else {
        tracing::debug!(
            event = "net.validation_passed",
            warnings = warnings,
            rdomains = rdomains,
            interfaces = interfaces,
            vlans = vlans,
            bridges = bridges,
            trunks = trunks,
            aggr = aggr,
            ip_aliases = ip_aliases,
            pppoe_interfaces = pppoe_interfaces,
            tunnels = tunnels,
            mpls_interfaces = mpls_interfaces,
            gateways = gateways,
            gateway_groups = gateway_groups,
            static_routes = static_routes,
            "network configuration validated"
        );
    }
    report
}
