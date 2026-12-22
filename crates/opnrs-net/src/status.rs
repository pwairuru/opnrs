//! Parsers for OpenBSD status command output (`ifconfig`, `route`, `rcctl`,
//! `sysctl`). All parsers are infallible: unknown or malformed lines are
//! skipped.
//!
//! Malformed lines are counted per parser call and reported in a single
//! warning event with the parser name, skipped count and parsed record count.
//! Raw status output lines are not logged.

use crate::model::NetFamily;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One address assigned to an interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceAddress {
    pub family: NetFamily,
    pub address: IpAddr,
    #[serde(default)]
    pub prefix_len: Option<u8>,
    #[serde(default)]
    pub scope_id: Option<String>,
}

/// Parsed `ifconfig` output for a single interface.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct InterfaceStatus {
    pub name: String,
    pub flags: Vec<String>,
    pub mtu: Option<u32>,
    pub mac: Option<String>,
    pub description: Option<String>,
    pub status: Option<String>,
    pub media: Option<String>,
    pub groups: Vec<String>,
    pub addresses: Vec<InterfaceAddress>,
}

/// One entry from `route -n show`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteEntry {
    pub family: NetFamily,
    pub destination: String,
    pub gateway: String,
    pub flags: String,
    #[serde(default)]
    pub refs: Option<u32>,
    #[serde(default)]
    pub use_count: Option<u64>,
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub priority: Option<u32>,
    #[serde(default)]
    pub interface: Option<String>,
}

fn parse_flags(value: &str) -> Vec<String> {
    let Some(open) = value.find('<') else {
        return Vec::new();
    };
    let inner = &value[open + 1..];
    let inner = inner.trim_end_matches('>');
    inner
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_iface_header(name: &str, rest: &str) -> InterfaceStatus {
    let mut status = InterfaceStatus {
        name: name.to_string(),
        ..InterfaceStatus::default()
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let mut i = 0;
    while i < tokens.len() {
        let token = tokens[i];
        if let Some(value) = token.strip_prefix("flags=") {
            status.flags = parse_flags(value);
        } else if token == "mtu" {
            if let Some(mtu) = tokens.get(i + 1).and_then(|t| t.parse::<u32>().ok()) {
                status.mtu = Some(mtu);
                i += 1;
            }
        }
        i += 1;
    }
    status
}

/// Convert an OpenBSD netmask token (`0xffffff00` or `255.255.255.0`) into a
/// prefix length.
fn netmask_to_prefix(token: &str) -> Option<u8> {
    if let Some(hex) = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
    {
        return u32::from_str_radix(hex, 16)
            .ok()
            .map(|mask| mask.count_ones() as u8);
    }
    token
        .parse::<Ipv4Addr>()
        .ok()
        .map(|mask| u32::from(mask).count_ones() as u8)
}

fn parse_inet(tokens: &[&str], status: &mut InterfaceStatus) -> bool {
    let Some(raw_addr) = tokens.get(1) else {
        return false;
    };
    let (addr_str, mut prefix) = match raw_addr.split_once('/') {
        Some((addr, bits)) => (addr, bits.parse::<u8>().ok()),
        None => (*raw_addr, None),
    };
    let Ok(addr) = addr_str.parse::<Ipv4Addr>() else {
        return false;
    };
    let mut i = 2;
    while i < tokens.len() {
        match tokens[i] {
            "netmask" => {
                if let Some(mask) = tokens.get(i + 1) {
                    prefix = netmask_to_prefix(mask);
                }
                i += 2;
            }
            "-->" | "broadcast" => i += 2,
            _ => i += 1,
        }
    }
    status.addresses.push(InterfaceAddress {
        family: NetFamily::Inet,
        address: IpAddr::V4(addr),
        prefix_len: prefix,
        scope_id: None,
    });
    true
}

fn parse_inet6(tokens: &[&str], status: &mut InterfaceStatus) -> bool {
    let Some(raw_addr) = tokens.get(1) else {
        return false;
    };
    let (addr_with_scope, mut prefix) = match raw_addr.split_once('/') {
        Some((addr, bits)) => (addr, bits.parse::<u8>().ok()),
        None => (*raw_addr, None),
    };
    let (addr_str, scope_id) = match addr_with_scope.split_once('%') {
        Some((addr, scope)) => (
            addr,
            if scope.is_empty() {
                None
            } else {
                Some(scope.to_string())
            },
        ),
        None => (addr_with_scope, None),
    };
    let Ok(addr) = addr_str.parse::<Ipv6Addr>() else {
        return false;
    };
    let mut i = 2;
    while i < tokens.len() {
        if tokens[i] == "prefixlen" {
            if let Some(len) = tokens.get(i + 1).and_then(|t| t.parse::<u8>().ok()) {
                prefix = Some(len);
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    status.addresses.push(InterfaceAddress {
        family: NetFamily::Inet6,
        address: IpAddr::V6(addr),
        prefix_len: prefix,
        scope_id,
    });
    true
}

/// Parse OpenBSD `ifconfig` output into per-interface status records.
///
/// Malformed header, body or address lines are skipped and counted; when any
/// are skipped a single warning event is emitted for this call.
pub fn parse_ifconfig(output: &str) -> Vec<InterfaceStatus> {
    let mut result: Vec<InterfaceStatus> = Vec::new();
    let mut malformed = 0usize;
    for raw_line in output.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indented = line.chars().next().is_some_and(char::is_whitespace);
        if !indented {
            let valid_header = line.split_once(':').and_then(|(name, rest)| {
                let name = name.trim();
                if !name.is_empty() && !name.chars().any(char::is_whitespace) {
                    Some((name, rest))
                } else {
                    None
                }
            });
            match valid_header {
                Some((name, rest)) => result.push(parse_iface_header(name, rest)),
                None => malformed += 1,
            }
            continue;
        }
        let Some(current) = result.last_mut() else {
            malformed += 1;
            continue;
        };
        let body = trimmed;
        if body == "description" {
            continue;
        }
        if let Some(rest) = body.strip_prefix("description:") {
            current.description = Some(rest.trim().to_string());
            continue;
        }
        let tokens: Vec<&str> = body.split_whitespace().collect();
        let Some(first) = tokens.first().copied() else {
            continue;
        };
        match first {
            "lladdr" => {
                if let Some(mac) = tokens.get(1) {
                    current.mac = Some((*mac).to_string());
                }
            }
            "groups:" | "groups" => {
                for group in &tokens[1..] {
                    let group = group.trim_matches(',');
                    if !group.is_empty() && group != ":" {
                        current.groups.push(group.to_string());
                    }
                }
            }
            "media:" => {
                if let Some(rest) = body.strip_prefix("media:") {
                    current.media = Some(rest.trim().to_string());
                }
            }
            "status:" => {
                if let Some(rest) = body.strip_prefix("status:") {
                    current.status = Some(rest.trim().to_string());
                }
            }
            "inet" if !parse_inet(&tokens, current) => malformed += 1,
            "inet6" if !parse_inet6(&tokens, current) => malformed += 1,
            _ => {}
        }
    }
    if malformed > 0 {
        tracing::warn!(
            event = "net.status_malformed",
            parser = "ifconfig",
            skipped = malformed,
            records = result.len(),
            "skipped malformed ifconfig output"
        );
    }
    result
}

fn parse_opt_u32(token: Option<&&str>) -> Option<u32> {
    match token {
        Some(t) if *t != "-" => t.parse::<u32>().ok(),
        _ => None,
    }
}

/// Parse combined `route -n show -inet` / `-inet6` output.
///
/// Lines with fewer than three fields are skipped and counted; when any are
/// skipped a single warning event is emitted for this call.
pub fn parse_routes(output: &str) -> Vec<RouteEntry> {
    let mut family = NetFamily::Inet;
    let mut routes = Vec::new();
    let mut malformed = 0usize;
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        match line {
            "Internet:" => {
                family = NetFamily::Inet;
                continue;
            }
            "Internet6:" => {
                family = NetFamily::Inet6;
                continue;
            }
            _ => {}
        }
        if line.starts_with("Routing tables") || line.starts_with("Destination") {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 {
            malformed += 1;
            continue;
        }
        routes.push(RouteEntry {
            family,
            destination: tokens[0].to_string(),
            gateway: tokens[1].to_string(),
            flags: tokens[2].to_string(),
            refs: tokens.get(3).and_then(|t| t.parse::<u32>().ok()),
            use_count: tokens.get(4).and_then(|t| t.parse::<u64>().ok()),
            mtu: parse_opt_u32(tokens.get(5)),
            priority: parse_opt_u32(tokens.get(6)),
            interface: tokens.get(7).map(|t| (*t).to_string()),
        });
    }
    if malformed > 0 {
        tracing::warn!(
            event = "net.status_malformed",
            parser = "routes",
            skipped = malformed,
            routes = routes.len(),
            "skipped malformed route output"
        );
    }
    routes
}

/// Parse `rcctl ls` output: one or more service names per line, ignoring blank
/// lines and `#` comments.
pub fn parse_rcctl_ls(output: &str) -> Vec<String> {
    let mut services = Vec::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        services.extend(line.split_whitespace().map(str::to_string));
    }
    services
}

/// Parse `sysctl` `key=value` output into a sorted map. Later duplicates win.
///
/// Lines without `=` or with an empty key are skipped and counted; when any
/// are skipped a single warning event is emitted for this call.
pub fn parse_sysctl(output: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut malformed = 0usize;
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            malformed += 1;
            continue;
        };
        let key = key.trim();
        if key.is_empty() {
            malformed += 1;
            continue;
        }
        map.insert(key.to_string(), value.trim().to_string());
    }
    if malformed > 0 {
        tracing::warn!(
            event = "net.status_malformed",
            parser = "sysctl",
            skipped = malformed,
            entries = map.len(),
            "skipped malformed sysctl output"
        );
    }
    map
}
