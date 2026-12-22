//! WireGuard (`wg(4)` via `ifconfig(8)`) configuration model, validation and
//! command rendering.
//!
//! Keys never touch files: interfaces are configured with `ifconfig`
//! commands, and every command carrying `wgkey`, `wgpsk` or peer keys is
//! marked [`CommandSpec::sensitive`] so it is redacted from logs.

use crate::util::{cidr_network, cidr_with_addr, valid_description, valid_dns_name};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine as _;
use ipnet::IpNet;
use opnrs_core::exec::CommandSpec;
use opnrs_core::validation::ValidationReport;
use opnrs_core::Id;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct WireGuardConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub interfaces: Vec<WgInterface>,
}

impl fmt::Debug for WgInterface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WgInterface")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("description", &self.description)
            .field("private_key", &"<redacted>")
            .field("listen_port", &self.listen_port)
            .field("rtable", &self.rtable)
            .field("addresses", &self.addresses)
            .field("enabled", &self.enabled)
            .field("peers", &self.peers)
            .finish()
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct WgInterface {
    pub id: Id,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub private_key: String,
    #[serde(default)]
    pub listen_port: Option<u16>,
    /// Routing table used to exchange traffic with peers (`wgrtable <n>`).
    #[serde(default)]
    pub rtable: Option<u8>,
    #[serde(default)]
    pub addresses: Vec<IpNet>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub peers: Vec<WgPeer>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct WgPeer {
    pub id: Id,
    #[serde(default)]
    pub description: String,
    pub public_key: String,
    #[serde(default)]
    pub preshared_key: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub allowed_ips: Vec<IpNet>,
    #[serde(default)]
    pub persistent_keepalive: Option<u16>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl fmt::Debug for WgPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WgPeer")
            .field("id", &self.id)
            .field("description", &self.description)
            .field("public_key", &self.public_key)
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "<redacted>"),
            )
            .field("endpoint", &self.endpoint)
            .field("allowed_ips", &self.allowed_ips)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// Decode a WireGuard key: standard base64 (padded or unpadded) encoding of
/// exactly 32 bytes. All-zero keys are rejected (returns `None`). Rejected
/// keys are logged at `debug` without logging the key material.
pub fn decode_wg_key(s: &str) -> Option<[u8; 32]> {
    let decoded = match STANDARD.decode(s).or_else(|_| STANDARD_NO_PAD.decode(s)) {
        Ok(decoded) => decoded,
        Err(_) => {
            tracing::debug!("rejecting WireGuard key that is not valid base64");
            return None;
        }
    };
    let key: [u8; 32] = match decoded.try_into() {
        Ok(key) => key,
        Err(_) => {
            tracing::debug!("rejecting WireGuard key with the wrong decoded length");
            return None;
        }
    };
    if key.iter().all(|b| *b == 0) {
        tracing::debug!("rejecting all-zero WireGuard key");
        return None;
    }
    Some(key)
}

fn parse_port_str(port: &str) -> Option<u16> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let parsed: u16 = port.parse().ok()?;
    if parsed == 0 {
        None
    } else {
        Some(parsed)
    }
}

/// Parse a WireGuard peer endpoint: `ipv4:port`, `hostname:port` or
/// `[ipv6]:port`. Returns `(host, port)` with IPv6 brackets removed.
/// Malformed endpoints are logged at `debug` without echoing the value.
pub fn parse_endpoint(s: &str) -> Option<(String, u16)> {
    if s.is_empty() || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        tracing::debug!("rejecting WireGuard endpoint with empty or invalid characters");
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            tracing::debug!("rejecting WireGuard endpoint with an unclosed IPv6 bracket");
            return None;
        };
        if host.parse::<Ipv6Addr>().is_err() {
            tracing::debug!("rejecting WireGuard endpoint with an invalid IPv6 host");
            return None;
        }
        let Some(port_str) = tail.strip_prefix(':') else {
            tracing::debug!("rejecting WireGuard endpoint without an IPv6 port");
            return None;
        };
        let Some(port) = parse_port_str(port_str) else {
            tracing::debug!("rejecting WireGuard endpoint with an invalid port");
            return None;
        };
        return Some((host.to_string(), port));
    }
    let Some((host, port_str)) = s.rsplit_once(':') else {
        tracing::debug!("rejecting WireGuard endpoint without a port separator");
        return None;
    };
    if host.is_empty() || host.contains(':') {
        tracing::debug!("rejecting WireGuard endpoint with an invalid host");
        return None;
    }
    let Some(port) = parse_port_str(port_str) else {
        tracing::debug!("rejecting WireGuard endpoint with an invalid port");
        return None;
    };
    if host.parse::<Ipv4Addr>().is_err() && !valid_dns_name(host) {
        tracing::debug!("rejecting WireGuard endpoint with an invalid host name");
        return None;
    }
    Some((host.to_string(), port))
}

fn valid_wg_name(name: &str) -> bool {
    match name.strip_prefix("wg") {
        Some(digits) => {
            (1..=4).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
        }
        None => false,
    }
}

fn valid_wg_interface_address(net: &IpNet) -> bool {
    match net.addr() {
        IpAddr::V4(v4) => {
            !(v4.is_unspecified() || v4.is_loopback() || v4.is_multicast() || v4.is_broadcast())
        }
        IpAddr::V6(v6) => !(v6.is_unspecified() || v6.is_loopback() || v6.is_multicast()),
    }
}

fn valid_wg_allowed_ip(net: &IpNet) -> bool {
    match net.trunc() {
        IpNet::V4(v4) => {
            let addr = v4.network();
            !(addr.is_unspecified()
                || addr.is_loopback()
                || addr.is_multicast()
                || addr.is_broadcast())
        }
        IpNet::V6(v6) => {
            let addr = v6.network();
            !(addr.is_unspecified() || addr.is_loopback() || addr.is_multicast())
        }
    }
}

fn valid_wg_endpoint(endpoint: &str) -> bool {
    let Some((host, _port)) = parse_endpoint(endpoint) else {
        return false;
    };
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            !(v4.is_unspecified() || v4.is_loopback() || v4.is_multicast() || v4.is_broadcast())
        }
        Ok(IpAddr::V6(v6)) => !(v6.is_unspecified() || v6.is_loopback() || v6.is_multicast()),
        Err(_) => {
            let lower = host.to_ascii_lowercase();
            !(lower == "localhost"
                || lower == "local"
                || lower.ends_with(".localhost")
                || lower.ends_with(".local"))
        }
    }
}

fn ipnet_range(net: &IpNet) -> (u128, u128) {
    let net = net.trunc();
    match net {
        IpNet::V4(v4) => {
            let start = u32::from(v4.network()) as u128;
            let host_bits = 32 - u32::from(v4.prefix_len());
            let end = if host_bits >= 32 {
                u32::MAX as u128
            } else {
                start | ((1u128 << host_bits) - 1)
            };
            (start, end)
        }
        IpNet::V6(v6) => {
            let start = u128::from(v6.network());
            let host_bits = 128 - u32::from(v6.prefix_len());
            let end = if host_bits >= 128 {
                u128::MAX
            } else {
                start | ((1u128 << host_bits) - 1)
            };
            (start, end)
        }
    }
}

fn wg_nets_overlap(a: &IpNet, b: &IpNet) -> bool {
    let same_family = matches!(
        (a.trunc(), b.trunc()),
        (IpNet::V4(_), IpNet::V4(_)) | (IpNet::V6(_), IpNet::V6(_))
    );
    if !same_family {
        return false;
    }
    let (a_start, a_end) = ipnet_range(a);
    let (b_start, b_end) = ipnet_range(b);
    a_start <= b_end && b_start <= a_end
}

impl WireGuardConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if self.enabled && self.interfaces.is_empty() {
            report.error(
                "interfaces",
                "interfaces_required",
                "at least one WireGuard interface is required when enabled",
            );
        }

        // Decode all interface private keys first so peers can be checked
        // against interfaces declared later in the list.
        let mut all_private_keys: HashSet<[u8; 32]> = HashSet::new();
        for iface in &self.interfaces {
            if let Some(key) = decode_wg_key(&iface.private_key) {
                all_private_keys.insert(key);
            }
        }

        let mut seen_ids: HashSet<&Id> = HashSet::new();
        let mut seen_names: HashSet<&str> = HashSet::new();
        let mut seen_private: HashSet<[u8; 32]> = HashSet::new();
        let mut seen_addresses: HashSet<IpNet> = HashSet::new();
        let mut seen_peer_ids: HashSet<&Id> = HashSet::new();
        let mut seen_public: HashSet<[u8; 32]> = HashSet::new();
        let mut seen_allowed: Vec<(String, IpNet)> = Vec::new();

        for (i, iface) in self.interfaces.iter().enumerate() {
            let base = format!("interfaces[{i}]");

            if !seen_ids.insert(&iface.id) {
                report.error(
                    format!("{base}.id"),
                    "duplicate_id",
                    format!("duplicate interface id: {}", iface.id),
                );
            }

            if !valid_wg_name(&iface.name) {
                report.error(
                    format!("{base}.name"),
                    "invalid_wg_name",
                    format!(
                        "WireGuard interface name must match wg<0-9999>: {:?}",
                        iface.name
                    ),
                );
            }
            if !seen_names.insert(iface.name.as_str()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_interface",
                    format!("duplicate WireGuard interface name: {:?}", iface.name),
                );
            }

            if !valid_description(&iface.description) {
                report.error(
                    format!("{base}.description"),
                    "invalid_description",
                    "description must be at most 128 characters without control characters",
                );
            }

            match decode_wg_key(&iface.private_key) {
                None => report.error(
                    format!("{base}.private_key"),
                    "invalid_key",
                    "private key must be a base64-encoded non-zero 32-byte key",
                ),
                Some(key) => {
                    if !seen_private.insert(key) {
                        report.error(
                            format!("{base}.private_key"),
                            "duplicate_key",
                            "private key is reused by another interface",
                        );
                    }
                }
            }

            if iface.listen_port == Some(0) {
                report.error(
                    format!("{base}.listen_port"),
                    "invalid_port",
                    "listen port must not be 0",
                );
            }

            if iface.enabled && iface.addresses.is_empty() {
                report.error(
                    format!("{base}.addresses"),
                    "addresses_required",
                    "an enabled interface requires at least one address",
                );
            }
            for (k, addr) in iface.addresses.iter().enumerate() {
                if !valid_wg_interface_address(addr) {
                    report.error(
                        format!("{base}.addresses[{k}]"),
                        "invalid_address",
                        format!(
                            "{} is not a usable WireGuard interface address",
                            cidr_with_addr(addr)
                        ),
                    );
                }
                if !seen_addresses.insert(*addr) {
                    report.error(
                        format!("{base}.addresses[{k}]"),
                        "duplicate_address",
                        format!(
                            "address {} is assigned more than once",
                            cidr_with_addr(addr)
                        ),
                    );
                }
            }

            for (j, peer) in iface.peers.iter().enumerate() {
                let pbase = format!("{base}.peers[{j}]");

                if !seen_peer_ids.insert(&peer.id) {
                    report.error(
                        format!("{pbase}.id"),
                        "duplicate_id",
                        format!("duplicate peer id: {}", peer.id),
                    );
                }

                if !valid_description(&peer.description) {
                    report.error(
                        format!("{pbase}.description"),
                        "invalid_description",
                        "description must be at most 128 characters without control characters",
                    );
                }

                match decode_wg_key(&peer.public_key) {
                    None => report.error(
                        format!("{pbase}.public_key"),
                        "invalid_key",
                        "public key must be a base64-encoded non-zero 32-byte key",
                    ),
                    Some(key) => {
                        if all_private_keys.contains(&key) {
                            report.error(
                                format!("{pbase}.public_key"),
                                "key_conflict",
                                "peer public key must not equal any interface private key",
                            );
                        }
                        if !seen_public.insert(key) {
                            report.error(
                                format!("{pbase}.public_key"),
                                "duplicate_key",
                                "public key is reused by another peer",
                            );
                        }
                    }
                }

                if let Some(psk) = &peer.preshared_key {
                    if decode_wg_key(psk).is_none() {
                        report.error(
                            format!("{pbase}.preshared_key"),
                            "invalid_key",
                            "preshared key must be a base64-encoded non-zero 32-byte key",
                        );
                    }
                }

                if let Some(endpoint) = &peer.endpoint {
                    if !valid_wg_endpoint(endpoint) {
                        report.error(
                            format!("{pbase}.endpoint"),
                            "invalid_endpoint",
                            format!("invalid peer endpoint: {endpoint:?}"),
                        );
                    }
                }

                if peer.enabled && peer.allowed_ips.is_empty() {
                    report.error(
                        format!("{pbase}.allowed_ips"),
                        "allowed_ips_required",
                        "an enabled peer requires at least one allowed IP",
                    );
                }
                let mut seen_peer_allowed: HashSet<IpNet> = HashSet::new();
                for (k, allowed) in peer.allowed_ips.iter().enumerate() {
                    if !valid_wg_allowed_ip(allowed) {
                        report.error(
                            format!("{pbase}.allowed_ips[{k}]"),
                            "invalid_allowed_ip",
                            format!(
                                "{} is not a usable WireGuard allowed IP prefix",
                                cidr_network(allowed)
                            ),
                        );
                    }
                    let normalized = allowed.trunc();
                    if !seen_peer_allowed.insert(normalized) {
                        report.error(
                            format!("{pbase}.allowed_ips[{k}]"),
                            "duplicate_allowed_ip",
                            format!("duplicate allowed IP: {}", cidr_network(allowed)),
                        );
                        continue;
                    }
                    if let Some((previous, overlap)) = seen_allowed
                        .iter()
                        .find(|(_, prefix)| wg_nets_overlap(prefix, &normalized))
                    {
                        report.error(
                            format!("{pbase}.allowed_ips[{k}]"),
                            "overlapping_allowed_ip",
                            format!(
                                "allowed IP {} overlaps {} from {}",
                                cidr_network(allowed),
                                cidr_network(overlap),
                                previous
                            ),
                        );
                    } else {
                        seen_allowed.push((format!("{pbase}.allowed_ips[{k}]"), normalized));
                    }
                }

                if peer.persistent_keepalive == Some(0) {
                    report.error(
                        format!("{pbase}.persistent_keepalive"),
                        "invalid_keepalive",
                        "persistent keepalive must be between 1 and 65535 seconds",
                    );
                }
            }
        }

        crate::util::log_validation("wireguard", &report);
        report
    }

    pub fn render_commands(&self) -> Vec<CommandSpec> {
        render_wireguard_commands(self)
    }
}

/// Build the `ifconfig(8)` command sequence that creates and configures all
/// enabled WireGuard interfaces and their enabled peers. Logs interface,
/// peer, command and sensitive command counts at `debug`, with a redacted
/// command list only at `trace`. Key material is never logged.
pub fn render_wireguard_commands(cfg: &WireGuardConfig) -> Vec<CommandSpec> {
    let mut commands = Vec::new();

    for iface in cfg.interfaces.iter().filter(|iface| iface.enabled) {
        commands.push(CommandSpec::new("ifconfig").arg(&iface.name).arg("create"));

        let mut key_cmd = CommandSpec::new("ifconfig")
            .arg(&iface.name)
            .arg("wgkey")
            .arg(&iface.private_key);
        if let Some(port) = iface.listen_port {
            key_cmd = key_cmd.arg("wgport").arg(port.to_string());
        }
        if let Some(rtable) = iface.rtable {
            key_cmd = key_cmd.arg("wgrtable").arg(rtable.to_string());
        }
        commands.push(key_cmd.sensitive());

        commands.push(
            CommandSpec::new("ifconfig")
                .arg(&iface.name)
                .arg("-wgpeerall"),
        );

        for peer in iface.peers.iter().filter(|peer| peer.enabled) {
            let mut cmd = CommandSpec::new("ifconfig")
                .arg(&iface.name)
                .arg("wgpeer")
                .arg(&peer.public_key);
            if !peer.description.is_empty() {
                cmd = cmd.arg("wgdescr").arg(&peer.description);
            }
            for allowed in &peer.allowed_ips {
                cmd = cmd.arg("wgaip").arg(cidr_network(allowed));
            }
            if let Some(endpoint) = &peer.endpoint {
                if let Some((host, port)) = parse_endpoint(endpoint) {
                    cmd = cmd.arg("wgendpoint").arg(host).arg(port.to_string());
                }
            }
            if let Some(keepalive) = peer.persistent_keepalive {
                cmd = cmd.arg("wgpka").arg(keepalive.to_string());
            }
            if let Some(psk) = &peer.preshared_key {
                cmd = cmd.arg("wgpsk").arg(psk);
            }
            // Always sensitive: carries public key and possibly a preshared key.
            commands.push(cmd.sensitive());
        }

        for addr in &iface.addresses {
            let family = match addr {
                IpNet::V4(_) => "inet",
                IpNet::V6(_) => "inet6",
            };
            commands.push(
                CommandSpec::new("ifconfig")
                    .arg(&iface.name)
                    .arg(family)
                    .arg(cidr_with_addr(addr)),
            );
        }

        if !iface.description.is_empty() {
            commands.push(
                CommandSpec::new("ifconfig")
                    .arg(&iface.name)
                    .arg("description")
                    .arg(&iface.description),
            );
        }

        commands.push(CommandSpec::new("ifconfig").arg(&iface.name).arg("up"));
    }

    let enabled_interfaces = cfg.interfaces.iter().filter(|iface| iface.enabled).count();
    let enabled_peers: usize = cfg
        .interfaces
        .iter()
        .filter(|iface| iface.enabled)
        .map(|iface| iface.peers.iter().filter(|peer| peer.enabled).count())
        .sum();
    let sensitive_commands = commands.iter().filter(|command| command.sensitive).count();
    tracing::debug!(
        interfaces = enabled_interfaces,
        peers = enabled_peers,
        commands = commands.len(),
        sensitive_commands = sensitive_commands,
        "rendered WireGuard ifconfig commands"
    );
    tracing::trace!(
        commands = %commands
            .iter()
            .map(CommandSpec::redacted)
            .collect::<Vec<_>>()
            .join("; "),
        "WireGuard command list"
    );
    commands
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;

    #[test]
    fn helpers_reject_bad_input_without_panicking() {
        assert!(decode_wg_key(&STANDARD.encode([7u8; 32])).is_some());
        assert!(decode_wg_key(&STANDARD.encode([0u8; 32])).is_none());
        assert_eq!(parse_endpoint(""), None);
        assert_eq!(parse_endpoint("a:0"), None);
        assert_eq!(
            parse_endpoint("[::1]:1234"),
            Some(("::1".to_string(), 1234))
        );
    }

    #[test]
    fn wg_name_pattern() {
        assert!(valid_wg_name("wg0"));
        assert!(valid_wg_name("wg9999"));
        assert!(!valid_wg_name("wg10000"));
        assert!(!valid_wg_name("wg"));
        assert!(!valid_wg_name("wg_0"));
    }
}
