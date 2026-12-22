//! Label Distribution Protocol daemon (`ldpd(8)`) configuration model,
//! validator and renderer.
//!
//! The model covers the OpenBSD 8.0 `ldpd.conf(5)` grammar: global settings
//! (including TCP MD5 signatures and `rdomain`), per-address-family options,
//! per-interface and per-targeted-neighbor hello timers, neighbor-specific
//! parameters and VPLS layer 2 VPN pseudowires.
//!
//! TCP MD5 signature secrets are ordinary model fields so callers can save
//! them, but they are redacted in `Debug` output and via [`redact_ldp`].
//! [`preserve_ldp_secrets`] restores stored secrets when a caller sends back
//! the workspace `[redacted]` placeholder.

use crate::ddns::REDACTED;
use crate::util::{
    escape_quoted, valid_ifname, valid_prefixed_device, valid_router_id, valid_safe_identifier,
    valid_secret_token, valid_usable_ip,
};
use ipnet::IpNet;
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Maximum decoded TCP MD5 key length accepted by `ldpd(8)`.
const MAX_MD5_KEY_LEN: usize = 80;

fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LdpTransportPreference {
    #[default]
    Ipv4,
    Ipv6,
}

/// Address-family interface entry, accepting both the plain string form
/// (`"em0"`) and the full object form in JSON/TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct LdpInterface {
    /// Interface name (validated with the OpenBSD ifname grammar).
    pub name: String,
    /// `link-hello-holdtime <seconds>` (3..=65535), when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_hello_holdtime: Option<u16>,
    /// `link-hello-interval <seconds>` (1..=65535), when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_hello_interval: Option<u16>,
}

/// Targeted-neighbor entry, accepting both a plain address string and the
/// full object form in JSON/TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LdpTargetedNeighbor {
    /// Neighbor address; the address family must match the enclosing list.
    pub address: IpAddr,
    /// `targeted-hello-holdtime <seconds>` (3..=65535), when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub targeted_hello_holdtime: Option<u16>,
    /// `targeted-hello-interval <seconds>` (1..=65535), when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub targeted_hello_interval: Option<u16>,
}

impl Default for LdpTargetedNeighbor {
    fn default() -> Self {
        LdpTargetedNeighbor {
            address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            targeted_hello_holdtime: None,
            targeted_hello_interval: None,
        }
    }
}

fn deserialize_ldp_interfaces<'de, D>(deserializer: D) -> Result<Vec<LdpInterface>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Entry {
        Plain(String),
        Rich(LdpInterface),
    }

    let entries = Vec::<Entry>::deserialize(deserializer)?;
    Ok(entries
        .into_iter()
        .map(|entry| match entry {
            Entry::Plain(name) => LdpInterface {
                name,
                ..LdpInterface::default()
            },
            Entry::Rich(iface) => iface,
        })
        .collect())
}

fn deserialize_ldp_targeted_neighbors<'de, D>(
    deserializer: D,
) -> Result<Vec<LdpTargetedNeighbor>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Entry {
        Plain(String),
        Rich(LdpTargetedNeighbor),
    }

    let entries = Vec::<Entry>::deserialize(deserializer)?;
    entries
        .into_iter()
        .map(|entry| match entry {
            Entry::Plain(address) => {
                let address = address
                    .parse::<IpAddr>()
                    .map_err(serde::de::Error::custom)?;
                Ok(LdpTargetedNeighbor {
                    address,
                    ..LdpTargetedNeighbor::default()
                })
            }
            Entry::Rich(neighbor) => Ok(neighbor),
        })
        .collect()
}

/// Global TCP MD5 signature entry: `tcp md5sig password`, `tcp md5sig key` or
/// `no tcp md5sig`. `prefix` scopes the entry to matching IPv4 LSR-IDs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum LdpMd5Sig {
    Password {
        #[serde(default)]
        secret: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<IpNet>,
    },
    Key {
        #[serde(default)]
        secret: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<IpNet>,
    },
    Disable {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<IpNet>,
    },
}

impl fmt::Debug for LdpMd5Sig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LdpMd5Sig::Password { secret, prefix } => f
                .debug_struct("Password")
                .field(
                    "secret",
                    &if secret.is_empty() {
                        "<empty>"
                    } else {
                        "<redacted>"
                    },
                )
                .field("prefix", prefix)
                .finish(),
            LdpMd5Sig::Key { secret, prefix } => f
                .debug_struct("Key")
                .field(
                    "secret",
                    &if secret.is_empty() {
                        "<empty>"
                    } else {
                        "<redacted>"
                    },
                )
                .field("prefix", prefix)
                .finish(),
            LdpMd5Sig::Disable { prefix } => {
                f.debug_struct("Disable").field("prefix", prefix).finish()
            }
        }
    }
}

impl LdpMd5Sig {
    fn secret(&self) -> Option<&String> {
        match self {
            LdpMd5Sig::Password { secret, .. } | LdpMd5Sig::Key { secret, .. } => Some(secret),
            LdpMd5Sig::Disable { .. } => None,
        }
    }

    fn secret_mut(&mut self) -> Option<&mut String> {
        match self {
            LdpMd5Sig::Password { secret, .. } | LdpMd5Sig::Key { secret, .. } => Some(secret),
            LdpMd5Sig::Disable { .. } => None,
        }
    }

    fn kind_and_prefix(&self) -> (u8, Option<IpNet>) {
        match self {
            LdpMd5Sig::Password { prefix, .. } => (0, *prefix),
            LdpMd5Sig::Key { prefix, .. } => (1, *prefix),
            LdpMd5Sig::Disable { prefix } => (2, *prefix),
        }
    }

    fn prefix(&self) -> Option<&IpNet> {
        match self {
            LdpMd5Sig::Password { prefix, .. }
            | LdpMd5Sig::Key { prefix, .. }
            | LdpMd5Sig::Disable { prefix } => prefix.as_ref(),
        }
    }
}

/// Neighbor-specific parameters keyed by LSR-ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LdpNeighbor {
    /// Neighbor LSR-ID (unicast IPv4).
    pub lsr_id: Ipv4Addr,
    /// `keepalive <seconds>` (3..=65535), when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive: Option<u16>,
    /// `gtsm-enable yes|no`, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gtsm_enable: Option<bool>,
    /// `gtsm-hops <hops>` (1..=255), when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gtsm_hops: Option<u8>,
    /// `tcp md5sig ...` / `no tcp md5sig` entries inside the neighbor block.
    /// Prefix scoping is only valid for global entries.
    #[serde(default)]
    pub md5sig: Vec<LdpMd5Sig>,
}

impl Default for LdpNeighbor {
    fn default() -> Self {
        LdpNeighbor {
            lsr_id: Ipv4Addr::UNSPECIFIED,
            keepalive: None,
            gtsm_enable: None,
            gtsm_hops: None,
            md5sig: Vec::new(),
        }
    }
}

/// Layer 2 VPN kind. OpenBSD `ldpd(8)` currently supports only VPLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LdpL2vpnKind {
    /// `type vpls`.
    #[default]
    Vpls,
}

/// Pseudowire Ethernet type rendered as `pw-type ethernet|ethernet-tagged`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LdpPwType {
    Ethernet,
    EthernetTagged,
}

/// One pseudowire inside a VPLS block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct LdpPseudowire {
    /// Pseudowire interface name, e.g. `mpw1`.
    pub interface: String,
    /// Pseudowire ID (`pw-id`, 1..=4294967295).
    pub pw_id: u32,
    /// Remote LSR-ID (`neighbor-id`, unicast IPv4). Required by `ldpd(8)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighbor_id: Option<Ipv4Addr>,
    /// Remote endpoint address (`neighbor-addr`, IPv4 or IPv6), when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighbor_addr: Option<IpAddr>,
    /// `control-word yes|no`, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_word: Option<bool>,
    /// `status-tlv yes|no`, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_tlv: Option<bool>,
}

/// Layer 2 VPN VPLS configuration block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LdpL2vpn {
    /// VPLS name (safe token, up to 31 bytes, unique).
    pub name: String,
    /// VPN kind (`type vpls`).
    pub kind: LdpL2vpnKind,
    /// Optional bridge interface (`bridge <if>`), unique across VPLS blocks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge: Option<String>,
    /// Non-pseudowire member interfaces (`interface <if>`).
    pub interfaces: Vec<String>,
    /// Advertised pseudowire MTU (`mtu <number>`, 512..=65535), when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    /// Pseudowire Ethernet type (`pw-type ethernet|ethernet-tagged`), when
    /// set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pw_type: Option<LdpPwType>,
    /// Configured pseudowires.
    pub pseudowires: Vec<LdpPseudowire>,
}

impl Default for LdpL2vpn {
    fn default() -> Self {
        LdpL2vpn {
            name: String::new(),
            kind: LdpL2vpnKind::Vpls,
            bridge: None,
            interfaces: Vec::new(),
            mtu: None,
            pw_type: None,
            pseudowires: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LdpConfig {
    pub enabled: bool,
    pub router_id: Option<Ipv4Addr>,
    pub transport_preference: LdpTransportPreference,
    pub ipv4_enabled: bool,
    #[serde(default, deserialize_with = "deserialize_ldp_interfaces")]
    pub ipv4_interfaces: Vec<LdpInterface>,
    #[serde(default, deserialize_with = "deserialize_ldp_targeted_neighbors")]
    pub ipv4_targeted_neighbors: Vec<LdpTargetedNeighbor>,
    pub ipv6_enabled: bool,
    pub ipv6_transport_address: Option<Ipv6Addr>,
    #[serde(default, deserialize_with = "deserialize_ldp_interfaces")]
    pub ipv6_interfaces: Vec<LdpInterface>,
    #[serde(default, deserialize_with = "deserialize_ldp_targeted_neighbors")]
    pub ipv6_targeted_neighbors: Vec<LdpTargetedNeighbor>,
    /// Emit `ds-cisco-interop yes`. Defaults to `false` (daemon default).
    #[serde(default)]
    pub ds_cisco_interop: bool,
    /// Emit `fib-update yes|no` when set; omitted when unset so existing
    /// configurations keep their exact rendered output.
    #[serde(default)]
    pub fib_update: Option<bool>,
    /// Routing table selector (`rdomain <tableid>`), when set.
    #[serde(default)]
    pub rdomain: Option<u8>,
    /// Global TCP MD5 signature entries.
    #[serde(default)]
    pub tcp_md5sig: Vec<LdpMd5Sig>,
    /// `explicit-null yes|no` in the IPv4 address-family block.
    #[serde(default)]
    pub ipv4_explicit_null: Option<bool>,
    /// `gtsm-enable yes|no` in the IPv4 address-family block.
    #[serde(default)]
    pub ipv4_gtsm_enable: Option<bool>,
    /// `keepalive <seconds>` in the IPv4 address-family block (3..=65535).
    #[serde(default)]
    pub ipv4_keepalive: Option<u16>,
    /// `targeted-hello-accept yes|no` in the IPv4 address-family block.
    #[serde(default)]
    pub ipv4_targeted_hello_accept: Option<bool>,
    /// `transport-address <address>` in the IPv4 address-family block.
    #[serde(default)]
    pub ipv4_transport_address: Option<Ipv4Addr>,
    /// `explicit-null yes|no` in the IPv6 address-family block.
    #[serde(default)]
    pub ipv6_explicit_null: Option<bool>,
    /// `gtsm-enable yes|no` in the IPv6 address-family block.
    #[serde(default)]
    pub ipv6_gtsm_enable: Option<bool>,
    /// `keepalive <seconds>` in the IPv6 address-family block (3..=65535).
    #[serde(default)]
    pub ipv6_keepalive: Option<u16>,
    /// `targeted-hello-accept yes|no` in the IPv6 address-family block.
    #[serde(default)]
    pub ipv6_targeted_hello_accept: Option<bool>,
    /// Neighbor-specific parameter blocks.
    #[serde(default)]
    pub neighbors: Vec<LdpNeighbor>,
    /// Layer 2 VPN (VPLS) blocks.
    #[serde(default)]
    pub l2vpns: Vec<LdpL2vpn>,
}

impl Default for LdpConfig {
    fn default() -> Self {
        LdpConfig {
            enabled: false,
            router_id: None,
            transport_preference: LdpTransportPreference::Ipv4,
            ipv4_enabled: false,
            ipv4_interfaces: Vec::new(),
            ipv4_targeted_neighbors: Vec::new(),
            ipv6_enabled: false,
            ipv6_transport_address: None,
            ipv6_interfaces: Vec::new(),
            ipv6_targeted_neighbors: Vec::new(),
            ds_cisco_interop: false,
            fib_update: None,
            rdomain: None,
            tcp_md5sig: Vec::new(),
            ipv4_explicit_null: None,
            ipv4_gtsm_enable: None,
            ipv4_keepalive: None,
            ipv4_targeted_hello_accept: None,
            ipv4_transport_address: None,
            ipv6_explicit_null: None,
            ipv6_gtsm_enable: None,
            ipv6_keepalive: None,
            ipv6_targeted_hello_accept: None,
            neighbors: Vec::new(),
            l2vpns: Vec::new(),
        }
    }
}

/// Transport address for IPv6 LDP: usable unicast IPv6 (not `::`, loopback
/// or multicast).
fn valid_ipv6_transport_address(addr: Ipv6Addr) -> bool {
    valid_usable_ip(IpAddr::V6(addr)) && !addr.is_loopback()
}

/// Transport address for IPv4 LDP: usable unicast IPv4 (not `0.0.0.0`,
/// loopback, multicast or broadcast).
fn valid_ipv4_transport_address(addr: Ipv4Addr) -> bool {
    valid_usable_ip(IpAddr::V4(addr)) && !addr.is_loopback()
}

fn valid_md5_password(secret: &str) -> bool {
    !secret.is_empty() && secret.len() <= MAX_MD5_KEY_LEN && valid_secret_token(secret)
}

fn valid_md5_key(secret: &str) -> bool {
    // RFC 5036 / ldpd accepts a hexadecimal key of at most TCP_MD5_KEY_LEN
    // decoded bytes. Note that the OpenBSD 8.0 parser is stricter for the
    // `key` form (it compares the decoded length against the 4-byte field
    // size), so live configtests additionally require short keys.
    !secret.is_empty()
        && secret.len().is_multiple_of(2)
        && secret.len() <= MAX_MD5_KEY_LEN * 2
        && secret.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_md5sig_entry(
    sig: &LdpMd5Sig,
    path: &str,
    allow_prefix: bool,
    report: &mut ValidationReport,
) {
    if let Some(prefix) = sig.prefix() {
        if !prefix.addr().is_ipv4() {
            report.error(
                format!("{path}.prefix"),
                "invalid_md5sig_prefix",
                "TCP MD5 signature prefix must be an IPv4 LSR-ID prefix",
            );
        }
        if !allow_prefix {
            report.error(
                format!("{path}.prefix"),
                "md5sig_prefix_not_allowed",
                "neighbor TCP MD5 signature entries cannot carry a prefix",
            );
        }
    }
    match sig {
        LdpMd5Sig::Password { secret, .. } => {
            if !valid_md5_password(secret) {
                report.error(
                    format!("{path}.secret"),
                    "invalid_password",
                    format!(
                        "TCP MD5 password must be 1..={MAX_MD5_KEY_LEN} visible ASCII characters without whitespace, quotes, backslash, '#' or ';'"
                    ),
                );
            }
        }
        LdpMd5Sig::Key { secret, .. } => {
            if !valid_md5_key(secret) {
                report.error(
                    format!("{path}.secret"),
                    "invalid_key",
                    "TCP MD5 key must be an even-length hexadecimal string",
                );
            }
        }
        LdpMd5Sig::Disable { .. } => {}
    }
}

fn validate_keepalive(value: Option<u16>, path: &str, report: &mut ValidationReport) {
    if let Some(seconds) = value {
        if !(3..=65535).contains(&seconds) {
            report.error(
                path,
                "invalid_keepalive",
                "keepalive must be between 3 and 65535 seconds",
            );
        }
    }
}

fn validate_interfaces(
    interfaces: &[LdpInterface],
    field: &str,
    family_label: &str,
    report: &mut ValidationReport,
) {
    let mut seen: HashSet<&str> = HashSet::new();
    for (i, iface) in interfaces.iter().enumerate() {
        let path = format!("{field}[{i}]");
        if !valid_ifname(&iface.name) {
            report.error(
                path.clone(),
                "invalid_ifname",
                format!("invalid OpenBSD interface name: {:?}", iface.name),
            );
        }
        if !seen.insert(iface.name.as_str()) {
            report.error(
                path.clone(),
                "duplicate_interface",
                format!("duplicate {family_label} interface: {:?}", iface.name),
            );
        }
        if let Some(holdtime) = iface.link_hello_holdtime {
            if !(3..=65535).contains(&holdtime) {
                report.error(
                    format!("{path}.link_hello_holdtime"),
                    "invalid_hello_holdtime",
                    "link-hello-holdtime must be between 3 and 65535 seconds",
                );
            }
        }
        if iface.link_hello_interval == Some(0) {
            report.error(
                format!("{path}.link_hello_interval"),
                "invalid_hello_interval",
                "link-hello-interval must be between 1 and 65535 seconds",
            );
        }
    }
}

fn validate_targeted_neighbors(
    neighbors: &[LdpTargetedNeighbor],
    field: &str,
    expect_v4: bool,
    report: &mut ValidationReport,
) {
    let mut seen: HashSet<IpAddr> = HashSet::new();
    for (i, neighbor) in neighbors.iter().enumerate() {
        let path = format!("{field}[{i}]");
        let family_ok = if expect_v4 {
            neighbor.address.is_ipv4()
        } else {
            neighbor.address.is_ipv6()
        };
        if !family_ok || !valid_usable_ip(neighbor.address) {
            let expected = if expect_v4 { "IPv4" } else { "IPv6" };
            report.error(
                path.clone(),
                "invalid_neighbor_address",
                format!(
                    "{} is not a usable unicast {expected} targeted neighbor address",
                    neighbor.address
                ),
            );
        }
        if !seen.insert(neighbor.address) {
            report.error(
                path.clone(),
                "duplicate_neighbor",
                format!("duplicate targeted neighbor: {}", neighbor.address),
            );
        }
        if let Some(holdtime) = neighbor.targeted_hello_holdtime {
            if !(3..=65535).contains(&holdtime) {
                report.error(
                    format!("{path}.targeted_hello_holdtime"),
                    "invalid_hello_holdtime",
                    "targeted-hello-holdtime must be between 3 and 65535 seconds",
                );
            }
        }
        if neighbor.targeted_hello_interval == Some(0) {
            report.error(
                format!("{path}.targeted_hello_interval"),
                "invalid_hello_interval",
                "targeted-hello-interval must be between 1 and 65535 seconds",
            );
        }
    }
}

fn valid_l2vpn_name(name: &str) -> bool {
    valid_safe_identifier(name, 31)
}

fn valid_pseudowire_interface(name: &str) -> bool {
    valid_ifname(name) && valid_prefixed_device(name, "mpw")
}

fn valid_pseudowire_neighbor_addr(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => valid_usable_ip(IpAddr::V4(v4)),
        IpAddr::V6(v6) => {
            let link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
            valid_usable_ip(IpAddr::V6(v6)) && !link_local
        }
    }
}

impl LdpConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if self.enabled {
            match self.router_id {
                None => report.error(
                    "router_id",
                    "router_id_required",
                    "router_id is required when LDP is enabled",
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
            if !self.ipv4_enabled && !self.ipv6_enabled {
                report.error(
                    "address_families",
                    "address_family_required",
                    "at least one address family must be enabled when LDP is enabled",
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

        if !self.ipv4_enabled
            && (!self.ipv4_interfaces.is_empty()
                || !self.ipv4_targeted_neighbors.is_empty()
                || self.ipv4_transport_address.is_some()
                || self.ipv4_explicit_null.is_some()
                || self.ipv4_gtsm_enable.is_some()
                || self.ipv4_keepalive.is_some()
                || self.ipv4_targeted_hello_accept.is_some())
        {
            report.error(
                "ipv4",
                "address_family_disabled",
                "IPv4 is disabled but IPv4 options, interfaces or targeted neighbors are configured",
            );
        }
        if !self.ipv6_enabled
            && (!self.ipv6_interfaces.is_empty()
                || !self.ipv6_targeted_neighbors.is_empty()
                || self.ipv6_transport_address.is_some()
                || self.ipv6_explicit_null.is_some()
                || self.ipv6_gtsm_enable.is_some()
                || self.ipv6_keepalive.is_some()
                || self.ipv6_targeted_hello_accept.is_some())
        {
            report.error(
                "ipv6",
                "address_family_disabled",
                "IPv6 is disabled but IPv6 options, transport address, interfaces or targeted neighbors are configured",
            );
        }

        if self.enabled {
            if self.ipv4_enabled
                && self.ipv4_interfaces.is_empty()
                && self.ipv4_targeted_neighbors.is_empty()
            {
                report.error(
                    "ipv4",
                    "interfaces_or_neighbors_required",
                    "enabled IPv4 address family requires at least one interface or targeted neighbor",
                );
            }
            if self.ipv6_enabled
                && self.ipv6_interfaces.is_empty()
                && self.ipv6_targeted_neighbors.is_empty()
            {
                report.error(
                    "ipv6",
                    "interfaces_or_neighbors_required",
                    "enabled IPv6 address family requires at least one interface or targeted neighbor",
                );
            }
        }

        if let Some(addr) = self.ipv4_transport_address {
            if !valid_ipv4_transport_address(addr) {
                report.error(
                    "ipv4_transport_address",
                    "invalid_ipv4_transport_address",
                    format!("{addr} is not a usable unicast IPv4 transport address"),
                );
            }
        }
        if let Some(addr) = self.ipv6_transport_address {
            if !valid_ipv6_transport_address(addr) {
                report.error(
                    "ipv6_transport_address",
                    "invalid_ipv6_transport_address",
                    format!("{addr} is not a usable unicast IPv6 transport address"),
                );
            }
        }
        if self.ipv6_enabled && self.ipv6_transport_address.is_none() {
            report.error(
                "ipv6_transport_address",
                "ipv6_transport_address_required",
                "ipv6_transport_address is required when the IPv6 address family is enabled",
            );
        }

        validate_keepalive(self.ipv4_keepalive, "ipv4_keepalive", &mut report);
        validate_keepalive(self.ipv6_keepalive, "ipv6_keepalive", &mut report);

        validate_interfaces(
            &self.ipv4_interfaces,
            "ipv4_interfaces",
            "IPv4",
            &mut report,
        );
        validate_interfaces(
            &self.ipv6_interfaces,
            "ipv6_interfaces",
            "IPv6",
            &mut report,
        );
        validate_targeted_neighbors(
            &self.ipv4_targeted_neighbors,
            "ipv4_targeted_neighbors",
            true,
            &mut report,
        );
        validate_targeted_neighbors(
            &self.ipv6_targeted_neighbors,
            "ipv6_targeted_neighbors",
            false,
            &mut report,
        );

        for (i, sig) in self.tcp_md5sig.iter().enumerate() {
            validate_md5sig_entry(sig, &format!("tcp_md5sig[{i}]"), true, &mut report);
        }

        let mut seen_neighbors: HashSet<Ipv4Addr> = HashSet::new();
        for (i, neighbor) in self.neighbors.iter().enumerate() {
            let base = format!("neighbors[{i}]");
            if !valid_router_id(neighbor.lsr_id) {
                report.error(
                    format!("{base}.lsr_id"),
                    "invalid_lsr_id",
                    format!(
                        "{} is not a valid unicast LSR-ID for neighbor {i}",
                        neighbor.lsr_id
                    ),
                );
            }
            if !seen_neighbors.insert(neighbor.lsr_id) {
                report.error(
                    format!("{base}.lsr_id"),
                    "duplicate_neighbor",
                    format!("duplicate neighbor LSR-ID: {}", neighbor.lsr_id),
                );
            }
            validate_keepalive(
                neighbor.keepalive,
                &format!("{base}.keepalive"),
                &mut report,
            );
            if neighbor.gtsm_hops == Some(0) {
                report.error(
                    format!("{base}.gtsm_hops"),
                    "invalid_gtsm_hops",
                    "gtsm-hops must be between 1 and 255",
                );
            }
            for (j, sig) in neighbor.md5sig.iter().enumerate() {
                validate_md5sig_entry(sig, &format!("{base}.md5sig[{j}]"), false, &mut report);
            }
        }

        self.validate_l2vpns(&mut report);

        crate::util::log_validation("ldp", &report);
        report
    }

    fn validate_l2vpns(&self, report: &mut ValidationReport) {
        let af_ifnames: HashSet<&str> = self
            .ipv4_interfaces
            .iter()
            .chain(self.ipv6_interfaces.iter())
            .map(|iface| iface.name.as_str())
            .collect();

        let mut seen_names: HashSet<&str> = HashSet::new();
        let mut seen_bridges: HashMap<&str, usize> = HashMap::new();
        let mut seen_ifnames: HashSet<&str> = HashSet::new();
        let mut seen_pw_ifnames: HashSet<&str> = HashSet::new();
        let mut seen_pw_keys: HashMap<(Ipv4Addr, u32, bool), usize> = HashMap::new();

        for (i, vpn) in self.l2vpns.iter().enumerate() {
            let base = format!("l2vpns[{i}]");
            if !valid_l2vpn_name(&vpn.name) {
                report.error(
                    format!("{base}.name"),
                    "invalid_l2vpn_name",
                    format!(
                        "L2VPN name {:?} must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,30}}$",
                        vpn.name
                    ),
                );
            }
            if !seen_names.insert(vpn.name.as_str()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_l2vpn_name",
                    format!("duplicate L2VPN name: {:?}", vpn.name),
                );
            }

            if let Some(bridge) = &vpn.bridge {
                if !valid_ifname(bridge) {
                    report.error(
                        format!("{base}.bridge"),
                        "invalid_ifname",
                        format!("invalid OpenBSD bridge interface name: {bridge:?}"),
                    );
                } else if let Some(prev) = seen_bridges.get(bridge.as_str()) {
                    report.error(
                        format!("{base}.bridge"),
                        "duplicate_bridge",
                        format!("bridge {bridge:?} is already used by l2vpns[{prev}]"),
                    );
                } else {
                    seen_bridges.insert(bridge.as_str(), i);
                }
            }

            for (j, ifname) in vpn.interfaces.iter().enumerate() {
                let path = format!("{base}.interfaces[{j}]");
                if !valid_ifname(ifname) {
                    report.error(
                        path,
                        "invalid_ifname",
                        format!("invalid OpenBSD interface name: {ifname:?}"),
                    );
                    continue;
                }
                if vpn.bridge.as_deref() == Some(ifname.as_str()) || !seen_ifnames.insert(ifname) {
                    report.error(
                        format!("{base}.interfaces[{j}]"),
                        "duplicate_interface",
                        format!("duplicate L2VPN interface: {ifname:?}"),
                    );
                } else if af_ifnames.contains(ifname.as_str()) {
                    report.error(
                        format!("{base}.interfaces[{j}]"),
                        "interface_in_use",
                        format!(
                            "interface {ifname:?} is already configured in an address-family block"
                        ),
                    );
                }
            }

            if let Some(mtu) = vpn.mtu {
                if !(512..=65535).contains(&mtu) {
                    report.error(
                        format!("{base}.mtu"),
                        "invalid_mtu",
                        "VPLS mtu must be between 512 and 65535",
                    );
                }
            }

            for (j, pw) in vpn.pseudowires.iter().enumerate() {
                let pbase = format!("{base}.pseudowires[{j}]");
                if !valid_pseudowire_interface(&pw.interface) {
                    report.error(
                        format!("{pbase}.interface"),
                        "invalid_ifname",
                        format!(
                            "pseudowire interface {:?} must be an mpw(4) interface name",
                            pw.interface
                        ),
                    );
                } else if !seen_pw_ifnames.insert(pw.interface.as_str()) {
                    report.error(
                        format!("{pbase}.interface"),
                        "duplicate_interface",
                        format!("duplicate pseudowire interface: {:?}", pw.interface),
                    );
                }

                if pw.pw_id == 0 {
                    report.error(
                        format!("{pbase}.pw_id"),
                        "invalid_pw_id",
                        "pw-id must be between 1 and 4294967295",
                    );
                }

                match pw.neighbor_id {
                    None => report.error(
                        format!("{pbase}.neighbor_id"),
                        "neighbor_id_required",
                        "pseudowire requires neighbor-id (remote LSR-ID)",
                    ),
                    Some(id) => {
                        if !valid_router_id(id) {
                            report.error(
                                format!("{pbase}.neighbor_id"),
                                "invalid_lsr_id",
                                format!("{id} is not a valid unicast LSR-ID"),
                            );
                        }
                    }
                }

                if let Some(addr) = pw.neighbor_addr {
                    if !valid_pseudowire_neighbor_addr(addr) {
                        report.error(
                            format!("{pbase}.neighbor_addr"),
                            "invalid_neighbor_address",
                            format!("{addr} is not a usable pseudowire neighbor address"),
                        );
                    }
                }

                let key = (
                    pw.neighbor_id.unwrap_or(Ipv4Addr::UNSPECIFIED),
                    pw.pw_id,
                    matches!(pw.neighbor_addr, Some(IpAddr::V6(_))),
                );
                if let Some(prev) = seen_pw_keys.get(&key) {
                    report.error(
                        format!("{pbase}.pw_id"),
                        "duplicate_pseudowire",
                        format!("duplicate pseudowire tuple (also defined by l2vpns[{prev}])"),
                    );
                } else {
                    seen_pw_keys.insert(key, i);
                }
            }
        }
    }

    pub fn render_ldpd_conf(&self) -> String {
        render_ldpd_conf(self)
    }

    /// Replace TCP MD5 signature secrets in place with the workspace
    /// `[redacted]` placeholder.
    pub fn redact_secrets(&mut self) {
        redact_ldp(self);
    }

    /// Restore `[redacted]` TCP MD5 signature secrets from `existing`.
    pub fn preserve_secrets(&mut self, existing: &Self) -> Result<(), String> {
        preserve_ldp_secrets(self, existing)
    }
}

/// Replace all TCP MD5 signature passwords/keys with [`REDACTED`] in place.
/// Empty secrets are left empty. Never logs secret values.
pub fn redact_ldp(cfg: &mut LdpConfig) {
    for sig in &mut cfg.tcp_md5sig {
        if let Some(secret) = sig.secret_mut() {
            if !secret.is_empty() {
                *secret = REDACTED.to_string();
            }
        }
    }
    for neighbor in &mut cfg.neighbors {
        for sig in &mut neighbor.md5sig {
            if let Some(secret) = sig.secret_mut() {
                if !secret.is_empty() {
                    *secret = REDACTED.to_string();
                }
            }
        }
    }
}

fn restore_md5sig_entries(
    incoming: &mut [LdpMd5Sig],
    existing: &[LdpMd5Sig],
    scope_label: &str,
) -> Result<(), String> {
    let mut used = vec![false; existing.len()];
    for (i, entry) in incoming.iter_mut().enumerate() {
        let is_placeholder = entry.secret().is_some_and(|secret| secret == REDACTED);
        if !is_placeholder {
            continue;
        }
        let (kind, prefix) = entry.kind_and_prefix();
        let same_index = if i < existing.len() && !used[i] {
            let candidate = &existing[i];
            (candidate.kind_and_prefix() == (kind, prefix))
                .then(|| candidate.secret())
                .flatten()
                .filter(|secret| !secret.is_empty() && secret.as_str() != REDACTED)
                .map(|_| i)
        } else {
            None
        };
        let found = same_index.or_else(|| {
            existing
                .iter()
                .enumerate()
                .find(|(j, candidate)| {
                    !used[*j]
                        && candidate.kind_and_prefix() == (kind, prefix)
                        && candidate
                            .secret()
                            .is_some_and(|secret| !secret.is_empty() && secret.as_str() != REDACTED)
                })
                .map(|(j, _)| j)
        });
        match found {
            Some(j) => {
                used[j] = true;
                if let (Some(secret), Some(old_secret)) = (entry.secret_mut(), existing[j].secret())
                {
                    *secret = old_secret.clone();
                }
            }
            None => {
                return Err(format!(
                    "cannot use {REDACTED} placeholder for new LDP TCP MD5 signature in {scope_label}; supply a secret"
                ));
            }
        }
    }
    Ok(())
}

/// Restore TCP MD5 signature secrets when `incoming` contains the workspace
/// [`REDACTED`] placeholder. Global entries are matched by variant and prefix
/// (preferring the same index); neighbor entries are matched by neighbor
/// LSR-ID and then variant/prefix. Returns an error if a placeholder has no
/// stored secret to restore, so the literal placeholder can never become an
/// active credential.
pub fn preserve_ldp_secrets(incoming: &mut LdpConfig, existing: &LdpConfig) -> Result<(), String> {
    restore_md5sig_entries(
        &mut incoming.tcp_md5sig,
        &existing.tcp_md5sig,
        "global tcp_md5sig",
    )?;
    for neighbor in &mut incoming.neighbors {
        let has_placeholder = neighbor
            .md5sig
            .iter()
            .any(|sig| sig.secret().is_some_and(|secret| secret == REDACTED));
        if !has_placeholder {
            continue;
        }
        let old_neighbor = existing
            .neighbors
            .iter()
            .find(|old| old.lsr_id == neighbor.lsr_id)
            .ok_or_else(|| {
                format!(
                    "cannot use {REDACTED} placeholder for new LDP neighbor {}; supply a secret",
                    neighbor.lsr_id
                )
            })?;
        restore_md5sig_entries(
            &mut neighbor.md5sig,
            &old_neighbor.md5sig,
            &format!("neighbor {}", neighbor.lsr_id),
        )?;
    }
    Ok(())
}

const LDP_KEYWORDS: &[&str] = &[
    "address-family",
    "bridge",
    "control-word",
    "ds-cisco-interop",
    "ethernet",
    "ethernet-tagged",
    "explicit-null",
    "fib-update",
    "gtsm-enable",
    "gtsm-hops",
    "include",
    "inet",
    "inet6",
    "interface",
    "ipv4",
    "ipv6",
    "keepalive",
    "key",
    "l2vpn",
    "link-hello-holdtime",
    "link-hello-interval",
    "md5sig",
    "mtu",
    "neighbor",
    "neighbor-addr",
    "neighbor-id",
    "no",
    "password",
    "pseudowire",
    "pw-id",
    "pw-type",
    "rdomain",
    "router-id",
    "status-tlv",
    "targeted-hello-accept",
    "targeted-hello-holdtime",
    "targeted-hello-interval",
    "targeted-neighbor",
    "tcp",
    "transport-address",
    "transport-preference",
    "type",
    "vpls",
    "yes",
];

fn render_l2vpn_name(name: &str) -> String {
    let starts_safe = name
        .as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_');
    if valid_l2vpn_name(name) && starts_safe && !LDP_KEYWORDS.contains(&name) {
        name.to_string()
    } else if !name
        .chars()
        .any(|c| c.is_control() || c == '"' || c == '\\')
    {
        format!("\"{name}\"")
    } else {
        format!("\"{}\"", escape_quoted(name))
    }
}

/// Whether `token` lexes as a single unquoted STRING token in the OpenBSD
/// `ldpd.conf` parser. Pure decimal tokens lex as NUMBER and are quoted.
fn is_ldp_unquoted_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_alphanumeric() || first == b':' || first == b'_') {
        return false;
    }
    if !bytes[1..].iter().all(|&b| {
        b.is_ascii_alphanumeric()
            || (b.is_ascii_punctuation()
                && !matches!(
                    b,
                    b'(' | b')' | b'{' | b'}' | b'!' | b'=' | b'#' | b',' | b'"' | b'\'' | b'\\'
                ))
    }) {
        return false;
    }
    if first.is_ascii_digit() {
        let leading_digits = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
        if leading_digits == bytes.len() || bytes[leading_digits] == b'/' {
            return false;
        }
    }
    true
}

fn render_secret_token(secret: &str) -> String {
    if is_ldp_unquoted_token(secret) {
        secret.to_string()
    } else {
        format!("\"{}\"", escape_quoted(secret))
    }
}

fn render_md5sig(sig: &LdpMd5Sig, include_prefix: bool) -> String {
    match sig {
        LdpMd5Sig::Password { secret, prefix } => {
            let mut line = format!("tcp md5sig password {}", render_secret_token(secret));
            if include_prefix {
                if let Some(prefix) = prefix {
                    let _ = write!(line, " {prefix}");
                }
            }
            line
        }
        LdpMd5Sig::Key { secret, prefix } => {
            let mut line = format!("tcp md5sig key {}", render_secret_token(secret));
            if include_prefix {
                if let Some(prefix) = prefix {
                    let _ = write!(line, " {prefix}");
                }
            }
            line
        }
        LdpMd5Sig::Disable { prefix } => {
            let mut line = String::from("no tcp md5sig");
            if include_prefix {
                if let Some(prefix) = prefix {
                    let _ = write!(line, " {prefix}");
                }
            }
            line
        }
    }
}

fn render_interface(iface: &LdpInterface, out: &mut String) {
    let nested = iface.link_hello_holdtime.is_some() || iface.link_hello_interval.is_some();
    if !nested {
        let _ = writeln!(out, "    interface {}", iface.name);
        return;
    }
    let _ = writeln!(out, "    interface {} {{", iface.name);
    if let Some(value) = iface.link_hello_holdtime {
        let _ = writeln!(out, "        link-hello-holdtime {value}");
    }
    if let Some(value) = iface.link_hello_interval {
        let _ = writeln!(out, "        link-hello-interval {value}");
    }
    out.push_str("    }\n");
}

fn render_targeted_neighbor(neighbor: &LdpTargetedNeighbor, out: &mut String) {
    let nested =
        neighbor.targeted_hello_holdtime.is_some() || neighbor.targeted_hello_interval.is_some();
    if !nested {
        let _ = writeln!(out, "    targeted-neighbor {}", neighbor.address);
        return;
    }
    let _ = writeln!(out, "    targeted-neighbor {} {{", neighbor.address);
    if let Some(value) = neighbor.targeted_hello_holdtime {
        let _ = writeln!(out, "        targeted-hello-holdtime {value}");
    }
    if let Some(value) = neighbor.targeted_hello_interval {
        let _ = writeln!(out, "        targeted-hello-interval {value}");
    }
    out.push_str("    }\n");
}

fn render_af_block(config: &LdpConfig, ipv4: bool) -> String {
    let mut block = String::new();
    if ipv4 {
        block.push_str("address-family ipv4 {\n");
        if let Some(value) = config.ipv4_explicit_null {
            let _ = writeln!(block, "    explicit-null {}", yes_no(value));
        }
        if let Some(value) = config.ipv4_gtsm_enable {
            let _ = writeln!(block, "    gtsm-enable {}", yes_no(value));
        }
        if let Some(value) = config.ipv4_keepalive {
            let _ = writeln!(block, "    keepalive {value}");
        }
        if let Some(value) = config.ipv4_targeted_hello_accept {
            let _ = writeln!(block, "    targeted-hello-accept {}", yes_no(value));
        }
        if let Some(addr) = config.ipv4_transport_address {
            let _ = writeln!(block, "    transport-address {addr}");
        }
        for iface in &config.ipv4_interfaces {
            render_interface(iface, &mut block);
        }
        for neighbor in &config.ipv4_targeted_neighbors {
            render_targeted_neighbor(neighbor, &mut block);
        }
    } else {
        block.push_str("address-family ipv6 {\n");
        if let Some(value) = config.ipv6_explicit_null {
            let _ = writeln!(block, "    explicit-null {}", yes_no(value));
        }
        if let Some(value) = config.ipv6_gtsm_enable {
            let _ = writeln!(block, "    gtsm-enable {}", yes_no(value));
        }
        if let Some(value) = config.ipv6_keepalive {
            let _ = writeln!(block, "    keepalive {value}");
        }
        if let Some(value) = config.ipv6_targeted_hello_accept {
            let _ = writeln!(block, "    targeted-hello-accept {}", yes_no(value));
        }
        if let Some(addr) = config.ipv6_transport_address {
            let _ = writeln!(block, "    transport-address {addr}");
        }
        for iface in &config.ipv6_interfaces {
            render_interface(iface, &mut block);
        }
        for neighbor in &config.ipv6_targeted_neighbors {
            render_targeted_neighbor(neighbor, &mut block);
        }
    }
    block.push_str("}\n");
    block
}

fn render_neighbor_block(neighbor: &LdpNeighbor) -> String {
    let mut block = String::new();
    let _ = writeln!(block, "neighbor {} {{", neighbor.lsr_id);
    if let Some(keepalive) = neighbor.keepalive {
        let _ = writeln!(block, "    keepalive {keepalive}");
    }
    if let Some(enabled) = neighbor.gtsm_enable {
        let _ = writeln!(block, "    gtsm-enable {}", yes_no(enabled));
    }
    if let Some(hops) = neighbor.gtsm_hops {
        let _ = writeln!(block, "    gtsm-hops {hops}");
    }
    for sig in &neighbor.md5sig {
        let _ = writeln!(block, "    {}", render_md5sig(sig, false));
    }
    block.push_str("}\n");
    block
}

fn render_l2vpn_block(vpn: &LdpL2vpn) -> String {
    let mut block = String::new();
    let kind = match vpn.kind {
        LdpL2vpnKind::Vpls => "vpls",
    };
    let _ = writeln!(
        block,
        "l2vpn {} type {kind} {{",
        render_l2vpn_name(&vpn.name)
    );
    if let Some(pw_type) = vpn.pw_type {
        let value = match pw_type {
            LdpPwType::Ethernet => "ethernet",
            LdpPwType::EthernetTagged => "ethernet-tagged",
        };
        let _ = writeln!(block, "    pw-type {value}");
    }
    if let Some(mtu) = vpn.mtu {
        let _ = writeln!(block, "    mtu {mtu}");
    }
    if let Some(bridge) = &vpn.bridge {
        let _ = writeln!(block, "    bridge {bridge}");
    }
    for ifname in &vpn.interfaces {
        let _ = writeln!(block, "    interface {ifname}");
    }
    for pw in &vpn.pseudowires {
        let _ = writeln!(block, "    pseudowire {} {{", pw.interface);
        let _ = writeln!(block, "        pw-id {}", pw.pw_id);
        if let Some(neighbor_id) = pw.neighbor_id {
            let _ = writeln!(block, "        neighbor-id {neighbor_id}");
        }
        if let Some(neighbor_addr) = pw.neighbor_addr {
            let _ = writeln!(block, "        neighbor-addr {neighbor_addr}");
        }
        if let Some(control_word) = pw.control_word {
            let _ = writeln!(block, "        control-word {}", yes_no(control_word));
        }
        if let Some(status_tlv) = pw.status_tlv {
            let _ = writeln!(block, "        status-tlv {}", yes_no(status_tlv));
        }
        block.push_str("    }\n");
    }
    block.push_str("}\n");
    block
}

/// Render an OpenBSD `ldpd.conf(5)` file. Logs address-family entry counts,
/// neighbor/L2VPN counts and output size at `debug`; secrets are never logged.
pub fn render_ldpd_conf(config: &LdpConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    if let Some(router_id) = config.router_id {
        let _ = writeln!(out, "router-id {router_id}");
    }
    if let Some(fib_update) = config.fib_update {
        let _ = writeln!(out, "fib-update {}", yes_no(fib_update));
    }
    if let Some(rdomain) = config.rdomain {
        let _ = writeln!(out, "rdomain {rdomain}");
    }
    let preference = match config.transport_preference {
        LdpTransportPreference::Ipv4 => "ipv4",
        LdpTransportPreference::Ipv6 => "ipv6",
    };
    let _ = writeln!(out, "transport-preference {preference}");
    if config.ds_cisco_interop {
        out.push_str("ds-cisco-interop yes\n");
    }
    for sig in &config.tcp_md5sig {
        out.push_str(&render_md5sig(sig, true));
        out.push('\n');
    }

    let mut blocks: Vec<String> = Vec::new();
    if config.ipv4_enabled {
        blocks.push(render_af_block(config, true));
    }
    if config.ipv6_enabled {
        blocks.push(render_af_block(config, false));
    }
    for neighbor in &config.neighbors {
        blocks.push(render_neighbor_block(neighbor));
    }
    for vpn in &config.l2vpns {
        blocks.push(render_l2vpn_block(vpn));
    }
    for (i, block) in blocks.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(block);
    }

    tracing::debug!(
        artifact = "ldpd.conf",
        ipv4_interfaces = config.ipv4_interfaces.len(),
        ipv4_neighbors = config.ipv4_targeted_neighbors.len(),
        ipv6_interfaces = config.ipv6_interfaces.len(),
        ipv6_neighbors = config.ipv6_targeted_neighbors.len(),
        tcp_md5sig = config.tcp_md5sig.len(),
        neighbors = config.neighbors.len(),
        l2vpns = config.l2vpns.len(),
        bytes = out.len(),
        "rendered ldpd configuration"
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_address_rules() {
        assert!(valid_ipv6_transport_address("2001:db8::1".parse().unwrap()));
        assert!(!valid_ipv6_transport_address(Ipv6Addr::UNSPECIFIED));
        assert!(!valid_ipv6_transport_address(Ipv6Addr::LOCALHOST));
        assert!(!valid_ipv6_transport_address("ff02::1".parse().unwrap()));

        assert!(valid_ipv4_transport_address("192.0.2.1".parse().unwrap()));
        assert!(!valid_ipv4_transport_address(Ipv4Addr::UNSPECIFIED));
        assert!(!valid_ipv4_transport_address(Ipv4Addr::LOCALHOST));
        assert!(!valid_ipv4_transport_address("224.0.0.1".parse().unwrap()));
        assert!(!valid_ipv4_transport_address(
            "255.255.255.255".parse().unwrap()
        ));
    }
}
