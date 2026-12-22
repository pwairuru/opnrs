//! Extended OpenBSD network configuration types: IP aliases on existing
//! devices, PPPoE client interfaces, tunnel interfaces (gif/gre/mgre/egre/
//! nvgre/vxlan), MPLS interfaces (mpe/mpw/mpip) and gateway groups used by
//! pf route-to rules.
//!
//! Every optional field defaults through `serde(default)` so minimal TOML or
//! JSON entries deserialize cleanly. Validation lives in
//! [`crate::validate`], hostname rendering and runtime commands in
//! [`crate::render`].

use crate::model::{Gateway, Ipv4Config, Ipv6Config, NetworkConfig};
use opnrs_core::Id;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::net::IpAddr;

fn default_true() -> bool {
    true
}

fn default_check_interval_secs() -> u32 {
    5
}

fn default_check_timeout_ms() -> u32 {
    1000
}

fn default_failures_threshold() -> u32 {
    3
}

fn default_successes_threshold() -> u32 {
    2
}

/// A virtual (additional) IPv4 or IPv6 address assigned to an existing
/// interface, VLAN, bridge or trunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpAlias {
    pub id: Id,
    pub interface: String,
    pub address: IpAddr,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl IpAlias {
    /// True when this alias applies to an IPv4 address.
    pub fn is_ipv4(&self) -> bool {
        self.address.is_ipv4()
    }
}

/// PPP authentication protocol for a `pppoe(4)` interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PppoeAuthProto {
    #[default]
    Pap,
    Chap,
    None,
}

impl PppoeAuthProto {
    /// OpenBSD `ifconfig(8)` `authproto` keyword.
    pub fn as_ifconfig_str(self) -> &'static str {
        match self {
            PppoeAuthProto::Pap => "pap",
            PppoeAuthProto::Chap => "chap",
            PppoeAuthProto::None => "none",
        }
    }

    /// True when a client name and secret are required.
    pub fn requires_credentials(self) -> bool {
        !matches!(self, PppoeAuthProto::None)
    }
}

/// Peer authentication flag for a `pppoe(4)` interface (`peerflag`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PppoePeerFlag {
    Callin,
    Norechallenge,
}

impl PppoePeerFlag {
    /// OpenBSD `ifconfig(8)` `peerflag` keyword.
    pub fn as_ifconfig_str(self) -> &'static str {
        match self {
            PppoePeerFlag::Callin => "callin",
            PppoePeerFlag::Norechallenge => "norechallenge",
        }
    }
}

/// Mask used by redaction helpers for PPPoE secrets.
pub const REDACTED_SECRET: &str = "<redacted>";

/// An OpenBSD `pppoe(4)` interface configured in `/etc/hostname.pppoeN`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PppoeInterface {
    pub id: Id,
    pub device: String,
    pub parent: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub auth_proto: PppoeAuthProto,
    #[serde(default)]
    pub auth_name: String,
    /// PPP authentication secret. Never log or render this in diagnostics;
    /// use [`PppoeInterface::redacted_auth_key`] or
    /// [`PppoeInterface::redacted`] for display.
    #[serde(default)]
    pub auth_key: Option<String>,
    #[serde(default)]
    pub peer_proto: Option<PppoeAuthProto>,
    #[serde(default)]
    pub peer_name: String,
    /// Peer authentication secret. Never log or render this in diagnostics;
    /// use [`PppoeInterface::redacted_peer_key`] or
    /// [`PppoeInterface::redacted`] for display.
    #[serde(default)]
    pub peer_key: Option<String>,
    #[serde(default)]
    pub peer_flags: Vec<PppoePeerFlag>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub ac: Option<String>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub ipv6_eui64: bool,
    #[serde(default)]
    pub add_default_route: bool,
    /// Enable dial-on-demand (`ifconfig <if> link1`).
    #[serde(default)]
    pub dial_on_demand: bool,
    /// Install an IPv6 default route via the negotiated link-local address.
    #[serde(default)]
    pub add_ipv6_default_route: bool,
    #[serde(default)]
    pub rdomain: Option<u8>,
}

impl std::fmt::Debug for PppoeInterface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PppoeInterface")
            .field("id", &self.id)
            .field("device", &self.device)
            .field("parent", &self.parent)
            .field("description", &self.description)
            .field("enabled", &self.enabled)
            .field("auth_proto", &self.auth_proto)
            .field("auth_name", &self.auth_name)
            .field("auth_key", &self.auth_key.as_ref().map(|_| "<redacted>"))
            .field("peer_proto", &self.peer_proto)
            .field("peer_name", &self.peer_name)
            .field("peer_key", &self.peer_key.as_ref().map(|_| "<redacted>"))
            .field("peer_flags", &self.peer_flags)
            .field("service", &self.service)
            .field("ac", &self.ac)
            .field("mtu", &self.mtu)
            .field("ipv6_eui64", &self.ipv6_eui64)
            .field("add_default_route", &self.add_default_route)
            .field("dial_on_demand", &self.dial_on_demand)
            .field("add_ipv6_default_route", &self.add_ipv6_default_route)
            .field("rdomain", &self.rdomain)
            .finish()
    }
}

impl PppoeInterface {
    /// Redacted display form of `auth_key`: `None` when unset, `<empty>` for
    /// an empty value and `<redacted>` otherwise.
    pub fn redacted_auth_key(&self) -> Option<&'static str> {
        self.auth_key.as_ref().map(|key| {
            if key.is_empty() {
                "<empty>"
            } else {
                REDACTED_SECRET
            }
        })
    }

    /// Redacted display form of `peer_key`: `None` when unset, `<empty>` for
    /// an empty value and `<redacted>` otherwise.
    pub fn redacted_peer_key(&self) -> Option<&'static str> {
        self.peer_key.as_ref().map(|key| {
            if key.is_empty() {
                "<empty>"
            } else {
                REDACTED_SECRET
            }
        })
    }

    /// Replace `auth_key` in place with the redaction placeholder.
    pub fn redact_auth_key(&mut self) {
        if self.auth_key.is_some() {
            self.auth_key = Some(REDACTED_SECRET.to_string());
        }
    }

    /// Replace `peer_key` in place with the redaction placeholder.
    pub fn redact_peer_key(&mut self) {
        if self.peer_key.is_some() {
            self.peer_key = Some(REDACTED_SECRET.to_string());
        }
    }

    /// Clone with `auth_key` and `peer_key` replaced by the redaction
    /// placeholder.
    pub fn redacted(&self) -> Self {
        let mut copy = self.clone();
        copy.redact_auth_key();
        copy.redact_peer_key();
        copy
    }
}

/// Tunnel driver kind for [`TunnelInterface`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelKind {
    Gif,
    Gre,
    Mgre,
    Egre,
    Nvgre,
    Vxlan,
}

impl TunnelKind {
    /// Device name prefix required for this tunnel kind.
    pub fn device_prefix(self) -> &'static str {
        match self {
            TunnelKind::Gif => "gif",
            TunnelKind::Gre => "gre",
            TunnelKind::Mgre => "mgre",
            TunnelKind::Egre => "egre",
            TunnelKind::Nvgre => "nvgre",
            TunnelKind::Vxlan => "vxlan",
        }
    }

    /// Driver keyword used in diagnostics and validation messages.
    pub fn as_str(self) -> &'static str {
        match self {
            TunnelKind::Gif => "gif",
            TunnelKind::Gre => "gre",
            TunnelKind::Mgre => "mgre",
            TunnelKind::Egre => "egre",
            TunnelKind::Nvgre => "nvgre",
            TunnelKind::Vxlan => "vxlan",
        }
    }
}

/// Tunnel priority selection (`rxprio` and `txprio`).
///
/// Numeric priorities are 0 through 7. `Packet` uses the packet priority,
/// `Outer` uses the outer header priority (receive side only), and `Payload`
/// uses the encapsulated payload priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelPrio {
    Prio(u8),
    Packet,
    Outer,
    Payload,
}

impl TunnelPrio {
    /// Construct a numeric tunnel priority in the range 0 through 7.
    pub fn from_number(value: u8) -> Option<Self> {
        (value <= 7).then_some(Self::Prio(value))
    }

    /// `ifconfig(8)` priority keyword value.
    pub fn as_ifconfig_str(self) -> String {
        match self {
            TunnelPrio::Prio(value) => value.to_string(),
            TunnelPrio::Packet => "packet".to_string(),
            TunnelPrio::Outer => "outer".to_string(),
            TunnelPrio::Payload => "payload".to_string(),
        }
    }
}

impl fmt::Display for TunnelPrio {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_ifconfig_str())
    }
}

impl Serialize for TunnelPrio {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            TunnelPrio::Prio(value) => serializer.serialize_u8(*value),
            TunnelPrio::Packet => serializer.serialize_str("packet"),
            TunnelPrio::Outer => serializer.serialize_str("outer"),
            TunnelPrio::Payload => serializer.serialize_str("payload"),
        }
    }
}

impl<'de> Deserialize<'de> for TunnelPrio {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Number(u8),
            Text(String),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Number(value) if value <= 7 => Ok(TunnelPrio::Prio(value)),
            Repr::Number(value) => Err(D::Error::custom(format!(
                "tunnel priority {value} must be between 0 and 7"
            ))),
            Repr::Text(text) => match text.as_str() {
                "packet" => Ok(TunnelPrio::Packet),
                "outer" => Ok(TunnelPrio::Outer),
                "payload" => Ok(TunnelPrio::Payload),
                other => other
                    .parse::<u8>()
                    .ok()
                    .filter(|value| *value <= 7)
                    .map(TunnelPrio::Prio)
                    .ok_or_else(|| {
                        D::Error::custom(format!(
                            "invalid tunnel priority {text:?}; expected 0..=7, \"packet\", \"outer\" or \"payload\""
                        ))
                    }),
            },
        }
    }
}

/// GRE keepalive settings: `keepalive <period> <count>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelKeepalive {
    #[serde(default)]
    pub period: u16,
    #[serde(default)]
    pub count: u16,
}

/// One VXLAN endpoint entry in endpoint mode: `endpoint <dest_address>
/// <dest_mac>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VxlanEndpoint {
    pub dest_address: IpAddr,
    #[serde(default)]
    pub dest_mac: String,
}

/// Operating mode of a VXLAN interface, derived from `remote` and
/// `endpoints`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VxlanMode {
    /// A unicast remote address: point-to-point tunnel without a parent.
    PointToPoint,
    /// A multicast remote address: learning mode with an optional parent.
    Learning,
    /// No remote address: `tunneladdr` endpoint mode using `endpoints`.
    Endpoint,
}

/// An OpenBSD `gif(4)`, `gre(4)`, `mgre(4)`, `egre(4)`, `nvgre(4)` or
/// `vxlan(4)` tunnel interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelInterface {
    pub id: Id,
    pub device: String,
    pub kind: TunnelKind,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// VXLAN learning-mode / NVGRE transport parent interface.
    #[serde(default)]
    pub parent: Option<String>,
    pub local: IpAddr,
    #[serde(default)]
    pub remote: Option<IpAddr>,
    /// Non-standard VXLAN UDP destination port. OpenBSD accepts the port on
    /// the source-address token of `ifconfig tunnel`; validation restricts it
    /// to VXLAN tunnels with a remote endpoint.
    #[serde(default)]
    pub remote_port: Option<u16>,
    #[serde(default)]
    pub vnetid: Option<u32>,
    #[serde(default)]
    pub ttl: Option<u8>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub ipv4: Ipv4Config,
    #[serde(default)]
    pub ipv6: Ipv6Config,
    /// Routing domain assigned to the tunnel interface.
    #[serde(default)]
    pub rdomain: Option<u8>,
    /// Underlay routing domain used to send encapsulated tunnel packets.
    #[serde(default)]
    pub tunneldomain: Option<u8>,
    /// Set the IPv4 Don't Fragment bit (`tunneldf`).
    #[serde(default)]
    pub df: bool,
    #[serde(default)]
    pub keepalive: Option<TunnelKeepalive>,
    #[serde(default)]
    pub rxprio: Option<TunnelPrio>,
    #[serde(default)]
    pub txprio: Option<TunnelPrio>,
    /// Enable virtual network flow ID (`vnetflowid`).
    #[serde(default)]
    pub vnetflowid: bool,
    #[serde(default)]
    pub endpoints: Vec<VxlanEndpoint>,
}

impl TunnelInterface {
    /// Classify a VXLAN interface by its configured remote address. Returns
    /// `None` for non-VXLAN tunnel kinds.
    pub fn vxlan_mode(&self) -> Option<VxlanMode> {
        if self.kind != TunnelKind::Vxlan {
            return None;
        }
        match self.remote {
            None => Some(VxlanMode::Endpoint),
            Some(remote) if remote.is_multicast() => Some(VxlanMode::Learning),
            Some(_) => Some(VxlanMode::PointToPoint),
        }
    }
}

/// MPLS pseudowire interface driver kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MplsKind {
    Mpe,
    Mpw,
    Mpip,
}

impl MplsKind {
    /// Device name prefix required for this MPLS kind.
    pub fn device_prefix(self) -> &'static str {
        match self {
            MplsKind::Mpe => "mpe",
            MplsKind::Mpw => "mpw",
            MplsKind::Mpip => "mpip",
        }
    }

    /// Driver keyword used in diagnostics and validation messages.
    pub fn as_str(self) -> &'static str {
        match self {
            MplsKind::Mpe => "mpe",
            MplsKind::Mpw => "mpw",
            MplsKind::Mpip => "mpip",
        }
    }
}

/// Pseudowire neighbor mapping for `mpw(4)` and `mpip(4)` interfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MplsNeighbor {
    #[serde(default)]
    pub label: u32,
    pub neighbor: IpAddr,
}

/// An OpenBSD `mpe(4)`, `mpw(4)` or `mpip(4)` MPLS interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MplsInterface {
    pub id: Id,
    pub device: String,
    pub kind: MplsKind,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub rdomain: Option<u8>,
    #[serde(default)]
    pub tunneldomain: Option<u8>,
    #[serde(default)]
    pub mplslabel: Option<u32>,
    #[serde(default)]
    pub pwecw: bool,
    #[serde(default)]
    pub pwefat: bool,
    #[serde(default)]
    pub pweneighbor: Option<MplsNeighbor>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub ipv4: Ipv4Config,
    #[serde(default)]
    pub ipv6: Ipv6Config,
}

/// One member of a [`GatewayGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayGroupMember {
    pub gateway: String,
    #[serde(default)]
    pub weight: Option<u16>,
}

/// Selection mode for a [`GatewayGroup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayGroupMode {
    #[default]
    Failover,
    LoadBalance,
}

/// A named group of gateways used as a pf `route-to` target for failover or
/// load balancing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayGroup {
    pub id: Id,
    pub name: String,
    #[serde(default)]
    pub mode: GatewayGroupMode,
    #[serde(default)]
    pub members: Vec<GatewayGroupMember>,
    #[serde(default)]
    pub check_targets: Vec<IpAddr>,
    #[serde(default = "default_check_interval_secs")]
    pub check_interval_secs: u32,
    #[serde(default = "default_check_timeout_ms")]
    pub check_timeout_ms: u32,
    #[serde(default = "default_failures_threshold")]
    pub failures_threshold: u32,
    #[serde(default = "default_successes_threshold")]
    pub successes_threshold: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub description: String,
}

impl NetworkConfig {
    /// Look up an enabled or disabled gateway by its exact name.
    pub fn gateway_by_name(&self, name: &str) -> Option<&Gateway> {
        self.gateways.iter().find(|gateway| gateway.name == name)
    }

    /// Resolve a gateway group or gateway name into a pf `route-to` target.
    ///
    /// A failover group resolves to the address of the active member when
    /// `active_failover` names one of its enabled members, otherwise to the
    /// first enabled member. A load-balance group renders a braced host list
    /// with `weight N` for members that define a weight (verified accepted by
    /// `pfctl(8)` on OpenBSD 8.0). Disabled groups, disabled gateways and
    /// unknown names return `None`.
    pub fn route_target_for(
        &self,
        group_or_gateway: &str,
        active_failover: Option<&str>,
    ) -> Option<String> {
        if let Some(group) = self
            .gateway_groups
            .iter()
            .find(|group| group.name == group_or_gateway || group.id.as_str() == group_or_gateway)
        {
            if !group.enabled {
                return None;
            }
            let enabled_members: Vec<(&GatewayGroupMember, &Gateway)> = group
                .members
                .iter()
                .filter_map(|member| {
                    self.gateway_by_name(&member.gateway)
                        .filter(|gateway| gateway.enabled)
                        .map(|gateway| (member, gateway))
                })
                .collect();
            if enabled_members.is_empty() {
                return None;
            }
            return match group.mode {
                GatewayGroupMode::Failover => {
                    if let Some(active) = active_failover {
                        if let Some((_, gateway)) = enabled_members
                            .iter()
                            .find(|(member, _)| member.gateway == active)
                        {
                            return Some(gateway.address.to_string());
                        }
                    }
                    Some(enabled_members[0].1.address.to_string())
                }
                GatewayGroupMode::LoadBalance => {
                    let entries: Vec<String> = enabled_members
                        .iter()
                        .map(|(member, gateway)| match member.weight {
                            Some(weight) => format!("{} weight {weight}", gateway.address),
                            None => gateway.address.to_string(),
                        })
                        .collect();
                    Some(format!("{{ {} }}", entries.join(", ")))
                }
            };
        }
        self.gateway_by_name(group_or_gateway)
            .filter(|gateway| gateway.enabled)
            .map(|gateway| gateway.address.to_string())
    }

    /// All configured device names in section order: interfaces, VLANs,
    /// bridges, trunks, aggr interfaces, PPPoE interfaces, tunnels and MPLS
    /// interfaces.
    pub fn all_device_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        names.extend(self.interfaces.iter().map(|i| i.name.clone()));
        names.extend(self.vlans.iter().map(|v| v.device.clone()));
        names.extend(self.bridges.iter().map(|b| b.device.clone()));
        names.extend(self.trunks.iter().map(|t| t.device.clone()));
        names.extend(self.aggr.iter().map(|a| a.device.clone()));
        names.extend(self.pppoe_interfaces.iter().map(|p| p.device.clone()));
        names.extend(self.tunnels.iter().map(|t| t.device.clone()));
        names.extend(self.mpls_interfaces.iter().map(|m| m.device.clone()));
        names
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Ipv4Config, Ipv4Mode};

    fn id(s: &str) -> Id {
        Id::parse(s).unwrap()
    }

    fn gateway(name: &str, addr: &str) -> Gateway {
        let address: IpAddr = addr.parse().unwrap();
        Gateway {
            id: id(name),
            name: name.to_string(),
            interface: "em0".into(),
            family: crate::model::NetFamily::of_ip(&address),
            address,
            default_gateway: false,
            far: false,
            description: String::new(),
            enabled: true,
            rtable: None,
        }
    }

    fn group(mode: GatewayGroupMode, members: &[(&str, Option<u16>)]) -> GatewayGroup {
        GatewayGroup {
            id: id("grp"),
            name: "WAN_GROUP".into(),
            mode,
            members: members
                .iter()
                .map(|(gateway, weight)| GatewayGroupMember {
                    gateway: (*gateway).to_string(),
                    weight: *weight,
                })
                .collect(),
            check_targets: Vec::new(),
            check_interval_secs: 5,
            check_timeout_ms: 1000,
            failures_threshold: 3,
            successes_threshold: 2,
            enabled: true,
            description: String::new(),
        }
    }

    #[test]
    fn pppoe_defaults_and_tokens() {
        assert_eq!(PppoeAuthProto::default(), PppoeAuthProto::Pap);
        assert_eq!(PppoeAuthProto::Pap.as_ifconfig_str(), "pap");
        assert_eq!(PppoeAuthProto::Chap.as_ifconfig_str(), "chap");
        assert_eq!(PppoeAuthProto::None.as_ifconfig_str(), "none");
        assert!(PppoeAuthProto::Pap.requires_credentials());
        assert!(!PppoeAuthProto::None.requires_credentials());
        assert_eq!(TunnelKind::Gif.device_prefix(), "gif");
        assert_eq!(TunnelKind::Gre.as_str(), "gre");
        assert_eq!(TunnelKind::Vxlan.device_prefix(), "vxlan");
        assert_eq!(GatewayGroupMode::default(), GatewayGroupMode::Failover);
    }

    #[test]
    fn pppoe_redaction_helpers() {
        let mut p = PppoeInterface {
            id: id("p1"),
            device: "pppoe0".into(),
            parent: "em0".into(),
            description: String::new(),
            enabled: true,
            auth_proto: PppoeAuthProto::Pap,
            auth_name: "user".into(),
            auth_key: Some("s3cret".into()),
            peer_proto: None,
            peer_name: String::new(),
            peer_key: None,
            peer_flags: Vec::new(),
            service: None,
            ac: None,
            mtu: None,
            ipv6_eui64: false,
            add_default_route: false,
            dial_on_demand: false,
            add_ipv6_default_route: false,
            rdomain: None,
        };
        assert_eq!(p.redacted_auth_key(), Some("<redacted>"));
        let copy = p.redacted();
        assert_eq!(copy.auth_key.as_deref(), Some("<redacted>"));
        assert_eq!(p.auth_key.as_deref(), Some("s3cret"));
        p.auth_key = Some(String::new());
        assert_eq!(p.redacted_auth_key(), Some("<empty>"));
        p.auth_key = None;
        assert_eq!(p.redacted_auth_key(), None);
    }

    #[test]
    fn gateway_lookup_and_route_targets() {
        let cfg = NetworkConfig {
            gateways: vec![
                gateway("WAN_GW", "192.0.2.1"),
                gateway("BACKUP_GW", "192.0.2.2"),
                gateway("V6_GW", "2001:db8::1"),
            ],
            gateway_groups: vec![
                group(
                    GatewayGroupMode::Failover,
                    &[("WAN_GW", None), ("BACKUP_GW", None)],
                ),
                GatewayGroup {
                    id: id("lb"),
                    name: "LB_GROUP".into(),
                    mode: GatewayGroupMode::LoadBalance,
                    members: vec![
                        GatewayGroupMember {
                            gateway: "WAN_GW".into(),
                            weight: Some(2),
                        },
                        GatewayGroupMember {
                            gateway: "BACKUP_GW".into(),
                            weight: None,
                        },
                    ],
                    check_targets: vec![],
                    check_interval_secs: 5,
                    check_timeout_ms: 1000,
                    failures_threshold: 3,
                    successes_threshold: 2,
                    enabled: true,
                    description: String::new(),
                },
            ],
            ..Default::default()
        };
        assert_eq!(
            cfg.gateway_by_name("WAN_GW").unwrap().address.to_string(),
            "192.0.2.1"
        );
        assert!(cfg.gateway_by_name("MISSING").is_none());
        assert_eq!(
            cfg.route_target_for("WAN_GW", None).as_deref(),
            Some("192.0.2.1")
        );
        assert_eq!(
            cfg.route_target_for("WAN_GROUP", None).as_deref(),
            Some("192.0.2.1")
        );
        assert_eq!(
            cfg.route_target_for("WAN_GROUP", Some("BACKUP_GW"))
                .as_deref(),
            Some("192.0.2.2")
        );
        assert_eq!(
            cfg.route_target_for("WAN_GROUP", Some("V6_GW")).as_deref(),
            Some("192.0.2.1")
        );
        assert_eq!(
            cfg.route_target_for("LB_GROUP", None).as_deref(),
            Some("{ 192.0.2.1 weight 2, 192.0.2.2 }")
        );
        assert_eq!(cfg.route_target_for("NOPE", None), None);
    }

    #[test]
    fn route_target_skips_disabled_gateway_and_group() {
        let mut cfg = NetworkConfig {
            gateways: vec![gateway("GW1", "192.0.2.1"), gateway("GW2", "192.0.2.2")],
            gateway_groups: vec![group(
                GatewayGroupMode::Failover,
                &[("GW1", None), ("GW2", None)],
            )],
            ..Default::default()
        };
        cfg.gateways[0].enabled = false;
        assert_eq!(cfg.route_target_for("GW1", None), None);
        assert_eq!(
            cfg.route_target_for("WAN_GROUP", None).as_deref(),
            Some("192.0.2.2")
        );
        cfg.gateway_groups[0].enabled = false;
        assert_eq!(cfg.route_target_for("WAN_GROUP", None), None);
    }

    #[test]
    fn all_device_names_includes_new_sections() {
        let cfg = NetworkConfig {
            interfaces: vec![crate::model::Interface {
                name: "em0".into(),
                description: String::new(),
                enabled: true,
                ipv4: Ipv4Config::default(),
                ipv6: Ipv6Config::default(),
                mtu: None,
                rdomain: None,
                mpls: false,
            }],
            pppoe_interfaces: vec![PppoeInterface {
                id: id("p1"),
                device: "pppoe0".into(),
                parent: "em0".into(),
                description: String::new(),
                enabled: true,
                auth_proto: PppoeAuthProto::Pap,
                auth_name: "u".into(),
                auth_key: Some("k".into()),
                peer_proto: None,
                peer_name: String::new(),
                peer_key: None,
                peer_flags: Vec::new(),
                service: None,
                ac: None,
                mtu: None,
                ipv6_eui64: false,
                add_default_route: false,
                dial_on_demand: false,
                add_ipv6_default_route: false,
                rdomain: None,
            }],
            tunnels: vec![TunnelInterface {
                id: id("t1"),
                device: "gif0".into(),
                kind: TunnelKind::Gif,
                description: String::new(),
                enabled: true,
                parent: None,
                local: "192.0.2.1".parse().unwrap(),
                remote: Some("192.0.2.2".parse().unwrap()),
                remote_port: None,
                vnetid: None,
                ttl: None,
                mtu: None,
                ipv4: Ipv4Config {
                    mode: Ipv4Mode::None,
                    ..Default::default()
                },
                ipv6: Ipv6Config::default(),
                rdomain: None,
                tunneldomain: None,
                df: false,
                keepalive: None,
                rxprio: None,
                txprio: None,
                vnetflowid: false,
                endpoints: Vec::new(),
            }],
            ..Default::default()
        };
        assert_eq!(cfg.all_device_names(), vec!["em0", "pppoe0", "gif0"]);
    }
}
