//! Network configuration data model.
//!
//! Every struct accepts partial TOML/JSON by defaulting optional fields, so a
//! minimal entry such as `[[interfaces]] name = "em0"` deserializes cleanly.

use crate::advanced::{GatewayGroup, IpAlias, MplsInterface, PppoeInterface, TunnelInterface};
use ipnet::IpNet;
use opnrs_core::Id;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(crate) fn default_true() -> bool {
    true
}

/// A named routing domain / routing table (`rdomain`).
///
/// OpenBSD routing domains are numbered 1 through 255. Number 0 is the
/// default routing domain and cannot be defined as a named entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rdomain {
    pub id: u8,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// How IPv4 is configured on a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ipv4Mode {
    #[default]
    None,
    Dhcp,
    Static,
}

/// IPv4 addressing for a device.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Ipv4Config {
    pub mode: Ipv4Mode,
    pub address: Option<Ipv4Addr>,
    pub subnet_bits: Option<u8>,
}

impl Ipv4Config {
    pub fn none() -> Self {
        Self::default()
    }

    pub fn dhcp() -> Self {
        Ipv4Config {
            mode: Ipv4Mode::Dhcp,
            ..Self::default()
        }
    }

    pub fn static_address(addr: Ipv4Addr, bits: u8) -> Self {
        Ipv4Config {
            mode: Ipv4Mode::Static,
            address: Some(addr),
            subnet_bits: Some(bits),
        }
    }

    /// True when IPv4 is configured (either DHCP or a static address).
    pub fn is_configured(&self) -> bool {
        self.mode != Ipv4Mode::None
    }
}

/// How IPv6 is configured on a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ipv6Mode {
    #[default]
    None,
    Autoconf,
    Dhcp6,
    Static,
}

/// IPv6 addressing for a device.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Ipv6Config {
    pub mode: Ipv6Mode,
    pub address: Option<Ipv6Addr>,
    pub prefix_len: Option<u8>,
}

impl Ipv6Config {
    pub fn none() -> Self {
        Self::default()
    }

    pub fn autoconf() -> Self {
        Ipv6Config {
            mode: Ipv6Mode::Autoconf,
            ..Self::default()
        }
    }

    pub fn dhcp6() -> Self {
        Ipv6Config {
            mode: Ipv6Mode::Dhcp6,
            ..Self::default()
        }
    }

    pub fn static_address(addr: Ipv6Addr, len: u8) -> Self {
        Ipv6Config {
            mode: Ipv6Mode::Static,
            address: Some(addr),
            prefix_len: Some(len),
        }
    }

    /// True when IPv6 is configured (autoconf, DHCPv6 or a static address).
    pub fn is_configured(&self) -> bool {
        self.mode != Ipv6Mode::None
    }
}

/// A physical (or driver-provided) network interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub ipv4: Ipv4Config,
    #[serde(default)]
    pub ipv6: Ipv6Config,
    #[serde(default)]
    pub mtu: Option<u16>,
    /// Routing domain assigned to this interface (`rdomain N`).
    #[serde(default)]
    pub rdomain: Option<u8>,
    /// Enable MPLS forwarding on this interface (`ifconfig <if> mpls`).
    #[serde(default)]
    pub mpls: bool,
}

/// Receive priority selection for a `vlan(4)` or `svlan(4)` interface.
///
/// Numeric priorities are 0 through 7. `Packet` uses the priority carried in
/// the received packet and `Outer` uses the outer tag priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VlanRxPrio {
    Prio(u8),
    Packet,
    Outer,
}

impl VlanRxPrio {
    /// Construct a numeric receive priority in the range 0 through 7.
    pub fn from_number(value: u8) -> Option<Self> {
        (value <= 7).then_some(Self::Prio(value))
    }

    /// `ifconfig(8)` `rxprio` keyword value.
    pub fn as_ifconfig_str(self) -> String {
        match self {
            VlanRxPrio::Prio(value) => value.to_string(),
            VlanRxPrio::Packet => "packet".to_string(),
            VlanRxPrio::Outer => "outer".to_string(),
        }
    }
}

impl fmt::Display for VlanRxPrio {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_ifconfig_str())
    }
}

impl Serialize for VlanRxPrio {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            VlanRxPrio::Prio(value) => serializer.serialize_u8(*value),
            VlanRxPrio::Packet => serializer.serialize_str("packet"),
            VlanRxPrio::Outer => serializer.serialize_str("outer"),
        }
    }
}

impl<'de> Deserialize<'de> for VlanRxPrio {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Number(u8),
            Text(String),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Number(value) if value <= 7 => Ok(VlanRxPrio::Prio(value)),
            Repr::Number(value) => Err(D::Error::custom(format!(
                "VLAN rxprio {value} must be between 0 and 7"
            ))),
            Repr::Text(text) => match text.as_str() {
                "packet" => Ok(VlanRxPrio::Packet),
                "outer" => Ok(VlanRxPrio::Outer),
                other => other
                    .parse::<u8>()
                    .ok()
                    .filter(|value| *value <= 7)
                    .map(VlanRxPrio::Prio)
                    .ok_or_else(|| {
                        D::Error::custom(format!(
                            "invalid VLAN rxprio {text:?}; expected 0..=7, \"packet\" or \"outer\""
                        ))
                    }),
            },
        }
    }
}

/// Transmit priority selection for a `vlan(4)` or `svlan(4)` interface.
///
/// Numeric priorities are 0 through 7. `Packet` preserves the priority carried
/// in the packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VlanTxPrio {
    Prio(u8),
    Packet,
}

impl VlanTxPrio {
    /// Construct a numeric transmit priority in the range 0 through 7.
    pub fn from_number(value: u8) -> Option<Self> {
        (value <= 7).then_some(Self::Prio(value))
    }

    /// `ifconfig(8)` `txprio` keyword value.
    pub fn as_ifconfig_str(self) -> String {
        match self {
            VlanTxPrio::Prio(value) => value.to_string(),
            VlanTxPrio::Packet => "packet".to_string(),
        }
    }
}

impl fmt::Display for VlanTxPrio {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_ifconfig_str())
    }
}

impl Serialize for VlanTxPrio {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            VlanTxPrio::Prio(value) => serializer.serialize_u8(*value),
            VlanTxPrio::Packet => serializer.serialize_str("packet"),
        }
    }
}

impl<'de> Deserialize<'de> for VlanTxPrio {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Number(u8),
            Text(String),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Number(value) if value <= 7 => Ok(VlanTxPrio::Prio(value)),
            Repr::Number(value) => Err(D::Error::custom(format!(
                "VLAN txprio {value} must be between 0 and 7"
            ))),
            Repr::Text(text) => match text.as_str() {
                "packet" => Ok(VlanTxPrio::Packet),
                other => other
                    .parse::<u8>()
                    .ok()
                    .filter(|value| *value <= 7)
                    .map(VlanTxPrio::Prio)
                    .ok_or_else(|| {
                        D::Error::custom(format!(
                            "invalid VLAN txprio {text:?}; expected 0..=7 or \"packet\""
                        ))
                    }),
            },
        }
    }
}

/// An OpenBSD `vlan(4)` (802.1Q) or `svlan(4)` (802.1ad) pseudo-device.
///
/// The driver is derived from the device name: `vlan<digits>` selects
/// `vlan(4)` and `svlan<digits>` selects `svlan(4)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vlan {
    pub id: Id,
    pub device: String,
    pub parent: String,
    pub tag: u16,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub ipv4: Ipv4Config,
    #[serde(default)]
    pub ipv6: Ipv6Config,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub rxprio: Option<VlanRxPrio>,
    #[serde(default)]
    pub txprio: Option<VlanTxPrio>,
    #[serde(default)]
    pub rdomain: Option<u8>,
}

impl Vlan {
    /// True when the device name selects the `svlan(4)` 802.1ad driver.
    pub fn is_svlan(&self) -> bool {
        self.device.starts_with("svlan")
    }

    /// `vlan` or `svlan` driver name derived from the device prefix.
    pub fn driver_name(&self) -> &'static str {
        if self.is_svlan() {
            "svlan"
        } else {
            "vlan"
        }
    }
}

/// An OpenBSD `bridge(4)` pseudo-device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bridge {
    pub id: Id,
    pub device: String,
    pub members: Vec<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub ipv4: Ipv4Config,
    #[serde(default)]
    pub ipv6: Ipv6Config,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub rdomain: Option<u8>,
}

/// Link aggregation protocol for `trunk(4)`.
///
/// OpenBSD 8.0 supports `broadcast`, `failover`, `loadbalance`, `none` and
/// `roundrobin` on `trunk(4)`. `Lacp` is kept for backwards deserialization
/// only: LACP was moved out of `trunk(4)` in OpenBSD 7.9 and validation
/// rejects it; use [`Aggr`] with `lacpmode` instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrunkProto {
    #[default]
    Failover,
    Loadbalance,
    Roundrobin,
    Lacp,
    Broadcast,
    None,
}

impl TrunkProto {
    /// OpenBSD `ifconfig(8)` trunkproto keyword.
    pub fn as_ifconfig_str(self) -> &'static str {
        match self {
            TrunkProto::Failover => "failover",
            TrunkProto::Loadbalance => "loadbalance",
            TrunkProto::Roundrobin => "roundrobin",
            TrunkProto::Lacp => "lacp",
            TrunkProto::Broadcast => "broadcast",
            TrunkProto::None => "none",
        }
    }

    /// True when this protocol is accepted on `trunk(4)` in OpenBSD 8.0.
    pub fn is_supported_on_trunk(self) -> bool {
        !matches!(self, TrunkProto::Lacp)
    }
}

/// An OpenBSD `trunk(4)` link aggregation pseudo-device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trunk {
    pub id: Id,
    pub device: String,
    pub members: Vec<String>,
    #[serde(default)]
    pub protocol: TrunkProto,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub ipv4: Ipv4Config,
    #[serde(default)]
    pub ipv6: Ipv6Config,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub rdomain: Option<u8>,
}

/// LACP mode for an `aggr(4)` interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AggrLacpMode {
    #[default]
    Active,
    Passive,
}

impl AggrLacpMode {
    /// OpenBSD `ifconfig(8)` `lacpmode` keyword.
    pub fn as_ifconfig_str(self) -> &'static str {
        match self {
            AggrLacpMode::Active => "active",
            AggrLacpMode::Passive => "passive",
        }
    }
}

/// LACP timeout for an `aggr(4)` interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AggrLacpTimeout {
    #[default]
    Slow,
    Fast,
}

impl AggrLacpTimeout {
    /// OpenBSD `ifconfig(8)` `lacptimeout` keyword.
    pub fn as_ifconfig_str(self) -> &'static str {
        match self {
            AggrLacpTimeout::Slow => "slow",
            AggrLacpTimeout::Fast => "fast",
        }
    }
}

/// An OpenBSD `aggr(4)` IEEE 802.1AX link aggregation pseudo-device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Aggr {
    pub id: Id,
    pub device: String,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default)]
    pub lacpmode: AggrLacpMode,
    #[serde(default)]
    pub lacptimeout: AggrLacpTimeout,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub rdomain: Option<u8>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub ipv4: Ipv4Config,
    #[serde(default)]
    pub ipv6: Ipv6Config,
}

/// Address family of a gateway or route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetFamily {
    Inet,
    Inet6,
}

impl NetFamily {
    /// Family of an IP address.
    pub fn of_ip(ip: &IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => NetFamily::Inet,
            IpAddr::V6(_) => NetFamily::Inet6,
        }
    }

    /// Family of a network.
    pub fn of_net(net: &IpNet) -> Self {
        match net {
            IpNet::V4(_) => NetFamily::Inet,
            IpNet::V6(_) => NetFamily::Inet6,
        }
    }

    /// OpenBSD `route(8)`/`ifconfig(8)` family keyword (`-inet`/`-inet6`).
    pub fn route_flag(self) -> &'static str {
        match self {
            NetFamily::Inet => "-inet",
            NetFamily::Inet6 => "-inet6",
        }
    }
}

/// A named gateway referenced by static routes and default routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gateway {
    pub id: Id,
    pub name: String,
    pub interface: String,
    pub family: NetFamily,
    pub address: IpAddr,
    #[serde(default)]
    pub default_gateway: bool,
    #[serde(default)]
    pub far: bool,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional routing table number (`route -T N`).
    #[serde(default)]
    pub rtable: Option<u8>,
}

/// A static route via a named gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticRoute {
    pub id: Id,
    pub network: IpNet,
    pub gateway: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional routing table number (`route -T N`).
    #[serde(default)]
    pub rtable: Option<u8>,
}

/// Complete network configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub rdomains: Vec<Rdomain>,
    pub interfaces: Vec<Interface>,
    pub vlans: Vec<Vlan>,
    pub bridges: Vec<Bridge>,
    pub trunks: Vec<Trunk>,
    pub aggr: Vec<Aggr>,
    pub ip_aliases: Vec<IpAlias>,
    pub pppoe_interfaces: Vec<PppoeInterface>,
    pub tunnels: Vec<TunnelInterface>,
    pub mpls_interfaces: Vec<MplsInterface>,
    pub gateways: Vec<Gateway>,
    pub gateway_groups: Vec<GatewayGroup>,
    pub static_routes: Vec<StaticRoute>,
}

impl NetworkConfig {
    /// Validate this configuration.
    pub fn validate(&self) -> opnrs_core::ValidationReport {
        crate::validate::validate_network(self)
    }

    /// Look up a routing domain definition by its numeric id.
    pub fn rdomain_by_id(&self, id: u8) -> Option<&Rdomain> {
        self.rdomains.iter().find(|rdomain| rdomain.id == id)
    }

    /// Numeric ids of all defined routing domains.
    pub fn rdomain_ids(&self) -> impl Iterator<Item = u8> + '_ {
        self.rdomains.iter().map(|rdomain| rdomain.id)
    }

    /// Routing domain configured on a device, if any.
    pub fn device_rdomain(&self, device: &str) -> Option<u8> {
        if let Some(iface) = self.interfaces.iter().find(|i| i.name == device) {
            return iface.rdomain;
        }
        if let Some(vlan) = self.vlans.iter().find(|v| v.device == device) {
            return vlan.rdomain;
        }
        if let Some(bridge) = self.bridges.iter().find(|b| b.device == device) {
            return bridge.rdomain;
        }
        if let Some(trunk) = self.trunks.iter().find(|t| t.device == device) {
            return trunk.rdomain;
        }
        if let Some(aggr) = self.aggr.iter().find(|a| a.device == device) {
            return aggr.rdomain;
        }
        if let Some(pppoe) = self.pppoe_interfaces.iter().find(|p| p.device == device) {
            return pppoe.rdomain;
        }
        if let Some(tunnel) = self.tunnels.iter().find(|t| t.device == device) {
            return tunnel.rdomain;
        }
        if let Some(mpls) = self.mpls_interfaces.iter().find(|m| m.device == device) {
            return mpls.rdomain;
        }
        None
    }

    /// Effective routing table for a default gateway route.
    ///
    /// An explicit gateway `rtable` is used verbatim (including 0). Otherwise
    /// the `rdomain` configured on the gateway interface is used when it is
    /// nonzero; a derived 0 omits `-T` to preserve existing behavior.
    pub fn effective_gateway_rtable(&self, gateway: &Gateway) -> Option<u8> {
        if let Some(table) = gateway.rtable {
            return Some(table);
        }
        match self.device_rdomain(&gateway.interface) {
            Some(0) | None => None,
            Some(table) => Some(table),
        }
    }

    /// Effective routing table for a static route.
    ///
    /// Precedence is `route.rtable`, then `gateway.rtable`, then the gateway
    /// interface's `rdomain`. Explicit zeros are preserved; a derived zero is
    /// omitted.
    pub fn effective_static_route_rtable(
        &self,
        route: &StaticRoute,
        gateway: &Gateway,
    ) -> Option<u8> {
        if let Some(table) = route.rtable {
            return Some(table);
        }
        if let Some(table) = gateway.rtable {
            return Some(table);
        }
        match self.device_rdomain(&gateway.interface) {
            Some(0) | None => None,
            Some(table) => Some(table),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn ipv4_default_is_none_and_unconfigured() {
        let cfg = Ipv4Config::default();
        assert_eq!(cfg.mode, Ipv4Mode::None);
        assert!(cfg.address.is_none() && cfg.subnet_bits.is_none());
        assert!(!cfg.is_configured());
        assert!(!Ipv4Config::none().is_configured());
        assert!(Ipv4Config::dhcp().is_configured());
        let s = Ipv4Config::static_address(Ipv4Addr::new(10, 0, 0, 1), 24);
        assert!(s.is_configured());
        assert_eq!(s.subnet_bits, Some(24));
    }

    #[test]
    fn trunk_proto_ifconfig_keywords() {
        assert_eq!(TrunkProto::Failover.as_ifconfig_str(), "failover");
        assert_eq!(TrunkProto::Loadbalance.as_ifconfig_str(), "loadbalance");
        assert_eq!(TrunkProto::Roundrobin.as_ifconfig_str(), "roundrobin");
        assert_eq!(TrunkProto::Lacp.as_ifconfig_str(), "lacp");
        assert_eq!(TrunkProto::Broadcast.as_ifconfig_str(), "broadcast");
        assert_eq!(TrunkProto::default(), TrunkProto::Failover);
    }

    #[test]
    fn minimal_toml_interface_uses_defaults() {
        let cfg: NetworkConfig = toml::from_str("[[interfaces]]\nname = \"em0\"\n").unwrap();
        assert_eq!(cfg.interfaces.len(), 1);
        let iface = &cfg.interfaces[0];
        assert_eq!(iface.name, "em0");
        assert!(iface.description.is_empty());
        assert!(iface.enabled);
        assert_eq!(iface.ipv4, Ipv4Config::default());
        assert_eq!(iface.ipv6, Ipv6Config::default());
        assert_eq!(iface.mtu, None);
    }

    #[test]
    fn net_family_helpers() {
        let v4 = IpAddr::from(Ipv4Addr::LOCALHOST);
        let v6 = IpAddr::from(Ipv6Addr::LOCALHOST);
        assert_eq!(NetFamily::of_ip(&v4), NetFamily::Inet);
        assert_eq!(NetFamily::of_ip(&v6), NetFamily::Inet6);
        let n4 = IpNet::from_str("10.0.0.0/8").unwrap();
        let n6 = IpNet::from_str("2001:db8::/32").unwrap();
        assert_eq!(NetFamily::of_net(&n4), NetFamily::Inet);
        assert_eq!(NetFamily::of_net(&n6), NetFamily::Inet6);
        assert_eq!(NetFamily::Inet.route_flag(), "-inet");
        assert_eq!(NetFamily::Inet6.route_flag(), "-inet6");
    }
}
