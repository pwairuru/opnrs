//! NAT models: port forwards, outbound NAT, 1:1 NAT and NPTv6.
//!
//! Validation lives in [`crate::validate::validate_firewall`], which logs a
//! summary covering NAT rule counts and the outbound NAT mode.

use crate::model::{AddressFamily, AddressSpec, Endpoint, Protocol};
use opnrs_core::Id;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// A port forward (`pass in quick ... rdr-to ...`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PortForward {
    pub id: Id,
    pub enabled: bool,
    pub interface: String,
    pub family: AddressFamily,
    pub protocol: Protocol,
    pub source: AddressSpec,
    pub destination: AddressSpec,
    pub destination_port: u16,
    pub redirect_target: IpAddr,
    pub redirect_port: u16,
    /// Also render reflection pass rules for `reflection_interfaces`.
    #[serde(default)]
    pub nat_reflection: bool,
    /// Interfaces on which reflected (hairpin) NAT traffic is admitted.
    #[serde(default)]
    pub reflection_interfaces: Vec<String>,
    pub description: String,
}

impl Default for PortForward {
    fn default() -> Self {
        PortForward {
            id: Id::default(),
            enabled: true,
            interface: String::new(),
            family: AddressFamily::Inet,
            protocol: Protocol::Tcp,
            source: AddressSpec::Any,
            destination: AddressSpec::Any,
            destination_port: 0,
            redirect_target: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            redirect_port: 0,
            nat_reflection: false,
            reflection_interfaces: Vec::new(),
            description: String::new(),
        }
    }
}

/// Translation target of an outbound NAT rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundTarget {
    /// Use the interface's own address: `(ifname)`.
    InterfaceAddress(String),
    /// Use a fixed IP address.
    Address(IpAddr),
    /// Use an address alias table: `<NAME>`.
    Alias(String),
}

impl Default for OutboundTarget {
    fn default() -> Self {
        OutboundTarget::InterfaceAddress(String::new())
    }
}

/// An outbound NAT rule (`nat on ... -> ...`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OutboundRule {
    pub id: Id,
    pub enabled: bool,
    pub interface: String,
    pub family: AddressFamily,
    pub protocol: Protocol,
    pub source: Endpoint,
    pub destination: Endpoint,
    pub target: OutboundTarget,
    pub static_port: bool,
    pub description: String,
}

impl Default for OutboundRule {
    fn default() -> Self {
        OutboundRule {
            id: Id::default(),
            enabled: true,
            interface: String::new(),
            family: AddressFamily::Any,
            protocol: Protocol::Any,
            source: Endpoint::default(),
            destination: Endpoint::default(),
            target: OutboundTarget::default(),
            static_port: false,
            description: String::new(),
        }
    }
}

/// How outbound NAT rules are selected for rendering.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundNatMode {
    /// Render explicit `outbound` rules only (default, backward compatible).
    #[default]
    Manual,
    /// Render only automatic/injected outbound rules.
    Automatic,
    /// Render explicit rules followed by injected automatic rules.
    Hybrid,
    /// Render no outbound NAT rules.
    Disabled,
}

impl OutboundNatMode {
    /// Stable lowercase name used in logs and diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            OutboundNatMode::Manual => "manual",
            OutboundNatMode::Automatic => "automatic",
            OutboundNatMode::Hybrid => "hybrid",
            OutboundNatMode::Disabled => "disabled",
        }
    }
}

/// A 1:1 NAT rule rendered as
/// `match [on <interface>] from <source> to any binat-to <target>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OneToOneNat {
    pub id: Id,
    pub enabled: bool,
    /// Optional interface constraint (`on <interface>`).
    pub interface: Option<String>,
    /// Internal/source address or prefix.
    #[serde(alias = "internal")]
    pub source: AddressSpec,
    /// External/target address or prefix.
    #[serde(alias = "external")]
    pub target: AddressSpec,
    pub description: String,
}

impl Default for OneToOneNat {
    fn default() -> Self {
        OneToOneNat {
            id: Id::default(),
            enabled: true,
            interface: None,
            source: AddressSpec::Any,
            target: AddressSpec::Any,
            description: String::new(),
        }
    }
}

/// An NPTv6 rule rendered as
/// `match [on <interface>] from <internal> to any binat-to <external>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Nptv6Rule {
    pub id: Id,
    pub enabled: bool,
    /// Optional interface constraint (`on <interface>`).
    pub interface: Option<String>,
    /// Internal IPv6 prefix.
    #[serde(alias = "source")]
    pub internal: AddressSpec,
    /// External IPv6 prefix.
    #[serde(alias = "target")]
    pub external: AddressSpec,
    pub description: String,
}

impl Default for Nptv6Rule {
    fn default() -> Self {
        Nptv6Rule {
            id: Id::default(),
            enabled: true,
            interface: None,
            internal: AddressSpec::Any,
            external: AddressSpec::Any,
            description: String::new(),
        }
    }
}

/// NAT configuration: port forwards, outbound NAT, 1:1 NAT and NPTv6.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NatConfig {
    /// Outbound NAT rendering mode. Defaults to [`OutboundNatMode::Manual`].
    pub mode: OutboundNatMode,
    pub port_forwards: Vec<PortForward>,
    pub outbound: Vec<OutboundRule>,
    pub one_to_one: Vec<OneToOneNat>,
    pub nptv6: Vec<Nptv6Rule>,
}
