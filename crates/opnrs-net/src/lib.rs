//! OpenBSD network configuration for OPNrs.
//!
//! This crate models the network configuration of an OpenBSD router/firewall
//! (physical and pseudo-devices, VLANs, bridges, trunks, gateways and static
//! routes), validates it, renders `/etc/hostname.<device>` files plus runtime
//! `ifconfig(8)` / `route(8)` commands, and parses status command output for
//! the API and UI.
//!
//! Validation, rendering and status parsing log through the `tracing` facade.
//! Summaries contain object counts and malformed line counts; raw command
//! output and generated hostname file contents are not logged.

#![forbid(unsafe_code)]

pub mod advanced;
pub mod model;
pub mod render;
pub mod status;
pub mod validate;
pub mod wireless;

pub use advanced::{
    GatewayGroup, GatewayGroupMember, GatewayGroupMode, IpAlias, MplsInterface, MplsKind,
    MplsNeighbor, PppoeAuthProto, PppoeInterface, PppoePeerFlag, TunnelInterface, TunnelKeepalive,
    TunnelKind, TunnelPrio, VxlanEndpoint, VxlanMode, REDACTED_SECRET,
};
pub use model::{
    Aggr, AggrLacpMode, AggrLacpTimeout, Bridge, Gateway, Interface, Ipv4Config, Ipv4Mode,
    Ipv6Config, Ipv6Mode, NetFamily, NetworkConfig, Rdomain, StaticRoute, Trunk, TrunkProto, Vlan,
    VlanRxPrio, VlanTxPrio,
};
pub use render::{
    render_aggr_hostname, render_bridge_hostname, render_interface_hostname, render_ip_alias_line,
    render_mpls_hostname, render_pppoe_hostname, render_trunk_hostname, render_tunnel_hostname,
    render_vlan_hostname,
};
pub use status::{
    parse_ifconfig, parse_rcctl_ls, parse_routes, parse_sysctl, InterfaceAddress, InterfaceStatus,
    RouteEntry,
};
pub use validate::{valid_ifname, validate_network};
pub use wireless::{
    render_radio_commands, render_radio_hostname, WirelessBand, WirelessConfig, WirelessRadio,
    WirelessSecurity,
};
