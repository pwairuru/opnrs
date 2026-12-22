//! Rendering of OpenBSD hostname files and runtime commands.
//!
//! Hostname files follow `hostname.if(5)`, and runtime commands are
//! shell-free `ifconfig(8)` / `route(8)` argument vectors.
//!
//! [`NetworkConfig::runtime_commands`], [`NetworkConfig::route_commands`] and
//! [`NetworkConfig::render`] log debug summaries with device, command and
//! artifact counts. Generated command argument vectors and hostname file
//! contents are not logged in full.

use crate::advanced::{IpAlias, MplsInterface, PppoeInterface, TunnelInterface, TunnelKind};
use crate::model::{
    Aggr, Bridge, Interface, Ipv4Config, Ipv4Mode, Ipv6Config, Ipv6Mode, NetFamily, NetworkConfig,
    Trunk, Vlan,
};
use opnrs_core::{Artifact, CommandSpec, Error, RenderOutput};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

const HEADER: &str = "# Managed by opnrs - do not edit\n";

pub(crate) fn ipv4_netmask(bits: u8) -> Ipv4Addr {
    let mask = if bits == 0 {
        0u32
    } else if bits >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - bits)
    };
    Ipv4Addr::from(mask)
}

fn push_description(out: &mut String, description: &str) {
    if !description.is_empty() {
        let _ = writeln!(out, "description {}", quote_description(description));
    }
}

fn push_rdomain(out: &mut String, rdomain: Option<u8>) {
    if let Some(rdomain) = rdomain {
        let _ = writeln!(out, "rdomain {rdomain}");
    }
}

fn push_tunneldomain(out: &mut String, tunneldomain: Option<u8>) {
    if let Some(tunneldomain) = tunneldomain {
        let _ = writeln!(out, "tunneldomain {tunneldomain}");
    }
}

/// Quote a token for an OpenBSD `hostname.if(5)` line. `netstart(8)` evaluates
/// these lines with `eval`, so values containing shell metacharacters are
/// wrapped in single quotes with embedded quotes escaped as `'\''`.
pub(crate) fn quote_hostname_arg(value: &str) -> String {
    let double_quote_safe = !value.is_empty()
        && value.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    ' ' | '-' | '_' | '.' | ':' | '@' | '+' | '/' | ',' | '=' | '\''
                )
        });
    if double_quote_safe {
        if value.chars().any(|c| c.is_whitespace() || c == '\'') {
            return format!("\"{value}\"");
        }
        return value.to_string();
    }
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for c in value.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

fn quote_description(value: &str) -> String {
    let quoted = quote_hostname_arg(value);
    if quoted.starts_with('\'') || quoted.starts_with('"') {
        quoted
    } else {
        format!("\"{quoted}\"")
    }
}

fn push_mtu(out: &mut String, mtu: Option<u16>) {
    if let Some(mtu) = mtu {
        let _ = writeln!(out, "mtu {mtu}");
    }
}

fn push_addressing(out: &mut String, ipv4: &Ipv4Config, ipv6: &Ipv6Config) {
    match ipv4.mode {
        Ipv4Mode::Static => {
            if let (Some(addr), Some(bits)) = (ipv4.address, ipv4.subnet_bits) {
                let _ = writeln!(out, "inet {addr} {}", ipv4_netmask(bits));
            }
        }
        Ipv4Mode::Dhcp => {
            let _ = writeln!(out, "dhcp");
        }
        Ipv4Mode::None => {}
    }
    match ipv6.mode {
        Ipv6Mode::Static => {
            if let (Some(addr), Some(len)) = (ipv6.address, ipv6.prefix_len) {
                let _ = writeln!(out, "inet6 {addr}/{len}");
            }
        }
        Ipv6Mode::Autoconf => {
            let _ = writeln!(out, "inet6 autoconf");
        }
        Ipv6Mode::Dhcp6 => {
            // Rejected by validation; never emit an ifconfig keyword OpenBSD does
            // not understand if a caller renders an unvalidated config.
            out.push_str("# DHCPv6 address mode is not supported by the OpenBSD base system\n");
        }
        Ipv6Mode::None => {}
    }
}

/// Point-to-point tunnel drivers (gif, gre, mgre) do not install a connected
/// subnet route when an IPv4/IPv6 prefix is assigned. Add an interface route
/// over the configured local address so the tunnel subnet is reachable.
fn tunnel_is_point_to_point(kind: TunnelKind) -> bool {
    matches!(kind, TunnelKind::Gif | TunnelKind::Gre | TunnelKind::Mgre)
}

fn tunnel_route_specs(tunnel: &TunnelInterface) -> Vec<(bool, String, String)> {
    if !tunnel_is_point_to_point(tunnel.kind) {
        return Vec::new();
    }
    let mut routes = Vec::new();
    if tunnel.ipv4.mode == Ipv4Mode::Static {
        if let (Some(addr), Some(bits)) = (tunnel.ipv4.address, tunnel.ipv4.subnet_bits) {
            if let Ok(net) = ipnet::Ipv4Net::new(addr, bits) {
                routes.push((false, net.trunc().to_string(), addr.to_string()));
            }
        }
    }
    if tunnel.ipv6.mode == Ipv6Mode::Static {
        if let (Some(addr), Some(len)) = (tunnel.ipv6.address, tunnel.ipv6.prefix_len) {
            if let Ok(net) = ipnet::Ipv6Net::new(addr, len) {
                routes.push((true, net.trunc().to_string(), addr.to_string()));
            }
        }
    }
    routes
}

/// Render `/etc/hostname.<iface>` for a physical interface.
pub fn render_interface_hostname(iface: &Interface) -> String {
    let mut out = String::from(HEADER);
    if !iface.enabled {
        out.push_str("down\n");
        return out;
    }
    push_description(&mut out, &iface.description);
    push_rdomain(&mut out, iface.rdomain);
    push_mtu(&mut out, iface.mtu);
    if iface.mpls {
        out.push_str("mpls\n");
    }
    push_addressing(&mut out, &iface.ipv4, &iface.ipv6);
    out.push_str("up\n");
    out
}

/// Render `/etc/hostname.<device>` for a `vlan(4)` or `svlan(4)` pseudo-device
/// using the modern OpenBSD 8.0 `parent`/`vnetid` syntax.
pub fn render_vlan_hostname(vlan: &Vlan) -> String {
    let mut out = String::from(HEADER);
    if !vlan.enabled {
        out.push_str("down\n");
        return out;
    }
    let _ = writeln!(out, "parent {} vnetid {}", vlan.parent, vlan.tag);
    if let Some(rxprio) = vlan.rxprio {
        let _ = writeln!(out, "rxprio {rxprio}");
    }
    if let Some(txprio) = vlan.txprio {
        let _ = writeln!(out, "txprio {txprio}");
    }
    push_description(&mut out, &vlan.description);
    push_rdomain(&mut out, vlan.rdomain);
    push_mtu(&mut out, vlan.mtu);
    push_addressing(&mut out, &vlan.ipv4, &vlan.ipv6);
    out.push_str("up\n");
    out
}

/// Render `/etc/hostname.<device>` for a `bridge(4)` pseudo-device.
pub fn render_bridge_hostname(bridge: &Bridge) -> String {
    let mut out = String::from(HEADER);
    if !bridge.enabled {
        out.push_str("down\n");
        return out;
    }
    for member in &bridge.members {
        let _ = writeln!(out, "add {member}");
    }
    push_description(&mut out, &bridge.description);
    push_rdomain(&mut out, bridge.rdomain);
    push_mtu(&mut out, bridge.mtu);
    push_addressing(&mut out, &bridge.ipv4, &bridge.ipv6);
    out.push_str("up\n");
    out
}

/// Render `/etc/hostname.<device>` for a `trunk(4)` pseudo-device.
pub fn render_trunk_hostname(trunk: &Trunk) -> String {
    let mut out = String::from(HEADER);
    if !trunk.enabled {
        out.push_str("down\n");
        return out;
    }
    for member in &trunk.members {
        let _ = writeln!(out, "trunkport {member}");
    }
    let _ = writeln!(out, "trunkproto {}", trunk.protocol.as_ifconfig_str());
    push_description(&mut out, &trunk.description);
    push_rdomain(&mut out, trunk.rdomain);
    push_mtu(&mut out, trunk.mtu);
    push_addressing(&mut out, &trunk.ipv4, &trunk.ipv6);
    out.push_str("up\n");
    out
}

/// Render `/etc/hostname.<device>` for an `aggr(4)` pseudo-device.
pub fn render_aggr_hostname(aggr: &Aggr) -> String {
    let mut out = String::from(HEADER);
    if !aggr.enabled {
        out.push_str("down\n");
        return out;
    }
    for member in &aggr.members {
        let _ = writeln!(out, "trunkport {member}");
    }
    let _ = writeln!(out, "lacpmode {}", aggr.lacpmode.as_ifconfig_str());
    let _ = writeln!(out, "lacptimeout {}", aggr.lacptimeout.as_ifconfig_str());
    push_description(&mut out, &aggr.description);
    push_rdomain(&mut out, aggr.rdomain);
    push_mtu(&mut out, aggr.mtu);
    push_addressing(&mut out, &aggr.ipv4, &aggr.ipv6);
    out.push_str("up\n");
    out
}

/// Render one alias line for `hostname.if(5)`: `inet alias <addr>
/// 255.255.255.255` for IPv4 and `inet6 alias <addr> 128` for IPv6. The
/// packed lines are converted by netstart(8) into `ifconfig` netmask and
/// prefixlen options.
pub fn render_ip_alias_line(alias: &IpAlias) -> String {
    match alias.address {
        IpAddr::V4(addr) => format!("inet alias {addr} 255.255.255.255\n"),
        IpAddr::V6(addr) => format!("inet6 alias {addr} 128\n"),
    }
}

fn insert_alias_lines(rendered: String, enabled: bool, aliases: &[&IpAlias]) -> String {
    if !enabled || aliases.is_empty() {
        return rendered;
    }
    let Some(prefix) = rendered.strip_suffix("up\n") else {
        return rendered;
    };
    let mut out = String::with_capacity(rendered.len() + aliases.len() * 48);
    out.push_str(prefix);
    for alias in aliases {
        out.push_str(&render_ip_alias_line(alias));
    }
    out.push_str("up\n");
    out
}

/// Render `/etc/hostname.<device>` for a `pppoe(4)` interface using the
/// `pppoe(4)` manual page layout. The output contains PPP secrets when
/// `auth_key` or `peer_key` is set and must be installed with mode 0600.
pub fn render_pppoe_hostname(pppoe: &PppoeInterface) -> String {
    let mut out = String::from(HEADER);
    if !pppoe.enabled {
        out.push_str("down\n");
        return out;
    }
    push_description(&mut out, &pppoe.description);
    let _ = write!(
        out,
        "inet 0.0.0.0 255.255.255.255 NONE pppoedev {} authproto {}",
        pppoe.parent,
        pppoe.auth_proto.as_ifconfig_str()
    );
    if !pppoe.auth_name.is_empty() {
        let _ = write!(out, " authname {}", quote_hostname_arg(&pppoe.auth_name));
    }
    if let Some(key) = &pppoe.auth_key {
        if !key.is_empty() {
            let _ = write!(out, " authkey {}", quote_hostname_arg(key));
        }
    }
    if let Some(proto) = pppoe.peer_proto {
        let _ = write!(out, " peerproto {}", proto.as_ifconfig_str());
    }
    if !pppoe.peer_name.is_empty() {
        let _ = write!(out, " peername {}", quote_hostname_arg(&pppoe.peer_name));
    }
    if let Some(key) = &pppoe.peer_key {
        if !key.is_empty() {
            let _ = write!(out, " peerkey {}", quote_hostname_arg(key));
        }
    }
    for flag in &pppoe.peer_flags {
        let _ = write!(out, " peerflag {}", flag.as_ifconfig_str());
    }
    if let Some(service) = &pppoe.service {
        let _ = write!(out, " pppoesvc {}", quote_hostname_arg(service));
    }
    if let Some(ac) = &pppoe.ac {
        let _ = write!(out, " pppoeac {}", quote_hostname_arg(ac));
    }
    if let Some(mtu) = pppoe.mtu {
        let _ = write!(out, " mtu {mtu}");
    }
    if pppoe.dial_on_demand {
        out.push_str(" link1");
    }
    if let Some(rdomain) = pppoe.rdomain {
        let _ = write!(out, " rdomain {rdomain}");
    }
    out.push_str(" up\n");
    out.push_str("dest 0.0.0.1\n");
    if pppoe.ipv6_eui64 {
        out.push_str("inet6 eui64\n");
    }
    if pppoe.add_default_route {
        let _ = writeln!(
            out,
            "!/sbin/route add default -ifp {} 0.0.0.1",
            pppoe.device
        );
    }
    if pppoe.add_ipv6_default_route {
        let _ = writeln!(
            out,
            "!/sbin/route add -inet6 default -ifp {} fe80::%{}",
            pppoe.device, pppoe.device
        );
    }
    out
}

/// Render `/etc/hostname.<device>` for a `gif(4)`, `gre(4)`, `mgre(4)`,
/// `egre(4)`, `nvgre(4)` or `vxlan(4)` tunnel interface.
///
/// A VXLAN UDP port is rendered on the source-address token
/// (`tunnel <local>:<port> <remote>`) because OpenBSD 8.0 ifconfig rejects
/// `remote:port` with `SIOCSLIFPHYADDR: Invalid argument` and vxlan(4)
/// documents the port in the source address. Interfaces without a remote
/// endpoint use `tunneladdr <local>`.
pub fn render_tunnel_hostname(tunnel: &TunnelInterface) -> String {
    let mut out = String::from(HEADER);
    if !tunnel.enabled {
        out.push_str("down\n");
        return out;
    }
    match tunnel.remote {
        Some(remote) => match tunnel.remote_port {
            Some(port) => {
                let _ = writeln!(out, "tunnel {}:{} {}", tunnel.local, port, remote);
            }
            None => {
                let _ = writeln!(out, "tunnel {} {}", tunnel.local, remote);
            }
        },
        None => {
            let _ = writeln!(out, "tunneladdr {}", tunnel.local);
        }
    }
    if let Some(keepalive) = &tunnel.keepalive {
        let _ = writeln!(out, "keepalive {} {}", keepalive.period, keepalive.count);
    }
    if let Some(parent) = &tunnel.parent {
        let _ = writeln!(out, "parent {parent}");
    }
    if let Some(vnetid) = tunnel.vnetid {
        let _ = writeln!(out, "vnetid {vnetid}");
    }
    if let Some(ttl) = tunnel.ttl {
        let _ = writeln!(out, "tunnelttl {ttl}");
    }
    if tunnel.df {
        out.push_str("tunneldf\n");
    }
    push_tunneldomain(&mut out, tunnel.tunneldomain);
    for endpoint in &tunnel.endpoints {
        let _ = writeln!(
            out,
            "endpoint {} {}",
            endpoint.dest_address, endpoint.dest_mac
        );
    }
    if let Some(rxprio) = tunnel.rxprio {
        let _ = writeln!(out, "rxprio {rxprio}");
    }
    if let Some(txprio) = tunnel.txprio {
        let _ = writeln!(out, "txprio {txprio}");
    }
    if tunnel.vnetflowid {
        out.push_str("vnetflowid\n");
    }
    push_rdomain(&mut out, tunnel.rdomain);
    push_description(&mut out, &tunnel.description);
    push_mtu(&mut out, tunnel.mtu);
    push_addressing(&mut out, &tunnel.ipv4, &tunnel.ipv6);
    out.push_str("up\n");
    for (inet6, network, local) in tunnel_route_specs(tunnel) {
        if inet6 {
            let _ = writeln!(out, "!/sbin/route -qn add -inet6 {network} -iface {local}");
        } else {
            let _ = writeln!(out, "!/sbin/route -qn add -net {network} -iface {local}");
        }
    }
    out
}

/// Render `/etc/hostname.<device>` for an `mpe(4)`, `mpw(4)` or `mpip(4)`
/// MPLS interface.
pub fn render_mpls_hostname(mpls: &MplsInterface) -> String {
    let mut out = String::from(HEADER);
    if !mpls.enabled {
        out.push_str("down\n");
        return out;
    }
    push_description(&mut out, &mpls.description);
    if let Some(label) = mpls.mplslabel {
        let _ = writeln!(out, "mplslabel {label}");
    }
    if let Some(neighbor) = &mpls.pweneighbor {
        let _ = writeln!(out, "pweneighbor {} {}", neighbor.label, neighbor.neighbor);
    }
    if mpls.pwecw {
        out.push_str("pwecw\n");
    }
    if mpls.pwefat {
        out.push_str("pwefat\n");
    }
    push_tunneldomain(&mut out, mpls.tunneldomain);
    push_rdomain(&mut out, mpls.rdomain);
    push_mtu(&mut out, mpls.mtu);
    push_addressing(&mut out, &mpls.ipv4, &mpls.ipv6);
    out.push_str("up\n");
    out
}

fn ifconfig(args: &[&str]) -> CommandSpec {
    CommandSpec::new("ifconfig").args(args.iter().map(|s| s.to_string()))
}

fn push_description_command(commands: &mut Vec<CommandSpec>, device: &str, description: &str) {
    if !description.is_empty() {
        commands.push(ifconfig(&[device, "description", description]));
    }
}

fn push_mtu_command(commands: &mut Vec<CommandSpec>, device: &str, mtu: Option<u16>) {
    if let Some(mtu) = mtu {
        commands.push(ifconfig(&[device, "mtu", &mtu.to_string()]));
    }
}

fn push_rdomain_command(commands: &mut Vec<CommandSpec>, device: &str, rdomain: Option<u8>) {
    if let Some(rdomain) = rdomain {
        commands.push(ifconfig(&[device, "rdomain", &rdomain.to_string()]));
    }
}

fn push_tunneldomain_command(
    commands: &mut Vec<CommandSpec>,
    device: &str,
    tunneldomain: Option<u8>,
) {
    if let Some(tunneldomain) = tunneldomain {
        commands.push(ifconfig(&[
            device,
            "tunneldomain",
            &tunneldomain.to_string(),
        ]));
    }
}

fn push_addressing_commands(
    commands: &mut Vec<CommandSpec>,
    device: &str,
    ipv4: &Ipv4Config,
    ipv6: &Ipv6Config,
) {
    if ipv4.mode == Ipv4Mode::Static {
        if let (Some(addr), Some(bits)) = (ipv4.address, ipv4.subnet_bits) {
            commands.push(ifconfig(&[device, "inet", &format!("{addr}/{bits}")]));
        }
    }
    if ipv6.mode == Ipv6Mode::Static {
        if let (Some(addr), Some(len)) = (ipv6.address, ipv6.prefix_len) {
            commands.push(ifconfig(&[device, "inet6", &format!("{addr}/{len}")]));
        }
    }
}

fn push_up(commands: &mut Vec<CommandSpec>, device: &str) {
    commands.push(ifconfig(&[device, "up"]));
}

fn device_enabled(cfg: &NetworkConfig, name: &str) -> bool {
    cfg.interfaces.iter().any(|i| i.name == name && i.enabled)
        || cfg.vlans.iter().any(|v| v.device == name && v.enabled)
        || cfg.bridges.iter().any(|b| b.device == name && b.enabled)
        || cfg.trunks.iter().any(|t| t.device == name && t.enabled)
        || cfg.aggr.iter().any(|a| a.device == name && a.enabled)
        || cfg
            .mpls_interfaces
            .iter()
            .any(|m| m.device == name && m.enabled)
}

impl NetworkConfig {
    /// Hostname file artifacts for every configured device (including disabled
    /// ones, which render as `down`). Enabled IP aliases are appended to the
    /// hostname file of their parent interface, VLAN, bridge, trunk, aggr or
    /// MPLS interface. PPPoE hostname files are marked private (mode 0600,
    /// sensitive) because they can contain `authkey` or `peerkey`.
    pub fn hostname_artifacts(&self) -> Vec<Artifact> {
        let mut artifacts = Vec::new();
        let aliases_for = |device: &str| -> Vec<&IpAlias> {
            self.ip_aliases
                .iter()
                .filter(|alias| alias.enabled && alias.interface == device)
                .collect()
        };
        for iface in &self.interfaces {
            let aliases = aliases_for(&iface.name);
            artifacts.push(Artifact::text(
                format!("etc/hostname.{}", iface.name),
                insert_alias_lines(render_interface_hostname(iface), iface.enabled, &aliases),
                0o644,
                format!("hostname.if for {}", iface.name),
            ));
        }
        for vlan in &self.vlans {
            let aliases = aliases_for(&vlan.device);
            artifacts.push(Artifact::text(
                format!("etc/hostname.{}", vlan.device),
                insert_alias_lines(render_vlan_hostname(vlan), vlan.enabled, &aliases),
                0o644,
                format!("hostname.if for {}", vlan.device),
            ));
        }
        for bridge in &self.bridges {
            let aliases = aliases_for(&bridge.device);
            artifacts.push(Artifact::text(
                format!("etc/hostname.{}", bridge.device),
                insert_alias_lines(render_bridge_hostname(bridge), bridge.enabled, &aliases),
                0o644,
                format!("hostname.if for {}", bridge.device),
            ));
        }
        for trunk in &self.trunks {
            let aliases = aliases_for(&trunk.device);
            artifacts.push(Artifact::text(
                format!("etc/hostname.{}", trunk.device),
                insert_alias_lines(render_trunk_hostname(trunk), trunk.enabled, &aliases),
                0o644,
                format!("hostname.if for {}", trunk.device),
            ));
        }
        for aggr in &self.aggr {
            let aliases = aliases_for(&aggr.device);
            artifacts.push(Artifact::text(
                format!("etc/hostname.{}", aggr.device),
                insert_alias_lines(render_aggr_hostname(aggr), aggr.enabled, &aliases),
                0o644,
                format!("hostname.if for {}", aggr.device),
            ));
        }
        for pppoe in &self.pppoe_interfaces {
            artifacts.push(Artifact::private(
                format!("etc/hostname.{}", pppoe.device),
                render_pppoe_hostname(pppoe),
                format!("hostname.if for {}", pppoe.device),
            ));
        }
        for tunnel in &self.tunnels {
            artifacts.push(Artifact::text(
                format!("etc/hostname.{}", tunnel.device),
                render_tunnel_hostname(tunnel),
                0o644,
                format!("hostname.if for {}", tunnel.device),
            ));
        }
        for mpls in &self.mpls_interfaces {
            let aliases = aliases_for(&mpls.device);
            artifacts.push(Artifact::text(
                format!("etc/hostname.{}", mpls.device),
                insert_alias_lines(render_mpls_hostname(mpls), mpls.enabled, &aliases),
                0o644,
                format!("hostname.if for {}", mpls.device),
            ));
        }
        artifacts
    }

    /// Runtime `ifconfig(8)` commands for all enabled devices, in order:
    /// interfaces, VLANs, bridges, trunks, aggr interfaces, PPPoE interfaces,
    /// tunnels, MPLS interfaces, then IP aliases on enabled parent devices.
    pub fn runtime_commands(&self) -> Vec<CommandSpec> {
        let mut commands = Vec::new();

        for iface in self.interfaces.iter().filter(|i| i.enabled) {
            push_description_command(&mut commands, &iface.name, &iface.description);
            push_rdomain_command(&mut commands, &iface.name, iface.rdomain);
            push_mtu_command(&mut commands, &iface.name, iface.mtu);
            if iface.mpls {
                commands.push(ifconfig(&[&iface.name, "mpls"]));
            }
            push_addressing_commands(&mut commands, &iface.name, &iface.ipv4, &iface.ipv6);
            push_up(&mut commands, &iface.name);
        }

        for vlan in self.vlans.iter().filter(|v| v.enabled) {
            commands.push(ifconfig(&[&vlan.device, "create"]).allow_failure());
            commands.push(ifconfig(&[
                &vlan.device,
                "parent",
                &vlan.parent,
                "vnetid",
                &vlan.tag.to_string(),
            ]));
            if let Some(rxprio) = vlan.rxprio {
                commands.push(ifconfig(&[
                    &vlan.device,
                    "rxprio",
                    &rxprio.as_ifconfig_str(),
                ]));
            }
            if let Some(txprio) = vlan.txprio {
                commands.push(ifconfig(&[
                    &vlan.device,
                    "txprio",
                    &txprio.as_ifconfig_str(),
                ]));
            }
            push_description_command(&mut commands, &vlan.device, &vlan.description);
            push_rdomain_command(&mut commands, &vlan.device, vlan.rdomain);
            push_mtu_command(&mut commands, &vlan.device, vlan.mtu);
            push_addressing_commands(&mut commands, &vlan.device, &vlan.ipv4, &vlan.ipv6);
            push_up(&mut commands, &vlan.device);
        }

        for bridge in self.bridges.iter().filter(|b| b.enabled) {
            commands.push(ifconfig(&[&bridge.device, "create"]).allow_failure());
            for member in &bridge.members {
                commands.push(ifconfig(&[&bridge.device, "add", member]));
            }
            push_description_command(&mut commands, &bridge.device, &bridge.description);
            push_rdomain_command(&mut commands, &bridge.device, bridge.rdomain);
            push_mtu_command(&mut commands, &bridge.device, bridge.mtu);
            push_addressing_commands(&mut commands, &bridge.device, &bridge.ipv4, &bridge.ipv6);
            push_up(&mut commands, &bridge.device);
        }

        for trunk in self.trunks.iter().filter(|t| t.enabled) {
            commands.push(ifconfig(&[&trunk.device, "create"]).allow_failure());
            commands.push(ifconfig(&[
                &trunk.device,
                "trunkproto",
                trunk.protocol.as_ifconfig_str(),
            ]));
            for member in &trunk.members {
                commands.push(ifconfig(&[&trunk.device, "trunkport", member]));
            }
            push_description_command(&mut commands, &trunk.device, &trunk.description);
            push_rdomain_command(&mut commands, &trunk.device, trunk.rdomain);
            push_mtu_command(&mut commands, &trunk.device, trunk.mtu);
            push_addressing_commands(&mut commands, &trunk.device, &trunk.ipv4, &trunk.ipv6);
            push_up(&mut commands, &trunk.device);
        }

        for aggr in self.aggr.iter().filter(|a| a.enabled) {
            commands.push(ifconfig(&[&aggr.device, "create"]).allow_failure());
            commands.push(ifconfig(&[
                &aggr.device,
                "lacpmode",
                aggr.lacpmode.as_ifconfig_str(),
            ]));
            commands.push(ifconfig(&[
                &aggr.device,
                "lacptimeout",
                aggr.lacptimeout.as_ifconfig_str(),
            ]));
            for member in &aggr.members {
                commands.push(ifconfig(&[&aggr.device, "trunkport", member]));
            }
            push_rdomain_command(&mut commands, &aggr.device, aggr.rdomain);
            push_description_command(&mut commands, &aggr.device, &aggr.description);
            push_mtu_command(&mut commands, &aggr.device, aggr.mtu);
            push_addressing_commands(&mut commands, &aggr.device, &aggr.ipv4, &aggr.ipv6);
            push_up(&mut commands, &aggr.device);
        }

        for pppoe in self.pppoe_interfaces.iter().filter(|p| p.enabled) {
            commands.push(ifconfig(&[&pppoe.device, "create"]).allow_failure());
            if !pppoe.description.is_empty() {
                commands.push(ifconfig(&[
                    &pppoe.device,
                    "description",
                    &pppoe.description,
                ]));
            }
            let mut config_args: Vec<String> = vec![
                pppoe.device.clone(),
                "pppoedev".into(),
                pppoe.parent.clone(),
                "authproto".into(),
                pppoe.auth_proto.as_ifconfig_str().into(),
            ];
            if !pppoe.auth_name.is_empty() {
                config_args.push("authname".into());
                config_args.push(pppoe.auth_name.clone());
            }
            if let Some(key) = &pppoe.auth_key {
                if !key.is_empty() {
                    config_args.push("authkey".into());
                    config_args.push(key.clone());
                }
            }
            if let Some(proto) = pppoe.peer_proto {
                config_args.push("peerproto".into());
                config_args.push(proto.as_ifconfig_str().into());
            }
            if !pppoe.peer_name.is_empty() {
                config_args.push("peername".into());
                config_args.push(pppoe.peer_name.clone());
            }
            if let Some(key) = &pppoe.peer_key {
                if !key.is_empty() {
                    config_args.push("peerkey".into());
                    config_args.push(key.clone());
                }
            }
            for flag in &pppoe.peer_flags {
                config_args.push("peerflag".into());
                config_args.push(flag.as_ifconfig_str().into());
            }
            if let Some(service) = &pppoe.service {
                config_args.push("pppoesvc".into());
                config_args.push(service.clone());
            }
            if let Some(ac) = &pppoe.ac {
                config_args.push("pppoeac".into());
                config_args.push(ac.clone());
            }
            // Carries PPP credentials (authkey/peerkey): redact in logs.
            commands.push(CommandSpec::new("ifconfig").args(config_args).sensitive());
            push_mtu_command(&mut commands, &pppoe.device, pppoe.mtu);
            if pppoe.dial_on_demand {
                commands.push(ifconfig(&[&pppoe.device, "link1"]));
            }
            push_rdomain_command(&mut commands, &pppoe.device, pppoe.rdomain);
            push_up(&mut commands, &pppoe.device);
        }

        for tunnel in self.tunnels.iter().filter(|t| t.enabled) {
            commands.push(ifconfig(&[&tunnel.device, "create"]).allow_failure());
            match tunnel.remote {
                Some(remote) => match tunnel.remote_port {
                    Some(port) => {
                        let local_port = format!("{}:{}", tunnel.local, port);
                        commands.push(ifconfig(&[
                            &tunnel.device,
                            "tunnel",
                            &local_port,
                            &remote.to_string(),
                        ]));
                    }
                    None => {
                        commands.push(ifconfig(&[
                            &tunnel.device,
                            "tunnel",
                            &tunnel.local.to_string(),
                            &remote.to_string(),
                        ]));
                    }
                },
                None => {
                    commands.push(ifconfig(&[
                        &tunnel.device,
                        "tunneladdr",
                        &tunnel.local.to_string(),
                    ]));
                }
            }
            if let Some(keepalive) = &tunnel.keepalive {
                commands.push(ifconfig(&[
                    &tunnel.device,
                    "keepalive",
                    &keepalive.period.to_string(),
                    &keepalive.count.to_string(),
                ]));
            }
            if let Some(parent) = &tunnel.parent {
                commands.push(ifconfig(&[&tunnel.device, "parent", parent]));
            }
            if let Some(vnetid) = tunnel.vnetid {
                commands.push(ifconfig(&[&tunnel.device, "vnetid", &vnetid.to_string()]));
            }
            if let Some(ttl) = tunnel.ttl {
                commands.push(ifconfig(&[&tunnel.device, "tunnelttl", &ttl.to_string()]));
            }
            if tunnel.df {
                commands.push(ifconfig(&[&tunnel.device, "tunneldf"]));
            }
            push_tunneldomain_command(&mut commands, &tunnel.device, tunnel.tunneldomain);
            for endpoint in &tunnel.endpoints {
                commands.push(ifconfig(&[
                    &tunnel.device,
                    "endpoint",
                    &endpoint.dest_address.to_string(),
                    &endpoint.dest_mac,
                ]));
            }
            if let Some(rxprio) = tunnel.rxprio {
                commands.push(ifconfig(&[
                    &tunnel.device,
                    "rxprio",
                    &rxprio.as_ifconfig_str(),
                ]));
            }
            if let Some(txprio) = tunnel.txprio {
                commands.push(ifconfig(&[
                    &tunnel.device,
                    "txprio",
                    &txprio.as_ifconfig_str(),
                ]));
            }
            if tunnel.vnetflowid {
                commands.push(ifconfig(&[&tunnel.device, "vnetflowid"]));
            }
            push_rdomain_command(&mut commands, &tunnel.device, tunnel.rdomain);
            push_description_command(&mut commands, &tunnel.device, &tunnel.description);
            push_mtu_command(&mut commands, &tunnel.device, tunnel.mtu);
            push_addressing_commands(&mut commands, &tunnel.device, &tunnel.ipv4, &tunnel.ipv6);
            push_up(&mut commands, &tunnel.device);
            for (inet6, network, local) in tunnel_route_specs(tunnel) {
                let mut cmd = CommandSpec::new("route").args(["-qn", "add"]);
                if inet6 {
                    cmd = cmd.arg("-inet6");
                } else {
                    cmd = cmd.arg("-net");
                }
                commands.push(cmd.arg(network).args(["-iface", &local]).allow_failure());
            }
        }

        for mpls in self.mpls_interfaces.iter().filter(|m| m.enabled) {
            commands.push(ifconfig(&[&mpls.device, "create"]).allow_failure());
            push_description_command(&mut commands, &mpls.device, &mpls.description);
            if let Some(label) = mpls.mplslabel {
                commands.push(ifconfig(&[&mpls.device, "mplslabel", &label.to_string()]));
            }
            if let Some(neighbor) = &mpls.pweneighbor {
                commands.push(ifconfig(&[
                    &mpls.device,
                    "pweneighbor",
                    &neighbor.label.to_string(),
                    &neighbor.neighbor.to_string(),
                ]));
            }
            if mpls.pwecw {
                commands.push(ifconfig(&[&mpls.device, "pwecw"]));
            }
            if mpls.pwefat {
                commands.push(ifconfig(&[&mpls.device, "pwefat"]));
            }
            push_tunneldomain_command(&mut commands, &mpls.device, mpls.tunneldomain);
            push_rdomain_command(&mut commands, &mpls.device, mpls.rdomain);
            push_mtu_command(&mut commands, &mpls.device, mpls.mtu);
            push_addressing_commands(&mut commands, &mpls.device, &mpls.ipv4, &mpls.ipv6);
            push_up(&mut commands, &mpls.device);
        }

        for alias in self.ip_aliases.iter().filter(|a| a.enabled) {
            if !device_enabled(self, &alias.interface) {
                continue;
            }
            match alias.address {
                IpAddr::V4(addr) => commands.push(ifconfig(&[
                    &alias.interface,
                    "inet",
                    "alias",
                    &format!("{addr}/32"),
                ])),
                IpAddr::V6(addr) => commands.push(ifconfig(&[
                    &alias.interface,
                    "inet6",
                    "alias",
                    &format!("{addr}/128"),
                ])),
            }
        }

        tracing::debug!(
            event = "net.runtime_commands",
            rdomains = self.rdomains.iter().filter(|r| r.enabled).count(),
            interfaces = self.interfaces.iter().filter(|i| i.enabled).count(),
            vlans = self.vlans.iter().filter(|v| v.enabled).count(),
            bridges = self.bridges.iter().filter(|b| b.enabled).count(),
            trunks = self.trunks.iter().filter(|t| t.enabled).count(),
            aggr = self.aggr.iter().filter(|a| a.enabled).count(),
            pppoe_interfaces = self.pppoe_interfaces.iter().filter(|p| p.enabled).count(),
            tunnels = self.tunnels.iter().filter(|t| t.enabled).count(),
            mpls_interfaces = self.mpls_interfaces.iter().filter(|m| m.enabled).count(),
            ip_aliases = self.ip_aliases.iter().filter(|a| a.enabled).count(),
            commands = commands.len(),
            "generated network runtime commands"
        );
        commands
    }

    /// Runtime `route(8)` commands for enabled default gateways followed by
    /// enabled static routes whose gateway exists and is enabled. Routes with
    /// an explicit or derived routing table use `route -qn -T N ...`.
    pub fn route_commands(&self) -> Vec<CommandSpec> {
        let mut commands = Vec::new();

        let default_gateways = self
            .gateways
            .iter()
            .filter(|g| g.enabled && g.default_gateway)
            .count();
        for gw in self
            .gateways
            .iter()
            .filter(|g| g.enabled && g.default_gateway)
        {
            let mut command = CommandSpec::new("route").arg("-qn");
            if let Some(table) = self.effective_gateway_rtable(gw) {
                command = command.arg("-T").arg(table.to_string());
            }
            commands.push(
                command
                    .arg("add")
                    .arg(gw.family.route_flag())
                    .arg("default")
                    .arg(gw.address.to_string())
                    .allow_failure(),
            );
        }

        let enabled_static_routes = self.static_routes.iter().filter(|r| r.enabled).count();
        for route in self.static_routes.iter().filter(|r| r.enabled) {
            let Some(gw) = self
                .gateways
                .iter()
                .find(|g| g.enabled && g.name == route.gateway)
            else {
                continue;
            };
            let family = match route.network {
                ipnet::IpNet::V4(_) => NetFamily::Inet,
                ipnet::IpNet::V6(_) => NetFamily::Inet6,
            };
            let mut command = CommandSpec::new("route").arg("-qn");
            if let Some(table) = self.effective_static_route_rtable(route, gw) {
                command = command.arg("-T").arg(table.to_string());
            }
            commands.push(
                command
                    .arg("add")
                    .arg(family.route_flag())
                    .arg(route.network.to_string())
                    .arg(gw.address.to_string())
                    .allow_failure(),
            );
        }

        tracing::debug!(
            event = "net.route_commands",
            default_gateways = default_gateways,
            enabled_static_routes = enabled_static_routes,
            commands = commands.len(),
            "generated network route commands"
        );
        commands
    }

    /// Validate, then render hostname files and reload commands.
    ///
    /// Validation failures are logged by [`crate::validate::validate_network`].
    /// A successful render logs a debug summary with artifact and reload
    /// counts.
    pub fn render(&self) -> Result<RenderOutput, Error> {
        self.validate().into_result()?;
        let mut reloads = self.runtime_commands();
        reloads.extend(self.route_commands());
        let output = RenderOutput {
            artifacts: self.hostname_artifacts(),
            validators: Vec::new(),
            reloads,
            warnings: Vec::new(),
        };
        output.validate()?;
        tracing::debug!(
            event = "net.rendered",
            artifacts = output.artifacts.len(),
            reloads = output.reloads.len(),
            warnings = output.warnings.len(),
            "rendered network configuration"
        );
        Ok(output)
    }
}
