//! Built-in OPNrs feature plugins.
//!
//! Each plugin wraps a typed configuration section and turns it into OpenBSD
//! base-daemon configuration, validation commands and reload commands. The
//! pf(4) ruleset itself is assembled by the registry so that the firewall,
//! NAT and third-party plugin anchors always form one consistent ruleset.

use crate::{ManPageRef, Plugin, PluginInfo, PluginRegistry, ServiceSpec};
use opnrs_config::Config;
use opnrs_core::artifact::{Artifact, RenderOutput};
use opnrs_core::error::Result;
use opnrs_core::exec::CommandSpec;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Register all built-in plugins in a stable order.
///
/// Registration is logged at `debug` with the total plugin count.
pub fn register_all(registry: &mut PluginRegistry) -> Result<()> {
    use std::sync::Arc;
    registry.register(Arc::new(NetworkPlugin))?;
    registry.register(Arc::new(FirewallPlugin))?;
    registry.register(Arc::new(NatPlugin))?;
    registry.register(Arc::new(DhcpPlugin))?;
    registry.register(Arc::new(DnsPlugin))?;
    registry.register(Arc::new(RadPlugin))?;
    registry.register(Arc::new(NtpPlugin))?;
    registry.register(Arc::new(WireGuardPlugin))?;
    registry.register(Arc::new(RoutingPlugin))?;
    crate::extra::register_all(registry)?;
    crate::net_extra::register_all(registry)?;
    crate::native::register_all(registry)?;
    crate::parity::register_all(registry)?;
    crate::gateway_extra::register_all(registry)?;
    crate::legacy::register_all(registry)?;
    crate::webfilter::register_all(registry)?;
    tracing::debug!(count = registry.len(), "registered built-in plugins");
    Ok(())
}

// ---------------------------------------------------------------- network

#[derive(Debug, Clone, Copy, Default)]
pub struct NetworkPlugin;

impl Plugin for NetworkPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "network",
            "Network",
            VERSION,
            "Interfaces, VLAN/svlan, bridges, trunks/aggr LACP, MPLS, tunnels, PPPoE, routing domains, gateways and static routes",
        )
        .menu(
            "Interfaces",
            "Assignments",
            "/interfaces/assignments",
            "network",
            10,
        )
        .menu("Interfaces", "VLANs", "/interfaces/vlans", "network", 20)
        .menu(
            "Interfaces",
            "Bridges",
            "/interfaces/bridges",
            "network",
            30,
        )
        .menu("Interfaces", "Trunks", "/interfaces/trunks", "network", 40)
        .menu(
            "Interfaces",
            "Link Aggregation (LACP)",
            "/interfaces/aggr",
            "network",
            41,
        )
        .menu(
            "Interfaces",
            "Virtual IPs",
            "/interfaces/virtual_ips",
            "network",
            42,
        )
        .menu("Interfaces", "PPPoE", "/interfaces/pppoe", "network", 44)
        .menu("Interfaces", "MPLS", "/interfaces/mpls", "route", 45)
        .menu(
            "Interfaces",
            "Tunnels",
            "/interfaces/tunnels",
            "network",
            46,
        )
        .menu(
            "Interfaces",
            "Routing Domains",
            "/interfaces/rdomains",
            "route",
            47,
        )
        .menu(
            "Interfaces",
            "Gateways",
            "/interfaces/gateways",
            "route",
            50,
        )
        .menu(
            "Interfaces",
            "Static Routes",
            "/interfaces/routes",
            "route",
            60,
        )
        .menu(
            "Interfaces",
            "Settings",
            "/interfaces/settings",
            "settings",
            90,
        )
        .manpage(ManPageRef::internal("ifconfig", 8))
        .manpage(ManPageRef::internal("hostname.if", 5))
        .manpage(ManPageRef::internal("vlan", 4))
        .manpage(ManPageRef::internal("bridge", 4))
        .manpage(ManPageRef::internal("trunk", 4))
        .manpage(ManPageRef::internal("aggr", 4))
        .manpage(ManPageRef::internal("pppoe", 4))
        .manpage(ManPageRef::internal("gif", 4))
        .manpage(ManPageRef::internal("gre", 4))
        .manpage(ManPageRef::internal("vxlan", 4))
        .manpage(ManPageRef::internal("mpe", 4))
        .manpage(ManPageRef::internal("mpw", 4))
        .manpage(ManPageRef::internal("mpip", 4))
        .manpage(ManPageRef::internal("route", 8))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        config.network.render()
    }
}

// ---------------------------------------------------------------- firewall

#[derive(Debug, Clone, Copy, Default)]
pub struct FirewallPlugin;

impl Plugin for FirewallPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "firewall",
            "Firewall",
            VERSION,
            "pf(4) packet filter: rules, aliases, schedules and pf.conf settings",
        )
        .depends_on("network")
        .menu("Firewall", "Rules", "/firewall/rules", "shield", 10)
        .menu("Firewall", "Aliases", "/firewall/aliases", "tag", 20)
        .menu("Firewall", "Schedules", "/firewall/schedules", "clock", 30)
        .menu(
            "Firewall",
            "DDoS Protection",
            "/firewall/ddos",
            "shield",
            38,
        )
        .menu("Firewall", "Settings", "/firewall/settings", "settings", 90)
        .manpage(ManPageRef::internal("pf", 4))
        .manpage(ManPageRef::internal("pf.conf", 5))
        .manpage(ManPageRef::internal("pfctl", 8))
    }

    fn validate(&self, config: &Config) -> opnrs_core::validation::ValidationReport {
        let mut report = opnrs_core::validation::ValidationReport::new();
        for shadowed in opnrs_pf::find_shadowed_rules(&config.firewall) {
            report.warning(
                "firewall.rules",
                "shadowed_rule",
                format!(
                    "rule `{}` is shadowed by earlier rule `{}`",
                    shadowed.rule_id, shadowed.shadowed_by
                ),
            );
        }
        report
    }
    // pf(4) files, validators and reloads are assembled by `PluginRegistry::render_all`
    // so filter, NAT and plugin anchors are rendered as one consistent ruleset.
}

// ---------------------------------------------------------------- nat

#[derive(Debug, Clone, Copy, Default)]
pub struct NatPlugin;

impl Plugin for NatPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "nat",
            "NAT",
            VERSION,
            "Destination NAT (port forwarding) and source NAT (outbound)",
        )
        .depends_on("firewall")
        .menu(
            "Firewall",
            "Port Forward",
            "/firewall/nat/port_forward",
            "arrow-right",
            40,
        )
        .menu(
            "Firewall",
            "Outbound NAT",
            "/firewall/nat/outbound",
            "arrow-left",
            45,
        )
        .menu(
            "Firewall",
            "NAT Settings",
            "/firewall/nat/settings",
            "settings",
            47,
        )
        .manpage(ManPageRef::internal("pf.conf", 5))
        .manpage(ManPageRef::internal("pfctl", 8))
    }
}

// ---------------------------------------------------------------- dhcp

#[derive(Debug, Clone, Copy, Default)]
pub struct DhcpPlugin;

impl Plugin for DhcpPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "dhcp",
            "DHCPv4 Server",
            VERSION,
            "OpenBSD dhcpd(8) DHCPv4 server with pools and static reservations",
        )
        .depends_on("network")
        .menu("Services", "DHCPv4 Server", "/services/dhcp", "server", 10)
        .manpage(ManPageRef::internal("dhcpd", 8))
        .manpage(ManPageRef::internal("dhcpd.conf", 5))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.dhcp.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.artifacts.push(Artifact::text(
            "etc/opnrs/dhcpd.conf",
            opnrs_services::render_dhcpd_conf(&config.dhcp),
            0o644,
            "OpenBSD dhcpd(8) configuration",
        ));
        out.validators.push(CommandSpec::new("dhcpd").args([
            "-n",
            "-c",
            "@ROOT@/etc/opnrs/dhcpd.conf",
        ]));
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "dhcpd"]));
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.dhcp.enabled {
            vec![ServiceSpec::new("dhcpd", &["-c", "/etc/opnrs/dhcpd.conf"])]
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------- dns

#[derive(Debug, Clone, Copy, Default)]
pub struct DnsPlugin;

impl Plugin for DnsPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "dns",
            "Unbound DNS",
            VERSION,
            "OpenBSD base unbound(8) recursive resolver with DNSSEC and local overrides",
        )
        .menu("Services", "Unbound DNS", "/services/dns", "globe", 20)
        .manpage(ManPageRef::internal("unbound", 8))
        .manpage(ManPageRef::internal("unbound.conf", 5))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.dns.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.artifacts.push(Artifact::text(
            "etc/opnrs/unbound.conf",
            opnrs_services::render_unbound_conf(&config.dns),
            0o644,
            "OpenBSD unbound(8) configuration",
        ));
        if opnrs_services::dns::unbound_blocklist_needed(&config.dns) {
            out.artifacts.push(Artifact::text(
                "etc/opnrs/unbound-blocklist.conf",
                opnrs_services::dns::render_unbound_blocklist(&config.dns),
                0o644,
                "OpenBSD unbound blocklist zones",
            ));
        }
        if config.dns.register_dhcp_leases {
            out.artifacts.push(Artifact::text(
                "etc/opnrs/unbound-leases.conf",
                "# Managed by opnrs - populated from dhcpd.leases by opnrsd\n",
                0o644,
                "OpenBSD unbound DHCP lease records",
            ));
        }
        if config.dns.dnssec {
            // OpenBSD's unbound validates through the validator module and a trust
            // anchor file; rc.d/unbound auto-anchors it at boot. Bootstrap the file
            // before the config test so a first-time apply succeeds.
            out.validators.push(
                CommandSpec::new("unbound-anchor")
                    .args(["-a", "@ROOT@/var/unbound/db/root.key"])
                    .allow_failure(),
            );
        }
        out.validators
            .push(CommandSpec::new("unbound-checkconf").arg("@ROOT@/etc/opnrs/unbound.conf"));
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "unbound"]));
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.dns.enabled {
            vec![ServiceSpec::new(
                "unbound",
                &["-c", "/etc/opnrs/unbound.conf"],
            )]
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------- rad

#[derive(Debug, Clone, Copy, Default)]
pub struct RadPlugin;

impl Plugin for RadPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "rad",
            "Router Advertisements",
            VERSION,
            "OpenBSD rad(8) IPv6 router advertisements (SLAAC, RDNSS, DNSSL)",
        )
        .depends_on("network")
        .menu(
            "Services",
            "Router Advertisements",
            "/services/rad",
            "radio",
            30,
        )
        .manpage(ManPageRef::internal("rad", 8))
        .manpage(ManPageRef::internal("rad.conf", 5))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.rad.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.artifacts.push(Artifact::text(
            "etc/opnrs/rad.conf",
            opnrs_services::render_rad_conf(&config.rad),
            0o644,
            "OpenBSD rad(8) configuration",
        ));
        out.validators.push(CommandSpec::new("rad").args([
            "-n",
            "-f",
            "@ROOT@/etc/opnrs/rad.conf",
        ]));
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "rad"]));
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.rad.enabled {
            vec![ServiceSpec::new("rad", &["-f", "/etc/opnrs/rad.conf"])]
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------- ntp

#[derive(Debug, Clone, Copy, Default)]
pub struct NtpPlugin;

impl Plugin for NtpPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "ntp",
            "NTP",
            VERSION,
            "OpenBSD ntpd(8) time synchronisation with HTTPS constraints",
        )
        .menu("Services", "NTP", "/services/ntp", "clock", 40)
        .manpage(ManPageRef::internal("ntpd", 8))
        .manpage(ManPageRef::internal("ntpd.conf", 5))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.ntp.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.artifacts.push(Artifact::text(
            "etc/opnrs/ntpd.conf",
            opnrs_services::render_ntpd_conf(&config.ntp),
            0o644,
            "OpenBSD ntpd(8) configuration",
        ));
        out.validators.push(CommandSpec::new("ntpd").args([
            "-n",
            "-f",
            "@ROOT@/etc/opnrs/ntpd.conf",
        ]));
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "ntpd"]));
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.ntp.enabled {
            vec![ServiceSpec::new("ntpd", &["-f", "/etc/opnrs/ntpd.conf"])]
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------- wireguard

#[derive(Debug, Clone, Copy, Default)]
pub struct WireGuardPlugin;

impl Plugin for WireGuardPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "wireguard",
            "WireGuard",
            VERSION,
            "OpenBSD wg(4) WireGuard tunnels via ifconfig(8)",
        )
        .depends_on("network")
        .menu("VPN", "WireGuard", "/vpn/wireguard", "lock", 10)
        .manpage(ManPageRef::internal("wg", 4))
        .manpage(ManPageRef::internal("ifconfig", 8))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.wireguard.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        // Keys never touch disk in world readable files: tunnel configuration is
        // applied through sensitive CommandSpecs (arguments redacted in logs).
        out.reloads = opnrs_services::render_wireguard_commands(&config.wireguard);
        Ok(out)
    }
}

// ---------------------------------------------------------------- routing

#[derive(Debug, Clone, Copy, Default)]
pub struct RoutingPlugin;

fn service_from_flags(name: &str, flags: &[String]) -> ServiceSpec {
    ServiceSpec {
        name: name.to_string(),
        flags: flags.to_vec(),
        vars: Vec::new(),
    }
}

impl Plugin for RoutingPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "routing",
            "Dynamic Routing",
            VERSION,
            "OpenBSD routing daemons: bgpd, ospfd/ospf6d, ripd/route6d, dvmrpd, ldpd, mrouted and eigrpd",
        )
        .depends_on("network")
        .menu("Routing", "BGP", "/routing/bgp", "route", 10)
        .menu("Routing", "OSPF", "/routing/ospf", "route", 20)
        .menu("Routing", "RIP", "/routing/rip", "route", 30)
        .menu("Routing", "EIGRP", "/routing/eigrp", "route", 40)
        .menu("Routing", "LDP", "/routing/ldp", "route", 50)
        .menu("Routing", "DVMRP", "/routing/dvmrp", "route", 60)
        .menu("Routing", "Mrouted", "/routing/mrouted", "route", 70)
        .manpage(ManPageRef::internal("bgpd", 8))
        .manpage(ManPageRef::internal("bgpd.conf", 5))
        .manpage(ManPageRef::internal("ospfd", 8))
        .manpage(ManPageRef::internal("ospfd.conf", 5))
        .manpage(ManPageRef::internal("ospf6d", 8))
        .manpage(ManPageRef::internal("ripd", 8))
        .manpage(ManPageRef::internal("ripd.conf", 5))
        .manpage(ManPageRef::internal("route6d", 8))
        .manpage(ManPageRef::internal("eigrpd", 8))
        .manpage(ManPageRef::internal("eigrpd.conf", 5))
        .manpage(ManPageRef::internal("ldpd", 8))
        .manpage(ManPageRef::internal("ldpd.conf", 5))
        .manpage(ManPageRef::internal("dvmrpd", 8))
        .manpage(ManPageRef::internal("dvmrpd.conf", 5))
        .manpage(ManPageRef::internal("mrouted", 8))
        .manpage(ManPageRef::internal("mrouted.conf", 5))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        let mut out = RenderOutput::new();
        if config.bgp.enabled {
            out.artifacts.push(Artifact::text(
                "etc/opnrs/bgpd.conf",
                opnrs_services::render_bgpd_conf(&config.bgp),
                0o600,
                "OpenBSD bgpd(8) configuration",
            ));
            out.validators.push(CommandSpec::new("bgpd").args([
                "-n",
                "-f",
                "@ROOT@/etc/opnrs/bgpd.conf",
            ]));
            out.reloads
                .push(CommandSpec::new("rcctl").args(["restart", "bgpd"]));
        }
        if config.ospf.enabled {
            if config.ospf.has_ipv4() {
                out.artifacts.push(Artifact::text(
                    "etc/opnrs/ospfd.conf",
                    opnrs_services::render_ospfd_conf(&config.ospf),
                    0o600,
                    "OpenBSD ospfd(8) OSPFv2 configuration",
                ));
                out.validators.push(CommandSpec::new("ospfd").args([
                    "-n",
                    "-f",
                    "@ROOT@/etc/opnrs/ospfd.conf",
                ]));
                out.reloads
                    .push(CommandSpec::new("rcctl").args(["restart", "ospfd"]));
            }
            if config.ospf.has_ipv6() {
                out.artifacts.push(Artifact::text(
                    "etc/opnrs/ospf6d.conf",
                    opnrs_services::render_ospf6d_conf(&config.ospf),
                    0o600,
                    "OpenBSD ospf6d(8) OSPFv3 configuration",
                ));
                out.validators.push(CommandSpec::new("ospf6d").args([
                    "-n",
                    "-f",
                    "@ROOT@/etc/opnrs/ospf6d.conf",
                ]));
                out.reloads
                    .push(CommandSpec::new("rcctl").args(["restart", "ospf6d"]));
            }
        }
        if config.rip.enabled {
            if config.rip.has_ipv4() {
                out.artifacts.push(Artifact::text(
                    "etc/opnrs/ripd.conf",
                    opnrs_services::rip::render_ripd_conf(&config.rip),
                    0o600,
                    "OpenBSD ripd(8) RIPv2 configuration",
                ));
                out.validators.push(CommandSpec::new("ripd").args([
                    "-n",
                    "-f",
                    "@ROOT@/etc/opnrs/ripd.conf",
                ]));
                out.reloads
                    .push(CommandSpec::new("rcctl").args(["restart", "ripd"]));
            }
            if config.rip.has_ipv6() {
                // route6d is configured by command-line flags only.
                out.reloads
                    .push(CommandSpec::new("rcctl").args(["restart", "route6d"]));
            }
        }
        if config.dvmrp.enabled {
            out.artifacts.push(Artifact::text(
                "etc/opnrs/dvmrpd.conf",
                opnrs_services::dvmrp::render_dvmrpd_conf(&config.dvmrp),
                0o600,
                "OpenBSD dvmrpd(8) configuration",
            ));
            // dvmrpd -n refuses to parse unless multicast forwarding is enabled;
            // set it at runtime before the config test (also persisted via
            // /etc/sysctl.conf by the apply layer when dvmrp/mrouted is enabled).
            out.validators
                .push(CommandSpec::new("sysctl").arg("net.inet.ip.mforwarding=1"));
            out.validators.push(CommandSpec::new("dvmrpd").args([
                "-n",
                "-f",
                "@ROOT@/etc/opnrs/dvmrpd.conf",
            ]));
            out.reloads
                .push(CommandSpec::new("rcctl").args(["restart", "dvmrpd"]));
        }
        if config.ldp.enabled {
            out.artifacts.push(Artifact::text(
                "etc/opnrs/ldpd.conf",
                opnrs_services::ldp::render_ldpd_conf(&config.ldp),
                0o600,
                "OpenBSD ldpd(8) configuration",
            ));
            out.validators.push(CommandSpec::new("ldpd").args([
                "-n",
                "-f",
                "@ROOT@/etc/opnrs/ldpd.conf",
            ]));
            out.reloads
                .push(CommandSpec::new("rcctl").args(["restart", "ldpd"]));
        }
        if config.mrouted.enabled {
            out.artifacts.push(Artifact::text(
                "etc/opnrs/mrouted.conf",
                opnrs_services::mrouted::render_mrouted_conf(&config.mrouted),
                0o600,
                "OpenBSD mrouted(8) configuration",
            ));
            out.validators
                .push(CommandSpec::new("sysctl").arg("net.inet.ip.mforwarding=1"));
            // mrouted has no configtest mode; live tests validate startup.
            out.reloads
                .push(CommandSpec::new("rcctl").args(["restart", "mrouted"]));
        }
        if config.eigrp.enabled {
            out.artifacts.push(Artifact::text(
                "etc/opnrs/eigrpd.conf",
                opnrs_services::eigrp::render_eigrpd_conf(&config.eigrp),
                0o600,
                "OpenBSD eigrpd(8) configuration",
            ));
            out.validators.push(CommandSpec::new("eigrpd").args([
                "-n",
                "-f",
                "@ROOT@/etc/opnrs/eigrpd.conf",
            ]));
            out.reloads
                .push(CommandSpec::new("rcctl").args(["restart", "eigrpd"]));
        }
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        let mut services = Vec::new();
        if config.bgp.enabled {
            services.push(ServiceSpec::new("bgpd", &["-f", "/etc/opnrs/bgpd.conf"]));
        }
        if config.ospf.enabled {
            if config.ospf.has_ipv4() {
                services.push(ServiceSpec::new("ospfd", &["-f", "/etc/opnrs/ospfd.conf"]));
            }
            if config.ospf.has_ipv6() {
                services.push(ServiceSpec::new(
                    "ospf6d",
                    &["-f", "/etc/opnrs/ospf6d.conf"],
                ));
            }
        }
        if config.rip.enabled {
            if config.rip.has_ipv4() {
                services.push(ServiceSpec::new("ripd", &["-f", "/etc/opnrs/ripd.conf"]));
            }
            if config.rip.has_ipv6() {
                let flags = opnrs_services::rip::render_route6d_flags(&config.rip);
                services.push(service_from_flags("route6d", &flags));
            }
        }
        if config.dvmrp.enabled {
            services.push(ServiceSpec::new(
                "dvmrpd",
                &["-f", "/etc/opnrs/dvmrpd.conf"],
            ));
        }
        if config.ldp.enabled {
            services.push(ServiceSpec::new("ldpd", &["-f", "/etc/opnrs/ldpd.conf"]));
        }
        if config.mrouted.enabled {
            services.push(ServiceSpec::new(
                "mrouted",
                &["-c", "/etc/opnrs/mrouted.conf"],
            ));
        }
        if config.eigrp.enabled {
            services.push(ServiceSpec::new(
                "eigrpd",
                &["-f", "/etc/opnrs/eigrpd.conf"],
            ));
        }
        services
    }
}
