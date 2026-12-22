//! Additional native OpenBSD daemon plugins: IPsec, Relayd, NPPPD, NSD,
//! inetd and ifstated.

use crate::{ManPageRef, Plugin, PluginInfo, PluginRegistry, ServiceSpec};
use opnrs_config::Config;
use opnrs_core::artifact::{Artifact, RenderOutput};
use opnrs_core::error::Result;
use opnrs_core::exec::CommandSpec;

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn register_all(registry: &mut PluginRegistry) -> Result<()> {
    use std::sync::Arc;
    registry.register(Arc::new(IpsecPlugin))?;
    registry.register(Arc::new(RelaydPlugin))?;
    registry.register(Arc::new(NpppdPlugin))?;
    registry.register(Arc::new(NsdPlugin))?;
    registry.register(Arc::new(InetdPlugin))?;
    registry.register(Arc::new(IfstatedPlugin))?;
    Ok(())
}

// ---------------------------------------------------------------- ipsec

#[derive(Debug, Clone, Copy, Default)]
pub struct IpsecPlugin;

impl Plugin for IpsecPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "ipsec",
            "IPsec",
            VERSION,
            "OpenBSD IPsec: iked (IKEv2), isakmpd (IKEv1) and sasyncd failover",
        )
        .depends_on("network")
        .menu("VPN", "IPsec", "/vpn/ipsec", "lock", 20)
        .manpage(ManPageRef::internal("iked", 8))
        .manpage(ManPageRef::internal("iked.conf", 5))
        .manpage(ManPageRef::internal("isakmpd", 8))
        .manpage(ManPageRef::internal("isakmpd.conf", 5))
        .manpage(ManPageRef::internal("sasyncd", 8))
        .manpage(ManPageRef::internal("sasyncd.conf", 5))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        let ipsec = &config.ipsec;
        if !ipsec.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        if ipsec.has_ikev2() {
            out.artifacts.push(Artifact::private(
                "etc/opnrs/iked.conf",
                opnrs_services::ipsec::render_iked_conf(ipsec),
                "OpenBSD iked(8) IKEv2 configuration (contains PSKs)",
            ));
            out.validators.push(CommandSpec::new("iked").args([
                "-n",
                "-f",
                "@ROOT@/etc/opnrs/iked.conf",
            ]));
            out.reloads
                .push(CommandSpec::new("rcctl").args(["restart", "iked"]));
        }
        if ipsec.has_ikev1() {
            // OpenBSD isakmpd unveils only /etc/isakmpd, so a config passed
            // from /etc/opnrs is silently ignored. Keep the private config
            // and the empty KeyNote policy inside its unveil root.
            out.artifacts.push(Artifact::private(
                "etc/isakmpd/isakmpd.conf",
                opnrs_services::ipsec::render_isakmpd_conf(ipsec),
                "OpenBSD isakmpd(8) IKEv1 configuration (contains PSKs)",
            ));
            // isakmpd opens the KeyNote policy file on startup even when the
            // rendered configuration sets Use-Keynote=no. A fresh OpenBSD
            // install has no policy file, so install an empty one.
            out.artifacts.push(Artifact::text(
                "etc/isakmpd/isakmpd.policy",
                "",
                0o600,
                "empty isakmpd KeyNote policy for Use-Keynote=no",
            ));
            out.reloads
                .push(CommandSpec::new("rcctl").args(["restart", "isakmpd"]));
        }
        if ipsec.sasyncd_enabled {
            out.artifacts.push(Artifact::private(
                "etc/opnrs/sasyncd.conf",
                opnrs_services::ipsec::render_sasyncd_conf(ipsec),
                "OpenBSD sasyncd(8) failover configuration (contains shared key)",
            ));
            out.validators.push(CommandSpec::new("sasyncd").args([
                "-n",
                "-c",
                "@ROOT@/etc/opnrs/sasyncd.conf",
            ]));
            out.reloads
                .push(CommandSpec::new("rcctl").args(["restart", "sasyncd"]));
        }
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        let ipsec = &config.ipsec;
        if !ipsec.enabled {
            return Vec::new();
        }
        let mut services = Vec::new();
        if ipsec.has_ikev2() {
            services.push(ServiceSpec::new("iked", &["-f", "/etc/opnrs/iked.conf"]));
        }
        if ipsec.has_ikev1() {
            services.push(ServiceSpec::new(
                "isakmpd",
                &["-c", "/etc/isakmpd/isakmpd.conf"],
            ));
        }
        if ipsec.sasyncd_enabled {
            services.push(ServiceSpec::new(
                "sasyncd",
                &["-c", "/etc/opnrs/sasyncd.conf"],
            ));
        }
        services
    }
}

// ---------------------------------------------------------------- relayd

#[derive(Debug, Clone, Copy, Default)]
pub struct RelaydPlugin;

impl Plugin for RelaydPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "relayd",
            "Relayd",
            VERSION,
            "OpenBSD relayd(8) layer 4/7 TCP and HTTP load balancer/relay",
        )
        .depends_on("network")
        .menu("Services", "Relayd", "/services/relayd", "globe", 50)
        .manpage(ManPageRef::internal("relayd", 8))
        .manpage(ManPageRef::internal("relayd.conf", 5))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.relayd.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.artifacts.push(Artifact::text(
            "etc/opnrs/relayd.conf",
            opnrs_services::relayd::render_relayd_conf(&config.relayd),
            0o644,
            "OpenBSD relayd(8) configuration",
        ));
        out.validators.push(CommandSpec::new("relayd").args([
            "-n",
            "-f",
            "@ROOT@/etc/opnrs/relayd.conf",
        ]));
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "relayd"]));
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.relayd.enabled {
            vec![ServiceSpec::new(
                "relayd",
                &["-f", "/etc/opnrs/relayd.conf"],
            )]
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------- npppd

#[derive(Debug, Clone, Copy, Default)]
pub struct NpppdPlugin;

impl Plugin for NpppdPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "npppd",
            "NPPPD",
            VERSION,
            "OpenBSD npppd(8) L2TP/PPTP VPN access concentrator",
        )
        .depends_on("network")
        .menu("VPN", "PPTP/L2TP (NPPPD)", "/vpn/npppd", "lock", 30)
        .manpage(ManPageRef::internal("npppd", 8))
        .manpage(ManPageRef::internal("npppd.conf", 5))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        let npppd = &config.npppd;
        if !npppd.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.artifacts.push(Artifact::private(
            "etc/npppd/opnrs.conf",
            opnrs_services::npppd::render_npppd_conf(npppd),
            "OpenBSD npppd(8) configuration",
        ));
        out.artifacts.push(Artifact::private(
            "etc/npppd/opnrs-users",
            opnrs_services::npppd::render_npppd_users(npppd),
            "OpenBSD npppd(8) local users file (contains passwords)",
        ));
        out.validators.push(CommandSpec::new("npppd").args([
            "-n",
            "-f",
            "@ROOT@/etc/npppd/opnrs.conf",
        ]));
        out.reloads
            .push(CommandSpec::new("sysctl").arg("net.pipex.enable=1"));
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "npppd"]));
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.npppd.enabled {
            vec![ServiceSpec::new("npppd", &["-f", "/etc/npppd/opnrs.conf"])]
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------- nsd

#[derive(Debug, Clone, Copy, Default)]
pub struct NsdPlugin;

impl Plugin for NsdPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "nsd",
            "NSD Authoritative DNS",
            VERSION,
            "OpenBSD nsd(8) authoritative DNS server with zone files",
        )
        .menu(
            "Services",
            "NSD Authoritative DNS",
            "/services/nsd",
            "globe",
            25,
        )
        .manpage(ManPageRef::internal("nsd", 8))
        .manpage(ManPageRef::internal("nsd.conf", 5))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        let nsd = &config.nsd;
        if !nsd.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.artifacts.push(
            Artifact::text(
                "var/nsd/opnrs/nsd.conf",
                opnrs_services::nsd::render_nsd_conf(nsd),
                0o644,
                "OpenBSD nsd(8) configuration",
            )
            .with_dir_mode(0o755),
        );
        out.validators
            .push(CommandSpec::new("nsd-checkconf").arg("@ROOT@/var/nsd/opnrs/nsd.conf"));
        for zone in &nsd.zones {
            let path = format!("var/nsd/opnrs/zones/{}.zone", zone.name);
            out.artifacts.push(
                Artifact::text(
                    path.clone(),
                    opnrs_services::nsd::render_nsd_zone(zone),
                    0o644,
                    format!("NSD zone file for {}", zone.name),
                )
                .with_dir_mode(0o755),
            );
            out.validators.push(
                CommandSpec::new("nsd-checkzone")
                    .args([zone.name.clone(), format!("@ROOT@/{path}")]),
            );
        }
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "nsd"]));
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.nsd.enabled {
            vec![ServiceSpec::new("nsd", &["-c", "/var/nsd/opnrs/nsd.conf"])]
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------- inetd

#[derive(Debug, Clone, Copy, Default)]
pub struct InetdPlugin;

impl Plugin for InetdPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "inetd",
            "Inetd",
            VERSION,
            "OpenBSD inetd(8) internet super-server",
        )
        .menu("Services", "Inetd", "/services/inetd", "services", 60)
        .manpage(ManPageRef::internal("inetd", 8))
        .manpage(ManPageRef::internal("inetd.conf", 5))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.inetd.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        let mut content = opnrs_services::inetd::render_inetd_conf(&config.inetd);
        if config.ftpd.enabled && !config.ftpd.standalone {
            content.push_str(&opnrs_services::ftpd::render_inetd_entry(&config.ftpd));
        }
        out.artifacts.push(Artifact::text(
            "etc/opnrs/inetd.conf",
            content,
            0o644,
            "OpenBSD inetd(8) configuration",
        ));
        // inetd has no configtest mode; startup is validated in live tests.
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "inetd"]));
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.inetd.enabled {
            vec![ServiceSpec::new("inetd", &["/etc/opnrs/inetd.conf"])]
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------- ifstated

#[derive(Debug, Clone, Copy, Default)]
pub struct IfstatedPlugin;

impl Plugin for IfstatedPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "ifstated",
            "Ifstated",
            VERSION,
            "OpenBSD ifstated(8) interface state machine and failover actions",
        )
        .depends_on("network")
        .menu("Services", "Ifstated", "/services/ifstated", "activity", 70)
        .manpage(ManPageRef::internal("ifstated", 8))
        .manpage(ManPageRef::internal("ifstated.conf", 5))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.ifstated.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.artifacts.push(Artifact::text(
            "etc/opnrs/ifstated.conf",
            opnrs_services::ifstated::render_ifstated_conf(&config.ifstated),
            0o644,
            "OpenBSD ifstated(8) configuration",
        ));
        out.validators.push(CommandSpec::new("ifstated").args([
            "-n",
            "-f",
            "@ROOT@/etc/opnrs/ifstated.conf",
        ]));
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "ifstated"]));
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.ifstated.enabled {
            vec![ServiceSpec::new(
                "ifstated",
                &["-f", "/etc/opnrs/ifstated.conf"],
            )]
        } else {
            Vec::new()
        }
    }
}
