//! Legacy OpenBSD network services: `ftpd(8)` and `rarpd(8)`.

use crate::{ManPageRef, Plugin, PluginInfo, PluginRegistry, ServiceSpec};
use opnrs_config::Config;
use opnrs_core::artifact::{Artifact, RenderOutput};
use opnrs_core::error::Result;
use opnrs_core::exec::CommandSpec;

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn register_all(registry: &mut PluginRegistry) -> Result<()> {
    use std::sync::Arc;
    registry.register(Arc::new(FtpdPlugin))?;
    registry.register(Arc::new(RarpdPlugin))?;
    Ok(())
}

// ---------------------------------------------------------------- ftpd

#[derive(Debug, Clone, Copy, Default)]
pub struct FtpdPlugin;

impl Plugin for FtpdPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "ftpd",
            "FTP Server",
            VERSION,
            "OpenBSD ftpd(8) FTP server in standalone rc.d or inetd mode with PF rules for passive ports",
        )
        .depends_on("network")
        .menu("Services", "FTP Server", "/services/ftpd", "server", 21)
        .manpage(ManPageRef::internal("ftpd", 8))
        .manpage(ManPageRef::internal("ftp", 1))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        let ftpd = &config.ftpd;
        if !ftpd.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();

        if !ftpd.standalone {
            let inetd_managed =
                config.plugins.enabled.iter().any(|p| p == "inetd") && config.inetd.enabled;
            if !inetd_managed {
                let mut content = String::from("# Managed by opnrs - do not edit\n");
                content.push_str(&opnrs_services::ftpd::render_inetd_entry(ftpd));
                out.artifacts.push(Artifact::text(
                    "etc/inetd.conf",
                    content,
                    0o644,
                    "OpenBSD inetd(8) configuration with ftpd service entry",
                ));
            }
        }

        if let (Some(first), Some(last)) = (ftpd.passive_port_first, ftpd.passive_port_last) {
            out.reloads.push(
                CommandSpec::new("sysctl").args([format!("net.inet.ip.porthifirst={first}")]),
            );
            out.reloads
                .push(CommandSpec::new("sysctl").args([format!("net.inet.ip.porthilast={last}")]));
        }

        if ftpd.standalone {
            out.reloads
                .push(CommandSpec::new("rcctl").args(["restart", "ftpd"]));
        } else {
            out.reloads
                .push(CommandSpec::new("rcctl").args(["restart", "inetd"]));
        }
        Ok(out)
    }

    fn pf_anchor(&self, config: &Config) -> Result<Option<(String, String)>> {
        let ftpd = &config.ftpd;
        if !ftpd.enabled || ftpd.allowed_networks.is_empty() {
            return Ok(None);
        }
        let body = opnrs_services::ftpd::render_ftpd_anchor(ftpd);
        if !body.lines().any(|line| line.starts_with("pass ")) {
            return Ok(None);
        }
        Ok(Some((opnrs_pf::anchor_name("ftpd"), body)))
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        let ftpd = &config.ftpd;
        if !ftpd.enabled || !ftpd.standalone {
            return Vec::new();
        }
        let flags = ftpd.render_ftpd_flags();
        let refs: Vec<&str> = flags.iter().map(String::as_str).collect();
        vec![ServiceSpec::new("ftpd", &refs)]
    }
}

// ---------------------------------------------------------------- rarpd

#[derive(Debug, Clone, Copy, Default)]
pub struct RarpdPlugin;

impl Plugin for RarpdPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "rarpd",
            "Reverse ARP (rarpd)",
            VERSION,
            "OpenBSD rarpd(8) Reverse ARP responder for legacy diskless boot clients",
        )
        .depends_on("network")
        .menu(
            "Services",
            "Reverse ARP (rarpd)",
            "/services/rarpd",
            "server",
            22,
        )
        .manpage(ManPageRef::internal("rarpd", 8))
        .manpage(ManPageRef::internal("ethers", 5))
        .manpage(ManPageRef::internal("diskless", 8))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        let rarpd = &config.rarpd;
        if !rarpd.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.artifacts.push(Artifact::text(
            "etc/ethers",
            opnrs_services::rarpd::render_ethers(rarpd),
            0o644,
            "OpenBSD ethers(5) database for rarpd(8)",
        ));
        out.artifacts.push(
            Artifact::text(
                "etc/hosts",
                opnrs_services::rarpd::render_hosts_block(rarpd),
                0o644,
                "Managed rarpd(8) host mappings in /etc/hosts",
            )
            .with_managed_block(
                opnrs_services::rarpd::HOSTS_BLOCK_BEGIN,
                opnrs_services::rarpd::HOSTS_BLOCK_END,
            ),
        );
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "rarpd"]));
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        let rarpd = &config.rarpd;
        if !rarpd.enabled {
            return Vec::new();
        }
        let flags = rarpd.render_rarpd_flags();
        let refs: Vec<&str> = flags.iter().map(String::as_str).collect();
        vec![ServiceSpec::new("rarpd", &refs)]
    }
}
