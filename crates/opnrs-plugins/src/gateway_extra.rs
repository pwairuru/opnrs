//! Additional OpenBSD base gateway/AAA/routing daemons: RADIUS server
//! (`radiusd`), TFTP server (`tftpd`), RPKI-to-Router cache (`rtrd`) and the
//! BGP looking-glass FastCGI server (`bgplgd`).

use crate::{ManPageRef, Plugin, PluginInfo, PluginRegistry, ServiceSpec};
use opnrs_config::Config;
use opnrs_core::artifact::{Artifact, RenderOutput};
use opnrs_core::error::Result;
use opnrs_core::exec::CommandSpec;

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn register_all(registry: &mut PluginRegistry) -> Result<()> {
    use std::sync::Arc;
    registry.register(Arc::new(RadiusdPlugin))?;
    registry.register(Arc::new(TftpdPlugin))?;
    registry.register(Arc::new(RtrdPlugin))?;
    registry.register(Arc::new(BgplgdPlugin))?;
    registry.register(Arc::new(SpamdPlugin))?;
    Ok(())
}

// ---------------------------------------------------------------- spamd

#[derive(Debug, Clone, Copy, Default)]
pub struct SpamdPlugin;

impl Plugin for SpamdPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "spamd",
            "Spamd",
            VERSION,
            "OpenBSD spamd(8) greylisting/blacklisting SMTP tarpit with spamd-setup and spamlogd",
        )
        .depends_on("network")
        .depends_on("firewall")
        .menu("Services", "Spamd", "/services/spamd", "shield", 16)
        .manpage(ManPageRef::internal("spamd", 8))
        .manpage(ManPageRef::internal("spamd.conf", 5))
        .manpage(ManPageRef::internal("spamd-setup", 8))
        .manpage(ManPageRef::internal("spamlogd", 8))
        .manpage(ManPageRef::internal("pf.conf", 5))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        let spamd = &config.spamd;
        if !spamd.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.artifacts.push(Artifact::text(
            "etc/mail/spamd.conf",
            opnrs_services::spamd::render_spamd_conf(spamd),
            0o644,
            "OpenBSD spamd-setup(8) blacklist/whitelist configuration",
        ));
        out.artifacts.push(Artifact::text(
            "etc/mail/spamd.alloweddomains",
            opnrs_services::spamd::render_spamd_allowed_domains(spamd),
            0o644,
            "OpenBSD spamd(8) greytrapping allowed destination domains",
        ));
        if let Some(key) = opnrs_services::spamd::render_spamd_key(spamd) {
            out.artifacts.push(Artifact::private(
                "etc/mail/spamd.key",
                key,
                "OpenBSD spamd(8) synchronization key",
            ));
        }
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "spamd"]));
        if spamd.spamlogd_enabled && !spamd.mode.is_blacklist_only() {
            out.reloads
                .push(CommandSpec::new("rcctl").args(["restart", "spamlogd"]));
        }
        Ok(out)
    }

    fn pf_anchor(&self, config: &Config) -> Result<Option<(String, String)>> {
        let spamd = &config.spamd;
        if !spamd.enabled || spamd.pf_interfaces.is_empty() {
            return Ok(None);
        }
        let body = opnrs_services::spamd::render_spamd_anchor(spamd);
        if body.trim().is_empty() {
            return Ok(None);
        }
        Ok(Some((opnrs_pf::anchor_name("spamd"), body)))
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        let spamd = &config.spamd;
        if !spamd.enabled {
            return Vec::new();
        }
        let mut flags = opnrs_services::spamd::render_spamd_flags(spamd);
        let mut spamd_service = if spamd.mode.is_blacklist_only() {
            // The stock OpenBSD rc.d/spamd script prepends `-b` and sets
            // `spamd_setup_flags=-b` when spamd_black=YES. Avoid passing a
            // duplicate -b daemon flag and let the rc.d variable do the work.
            flags.retain(|flag| flag != "-b");
            ServiceSpec::new("spamd", &[]).with_var("spamd_black", "YES")
        } else {
            ServiceSpec::new("spamd", &[])
        };
        if !flags.is_empty() {
            let refs: Vec<&str> = flags.iter().map(String::as_str).collect();
            spamd_service.flags = refs.into_iter().map(str::to_string).collect();
        }
        let mut services = vec![spamd_service];
        if spamd.spamlogd_enabled && !spamd.mode.is_blacklist_only() {
            let logd_flags = opnrs_services::spamd::render_spamlogd_flags(spamd);
            let refs: Vec<&str> = logd_flags.iter().map(String::as_str).collect();
            services.push(ServiceSpec::new("spamlogd", &refs));
        }
        services
    }
}

// ---------------------------------------------------------------- radiusd

#[derive(Debug, Clone, Copy, Default)]
pub struct RadiusdPlugin;

impl Plugin for RadiusdPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "radiusd",
            "RADIUS Server",
            VERSION,
            "OpenBSD radiusd(8) RADIUS authentication and accounting server",
        )
        .menu("Services", "RADIUS Server", "/services/radiusd", "lock", 18)
        .manpage(ManPageRef::internal("radiusd", 8))
        .manpage(ManPageRef::internal("radiusd.conf", 5))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.radiusd.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.artifacts.push(Artifact::private(
            "etc/opnrs/radiusd.conf",
            opnrs_services::radiusd::render_radiusd_conf(&config.radiusd),
            "OpenBSD radiusd(8) configuration (contains shared secrets)",
        ));
        out.validators.push(CommandSpec::new("radiusd").args([
            "-n",
            "-f",
            "@ROOT@/etc/opnrs/radiusd.conf",
        ]));
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "radiusd"]));
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.radiusd.enabled {
            vec![ServiceSpec::new(
                "radiusd",
                &["-f", "/etc/opnrs/radiusd.conf"],
            )]
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------- tftpd

#[derive(Debug, Clone, Copy, Default)]
pub struct TftpdPlugin;

impl Plugin for TftpdPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "tftpd",
            "TFTP Server",
            VERSION,
            "OpenBSD tftpd(8) chrooted read/write TFTP server for boot and config distribution",
        )
        .depends_on("network")
        .menu("Services", "TFTP Server", "/services/tftpd", "server", 19)
        .manpage(ManPageRef::internal("tftpd", 8))
        .manpage(ManPageRef::internal("tftp", 1))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.tftpd.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        if let Some(dir) = config.tftpd.directory.strip_prefix('/') {
            out.artifacts.push(Artifact::text(
                format!("{dir}/.opnrs-tftpd"),
                "# Managed by opnrs - TFTP server root directory\n",
                0o644,
                "TFTP server directory marker",
            ));
        }
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "tftpd"]));
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.tftpd.enabled {
            let flags = opnrs_services::tftpd::render_tftpd_flags(&config.tftpd);
            let refs: Vec<&str> = flags.iter().map(String::as_str).collect();
            vec![ServiceSpec::new("tftpd", &refs)]
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------- rtrd

#[derive(Debug, Clone, Copy, Default)]
pub struct RtrdPlugin;

impl Plugin for RtrdPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "rtrd",
            "RPKI-to-Router (rtrd)",
            VERSION,
            "OpenBSD rtrd(8) RPKI-to-Router cache server for BGP origin validation",
        )
        .depends_on("routing")
        .menu(
            "Routing",
            "RPKI-to-Router (rtrd)",
            "/routing/rtrd",
            "shield",
            70,
        )
        .manpage(ManPageRef::internal("rtrd", 8))
        .manpage(ManPageRef::internal("rtrctl", 8))
        .manpage(ManPageRef::internal("bgpd.conf", 5))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.rtrd.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "rtrd"]));
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.rtrd.enabled {
            let flags = opnrs_services::rtrd::render_rtrd_flags(&config.rtrd);
            let refs: Vec<&str> = flags.iter().map(String::as_str).collect();
            vec![ServiceSpec::new("rtrd", &refs)]
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------- bgplgd

#[derive(Debug, Clone, Copy, Default)]
pub struct BgplgdPlugin;

impl Plugin for BgplgdPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "bgplgd",
            "BGP Looking Glass (bgplgd)",
            VERSION,
            "OpenBSD bgplgd(8) FastCGI/JSON API server exposing bgpctl queries",
        )
        .depends_on("routing")
        .menu(
            "Services",
            "BGP Looking Glass",
            "/services/bgplgd",
            "globe",
            58,
        )
        .manpage(ManPageRef::internal("bgplgd", 8))
        .manpage(ManPageRef::internal("bgpd", 8))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.bgplgd.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "bgplgd"]));
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.bgplgd.enabled {
            let flags = opnrs_services::bgplgd::render_bgplgd_flags(&config.bgplgd);
            let refs: Vec<&str> = flags.iter().map(String::as_str).collect();
            vec![ServiceSpec::new("bgplgd", &refs)]
        } else {
            Vec::new()
        }
    }
}
