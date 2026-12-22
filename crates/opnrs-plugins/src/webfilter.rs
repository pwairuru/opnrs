//! Web filter and optional antivirus plugins.
//!
//! The web filter renders compiled category domain lists and per-policy block
//! pages consumed by the Squid plugin. The antivirus plugin renders ClamAV,
//! c-icap and SquidClamAV configuration files for the optional ICAP pipeline.

use crate::{ManPageRef, Plugin, PluginInfo, PluginRegistry};
use opnrs_config::Config;
use opnrs_core::artifact::{Artifact, RenderOutput};
use opnrs_core::error::Result;

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn register_all(registry: &mut PluginRegistry) -> Result<()> {
    use std::sync::Arc;
    registry.register(Arc::new(WebFilterPlugin))?;
    registry.register(Arc::new(AntivirusPlugin))?;
    Ok(())
}

// ---------------------------------------------------------------- web filter

#[derive(Debug, Clone, Copy, Default)]
pub struct WebFilterPlugin;

impl Plugin for WebFilterPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "webfilter",
            "Web Filter",
            VERSION,
            "Per-user and per-network web filtering with category lists, policy tester, block pages and category updates",
        )
        .depends_on("squid")
        .menu("Services", "Web Filter", "/services/webfilter", "shield", 25)
        .manpage(ManPageRef::internal("pf.conf", 5))
        .manpage(
            ManPageRef::external("squid", 8)
                .with_url("https://www.squid-cache.org/Doc/man/"),
        )
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.webfilter.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        for (path, content) in opnrs_services::webfilter::render_category_files(&config.webfilter) {
            out.artifacts.push(
                Artifact::text(path, content, 0o644, "Web filter category domain list")
                    .with_dir_mode(0o755),
            );
        }
        for (path, content) in opnrs_services::webfilter::render_block_pages(&config.webfilter) {
            out.artifacts.push(
                Artifact::text(path, content, 0o644, "Web filter block page").with_dir_mode(0o755),
            );
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------- antivirus

#[derive(Debug, Clone, Copy, Default)]
pub struct AntivirusPlugin;

impl Plugin for AntivirusPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "antivirus",
            "Antivirus (ClamAV)",
            VERSION,
            "Optional ClamAV and c-icap ICAP antivirus scanning for proxied traffic",
        )
        .depends_on("squid")
        .requires_package("clamav")
        .requires_package("c-icap")
        .menu("Services", "Antivirus", "/services/antivirus", "shield", 27)
        .manpage(
            ManPageRef::external("clamd", 8)
                .with_url("https://docs.clamav.net/manual/Usage/Scanning.html"),
        )
        .manpage(ManPageRef::external("c-icap", 8).with_url("https://www.c-icap.org/"))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.antivirus.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        let dir_mode = 0o755;
        out.artifacts.push(
            Artifact::text(
                "etc/opnrs/antivirus/clamd.conf",
                opnrs_services::antivirus::render_clamd_conf(&config.antivirus),
                0o644,
                "ClamAV clamd(8) configuration",
            )
            .with_dir_mode(dir_mode),
        );
        out.artifacts.push(
            Artifact::text(
                "etc/opnrs/antivirus/c-icap.conf",
                opnrs_services::antivirus::render_c_icap_conf(&config.antivirus),
                0o644,
                "c-icap ICAP server configuration",
            )
            .with_dir_mode(dir_mode),
        );
        out.artifacts.push(
            Artifact::text(
                "etc/opnrs/antivirus/squidclamav.conf",
                opnrs_services::antivirus::render_squidclamav_conf(&config.antivirus),
                0o644,
                "SquidClamAV ICAP service configuration",
            )
            .with_dir_mode(dir_mode),
        );
        Ok(out)
    }
}
