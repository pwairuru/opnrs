//! Additional native OpenBSD network daemon plugins: DHCP/SLAAC clients,
//! DHCP relays, httpd, unwind, snmpd, lldpd, smtpd and FTP/TFTP proxies.

use crate::{ManPageRef, Plugin, PluginInfo, PluginRegistry, ServiceSpec};
use opnrs_config::Config;
use opnrs_core::artifact::{Artifact, RenderOutput};
use opnrs_core::error::Result;
use opnrs_core::exec::CommandSpec;

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn register_all(registry: &mut PluginRegistry) -> Result<()> {
    use std::sync::Arc;
    registry.register(Arc::new(DhcpClientPlugin))?;
    registry.register(Arc::new(DhcpRelayPlugin))?;
    registry.register(Arc::new(HttpdPlugin))?;
    registry.register(Arc::new(UnwindPlugin))?;
    registry.register(Arc::new(SnmpdPlugin))?;
    registry.register(Arc::new(LldpdPlugin))?;
    registry.register(Arc::new(SmtpdPlugin))?;
    registry.register(Arc::new(ProxiesPlugin))?;
    Ok(())
}

// ---------------------------------------------------------------- dhcpclient

#[derive(Debug, Clone, Copy, Default)]
pub struct DhcpClientPlugin;

impl Plugin for DhcpClientPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "dhcpclient",
            "DHCP/SLAAC Clients",
            VERSION,
            "OpenBSD dhcpleased(8), dhcp6leased(8), slaacd(8) and resolvd(8) client daemons",
        )
        .depends_on("network")
        .menu(
            "Services",
            "DHCP/SLAAC Clients",
            "/services/dhcpclient",
            "network",
            12,
        )
        .manpage(ManPageRef::internal("dhcpleased", 8))
        .manpage(ManPageRef::internal("dhcp6leased", 8))
        .manpage(ManPageRef::internal("slaacd", 8))
        .manpage(ManPageRef::internal("resolvd", 8))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        let client = &config.dhcpclient;
        if !client.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.artifacts.push(Artifact::text(
            "etc/opnrs/dhcpleased.conf",
            opnrs_services::dhcpclient::render_dhcpleased_conf(client),
            0o644,
            "OpenBSD dhcpleased(8) configuration",
        ));
        out.artifacts.push(Artifact::text(
            "etc/opnrs/dhcp6leased.conf",
            opnrs_services::dhcpclient::render_dhcp6leased_conf(client),
            0o644,
            "OpenBSD dhcp6leased(8) configuration",
        ));
        out.validators.push(CommandSpec::new("dhcpleased").args([
            "-n",
            "-f",
            "@ROOT@/etc/opnrs/dhcpleased.conf",
        ]));
        out.validators.push(CommandSpec::new("dhcp6leased").args([
            "-n",
            "-f",
            "@ROOT@/etc/opnrs/dhcp6leased.conf",
        ]));
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "dhcpleased"]));
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "dhcp6leased"]));
        if client.slaacd {
            out.reloads
                .push(CommandSpec::new("rcctl").args(["restart", "slaacd"]));
        }
        if client.resolvd {
            out.reloads
                .push(CommandSpec::new("rcctl").args(["restart", "resolvd"]));
        }
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        let client = &config.dhcpclient;
        if !client.enabled {
            return Vec::new();
        }
        let mut services = vec![
            ServiceSpec::new("dhcpleased", &["-f", "/etc/opnrs/dhcpleased.conf"]),
            ServiceSpec::new("dhcp6leased", &["-f", "/etc/opnrs/dhcp6leased.conf"]),
        ];
        if client.slaacd {
            services.push(ServiceSpec::new("slaacd", &[]));
        }
        if client.resolvd {
            services.push(ServiceSpec::new("resolvd", &[]));
        }
        services
    }
}

// ---------------------------------------------------------------- dhcrelay

#[derive(Debug, Clone, Copy, Default)]
pub struct DhcpRelayPlugin;

impl Plugin for DhcpRelayPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "dhcrelay",
            "DHCP Relay",
            VERSION,
            "OpenBSD dhcrelay(8) and dhcrelay6(8) DHCP/BOOTP relay agents",
        )
        .depends_on("network")
        .menu(
            "Services",
            "DHCP Relay",
            "/services/dhcrelay",
            "arrow-right",
            14,
        )
        .manpage(ManPageRef::internal("dhcrelay", 8))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        let relay = &config.dhcrelay;
        if !relay.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        if relay.ipv4.is_some() {
            out.reloads
                .push(CommandSpec::new("rcctl").args(["restart", "dhcrelay"]));
        }
        if relay.ipv6.is_some() {
            out.reloads
                .push(CommandSpec::new("rcctl").args(["restart", "dhcrelay6"]));
        }
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        let relay = &config.dhcrelay;
        if !relay.enabled {
            return Vec::new();
        }
        let mut services = Vec::new();
        if let Some(flags) = relay.v4_flags() {
            let refs: Vec<&str> = flags.iter().map(String::as_str).collect();
            services.push(ServiceSpec::new("dhcrelay", &refs));
        }
        if let Some(flags) = relay.v6_flags() {
            let refs: Vec<&str> = flags.iter().map(String::as_str).collect();
            services.push(ServiceSpec::new("dhcrelay6", &refs));
        }
        services
    }
}

// ---------------------------------------------------------------- httpd

#[derive(Debug, Clone, Copy, Default)]
pub struct HttpdPlugin;

impl Plugin for HttpdPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "httpd",
            "HTTP Server",
            VERSION,
            "OpenBSD httpd(8) HTTP server with virtual hosts, static roots and redirects",
        )
        .depends_on("network")
        .menu("Services", "HTTP Server", "/services/httpd", "globe", 55)
        .manpage(ManPageRef::internal("httpd", 8))
        .manpage(ManPageRef::internal("httpd.conf", 5))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        let httpd = &config.httpd;
        if !httpd.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.artifacts.push(Artifact::text(
            "etc/opnrs/httpd.conf",
            opnrs_services::httpd::render_httpd_conf(httpd),
            0o644,
            "OpenBSD httpd(8) configuration",
        ));
        for server in &httpd.servers {
            if !server.index_content.is_empty() {
                let path = format!("var/www{}/index.html", server.root.trim_end_matches('/'));
                out.artifacts.push(Artifact::text(
                    path,
                    server.index_content.clone(),
                    0o644,
                    "Generated httpd document",
                ));
            }
        }
        out.validators.push(CommandSpec::new("httpd").args([
            "-n",
            "-f",
            "@ROOT@/etc/opnrs/httpd.conf",
        ]));
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "httpd"]));
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.httpd.enabled {
            vec![ServiceSpec::new("httpd", &["-f", "/etc/opnrs/httpd.conf"])]
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------- unwind

#[derive(Debug, Clone, Copy, Default)]
pub struct UnwindPlugin;

impl Plugin for UnwindPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "unwind",
            "Unwind Resolver",
            VERSION,
            "OpenBSD unwind(8) local validating DNS resolver with forwarders and blocklists",
        )
        .depends_on("network")
        .menu(
            "Services",
            "Unwind Resolver",
            "/services/unwind",
            "globe",
            22,
        )
        .manpage(ManPageRef::internal("unwind", 8))
        .manpage(ManPageRef::internal("unwind.conf", 5))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        let unwind = &config.unwind;
        if !unwind.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.artifacts.push(Artifact::text(
            "etc/opnrs/unwind.conf",
            opnrs_services::unwind::render_unwind_conf(unwind),
            0o644,
            "OpenBSD unwind(8) configuration",
        ));
        if !unwind.blocklist.is_empty() {
            out.artifacts.push(Artifact::text(
                "etc/opnrs/unwind-blocklist",
                unwind.render_blocklist(),
                0o644,
                "OpenBSD unwind(8) domain blocklist",
            ));
        }
        out.validators.push(CommandSpec::new("unwind").args([
            "-n",
            "-f",
            "@ROOT@/etc/opnrs/unwind.conf",
        ]));
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "unwind"]));
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.unwind.enabled {
            vec![ServiceSpec::new(
                "unwind",
                &["-f", "/etc/opnrs/unwind.conf"],
            )]
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------- snmpd

#[derive(Debug, Clone, Copy, Default)]
pub struct SnmpdPlugin;

impl Plugin for SnmpdPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "snmpd",
            "SNMP Agent",
            VERSION,
            "OpenBSD snmpd(8) SNMPv2c/SNMPv3 agent with custom OIDs and system info",
        )
        .depends_on("network")
        .menu("Services", "SNMP Agent", "/services/snmpd", "activity", 80)
        .manpage(ManPageRef::internal("snmpd", 8))
        .manpage(ManPageRef::internal("snmpd.conf", 5))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        let snmpd = &config.snmpd;
        if !snmpd.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.artifacts.push(Artifact::private(
            "etc/opnrs/snmpd.conf",
            opnrs_services::snmpd::render_snmpd_conf(snmpd),
            "OpenBSD snmpd(8) configuration (may contain communities and USM keys)",
        ));
        out.validators.push(CommandSpec::new("snmpd").args([
            "-n",
            "-f",
            "@ROOT@/etc/opnrs/snmpd.conf",
        ]));
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "snmpd"]));
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.snmpd.enabled {
            vec![ServiceSpec::new("snmpd", &["-f", "/etc/opnrs/snmpd.conf"])]
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------- lldpd

#[derive(Debug, Clone, Copy, Default)]
pub struct LldpdPlugin;

impl Plugin for LldpdPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "lldpd",
            "LLDP",
            VERSION,
            "OpenBSD lldpd(8) Link Layer Discovery Protocol agent",
        )
        .depends_on("network")
        .menu("Services", "LLDP", "/services/lldpd", "network", 82)
        .manpage(ManPageRef::internal("lldpd", 8))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        let mut out = RenderOutput::new();
        if config.lldpd.enabled {
            out.reloads
                .push(CommandSpec::new("rcctl").args(["restart", "lldpd"]));
        }
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.lldpd.enabled {
            vec![ServiceSpec::new("lldpd", &[])]
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------- smtpd

#[derive(Debug, Clone, Copy, Default)]
pub struct SmtpdPlugin;

impl Plugin for SmtpdPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "smtpd",
            "SMTP Server",
            VERSION,
            "OpenBSD smtpd(8) SMTP server with local delivery and outbound relay",
        )
        .depends_on("network")
        .menu(
            "Services",
            "SMTP Server",
            "/services/smtpd",
            "arrow-right",
            84,
        )
        .manpage(ManPageRef::internal("smtpd", 8))
        .manpage(ManPageRef::internal("smtpd.conf", 5))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        let smtpd = &config.smtpd;
        if !smtpd.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.artifacts.push(Artifact::text(
            "etc/opnrs/smtpd.conf",
            opnrs_services::smtpd::render_smtpd_conf(smtpd),
            0o644,
            "OpenBSD smtpd(8) configuration",
        ));
        out.validators.push(CommandSpec::new("smtpd").args([
            "-n",
            "-f",
            "@ROOT@/etc/opnrs/smtpd.conf",
        ]));
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "smtpd"]));
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.smtpd.enabled {
            vec![ServiceSpec::new("smtpd", &["-f", "/etc/opnrs/smtpd.conf"])]
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------- proxies

#[derive(Debug, Clone, Copy, Default)]
pub struct ProxiesPlugin;

impl Plugin for ProxiesPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "proxies",
            "FTP/TFTP Proxies",
            VERSION,
            "OpenBSD ftp-proxy(8) and tftp-proxy(8) transparent proxy daemons with pf anchors",
        )
        .depends_on("network")
        .depends_on("firewall")
        .menu(
            "Services",
            "FTP/TFTP Proxies",
            "/services/proxies",
            "arrow-left",
            86,
        )
        .manpage(ManPageRef::internal("ftp-proxy", 8))
        .manpage(ManPageRef::internal("tftp-proxy", 8))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        let proxies = &config.proxies;
        if !proxies.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        if proxies.ftp.is_some() {
            out.reloads
                .push(CommandSpec::new("rcctl").args(["restart", "ftpproxy"]));
        }
        if proxies.tftp.is_some() {
            out.reloads
                .push(CommandSpec::new("rcctl").args(["restart", "tftpproxy"]));
        }
        Ok(out)
    }

    fn pf_anchor(&self, config: &Config) -> Result<Option<(String, String)>> {
        let proxies = &config.proxies;
        if !proxies.enabled || (proxies.ftp.is_none() && proxies.tftp.is_none()) {
            return Ok(None);
        }
        Ok(Some((
            opnrs_pf::anchor_name("proxies"),
            proxies.render_pf_anchor(),
        )))
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        let proxies = &config.proxies;
        if !proxies.enabled {
            return Vec::new();
        }
        let mut services = Vec::new();
        if let Some(ftp) = &proxies.ftp {
            let flags = ftp.service_flags();
            let refs: Vec<&str> = flags.iter().map(String::as_str).collect();
            services.push(ServiceSpec::new("ftpproxy", &refs));
        }
        if let Some(tftp) = &proxies.tftp {
            let flags = tftp.service_flags();
            let refs: Vec<&str> = flags.iter().map(String::as_str).collect();
            services.push(ServiceSpec::new("tftpproxy", &refs));
        }
        services
    }
}
