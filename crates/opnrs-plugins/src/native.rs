//! Native parity plugins: HA (CARP/pfsync/config sync), multi-WAN, traffic
//! shaping, ACME certificates, dynamic DNS, captive portal, pflow export,
//! remote syslog, persistent monitoring, AAA and automatic backups.

use crate::{ManPageRef, Plugin, PluginInfo, PluginRegistry, ServiceSpec};
use opnrs_config::Config;
use opnrs_core::artifact::{Artifact, RenderOutput};
use opnrs_core::error::Result;
use opnrs_core::exec::CommandSpec;

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn register_all(registry: &mut PluginRegistry) -> Result<()> {
    use std::sync::Arc;
    registry.register(Arc::new(HaPlugin))?;
    registry.register(Arc::new(MultiWanPlugin))?;
    registry.register(Arc::new(ShaperPlugin))?;
    registry.register(Arc::new(AcmePlugin))?;
    registry.register(Arc::new(DdnsPlugin))?;
    registry.register(Arc::new(CaptivePortalPlugin))?;
    registry.register(Arc::new(PflowPlugin))?;
    registry.register(Arc::new(SyslogPlugin))?;
    registry.register(Arc::new(MonitoringPlugin))?;
    registry.register(Arc::new(AaaPlugin))?;
    registry.register(Arc::new(BackupPlugin))?;
    Ok(())
}

// ---------------------------------------------------------------- HA

#[derive(Debug, Clone, Copy, Default)]
pub struct HaPlugin;

impl Plugin for HaPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "ha",
            "High Availability",
            VERSION,
            "CARP virtual IPs, pfsync state synchronization and peer configuration sync",
        )
        .depends_on("network")
        .depends_on("firewall")
        .menu(
            "Interfaces",
            "High Availability",
            "/interfaces/ha",
            "server",
            70,
        )
        .manpage(ManPageRef::internal("carp", 4))
        .manpage(ManPageRef::internal("pfsync", 4))
        .manpage(ManPageRef::internal("ifconfig", 8))
    }

    fn validate(&self, _config: &Config) -> opnrs_core::ValidationReport {
        opnrs_core::ValidationReport::new()
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        let ha = &config.ha;
        if !ha.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        for carp in ha.carp.iter().filter(|c| c.enabled) {
            let body = opnrs_services::ha::render_carp_hostname(carp);
            if carp.pass.as_deref().is_some_and(|p| !p.is_empty()) {
                out.artifacts.push(Artifact::private(
                    format!("etc/hostname.{}", carp.device),
                    body,
                    format!("OpenBSD CARP configuration for {}", carp.device),
                ));
            } else {
                out.artifacts.push(Artifact::text(
                    format!("etc/hostname.{}", carp.device),
                    body,
                    0o644,
                    format!("OpenBSD CARP configuration for {}", carp.device),
                ));
            }
        }
        if ha.pfsync.enabled {
            out.artifacts.push(Artifact::text(
                format!("etc/hostname.{}", ha.pfsync.device),
                opnrs_services::ha::render_pfsync_hostname(&ha.pfsync),
                0o644,
                format!("OpenBSD pfsync configuration for {}", ha.pfsync.device),
            ));
        }
        for cmd in opnrs_services::ha::render_carp_runtime_commands(&ha.carp) {
            out.reloads.push(cmd);
        }
        if ha.pfsync.enabled {
            for cmd in opnrs_services::ha::render_pfsync_runtime_commands(&ha.pfsync) {
                out.reloads.push(cmd);
            }
        }
        let sysctls = opnrs_services::ha::ha_sysctl_entries(ha);
        if !sysctls.is_empty() {
            out.reloads.push(CommandSpec::new("sysctl").args(sysctls));
        }
        Ok(out)
    }

    fn pf_anchor(&self, config: &Config) -> Result<Option<(String, String)>> {
        let ha = &config.ha;
        if !ha.enabled {
            return Ok(None);
        }
        let mut body = String::new();
        if ha.carp.iter().any(|c| c.enabled) {
            body.push_str("pass quick proto carp keep state (no-sync)\n");
        }
        if ha.pfsync.enabled {
            if let Some(dev) = &ha.pfsync.syncdev {
                body.push_str(&format!(
                    "pass quick on {dev} proto pfsync keep state (no-sync)\n"
                ));
            }
        }
        if body.is_empty() {
            return Ok(None);
        }
        Ok(Some((opnrs_pf::anchor_name("ha"), body)))
    }
}

// ---------------------------------------------------------------- multi-WAN

#[derive(Debug, Clone, Copy, Default)]
pub struct MultiWanPlugin;

impl Plugin for MultiWanPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "multiwan",
            "Multi-WAN",
            VERSION,
            "Gateway groups, health monitoring and policy routing (route-to/reply-to)",
        )
        .depends_on("network")
        .depends_on("firewall")
        .menu(
            "Interfaces",
            "Multi-WAN",
            "/interfaces/multiwan",
            "route",
            75,
        )
        .manpage(ManPageRef::internal("pf.conf", 5))
        .manpage(ManPageRef::internal("route", 8))
    }
}

// ---------------------------------------------------------------- shaper / QoS

#[derive(Debug, Clone, Copy, Default)]
pub struct ShaperPlugin;

impl Plugin for ShaperPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "shaper",
            "Traffic Shaping",
            VERSION,
            "OpenBSD pf priorities, packet delay and state/source limiters",
        )
        .depends_on("firewall")
        .menu(
            "Firewall",
            "Traffic Shaping",
            "/firewall/shaper",
            "activity",
            35,
        )
        .manpage(ManPageRef::internal("pf.conf", 5))
        .manpage(ManPageRef::internal("pfctl", 8))
    }
}

// ---------------------------------------------------------------- ACME

#[derive(Debug, Clone, Copy, Default)]
pub struct AcmePlugin;

impl Plugin for AcmePlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "acme",
            "ACME Certificates",
            VERSION,
            "OpenBSD acme-client(1) certificate issuance and renewal",
        )
        .menu("System", "ACME Certificates", "/system/acme", "lock", 60)
        .manpage(ManPageRef::internal("acme-client", 1))
        .manpage(ManPageRef::internal("acme-client.conf", 5))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        let acme = &config.acme;
        if !acme.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.artifacts.push(Artifact::text(
            "etc/opnrs/acme-client.conf",
            opnrs_services::acme::render_acme_client_conf(acme),
            0o644,
            "OpenBSD acme-client(1) configuration",
        ));
        for handle in acme.validation_handles() {
            out.validators.push(CommandSpec::new("acme-client").args([
                "-n",
                "-f",
                "@ROOT@/etc/opnrs/acme-client.conf",
                &handle,
            ]));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------- DDNS

#[derive(Debug, Clone, Copy, Default)]
pub struct DdnsPlugin;

impl Plugin for DdnsPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "ddns",
            "Dynamic DNS",
            VERSION,
            "Native dynamic DNS updater (DynDNS2, HTTP and RFC 2136 with TSIG)",
        )
        .menu("Services", "Dynamic DNS", "/services/ddns", "globe", 70)
        .manpage(ManPageRef::internal("resolv.conf", 5))
    }
}

// ---------------------------------------------------------------- captive portal

#[derive(Debug, Clone, Copy, Default)]
pub struct CaptivePortalPlugin;

impl Plugin for CaptivePortalPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "captiveportal",
            "Captive Portal",
            VERSION,
            "pf-backed captive portal with click-through, password and voucher authorization",
        )
        .depends_on("network")
        .depends_on("firewall")
        .menu(
            "Services",
            "Captive Portal",
            "/services/captiveportal",
            "lock",
            75,
        )
        .manpage(ManPageRef::internal("pf.conf", 5))
        .manpage(ManPageRef::internal("pf", 4))
    }

    fn pf_anchor(&self, config: &Config) -> Result<Option<(String, String)>> {
        let cp = &config.captiveportal;
        if !cp.enabled || cp.interfaces.is_empty() {
            return Ok(None);
        }
        Ok(Some((
            opnrs_pf::anchor_name("captiveportal"),
            opnrs_services::captiveportal::render_captive_portal_anchor(cp),
        )))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        let cp = &config.captiveportal;
        if !cp.enabled || cp.interfaces.is_empty() {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        // Authorized client sessions live in memory and are not preserved
        // across applies or daemon restarts. Flush the persistent pf table so
        // old addresses cannot keep bypassing the portal without a session.
        if config
            .captiveportal
            .bypass_entries
            .iter()
            .any(|entry| entry.kind == opnrs_services::captiveportal::BypassKind::Mac)
        {
            out.reloads.push(
                CommandSpec::new("pfctl")
                    .args([
                        "-t",
                        opnrs_services::captiveportal::CAPTIVE_BYPASS_TABLE,
                        "-T",
                        "flush",
                    ])
                    .allow_failure(),
            );
        }
        out.reloads.push(
            CommandSpec::new("pfctl")
                .args([
                    "-t",
                    opnrs_services::captiveportal::CAPTIVE_TABLE,
                    "-T",
                    "flush",
                ])
                .allow_failure(),
        );
        Ok(out)
    }
}

// ---------------------------------------------------------------- pflow

#[derive(Debug, Clone, Copy, Default)]
pub struct PflowPlugin;

impl Plugin for PflowPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "pflow",
            "Flow Export (pflow)",
            VERSION,
            "OpenBSD pflow(4) NetFlow v5 / IPFIX flow export",
        )
        .depends_on("network")
        .depends_on("firewall")
        .menu(
            "Services",
            "Flow Export (pflow)",
            "/services/pflow",
            "activity",
            78,
        )
        .manpage(ManPageRef::internal("pflow", 4))
        .manpage(ManPageRef::internal("ifconfig", 8))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.pflow.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        for cmd in opnrs_services::pflow::render_pflow_commands(&config.pflow) {
            out.reloads.push(cmd);
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------- syslog

#[derive(Debug, Clone, Copy, Default)]
pub struct SyslogPlugin;

impl Plugin for SyslogPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "syslog",
            "System Logging",
            VERSION,
            "OpenBSD syslogd(8) local and remote logging configuration",
        )
        .menu("System", "System Logging", "/system/syslog", "audit", 70)
        .manpage(ManPageRef::internal("syslogd", 8))
        .manpage(ManPageRef::internal("syslog.conf", 5))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.syslog.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.artifacts.push(Artifact::text(
            "etc/opnrs/syslog.conf",
            opnrs_services::syslog::render_syslog_conf(&config.syslog),
            0o644,
            "OpenBSD syslogd(8) configuration",
        ));
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "syslogd"]));
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.syslog.enabled {
            vec![ServiceSpec::new(
                "syslogd",
                &["-f", "/etc/opnrs/syslog.conf"],
            )]
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------- monitoring

#[derive(Debug, Clone, Copy, Default)]
pub struct MonitoringPlugin;

impl Plugin for MonitoringPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "monitoring",
            "Monitoring & Alerts",
            VERSION,
            "Persistent time-series metrics, Prometheus endpoint, webhook/email alerts",
        )
        .menu("Status", "Monitoring", "/status/monitoring", "activity", 25)
        .manpage(ManPageRef::internal("vmstat", 8))
        .manpage(ManPageRef::internal("netstat", 1))
    }
}

// ---------------------------------------------------------------- AAA

#[derive(Debug, Clone, Copy, Default)]
pub struct AaaPlugin;

impl Plugin for AaaPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "aaa",
            "Authentication (AAA)",
            VERSION,
            "LDAP and RADIUS administrator authentication with group role mapping and TOTP",
        )
        .menu("System", "Authentication (AAA)", "/system/aaa", "users", 55)
        .manpage(ManPageRef::internal("login.conf", 5))
        .manpage(ManPageRef::internal("ldap.conf", 5))
    }
}

// ---------------------------------------------------------------- backup

#[derive(Debug, Clone, Copy, Default)]
pub struct BackupPlugin;

impl Plugin for BackupPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "backup",
            "Automatic Backups",
            VERSION,
            "Scheduled encrypted configuration backups with optional remote upload",
        )
        .menu(
            "System",
            "Automatic Backups",
            "/system/backup/auto",
            "backup",
            65,
        )
        .manpage(ManPageRef::internal("openssl", 1))
        .manpage(ManPageRef::internal("cron", 8))
    }
}
