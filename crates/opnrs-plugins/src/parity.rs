//! Package-backed parity plugins (Squid, Suricata, OpenVPN) and GeoIP tables.

use crate::{ManPageRef, Plugin, PluginInfo, PluginRegistry, ServiceSpec};
use opnrs_config::Config;
use opnrs_core::artifact::{Artifact, RenderOutput};
use opnrs_core::error::{Error, Result};
use opnrs_core::exec::CommandSpec;
use opnrs_pf::AliasKind;

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn register_all(registry: &mut PluginRegistry) -> Result<()> {
    use std::sync::Arc;
    registry.register(Arc::new(SquidPlugin))?;
    registry.register(Arc::new(SuricataPlugin))?;
    registry.register(Arc::new(OpenVpnPlugin))?;
    registry.register(Arc::new(GeoIpPlugin))?;
    registry.register(Arc::new(WirelessPlugin))?;
    Ok(())
}

// ---------------------------------------------------------------- Squid

#[derive(Debug, Clone, Copy, Default)]
pub struct SquidPlugin;

impl Plugin for SquidPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "squid",
            "Squid Proxy",
            VERSION,
            "Squid HTTP proxy with ACLs, caching and optional transparent interception",
        )
        .depends_on("network")
        .depends_on("firewall")
        .requires_package("squid")
        .menu("Services", "Squid Proxy", "/services/squid", "globe", 24)
        .manpage(ManPageRef::external("squid", 8).with_url("https://www.squid-cache.org/Doc/man/"))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.squid.enabled {
            return Ok(RenderOutput::new());
        }
        let webfilter = (config.webfilter.enabled
            && config
                .plugins
                .enabled
                .iter()
                .any(|plugin| plugin == "webfilter"))
        .then_some(&config.webfilter);
        let antivirus = (config.antivirus.enabled
            && config
                .plugins
                .enabled
                .iter()
                .any(|plugin| plugin == "antivirus"))
        .then_some(&config.antivirus);
        let mut out = RenderOutput::new();
        out.artifacts.push(Artifact::text(
            "etc/opnrs/squid.conf",
            opnrs_services::squid::render_squid_conf_full(&config.squid, webfilter, antivirus),
            0o644,
            "Squid HTTP proxy configuration",
        ));
        if !config.squid.proxy_users.is_empty() {
            out.artifacts.push(Artifact::text(
                "etc/opnrs/squid_users",
                opnrs_services::squid::render_squid_users(&config.squid),
                0o644,
                "Squid proxy authentication users (APR1-MD5 crypt hashes)",
            ));
        }
        out.validators.push(CommandSpec::new("squid").args([
            "-k",
            "parse",
            "-f",
            "@ROOT@/etc/opnrs/squid.conf",
        ]));
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "squid"]));
        Ok(out)
    }

    fn pf_anchor(&self, config: &Config) -> Result<Option<(String, String)>> {
        if !config.squid.transparent_enabled() {
            return Ok(None);
        }
        Ok(Some((
            opnrs_pf::anchor_name("squid"),
            opnrs_services::squid::render_squid_anchor(&config.squid),
        )))
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.squid.enabled {
            vec![ServiceSpec::new("squid", &["-f", "/etc/opnrs/squid.conf"])]
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------- Suricata

#[derive(Debug, Clone, Copy, Default)]
pub struct SuricataPlugin;

impl Plugin for SuricataPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "suricata",
            "Suricata IDS",
            VERSION,
            "Suricata network intrusion detection with EVE JSON alerts",
        )
        .depends_on("network")
        .depends_on("firewall")
        .requires_package("suricata")
        .menu(
            "Services",
            "Suricata IDS",
            "/services/suricata",
            "shield",
            26,
        )
        .manpage(
            ManPageRef::external("suricata", 1).with_url("https://docs.suricata.io/en/latest/"),
        )
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.suricata.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.artifacts.push(Artifact::text(
            "etc/opnrs/suricata.yaml",
            opnrs_services::suricata::render_suricata_yaml(&config.suricata),
            0o644,
            "Suricata IDS/IPS configuration",
        ));
        out.validators.push(CommandSpec::new("suricata").args([
            "-T",
            "-c",
            "@ROOT@/etc/opnrs/suricata.yaml",
        ]));
        out.reloads
            .push(CommandSpec::new("rcctl").args(["restart", "suricata"]));
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if config.suricata.enabled {
            vec![ServiceSpec::new(
                "suricata",
                &["-c", "/etc/opnrs/suricata.yaml", "--pcap"],
            )]
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------- OpenVPN

#[derive(Debug, Clone, Copy, Default)]
pub struct OpenVpnPlugin;

impl Plugin for OpenVpnPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "openvpn",
            "OpenVPN",
            VERSION,
            "OpenVPN TLS VPN servers and clients with per-instance rc.d services",
        )
        .depends_on("network")
        .requires_package("openvpn")
        .menu("VPN", "OpenVPN", "/vpn/openvpn", "lock", 25)
        .manpage(ManPageRef::internal("openvpn", 8))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.openvpn.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        for inst in config.openvpn.enabled_instances() {
            let conf_path = format!("etc/opnrs/openvpn/{}.conf", inst.name);
            if inst.has_secret() {
                out.artifacts.push(Artifact::private(
                    &conf_path,
                    opnrs_services::openvpn::render_instance_conf(inst),
                    "OpenVPN instance configuration (contains auth-user-pass reference)",
                ));
            } else {
                out.artifacts.push(Artifact::text(
                    &conf_path,
                    opnrs_services::openvpn::render_instance_conf(inst),
                    0o644,
                    "OpenVPN instance configuration",
                ));
            }
            if let Some(auth) = opnrs_services::openvpn::render_instance_auth(inst) {
                out.artifacts.push(Artifact::private(
                    format!("etc/opnrs/openvpn/{}.auth", inst.name),
                    auth,
                    "OpenVPN auth-user-pass credentials",
                ));
            }
            let service = inst.rc_service_name();
            out.artifacts.push(Artifact::script(
                format!("etc/rc.d/{service}"),
                opnrs_services::openvpn::render_rc_script(inst),
                format!("OpenVPN rc.d service for {}", inst.name),
            ));
            out.validators.push(CommandSpec::new("openvpn").args([
                "--config",
                &format!("@ROOT@/etc/opnrs/openvpn/{}.conf", inst.name),
                "--test-crypto",
            ]));
            out.reloads
                .push(CommandSpec::new("rcctl").args(["restart", &service]));
        }
        Ok(out)
    }

    fn services(&self, config: &Config) -> Vec<ServiceSpec> {
        if !config.openvpn.enabled {
            return Vec::new();
        }
        config
            .openvpn
            .enabled_instances()
            .map(|inst| ServiceSpec::new(inst.rc_service_name(), &[]))
            .collect()
    }
}

// ---------------------------------------------------------------- GeoIP

#[derive(Debug, Clone, Copy, Default)]
pub struct GeoIpPlugin;

impl Plugin for GeoIpPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "geoip",
            "GeoIP",
            VERSION,
            "Country IP tables populated from local GeoLite2 or simple CSV exports",
        )
        .depends_on("firewall")
        .menu("Firewall", "GeoIP", "/firewall/geoip", "globe", 48)
        .manpage(ManPageRef::internal("pf.conf", 5))
        .manpage(ManPageRef::internal("pfctl", 8))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.geoip.enabled {
            return Ok(RenderOutput::new());
        }
        let aliases: Vec<(String, Vec<String>)> = config
            .firewall
            .aliases
            .iter()
            .filter(|a| a.enabled && a.kind == AliasKind::GeoIp)
            .map(|a| (a.name.clone(), a.content.clone()))
            .collect();
        if aliases.is_empty() {
            return Ok(RenderOutput::new());
        }
        let all =
            opnrs_services::geoip::load_country_networks(&config.geoip).map_err(Error::Config)?;
        let mut out = RenderOutput::new();
        for (name, countries) in aliases {
            if !opnrs_pf::alias::is_valid_alias_name(&name) {
                return Err(Error::InvalidInput(format!(
                    "invalid GeoIP alias name `{name}`"
                )));
            }
            let (content, count) = opnrs_services::geoip::render_country_table(&countries, &all);
            if count == 0 {
                out.warnings.push(format!(
                    "GeoIP alias {name} matched no networks for countries {}",
                    countries.join(",")
                ));
            }
            out.artifacts.push(Artifact::text(
                format!("var/db/opnrs/geoip/{name}.txt"),
                content,
                0o644,
                format!("GeoIP table entries for alias {name}"),
            ));
            out.reloads.push(CommandSpec::new("pfctl").args([
                "-t",
                &name,
                "-T",
                "replace",
                "-f",
                &format!("@ROOT@/var/db/opnrs/geoip/{name}.txt"),
            ]));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------- Wireless AP

#[derive(Debug, Clone, Copy, Default)]
pub struct WirelessPlugin;

impl Plugin for WirelessPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "wireless",
            "Wireless Access Point",
            VERSION,
            "OpenBSD wlan(4) hostap access points with WPA1/WPA2 PSK",
        )
        .depends_on("network")
        .menu(
            "Interfaces",
            "Wireless Access Point",
            "/interfaces/wireless",
            "radio",
            45,
        )
        .manpage(ManPageRef::internal("ifconfig", 8))
        .manpage(ManPageRef::internal("wlan", 4))
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        if !config.wireless.enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        for radio in config.wireless.radios.iter().filter(|r| r.enabled) {
            let body = opnrs_net::render_radio_hostname(radio);
            if radio.has_secret() {
                out.artifacts.push(Artifact::private(
                    format!("etc/hostname.{}", radio.interface),
                    body,
                    format!(
                        "OpenBSD wireless access point configuration for {}",
                        radio.interface
                    ),
                ));
            } else {
                out.artifacts.push(Artifact::text(
                    format!("etc/hostname.{}", radio.interface),
                    body,
                    0o644,
                    format!(
                        "OpenBSD wireless access point configuration for {}",
                        radio.interface
                    ),
                ));
            }
            for cmd in opnrs_net::render_radio_commands(radio) {
                out.reloads.push(cmd);
            }
        }
        Ok(out)
    }
}
