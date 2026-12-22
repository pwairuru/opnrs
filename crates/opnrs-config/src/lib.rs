//! Root OPNrs configuration.
//!
//! [`Config`] is the single source of truth persisted to disk. It composes the
//! feature models owned by the `opnrs-pf`, `opnrs-net`, `opnrs-services` and
//! `opnrs-auth` crates, adds system/UI settings, validates cross-subsystem
//! references and is stored with atomic writes plus a revision history
//! ([`ConfigStore`]).
//!
//! Loading, migration, validation and storage log through the `tracing`
//! facade. Logs carry paths, versions, counts and issue codes; configuration
//! contents, password hashes and API token material are never logged.

pub mod backup;
pub mod store;
pub mod system;

pub use backup::BackupConfig;
pub use store::{ConfigStore, LoadRecovery, RecoverySource, Revision};
pub use system::{SystemConfig, Theme, TlsConfig, WebConfig};

use opnrs_auth::{ApiToken, AuthConfig, User};
use opnrs_core::error::{Error, Result};
use opnrs_core::validation::ValidationReport;
use opnrs_net::{NetworkConfig, WirelessConfig};
use opnrs_pf::{validate_firewall, FirewallConfig, NatConfig};
use opnrs_services::bgplgd::BgplgdConfig;
use opnrs_services::ftpd::FtpdConfig;
use opnrs_services::radiusd::RadiusdConfig;
use opnrs_services::rarpd::RarpdConfig;
use opnrs_services::rtrd::RtrdConfig;
use opnrs_services::spamd::SpamdConfig;
use opnrs_services::tftpd::TftpdConfig;
use opnrs_services::{
    acme::AcmeConfig, antivirus::AntivirusConfig, captiveportal::CaptivePortalConfig,
    ddns::DdnsConfig, dhcpclient::DhcpClientConfig, dhcrelay::DhcpRelayConfig, dvmrp::DvmrpConfig,
    eigrp::EigrpConfig, geoip::GeoIpConfig, ha::HaConfig, httpd::HttpdConfig,
    ifstated::IfstatedConfig, inetd::InetdConfig, ipsec::IpsecConfig, ldp::LdpConfig,
    lldpd::LldpdConfig, monitor::MonitorConfig, mrouted::MroutedConfig, npppd::NpppdConfig,
    nsd::NsdConfig, openvpn::OpenVpnConfig, pflow::PflowConfig, proxies::ProxiesConfig,
    relayd::RelaydConfig, rip::RipConfig, smtpd::SmtpdConfig, snmpd::SnmpdConfig,
    squid::SquidConfig, suricata::SuricataConfig, syslog::SyslogConfig, unwind::UnwindConfig,
    webfilter::WebFilterConfig, BgpConfig, DhcpConfig, DnsConfig, NtpConfig, OspfConfig, RadConfig,
    WireGuardConfig,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// Current configuration schema version.
pub const CONFIG_VERSION: u32 = 1;

fn default_plugins() -> Vec<String> {
    [
        "network",
        "firewall",
        "nat",
        "dhcp",
        "dns",
        "rad",
        "ntp",
        "wireguard",
        "routing",
        "ipsec",
        "relayd",
        "npppd",
        "nsd",
        "inetd",
        "ifstated",
        "dhcpclient",
        "dhcrelay",
        "httpd",
        "unwind",
        "snmpd",
        "lldpd",
        "smtpd",
        "proxies",
        "ha",
        "multiwan",
        "shaper",
        "acme",
        "ddns",
        "captiveportal",
        "pflow",
        "syslog",
        "monitoring",
        "aaa",
        "backup",
        "geoip",
        "wireless",
        "spamd",
        "radiusd",
        "tftpd",
        "rtrd",
        "bgplgd",
        "ftpd",
        "rarpd",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Plugin enablement and settings for third-party/generic plugins.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PluginsConfig {
    /// Plugin identifiers enabled in this configuration.
    pub enabled: Vec<String>,
    /// Free-form settings for plugins that do not have a typed core section.
    pub settings: BTreeMap<String, toml::Value>,
}

impl Default for PluginsConfig {
    fn default() -> Self {
        PluginsConfig {
            enabled: default_plugins(),
            settings: BTreeMap::new(),
        }
    }
}

/// Complete OPNrs configuration.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub version: u32,
    pub system: SystemConfig,
    pub web: WebConfig,
    pub network: NetworkConfig,
    pub wireless: WirelessConfig,
    pub firewall: FirewallConfig,
    pub nat: NatConfig,
    pub dhcp: DhcpConfig,
    pub dns: DnsConfig,
    pub rad: RadConfig,
    pub ntp: NtpConfig,
    pub wireguard: WireGuardConfig,
    pub bgp: BgpConfig,
    pub ospf: OspfConfig,
    pub rip: RipConfig,
    pub dvmrp: DvmrpConfig,
    pub ldp: LdpConfig,
    pub mrouted: MroutedConfig,
    pub eigrp: EigrpConfig,
    pub ipsec: IpsecConfig,
    pub relayd: RelaydConfig,
    pub npppd: NpppdConfig,
    pub nsd: NsdConfig,
    pub inetd: InetdConfig,
    pub ifstated: IfstatedConfig,
    pub dhcpclient: DhcpClientConfig,
    pub dhcrelay: DhcpRelayConfig,
    pub httpd: HttpdConfig,
    pub unwind: UnwindConfig,
    pub snmpd: SnmpdConfig,
    pub lldpd: LldpdConfig,
    pub smtpd: SmtpdConfig,
    pub proxies: ProxiesConfig,
    pub ha: HaConfig,
    pub acme: AcmeConfig,
    pub ddns: DdnsConfig,
    pub captiveportal: CaptivePortalConfig,
    pub pflow: PflowConfig,
    pub syslog: SyslogConfig,
    pub monitoring: MonitorConfig,
    pub aaa: AuthConfig,
    pub backup: BackupConfig,
    pub squid: SquidConfig,
    pub webfilter: WebFilterConfig,
    pub antivirus: AntivirusConfig,
    pub suricata: SuricataConfig,
    pub openvpn: OpenVpnConfig,
    pub geoip: GeoIpConfig,
    pub radiusd: RadiusdConfig,
    pub tftpd: TftpdConfig,
    pub ftpd: FtpdConfig,
    pub rarpd: RarpdConfig,
    pub rtrd: RtrdConfig,
    pub bgplgd: BgplgdConfig,
    pub spamd: SpamdConfig,
    /// Optional routing table / routing domain assignment for rc.d services,
    /// rendered as `<service>_rtable` in `/etc/rc.conf.local`. OpenBSD
    /// rc.subr starts the service through `route -T <rtable> exec` so daemons
    /// without a native rdomain config keyword can run in an isolated routing
    /// domain.
    #[serde(default)]
    pub service_rtables: BTreeMap<String, u8>,
    pub users: Vec<User>,
    pub api_tokens: Vec<ApiToken>,
    pub plugins: PluginsConfig,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("version", &self.version)
            .field("system", &self.system)
            .field("plugins", &self.plugins.enabled)
            .finish_non_exhaustive()
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            version: CONFIG_VERSION,
            system: SystemConfig::default(),
            web: WebConfig::default(),
            network: NetworkConfig::default(),
            wireless: WirelessConfig::default(),
            firewall: FirewallConfig::default(),
            nat: NatConfig::default(),
            dhcp: DhcpConfig::default(),
            dns: DnsConfig::default(),
            rad: RadConfig::default(),
            ntp: NtpConfig::default(),
            wireguard: WireGuardConfig::default(),
            bgp: BgpConfig::default(),
            ospf: OspfConfig::default(),
            rip: RipConfig::default(),
            dvmrp: DvmrpConfig::default(),
            ldp: LdpConfig::default(),
            mrouted: MroutedConfig::default(),
            eigrp: EigrpConfig::default(),
            ipsec: IpsecConfig::default(),
            relayd: RelaydConfig::default(),
            npppd: NpppdConfig::default(),
            nsd: NsdConfig::default(),
            inetd: InetdConfig::default(),
            ifstated: IfstatedConfig::default(),
            dhcpclient: DhcpClientConfig::default(),
            dhcrelay: DhcpRelayConfig::default(),
            httpd: HttpdConfig::default(),
            unwind: UnwindConfig::default(),
            snmpd: SnmpdConfig::default(),
            lldpd: LldpdConfig::default(),
            smtpd: SmtpdConfig::default(),
            proxies: ProxiesConfig::default(),
            ha: HaConfig::default(),
            acme: AcmeConfig::default(),
            ddns: DdnsConfig::default(),
            captiveportal: CaptivePortalConfig::default(),
            pflow: PflowConfig::default(),
            syslog: SyslogConfig::default(),
            monitoring: MonitorConfig::default(),
            aaa: AuthConfig::default(),
            backup: BackupConfig::default(),
            squid: SquidConfig::default(),
            webfilter: WebFilterConfig::default(),
            antivirus: AntivirusConfig::default(),
            suricata: SuricataConfig::default(),
            openvpn: OpenVpnConfig::default(),
            geoip: GeoIpConfig::default(),
            radiusd: RadiusdConfig::default(),
            tftpd: TftpdConfig::default(),
            ftpd: FtpdConfig::default(),
            rarpd: RarpdConfig::default(),
            rtrd: RtrdConfig::default(),
            bgplgd: BgplgdConfig::default(),
            spamd: SpamdConfig::default(),
            service_rtables: BTreeMap::new(),
            users: Vec::new(),
            api_tokens: Vec::new(),
            plugins: PluginsConfig::default(),
        }
    }
}

impl Config {
    /// Parse TOML configuration, enforcing schema version and running migrations.
    ///
    /// Parse failures are logged at warn level with only the byte span, since
    /// a TOML error message can quote lines from the configuration text.
    /// Successful loads are logged at debug level with the schema version and
    /// small object counts.
    pub fn from_toml(text: &str) -> Result<Config> {
        let cfg: Config = match toml::from_str(text) {
            Ok(cfg) => cfg,
            Err(e) => {
                tracing::warn!(
                    event = "config.parse_failed",
                    format = "toml",
                    span = ?e.span(),
                    "failed to parse configuration"
                );
                return Err(e.into());
            }
        };
        let cfg = migrate(cfg)?;
        tracing::debug!(
            event = "config.parsed",
            format = "toml",
            version = cfg.version,
            users = cfg.users.len(),
            api_tokens = cfg.api_tokens.len(),
            plugins = cfg.plugins.enabled.len(),
            "parsed configuration"
        );
        Ok(cfg)
    }

    /// Serialize as pretty TOML with a managed-file header.
    pub fn to_toml(&self) -> Result<String> {
        let body = toml::to_string_pretty(self)?;
        Ok(format!(
            "# OPNrs configuration - managed by opnrsd, manual edits are validated on load\n{body}"
        ))
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Parse JSON configuration, enforcing schema version and running migrations.
    ///
    /// Parse failures are logged at warn level with only the line and column,
    /// since a JSON error message can quote values from the input. Successful
    /// loads are logged at debug level with the schema version and counts.
    pub fn from_json(text: &str) -> Result<Config> {
        let cfg: Config = match serde_json::from_str(text) {
            Ok(cfg) => cfg,
            Err(e) => {
                tracing::warn!(
                    event = "config.parse_failed",
                    format = "json",
                    line = e.line(),
                    column = e.column(),
                    "failed to parse configuration"
                );
                return Err(e.into());
            }
        };
        let cfg = migrate(cfg)?;
        tracing::debug!(
            event = "config.parsed",
            format = "json",
            version = cfg.version,
            users = cfg.users.len(),
            api_tokens = cfg.api_tokens.len(),
            plugins = cfg.plugins.enabled.len(),
            "parsed configuration"
        );
        Ok(cfg)
    }

    /// Validate every subsystem and all cross-subsystem references.
    ///
    /// Invalid configurations log a warning with error and warning counts and
    /// the issue codes. Valid configurations with warnings log a debug count
    /// and code summary. Configuration values are not included in the logs.
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if self.version != CONFIG_VERSION {
            report.error(
                "version",
                "unsupported_version",
                format!(
                    "expected schema version {CONFIG_VERSION}, found {}",
                    self.version
                ),
            );
        }
        report.extend_prefixed("system", self.system.validate());
        report.extend_prefixed("web", self.web.validate());
        report.extend_prefixed("network", self.network.validate());
        if self.plugins.enabled.iter().any(|p| p == "wireless") {
            report.extend_prefixed("wireless", self.wireless.validate());
        }

        // Disabled plugins neither render nor validate their typed sections, so
        // an administrator can disable a plugin with a broken section config.
        let plugin_enabled = |id: &str| self.plugins.enabled.iter().any(|p| p == id);

        // Firewall + NAT validation (pf crate cross-checks aliases between them).
        if plugin_enabled("firewall") || plugin_enabled("nat") {
            report.extend_prefixed("firewall", validate_firewall(&self.firewall, &self.nat));
        }
        if plugin_enabled("dhcp") {
            report.extend_prefixed("dhcp", self.dhcp.validate());
        }
        if plugin_enabled("dns") {
            report.extend_prefixed("dns", self.dns.validate());
        }
        if plugin_enabled("rad") {
            report.extend_prefixed("rad", self.rad.validate());
        }
        if plugin_enabled("ntp") {
            report.extend_prefixed("ntp", self.ntp.validate());
        }
        if plugin_enabled("wireguard") {
            report.extend_prefixed("wireguard", self.wireguard.validate());
        }
        if plugin_enabled("routing") {
            report.extend_prefixed("bgp", self.bgp.validate());
            report.extend_prefixed("ospf", self.ospf.validate());
            report.extend_prefixed("rip", self.rip.validate());
            report.extend_prefixed("dvmrp", self.dvmrp.validate());
            report.extend_prefixed("ldp", self.ldp.validate());
            report.extend_prefixed("mrouted", self.mrouted.validate());
            report.extend_prefixed("eigrp", self.eigrp.validate());
        }
        if plugin_enabled("ipsec") {
            report.extend_prefixed("ipsec", self.ipsec.validate());
        }
        if plugin_enabled("relayd") {
            report.extend_prefixed("relayd", self.relayd.validate());
        }
        if plugin_enabled("npppd") {
            report.extend_prefixed("npppd", self.npppd.validate());
        }
        if plugin_enabled("nsd") {
            report.extend_prefixed("nsd", self.nsd.validate());
        }
        if plugin_enabled("inetd") {
            report.extend_prefixed("inetd", self.inetd.validate());
        }
        if plugin_enabled("ifstated") {
            report.extend_prefixed("ifstated", self.ifstated.validate());
        }
        if plugin_enabled("dhcpclient") {
            report.extend_prefixed("dhcpclient", self.dhcpclient.validate());
        }
        if plugin_enabled("dhcrelay") {
            report.extend_prefixed("dhcrelay", self.dhcrelay.validate());
        }
        if plugin_enabled("httpd") {
            report.extend_prefixed("httpd", self.httpd.validate());
        }
        if plugin_enabled("unwind") {
            report.extend_prefixed("unwind", self.unwind.validate());
        }
        if plugin_enabled("snmpd") {
            report.extend_prefixed("snmpd", self.snmpd.validate());
        }
        if plugin_enabled("lldpd") {
            report.extend_prefixed("lldpd", self.lldpd.validate());
        }
        if plugin_enabled("smtpd") {
            report.extend_prefixed("smtpd", self.smtpd.validate());
        }
        if plugin_enabled("proxies") {
            report.extend_prefixed("proxies", self.proxies.validate());
        }
        if plugin_enabled("ha") {
            report.extend_prefixed("ha", self.ha.validate());
        }
        if plugin_enabled("acme") {
            report.extend_prefixed("acme", self.acme.validate());
        }
        if plugin_enabled("ddns") {
            report.extend_prefixed("ddns", self.ddns.validate());
        }
        if plugin_enabled("captiveportal") {
            report.extend_prefixed("captiveportal", self.captiveportal.validate());
        }
        if plugin_enabled("pflow") {
            report.extend_prefixed("pflow", self.pflow.validate());
        }
        if plugin_enabled("syslog") {
            report.extend_prefixed("syslog", self.syslog.validate());
        }
        if plugin_enabled("monitoring") {
            report.extend_prefixed("monitoring", self.monitoring.validate());
        }
        if plugin_enabled("aaa") {
            report.extend_prefixed("aaa", self.aaa.validate());
        }
        if plugin_enabled("backup") {
            report.extend_prefixed("backup", self.backup.validate());
        }
        if plugin_enabled("squid") {
            report.extend_prefixed("squid", self.squid.validate());
        }
        if plugin_enabled("webfilter") {
            report.extend_prefixed("webfilter", self.webfilter.validate());
            if self.webfilter.enabled {
                if !plugin_enabled("squid") || !self.squid.enabled {
                    report.warning(
                        "webfilter.enabled",
                        "squid_disabled",
                        "web filtering requires the Squid plugin and an enabled Squid proxy to take effect",
                    );
                }
                if self.webfilter.require_authentication && self.squid.proxy_users.is_empty() {
                    report.error(
                        "webfilter.require_authentication",
                        "proxy_users_required",
                        "authentication-required web filtering needs at least one Squid proxy user",
                    );
                }
                if plugin_enabled("firewall") {
                    for (i, policy) in self.webfilter.policies.iter().enumerate() {
                        if let Some(schedule) = &policy.schedule {
                            if !self.firewall.schedules.iter().any(|s| &s.name == schedule) {
                                report.error(
                                    format!("webfilter.policies[{i}].schedule"),
                                    "unknown_schedule",
                                    format!(
                                        "web filter policy schedule `{schedule}` is not defined in firewall.schedules"
                                    ),
                                );
                            }
                        }
                    }
                }
                for (i, policy) in self.webfilter.policies.iter().enumerate() {
                    match &policy.subject {
                        opnrs_services::webfilter::PolicySubject::User(user)
                            if !self.squid.proxy_users.iter().any(|proxy_user| {
                                proxy_user.username.eq_ignore_ascii_case(user)
                            }) =>
                        {
                            report.error(
                                format!("webfilter.policies[{i}].subject"),
                                "unknown_proxy_user",
                                format!(
                                    "web filter policy user `{user}` is not defined in squid.proxy_users"
                                ),
                            );
                        }
                        opnrs_services::webfilter::PolicySubject::Group(group)
                            if !self.squid.proxy_users.iter().any(|proxy_user| {
                                proxy_user
                                    .groups
                                    .iter()
                                    .any(|g| g.eq_ignore_ascii_case(group))
                            }) =>
                        {
                            report.error(
                                format!("webfilter.policies[{i}].subject"),
                                "unknown_proxy_group",
                                format!(
                                    "web filter policy group `{group}` has no members in squid.proxy_users"
                                ),
                            );
                        }
                        _ => {}
                    }
                }
            }
        }
        if plugin_enabled("antivirus") {
            report.extend_prefixed("antivirus", self.antivirus.validate());
            if self.antivirus.enabled && (!plugin_enabled("squid") || !self.squid.enabled) {
                report.warning(
                    "antivirus.enabled",
                    "squid_disabled",
                    "antivirus scanning requires the Squid plugin and an enabled Squid proxy",
                );
            }
        }
        if plugin_enabled("suricata") {
            report.extend_prefixed("suricata", self.suricata.validate());
        }
        if plugin_enabled("openvpn") {
            report.extend_prefixed("openvpn", self.openvpn.validate());
        }
        if plugin_enabled("geoip") {
            report.extend_prefixed("geoip", self.geoip.validate());
        }
        if plugin_enabled("radiusd") {
            report.extend_prefixed("radiusd", self.radiusd.validate());
        }
        if plugin_enabled("tftpd") {
            report.extend_prefixed("tftpd", self.tftpd.validate());
        }
        if plugin_enabled("ftpd") {
            report.extend_prefixed("ftpd", self.ftpd.validate());
        }
        if plugin_enabled("rarpd") {
            report.extend_prefixed("rarpd", self.rarpd.validate());
            if self.rarpd.enabled && self.rarpd.check_tftp {
                let tftpd_active = plugin_enabled("tftpd") && self.tftpd.enabled;
                if !tftpd_active || !self.tftpd.validate().is_valid() {
                    report.error(
                        "rarpd.check_tftp",
                        "tftpd_required",
                        "rarpd check_tftp (-t) requires the tftpd plugin and an enabled TFTP server",
                    );
                }
            }
        }
        if plugin_enabled("rtrd") {
            report.extend_prefixed("rtrd", self.rtrd.validate());
        }
        if plugin_enabled("bgplgd") {
            report.extend_prefixed("bgplgd", self.bgplgd.validate());
        }
        if plugin_enabled("spamd") {
            report.extend_prefixed("spamd", self.spamd.validate());
        }

        // Cross-subsystem routing domain / rtable references. The network
        // section validates its own device and route assignments; daemons and
        // pf rules referencing a non-default routing domain must use one that
        // is defined and enabled in network.rdomains.
        let enabled_rdomains: HashSet<u8> = self
            .network
            .rdomains
            .iter()
            .filter(|rdomain| rdomain.enabled)
            .map(|rdomain| rdomain.id)
            .collect();
        let check_rdomain_ref = |report: &mut ValidationReport, path: String, id: Option<u8>| {
            if let Some(id) = id {
                if id != 0 && !enabled_rdomains.contains(&id) {
                    report.error(
                        path,
                        "unknown_rdomain",
                        format!(
                            "routing domain {id} is not defined and enabled in network.rdomains"
                        ),
                    );
                }
            }
        };
        if plugin_enabled("routing") {
            check_rdomain_ref(&mut report, "bgp.rtable".into(), self.bgp.rtable);
            check_rdomain_ref(&mut report, "ospf.rdomain".into(), self.ospf.rdomain);
            check_rdomain_ref(&mut report, "rip.rdomain".into(), self.rip.rdomain);
            check_rdomain_ref(&mut report, "eigrp.rdomain".into(), self.eigrp.rdomain);
            check_rdomain_ref(&mut report, "ldp.rdomain".into(), self.ldp.rdomain);
        }
        if plugin_enabled("wireguard") {
            for (i, iface) in self.wireguard.interfaces.iter().enumerate() {
                check_rdomain_ref(
                    &mut report,
                    format!("wireguard.interfaces[{i}].rtable"),
                    iface.rtable,
                );
            }
        }
        if plugin_enabled("relayd") {
            for (i, router) in self.relayd.routers.iter().enumerate() {
                check_rdomain_ref(
                    &mut report,
                    format!("relayd.routers[{i}].rtable"),
                    router.rtable,
                );
            }
        }
        if plugin_enabled("firewall") {
            for (i, rule) in self.firewall.rules.iter().enumerate() {
                check_rdomain_ref(
                    &mut report,
                    format!("firewall.rules[{i}].rdomain"),
                    rule.rdomain,
                );
                check_rdomain_ref(
                    &mut report,
                    format!("firewall.rules[{i}].rtable"),
                    rule.rtable,
                );
            }
        }

        for (service, rtable) in &self.service_rtables {
            let valid_name = {
                let bytes = service.as_bytes();
                !bytes.is_empty()
                    && bytes.len() <= 32
                    && bytes[0].is_ascii_lowercase()
                    && bytes[1..]
                        .iter()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
            };
            if !valid_name {
                report.error(
                    format!("service_rtables.{service}"),
                    "invalid_service_name",
                    "service_rtables keys must be valid rc.d service names",
                );
            }
            if *rtable == 0 {
                report.error(
                    format!("service_rtables.{service}"),
                    "invalid_rtable",
                    "service_rtables values must be between 1 and 255 (0 is the default table)",
                );
            }
            if !self
                .network
                .rdomains
                .iter()
                .any(|rdomain| rdomain.enabled && rdomain.id == *rtable)
            {
                report.error(
                    format!("service_rtables.{service}"),
                    "unknown_rdomain",
                    format!(
                        "service_rtables references routing domain {rtable}, which is not defined and enabled in network.rdomains"
                    ),
                );
            }
        }

        // Users: unique ids/usernames + at least one active admin when any user
        // exists. An empty list is allowed here for bootstrap/default
        // construction; persisted configurations are checked with
        // `validate_installed` at the store boundary.
        let mut seen_ids = HashSet::new();
        let mut seen_names = HashSet::new();
        let mut active_admins = 0usize;
        for (i, user) in self.users.iter().enumerate() {
            let base = format!("users[{i}]");
            if !seen_ids.insert(user.id.clone()) {
                report.error(
                    format!("{base}.id"),
                    "duplicate_id",
                    "user id is not unique",
                );
            }
            let lower = user.username.to_ascii_lowercase();
            if !seen_names.insert(lower) {
                report.error(
                    format!("{base}.username"),
                    "duplicate_username",
                    "username is not unique",
                );
            }
            report.extend_prefixed(&base, user.validate());
            if !user.disabled && user.role == opnrs_auth::Role::Admin {
                active_admins += 1;
            }
        }
        if !self.users.is_empty() && active_admins == 0 {
            report.error(
                "users",
                "no_active_admin",
                "at least one enabled administrator is required",
            );
        }

        // API tokens.
        let mut token_ids = HashSet::new();
        let mut token_names = HashSet::new();
        for (i, token) in self.api_tokens.iter().enumerate() {
            let base = format!("api_tokens[{i}]");
            if !token_ids.insert(token.id.clone()) {
                report.error(
                    format!("{base}.id"),
                    "duplicate_id",
                    "token id is not unique",
                );
            }
            if token.name.trim().is_empty() || token.name.len() > 48 {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    "token name must be 1-48 characters",
                );
            }
            if !token_names.insert(token.name.clone()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    "token name is not unique",
                );
            }
            if token.token_hash.len() != 64
                || !token.token_hash.chars().all(|c| c.is_ascii_hexdigit())
            {
                report.error(
                    format!("{base}.token_hash"),
                    "invalid_hash",
                    "token hash must be 64 hexadecimal characters (SHA-256)",
                );
            }
            if let Some(exp) = token.expires_at {
                if token.created_at != 0 && exp <= token.created_at {
                    report.error(
                        format!("{base}.expires_at"),
                        "invalid_expiry",
                        "token expiry must be after creation time",
                    );
                }
            }
        }

        // Plugins list.
        let mut plugin_ids = HashSet::new();
        for (i, id) in self.plugins.enabled.iter().enumerate() {
            if !valid_plugin_id(id) {
                report.error(
                    format!("plugins.enabled[{i}]"),
                    "invalid_plugin_id",
                    format!("invalid plugin id: {id}"),
                );
            }
            if !plugin_ids.insert(id.as_str()) {
                report.error(
                    format!("plugins.enabled[{i}]"),
                    "duplicate_plugin",
                    format!("plugin {id} is listed more than once"),
                );
            }
        }

        // Cross-subsystem checks.
        self.cross_validate(&mut report);

        let errors = report.error_count();
        let warnings = report.warning_count();
        if errors > 0 {
            let codes: Vec<&str> = report.errors().map(|issue| issue.code.as_str()).collect();
            tracing::warn!(
                event = "config.validation_failed",
                errors = errors,
                warnings = warnings,
                codes = ?codes,
                "configuration validation failed"
            );
        } else if warnings > 0 {
            let codes: Vec<&str> = report.warnings().map(|issue| issue.code.as_str()).collect();
            tracing::debug!(
                event = "config.validation_warned",
                warnings = warnings,
                codes = ?codes,
                "configuration validation produced warnings"
            );
        }
        report
    }

    /// Return true when at least one enabled administrator exists.
    pub fn has_active_admin(&self) -> bool {
        self.users
            .iter()
            .any(|user| !user.disabled && user.role == opnrs_auth::Role::Admin)
    }

    /// Validation for a persisted installation: like [`Config::validate`] but
    /// also rejects an empty user list.
    ///
    /// [`Config::validate`] allows zero users so a fresh bootstrap
    /// configuration (such as `Config::default()`) can be constructed before
    /// the initial administrator is created. Saves of existing configurations,
    /// imports, backup restores and revision rollbacks must enforce the
    /// last-admin invariant with this stricter check.
    pub fn validate_installed(&self) -> ValidationReport {
        let mut report = self.validate();
        if self.users.is_empty() {
            report.error(
                "users",
                "no_active_admin",
                "at least one enabled administrator is required",
            );
        }
        report
    }

    /// Check only the persisted-installation active-admin invariant.
    pub fn validate_active_admin(&self) -> ValidationReport {
        let mut report = ValidationReport::new();
        if !self.has_active_admin() {
            report.error(
                "users",
                "no_active_admin",
                "at least one enabled administrator is required",
            );
        }
        report
    }

    fn cross_validate(&self, report: &mut ValidationReport) {
        let devices = self.device_names();

        // DHCP interfaces must exist and carry a static IPv4 address inside the subnet.
        if self.dhcp.enabled {
            for (i, iface) in self.dhcp.interfaces.iter().enumerate() {
                let path = format!("dhcp.interfaces[{i}].interface");
                match self.device_ipv4(&iface.interface) {
                    None => report.error(
                        path,
                        "unknown_interface",
                        format!(
                            "interface `{}` is not configured in network",
                            iface.interface
                        ),
                    ),
                    Some(cfg) => {
                        if cfg.mode != opnrs_net::Ipv4Mode::Static {
                            report.error(
                                path,
                                "interface_not_static",
                                "DHCP server requires a static IPv4 address on the interface",
                            );
                        } else if let (Some(addr), Some(bits)) = (cfg.address, cfg.subnet_bits) {
                            if !ipv4_in_subnet(addr, iface.subnet, iface.subnet_bits)
                                || bits != iface.subnet_bits
                                || !ipv4_in_subnet(iface.subnet, iface.subnet, bits)
                            {
                                report.error(
                                    path,
                                    "subnet_mismatch",
                                    "interface IPv4 subnet does not match the DHCP subnet",
                                );
                            }
                        }
                    }
                }
            }
        }

        // Router advertisements need configured interfaces.
        if self.rad.enabled {
            for (i, iface) in self.rad.interfaces.iter().enumerate() {
                if !devices.contains(&iface.interface) {
                    report.error(
                        format!("rad.interfaces[{i}].interface"),
                        "unknown_interface",
                        format!(
                            "interface `{}` is not configured in network",
                            iface.interface
                        ),
                    );
                }
            }
        }

        // OSPF interfaces must exist.
        if self.ospf.enabled {
            for (i, area) in self.ospf.areas.iter().enumerate() {
                for (j, iface) in area.interfaces.iter().enumerate() {
                    if !devices.contains(&iface.name) {
                        report.error(
                            format!("ospf.areas[{i}].interfaces[{j}].name"),
                            "unknown_interface",
                            format!("interface `{}` is not configured in network", iface.name),
                        );
                    }
                }
            }
        }

        // Routing daemon interface references must exist in network config.
        if self.rip.enabled {
            for (i, iface) in self.rip.interfaces.iter().enumerate() {
                if !devices.contains(&iface.name) {
                    report.error(
                        format!("rip.interfaces[{i}].name"),
                        "unknown_interface",
                        format!("interface `{}` is not configured in network", iface.name),
                    );
                }
            }
            for (i, name) in self.rip.ipv6_ignore_interfaces.iter().enumerate() {
                if !devices.contains(name) {
                    report.error(
                        format!("rip.ipv6_ignore_interfaces[{i}]"),
                        "unknown_interface",
                        format!("interface `{name}` is not configured in network"),
                    );
                }
            }
        }
        if self.dvmrp.enabled {
            for (i, iface) in self.dvmrp.interfaces.iter().enumerate() {
                if !devices.contains(&iface.name) {
                    report.error(
                        format!("dvmrp.interfaces[{i}].name"),
                        "unknown_interface",
                        format!("interface `{}` is not configured in network", iface.name),
                    );
                }
            }
        }
        if self.mrouted.enabled {
            for (i, iface) in self.mrouted.interfaces.iter().enumerate() {
                if !devices.contains(&iface.name) {
                    report.error(
                        format!("mrouted.interfaces[{i}].name"),
                        "unknown_interface",
                        format!("interface `{}` is not configured in network", iface.name),
                    );
                }
            }
        }
        if self.dvmrp.enabled && self.mrouted.enabled {
            report.error(
                "mrouted",
                "multicast_conflict",
                "dvmrpd and mrouted both implement IPv4 DVMRP; enable only one",
            );
        }
        if self.ldp.enabled {
            for (i, iface) in self.ldp.ipv4_interfaces.iter().enumerate() {
                if !devices.contains(&iface.name) {
                    report.error(
                        format!("ldp.ipv4_interfaces[{i}]"),
                        "unknown_interface",
                        format!("interface `{}` is not configured in network", iface.name),
                    );
                }
            }
            for (i, iface) in self.ldp.ipv6_interfaces.iter().enumerate() {
                if !devices.contains(&iface.name) {
                    report.error(
                        format!("ldp.ipv6_interfaces[{i}]"),
                        "unknown_interface",
                        format!("interface `{}` is not configured in network", iface.name),
                    );
                }
            }
        }
        if self.eigrp.enabled {
            for (i, name) in self.eigrp.ipv4_interfaces.iter().enumerate() {
                if !devices.contains(name) {
                    report.error(
                        format!("eigrp.ipv4_interfaces[{i}]"),
                        "unknown_interface",
                        format!("interface `{name}` is not configured in network"),
                    );
                }
            }
            for (i, name) in self.eigrp.ipv6_interfaces.iter().enumerate() {
                if !devices.contains(name) {
                    report.error(
                        format!("eigrp.ipv6_interfaces[{i}]"),
                        "unknown_interface",
                        format!("interface `{name}` is not configured in network"),
                    );
                }
            }
        }

        // WireGuard names must not collide with network devices.
        for (i, wg) in self.wireguard.interfaces.iter().enumerate() {
            if devices.contains(&wg.name) {
                report.error(
                    format!("wireguard.interfaces[{i}].name"),
                    "interface_conflict",
                    format!(
                        "WireGuard interface `{}` collides with a network device",
                        wg.name
                    ),
                );
            }
        }

        // Warnings when firewall/NAT reference interfaces not present in network config.
        if !devices.is_empty() {
            for (i, rule) in self.firewall.rules.iter().enumerate() {
                if rule.enabled && rule.rdomain.is_none() && !devices.contains(&rule.interface) {
                    report.warning(
                        format!("firewall.rules[{i}].interface"),
                        "unknown_interface",
                        format!(
                            "interface `{}` is not configured in network",
                            rule.interface
                        ),
                    );
                }
            }
            for (i, pf) in self.nat.port_forwards.iter().enumerate() {
                if pf.enabled && !devices.contains(&pf.interface) {
                    report.warning(
                        format!("firewall.nat.port_forwards[{i}].interface"),
                        "unknown_interface",
                        format!("interface `{}` is not configured in network", pf.interface),
                    );
                }
            }
            for (i, out) in self.nat.outbound.iter().enumerate() {
                if out.enabled && !devices.contains(&out.interface) {
                    report.warning(
                        format!("firewall.nat.outbound[{i}].interface"),
                        "unknown_interface",
                        format!("interface `{}` is not configured in network", out.interface),
                    );
                }
            }
        }
        // Multi-WAN rule gateway/reply_to references must resolve to an
        // enabled gateway or gateway group. The renderer omits unresolved and
        // disabled route targets, so reject them during validation instead of
        // silently dropping route-to/reply-to clauses.
        for (i, rule) in self.firewall.rules.iter().enumerate() {
            for (field, value) in [
                ("gateway", rule.gateway.as_deref()),
                ("reply_to", rule.reply_to.as_deref()),
            ] {
                let Some(name) = value else {
                    continue;
                };
                if name.is_empty() {
                    continue;
                }
                let mut found = false;
                let mut enabled = false;
                for gw in &self.network.gateways {
                    if gw.name == name || gw.id.as_str() == name {
                        found = true;
                        enabled |= gw.enabled;
                    }
                }
                for group in &self.network.gateway_groups {
                    if group.name == name || group.id.as_str() == name {
                        found = true;
                        enabled |= group.enabled;
                    }
                }
                let path = format!("firewall.rules[{i}].{field}");
                if !found {
                    report.error(
                        &path,
                        "unknown_gateway",
                        format!("gateway/group `{name}` is not configured in network"),
                    );
                } else if !enabled {
                    report.error(
                        &path,
                        "disabled_gateway",
                        format!("gateway/group `{name}` is disabled"),
                    );
                }
                if !self.plugins.enabled.iter().any(|p| p == "multiwan") {
                    report.error(
                        &path,
                        "multiwan_plugin_required",
                        "rule gateway selection requires the multiwan plugin",
                    );
                }
            }
        }
        // CARP and pfsync references and device conflicts.
        let net_devices: HashSet<String> = self.network.all_device_names().into_iter().collect();
        let ha_enabled = self.plugins.enabled.iter().any(|p| p == "ha");
        for (i, carp) in self.ha.carp.iter().enumerate().filter(|_| ha_enabled) {
            if carp.enabled && !net_devices.contains(&carp.parent) {
                report.error(
                    format!("ha.carp[{i}].parent"),
                    "unknown_interface",
                    format!("interface `{}` is not configured in network", carp.parent),
                );
            }
            if net_devices.contains(&carp.device) {
                report.error(
                    format!("ha.carp[{i}].device"),
                    "interface_conflict",
                    format!(
                        "CARP device `{}` collides with a network device",
                        carp.device
                    ),
                );
            }
        }
        if ha_enabled && self.ha.pfsync.enabled {
            if let Some(syncdev) = &self.ha.pfsync.syncdev {
                if !net_devices.contains(syncdev) {
                    report.error(
                        "ha.pfsync.syncdev",
                        "unknown_interface",
                        format!("interface `{syncdev}` is not configured in network"),
                    );
                }
            }
        }
        let wireless_enabled = self.plugins.enabled.iter().any(|p| p == "wireless");
        for (i, radio) in self.wireless.radios.iter().enumerate() {
            if radio.enabled && !wireless_enabled {
                report.error(
                    format!("wireless.radios[{i}]"),
                    "wireless_plugin_required",
                    "enabled wireless radios require the wireless plugin",
                );
            }
            if radio.enabled && net_devices.contains(&radio.interface) {
                report.error(
                    format!("wireless.radios[{i}].interface"),
                    "interface_conflict",
                    format!(
                        "wireless interface `{}` collides with a network device",
                        radio.interface
                    ),
                );
            }
        }
        if self.captiveportal.enabled && self.plugins.enabled.iter().any(|p| p == "captiveportal") {
            for (i, iface) in self.captiveportal.interfaces.iter().enumerate() {
                if !net_devices.contains(iface) {
                    report.error(
                        format!("captiveportal.interfaces[{i}]"),
                        "unknown_interface",
                        format!("interface `{iface}` is not configured in network"),
                    );
                }
            }
        }
        if self.plugins.enabled.iter().any(|p| p == "squid") && self.squid.enabled {
            for (i, iface) in self.squid.transparent_interfaces.iter().enumerate() {
                if !net_devices.contains(iface) {
                    report.error(
                        format!("squid.transparent_interfaces[{i}]"),
                        "unknown_interface",
                        format!("interface `{iface}` is not configured in network"),
                    );
                }
            }
        }
        if self.plugins.enabled.iter().any(|p| p == "suricata") && self.suricata.enabled {
            for (i, iface) in self.suricata.interfaces.iter().enumerate() {
                if !net_devices.contains(iface) {
                    report.error(
                        format!("suricata.interfaces[{i}]"),
                        "unknown_interface",
                        format!("interface `{iface}` is not configured in network"),
                    );
                }
            }
        }
        if self.plugins.enabled.iter().any(|p| p == "geoip") && self.geoip.enabled {
            let has_geoip_alias = self
                .firewall
                .aliases
                .iter()
                .any(|a| a.enabled && a.kind == opnrs_pf::AliasKind::GeoIp);
            if !has_geoip_alias {
                report.warning(
                    "geoip.aliases",
                    "no_geoip_aliases",
                    "GeoIP is enabled but no enabled GeoIP alias exists in the firewall aliases",
                );
            }
        }
        for (i, alias) in self.firewall.aliases.iter().enumerate() {
            if alias.kind == opnrs_pf::AliasKind::GeoIp
                && !self.plugins.enabled.iter().any(|p| p == "geoip")
            {
                report.error(
                    format!("firewall.aliases[{i}].kind"),
                    "geoip_plugin_required",
                    "GeoIP aliases require the geoip plugin",
                );
            }
        }
    }

    /// All configured network device names (interfaces, VLANs, bridges,
    /// trunks, PPPoE interfaces, tunnels and CARP interfaces).
    pub fn device_names(&self) -> HashSet<String> {
        let mut set: HashSet<String> = self.network.all_device_names().into_iter().collect();
        if self.plugins.enabled.iter().any(|p| p == "ha") {
            for name in self.ha.carp_device_names() {
                set.insert(name);
            }
        }
        if self.plugins.enabled.iter().any(|p| p == "wireless") {
            for radio in self.wireless.radios.iter().filter(|r| r.enabled) {
                set.insert(radio.interface.clone());
            }
        }
        set
    }

    /// Return the IPv4 configuration of a network device, if present.
    pub fn device_ipv4(&self, name: &str) -> Option<&opnrs_net::Ipv4Config> {
        if let Some(i) = self.network.interfaces.iter().find(|i| i.name == name) {
            return Some(&i.ipv4);
        }
        if let Some(v) = self.network.vlans.iter().find(|v| v.device == name) {
            return Some(&v.ipv4);
        }
        if let Some(b) = self.network.bridges.iter().find(|b| b.device == name) {
            return Some(&b.ipv4);
        }
        if let Some(t) = self.network.trunks.iter().find(|t| t.device == name) {
            return Some(&t.ipv4);
        }
        if let Some(t) = self.network.tunnels.iter().find(|t| t.device == name) {
            return Some(&t.ipv4);
        }
        if self.plugins.enabled.iter().any(|p| p == "wireless") {
            if let Some(r) = self.wireless.radios.iter().find(|r| r.interface == name) {
                return Some(&r.ipv4);
            }
        }
        None
    }
}

fn ipv4_in_subnet(addr: std::net::Ipv4Addr, subnet: std::net::Ipv4Addr, bits: u8) -> bool {
    if bits == 0 || bits > 32 {
        return false;
    }
    let mask: u32 = if bits == 32 {
        u32::MAX
    } else {
        !0u32 << (32 - bits)
    };
    (u32::from(addr) & mask) == (u32::from(subnet) & mask)
}

fn valid_plugin_id(id: &str) -> bool {
    let mut chars = id.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() => {}
        _ => return false,
    }
    id.len() <= 32
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

fn migrate(mut cfg: Config) -> Result<Config> {
    if cfg.version > CONFIG_VERSION {
        tracing::warn!(
            event = "config.migration_unsupported",
            version = cfg.version,
            supported = CONFIG_VERSION,
            "configuration version is newer than supported"
        );
        return Err(Error::Config(format!(
            "configuration version {} is newer than supported version {CONFIG_VERSION}",
            cfg.version
        )));
    }
    while cfg.version < CONFIG_VERSION {
        match cfg.version {
            0 => {
                // Version 1 is the initial schema; version 0 files only lacked the version field.
                let from_version = cfg.version;
                cfg.version = 1;
                tracing::info!(
                    event = "config.migrated",
                    from_version = from_version,
                    to_version = cfg.version,
                    "migrated configuration schema"
                );
            }
            other => {
                tracing::warn!(
                    event = "config.migration_missing",
                    version = other,
                    target = CONFIG_VERSION,
                    "no migration path for configuration version"
                );
                return Err(Error::Config(format!(
                    "no migration path from configuration version {other}"
                )));
            }
        }
    }
    Ok(cfg)
}
