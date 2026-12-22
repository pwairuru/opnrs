//! High availability: CARP (`carp(4)`), pfsync (`pfsync(4)`) and peer
//! configuration synchronization.
//!
//! Hostname and runtime renderers follow the OpenBSD 8.0 `pfsync(4)` example
//! and `ifconfig(8)` carp/pfsync option syntax. CARP passphrases and config
//! sync tokens are secret fields; runtime commands carrying a CARP
//! passphrase are marked [`CommandSpec::sensitive`] and never logged
//! unredacted.

use crate::util::{
    escape_quoted, ipv4_mask, subnet_bounds, valid_description, valid_ifname,
    valid_prefixed_device, valid_shared_secret, valid_url_http, valid_usable_ip,
};
use opnrs_core::exec::CommandSpec;
use opnrs_core::validation::ValidationReport;
use opnrs_core::Id;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fmt::Write as _;
use std::net::IpAddr;

fn default_true() -> bool {
    true
}

fn default_pfsync_device() -> String {
    "pfsync0".to_string()
}

fn default_ha_timeout() -> u32 {
    10
}

fn default_advbase() -> u8 {
    1
}

fn default_advskew() -> u8 {
    0
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub pfsync: PfsyncConfig,
    #[serde(default)]
    pub config_sync: HaConfigSync,
    #[serde(default)]
    pub carp: Vec<CarpInterface>,
    #[serde(default = "default_true")]
    pub preempt: bool,
}

impl Default for HaConfig {
    fn default() -> Self {
        HaConfig {
            enabled: false,
            pfsync: PfsyncConfig::default(),
            config_sync: HaConfigSync::default(),
            carp: Vec::new(),
            preempt: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PfsyncConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_pfsync_device")]
    pub device: String,
    #[serde(default)]
    pub syncdev: Option<String>,
    #[serde(default)]
    pub syncpeer: Option<IpAddr>,
    #[serde(default)]
    pub defer: bool,
    #[serde(default)]
    pub maxupd: Option<u8>,
    #[serde(default)]
    pub description: String,
}

impl Default for PfsyncConfig {
    fn default() -> Self {
        PfsyncConfig {
            enabled: false,
            device: default_pfsync_device(),
            syncdev: None,
            syncpeer: None,
            defer: false,
            maxupd: None,
            description: String::new(),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaConfigSync {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub peer_url: String,
    #[serde(default)]
    pub peer_token: Option<String>,
    #[serde(default)]
    pub auto_push: bool,
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    #[serde(default = "default_ha_timeout")]
    pub timeout_secs: u32,
}

impl Default for HaConfigSync {
    fn default() -> Self {
        HaConfigSync {
            enabled: false,
            peer_url: String::new(),
            peer_token: None,
            auto_push: false,
            verify_tls: true,
            timeout_secs: default_ha_timeout(),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarpInterface {
    pub id: Id,
    pub device: String,
    pub parent: String,
    pub address: IpAddr,
    pub prefix_len: u8,
    pub vhid: u8,
    #[serde(default = "default_advbase")]
    pub advbase: u8,
    #[serde(default = "default_advskew")]
    pub advskew: u8,
    #[serde(default)]
    pub pass: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl fmt::Debug for HaConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HaConfig")
            .field("enabled", &self.enabled)
            .field("pfsync", &self.pfsync)
            .field("config_sync", &self.config_sync)
            .field("carp", &self.carp)
            .field("preempt", &self.preempt)
            .finish()
    }
}

impl fmt::Debug for HaConfigSync {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HaConfigSync")
            .field("enabled", &self.enabled)
            .field(
                "peer_url",
                &if self.peer_url.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .field(
                "peer_token",
                &self.peer_token.as_ref().map(|_| "<redacted>"),
            )
            .field("auto_push", &self.auto_push)
            .field("verify_tls", &self.verify_tls)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

impl fmt::Debug for CarpInterface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarpInterface")
            .field("id", &self.id)
            .field("device", &self.device)
            .field("parent", &self.parent)
            .field("address", &self.address)
            .field("prefix_len", &self.prefix_len)
            .field("vhid", &self.vhid)
            .field("advbase", &self.advbase)
            .field("advskew", &self.advskew)
            .field("pass", &self.pass.as_ref().map(|_| "<redacted>"))
            .field("description", &self.description)
            .field("enabled", &self.enabled)
            .finish()
    }
}

fn valid_carp_device(name: &str) -> bool {
    valid_prefixed_device(name, "carp")
}

fn valid_prefix_for(address: IpAddr, prefix_len: u8) -> bool {
    match address {
        IpAddr::V4(_) => (1..=32).contains(&prefix_len),
        IpAddr::V6(_) => (1..=128).contains(&prefix_len),
    }
}

impl HaConfig {
    /// CARP device names in configuration order.
    pub fn carp_device_names(&self) -> Vec<String> {
        self.carp.iter().map(|entry| entry.device.clone()).collect()
    }

    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if self.enabled
            && !self.pfsync.enabled
            && !self.config_sync.enabled
            && !self.carp.iter().any(|entry| entry.enabled)
        {
            report.error(
                "enabled",
                "components_required",
                "enable CARP, pfsync or config synchronization when HA is enabled",
            );
        }

        if !valid_prefixed_device(&self.pfsync.device, "pfsync") {
            report.error(
                "pfsync.device",
                "invalid_device",
                format!(
                    "pfsync device must match ^pfsync[0-9]+$: {:?}",
                    self.pfsync.device
                ),
            );
        }
        if let Some(syncdev) = &self.pfsync.syncdev {
            if !valid_ifname(syncdev) {
                report.error(
                    "pfsync.syncdev",
                    "invalid_ifname",
                    format!("invalid pfsync synchronization interface: {syncdev:?}"),
                );
            }
        }
        if let Some(syncpeer) = self.pfsync.syncpeer {
            if !valid_usable_ip(syncpeer) {
                report.error(
                    "pfsync.syncpeer",
                    "invalid_syncpeer",
                    format!("{syncpeer} is not a usable unicast pfsync peer address"),
                );
            }
        }
        if !valid_description(&self.pfsync.description) {
            report.error(
                "pfsync.description",
                "invalid_description",
                "description must be at most 128 characters without control characters",
            );
        }

        if self.config_sync.timeout_secs == 0 {
            report.error(
                "config_sync.timeout_secs",
                "invalid_timeout",
                "config sync timeout must be greater than 0 seconds",
            );
        }
        if self.config_sync.enabled {
            if !valid_url_http(&self.config_sync.peer_url) {
                report.error(
                    "config_sync.peer_url",
                    "invalid_url",
                    "config sync peer URL must be an http:// or https:// URL",
                );
            } else if !self
                .config_sync
                .peer_url
                .trim()
                .to_ascii_lowercase()
                .starts_with("https://")
            {
                report.error(
                    "config_sync.peer_url",
                    "https_required",
                    "config sync peer URL must use https:// when enabled",
                );
            }
            if !self.config_sync.verify_tls {
                report.error(
                    "config_sync.verify_tls",
                    "tls_verification_required",
                    "config sync must keep TLS certificate verification enabled",
                );
            }
            if self
                .config_sync
                .peer_token
                .as_deref()
                .map(str::is_empty)
                .unwrap_or(true)
            {
                report.error(
                    "config_sync.peer_token",
                    "token_required",
                    "a non-empty peer token is required when config sync is enabled",
                );
            }
        } else if !self.config_sync.peer_url.is_empty()
            && !valid_url_http(&self.config_sync.peer_url)
        {
            report.error(
                "config_sync.peer_url",
                "invalid_url",
                "config sync peer URL must be an http:// or https:// URL",
            );
        }
        if let Some(token) = &self.config_sync.peer_token {
            if !valid_shared_secret(token) {
                report.error(
                    "config_sync.peer_token",
                    "invalid_token",
                    "peer token must be 16..=128 visible ASCII characters without whitespace, control characters or quotes",
                );
            }
        }

        let mut seen_ids: HashSet<&Id> = HashSet::new();
        let mut seen_devices: HashSet<&str> = HashSet::new();
        let mut seen_vhids: HashSet<(String, u8)> = HashSet::new();

        for (i, entry) in self.carp.iter().enumerate() {
            let base = format!("carp[{i}]");

            if !seen_ids.insert(&entry.id) {
                report.error(
                    format!("{base}.id"),
                    "duplicate_id",
                    format!("duplicate CARP interface id: {}", entry.id),
                );
            }
            if !valid_carp_device(&entry.device) {
                report.error(
                    format!("{base}.device"),
                    "invalid_device",
                    format!("CARP device must match ^carp[0-9]+$: {:?}", entry.device),
                );
            }
            if !seen_devices.insert(entry.device.as_str()) {
                report.error(
                    format!("{base}.device"),
                    "duplicate_device",
                    format!("duplicate CARP device: {:?}", entry.device),
                );
            }
            if !valid_ifname(&entry.parent) {
                report.error(
                    format!("{base}.parent"),
                    "invalid_ifname",
                    format!("invalid CARP parent interface: {:?}", entry.parent),
                );
            }
            if !valid_usable_ip(entry.address) {
                report.error(
                    format!("{base}.address"),
                    "invalid_address",
                    format!("{} is not a usable unicast CARP address", entry.address),
                );
            }
            if !valid_prefix_for(entry.address, entry.prefix_len) {
                report.error(
                    format!("{base}.prefix_len"),
                    "invalid_prefix",
                    format!(
                        "prefix length {} is invalid for {}",
                        entry.prefix_len, entry.address
                    ),
                );
            }
            if entry.vhid == 0 {
                report.error(
                    format!("{base}.vhid"),
                    "invalid_vhid",
                    "CARP VHID must be between 1 and 255",
                );
            }
            if !(1..=254).contains(&entry.advbase) {
                report.error(
                    format!("{base}.advbase"),
                    "invalid_advbase",
                    format!("advbase must be between 1 and 254, got {}", entry.advbase),
                );
            }
            if entry.advskew > 254 {
                report.error(
                    format!("{base}.advskew"),
                    "invalid_advskew",
                    format!("advskew must be between 0 and 254, got {}", entry.advskew),
                );
            }
            if let Some(pass) = &entry.pass {
                if !valid_shared_secret(pass) {
                    report.error(
                        format!("{base}.pass"),
                        "invalid_pass",
                        "CARP passphrase must be 16..=128 visible ASCII characters without whitespace, control characters or quotes",
                    );
                }
            }
            if !valid_description(&entry.description) {
                report.error(
                    format!("{base}.description"),
                    "invalid_description",
                    "description must be at most 128 characters without control characters",
                );
            }
            let parent_key = entry.parent.to_ascii_lowercase();
            if !seen_vhids.insert((parent_key, entry.vhid)) {
                report.error(
                    format!("{base}.vhid"),
                    "duplicate_vhid",
                    format!(
                        "VHID {} is already used on parent {}",
                        entry.vhid, entry.parent
                    ),
                );
            }
        }

        crate::util::log_validation("ha", &report);
        report
    }

    pub fn render_carp_hostname(&self, entry: &CarpInterface) -> String {
        render_carp_hostname(entry)
    }

    pub fn render_pfsync_hostname(&self) -> String {
        render_pfsync_hostname(&self.pfsync)
    }
}

/// Render the `hostname.if(5)` / `hostname.carpN` file for one CARP
/// interface. IPv4 uses `inet addr netmask broadcast`, matching the
/// OpenBSD 8.0 `pfsync(4)` example; IPv6 uses `inet6 addr prefixlen`.
/// A configured passphrase is emitted quoted. Logs nothing.
pub fn render_carp_hostname(entry: &CarpInterface) -> String {
    let mut line = match entry.address {
        IpAddr::V4(addr) => {
            let mask = ipv4_mask(entry.prefix_len);
            let (_, broadcast) = subnet_bounds(addr, entry.prefix_len);
            format!(
                "inet {} {} {} vhid {} carpdev {}",
                addr, mask, broadcast, entry.vhid, entry.parent
            )
        }
        IpAddr::V6(addr) => format!(
            "inet6 {} {} vhid {} carpdev {}",
            addr, entry.prefix_len, entry.vhid, entry.parent
        ),
    };
    if let Some(pass) = &entry.pass {
        let _ = write!(line, " pass \"{}\"", escape_quoted(pass));
    }
    let _ = writeln!(line, " advbase {} advskew {}", entry.advbase, entry.advskew);
    line
}

/// Render the `hostname.if(5)` / `hostname.pfsyncN` file for pfsync.
/// Lines are emitted in the order shown by the `pfsync(4)` example:
/// `syncdev`, `defer`, `maxupd`, `syncpeer` and `up`. Logs nothing.
pub fn render_pfsync_hostname(config: &PfsyncConfig) -> String {
    let mut out = String::new();
    if let Some(syncdev) = &config.syncdev {
        let _ = writeln!(out, "syncdev {syncdev}");
    }
    if config.defer {
        out.push_str("defer\n");
    }
    if let Some(maxupd) = config.maxupd {
        let _ = writeln!(out, "maxupd {maxupd}");
    }
    if let Some(syncpeer) = config.syncpeer {
        let _ = writeln!(out, "syncpeer {syncpeer}");
    }
    out.push_str("up\n");
    out
}

/// Build the `ifconfig(8)` runtime command sequence for enabled CARP
/// interfaces: `ifconfig carpN create` with `allow_failure`, followed by one
/// configuration command per interface (marked sensitive when it carries a
/// passphrase). Logs counts at `debug` and redacted commands only at `trace`.
pub fn render_carp_runtime_commands(interfaces: &[CarpInterface]) -> Vec<CommandSpec> {
    let mut commands = Vec::new();
    for entry in interfaces.iter().filter(|entry| entry.enabled) {
        commands.push(
            CommandSpec::new("ifconfig")
                .arg(&entry.device)
                .arg("create")
                .allow_failure(),
        );
        let family = match entry.address {
            IpAddr::V4(_) => "inet",
            IpAddr::V6(_) => "inet6",
        };
        let address = format!("{}/{}", entry.address, entry.prefix_len);
        let mut cmd = CommandSpec::new("ifconfig")
            .arg(&entry.device)
            .arg(family)
            .arg(address)
            .arg("vhid")
            .arg(entry.vhid.to_string())
            .arg("carpdev")
            .arg(&entry.parent)
            .arg("advbase")
            .arg(entry.advbase.to_string())
            .arg("advskew")
            .arg(entry.advskew.to_string());
        if let Some(pass) = &entry.pass {
            cmd = cmd.arg("pass").arg(pass);
        }
        cmd = cmd.arg("up");
        if entry.pass.is_some() {
            cmd = cmd.sensitive();
        }
        commands.push(cmd);
    }
    let enabled = interfaces.iter().filter(|entry| entry.enabled).count();
    let sensitive = commands.iter().filter(|command| command.sensitive).count();
    tracing::debug!(
        interfaces = enabled,
        commands = commands.len(),
        sensitive_commands = sensitive,
        "rendered CARP ifconfig commands"
    );
    tracing::trace!(
        commands = %commands
            .iter()
            .map(CommandSpec::redacted)
            .collect::<Vec<_>>()
            .join("; "),
        "CARP command list"
    );
    commands
}

/// Build the `ifconfig(8)` runtime command sequence for pfsync: a create
/// command with `allow_failure` and a configuration/up command. Returns an
/// empty list when pfsync is not enabled. Logs counts at `debug`.
pub fn render_pfsync_runtime_commands(config: &PfsyncConfig) -> Vec<CommandSpec> {
    if !config.enabled {
        return Vec::new();
    }
    let mut commands = Vec::new();
    commands.push(
        CommandSpec::new("ifconfig")
            .arg(&config.device)
            .arg("create")
            .allow_failure(),
    );
    let mut cmd = CommandSpec::new("ifconfig").arg(&config.device);
    if let Some(syncdev) = &config.syncdev {
        cmd = cmd.arg("syncdev").arg(syncdev);
    }
    if config.defer {
        cmd = cmd.arg("defer");
    }
    if let Some(maxupd) = config.maxupd {
        cmd = cmd.arg("maxupd").arg(maxupd.to_string());
    }
    if let Some(syncpeer) = config.syncpeer {
        cmd = cmd.arg("syncpeer").arg(syncpeer.to_string());
    }
    cmd = cmd.arg("up");
    commands.push(cmd);
    tracing::debug!(
        commands = commands.len(),
        "rendered pfsync ifconfig commands"
    );
    commands
}

/// Return the `sysctl.conf` entries required for the HA configuration.
/// Returns an empty list when HA is disabled. When enabled, always requests
/// CARP state-change logging (`net.inet.carp.log=2`) and enables CARP
/// preemption (`net.inet.carp.preempt=1`) when `preempt` is set and at least
/// one CARP interface is enabled.
pub fn ha_sysctl_entries(config: &HaConfig) -> Vec<String> {
    if !config.enabled {
        return Vec::new();
    }
    let mut entries = Vec::new();
    let any_carp = config.carp.iter().any(|entry| entry.enabled);
    if config.preempt && any_carp {
        entries.push("net.inet.carp.preempt=1".to_string());
    }
    entries.push("net.inet.carp.log=2".to_string());
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn device_helpers() {
        assert!(valid_carp_device("carp0"));
        assert!(valid_carp_device("carp12"));
        assert!(!valid_carp_device("carp"));
        assert!(!valid_carp_device("CARP0"));
        assert!(!valid_carp_device("carp0.1"));
        assert!(valid_prefixed_device("pfsync0", "pfsync"));
        assert!(!valid_prefixed_device("pfsync", "pfsync"));
        assert!(!valid_prefixed_device("pfsyncx", "pfsync"));
    }

    #[test]
    fn prefix_helpers() {
        assert!(valid_prefix_for(ip("10.0.0.1"), 24));
        assert!(valid_prefix_for(ip("10.0.0.1"), 32));
        assert!(!valid_prefix_for(ip("10.0.0.1"), 0));
        assert!(!valid_prefix_for(ip("10.0.0.1"), 33));
        assert!(valid_prefix_for(ip("2001:db8::1"), 64));
        assert!(!valid_prefix_for(ip("2001:db8::1"), 129));
    }
}
