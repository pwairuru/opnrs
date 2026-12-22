//! Wireless access point configuration (`wlan(4)` hostap radios).
//!
//! A [`WirelessRadio`] describes an OpenBSD `wlanN` interface created on top
//! of a physical IEEE 802.11 device (`iwm0`, `athn0`, ...) and operated in
//! hostap mode. The radio renders to `/etc/hostname.wlanN` and runtime
//! `ifconfig(8)` argument vectors.
//!
//! OpenBSD 8.0 `ifconfig(8)` supports WPA1/WPA2 with `wpaprotos` and
//! `wpakey`; WPA3 is not supported and is deliberately not offered here.
//! A configured PSK is a secret: hostname artifacts containing one should be
//! installed with mode 0600 and runtime commands carrying a PSK are marked
//! sensitive so logs redact their arguments.

use crate::model::{Ipv4Config, Ipv4Mode, Ipv6Config, Ipv6Mode};
use crate::render::{ipv4_netmask, quote_hostname_arg};
use crate::validate::valid_ifname;
use opnrs_core::{Artifact, CommandSpec, Id, ValidationReport};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::Write as _;

const HEADER: &str = "# Managed by opnrs - do not edit\n";
const MAX_DESCRIPTION_LEN: usize = 128;

fn default_true() -> bool {
    true
}

/// Wireless authentication/encryption mode supported by OpenBSD 8.0 hostap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WirelessSecurity {
    /// Open network, no WPA key.
    #[default]
    Open,
    /// WPA1 and WPA2 mixed mode (`wpaprotos wpa1,wpa2`).
    Wpa1Wpa2,
    /// WPA2 with a pre-shared key (`wpaprotos wpa2`).
    Wpa2Psk,
}

impl WirelessSecurity {
    /// True when this security mode requires a PSK.
    pub fn requires_psk(self) -> bool {
        !matches!(self, WirelessSecurity::Open)
    }

    /// OpenBSD `wpaprotos` value, or `None` for open networks.
    pub fn wpaprotos(self) -> Option<&'static str> {
        match self {
            WirelessSecurity::Open => None,
            WirelessSecurity::Wpa1Wpa2 => Some("wpa1,wpa2"),
            WirelessSecurity::Wpa2Psk => Some("wpa2"),
        }
    }

    /// Stable configuration/display name.
    pub fn as_str(self) -> &'static str {
        match self {
            WirelessSecurity::Open => "open",
            WirelessSecurity::Wpa1Wpa2 => "wpa1_wpa2",
            WirelessSecurity::Wpa2Psk => "wpa2_psk",
        }
    }
}

/// IEEE 802.11 band/mode used by a hostap radio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WirelessBand {
    /// Let the driver choose; no `mode` line is rendered.
    #[default]
    Auto,
    B,
    G,
    A,
    N,
    Ac,
}

impl WirelessBand {
    /// OpenBSD `ifconfig(8)` `mode` keyword for hostap, or `None` for auto.
    pub fn hostap_mode(self) -> Option<&'static str> {
        match self {
            WirelessBand::Auto => None,
            WirelessBand::B => Some("11b"),
            WirelessBand::G => Some("11g"),
            WirelessBand::A => Some("11a"),
            WirelessBand::N => Some("11n"),
            WirelessBand::Ac => Some("11ac"),
        }
    }

    /// Stable configuration/display name.
    pub fn as_str(self) -> &'static str {
        match self {
            WirelessBand::Auto => "auto",
            WirelessBand::B => "b",
            WirelessBand::G => "g",
            WirelessBand::A => "a",
            WirelessBand::N => "n",
            WirelessBand::Ac => "ac",
        }
    }

    /// True when `channel` is valid for this band. Auto accepts 0 (let the
    /// driver choose) or any channel supported by a 2.4 GHz or 5 GHz band.
    pub fn accepts_channel(self, channel: u16) -> bool {
        let is_2ghz = (1..=14).contains(&channel);
        let is_5ghz = (36..=165).contains(&channel);
        match self {
            WirelessBand::Auto => channel == 0 || is_2ghz || is_5ghz,
            WirelessBand::B | WirelessBand::G => is_2ghz,
            WirelessBand::A | WirelessBand::Ac => is_5ghz,
            WirelessBand::N => is_2ghz || is_5ghz,
        }
    }
}

/// One `wlanN` hostap radio created on a physical wireless device.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WirelessRadio {
    pub id: Id,
    /// Logical `wlan(4)` interface name, `wlan<digits>` (for example `wlan0`).
    pub interface: String,
    /// Physical parent device, for example `iwm0` or `athn0`.
    pub parent: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub ssid: String,
    /// Hide the SSID (`nwflag hidenwid`).
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub security: WirelessSecurity,
    /// WPA passphrase (8..=63 printable ASCII) or 64 hex key. Secret.
    #[serde(default)]
    pub psk: Option<String>,
    /// Channel number; 0 lets the driver choose when band is `auto`.
    #[serde(default)]
    pub channel: u16,
    #[serde(default)]
    pub band: WirelessBand,
    /// Two uppercase ASCII country code (ISO 3166-1 alpha-2).
    #[serde(default)]
    pub country: Option<String>,
    /// Transmit power in dBm (1..=20).
    #[serde(default)]
    pub txpower: Option<u8>,
    #[serde(default)]
    pub ipv4: Ipv4Config,
    #[serde(default)]
    pub ipv6: Ipv6Config,
}

impl std::fmt::Debug for WirelessRadio {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WirelessRadio")
            .field("id", &self.id)
            .field("interface", &self.interface)
            .field("parent", &self.parent)
            .field("description", &self.description)
            .field("enabled", &self.enabled)
            .field("ssid", &self.ssid)
            .field("hidden", &self.hidden)
            .field("security", &self.security)
            .field("psk", &self.psk.as_ref().map(|_| "<redacted>"))
            .field("channel", &self.channel)
            .field("band", &self.band)
            .field("country", &self.country)
            .field("txpower", &self.txpower)
            .field("ipv4", &self.ipv4)
            .field("ipv6", &self.ipv6)
            .finish()
    }
}

impl std::fmt::Debug for WirelessConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WirelessConfig")
            .field("enabled", &self.enabled)
            .field("radios", &self.radios)
            .finish()
    }
}

impl WirelessRadio {
    /// True when this radio carries a PSK that must be redacted from logs and
    /// protected in rendered files.
    pub fn has_secret(&self) -> bool {
        self.psk.is_some()
    }
}

/// Top-level wireless configuration section.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WirelessConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub radios: Vec<WirelessRadio>,
}

/// Validate a WPA passphrase (8..=63 printable ASCII) or hexadecimal key
/// (64 hex digits, optionally prefixed with `0x`).
pub fn valid_psk(psk: &str) -> bool {
    let bytes = psk.as_bytes();
    if (8..=63).contains(&bytes.len()) {
        return bytes.iter().all(|b| (0x20..=0x7e).contains(b));
    }
    if bytes.len() == 64 && bytes.iter().all(u8::is_ascii_hexdigit) {
        return true;
    }
    if bytes.len() == 66 && bytes.starts_with(b"0x") && bytes[2..].iter().all(u8::is_ascii_hexdigit)
    {
        return true;
    }
    false
}

/// Validate an SSID: 1..=32 bytes with no control characters.
pub fn valid_ssid(ssid: &str) -> bool {
    let len = ssid.len();
    (1..=32).contains(&len) && !ssid.chars().any(char::is_control)
}

fn valid_wlan_interface(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("wlan") else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) && valid_ifname(name)
}

fn valid_description(description: &str) -> bool {
    description.chars().count() <= MAX_DESCRIPTION_LEN
        && !description.chars().any(char::is_control)
        && description.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, ' ' | '-' | '_' | '.' | ':' | '@' | '+' | '/' | ',' | '=')
        })
}

fn validate_ipv4(report: &mut ValidationReport, path: &str, ipv4: &Ipv4Config) {
    match ipv4.mode {
        Ipv4Mode::None | Ipv4Mode::Dhcp => {
            if ipv4.address.is_some() || ipv4.subnet_bits.is_some() {
                report.error(
                    path,
                    "ipv4_unexpected_config",
                    "address and subnet_bits must not be set unless mode is static",
                );
            }
        }
        Ipv4Mode::Static => {
            if ipv4.address.is_none() || ipv4.subnet_bits.is_none() {
                report.error(
                    path,
                    "ipv4_static_incomplete",
                    "static IPv4 requires both address and subnet_bits",
                );
            }
            if let Some(addr) = ipv4.address {
                if addr.is_unspecified()
                    || addr.is_loopback()
                    || addr.is_multicast()
                    || addr.is_broadcast()
                {
                    report.error(
                        path,
                        "ipv4_invalid_address",
                        format!("invalid static IPv4 address {addr}"),
                    );
                }
            }
            if let Some(bits) = ipv4.subnet_bits {
                if !(1..=32).contains(&bits) {
                    report.error(
                        path,
                        "ipv4_invalid_prefix",
                        format!("IPv4 subnet_bits {bits} must be between 1 and 32"),
                    );
                }
            }
        }
    }
}

fn validate_ipv6(report: &mut ValidationReport, path: &str, ipv6: &Ipv6Config) {
    match ipv6.mode {
        Ipv6Mode::None | Ipv6Mode::Autoconf => {
            if ipv6.address.is_some() || ipv6.prefix_len.is_some() {
                report.error(
                    path,
                    "ipv6_unexpected_config",
                    "address and prefix_len must not be set unless mode is static",
                );
            }
        }
        Ipv6Mode::Dhcp6 => {
            report.error(
                path,
                "ipv6_dhcp6_unsupported",
                "OpenBSD has no DHCPv6 address client in the base system; use SLAAC (autoconf), a static address, or dhcp6leased prefix delegation",
            );
        }
        Ipv6Mode::Static => {
            if ipv6.address.is_none() || ipv6.prefix_len.is_none() {
                report.error(
                    path,
                    "ipv6_static_incomplete",
                    "static IPv6 requires both address and prefix_len",
                );
            }
            if let Some(addr) = ipv6.address {
                if addr.is_unspecified() || addr.is_loopback() || addr.is_multicast() {
                    report.error(
                        path,
                        "ipv6_invalid_address",
                        format!("invalid static IPv6 address {addr}"),
                    );
                }
            }
            if let Some(len) = ipv6.prefix_len {
                if !(1..=128).contains(&len) {
                    report.error(
                        path,
                        "ipv6_invalid_prefix",
                        format!("IPv6 prefix_len {len} must be between 1 and 128"),
                    );
                }
            }
        }
    }
}

impl WirelessConfig {
    /// Validate all configured radios.
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();
        let mut seen_ids: HashSet<&str> = HashSet::new();
        let mut seen_interfaces: HashSet<&str> = HashSet::new();

        for (i, radio) in self.radios.iter().enumerate() {
            let base = format!("radios[{i}]");

            if !seen_ids.insert(radio.id.as_str()) {
                report.error(
                    format!("{base}.id"),
                    "duplicate_id",
                    format!("duplicate wireless radio id {}", radio.id),
                );
            }

            if !valid_ifname(&radio.interface) {
                report.error(
                    format!("{base}.interface"),
                    "invalid_ifname",
                    format!("invalid interface name {:?}", radio.interface),
                );
            } else if !valid_wlan_interface(&radio.interface) {
                report.error(
                    format!("{base}.interface"),
                    "invalid_wireless_interface",
                    format!(
                        "wireless interface {:?} must match wlan<digits>",
                        radio.interface
                    ),
                );
            }
            if !seen_interfaces.insert(radio.interface.as_str()) {
                report.error(
                    format!("{base}.interface"),
                    "duplicate_device",
                    format!(
                        "wireless interface {:?} is used more than once",
                        radio.interface
                    ),
                );
            }

            if !valid_ifname(&radio.parent) {
                report.error(
                    format!("{base}.parent"),
                    "invalid_parent",
                    format!("invalid parent interface name {:?}", radio.parent),
                );
            } else if radio.parent == radio.interface {
                report.error(
                    format!("{base}.parent"),
                    "self_parent",
                    "wireless parent must differ from its interface name",
                );
            }

            if !valid_description(&radio.description) {
                report.error(
                    format!("{base}.description"),
                    "invalid_description",
                    format!(
                        "description must be at most {MAX_DESCRIPTION_LEN} characters and contain only safe printable characters"
                    ),
                );
            }

            if !valid_ssid(&radio.ssid) {
                report.error(
                    format!("{base}.ssid"),
                    "invalid_ssid",
                    "SSID must be 1 to 32 bytes with no control characters",
                );
            }

            match (radio.security, &radio.psk) {
                (WirelessSecurity::Open, Some(_)) => report.error(
                    format!("{base}.psk"),
                    "psk_not_allowed",
                    "PSK must not be set when security is open",
                ),
                (security, Some(psk)) if security.requires_psk() && !valid_psk(psk) => {
                    report.error(
                        format!("{base}.psk"),
                        "invalid_psk",
                        "PSK must be 8 to 63 printable ASCII characters or a 64 digit hexadecimal key (optionally prefixed with 0x)",
                    );
                }
                (security, None) if security.requires_psk() => report.error(
                    format!("{base}.psk"),
                    "psk_required",
                    format!("security mode {:?} requires a PSK", security.as_str()),
                ),
                _ => {}
            }

            if !radio.band.accepts_channel(radio.channel) {
                report.error(
                    format!("{base}.channel"),
                    "invalid_channel",
                    format!(
                        "channel {} is not valid for band {} in hostap mode",
                        radio.channel,
                        radio.band.as_str()
                    ),
                );
            }

            if let Some(country) = &radio.country {
                let bytes = country.as_bytes();
                if bytes.len() != 2 || !bytes.iter().all(|b| b.is_ascii_uppercase()) {
                    report.error(
                        format!("{base}.country"),
                        "invalid_country",
                        "country must be two uppercase ASCII letters",
                    );
                }
            }

            if let Some(txpower) = radio.txpower {
                if !(1..=20).contains(&txpower) {
                    report.error(
                        format!("{base}.txpower"),
                        "invalid_txpower",
                        format!("txpower {txpower} must be between 1 and 20"),
                    );
                }
            }

            validate_ipv4(&mut report, &format!("{base}.ipv4"), &radio.ipv4);
            validate_ipv6(&mut report, &format!("{base}.ipv6"), &radio.ipv6);
        }

        let errors = report.error_count();
        let warnings = report.warning_count();
        if errors > 0 {
            tracing::warn!(
                event = "net.wireless_validation_failed",
                errors = errors,
                warnings = warnings,
                radios = self.radios.len(),
                "wireless configuration validation failed"
            );
        } else {
            tracing::debug!(
                event = "net.wireless_validation_passed",
                warnings = warnings,
                radios = self.radios.len(),
                "wireless configuration validated"
            );
        }
        report
    }

    /// Hostname file artifacts for every configured radio when the wireless
    /// section is enabled. Radios carrying a PSK are private (mode 0600).
    pub fn hostname_artifacts(&self) -> Vec<Artifact> {
        if !self.enabled {
            return Vec::new();
        }
        self.radios
            .iter()
            .map(|radio| {
                let path = format!("etc/hostname.{}", radio.interface);
                let description = format!("hostname.if for {}", radio.interface);
                if radio.has_secret() {
                    Artifact::private(path, render_radio_hostname(radio), description)
                } else {
                    Artifact::text(path, render_radio_hostname(radio), 0o644, description)
                }
            })
            .collect()
    }

    /// Runtime `ifconfig(8)` commands for enabled radios when the wireless
    /// section is enabled.
    pub fn runtime_commands(&self) -> Vec<CommandSpec> {
        if !self.enabled {
            return Vec::new();
        }
        let mut commands = Vec::new();
        for radio in &self.radios {
            commands.extend(render_radio_commands(radio));
        }
        commands
    }
}

/// Render `/etc/hostname.<interface>` for a hostap `wlan(4)` radio.
///
/// The output contains the WPA PSK when one is configured and must be
/// installed with mode 0600.
pub fn render_radio_hostname(radio: &WirelessRadio) -> String {
    let mut out = String::from(HEADER);
    if !radio.enabled {
        out.push_str("down\n");
        return out;
    }

    let _ = writeln!(out, "create wlandev {}", radio.parent);
    let _ = writeln!(out, "nwid {}", quote_hostname_arg(&radio.ssid));
    if radio.security.requires_psk() {
        if let Some(psk) = &radio.psk {
            let _ = writeln!(out, "wpakey {}", quote_hostname_arg(psk));
        }
        if let Some(protos) = radio.security.wpaprotos() {
            let _ = writeln!(out, "wpaprotos {protos}");
        }
    }
    if radio.hidden {
        out.push_str("nwflag hidenwid\n");
    }
    out.push_str("mediaopt hostap\n");
    if let Some(mode) = radio.band.hostap_mode() {
        let _ = writeln!(out, "mode {mode}");
    }
    if radio.channel > 0 {
        let _ = writeln!(out, "channel {}", radio.channel);
    }
    if let Some(country) = &radio.country {
        let _ = writeln!(out, "country {country}");
    }
    if let Some(txpower) = radio.txpower {
        let _ = writeln!(out, "txpower {txpower}");
    }
    if !radio.description.is_empty() {
        let quoted = quote_hostname_arg(&radio.description);
        if quoted.starts_with('\'') || quoted.starts_with('"') {
            let _ = writeln!(out, "description {quoted}");
        } else {
            let _ = writeln!(out, "description \"{quoted}\"");
        }
    }

    match radio.ipv4.mode {
        Ipv4Mode::Static => {
            if let (Some(addr), Some(bits)) = (radio.ipv4.address, radio.ipv4.subnet_bits) {
                let _ = writeln!(out, "inet {addr} {}", ipv4_netmask(bits));
            }
        }
        Ipv4Mode::Dhcp => out.push_str("dhcp\n"),
        Ipv4Mode::None => {}
    }
    match radio.ipv6.mode {
        Ipv6Mode::Static => {
            if let (Some(addr), Some(len)) = (radio.ipv6.address, radio.ipv6.prefix_len) {
                let _ = writeln!(out, "inet6 {addr}/{len}");
            }
        }
        Ipv6Mode::Autoconf => out.push_str("inet6 autoconf\n"),
        Ipv6Mode::Dhcp6 => {
            // Rejected by validation; never emit an ifconfig keyword OpenBSD
            // does not understand if a caller renders an unvalidated config.
            out.push_str("# DHCPv6 address mode is not supported by the OpenBSD base system\n");
        }
        Ipv6Mode::None => {}
    }
    out.push_str("up\n");
    out
}

fn ifconfig(args: &[&str]) -> CommandSpec {
    CommandSpec::new("ifconfig").args(args.iter().map(|s| s.to_string()))
}

/// Runtime `ifconfig(8)` commands to create and configure a hostap radio.
///
/// The configuration command is marked sensitive when the radio carries a
/// PSK. Disabled radios produce no commands.
pub fn render_radio_commands(radio: &WirelessRadio) -> Vec<CommandSpec> {
    if !radio.enabled {
        return Vec::new();
    }

    let mut commands = Vec::new();
    commands
        .push(ifconfig(&[&radio.interface, "create", "wlandev", &radio.parent]).allow_failure());

    let mut config_args: Vec<String> = vec![
        radio.interface.clone(),
        "mediaopt".into(),
        "hostap".into(),
        "nwid".into(),
        radio.ssid.clone(),
    ];
    if radio.security.requires_psk() {
        if let Some(psk) = &radio.psk {
            config_args.push("wpakey".into());
            config_args.push(psk.clone());
        }
        if let Some(protos) = radio.security.wpaprotos() {
            config_args.push("wpaprotos".into());
            config_args.push(protos.into());
        }
    }
    if radio.hidden {
        config_args.push("nwflag".into());
        config_args.push("hidenwid".into());
    }
    if let Some(mode) = radio.band.hostap_mode() {
        config_args.push("mode".into());
        config_args.push(mode.into());
    }
    if radio.channel > 0 {
        config_args.push("channel".into());
        config_args.push(radio.channel.to_string());
    }
    if let Some(country) = &radio.country {
        config_args.push("country".into());
        config_args.push(country.clone());
    }
    if let Some(txpower) = radio.txpower {
        config_args.push("txpower".into());
        config_args.push(txpower.to_string());
    }
    let mut config_cmd = CommandSpec::new("ifconfig").args(config_args);
    if radio.has_secret() {
        config_cmd = config_cmd.sensitive();
    }
    commands.push(config_cmd);

    if !radio.description.is_empty() {
        commands.push(ifconfig(&[
            &radio.interface,
            "description",
            &radio.description,
        ]));
    }
    if radio.ipv4.mode == Ipv4Mode::Static {
        if let (Some(addr), Some(bits)) = (radio.ipv4.address, radio.ipv4.subnet_bits) {
            let cidr = format!("{addr}/{bits}");
            commands.push(ifconfig(&[&radio.interface, "inet", &cidr]));
        }
    }
    if radio.ipv6.mode == Ipv6Mode::Static {
        if let (Some(addr), Some(len)) = (radio.ipv6.address, radio.ipv6.prefix_len) {
            let cidr = format!("{addr}/{len}");
            commands.push(ifconfig(&[&radio.interface, "inet6", &cidr]));
        }
    }
    commands.push(ifconfig(&[&radio.interface, "up"]));

    tracing::debug!(
        event = "net.wireless_radio_commands",
        interface = %radio.interface,
        commands = commands.len(),
        "generated wireless radio runtime commands"
    );
    commands
}
