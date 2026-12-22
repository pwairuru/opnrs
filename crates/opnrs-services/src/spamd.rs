//! OpenBSD spam deferral suite: `spamd(8)`, `spamd-setup(8)`,
//! `spamlogd(8)`, `spamd.conf(5)` and `spamd.alloweddomains`.
//!
//! # Secrets
//!
//! [`SpamdConfig::sync_key`] is shared key material rendered to
//! `/etc/mail/spamd.key` for `spamd(8)` synchronization authentication. It is
//! never emitted in daemon flags or logs, its `Debug` output is redacted, and
//! [`redact_spamd`] replaces non-empty key material with the workspace API
//! placeholder [`REDACTED`] (`[redacted]`). [`preserve_spamd_secrets`] restores
//! the stored value when a redacted payload is sent back. Artifacts produced
//! by [`render_spamd_key`] must be written with private permissions (0600).
//!
//! # Flag rendering
//!
//! Flag renderers emit only non-default options, except that
//! [`SpamdMode::BlacklistOnly`] always emits `-b`. Secrets are never included
//! in daemon flags.

use crate::util::{
    valid_abs_path, valid_dns_name, valid_ifname, valid_safe_identifier, valid_url_http,
    valid_usable_ip,
};
use opnrs_core::validation::ValidationReport;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

/// Placeholder used in redacted API and UI responses. Matches the workspace
/// `[redacted]` convention used by the other service models.
pub const REDACTED: &str = "[redacted]";

/// Name of the pf table holding whitelisted addresses in greylist mode.
pub const SPAMD_WHITE_TABLE: &str = "spamd-white";

/// Name of the pf table holding blacklisted addresses in blacklist-only mode.
pub const SPAMD_BLACK_TABLE: &str = "spamd";

const DEFAULT_MAX_CONNECTIONS: u32 = 800;
const DEFAULT_PORT: u16 = 8025;
const DEFAULT_PASSTIME_MINUTES: u32 = 25;
const DEFAULT_GREYEXP_HOURS: u32 = 4;
const DEFAULT_WHITEEXP_HOURS: u32 = 864;
const DEFAULT_GREY_STUTTER_SECONDS: u32 = 10;
const DEFAULT_CHAR_DELAY_SECONDS: u32 = 1;
const DEFAULT_SMTP_PORT: u16 = 25;
const DEFAULT_PFLOG_INTERFACE: &str = "pflog0";

fn default_bind_address() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

fn default_spamlogd_pflog_interface() -> String {
    DEFAULT_PFLOG_INTERFACE.to_string()
}

/// Spamd operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SpamdMode {
    /// Greylisting with blacklist and whitelist tables (default).
    #[default]
    #[serde(alias = "Greylist", alias = "grey", alias = "greylist_mode")]
    Greylist,
    /// Blacklist-only mode (`spamd -b`).
    #[serde(
        alias = "BlacklistOnly",
        alias = "blacklist-only",
        alias = "blacklistonly",
        alias = "black"
    )]
    BlacklistOnly,
}

impl SpamdMode {
    /// True when `spamd` runs in blacklist-only mode.
    pub fn is_blacklist_only(self) -> bool {
        self == SpamdMode::BlacklistOnly
    }
}

/// SMTP rejection code returned to blacklisted hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
pub enum SpamdErrorCode {
    /// Temporary failure code 450 (`-4`, default).
    #[default]
    #[serde(rename = "450")]
    Code450,
    /// Permanent failure code 550 (`-5`).
    #[serde(rename = "550")]
    Code550,
}

impl SpamdErrorCode {
    /// Numeric SMTP reply code.
    pub fn as_u16(self) -> u16 {
        match self {
            SpamdErrorCode::Code450 => 450,
            SpamdErrorCode::Code550 => 550,
        }
    }
}

impl<'de> Deserialize<'de> for SpamdErrorCode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ErrorCodeVisitor;

        impl<'de> Visitor<'de> for ErrorCodeVisitor {
            type Value = SpamdErrorCode;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("450 or 550")
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                match value {
                    450 => Ok(SpamdErrorCode::Code450),
                    550 => Ok(SpamdErrorCode::Code550),
                    _ => Err(E::custom("error_code must be 450 or 550")),
                }
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                match value {
                    450 => Ok(SpamdErrorCode::Code450),
                    550 => Ok(SpamdErrorCode::Code550),
                    _ => Err(E::custom("error_code must be 450 or 550")),
                }
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                match value {
                    "450" | "Code450" => Ok(SpamdErrorCode::Code450),
                    "550" | "Code550" => Ok(SpamdErrorCode::Code550),
                    _ => Err(E::custom("error_code must be 450 or 550")),
                }
            }
        }

        deserializer.deserialize_any(ErrorCodeVisitor)
    }
}

/// `spamd.conf(5)` list capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SpamdListCapability {
    /// Blacklist entries.
    #[default]
    #[serde(alias = "Black")]
    Black,
    /// Whitelist entries; applied to the preceding blacklist in `all:` order.
    #[serde(alias = "White")]
    White,
}

impl SpamdListCapability {
    /// Capability keyword used in `spamd.conf`.
    pub fn as_str(self) -> &'static str {
        match self {
            SpamdListCapability::Black => "black",
            SpamdListCapability::White => "white",
        }
    }
}

/// How `spamd-setup(8)` retrieves a list source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SpamdListMethod {
    #[serde(alias = "Http", alias = "HTTP")]
    Http,
    #[serde(alias = "Https", alias = "HTTPS")]
    Https,
    #[serde(alias = "Ftp", alias = "FTP")]
    Ftp,
    /// Local file containing addresses (default).
    #[default]
    #[serde(alias = "File", alias = "FILE")]
    File,
    /// Execute a local command and read addresses from its standard output.
    #[serde(alias = "Exec", alias = "EXEC")]
    Exec,
}

impl SpamdListMethod {
    /// Method keyword used in `spamd.conf`.
    pub fn as_str(self) -> &'static str {
        match self {
            SpamdListMethod::Http => "http",
            SpamdListMethod::Https => "https",
            SpamdListMethod::Ftp => "ftp",
            SpamdListMethod::File => "file",
            SpamdListMethod::Exec => "exec",
        }
    }
}

/// One tagged list entry in `spamd.conf(5)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SpamdList {
    /// Tag name used by the `all:` entry and config lookups.
    pub name: String,
    /// Whether the list is black or white.
    pub capability: SpamdListCapability,
    /// Inline rejection message rendered as `:msg="..."`. Mutually
    /// exclusive with `message_file`.
    pub message: Option<String>,
    /// Path to a file containing the rejection message rendered as
    /// `:msg=/path`. Mutually exclusive with `message`.
    pub message_file: Option<String>,
    /// Retrieval method. Defaults to local file.
    pub method: SpamdListMethod,
    /// File path, URL without scheme, or command line, depending on `method`.
    pub source: String,
}

/// Complete spam deferral configuration for `spamd(8)`, `spamd-setup(8)`,
/// `spamlogd(8)`, `spamd.conf(5)` and `spamd.alloweddomains`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SpamdConfig {
    pub enabled: bool,
    pub mode: SpamdMode,
    pub error_code: SpamdErrorCode,
    pub max_connections: u32,
    pub max_black: Option<u32>,
    pub bind_address: IpAddr,
    pub port: u16,
    pub banner_hostname: Option<String>,
    pub banner_version: Option<String>,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    /// Greylist pass time in minutes (`-G passtime:greyexp:whiteexp`).
    pub passtime_minutes: u32,
    /// Greylist tuple expiry in hours.
    pub greyexp_hours: u32,
    /// Greylist whitelist expiry in hours.
    pub whiteexp_hours: u32,
    /// Seconds to stutter greylisted connections (`-S`, maximum 90).
    pub grey_stutter_seconds: u32,
    /// Seconds to delay each character (`-s`, maximum 10).
    pub char_delay_seconds: u32,
    /// Socket receive buffer window in bytes (`-w`).
    pub receive_window: Option<u32>,
    /// Debug mode (`-d`); `spamd` does not fork into the background.
    pub debug: bool,
    /// Verbose connection and message logging (`-v`).
    pub verbose: bool,
    /// Local IPv4 address advertised as a low priority MX (`-M`).
    pub low_priority_mx: Option<IpAddr>,
    /// Interface listening for sync messages (`-y`).
    pub sync_listen: Option<String>,
    /// Sync targets (`-Y`): `interface[:ttl]`, IPv4 address or hostname.
    pub sync_targets: Vec<String>,
    /// Shared key contents for `/etc/mail/spamd.key`. Secret material; never
    /// log, render in flags or display unredacted.
    pub sync_key: Option<String>,
    /// Allowed destination domain suffixes written to
    /// `spamd.alloweddomains`.
    pub allowed_domains: Vec<String>,
    /// Tagged black/white lists for `spamd.conf`.
    pub lists: Vec<SpamdList>,
    /// Order of list names in the `spamd.conf` `all:` entry. May repeat white
    /// list names so one whitelist applies to multiple blacklists.
    pub all_order: Vec<String>,
    /// Interfaces receiving SMTP traffic for the pf anchor.
    pub pf_interfaces: Vec<String>,
    /// SMTP port used in pf anchor rules.
    pub pf_smtp_port: u16,
    pub spamlogd_enabled: bool,
    pub spamlogd_debug: bool,
    pub spamlogd_inbound_only: bool,
    pub spamlogd_interface: Option<String>,
    pub spamlogd_pflog_interface: String,
    /// `spamlogd -W` whitelist expiry in hours (1..=2160). `None` uses the
    /// daemon default of 864 hours.
    pub spamlogd_whiteexp: Option<u16>,
    pub spamlogd_sync_targets: Vec<String>,
}

impl Default for SpamdConfig {
    fn default() -> Self {
        SpamdConfig {
            enabled: false,
            mode: SpamdMode::Greylist,
            error_code: SpamdErrorCode::Code450,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_black: None,
            bind_address: default_bind_address(),
            port: DEFAULT_PORT,
            banner_hostname: None,
            banner_version: None,
            tls_cert: None,
            tls_key: None,
            passtime_minutes: DEFAULT_PASSTIME_MINUTES,
            greyexp_hours: DEFAULT_GREYEXP_HOURS,
            whiteexp_hours: DEFAULT_WHITEEXP_HOURS,
            grey_stutter_seconds: DEFAULT_GREY_STUTTER_SECONDS,
            char_delay_seconds: DEFAULT_CHAR_DELAY_SECONDS,
            receive_window: None,
            debug: false,
            verbose: false,
            low_priority_mx: None,
            sync_listen: None,
            sync_targets: Vec::new(),
            sync_key: None,
            allowed_domains: Vec::new(),
            lists: Vec::new(),
            all_order: Vec::new(),
            pf_interfaces: Vec::new(),
            pf_smtp_port: DEFAULT_SMTP_PORT,
            spamlogd_enabled: true,
            spamlogd_debug: false,
            spamlogd_inbound_only: false,
            spamlogd_interface: None,
            spamlogd_pflog_interface: default_spamlogd_pflog_interface(),
            spamlogd_whiteexp: None,
            spamlogd_sync_targets: Vec::new(),
        }
    }
}

impl fmt::Debug for SpamdConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpamdConfig")
            .field("enabled", &self.enabled)
            .field("mode", &self.mode)
            .field("error_code", &self.error_code)
            .field("max_connections", &self.max_connections)
            .field("max_black", &self.max_black)
            .field("bind_address", &self.bind_address)
            .field("port", &self.port)
            .field("banner_hostname", &self.banner_hostname)
            .field("banner_version", &self.banner_version)
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key)
            .field("passtime_minutes", &self.passtime_minutes)
            .field("greyexp_hours", &self.greyexp_hours)
            .field("whiteexp_hours", &self.whiteexp_hours)
            .field("grey_stutter_seconds", &self.grey_stutter_seconds)
            .field("char_delay_seconds", &self.char_delay_seconds)
            .field("receive_window", &self.receive_window)
            .field("debug", &self.debug)
            .field("verbose", &self.verbose)
            .field("low_priority_mx", &self.low_priority_mx)
            .field("sync_listen", &self.sync_listen)
            .field("sync_targets", &self.sync_targets)
            .field("sync_key", &self.sync_key.as_ref().map(|_| "<redacted>"))
            .field("allowed_domains", &self.allowed_domains)
            .field("lists", &self.lists)
            .field("all_order", &self.all_order)
            .field("pf_interfaces", &self.pf_interfaces)
            .field("pf_smtp_port", &self.pf_smtp_port)
            .field("spamlogd_enabled", &self.spamlogd_enabled)
            .field("spamlogd_debug", &self.spamlogd_debug)
            .field("spamlogd_inbound_only", &self.spamlogd_inbound_only)
            .field("spamlogd_interface", &self.spamlogd_interface)
            .field("spamlogd_pflog_interface", &self.spamlogd_pflog_interface)
            .field("spamlogd_whiteexp", &self.spamlogd_whiteexp)
            .field("spamlogd_sync_targets", &self.spamlogd_sync_targets)
            .finish()
    }
}

fn valid_sync_target(target: &str) -> bool {
    if target.is_empty()
        || target.len() > 255
        || target.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    if let Some((iface, ttl)) = target.split_once(':') {
        if iface.contains(':') || !valid_ifname(iface) || ttl.is_empty() {
            return false;
        }
        if !ttl.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        return matches!(ttl.parse::<u16>(), Ok(1..=255));
    }
    if valid_ifname(target) {
        return true;
    }
    if let Ok(addr) = target.parse::<IpAddr>() {
        return matches!(addr, IpAddr::V4(_)) && valid_usable_ip(addr);
    }
    valid_dns_name(target)
}

fn valid_allowed_domain(domain: &str) -> bool {
    let suffix = domain.strip_prefix('@').unwrap_or(domain);
    valid_dns_name(suffix)
}

fn valid_remote_source(source: &str) -> bool {
    if source.is_empty() || source.len() > 1024 || source.contains("://") {
        return false;
    }
    if source.bytes().any(|b| {
        !(0x21..=0x7e).contains(&b)
            || matches!(
                b,
                b'"' | b'\'' | b'\\' | b'<' | b'>' | b'`' | b'^' | b'{' | b'|' | b'}'
            )
    }) {
        return false;
    }
    valid_url_http(&format!("https://{source}"))
}

fn valid_exec_source(source: &str) -> bool {
    if source.is_empty() || source.len() > 1024 {
        return false;
    }
    if source
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || matches!(b, b'"' | b'\'' | b'\\'))
    {
        return false;
    }
    let mut parts = source.split(' ').filter(|part| !part.is_empty());
    let Some(command) = parts.next() else {
        return false;
    };
    if !valid_abs_path(command) {
        return false;
    }
    parts.all(|arg| arg.len() <= 255 && arg.bytes().all(|b| b.is_ascii_graphic()))
}

fn valid_list_source(method: SpamdListMethod, source: &str) -> bool {
    match method {
        SpamdListMethod::File => valid_abs_path(source),
        SpamdListMethod::Http | SpamdListMethod::Https | SpamdListMethod::Ftp => {
            valid_remote_source(source)
        }
        SpamdListMethod::Exec => valid_exec_source(source),
    }
}

fn valid_inline_message(message: &str) -> bool {
    !message.is_empty()
        && message.chars().count() <= 2048
        && !message.chars().any(|c| c.is_control() && c != '\n')
}

fn escape_spamd_message(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    for c in message.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

/// Escape a colon in an unquoted `cgetent(3)` capability value. `cgetstr(3)`
/// decodes `\C` back to a colon.
fn escape_cgetent_value(value: &str) -> String {
    value.replace(':', "\\C")
}

fn push_pair(flags: &mut Vec<String>, flag: &str, value: impl ToString) {
    flags.push(flag.to_string());
    flags.push(value.to_string());
}

impl SpamdConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if self.max_connections < 800 {
            report.error(
                "max_connections",
                "invalid_max_connections",
                "max_connections must be at least 800 (OpenBSD spamd minimum)",
            );
        }
        if let Some(max_black) = self.max_black {
            if max_black > self.max_connections {
                report.error(
                    "max_black",
                    "max_black_exceeds_max_connections",
                    "max_black must not exceed max_connections",
                );
            }
        }
        if !valid_usable_ip(self.bind_address) {
            report.error(
                "bind_address",
                "invalid_bind_address",
                "bind_address must be a usable unicast address",
            );
        }
        if self.port == 0 {
            report.error("port", "invalid_port", "spamd port must not be 0");
        }
        if let Some(hostname) = &self.banner_hostname {
            if !valid_safe_identifier(hostname, 255) {
                report.error(
                    "banner_hostname",
                    "invalid_banner_hostname",
                    "banner_hostname must be a non-empty safe hostname token",
                );
            }
        }
        if let Some(version) = &self.banner_version {
            let safe_flag_chars = version.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'-' | b'_' | b'.' | b'/' | b':' | b'@' | b'+' | b',' | b'=' | b'%'
                    )
            });
            if version.is_empty() || version.chars().count() > 256 || !safe_flag_chars {
                report.error(
                    "banner_version",
                    "invalid_banner_version",
                    "banner_version must be 1..=256 visible ASCII token characters (letters, digits, -_. /:@+,=%) because it is passed in rc.conf.local flags",
                );
            }
        }

        if let Some(cert) = &self.tls_cert {
            if !valid_abs_path(cert) {
                report.error(
                    "tls_cert",
                    "invalid_path",
                    "tls_cert must be an absolute safe path",
                );
            }
        }
        if let Some(key) = &self.tls_key {
            if !valid_abs_path(key) {
                report.error(
                    "tls_key",
                    "invalid_path",
                    "tls_key must be an absolute safe path",
                );
            }
        }
        match (&self.tls_cert, &self.tls_key) {
            (Some(_), None) => report.error(
                "tls_key",
                "tls_pair_required",
                "tls_key is required when tls_cert is set",
            ),
            (None, Some(_)) => report.error(
                "tls_cert",
                "tls_pair_required",
                "tls_cert is required when tls_key is set",
            ),
            _ => {}
        }

        if self.passtime_minutes == 0 {
            report.error(
                "passtime_minutes",
                "invalid_passtime",
                "greylist passtime must be at least 1 minute",
            );
        }
        if self.greyexp_hours == 0 {
            report.error(
                "greyexp_hours",
                "invalid_greyexp",
                "greylist greyexp must be at least 1 hour",
            );
        }
        if self.whiteexp_hours == 0 {
            report.error(
                "whiteexp_hours",
                "invalid_whiteexp",
                "greylist whiteexp must be at least 1 hour",
            );
        }
        if self.grey_stutter_seconds > 90 {
            report.error(
                "grey_stutter_seconds",
                "invalid_grey_stutter",
                "grey stutter must be between 0 and 90 seconds",
            );
        }
        if self.char_delay_seconds > 10 {
            report.error(
                "char_delay_seconds",
                "invalid_char_delay",
                "character delay must be between 0 and 10 seconds",
            );
        }
        if let Some(window) = self.receive_window {
            if window == 0 || window > i32::MAX as u32 {
                report.error(
                    "receive_window",
                    "invalid_receive_window",
                    "receive window must be between 1 and 2147483647 bytes",
                );
            }
        }

        if let Some(addr) = self.low_priority_mx {
            if !matches!(addr, IpAddr::V4(_)) || !valid_usable_ip(addr) {
                report.error(
                    "low_priority_mx",
                    "invalid_low_priority_mx",
                    "low_priority_mx must be a usable IPv4 address",
                );
            }
        }
        if let Some(iface) = &self.sync_listen {
            if !valid_ifname(iface) {
                report.error(
                    "sync_listen",
                    "invalid_interface",
                    "sync_listen must be a valid OpenBSD interface name",
                );
            }
        }
        for (i, target) in self.sync_targets.iter().enumerate() {
            if !valid_sync_target(target) {
                report.error(
                    format!("sync_targets[{i}]"),
                    "invalid_sync_target",
                    "sync target must be interface[:ttl], an IPv4 address or a hostname",
                );
            }
        }
        for (i, domain) in self.allowed_domains.iter().enumerate() {
            if !valid_allowed_domain(domain) {
                report.error(
                    format!("allowed_domains[{i}]"),
                    "invalid_domain",
                    "allowed domain suffix must be a valid DNS name with an optional leading @",
                );
            }
        }

        let mut seen_names: HashSet<&str> = HashSet::new();
        let mut capabilities: HashMap<&str, SpamdListCapability> = HashMap::new();
        for (i, list) in self.lists.iter().enumerate() {
            let base = format!("lists[{i}]");
            if list.name == "all" {
                report.error(
                    format!("{base}.name"),
                    "reserved_name",
                    "list name `all` is reserved for the spamd.conf order entry",
                );
            } else if !valid_safe_identifier(&list.name, 64) {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    "list name must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$",
                );
            }
            if !seen_names.insert(list.name.as_str()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    "duplicate spamd list name",
                );
            }
            capabilities
                .entry(list.name.as_str())
                .or_insert(list.capability);

            if list.message.is_some() && list.message_file.is_some() {
                report.error(
                    format!("{base}.message"),
                    "message_conflict",
                    "specify either message or message_file, not both",
                );
            }
            if list.capability == SpamdListCapability::Black
                && list.message.is_none()
                && list.message_file.is_none()
            {
                report.error(
                    format!("{base}.message"),
                    "message_required",
                    "blacklist entries require message or message_file",
                );
            }
            if let Some(message) = &list.message {
                if !valid_inline_message(message) {
                    report.error(
                        format!("{base}.message"),
                        "invalid_message",
                        "message must be 1..=2048 characters and must not contain control characters other than newline",
                    );
                }
            }
            if let Some(path) = &list.message_file {
                if !valid_abs_path(path) {
                    report.error(
                        format!("{base}.message_file"),
                        "invalid_message_file",
                        "message_file must be an absolute safe path",
                    );
                }
            }
            if list.source.trim().is_empty() {
                report.error(
                    format!("{base}.source"),
                    "source_required",
                    "list source must not be empty",
                );
            } else if !valid_list_source(list.method, &list.source) {
                report.error(
                    format!("{base}.source"),
                    "invalid_source",
                    "list source is invalid for the selected method",
                );
            }
        }

        let mut seen_all: HashSet<&str> = HashSet::new();
        for (i, name) in self.all_order.iter().enumerate() {
            match capabilities.get(name.as_str()).copied() {
                None => report.error(
                    format!("all_order[{i}]"),
                    "unknown_list",
                    "all_order references an unknown spamd list",
                ),
                Some(capability) => {
                    if !seen_all.insert(name.as_str()) && capability != SpamdListCapability::White {
                        report.error(
                            format!("all_order[{i}]"),
                            "duplicate_list_in_all",
                            "only white lists may be repeated in all_order",
                        );
                    }
                }
            }
        }

        let mut seen_interfaces: HashSet<&str> = HashSet::new();
        for (i, iface) in self.pf_interfaces.iter().enumerate() {
            if !valid_ifname(iface) {
                report.error(
                    format!("pf_interfaces[{i}]"),
                    "invalid_interface",
                    "pf_interfaces entries must be valid OpenBSD interface names",
                );
            }
            if !seen_interfaces.insert(iface.as_str()) {
                report.error(
                    format!("pf_interfaces[{i}]"),
                    "duplicate_interface",
                    "duplicate pf_interfaces entry",
                );
            }
        }
        if self.pf_smtp_port == 0 {
            report.error("pf_smtp_port", "invalid_port", "pf_smtp_port must not be 0");
        }

        if let Some(iface) = &self.spamlogd_interface {
            if !valid_ifname(iface) {
                report.error(
                    "spamlogd_interface",
                    "invalid_interface",
                    "spamlogd_interface must be a valid OpenBSD interface name",
                );
            }
        }
        if !valid_ifname(&self.spamlogd_pflog_interface) {
            report.error(
                "spamlogd_pflog_interface",
                "invalid_interface",
                "spamlogd_pflog_interface must be a valid OpenBSD pflog interface name",
            );
        }
        if let Some(hours) = self.spamlogd_whiteexp {
            if !(1..=2160).contains(&hours) {
                report.error(
                    "spamlogd_whiteexp",
                    "invalid_whiteexp",
                    "spamlogd whiteexp must be between 1 and 2160 hours",
                );
            }
        }
        for (i, target) in self.spamlogd_sync_targets.iter().enumerate() {
            if !valid_sync_target(target) {
                report.error(
                    format!("spamlogd_sync_targets[{i}]"),
                    "invalid_sync_target",
                    "spamlogd sync target must be interface[:ttl], an IPv4 address or a hostname",
                );
            }
        }

        crate::util::log_validation("spamd", &report);
        report
    }

    pub fn render(&self) -> String {
        render_spamd_conf(self)
    }

    pub fn render_spamd_conf(&self) -> String {
        render_spamd_conf(self)
    }

    pub fn render_spamd_allowed_domains(&self) -> String {
        render_spamd_allowed_domains(self)
    }

    pub fn render_spamd_key(&self) -> Option<String> {
        render_spamd_key(self)
    }

    pub fn render_spamd_anchor(&self) -> String {
        render_spamd_anchor(self)
    }

    pub fn render_spamd_flags(&self) -> Vec<String> {
        render_spamd_flags(self)
    }

    pub fn render_spamlogd_flags(&self) -> Vec<String> {
        render_spamlogd_flags(self)
    }

    pub fn render_spamd_setup_flags(&self) -> Vec<String> {
        render_spamd_setup_flags(self)
    }

    /// Replace stored secrets with the [`REDACTED`] placeholder.
    pub fn redact_secrets(&mut self) {
        redact_spamd(self);
    }

    /// Restore redacted secrets from `existing`.
    pub fn preserve_secrets(&mut self, existing: &Self) -> Result<(), String> {
        preserve_spamd_secrets(self, existing)
    }
}

/// Render an OpenBSD `spamd.conf(5)` file in `cgetent(3)` syntax.
///
/// The `all:` entry is emitted first with list names in configured order.
/// Each list follows with capability, optional message, method and source
/// capabilities. Inline messages escape backslash and double quote, and
/// encode newlines as `\n`. Validation must be run before rendering. Logs
/// only list counts and output size at `debug`; messages and sources are never
/// logged.
pub fn render_spamd_conf(config: &SpamdConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    out.push_str("all:");
    if !config.all_order.is_empty() {
        out.push_str("\\\n\t:");
        for (i, name) in config.all_order.iter().enumerate() {
            if i > 0 {
                out.push(':');
            }
            out.push_str(name);
        }
        out.push(':');
    }
    out.push('\n');

    if !config.lists.is_empty() {
        out.push('\n');
    }
    for (i, list) in config.lists.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let _ = writeln!(out, "{}:\\", list.name);
        let _ = writeln!(out, "\t:{}:\\", list.capability.as_str());
        if let Some(path) = &list.message_file {
            let _ = writeln!(out, "\t:msg={}:\\", escape_cgetent_value(path));
        } else if let Some(message) = &list.message {
            let _ = writeln!(out, "\t:msg=\"{}\":\\", escape_spamd_message(message));
        }
        let _ = writeln!(out, "\t:method={}:\\", list.method.as_str());
        let _ = writeln!(out, "\t:file={}:", escape_cgetent_value(&list.source));
    }

    tracing::debug!(
        artifact = "spamd.conf",
        lists = config.lists.len(),
        all_entries = config.all_order.len(),
        bytes = out.len(),
        "rendered spamd configuration"
    );
    out
}

/// Render an OpenBSD `/etc/mail/spamd.alloweddomains` file.
///
/// Returns an empty string when no allowed domains are configured. Otherwise
/// emits the managed-file header followed by one suffix per line.
pub fn render_spamd_allowed_domains(config: &SpamdConfig) -> String {
    if config.allowed_domains.is_empty() {
        tracing::debug!(
            artifact = "spamd.alloweddomains",
            domains = 0usize,
            bytes = 0usize,
            "rendered spamd allowed domains"
        );
        return String::new();
    }
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    for domain in &config.allowed_domains {
        let _ = writeln!(out, "{domain}");
    }
    tracing::debug!(
        artifact = "spamd.alloweddomains",
        domains = config.allowed_domains.len(),
        bytes = out.len(),
        "rendered spamd allowed domains"
    );
    out
}

/// Render `/etc/mail/spamd.key` contents when [`SpamdConfig::sync_key`] is set.
///
/// The returned contents are secret material. Write the artifact with mode
/// 0600 and never log or display the value.
pub fn render_spamd_key(config: &SpamdConfig) -> Option<String> {
    let rendered = config.sync_key.clone();
    tracing::debug!(
        artifact = "spamd.key",
        present = rendered.is_some(),
        bytes = rendered.as_ref().map(String::len).unwrap_or(0),
        "rendered spamd sync key"
    );
    rendered
}

/// Render pf anchor rules for `spamd(8)`.
///
/// Greylist mode uses `<spamd-white>` and diverts all SMTP connections to
/// `spamd` while passing whitelisted senders to the real MTA. Blacklist-only
/// mode uses the `<spamd>` table and diverts only matching senders. Both modes
/// log outgoing SMTP connections. Returns an empty string when no
/// `pf_interfaces` are configured.
pub fn render_spamd_anchor(config: &SpamdConfig) -> String {
    if config.pf_interfaces.is_empty() {
        return String::new();
    }
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    if config.mode == SpamdMode::BlacklistOnly {
        let _ = writeln!(out, "table <{SPAMD_BLACK_TABLE}> persist");
        for iface in &config.pf_interfaces {
            let _ = writeln!(
                out,
                "pass in on {iface} inet proto tcp from <{SPAMD_BLACK_TABLE}> to any port {} divert-to {} port {}",
                config.pf_smtp_port, config.bind_address, config.port
            );
            let _ = writeln!(
                out,
                "pass out log on {iface} proto tcp to any port {}",
                config.pf_smtp_port
            );
        }
    } else {
        let _ = writeln!(out, "table <{SPAMD_WHITE_TABLE}> persist");
        for iface in &config.pf_interfaces {
            let _ = writeln!(
                out,
                "pass in on {iface} proto tcp to any port {} divert-to {} port {}",
                config.pf_smtp_port, config.bind_address, config.port
            );
            let _ = writeln!(
                out,
                "pass in on {iface} proto tcp from <{SPAMD_WHITE_TABLE}> to any port {}",
                config.pf_smtp_port
            );
            let _ = writeln!(
                out,
                "pass out log on {iface} proto tcp to any port {}",
                config.pf_smtp_port
            );
        }
    }
    tracing::debug!(
        artifact = "spamd.anchor",
        interfaces = config.pf_interfaces.len(),
        mode = ?config.mode,
        bytes = out.len(),
        "rendered spamd pf anchor"
    );
    out
}

/// Render `spamd_flags` for `/etc/rc.conf.local`.
///
/// Only non-default options are emitted, except `-b` which is always emitted
/// in blacklist-only mode. Order is deterministic: `-b`, `-5`, `-B`, `-C`,
/// `-c`, `-d`, `-G`, `-h`, `-K`, `-l`, `-M`, `-n`, `-p`, `-S`, `-s`, `-w`,
/// `-v`, repeated `-Y`, then `-y`. The sync key contents are never included.
pub fn render_spamd_flags(config: &SpamdConfig) -> Vec<String> {
    let mut flags = Vec::new();
    if config.mode == SpamdMode::BlacklistOnly {
        flags.push("-b".to_string());
    }
    match config.error_code {
        SpamdErrorCode::Code450 => {}
        SpamdErrorCode::Code550 => flags.push("-5".to_string()),
    }
    if let Some(max_black) = config.max_black {
        push_pair(&mut flags, "-B", max_black);
    }
    if let Some(cert) = &config.tls_cert {
        push_pair(&mut flags, "-C", cert);
    }
    if config.max_connections != DEFAULT_MAX_CONNECTIONS {
        push_pair(&mut flags, "-c", config.max_connections);
    }
    if config.debug {
        flags.push("-d".to_string());
    }
    if config.passtime_minutes != DEFAULT_PASSTIME_MINUTES
        || config.greyexp_hours != DEFAULT_GREYEXP_HOURS
        || config.whiteexp_hours != DEFAULT_WHITEEXP_HOURS
    {
        push_pair(
            &mut flags,
            "-G",
            format!(
                "{}:{}:{}",
                config.passtime_minutes, config.greyexp_hours, config.whiteexp_hours
            ),
        );
    }
    if let Some(hostname) = &config.banner_hostname {
        push_pair(&mut flags, "-h", hostname);
    }
    if let Some(key) = &config.tls_key {
        push_pair(&mut flags, "-K", key);
    }
    if config.bind_address != default_bind_address() {
        push_pair(&mut flags, "-l", config.bind_address);
    }
    if let Some(addr) = config.low_priority_mx {
        push_pair(&mut flags, "-M", addr);
    }
    if let Some(version) = &config.banner_version {
        push_pair(&mut flags, "-n", version);
    }
    if config.port != DEFAULT_PORT {
        push_pair(&mut flags, "-p", config.port);
    }
    if config.grey_stutter_seconds != DEFAULT_GREY_STUTTER_SECONDS {
        push_pair(&mut flags, "-S", config.grey_stutter_seconds);
    }
    if config.char_delay_seconds != DEFAULT_CHAR_DELAY_SECONDS {
        push_pair(&mut flags, "-s", config.char_delay_seconds);
    }
    if let Some(window) = config.receive_window {
        push_pair(&mut flags, "-w", window);
    }
    if config.verbose {
        flags.push("-v".to_string());
    }
    for target in &config.sync_targets {
        push_pair(&mut flags, "-Y", target);
    }
    if let Some(iface) = &config.sync_listen {
        push_pair(&mut flags, "-y", iface);
    }
    tracing::debug!(
        flags = flags.len(),
        mode = ?config.mode,
        "rendered spamd flags"
    );
    flags
}

/// Render `spamlogd_flags` for `/etc/rc.conf.local`.
///
/// Order is deterministic: `-D`, `-I`, `-i`, `-l`, `-W`, then repeated `-Y`.
/// The default `pflog0` interface is omitted.
pub fn render_spamlogd_flags(config: &SpamdConfig) -> Vec<String> {
    let mut flags = Vec::new();
    if config.spamlogd_debug {
        flags.push("-D".to_string());
    }
    if config.spamlogd_inbound_only {
        flags.push("-I".to_string());
    }
    if let Some(iface) = &config.spamlogd_interface {
        push_pair(&mut flags, "-i", iface);
    }
    if config.spamlogd_pflog_interface != DEFAULT_PFLOG_INTERFACE {
        push_pair(&mut flags, "-l", &config.spamlogd_pflog_interface);
    }
    if let Some(hours) = config.spamlogd_whiteexp {
        push_pair(&mut flags, "-W", hours);
    }
    for target in &config.spamlogd_sync_targets {
        push_pair(&mut flags, "-Y", target);
    }
    tracing::debug!(
        flags = flags.len(),
        enabled = config.spamlogd_enabled,
        "rendered spamlogd flags"
    );
    flags
}

/// Render `spamd-setup` flags. Returns `-b` in blacklist-only mode and an
/// empty list otherwise; the caller handles daemonization `-D`.
pub fn render_spamd_setup_flags(config: &SpamdConfig) -> Vec<String> {
    let flags = if config.mode == SpamdMode::BlacklistOnly {
        vec!["-b".to_string()]
    } else {
        Vec::new()
    };
    tracing::debug!(
        flags = flags.len(),
        mode = ?config.mode,
        "rendered spamd-setup flags"
    );
    flags
}

/// Replace [`SpamdConfig::sync_key`] with [`REDACTED`] in place. Empty keys
/// are left untouched. Never logs secret values.
pub fn redact_spamd(config: &mut SpamdConfig) {
    if let Some(key) = &mut config.sync_key {
        if !key.is_empty() {
            *key = REDACTED.to_string();
        }
    }
}

/// Restore the stored sync key when `incoming` carries the [`REDACTED`]
/// placeholder. Returns an error when no stored key exists so the literal
/// placeholder can never become an active synchronization key.
pub fn preserve_spamd_secrets(
    incoming: &mut SpamdConfig,
    existing: &SpamdConfig,
) -> Result<(), String> {
    if incoming.sync_key.as_deref() == Some(REDACTED) {
        match existing
            .sync_key
            .as_deref()
            .filter(|key| !key.is_empty() && *key != REDACTED)
        {
            Some(key) => incoming.sync_key = Some(key.to_string()),
            None => {
                return Err(format!(
                    "cannot use {REDACTED} placeholder as a new spamd sync key; supply a key"
                ))
            }
        }
    }
    Ok(())
}
