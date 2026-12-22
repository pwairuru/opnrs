//! Captive portal model, validation and pf anchor renderer.
//!
//! The anchor references the authenticated client table
//! [`CAPTIVE_TABLE`] and the MAC bypass table [`CAPTIVE_BYPASS_TABLE`], which
//! the pf registry defines in the main `pf.conf` via extra tables. All rules
//! are verified with `pfctl -nf` on OpenBSD 8.0, including the
//! `rdr-to (<if>) port <port>` redirect form.
//!
//! Bypass entries are rendered as `pass in quick` rules at the top of each
//! interface block, before DNS/DHCP/portal rules and the portal redirect.
//! OpenBSD pf.conf has no `mac-source` match keyword, so MAC bypass entries
//! are matched through the `CAPTIVE_BYPASS_TABLE` table populated at runtime
//! from the MAC-to-IP tracker. `bandwidth_kbit` is advisory metadata consumed
//! by the UI or a proxy shaper; it has no PF syntax here.

use crate::dhcp::normalize_mac;
use crate::util::{cidr_network, valid_description, valid_ifname, valid_url_http};
use ipnet::IpNet;
use opnrs_auth::{AuthConfig, LdapConfig, RadiusConfig, REDACTED};
use opnrs_core::validation::{ValidationIssue, ValidationReport};
use opnrs_core::Id;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

/// Name of the pf table holding authenticated captive portal clients.
pub const CAPTIVE_TABLE: &str = "opnrs_cp_authed";

/// Name of the pf table holding current addresses of bypassed MAC devices.
pub const CAPTIVE_BYPASS_TABLE: &str = "opnrs_cp_bypass";

/// Maximum number of captive portal bypass entries.
const MAX_BYPASS_ENTRIES: usize = 1024;

/// Maximum bandwidth limit in kbit/s accepted on a bypass entry.
const MAX_BYPASS_BANDWIDTH_KBIT: u32 = 10_000_000;

fn default_true() -> bool {
    true
}

fn default_portal_port() -> u16 {
    8088
}

fn default_title() -> String {
    "Captive Portal".to_string()
}

fn default_session_timeout() -> u32 {
    3600
}

fn default_idle_timeout() -> u32 {
    600
}

fn default_voucher_max_clients() -> u8 {
    1
}

fn default_accent_color() -> String {
    "#2563eb".to_string()
}

fn default_background_color() -> String {
    "#f1f5f9".to_string()
}

fn default_success_text() -> String {
    "You are connected to the Internet.".to_string()
}

fn default_logged_out_text() -> String {
    "You have been signed out.".to_string()
}

/// Authentication method offered by the public captive portal page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PortalAuthMode {
    #[default]
    #[serde(
        alias = "clickthrough",
        alias = "ClickThrough",
        alias = "click-through",
        alias = "Click"
    )]
    ClickThrough,
    #[serde(alias = "Password", alias = "PASSWORD")]
    Password,
    #[serde(alias = "Voucher")]
    Voucher,
    #[serde(alias = "local", alias = "LocalUsers", alias = "local-users")]
    LocalUsers,
    #[serde(alias = "LDAP", alias = "Ldap")]
    Ldap,
    #[serde(
        alias = "activedirectory",
        alias = "ad",
        alias = "AD",
        alias = "ActiveDirectory",
        alias = "active-directory"
    )]
    ActiveDirectory,
    #[serde(alias = "RADIUS", alias = "Radius")]
    Radius,
}

impl PortalAuthMode {
    /// Canonical snake_case identifier used by forms, templates and the API.
    pub fn as_str(self) -> &'static str {
        match self {
            PortalAuthMode::ClickThrough => "click_through",
            PortalAuthMode::Password => "password",
            PortalAuthMode::Voucher => "voucher",
            PortalAuthMode::LocalUsers => "local_users",
            PortalAuthMode::Ldap => "ldap",
            PortalAuthMode::ActiveDirectory => "active_directory",
            PortalAuthMode::Radius => "radius",
        }
    }

    /// Parse a form or API authentication method name. Accepts the common
    /// short aliases (`local`, `ad`, `clickthrough`, ...). Returns `None` for
    /// unknown methods.
    pub fn parse(value: &str) -> Option<Self> {
        let normalized = value.trim().to_ascii_lowercase().replace('-', "_");
        match normalized.as_str() {
            "click_through" | "clickthrough" | "click" => Some(PortalAuthMode::ClickThrough),
            "password" => Some(PortalAuthMode::Password),
            "voucher" => Some(PortalAuthMode::Voucher),
            "local_users" | "local" | "localusers" => Some(PortalAuthMode::LocalUsers),
            "ldap" => Some(PortalAuthMode::Ldap),
            "active_directory" | "activedirectory" | "ad" => Some(PortalAuthMode::ActiveDirectory),
            "radius" => Some(PortalAuthMode::Radius),
            _ => None,
        }
    }
}

/// Visual layout used by the public captive portal page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PortalLayout {
    #[default]
    #[serde(alias = "Card")]
    Card,
    #[serde(alias = "Split")]
    Split,
    #[serde(alias = "Banner")]
    Banner,
}

impl PortalLayout {
    pub fn as_str(self) -> &'static str {
        match self {
            PortalLayout::Card => "card",
            PortalLayout::Split => "split",
            PortalLayout::Banner => "banner",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "card" => Some(PortalLayout::Card),
            "split" => Some(PortalLayout::Split),
            "banner" => Some(PortalLayout::Banner),
            _ => None,
        }
    }
}

/// Page customization for the public captive portal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PortalTemplateConfig {
    pub layout: PortalLayout,
    pub accent_color: String,
    pub background_color: String,
    pub logo_url: Option<String>,
    pub header_html: String,
    pub footer_html: String,
    pub custom_css: String,
    pub terms_text: String,
    pub success_text: String,
    pub logged_out_text: String,
}

impl Default for PortalTemplateConfig {
    fn default() -> Self {
        PortalTemplateConfig {
            layout: PortalLayout::Card,
            accent_color: default_accent_color(),
            background_color: default_background_color(),
            logo_url: None,
            header_html: String::new(),
            footer_html: String::new(),
            custom_css: String::new(),
            terms_text: String::new(),
            success_text: default_success_text(),
            logged_out_text: default_logged_out_text(),
        }
    }
}

fn valid_hex_color(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.first() != Some(&b'#') || !(bytes.len() == 4 || bytes.len() == 7) {
        return false;
    }
    bytes[1..].iter().all(|b| b.is_ascii_hexdigit())
}

fn valid_safe_logo_url(value: &str) -> bool {
    if valid_url_http(value) {
        return true;
    }
    value.starts_with('/')
        && !value.starts_with("//")
        && value.len() <= 512
        && !value.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '\\')
        })
}

fn valid_safe_html(value: &str) -> bool {
    if value.chars().count() > 4096
        || value
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    const FORBIDDEN: &[&str] = &[
        "<script",
        "</script",
        "<iframe",
        "<object",
        "<embed",
        "javascript:",
        "onerror=",
        "onload=",
        "onmouseover=",
    ];
    !FORBIDDEN.iter().any(|token| lower.contains(token))
}

fn valid_custom_css(value: &str) -> bool {
    value.chars().count() <= 8192
        && !value.contains('<')
        && !value
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
}

impl PortalTemplateConfig {
    /// Validate colors, logo URL, admin HTML fragments, custom CSS and text
    /// lengths. Returned issue paths are relative to the template section.
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();
        if !valid_hex_color(&self.accent_color) {
            report.error(
                "accent_color",
                "invalid_color",
                "accent color must be a #RGB or #RRGGBB hex color",
            );
        }
        if !valid_hex_color(&self.background_color) {
            report.error(
                "background_color",
                "invalid_color",
                "background color must be a #RGB or #RRGGBB hex color",
            );
        }
        if let Some(logo) = &self.logo_url {
            if !valid_safe_logo_url(logo) {
                report.error(
                    "logo_url",
                    "invalid_logo_url",
                    "logo URL must be an http(s) URL or a safe absolute path starting with /",
                );
            }
        }
        if !valid_safe_html(&self.header_html) {
            report.error(
                "header_html",
                "invalid_header_html",
                "header HTML must be at most 4096 characters without control characters or unsafe markup",
            );
        }
        if !valid_safe_html(&self.footer_html) {
            report.error(
                "footer_html",
                "invalid_footer_html",
                "footer HTML must be at most 4096 characters without control characters or unsafe markup",
            );
        }
        if !valid_custom_css(&self.custom_css) {
            report.error(
                "custom_css",
                "invalid_css",
                "custom CSS must be at most 8192 characters without '<' or control characters",
            );
        }
        if self.terms_text.chars().count() > 2048
            || self
                .terms_text
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            report.error(
                "terms_text",
                "invalid_terms_text",
                "terms text must be at most 2048 characters without control characters",
            );
        }
        if self.success_text.chars().count() > 512
            || self
                .success_text
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            report.error(
                "success_text",
                "invalid_success_text",
                "success text must be at most 512 characters without control characters",
            );
        }
        if self.logged_out_text.chars().count() > 512
            || self
                .logged_out_text
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            report.error(
                "logged_out_text",
                "invalid_logged_out_text",
                "logged-out text must be at most 512 characters without control characters",
            );
        }
        report
    }
}

/// Kind of captive portal bypass entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BypassKind {
    Mac,
    Ipv4,
    Ipv6,
    Subnet,
}

impl BypassKind {
    /// Canonical snake_case identifier used by forms, templates and the API.
    pub fn as_str(self) -> &'static str {
        match self {
            BypassKind::Mac => "mac",
            BypassKind::Ipv4 => "ipv4",
            BypassKind::Ipv6 => "ipv6",
            BypassKind::Subnet => "subnet",
        }
    }

    /// Parse a form or API bypass kind name.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "mac" => Some(BypassKind::Mac),
            "ipv4" | "ip4" => Some(BypassKind::Ipv4),
            "ipv6" | "ip6" => Some(BypassKind::Ipv6),
            "subnet" | "cidr" => Some(BypassKind::Subnet),
            _ => None,
        }
    }
}

/// Captive portal bypass entry for a MAC address, IP address or subnet.
///
/// `bandwidth_kbit` is advisory metadata for the UI or a proxy rate limiter;
/// it does not emit PF syntax. `expires_at` is a Unix timestamp; expired
/// entries remain valid configuration but are skipped by the anchor renderer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortalBypassEntry {
    #[serde(default)]
    pub id: Id,
    pub kind: BypassKind,
    pub value: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub bandwidth_kbit: Option<u32>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptivePortalConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub interfaces: Vec<String>,
    #[serde(default = "default_portal_port")]
    pub portal_port: u16,
    #[serde(default)]
    pub redirect_url: Option<String>,
    #[serde(default)]
    pub auth_mode: PortalAuthMode,
    #[serde(default)]
    pub password_hash: Option<String>,
    #[serde(default = "default_title")]
    pub title: String,
    #[serde(default)]
    pub welcome_text: String,
    #[serde(default = "default_session_timeout")]
    pub session_timeout_secs: u32,
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout_secs: u32,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub vouchers: Vec<PortalVoucher>,
    /// MAC, IP and subnet entries that bypass portal authentication.
    #[serde(default)]
    pub bypass_entries: Vec<PortalBypassEntry>,
    /// Enabled portal authentication methods. Empty keeps the legacy single
    /// `auth_mode` behavior through [`Self::effective_auth_methods`].
    #[serde(default)]
    pub auth_methods: Vec<PortalAuthMode>,
    #[serde(default)]
    pub ldap: Option<LdapConfig>,
    #[serde(default)]
    pub active_directory: Option<LdapConfig>,
    #[serde(default)]
    pub radius: Option<RadiusConfig>,
    #[serde(default)]
    pub template: PortalTemplateConfig,
}

impl Default for CaptivePortalConfig {
    fn default() -> Self {
        CaptivePortalConfig {
            enabled: false,
            interfaces: Vec::new(),
            portal_port: default_portal_port(),
            redirect_url: None,
            auth_mode: PortalAuthMode::default(),
            password_hash: None,
            title: default_title(),
            welcome_text: String::new(),
            session_timeout_secs: default_session_timeout(),
            idle_timeout_secs: default_idle_timeout(),
            allowed_hosts: Vec::new(),
            vouchers: Vec::new(),
            bypass_entries: Vec::new(),
            auth_methods: Vec::new(),
            ldap: None,
            active_directory: None,
            radius: None,
            template: PortalTemplateConfig::default(),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortalVoucher {
    pub id: Id,
    pub code: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_voucher_max_clients")]
    pub max_clients: u8,
    #[serde(default)]
    pub session_timeout_secs: Option<u32>,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl fmt::Debug for PortalVoucher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortalVoucher")
            .field("id", &self.id)
            .field("code", &"<redacted>")
            .field("description", &self.description)
            .field("max_clients", &self.max_clients)
            .field("session_timeout_secs", &self.session_timeout_secs)
            .field("expires_at", &self.expires_at)
            .field("enabled", &self.enabled)
            .finish()
    }
}

impl fmt::Debug for CaptivePortalConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaptivePortalConfig")
            .field("enabled", &self.enabled)
            .field("interfaces", &self.interfaces)
            .field("portal_port", &self.portal_port)
            .field("redirect_url", &self.redirect_url)
            .field("auth_mode", &self.auth_mode)
            .field(
                "password_hash",
                &self.password_hash.as_ref().map(|_| "<redacted>"),
            )
            .field("title", &self.title)
            .field("welcome_text", &self.welcome_text)
            .field("session_timeout_secs", &self.session_timeout_secs)
            .field("idle_timeout_secs", &self.idle_timeout_secs)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("vouchers", &self.vouchers)
            .field("bypass_entries", &self.bypass_entries)
            .field("auth_methods", &self.auth_methods)
            .field("ldap", &self.ldap)
            .field("active_directory", &self.active_directory)
            .field("radius", &self.radius)
            .field("template", &self.template)
            .finish()
    }
}

fn valid_voucher_code(code: &str) -> bool {
    (4..=64).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Return whether a bypass entry applies at Unix time `now`.
pub fn bypass_entry_active(entry: &PortalBypassEntry, now: u64) -> bool {
    entry.enabled
        && entry
            .expires_at
            .map(|expires| expires > now)
            .unwrap_or(true)
}

fn valid_bypass_mac(value: &str) -> Option<String> {
    let normalized = normalize_mac(value)?;
    let first_octet = u8::from_str_radix(normalized.get(..2)?, 16).ok()?;
    if normalized == "00:00:00:00:00:00" || first_octet & 1 != 0 {
        return None;
    }
    Some(normalized)
}

fn valid_bypass_ipv4(addr: Ipv4Addr) -> bool {
    !(addr.is_unspecified() || addr.is_multicast() || addr.is_broadcast())
}

fn valid_bypass_ipv6(addr: Ipv6Addr) -> bool {
    !(addr.is_unspecified() || addr.is_multicast())
}

fn valid_bypass_subnet(net: &IpNet) -> bool {
    let net = net.trunc();
    match net {
        IpNet::V4(net) => {
            !(net.addr().is_unspecified() || net.addr().is_multicast() || net.addr().is_broadcast())
        }
        IpNet::V6(net) => !(net.addr().is_unspecified() || net.addr().is_multicast()),
    }
}

fn canonical_bypass_key(kind: BypassKind, value: &str) -> Option<String> {
    match kind {
        BypassKind::Mac => valid_bypass_mac(value).map(|mac| format!("mac:{mac}")),
        BypassKind::Ipv4 => value
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|addr| valid_bypass_ipv4(*addr))
            .map(|addr| format!("ipv4:{addr}")),
        BypassKind::Ipv6 => value
            .parse::<Ipv6Addr>()
            .ok()
            .filter(|addr| valid_bypass_ipv6(*addr))
            .map(|addr| format!("ipv6:{addr}")),
        BypassKind::Subnet => value
            .parse::<IpNet>()
            .ok()
            .filter(valid_bypass_subnet)
            .map(|net| format!("subnet:{}", cidr_network(&net))),
    }
}

fn extend_backend_report(
    report: &mut ValidationReport,
    prefix: &str,
    auth_attr: &str,
    sub: ValidationReport,
) {
    let mut prefixed = ValidationReport::new();
    for issue in sub.issues() {
        let mut issue: ValidationIssue = issue.clone();
        let path = issue
            .path
            .strip_prefix(auth_attr)
            .map(|rest| rest.trim_start_matches('.'))
            .unwrap_or(&issue.path)
            .to_string();
        issue.path = if path.is_empty() {
            prefix.to_string()
        } else {
            format!("{prefix}.{path}")
        };
        prefixed.push(issue);
    }
    report.extend(prefixed);
}

impl CaptivePortalConfig {
    /// Methods enabled on the public portal. When `auth_methods` is empty the
    /// legacy `auth_mode` field is used as the single method.
    pub fn effective_auth_methods(&self) -> Vec<PortalAuthMode> {
        if self.auth_methods.is_empty() {
            vec![self.auth_mode]
        } else {
            self.auth_methods.clone()
        }
    }

    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if self.enabled && self.interfaces.is_empty() {
            report.error(
                "interfaces",
                "interfaces_required",
                "at least one interface is required when the captive portal is enabled",
            );
        }
        let mut seen_interfaces: HashSet<&str> = HashSet::new();
        for (i, iface) in self.interfaces.iter().enumerate() {
            if !valid_ifname(iface) {
                report.error(
                    format!("interfaces[{i}]"),
                    "invalid_ifname",
                    format!("invalid OpenBSD interface name: {iface:?}"),
                );
            }
            if !seen_interfaces.insert(iface.as_str()) {
                report.error(
                    format!("interfaces[{i}]"),
                    "duplicate_interface",
                    format!("duplicate captive portal interface: {iface:?}"),
                );
            }
        }

        if self.portal_port == 0 {
            report.error(
                "portal_port",
                "invalid_port",
                "captive portal port must not be 0",
            );
        }
        if let Some(url) = &self.redirect_url {
            if !valid_url_http(url) {
                report.error(
                    "redirect_url",
                    "invalid_url",
                    "redirect URL must be an http:// or https:// URL",
                );
            }
        }

        let mut seen_auth_methods: HashSet<PortalAuthMode> = HashSet::new();
        for (i, method) in self.auth_methods.iter().enumerate() {
            if !seen_auth_methods.insert(*method) {
                report.error(
                    format!("auth_methods[{i}]"),
                    "duplicate_auth_method",
                    format!(
                        "duplicate captive portal authentication method: {}",
                        method.as_str()
                    ),
                );
            }
        }

        let mut validated_methods: HashSet<PortalAuthMode> = HashSet::new();
        for mode in self.effective_auth_methods() {
            if !validated_methods.insert(mode) {
                continue;
            }
            match mode {
                PortalAuthMode::Password => match &self.password_hash {
                    None => report.error(
                        "password_hash",
                        "password_hash_required",
                        "a password hash is required for password authentication",
                    ),
                    Some(hash) => {
                        if !hash.starts_with("$argon2") {
                            report.error(
                                "password_hash",
                                "invalid_password_hash",
                                "password hash must be an Argon2 PHC string starting with $argon2",
                            );
                        }
                    }
                },
                PortalAuthMode::Voucher => {
                    if !self.vouchers.iter().any(|voucher| voucher.enabled) {
                        report.error(
                            "vouchers",
                            "vouchers_required",
                            "at least one enabled voucher is required for voucher authentication",
                        );
                    }
                }
                PortalAuthMode::ClickThrough | PortalAuthMode::LocalUsers => {}
                PortalAuthMode::Ldap => match &self.ldap {
                    None => report.error(
                        "ldap",
                        "ldap_required",
                        "an LDAP backend configuration is required when LDAP authentication is enabled",
                    ),
                    Some(ldap) => {
                        if ldap.url.trim().is_empty() {
                            report.error(
                                "ldap.url",
                                "ldap_url_required",
                                "LDAP URL is required when LDAP authentication is enabled",
                            );
                        }
                        if !ldap.enabled {
                            report.error(
                                "ldap.enabled",
                                "ldap_disabled",
                                "LDAP backend must be enabled when LDAP authentication is enabled",
                            );
                        }
                    }
                },
                PortalAuthMode::ActiveDirectory => match &self.active_directory {
                    None => report.error(
                        "active_directory",
                        "active_directory_required",
                        "an Active Directory backend configuration is required when Active Directory authentication is enabled",
                    ),
                    Some(ad) => {
                        if ad.url.trim().is_empty() {
                            report.error(
                                "active_directory.url",
                                "active_directory_url_required",
                                "Active Directory URL is required when Active Directory authentication is enabled",
                            );
                        } else if ad.url.trim().to_ascii_lowercase().starts_with("ldap://") {
                            report.error(
                                "active_directory.url",
                                "ldaps_required",
                                "Active Directory must use an ldaps:// URL",
                            );
                        }
                        if !ad.enabled {
                            report.error(
                                "active_directory.enabled",
                                "active_directory_disabled",
                                "Active Directory backend must be enabled when Active Directory authentication is enabled",
                            );
                        }
                    }
                },
                PortalAuthMode::Radius => match &self.radius {
                    None => report.error(
                        "radius",
                        "radius_required",
                        "a RADIUS backend configuration is required when RADIUS authentication is enabled",
                    ),
                    Some(radius) => {
                        if radius.server.trim().is_empty() {
                            report.error(
                                "radius.server",
                                "radius_server_required",
                                "RADIUS server is required when RADIUS authentication is enabled",
                            );
                        }
                        if !radius.enabled {
                            report.error(
                                "radius.enabled",
                                "radius_disabled",
                                "RADIUS backend must be enabled when RADIUS authentication is enabled",
                            );
                        }
                    }
                },
            }
        }

        if let Some(ldap) = &self.ldap {
            let auth = AuthConfig {
                enabled: false,
                ldap: Some(ldap.clone()),
                ..Default::default()
            };
            extend_backend_report(&mut report, "ldap", "ldap", auth.validate());
        }
        if let Some(ad) = &self.active_directory {
            let auth = AuthConfig {
                enabled: false,
                ldap: Some(ad.clone()),
                ..Default::default()
            };
            extend_backend_report(&mut report, "active_directory", "ldap", auth.validate());
        }
        if let Some(radius) = &self.radius {
            let auth = AuthConfig {
                enabled: false,
                radius: Some(radius.clone()),
                ..Default::default()
            };
            extend_backend_report(&mut report, "radius", "radius", auth.validate());
        }

        report.extend_prefixed("template", self.template.validate());

        if self.title.is_empty()
            || self.title.chars().count() > 128
            || self.title.chars().any(|c| c.is_control())
        {
            report.error(
                "title",
                "invalid_title",
                "title must be 1..=128 characters without control characters",
            );
        }
        if self.welcome_text.chars().count() > 2048
            || self
                .welcome_text
                .chars()
                .any(|c| c.is_control() && c != '\n')
        {
            report.error(
                "welcome_text",
                "invalid_welcome_text",
                "welcome text must be at most 2048 characters without control characters",
            );
        }
        if !(60..=604_800).contains(&self.session_timeout_secs) {
            report.error(
                "session_timeout_secs",
                "invalid_session_timeout",
                format!(
                    "session timeout must be between 60 and 604800 seconds, got {}",
                    self.session_timeout_secs
                ),
            );
        }
        if !(1..=604_800).contains(&self.idle_timeout_secs) {
            report.error(
                "idle_timeout_secs",
                "invalid_idle_timeout",
                format!(
                    "idle timeout must be between 1 and 604800 seconds, got {}",
                    self.idle_timeout_secs
                ),
            );
        }
        for (i, host) in self.allowed_hosts.iter().enumerate() {
            if host.parse::<IpAddr>().is_err() {
                report.error(
                    format!("allowed_hosts[{i}]"),
                    "invalid_host",
                    format!("allowed host must be an IP address: {host:?}"),
                );
            }
        }

        if self.bypass_entries.len() > MAX_BYPASS_ENTRIES {
            report.error(
                "bypass_entries",
                "too_many_bypass_entries",
                format!("at most {MAX_BYPASS_ENTRIES} bypass entries are supported"),
            );
        }
        let mut seen_bypass_ids: HashSet<&Id> = HashSet::new();
        let mut seen_bypass_values: HashSet<String> = HashSet::new();
        for (i, entry) in self.bypass_entries.iter().enumerate() {
            let base = format!("bypass_entries[{i}]");
            if !seen_bypass_ids.insert(&entry.id) {
                report.error(
                    format!("{base}.id"),
                    "duplicate_id",
                    format!("duplicate bypass entry id: {}", entry.id),
                );
            }
            if !valid_description(&entry.description) {
                report.error(
                    format!("{base}.description"),
                    "invalid_description",
                    "description must be at most 128 characters without control characters",
                );
            }
            if let Some(bandwidth) = entry.bandwidth_kbit {
                if !(1..=MAX_BYPASS_BANDWIDTH_KBIT).contains(&bandwidth) {
                    report.error(
                        format!("{base}.bandwidth_kbit"),
                        "invalid_bandwidth",
                        format!(
                            "bandwidth must be between 1 and {MAX_BYPASS_BANDWIDTH_KBIT} kbit/s, got {bandwidth}"
                        ),
                    );
                }
            }
            if entry.expires_at == Some(0) {
                report.error(
                    format!("{base}.expires_at"),
                    "invalid_expiry",
                    "expiry timestamp must be greater than 0",
                );
            }
            match canonical_bypass_key(entry.kind, &entry.value) {
                Some(key) => {
                    if !seen_bypass_values.insert(key) {
                        report.error(
                            format!("{base}.value"),
                            "duplicate_bypass_entry",
                            format!("duplicate bypass entry: {:?}", entry.value),
                        );
                    }
                }
                None => {
                    report.error(
                        format!("{base}.value"),
                        "invalid_bypass_value",
                        format!(
                            "invalid {} bypass value: {:?}",
                            entry.kind.as_str(),
                            entry.value
                        ),
                    );
                }
            }
        }

        let mut seen_voucher_ids: HashSet<&Id> = HashSet::new();
        let mut seen_codes: HashSet<&str> = HashSet::new();
        for (i, voucher) in self.vouchers.iter().enumerate() {
            let base = format!("vouchers[{i}]");
            if !seen_voucher_ids.insert(&voucher.id) {
                report.error(
                    format!("{base}.id"),
                    "duplicate_id",
                    format!("duplicate voucher id: {}", voucher.id),
                );
            }
            if !valid_voucher_code(&voucher.code) {
                report.error(
                    format!("{base}.code"),
                    "invalid_code",
                    "voucher code must be 4..=64 ASCII letters, digits or hyphens",
                );
            } else if !seen_codes.insert(voucher.code.as_str()) {
                report.error(
                    format!("{base}.code"),
                    "duplicate_code",
                    "duplicate voucher code",
                );
            }
            if !valid_description(&voucher.description) {
                report.error(
                    format!("{base}.description"),
                    "invalid_description",
                    "description must be at most 128 characters without control characters",
                );
            }
            if voucher.max_clients == 0 {
                report.error(
                    format!("{base}.max_clients"),
                    "invalid_max_clients",
                    "max_clients must be between 1 and 255",
                );
            }
            if let Some(timeout) = voucher.session_timeout_secs {
                if !(60..=604_800).contains(&timeout) {
                    report.error(
                        format!("{base}.session_timeout_secs"),
                        "invalid_session_timeout",
                        format!(
                            "voucher session timeout must be between 60 and 604800 seconds, got {timeout}"
                        ),
                    );
                }
            }
        }

        crate::util::log_validation("captiveportal", &report);
        report
    }

    pub fn render(&self) -> String {
        render_captive_portal_anchor(self)
    }

    pub fn render_pf_anchor(&self) -> String {
        render_captive_portal_anchor(self)
    }

    /// Redact secrets in place (password hash, voucher codes, backend
    /// passwords and RADIUS shared secret).
    pub fn redact_secrets(&mut self) {
        redact_portal(self);
    }

    /// Restore secrets that carry the `[redacted]` placeholder from `existing`.
    pub fn preserve_secrets(&mut self, existing: &Self) {
        preserve_portal_secrets(self, existing);
    }
}

/// Replace stored portal secrets with the `[redacted]` placeholder.
pub fn redact_portal(cfg: &mut CaptivePortalConfig) {
    if let Some(hash) = &mut cfg.password_hash {
        if !hash.is_empty() {
            *hash = REDACTED.to_string();
        }
    }
    for voucher in &mut cfg.vouchers {
        if !voucher.code.is_empty() {
            voucher.code = REDACTED.to_string();
        }
    }
    if let Some(ldap) = cfg.ldap.as_mut() {
        if ldap.bind_password.is_some() {
            ldap.bind_password = Some(REDACTED.to_string());
        }
    }
    if let Some(ad) = cfg.active_directory.as_mut() {
        if ad.bind_password.is_some() {
            ad.bind_password = Some(REDACTED.to_string());
        }
    }
    if let Some(radius) = cfg.radius.as_mut() {
        radius.secret = REDACTED.to_string();
    }
}

/// Restore secrets from `existing` when `incoming` carries the `[redacted]`
/// placeholder. Missing existing secrets are cleared so the placeholder can
/// never be stored as a real credential.
pub fn preserve_portal_secrets(incoming: &mut CaptivePortalConfig, existing: &CaptivePortalConfig) {
    if incoming.password_hash.as_deref() == Some(REDACTED) {
        incoming.password_hash = existing
            .password_hash
            .clone()
            .filter(|hash| hash != REDACTED);
    }
    for voucher in &mut incoming.vouchers {
        if voucher.code == REDACTED {
            voucher.code = existing
                .vouchers
                .iter()
                .find(|item| item.id == voucher.id)
                .map(|item| item.code.clone())
                .filter(|code| code != REDACTED)
                .unwrap_or_default();
        }
    }
    if let Some(ldap) = incoming.ldap.as_mut() {
        if ldap.bind_password.as_deref() == Some(REDACTED) {
            ldap.bind_password = existing
                .ldap
                .as_ref()
                .and_then(|old| old.bind_password.clone())
                .filter(|secret| secret != REDACTED);
        }
    }
    if let Some(ad) = incoming.active_directory.as_mut() {
        if ad.bind_password.as_deref() == Some(REDACTED) {
            ad.bind_password = existing
                .active_directory
                .as_ref()
                .and_then(|old| old.bind_password.clone())
                .filter(|secret| secret != REDACTED);
        }
    }
    if let Some(radius) = incoming.radius.as_mut() {
        if radius.secret == REDACTED {
            radius.secret = existing
                .radius
                .as_ref()
                .map(|old| old.secret.clone())
                .filter(|secret| secret != REDACTED)
                .unwrap_or_default();
        }
    }
}

/// Render the pf anchor body for the captive portal. The authenticated table
/// `<opnrs_cp_authed>` and MAC bypass table `<opnrs_cp_bypass>` are declared in
/// the main ruleset by the pf registry; references in the anchor rules resolve
/// against those tables. Bypass rules are emitted at the top of each interface
/// block, before the DNS, DHCP, portal port and redirect rules. Logs interface,
/// allowed-host, bypass entry and active bypass counts plus output size at
/// `debug`.
pub fn render_captive_portal_anchor(config: &CaptivePortalConfig) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    render_captive_portal_anchor_at(config, Some(now))
}

/// Render the pf anchor body using `now` for bypass expiry filtering.
///
/// `None` ignores expiry timestamps and treats every enabled bypass entry as
/// active. Disabled entries are always skipped.
pub fn render_captive_portal_anchor_at(config: &CaptivePortalConfig, now: Option<u64>) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    let port = config.portal_port;
    let active_bypass: Vec<&PortalBypassEntry> = config
        .bypass_entries
        .iter()
        .filter(|entry| match now {
            Some(now) => bypass_entry_active(entry, now),
            None => entry.enabled,
        })
        .collect();
    let has_mac_bypass = active_bypass
        .iter()
        .any(|entry| entry.kind == BypassKind::Mac);

    for iface in &config.interfaces {
        if has_mac_bypass {
            let _ = writeln!(
                out,
                "pass in quick on {iface} from <{CAPTIVE_BYPASS_TABLE}> to any keep state"
            );
        }
        for entry in &active_bypass {
            match entry.kind {
                BypassKind::Mac => {}
                BypassKind::Ipv4 => {
                    if let Ok(addr) = entry.value.parse::<Ipv4Addr>() {
                        if valid_bypass_ipv4(addr) {
                            let _ = writeln!(
                                out,
                                "pass in quick on {iface} inet from {addr} to any keep state"
                            );
                        }
                    }
                }
                BypassKind::Ipv6 => {
                    if let Ok(addr) = entry.value.parse::<Ipv6Addr>() {
                        if valid_bypass_ipv6(addr) {
                            let _ = writeln!(
                                out,
                                "pass in quick on {iface} inet6 from {addr} to any keep state"
                            );
                        }
                    }
                }
                BypassKind::Subnet => {
                    if let Ok(net) = entry.value.parse::<IpNet>() {
                        if valid_bypass_subnet(&net) {
                            let family = match &net {
                                IpNet::V4(_) => "inet",
                                IpNet::V6(_) => "inet6",
                            };
                            let cidr = cidr_network(&net);
                            let _ = writeln!(
                                out,
                                "pass in quick on {iface} {family} from {cidr} to any keep state"
                            );
                        }
                    }
                }
            }
        }
        let _ = writeln!(
            out,
            "pass in quick on {iface} proto {{ tcp udp }} from any to any port 53"
        );
        let _ = writeln!(
            out,
            "pass in quick on {iface} proto udp from any to any port {{ 67 68 }}"
        );
        let _ = writeln!(
            out,
            "pass in quick on {iface} proto tcp from any to any port {port}"
        );
        let _ = writeln!(
            out,
            "pass in quick on {iface} proto tcp from any to any port 80 rdr-to ({iface}) port {port}"
        );
        for host in &config.allowed_hosts {
            let _ = writeln!(
                out,
                "pass in quick on {iface} from {host} to any keep state"
            );
        }
        let _ = writeln!(
            out,
            "pass in quick on {iface} from <{CAPTIVE_TABLE}> to any keep state"
        );
        let _ = writeln!(
            out,
            "block in quick on {iface} all label \"opnrs-captive-portal\""
        );
    }
    tracing::debug!(
        artifact = "captiveportal.anchor",
        interfaces = config.interfaces.len(),
        allowed_hosts = config.allowed_hosts.len(),
        bypass_entries = config.bypass_entries.len(),
        bypass_entries_active = active_bypass.len(),
        bytes = out.len(),
        "rendered captive portal pf anchor"
    );
    out
}
