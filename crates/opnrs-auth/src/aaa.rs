//! Admin AAA configuration: LDAP, RADIUS, TOTP policy and external
//! authentication orchestration.
//!
//! Secrets (`LdapConfig::bind_password`, `RadiusConfig::secret`, TOTP secrets)
//! never appear in logs or `Debug` output. Use [`redact_auth`] before storing
//! or returning configuration to a UI and [`preserve_auth_secrets`] before
//! saving a redacted configuration back over the existing one.

use std::fmt;
use std::net::IpAddr;

use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};

use crate::user::Role;

/// Placeholder used by [`redact_auth`] instead of stored secrets.
pub const REDACTED: &str = "[redacted]";
pub const MAX_AUTH_DESCRIPTION_LEN: usize = 128;
pub const MIN_AUTH_TIMEOUT_SECS: u32 = 1;
pub const MAX_AUTH_TIMEOUT_SECS: u32 = 60;
pub const MAX_RADIUS_RETRIES: u8 = 5;

/// Admin authentication, authorization and accounting settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
    pub enabled: bool,
    pub ldap: Option<LdapConfig>,
    pub radius: Option<RadiusConfig>,
    pub fallback_to_local: bool,
    pub default_external_role: Role,
    pub group_role_mappings: Vec<GroupRoleMapping>,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ldap: None,
            radius: None,
            fallback_to_local: true,
            default_external_role: Role::Viewer,
            group_role_mappings: Vec::new(),
        }
    }
}

/// Map an LDAP group DN or RADIUS Class value to a local OPNrs role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRoleMapping {
    pub attribute_value: String,
    pub role: Role,
}

/// LDAP directory connection settings.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LdapConfig {
    pub enabled: bool,
    /// `ldap://host[:port]` or `ldaps://host[:port]`.
    pub url: String,
    pub bind_dn: Option<String>,
    /// Service bind password. Secret: redacted from `Debug` and logs.
    pub bind_password: Option<String>,
    pub base_dn: String,
    pub user_filter: String,
    pub group_attribute: String,
    pub timeout_secs: u32,
    pub tls_ca_path: Option<String>,
    pub verify_tls: bool,
    pub description: String,
}

impl Default for LdapConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            bind_dn: None,
            bind_password: None,
            base_dn: String::new(),
            user_filter: "(uid={username})".into(),
            group_attribute: "memberOf".into(),
            timeout_secs: 5,
            tls_ca_path: None,
            verify_tls: true,
            description: String::new(),
        }
    }
}

impl fmt::Debug for LdapConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapConfig")
            .field("enabled", &self.enabled)
            .field("url", &self.url)
            .field("bind_dn", &self.bind_dn)
            .field(
                "bind_password",
                &self.bind_password.as_ref().map(|_| REDACTED),
            )
            .field("base_dn", &self.base_dn)
            .field("user_filter", &self.user_filter)
            .field("group_attribute", &self.group_attribute)
            .field("timeout_secs", &self.timeout_secs)
            .field("tls_ca_path", &self.tls_ca_path)
            .field("verify_tls", &self.verify_tls)
            .field("description", &self.description)
            .finish()
    }
}

/// RADIUS server connection settings.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RadiusConfig {
    pub enabled: bool,
    /// Server hostname, IPv4 or unbracketed IPv6 address.
    pub server: String,
    pub port: u16,
    /// Shared RADIUS secret. Secret: redacted from `Debug` and logs.
    pub secret: String,
    pub nas_identifier: Option<String>,
    pub timeout_secs: u32,
    /// Number of retransmissions after the first request (total attempts =
    /// `retries + 1`).
    pub retries: u8,
    /// Attribute whose values are mapped through `group_role_mappings`.
    /// Defaults to 25 (Class).
    pub group_attribute: Option<u8>,
    /// Send RFC 2866 Accounting-Request Start/Interim/Stop packets.
    pub accounting_enabled: bool,
    /// UDP port for RADIUS accounting (RFC 2866, default 1813).
    pub accounting_port: u16,
    pub description: String,
}

impl Default for RadiusConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server: String::new(),
            port: 1812,
            secret: String::new(),
            nas_identifier: None,
            timeout_secs: 5,
            retries: 1,
            group_attribute: Some(25),
            accounting_enabled: false,
            accounting_port: 1813,
            description: String::new(),
        }
    }
}

impl fmt::Debug for RadiusConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RadiusConfig")
            .field("enabled", &self.enabled)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("secret", &REDACTED)
            .field("nas_identifier", &self.nas_identifier)
            .field("timeout_secs", &self.timeout_secs)
            .field("retries", &self.retries)
            .field("group_attribute", &self.group_attribute)
            .field("accounting_enabled", &self.accounting_enabled)
            .field("accounting_port", &self.accounting_port)
            .field("description", &self.description)
            .finish()
    }
}

/// Parsed LDAP URL (`ldap://` or `ldaps://`, default ports 389/636).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LdapUrl {
    pub tls: bool,
    pub host: String,
    pub port: u16,
}

pub(crate) fn has_control_chars(value: &str) -> bool {
    value.chars().any(char::is_control)
}

/// True for a valid IPv4/IPv6 literal or DNS hostname (no scheme, port,
/// whitespace or underscores).
pub(crate) fn is_valid_host(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

pub(crate) fn parse_ldap_url(url: &str) -> Result<LdapUrl, String> {
    if url.is_empty() || url != url.trim() || has_control_chars(url) {
        return Err(
            "LDAP URL must be non-empty, have no surrounding whitespace and contain no control characters"
                .into(),
        );
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| "LDAP URL must start with ldap:// or ldaps://".to_string())?;
    let tls = if scheme.eq_ignore_ascii_case("ldap") {
        false
    } else if scheme.eq_ignore_ascii_case("ldaps") {
        true
    } else {
        return Err("LDAP URL scheme must be ldap:// or ldaps://".into());
    };
    if rest.is_empty() {
        return Err("LDAP URL is missing a host".into());
    }
    if rest.contains(&['/', '?', '#', '@'][..]) || rest.chars().any(|c| c.is_ascii_whitespace()) {
        return Err("LDAP URL must contain only host[:port]".into());
    }

    let (host, port_text): (String, Option<&str>) =
        if let Some(after_bracket) = rest.strip_prefix('[') {
            let (host, tail) = after_bracket
                .split_once(']')
                .ok_or_else(|| "LDAP URL has an unterminated IPv6 address".to_string())?;
            if host.is_empty() || host.parse::<std::net::Ipv6Addr>().is_err() {
                return Err("LDAP URL IPv6 host is invalid".into());
            }
            if tail.is_empty() {
                (host.to_string(), None)
            } else if let Some(port) = tail.strip_prefix(':') {
                (host.to_string(), Some(port))
            } else {
                return Err("LDAP URL has invalid text after the IPv6 address".into());
            }
        } else {
            if rest.matches(':').count() > 1 {
                return Err("LDAP URL IPv6 addresses must be enclosed in brackets".into());
            }
            if let Some((host, port)) = rest.split_once(':') {
                (host.to_string(), Some(port))
            } else {
                (rest.to_string(), None)
            }
        };

    if host.is_empty() {
        return Err("LDAP URL is missing a host".into());
    }
    if !is_valid_host(&host) {
        return Err("LDAP URL host is invalid".into());
    }
    let port = match port_text {
        None => {
            if tls {
                636
            } else {
                389
            }
        }
        Some(text) => {
            if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                return Err("LDAP URL port must be numeric".into());
            }
            let port: u16 = text
                .parse()
                .map_err(|_| "LDAP URL port is out of range".to_string())?;
            if port == 0 {
                return Err("LDAP URL port must be between 1 and 65535".into());
            }
            port
        }
    };
    Ok(LdapUrl { tls, host, port })
}

fn validate_dn(path: &str, field: &str, value: &str, report: &mut ValidationReport) {
    if value.is_empty() || value != value.trim() {
        report.error(
            path,
            "invalid_dn",
            format!("{field} must be non-empty without surrounding whitespace"),
        );
    }
    if value.len() > 512 {
        report.error(
            path,
            "dn_too_long",
            format!("{field} must be at most 512 characters"),
        );
    }
    if has_control_chars(value) {
        report.error(
            path,
            "dn_control_chars",
            format!("{field} must not contain control characters"),
        );
    }
    if !value.is_empty() && !value.contains('=') {
        report.error(
            path,
            "invalid_dn",
            format!("{field} must be an LDAP distinguished name containing '='"),
        );
    } else if !value.is_empty()
        && value
            .split([',', ';'])
            .any(|rdn| rdn.trim().is_empty() || !rdn.contains('='))
    {
        report.error(
            path,
            "invalid_dn",
            format!("{field} must contain non-empty attribute=value RDNs"),
        );
    }
}

fn validate_description(path: &str, description: &str, report: &mut ValidationReport) {
    if description.chars().count() > MAX_AUTH_DESCRIPTION_LEN {
        report.error(
            path,
            "description_too_long",
            format!("description must be at most {MAX_AUTH_DESCRIPTION_LEN} characters"),
        );
    }
    if has_control_chars(description) {
        report.error(
            path,
            "description_control_chars",
            "description must not contain control characters",
        );
    }
}

fn validate_ldap(ldap: &LdapConfig, report: &mut ValidationReport) {
    let parsed = match parse_ldap_url(&ldap.url) {
        Ok(parsed) => Some(parsed),
        Err(err) => {
            report.error("ldap.url", "invalid_ldap_url", err);
            None
        }
    };

    match (&ldap.bind_dn, &ldap.bind_password) {
        (Some(dn), Some(password)) => {
            validate_dn("ldap.bind_dn", "bind_dn", dn, report);
            if password.is_empty() {
                report.error(
                    "ldap.bind_password",
                    "empty_secret",
                    "bind_password must not be empty when bind_dn is set",
                );
            } else if has_control_chars(password) {
                report.error(
                    "ldap.bind_password",
                    "secret_control_chars",
                    "bind_password must not contain control characters",
                );
            } else if password.len() > 512 {
                report.error(
                    "ldap.bind_password",
                    "secret_too_long",
                    "bind_password must be at most 512 characters",
                );
            }
        }
        (Some(dn), None) => {
            validate_dn("ldap.bind_dn", "bind_dn", dn, report);
            report.error(
                "ldap.bind_password",
                "missing_secret",
                "bind_password is required when bind_dn is set",
            );
        }
        (None, Some(_)) => {
            report.error(
                "ldap.bind_password",
                "unexpected_secret",
                "bind_password requires bind_dn to be set",
            );
        }
        (None, None) => {}
    }

    validate_dn("ldap.base_dn", "base_dn", &ldap.base_dn, report);

    if ldap.user_filter.is_empty()
        || ldap.user_filter != ldap.user_filter.trim()
        || has_control_chars(&ldap.user_filter)
    {
        report.error(
            "ldap.user_filter",
            "invalid_user_filter",
            "user_filter must be non-empty without surrounding whitespace or control characters",
        );
    } else {
        if ldap.user_filter.len() > 512 {
            report.error(
                "ldap.user_filter",
                "user_filter_too_long",
                "user_filter must be at most 512 characters",
            );
        }
        if ldap.user_filter.matches("{username}").count() != 1 {
            report.error(
                "ldap.user_filter",
                "user_filter_placeholder",
                "user_filter must contain {username} exactly once",
            );
        }
        if !ldap.user_filter.starts_with('(') || !ldap.user_filter.ends_with(')') {
            report.error(
                "ldap.user_filter",
                "invalid_user_filter",
                "user_filter must be a parenthesized LDAP filter",
            );
        } else {
            let mut depth = 0i32;
            let mut valid = true;
            for ch in ldap.user_filter.chars() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth < 0 {
                            valid = false;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if !valid || depth != 0 {
                report.error(
                    "ldap.user_filter",
                    "invalid_user_filter",
                    "user_filter has unbalanced parentheses",
                );
            }
        }
    }

    if ldap.group_attribute.is_empty()
        || ldap.group_attribute.len() > 64
        || !ldap
            .group_attribute
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b';'))
    {
        report.error(
            "ldap.group_attribute",
            "invalid_group_attribute",
            "group_attribute must be a non-empty LDAP attribute description of at most 64 characters",
        );
    }

    if !(MIN_AUTH_TIMEOUT_SECS..=MAX_AUTH_TIMEOUT_SECS).contains(&ldap.timeout_secs) {
        report.error(
            "ldap.timeout_secs",
            "invalid_timeout",
            format!(
                "timeout_secs must be between {MIN_AUTH_TIMEOUT_SECS} and {MAX_AUTH_TIMEOUT_SECS}"
            ),
        );
    }

    if let Some(path) = &ldap.tls_ca_path {
        if path.is_empty() || path.len() > 1024 || has_control_chars(path) || path != path.trim() {
            report.error(
                "ldap.tls_ca_path",
                "invalid_tls_ca_path",
                "tls_ca_path must be non-empty, at most 1024 characters, without control characters or surrounding whitespace",
            );
        }
    }

    if let Some(parsed) = parsed {
        if ldap.enabled && !parsed.tls {
            report.error(
                "ldap.url",
                "ldaps_required",
                "LDAP must use an ldaps:// URL; plain ldap:// sends credentials in cleartext",
            );
        }
        if !ldap.verify_tls {
            report.error(
                "ldap.verify_tls",
                "tls_verification_required",
                "LDAP TLS certificate verification must remain enabled",
            );
        }
    } else if !ldap.verify_tls {
        report.error(
            "ldap.verify_tls",
            "tls_verification_required",
            "LDAP TLS certificate verification must remain enabled",
        );
    }

    validate_description("ldap.description", &ldap.description, report);
}

fn validate_radius(radius: &RadiusConfig, report: &mut ValidationReport) {
    if radius.server.is_empty()
        || radius.server != radius.server.trim()
        || has_control_chars(&radius.server)
        || !is_valid_host(&radius.server)
    {
        report.error(
            "radius.server",
            "invalid_server",
            "server must be a hostname, IPv4 address or unbracketed IPv6 address",
        );
    }

    if radius.port == 0 {
        report.error(
            "radius.port",
            "invalid_port",
            "port must be between 1 and 65535",
        );
    }
    if radius.accounting_enabled && radius.accounting_port == 0 {
        report.error(
            "radius.accounting_port",
            "invalid_port",
            "accounting port must be between 1 and 65535",
        );
    }

    if radius.secret.is_empty() {
        report.error("radius.secret", "empty_secret", "secret must not be empty");
    } else if has_control_chars(&radius.secret) {
        report.error(
            "radius.secret",
            "secret_control_chars",
            "secret must not contain control characters",
        );
    } else if radius.secret.len() > 256 {
        report.error(
            "radius.secret",
            "secret_too_long",
            "secret must be at most 256 characters",
        );
    } else if radius.secret.len() < 16 {
        report.error(
            "radius.secret",
            "secret_too_short",
            "shared secret must be at least 16 characters",
        );
    }

    if let Some(nas) = &radius.nas_identifier {
        if nas.is_empty() || nas.len() > 253 || has_control_chars(nas) {
            report.error(
                "radius.nas_identifier",
                "invalid_nas_identifier",
                "nas_identifier must be non-empty, at most 253 bytes and contain no control characters",
            );
        }
    }

    if !(MIN_AUTH_TIMEOUT_SECS..=MAX_AUTH_TIMEOUT_SECS).contains(&radius.timeout_secs) {
        report.error(
            "radius.timeout_secs",
            "invalid_timeout",
            format!(
                "timeout_secs must be between {MIN_AUTH_TIMEOUT_SECS} and {MAX_AUTH_TIMEOUT_SECS}"
            ),
        );
    }

    if radius.retries > MAX_RADIUS_RETRIES {
        report.error(
            "radius.retries",
            "invalid_retries",
            format!("retries must be between 0 and {MAX_RADIUS_RETRIES}"),
        );
    }

    if radius.group_attribute == Some(0) {
        report.error(
            "radius.group_attribute",
            "invalid_group_attribute",
            "group_attribute must be a RADIUS attribute type between 1 and 255",
        );
    }

    validate_description("radius.description", &radius.description, report);
}

impl AuthConfig {
    /// Validate LDAP/RADIUS URLs, filters, DNs, secrets, timeouts and group
    /// role mappings. Secret values are never included in issue messages.
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if let Some(ldap) = &self.ldap {
            validate_ldap(ldap, &mut report);
        }
        if let Some(radius) = &self.radius {
            validate_radius(radius, &mut report);
        }
        for (index, mapping) in self.group_role_mappings.iter().enumerate() {
            let path = format!("group_role_mappings[{index}].attribute_value");
            let value = &mapping.attribute_value;
            if value.trim().is_empty() {
                report.error(
                    path.clone(),
                    "empty_mapping_value",
                    "group role mapping attribute_value must not be empty",
                );
            } else if value.len() > 512 {
                report.error(
                    path.clone(),
                    "mapping_value_too_long",
                    "group role mapping attribute_value must be at most 512 characters",
                );
            } else if has_control_chars(value) {
                report.error(
                    path,
                    "mapping_value_control_chars",
                    "group role mapping attribute_value must not contain control characters",
                );
            }
        }

        if self.enabled
            && !self.ldap.as_ref().is_some_and(|l| l.enabled)
            && !self.radius.as_ref().is_some_and(|r| r.enabled)
        {
            report.warning(
                "enabled",
                "no_external_backend_enabled",
                "AAA is enabled but neither LDAP nor RADIUS is enabled",
            );
        }

        report
    }
}

/// Replace stored secrets in `config` with [`REDACTED`]. `bind_password`
/// stays `None` when unset; there is no default RADIUS secret so a present
/// RADIUS section always gets a placeholder secret.
pub fn redact_auth(config: &mut AuthConfig) {
    if let Some(ldap) = config.ldap.as_mut() {
        if ldap.bind_password.is_some() {
            ldap.bind_password = Some(REDACTED.to_string());
        }
    }
    if let Some(radius) = config.radius.as_mut() {
        radius.secret = REDACTED.to_string();
    }
}

/// Restore secrets from `existing` when `config` carries the [`REDACTED`]
/// placeholder from a redacted round-trip. If `existing` has no matching
/// secret, the placeholder is cleared (LDAP `bind_password` becomes `None`,
/// RADIUS `secret` becomes empty) so the placeholder can never be used as a
/// real credential.
pub fn preserve_auth_secrets(config: &mut AuthConfig, existing: &AuthConfig) {
    if let Some(ldap) = config.ldap.as_mut() {
        if ldap.bind_password.as_deref() == Some(REDACTED) {
            ldap.bind_password = existing
                .ldap
                .as_ref()
                .and_then(|old| old.bind_password.as_deref())
                .filter(|secret| *secret != REDACTED)
                .map(str::to_string);
        }
    }
    if let Some(radius) = config.radius.as_mut() {
        if radius.secret == REDACTED {
            radius.secret = existing
                .radius
                .as_ref()
                .map(|old| old.secret.as_str())
                .filter(|secret| *secret != REDACTED)
                .unwrap_or_default()
                .to_string();
        }
    }
}

fn split_dn_rdns(dn: &str) -> Vec<String> {
    let mut rdns = Vec::new();
    let mut current = String::new();
    let mut escaped = false;
    for ch in dn.chars() {
        if escaped {
            current.push('\\');
            current.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == ',' || ch == ';' {
            rdns.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    if escaped {
        current.push('\\');
    }
    rdns.push(current);
    rdns
}

fn unescape_dn_value(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            if i + 2 < bytes.len() {
                let hi = bytes[i + 1];
                let lo = bytes[i + 2];
                if hi.is_ascii_hexdigit() && lo.is_ascii_hexdigit() {
                    let hex = [hi, lo];
                    if let Ok(byte) =
                        u8::from_str_radix(std::str::from_utf8(&hex).unwrap_or(""), 16)
                    {
                        out.push(byte);
                        i += 3;
                        continue;
                    }
                }
            }
            // Escaped non-hex character: copy its full UTF-8 sequence.
            let lead = bytes[i + 1];
            let ch_len = if lead < 0x80 {
                1
            } else if lead >> 5 == 0b110 {
                2
            } else if lead >> 4 == 0b1110 {
                3
            } else if lead >> 3 == 0b11110 {
                4
            } else {
                1
            };
            let end = (i + 1 + ch_len).min(bytes.len());
            out.extend_from_slice(&bytes[i + 1..end]);
            i = end;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn normalized_dn(dn: &str) -> String {
    let mut rdns = Vec::new();
    for rdn in split_dn_rdns(dn) {
        let mut parts = Vec::new();
        for part in rdn.split('+') {
            if let Some((attr, val)) = part.split_once('=') {
                let attr = attr.trim().to_ascii_lowercase();
                let val = unescape_dn_value(val.trim()).trim().to_ascii_lowercase();
                parts.push(format!("{attr}={val}"));
            } else {
                parts.push(part.trim().to_ascii_lowercase());
            }
        }
        if !parts.is_empty() {
            rdns.push(parts.join("+"));
        }
    }
    rdns.join(",")
}

/// Extract the first `CN` value from a DN-like string, if present.
fn extract_cn(value: &str) -> Option<String> {
    if !value.contains('=') {
        return None;
    }
    for rdn in split_dn_rdns(value) {
        for part in rdn.split('+') {
            if let Some((attr, val)) = part.split_once('=') {
                if attr.trim().eq_ignore_ascii_case("cn") {
                    let value = unescape_dn_value(val.trim());
                    let value = value.trim();
                    if !value.is_empty() {
                        return Some(value.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Match a directory group value or RADIUS Class string against a configured
/// mapping value.
///
/// Matching is case-insensitive and succeeds when:
/// * the full values are equal (for example a complete group DN), or
/// * the `CN` extracted from a DN value equals a plain configured name, or
/// * the `CN` extracted from a DN configured value equals a plain group name.
///
/// Two full DNs must match after normalization, including their OU/DC path.
/// This lets administrators write either `admins` or the full
/// `CN=admins,OU=Groups,DC=example,DC=com` in a mapping.
pub fn group_matches_pattern(group: &str, configured: &str) -> bool {
    let group = group.trim();
    let configured = configured.trim();
    if group.is_empty() || configured.is_empty() {
        return false;
    }
    if group.eq_ignore_ascii_case(configured) {
        return true;
    }
    let group_is_dn = group.contains('=');
    let configured_is_dn = configured.contains('=');
    if group_is_dn && configured_is_dn {
        return normalized_dn(group) == normalized_dn(configured);
    }
    match (extract_cn(group), extract_cn(configured)) {
        (Some(group_cn), None) => group_cn.eq_ignore_ascii_case(configured),
        (None, Some(configured_cn)) => group.eq_ignore_ascii_case(&configured_cn),
        (None, None) => false,
        (Some(_), Some(_)) => false,
    }
}

/// Map returned group/Class values to a role. Mappings are evaluated in
/// order and the first matching mapping wins; `None` means the caller should
/// apply `default_external_role`.
pub fn map_role_from_groups(mappings: &[GroupRoleMapping], groups: &[String]) -> Option<Role> {
    for mapping in mappings {
        if groups
            .iter()
            .any(|group| group_matches_pattern(group, &mapping.attribute_value))
        {
            return Some(mapping.role);
        }
    }
    None
}

/// External authentication backend that produced a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthBackend {
    Ldap,
    Radius,
}

impl AuthBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthBackend::Ldap => "ldap",
            AuthBackend::Radius => "radius",
        }
    }
}

impl fmt::Display for AuthBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Successful external authentication result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalAuthResult {
    pub username: String,
    pub role: Role,
    pub backend: AuthBackend,
    pub groups: Vec<String>,
}

/// Failure of external authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthBackendError {
    /// External authentication is disabled in configuration.
    Disabled,
    /// At least one configured backend rejected the credentials (including
    /// unknown user, which is not disclosed separately to callers).
    InvalidCredentials,
    /// No backend accepted the credentials and every attempted backend was
    /// unreachable, timed out, misconfigured or returned a protocol error.
    Unavailable(String),
}

impl fmt::Display for AuthBackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthBackendError::Disabled => f.write_str("external authentication is disabled"),
            AuthBackendError::InvalidCredentials => f.write_str("invalid external credentials"),
            AuthBackendError::Unavailable(detail) => {
                write!(f, "external authentication unavailable: {detail}")
            }
        }
    }
}

impl std::error::Error for AuthBackendError {}

/// Trim, cap and remove control characters from an untrusted string before
/// including it in a log field.
pub(crate) fn sanitize_log_value(value: &str) -> String {
    value
        .trim()
        .chars()
        .take(64)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Try enabled external backends in order: LDAP, then RADIUS. The first
/// success wins. An unreachable backend does not stop the next enabled
/// backend from being tried. If no backend accepts the credentials, a
/// credential rejection by any backend maps to [`AuthBackendError::InvalidCredentials`];
/// otherwise the combined backend errors map to [`AuthBackendError::Unavailable`].
///
/// Passwords and shared secrets are never logged. Successful results use the
/// mapped group role or `config.default_external_role` when no mapping
/// matches.
pub fn authenticate_external(
    config: &AuthConfig,
    username: &str,
    password: &str,
) -> Result<ExternalAuthResult, AuthBackendError> {
    if !config.enabled {
        tracing::debug!("external authentication rejected: AAA is disabled");
        return Err(AuthBackendError::Disabled);
    }

    let ldap_enabled = config.ldap.as_ref().is_some_and(|l| l.enabled);
    let radius_enabled = config.radius.as_ref().is_some_and(|r| r.enabled);
    if !ldap_enabled && !radius_enabled {
        tracing::warn!("external authentication unavailable: no backend is enabled");
        return Err(AuthBackendError::Unavailable(
            "no external authentication backend is enabled".into(),
        ));
    }

    let log_user = sanitize_log_value(username);
    let mut saw_invalid = false;
    let mut unavailable = Vec::new();

    if ldap_enabled {
        if let Some(ldap) = config.ldap.as_ref() {
            match crate::ldap::authenticate_ldap(
                ldap,
                &config.group_role_mappings,
                username,
                password,
            ) {
                Ok(outcome) => {
                    let role = outcome.role.unwrap_or(config.default_external_role);
                    tracing::info!(
                        username = %log_user,
                        backend = "ldap",
                        role = %role,
                        groups = outcome.groups.len(),
                        "external authentication succeeded"
                    );
                    return Ok(ExternalAuthResult {
                        username: outcome.username,
                        role,
                        backend: AuthBackend::Ldap,
                        groups: outcome.groups,
                    });
                }
                Err(err) => {
                    use crate::ldap::LdapError;
                    match &err {
                        LdapError::InvalidCredentials | LdapError::NoSuchUser => {
                            saw_invalid = true;
                            tracing::debug!(
                                username = %log_user,
                                backend = "ldap",
                                "external authentication rejected"
                            );
                        }
                        _ => {
                            tracing::warn!(
                                username = %log_user,
                                backend = "ldap",
                                error = %err,
                                "external authentication backend unavailable"
                            );
                            unavailable.push(format!("ldap: {err}"));
                        }
                    }
                }
            }
        }
    }

    if radius_enabled {
        if let Some(radius) = config.radius.as_ref() {
            match crate::radius::authenticate_radius(
                radius,
                &config.group_role_mappings,
                username,
                password,
            ) {
                Ok(outcome) => {
                    let role = outcome.role.unwrap_or(config.default_external_role);
                    tracing::info!(
                        username = %log_user,
                        backend = "radius",
                        role = %role,
                        classes = outcome.classes.len(),
                        "external authentication succeeded"
                    );
                    return Ok(ExternalAuthResult {
                        username: outcome.username,
                        role,
                        backend: AuthBackend::Radius,
                        groups: outcome.classes,
                    });
                }
                Err(err) => {
                    use crate::radius::RadiusError;
                    match &err {
                        RadiusError::Rejected | RadiusError::Challenge => {
                            saw_invalid = true;
                            tracing::debug!(
                                username = %log_user,
                                backend = "radius",
                                "external authentication rejected"
                            );
                        }
                        _ => {
                            tracing::warn!(
                                username = %log_user,
                                backend = "radius",
                                error = %err,
                                "external authentication backend unavailable"
                            );
                            unavailable.push(format!("radius: {err}"));
                        }
                    }
                }
            }
        }
    }

    if saw_invalid {
        Err(AuthBackendError::InvalidCredentials)
    } else {
        Err(AuthBackendError::Unavailable(unavailable.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_ldap() -> LdapConfig {
        LdapConfig {
            enabled: true,
            url: "ldaps://ldap.example.com:636".into(),
            bind_dn: Some("cn=svc,dc=example,dc=com".into()),
            bind_password: Some("service-pass".into()),
            base_dn: "dc=example,dc=com".into(),
            user_filter: "(uid={username})".into(),
            group_attribute: "memberOf".into(),
            timeout_secs: 5,
            tls_ca_path: Some("/etc/ssl/certs/ca.pem".into()),
            verify_tls: true,
            description: "Corp LDAP".into(),
        }
    }

    fn valid_radius() -> RadiusConfig {
        RadiusConfig {
            enabled: true,
            server: "radius.example.com".into(),
            port: 1812,
            secret: "radius-shared-secret".into(),
            nas_identifier: Some("opnrs-fw".into()),
            timeout_secs: 5,
            retries: 1,
            group_attribute: Some(25),
            description: "Corp RADIUS".into(),
            ..RadiusConfig::default()
        }
    }

    #[test]
    fn auth_config_defaults_and_serde_backward_compatible() {
        let config = AuthConfig::default();
        assert!(!config.enabled);
        assert!(config.ldap.is_none());
        assert!(config.radius.is_none());
        assert!(config.fallback_to_local);
        assert_eq!(config.default_external_role, Role::Viewer);
        assert!(config.group_role_mappings.is_empty());
        assert!(config.validate().is_valid());

        let from_empty: AuthConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(from_empty, config);

        let ldap_default: LdapConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(ldap_default, LdapConfig::default());
        assert!(!ldap_default.enabled);
        assert_eq!(ldap_default.user_filter, "(uid={username})");
        assert_eq!(ldap_default.group_attribute, "memberOf");
        assert_eq!(ldap_default.timeout_secs, 5);
        assert!(ldap_default.verify_tls);

        let radius_default: RadiusConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(radius_default, RadiusConfig::default());
        assert_eq!(radius_default.port, 1812);
        assert_eq!(radius_default.timeout_secs, 5);
        assert_eq!(radius_default.retries, 1);
        assert_eq!(radius_default.group_attribute, Some(25));
    }

    #[test]
    fn auth_config_valid_roundtrip() {
        let config = AuthConfig {
            enabled: true,
            ldap: Some(valid_ldap()),
            radius: Some(valid_radius()),
            fallback_to_local: false,
            default_external_role: Role::Operator,
            group_role_mappings: vec![
                GroupRoleMapping {
                    attribute_value: "CN=admins,OU=Groups,DC=example,DC=com".into(),
                    role: Role::Admin,
                },
                GroupRoleMapping {
                    attribute_value: "operators".into(),
                    role: Role::Operator,
                },
            ],
        };
        let report = config.validate();
        assert!(report.is_valid(), "issues: {:?}", report.issues());
        assert_eq!(report.error_count(), 0);
        let json = serde_json::to_string(&config).unwrap();
        let back: AuthConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, config);
    }

    #[test]
    fn ldap_url_parsing_and_validation() {
        let parsed = parse_ldap_url("ldap://ldap.example.com").unwrap();
        assert!(!parsed.tls);
        assert_eq!(parsed.host, "ldap.example.com");
        assert_eq!(parsed.port, 389);

        let parsed = parse_ldap_url("ldaps://ldap.example.com").unwrap();
        assert!(parsed.tls);
        assert_eq!(parsed.port, 636);

        let parsed = parse_ldap_url("ldap://ldap.example.com:1389").unwrap();
        assert_eq!(parsed.port, 1389);

        let parsed = parse_ldap_url("ldaps://[::1]:1636").unwrap();
        assert_eq!(parsed.host, "::1");
        assert_eq!(parsed.port, 1636);

        let parsed = parse_ldap_url("LDAP://127.0.0.1:3890").unwrap();
        assert!(!parsed.tls);
        assert_eq!(parsed.port, 3890);

        for bad in [
            "",
            " ldap://host",
            "http://ldap.example.com",
            "ldap:/ldap.example.com",
            "ldap://",
            "ldap://host:",
            "ldap://host:0",
            "ldap://host:65536",
            "ldap://host:abc",
            "ldap://user@host",
            "ldap://host/dc=example",
            "ldap://host?x=1",
            "ldap://host#frag",
            "ldap://[::1",
            "ldap://[::1]x",
            "ldap://[not-v6]:389",
            "ldap://::1:389",
            "ldap://bad_host",
            "ldap://host name",
            "ldap://host\nname",
        ] {
            assert!(parse_ldap_url(bad).is_err(), "should reject {bad:?}");
        }

        let mut invalid = valid_ldap();
        invalid.url = "http://ldap.example.com".into();
        let report = AuthConfig {
            ldap: Some(invalid),
            ..Default::default()
        }
        .validate();
        assert!(report
            .errors()
            .any(|i| i.path == "ldap.url" && i.code == "invalid_ldap_url"));
    }

    #[test]
    fn ldap_validation_rules() {
        fn errors_with(mutate: impl FnOnce(&mut LdapConfig)) -> Vec<(String, String)> {
            let mut ldap = valid_ldap();
            mutate(&mut ldap);
            let report = AuthConfig {
                ldap: Some(ldap),
                ..Default::default()
            }
            .validate();
            report
                .errors()
                .map(|i| (i.path.clone(), i.code.clone()))
                .collect()
        }

        assert!(errors_with(|_| {}).is_empty());

        assert!(errors_with(|l| l.url = "".into())
            .contains(&("ldap.url".into(), "invalid_ldap_url".into())));
        assert!(errors_with(|l| l.user_filter = "(uid=admin)".into())
            .contains(&("ldap.user_filter".into(), "user_filter_placeholder".into())));
        assert!(
            errors_with(|l| l.user_filter = "(|(uid={username})(cn={username}))".into())
                .contains(&("ldap.user_filter".into(), "user_filter_placeholder".into()))
        );
        assert!(errors_with(|l| l.user_filter = "(uid={username}".into())
            .iter()
            .any(|(p, _)| p == "ldap.user_filter"));
        assert!(
            errors_with(|l| l.user_filter = "(&(objectClass=person)(uid={username}))".into())
                .is_empty()
        );
        assert!(errors_with(|l| l.user_filter = "(uid={username})\n".into())
            .iter()
            .any(|(p, _)| p == "ldap.user_filter"));
        assert!(errors_with(|l| l.base_dn = "".into())
            .contains(&("ldap.base_dn".into(), "invalid_dn".into())));
        assert!(errors_with(|l| l.base_dn = "example.com".into())
            .contains(&("ldap.base_dn".into(), "invalid_dn".into())));
        assert!(errors_with(|l| l.base_dn = "dc=example,\n".into())
            .iter()
            .any(|(p, _)| p == "ldap.base_dn"));
        assert!(errors_with(|l| l.base_dn = "dc=example,dc=com\n".into())
            .contains(&("ldap.base_dn".into(), "dn_control_chars".into())));
        assert!(errors_with(|l| l.bind_password = Some(String::new()))
            .contains(&("ldap.bind_password".into(), "empty_secret".into())));
        assert!(
            errors_with(|l| l.bind_password = Some("bad\nsecret".into()))
                .contains(&("ldap.bind_password".into(), "secret_control_chars".into()))
        );
        assert!(errors_with(|l| l.bind_password = None)
            .contains(&("ldap.bind_password".into(), "missing_secret".into())));
        assert!(errors_with(|l| {
            l.bind_dn = None;
            l.bind_password = Some("secret".into());
        })
        .contains(&("ldap.bind_password".into(), "unexpected_secret".into())));
        assert!(errors_with(|l| {
            l.bind_dn = Some("bad".into());
        })
        .contains(&("ldap.bind_dn".into(), "invalid_dn".into())));
        assert!(errors_with(|l| {
            l.bind_dn = None;
            l.bind_password = None;
        })
        .is_empty()); // anonymous bind
        assert!(errors_with(|l| l.timeout_secs = 0)
            .contains(&("ldap.timeout_secs".into(), "invalid_timeout".into())));
        assert!(errors_with(|l| l.timeout_secs = 61)
            .contains(&("ldap.timeout_secs".into(), "invalid_timeout".into())));
        assert!(errors_with(|l| l.group_attribute = "".into()).contains(&(
            "ldap.group_attribute".into(),
            "invalid_group_attribute".into()
        )));
        assert!(
            errors_with(|l| l.group_attribute = "member of".into()).contains(&(
                "ldap.group_attribute".into(),
                "invalid_group_attribute".into()
            ))
        );
        assert!(errors_with(|l| l.tls_ca_path = Some("".into()))
            .contains(&("ldap.tls_ca_path".into(), "invalid_tls_ca_path".into())));
        assert!(errors_with(|l| l.description = "x".repeat(129))
            .contains(&("ldap.description".into(), "description_too_long".into())));
        assert!(
            errors_with(|l| l.description = "bad\ndesc".into()).contains(&(
                "ldap.description".into(),
                "description_control_chars".into()
            ))
        );
        // Plain LDAP and disabled certificate verification are rejected.
        let weak = errors_with(|l| {
            l.url = "ldap://ldap.example.com".into();
            l.verify_tls = false;
            l.tls_ca_path = None;
        });
        assert!(weak.contains(&("ldap.url".into(), "ldaps_required".into())));
        assert!(weak.contains(&("ldap.verify_tls".into(), "tls_verification_required".into())));
    }

    #[test]
    fn ldap_verify_tls_false_is_rejected() {
        let mut ldap = valid_ldap();
        ldap.verify_tls = false;
        let config = AuthConfig {
            ldap: Some(ldap),
            ..Default::default()
        };
        let report = config.validate();
        assert!(!report.is_valid());
        assert!(report
            .errors()
            .any(|i| i.path == "ldap.verify_tls" && i.code == "tls_verification_required"));
    }

    #[test]
    fn radius_validation_rules() {
        fn errors_with(mutate: impl FnOnce(&mut RadiusConfig)) -> Vec<(String, String)> {
            let mut radius = valid_radius();
            mutate(&mut radius);
            let report = AuthConfig {
                radius: Some(radius),
                ..Default::default()
            }
            .validate();
            report
                .errors()
                .map(|i| (i.path.clone(), i.code.clone()))
                .collect()
        }

        assert!(errors_with(|_| {}).is_empty());
        assert!(errors_with(|r| r.server = "".into())
            .contains(&("radius.server".into(), "invalid_server".into())));
        assert!(errors_with(|r| r.server = "https://radius".into())
            .contains(&("radius.server".into(), "invalid_server".into())));
        assert!(errors_with(|r| r.server = "radius host".into())
            .contains(&("radius.server".into(), "invalid_server".into())));
        assert!(errors_with(|r| r.server = "127.0.0.1".into()).is_empty());
        assert!(errors_with(|r| r.server = "::1".into()).is_empty());
        assert!(errors_with(|r| r.server = "[::1]".into())
            .contains(&("radius.server".into(), "invalid_server".into())));
        assert!(
            errors_with(|r| r.port = 0).contains(&("radius.port".into(), "invalid_port".into()))
        );
        assert!(errors_with(|r| r.secret = "".into())
            .contains(&("radius.secret".into(), "empty_secret".into())));
        assert!(errors_with(|r| r.secret = "bad\rsecret".into())
            .contains(&("radius.secret".into(), "secret_control_chars".into())));
        assert!(errors_with(|r| r.secret = "x".repeat(257))
            .contains(&("radius.secret".into(), "secret_too_long".into())));
        assert!(errors_with(|r| r.secret = "short".into())
            .contains(&("radius.secret".into(), "secret_too_short".into())));
        assert!(
            errors_with(|r| r.nas_identifier = Some("".into())).contains(&(
                "radius.nas_identifier".into(),
                "invalid_nas_identifier".into()
            ))
        );
        assert!(
            errors_with(|r| r.nas_identifier = Some("bad\nnas".into())).contains(&(
                "radius.nas_identifier".into(),
                "invalid_nas_identifier".into()
            ))
        );
        assert!(errors_with(|r| r.timeout_secs = 0)
            .contains(&("radius.timeout_secs".into(), "invalid_timeout".into())));
        assert!(errors_with(|r| r.timeout_secs = 61)
            .contains(&("radius.timeout_secs".into(), "invalid_timeout".into())));
        assert!(errors_with(|r| r.retries = 6)
            .contains(&("radius.retries".into(), "invalid_retries".into())));
        assert!(errors_with(|r| r.retries = 0).is_empty());
        assert!(errors_with(|r| r.group_attribute = Some(0)).contains(&(
            "radius.group_attribute".into(),
            "invalid_group_attribute".into()
        )));
        assert!(errors_with(|r| r.group_attribute = None).is_empty());
        assert!(errors_with(|r| r.description = "x".repeat(129))
            .contains(&("radius.description".into(), "description_too_long".into())));
    }

    #[test]
    fn validation_never_echoes_secrets() {
        let mut ldap = valid_ldap();
        ldap.bind_password = Some("super-secret-password\n".into());
        let mut radius = valid_radius();
        radius.secret = "radius-top-secret\n".into();
        let config = AuthConfig {
            ldap: Some(ldap),
            radius: Some(radius),
            group_role_mappings: vec![GroupRoleMapping {
                attribute_value: "".into(),
                role: Role::Admin,
            }],
            ..Default::default()
        };
        let report = config.validate();
        assert!(!report.is_valid());
        let text = format!("{:?}", report.issues());
        assert!(!text.contains("super-secret-password"));
        assert!(!text.contains("radius-top-secret"));
    }

    #[test]
    fn group_role_mapping_validation() {
        let config = AuthConfig {
            group_role_mappings: vec![
                GroupRoleMapping {
                    attribute_value: "".into(),
                    role: Role::Admin,
                },
                GroupRoleMapping {
                    attribute_value: "   ".into(),
                    role: Role::Operator,
                },
                GroupRoleMapping {
                    attribute_value: "bad\ngroup".into(),
                    role: Role::Viewer,
                },
                GroupRoleMapping {
                    attribute_value: "x".repeat(513),
                    role: Role::Admin,
                },
                GroupRoleMapping {
                    attribute_value: "CN=admins,OU=Groups,DC=example,DC=com".into(),
                    role: Role::Admin,
                },
            ],
            ..Default::default()
        };
        let report = config.validate();
        assert_eq!(report.error_count(), 4);
        let codes: Vec<_> = report.errors().map(|i| i.code.as_str()).collect();
        assert!(codes.contains(&"empty_mapping_value"));
        assert!(codes.contains(&"mapping_value_control_chars"));
        assert!(codes.contains(&"mapping_value_too_long"));
        assert!(report
            .errors()
            .any(|i| i.path == "group_role_mappings[0].attribute_value"));
        assert!(report
            .errors()
            .any(|i| i.path == "group_role_mappings[3].attribute_value"));
    }

    #[test]
    fn redaction_and_preservation_roundtrip() {
        let mut config = AuthConfig {
            enabled: true,
            ldap: Some(valid_ldap()),
            radius: Some(valid_radius()),
            ..Default::default()
        };
        let existing = config.clone();
        redact_auth(&mut config);
        assert_eq!(
            config.ldap.as_ref().unwrap().bind_password.as_deref(),
            Some(REDACTED)
        );
        assert_eq!(config.radius.as_ref().unwrap().secret, REDACTED);
        let json = serde_json::to_string(&config).unwrap();
        assert!(!json.contains("service-pass"));
        assert!(!json.contains("radius-shared-secret"));
        assert!(json.contains(REDACTED));

        // Debug output redacts too.
        let debug = format!("{:?}", config);
        assert!(!debug.contains("service-pass"));
        assert!(!debug.contains("radius-shared-secret"));
        assert!(debug.contains(REDACTED));

        let mut incoming = config.clone();
        preserve_auth_secrets(&mut incoming, &existing);
        assert_eq!(incoming, existing);

        // Unchanged secrets survive a merge where the incoming config carries
        // new non-placeholder values.
        let mut changed = existing.clone();
        changed.ldap.as_mut().unwrap().bind_password = Some("new-pass".into());
        changed.radius.as_mut().unwrap().secret = "new-secret".into();
        preserve_auth_secrets(&mut changed, &existing);
        assert_eq!(
            changed.ldap.as_ref().unwrap().bind_password.as_deref(),
            Some("new-pass")
        );
        assert_eq!(changed.radius.as_ref().unwrap().secret, "new-secret");

        // Placeholder without an existing secret is cleared, never kept as a
        // credential.
        let empty_existing = AuthConfig::default();
        let mut orphan = config.clone();
        preserve_auth_secrets(&mut orphan, &empty_existing);
        assert_eq!(orphan.ldap.as_ref().unwrap().bind_password, None);
        assert_eq!(orphan.radius.as_ref().unwrap().secret, "");
        assert!(!orphan.validate().is_valid());

        // A present RADIUS section with empty secret is redacted to the
        // placeholder and stays redacted until merged.
        let mut empty_radius = AuthConfig {
            radius: Some(RadiusConfig {
                secret: String::new(),
                ..Default::default()
            }),
            ..Default::default()
        };
        redact_auth(&mut empty_radius);
        assert_eq!(empty_radius.radius.as_ref().unwrap().secret, REDACTED);
    }

    #[test]
    fn dn_unescaping_is_utf8_safe() {
        assert_eq!(unescape_dn_value("\\aé"), "aé");
        assert_eq!(unescape_dn_value("Ops\\, Team"), "Ops, Team");
        assert_eq!(unescape_dn_value("\\C3\\A9"), "é");
        assert!(!group_matches_pattern(
            "CN=admins,OU=Users,DC=corp",
            "CN=admins,OU=Groups,DC=corp"
        ));
    }

    #[test]
    fn group_matching_exact_dn_and_cn() {
        assert!(group_matches_pattern("admins", "ADMINS"));
        assert!(group_matches_pattern(
            "CN=admins,OU=Groups,DC=example,DC=com",
            "cn=ADMINS,ou=groups,dc=example,dc=com"
        ));
        assert!(group_matches_pattern(
            "CN=admins,OU=Groups,DC=example,DC=com",
            "admins"
        ));
        assert!(group_matches_pattern(
            "admins",
            "CN=admins,OU=Groups,DC=example,DC=com"
        ));
        assert!(group_matches_pattern(
            "CN=Ops\\, Team,OU=Groups",
            "Ops, Team"
        ));
        assert!(!group_matches_pattern(
            "cn=admins,ou=groups",
            "OU=Other,CN=Admins"
        ));
        assert!(!group_matches_pattern("notadmins", "admins"));
        assert!(!group_matches_pattern("CN=notadmins,OU=Groups", "admins"));
        assert!(!group_matches_pattern("", "admins"));
        assert!(!group_matches_pattern("admins", ""));
        assert!(!group_matches_pattern("viewers", "operators"));
    }

    #[test]
    fn map_role_first_matching_mapping_wins() {
        let mappings = vec![
            GroupRoleMapping {
                attribute_value: "CN=admins,OU=Groups,DC=example,DC=com".into(),
                role: Role::Admin,
            },
            GroupRoleMapping {
                attribute_value: "admins".into(),
                role: Role::Operator,
            },
            GroupRoleMapping {
                attribute_value: "operators".into(),
                role: Role::Operator,
            },
        ];
        assert_eq!(
            map_role_from_groups(&mappings, &["other".into(), "admins".into()]),
            Some(Role::Admin)
        );
        assert_eq!(
            map_role_from_groups(&mappings, &["CN=admins,OU=Groups,DC=example,DC=com".into()]),
            Some(Role::Admin)
        );
        // A different OU must not inherit the full-DN admin mapping; the
        // simple `admins` mapping still matches by CN and grants operator.
        assert_eq!(
            map_role_from_groups(&mappings, &["CN=admins,OU=Other".into()]),
            Some(Role::Operator)
        );
        assert_eq!(
            map_role_from_groups(&mappings, &["operators".into()]),
            Some(Role::Operator)
        );
        assert_eq!(map_role_from_groups(&mappings, &[]), None);
        assert_eq!(map_role_from_groups(&mappings, &["guests".into()]), None);
        assert_eq!(map_role_from_groups(&[], &["admins".into()]), None);
    }

    #[test]
    fn authenticate_external_disabled_and_unconfigured() {
        let config = AuthConfig::default();
        assert_eq!(
            authenticate_external(&config, "alice", "secret"),
            Err(AuthBackendError::Disabled)
        );

        let enabled = AuthConfig {
            enabled: true,
            ..Default::default()
        };
        assert!(matches!(
            authenticate_external(&enabled, "alice", "secret"),
            Err(AuthBackendError::Unavailable(_))
        ));

        let disabled_backend = AuthConfig {
            enabled: true,
            ldap: Some(LdapConfig::default()),
            radius: Some(RadiusConfig::default()),
            ..Default::default()
        };
        assert!(matches!(
            authenticate_external(&disabled_backend, "alice", "secret"),
            Err(AuthBackendError::Unavailable(_))
        ));
    }

    #[test]
    fn authenticate_external_misconfigured_backend_is_unavailable() {
        let config = AuthConfig {
            enabled: true,
            ldap: Some(LdapConfig {
                enabled: true,
                url: "not-a-url".into(),
                base_dn: "dc=example,dc=com".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        match authenticate_external(&config, "alice", "password") {
            Err(AuthBackendError::Unavailable(detail)) => {
                assert!(detail.contains("ldap"));
                assert!(!detail.contains("password"));
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[test]
    fn auth_backend_error_display() {
        assert_eq!(
            AuthBackendError::Disabled.to_string(),
            "external authentication is disabled"
        );
        assert_eq!(
            AuthBackendError::InvalidCredentials.to_string(),
            "invalid external credentials"
        );
        assert_eq!(
            AuthBackendError::Unavailable("ldap: timeout".into()).to_string(),
            "external authentication unavailable: ldap: timeout"
        );
    }

    #[test]
    fn hosts() {
        for valid in [
            "localhost",
            "ldap.example.com",
            "127.0.0.1",
            "::1",
            "a-b.c0",
        ] {
            assert!(is_valid_host(valid), "{valid}");
        }
        for invalid in [
            "",
            "-bad",
            "bad-",
            "bad_host",
            "a..b",
            "host/path",
            "host:389",
            "ho st",
        ] {
            assert!(!is_valid_host(invalid), "{invalid}");
        }
    }
}
