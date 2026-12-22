//! Dynamic DNS update model, validation and secret redaction helpers.
//!
//! The model describes DynDNS2, generic HTTP update endpoints and RFC 2136
//! dynamic DNS updates. Secrets (`DynDns2.password`, `Http.password`,
//! `Rfc2136.key_secret`) use the `[redacted]` placeholder convention for API
//! and UI responses. [`preserve_ddns_secrets`] restores stored secret values
//! when a client submits the placeholder back. Unmatched placeholders are
//! cleared so validation rejects a literal `[redacted]` used as a new secret.

use crate::util::{valid_description, valid_dns_name, valid_url_http, valid_usable_ip};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine as _;
use opnrs_core::validation::ValidationReport;
use opnrs_core::Id;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;

/// Placeholder used in redacted API/UI responses.
pub const REDACTED: &str = "[redacted]";

fn default_true() -> bool {
    true
}

fn default_update_interval() -> u32 {
    300
}

fn default_dns_port() -> u16 {
    53
}

fn default_ttl() -> u32 {
    300
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DdnsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_update_interval")]
    pub update_interval_secs: u32,
    #[serde(default)]
    pub services: Vec<DdnsService>,
}

impl Default for DdnsConfig {
    fn default() -> Self {
        DdnsConfig {
            enabled: false,
            update_interval_secs: default_update_interval(),
            services: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DdnsService {
    pub id: Id,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub description: String,
    pub provider: DdnsProvider,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum DdnsProvider {
    #[serde(alias = "dyn_dns2", alias = "dyn-dns2", alias = "DynDns2")]
    DynDns2 {
        server: String,
        hostname: String,
        username: String,
        password: String,
    },
    #[serde(alias = "Http")]
    Http {
        update_url: String,
        #[serde(default)]
        method: HttpMethod,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
    },
    #[serde(alias = "Rfc2136")]
    Rfc2136 {
        server: IpAddr,
        #[serde(default = "default_dns_port")]
        port: u16,
        zone: String,
        record: String,
        #[serde(default = "default_ttl")]
        ttl: u32,
        key_name: String,
        key_secret: String,
        #[serde(default)]
        key_algorithm: TsigAlgorithm,
    },
}

impl std::fmt::Debug for DdnsProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DdnsProvider::DynDns2 {
                server,
                hostname,
                username,
                ..
            } => f
                .debug_struct("DynDns2")
                .field("server", server)
                .field("hostname", hostname)
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
            DdnsProvider::Http {
                method, username, ..
            } => f
                .debug_struct("Http")
                .field("update_url", &"<redacted>")
                .field("method", method)
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
            DdnsProvider::Rfc2136 {
                server,
                port,
                zone,
                record,
                ttl,
                key_name,
                key_algorithm,
                ..
            } => f
                .debug_struct("Rfc2136")
                .field("server", server)
                .field("port", port)
                .field("zone", zone)
                .field("record", record)
                .field("ttl", ttl)
                .field("key_name", key_name)
                .field("key_secret", &"<redacted>")
                .field("key_algorithm", key_algorithm)
                .finish(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum HttpMethod {
    #[default]
    #[serde(alias = "Get")]
    Get,
    #[serde(alias = "Post")]
    Post,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TsigAlgorithm {
    #[default]
    #[serde(
        rename = "hmac-sha256",
        alias = "hmac_sha256",
        alias = "hmacsha256",
        alias = "HmacSha256"
    )]
    HmacSha256,
    #[serde(
        rename = "hmac-sha512",
        alias = "hmac_sha512",
        alias = "hmacsha512",
        alias = "HmacSha512"
    )]
    HmacSha512,
}

impl TsigAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            TsigAlgorithm::HmacSha256 => "hmac-sha256",
            TsigAlgorithm::HmacSha512 => "hmac-sha512",
        }
    }
}

fn valid_host(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok() || valid_dns_name(host)
}

fn valid_username(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'\\' | b'#' | b';'))
}

fn valid_password(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.chars().any(|c| c.is_control())
}

fn valid_tsig_secret(secret: &str) -> bool {
    if secret.is_empty() || secret.len() > 1024 {
        return false;
    }
    let decoded = STANDARD
        .decode(secret)
        .or_else(|_| STANDARD_NO_PAD.decode(secret));
    match decoded {
        Ok(bytes) => !bytes.is_empty() && bytes.len() <= 1024,
        Err(_) => false,
    }
}

impl DdnsConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if !(10..=86400).contains(&self.update_interval_secs) {
            report.error(
                "update_interval_secs",
                "invalid_update_interval",
                format!(
                    "update interval must be between 10 and 86400 seconds, got {}",
                    self.update_interval_secs
                ),
            );
        }
        if self.enabled && self.services.is_empty() {
            report.error(
                "services",
                "services_required",
                "at least one DDNS service is required when DDNS is enabled",
            );
        }

        let mut seen_ids: HashSet<&Id> = HashSet::new();
        let mut seen_names: HashSet<String> = HashSet::new();
        for (i, service) in self.services.iter().enumerate() {
            let base = format!("services[{i}]");
            if !seen_ids.insert(&service.id) {
                report.error(
                    format!("{base}.id"),
                    "duplicate_id",
                    format!("duplicate DDNS service id: {}", service.id),
                );
            }
            if service.name.is_empty()
                || service.name.chars().count() > 128
                || service.name.chars().any(|c| c.is_control())
            {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    "service name must be 1..=128 characters without control characters",
                );
            } else if !seen_names.insert(service.name.to_ascii_lowercase()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    format!("duplicate DDNS service name: {:?}", service.name),
                );
            }
            if !valid_description(&service.description) {
                report.error(
                    format!("{base}.description"),
                    "invalid_description",
                    "description must be at most 128 characters without control characters",
                );
            }

            let pbase = format!("{base}.provider");
            match &service.provider {
                DdnsProvider::DynDns2 {
                    server,
                    hostname,
                    username,
                    password,
                } => {
                    if !valid_host(server) {
                        report.error(
                            format!("{pbase}.server"),
                            "invalid_host",
                            format!("server must be an IP address or DNS hostname: {server:?}"),
                        );
                    }
                    if !valid_dns_name(hostname) {
                        report.error(
                            format!("{pbase}.hostname"),
                            "invalid_hostname",
                            format!("invalid DNS hostname: {hostname:?}"),
                        );
                    }
                    if !valid_username(username) {
                        report.error(
                            format!("{pbase}.username"),
                            "invalid_username",
                            "username must be 1..=128 visible ASCII characters without whitespace, control characters or quotes",
                        );
                    }
                    if !valid_password(password) {
                        report.error(
                            format!("{pbase}.password"),
                            "invalid_password",
                            "password must be 1..=256 characters without control characters",
                        );
                    }
                }
                DdnsProvider::Http {
                    update_url,
                    method: _,
                    username,
                    password,
                } => {
                    let normalized = update_url
                        .replace("{hostname}", "host")
                        .replace("{address}", "192.0.2.1")
                        .replace("{username}", "user")
                        .replace("{password}", "pass");
                    if normalized.contains('{')
                        || normalized.contains('}')
                        || !valid_url_http(&normalized)
                    {
                        report.error(
                            format!("{pbase}.update_url"),
                            "invalid_url",
                            "update URL must be an http:// or https:// URL without control characters; allowed placeholders are {hostname}, {address}, {username}, {password}",
                        );
                    }
                    if let Some(username) = username {
                        if !valid_username(username) {
                            report.error(
                                format!("{pbase}.username"),
                                "invalid_username",
                                "username must be 1..=128 visible ASCII characters without whitespace, control characters or quotes",
                            );
                        }
                    }
                    if let Some(password) = password {
                        if !valid_password(password) {
                            report.error(
                                format!("{pbase}.password"),
                                "invalid_password",
                                "password must be 1..=256 characters without control characters",
                            );
                        }
                    }
                }
                DdnsProvider::Rfc2136 {
                    server,
                    port,
                    zone,
                    record,
                    ttl: _,
                    key_name,
                    key_secret,
                    key_algorithm: _,
                } => {
                    if !valid_usable_ip(*server) {
                        report.error(
                            format!("{pbase}.server"),
                            "invalid_ip",
                            format!("{server} is not a usable unicast DNS server address"),
                        );
                    }
                    if *port == 0 {
                        report.error(
                            format!("{pbase}.port"),
                            "invalid_port",
                            "DNS server port must not be 0",
                        );
                    }
                    if !valid_dns_name(zone) {
                        report.error(
                            format!("{pbase}.zone"),
                            "invalid_zone",
                            format!("invalid DNS zone name: {zone:?}"),
                        );
                    }
                    if !valid_dns_name(record) {
                        report.error(
                            format!("{pbase}.record"),
                            "invalid_record",
                            format!("invalid DNS record name: {record:?}"),
                        );
                    }
                    if !valid_dns_name(key_name) {
                        report.error(
                            format!("{pbase}.key_name"),
                            "invalid_key_name",
                            format!("invalid TSIG key name: {key_name:?}"),
                        );
                    }
                    if !valid_tsig_secret(key_secret) {
                        report.error(
                            format!("{pbase}.key_secret"),
                            "invalid_key_secret",
                            "TSIG key secret must be non-empty base64",
                        );
                    }
                }
            }
        }

        crate::util::log_validation("ddns", &report);
        report
    }
}

/// Replace DDNS secret values with [`REDACTED`] in place. Empty secrets are
/// left empty. Never logs secret values.
pub fn redact_ddns(cfg: &mut DdnsConfig) {
    for service in &mut cfg.services {
        match &mut service.provider {
            DdnsProvider::DynDns2 { password, .. } => {
                if !password.is_empty() {
                    *password = REDACTED.to_string();
                }
            }
            DdnsProvider::Http { password, .. } => {
                if let Some(password) = password {
                    if !password.is_empty() {
                        *password = REDACTED.to_string();
                    }
                }
            }
            DdnsProvider::Rfc2136 { key_secret, .. } => {
                if !key_secret.is_empty() {
                    *key_secret = REDACTED.to_string();
                }
            }
        }
    }
}

fn redacted_url_display(url: &str) -> String {
    let trimmed = url.trim();
    let Some(scheme_idx) = trimmed.find("://") else {
        return if trimmed.is_empty() {
            String::new()
        } else {
            REDACTED.to_string()
        };
    };
    let scheme = &trimmed[..scheme_idx + 3];
    let rest = &trimmed[scheme_idx + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host = match authority.rfind('@') {
        Some(at) => &authority[at + 1..],
        None => authority,
    };
    let tail = &rest[authority_end..];
    let mut out = format!("{scheme}{host}");
    if !tail.is_empty() && tail != "/" {
        out.push_str("/[redacted]");
    }
    out
}

fn is_redacted_url_form(input: &str, existing: &str) -> bool {
    input == REDACTED || input == redacted_url_display(existing)
}

/// Restore stored DDNS secrets when `incoming` contains [`REDACTED`]
/// placeholders. Services are matched by id only, and a preserved secret is
/// restored only when the destination (server, endpoint URL, hostname, zone,
/// record, key name and credentials identity) is unchanged. A placeholder for
/// a new service or for an endpoint that changed is rejected so the literal
/// placeholder can never become an active credential and stored secrets can
/// never be redirected to a different server.
pub fn preserve_ddns_secrets(
    incoming: &mut DdnsConfig,
    existing: &DdnsConfig,
) -> Result<(), String> {
    for service in &mut incoming.services {
        let old = existing.services.iter().find(|item| item.id == service.id);
        match &mut service.provider {
            DdnsProvider::DynDns2 {
                server,
                hostname,
                username,
                password,
            } => {
                if password == REDACTED {
                    match old.map(|item| &item.provider) {
                        Some(DdnsProvider::DynDns2 {
                            server: old_server,
                            hostname: old_hostname,
                            username: old_username,
                            password: old_password,
                        }) if old_server == server
                            && old_hostname == hostname
                            && old_username == username =>
                        {
                            *password = old_password.clone();
                        }
                        Some(_) => {
                            return Err(
                                "cannot reuse [redacted] DDNS password after changing the server, hostname or username; supply the password"
                                    .into(),
                            )
                        }
                        None => {
                            return Err("cannot use [redacted] as a new DDNS password".into())
                        }
                    }
                }
            }
            DdnsProvider::Http {
                update_url,
                method,
                username,
                password,
            } => {
                let old_http = old.and_then(|item| match &item.provider {
                    DdnsProvider::Http {
                        update_url: old_url,
                        method: old_method,
                        username: old_username,
                        password: old_password,
                    } => Some((old_url, old_method, old_username, old_password)),
                    _ => None,
                });
                if let Some((old_url, ..)) = &old_http {
                    if is_redacted_url_form(update_url, old_url) {
                        *update_url = (*old_url).clone();
                    }
                }
                if username.as_deref() == Some(REDACTED) {
                    match old_http {
                        Some((old_url, old_method, Some(old_username), _))
                            if old_url == update_url && old_method == method =>
                        {
                            *username = Some(old_username.clone());
                        }
                        Some(_) => {
                            return Err(
                                "cannot reuse [redacted] DDNS username after changing the update URL or method; supply the username"
                                    .into(),
                            )
                        }
                        None => {
                            return Err("cannot use [redacted] as a new DDNS username".into())
                        }
                    }
                }
                if password.as_deref() == Some(REDACTED) {
                    match old_http {
                        Some((old_url, old_method, old_username, Some(old_password)))
                            if old_url == update_url
                                && old_method == method
                                && old_username == username =>
                        {
                            *password = Some(old_password.clone());
                        }
                        Some(_) => {
                            return Err(
                                "cannot reuse [redacted] DDNS password after changing the update URL, method or username; supply the password"
                                    .into(),
                            )
                        }
                        None => {
                            return Err("cannot use [redacted] as a new DDNS password".into())
                        }
                    }
                }
            }
            DdnsProvider::Rfc2136 {
                server,
                port,
                zone,
                record,
                key_name,
                key_secret,
                ..
            } => {
                if key_secret == REDACTED {
                    match old.map(|item| &item.provider) {
                        Some(DdnsProvider::Rfc2136 {
                            server: old_server,
                            port: old_port,
                            zone: old_zone,
                            record: old_record,
                            key_name: old_key_name,
                            key_secret: old_secret,
                            ..
                        }) if old_server == server
                            && old_port == port
                            && old_zone == zone
                            && old_record == record
                            && old_key_name == key_name =>
                        {
                            *key_secret = old_secret.clone();
                        }
                        Some(_) => {
                            return Err(
                                "cannot reuse [redacted] TSIG key secret after changing the server, zone, record or key name; supply the secret"
                                    .into(),
                            )
                        }
                        None => {
                            return Err("cannot use [redacted] as a new TSIG key secret".into())
                        }
                    }
                }
            }
        }
    }
    Ok(())
}
