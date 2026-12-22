//! ACME certificate management via OpenBSD `acme-client(1)` and
//! `acme-client.conf(5)`.
//!
//! Configuration syntax is verified against `acme-client -n -f` on OpenBSD
//! 8.0. The challenge directory is a per-domain directive; a top-level
//! [`AcmeConfig::challenge_dir`] is used as the default for domains that do
//! not specify their own.

use crate::util::{
    escape_quoted, valid_description, valid_dns_name, valid_managed_path, valid_safe_identifier,
    valid_url_http,
};
use opnrs_core::validation::ValidationReport;
use opnrs_core::Id;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::Write as _;

fn default_true() -> bool {
    true
}

const ACME_MANAGED_ROOTS: &[&str] = &["/etc/opnrs/acme", "/etc/acme", "/var/opnrs/acme"];
const ACME_CHALLENGE_ROOTS: &[&str] = &[
    "/etc/opnrs/acme",
    "/etc/acme",
    "/var/opnrs/acme",
    "/var/www/acme",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AcmeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub challenge_dir: Option<String>,
    #[serde(default)]
    pub authorities: Vec<AcmeAuthority>,
    #[serde(default)]
    pub domains: Vec<AcmeDomain>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeAuthority {
    pub id: Id,
    pub name: String,
    pub api_url: String,
    pub account_key_path: String,
    #[serde(default)]
    pub contact: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeDomain {
    pub id: Id,
    pub handle: String,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub alternative_names: Vec<String>,
    pub domain_key_path: String,
    pub certificate_path: String,
    pub full_chain_path: String,
    #[serde(default)]
    pub challenge_dir: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub authority: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub description: String,
}

fn valid_handle(handle: &str) -> bool {
    valid_safe_identifier(handle, 253)
}

fn valid_contact(contact: &str) -> bool {
    !contact.is_empty()
        && contact.len() <= 256
        && contact
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'"' | b'\'' | b'\\' | b'#' | b';'))
}

impl AcmeConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if let Some(dir) = &self.challenge_dir {
            if !valid_managed_path(dir, ACME_CHALLENGE_ROOTS) {
                report.error(
                    "challenge_dir",
                    "invalid_path",
                    format!(
                        "challenge directory must be under a managed directory (/etc/opnrs, /etc/acme, /var/opnrs or /var/www/acme): {dir:?}"
                    ),
                );
            }
        }

        if self.enabled && self.authorities.is_empty() {
            report.error(
                "authorities",
                "authorities_required",
                "at least one ACME authority is required when ACME is enabled",
            );
        }
        if self.enabled && !self.domains.iter().any(|domain| domain.enabled) {
            report.error(
                "domains",
                "domains_required",
                "at least one enabled ACME domain is required when ACME is enabled",
            );
        }

        let mut seen_authority_ids: HashSet<&Id> = HashSet::new();
        let mut seen_authority_names: HashSet<String> = HashSet::new();
        for (i, authority) in self.authorities.iter().enumerate() {
            let base = format!("authorities[{i}]");
            if !seen_authority_ids.insert(&authority.id) {
                report.error(
                    format!("{base}.id"),
                    "duplicate_id",
                    format!("duplicate ACME authority id: {}", authority.id),
                );
            }
            if !valid_safe_identifier(&authority.name, 64) {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    format!(
                        "authority name must match ^[A-Za-z0-9][A-Za-z0-9._-]*$: {:?}",
                        authority.name
                    ),
                );
            } else if !seen_authority_names.insert(authority.name.to_ascii_lowercase()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    format!("duplicate ACME authority name: {:?}", authority.name),
                );
            }
            if !valid_url_http(&authority.api_url) {
                report.error(
                    format!("{base}.api_url"),
                    "invalid_url",
                    "ACME API URL must be an http:// or https:// URL",
                );
            }
            if !valid_managed_path(&authority.account_key_path, ACME_MANAGED_ROOTS) {
                report.error(
                    format!("{base}.account_key_path"),
                    "invalid_path",
                    format!(
                        "account key path must be under an ACME-managed directory (/etc/opnrs/acme, /etc/acme or /var/opnrs/acme): {:?}",
                        authority.account_key_path
                    ),
                );
            }
            for (j, contact) in authority.contact.iter().enumerate() {
                if !valid_contact(contact) {
                    report.error(
                        format!("{base}.contact[{j}]"),
                        "invalid_contact",
                        "contact must be a non-empty URL/token without whitespace, control characters or quotes",
                    );
                }
            }
        }

        let mut seen_domain_ids: HashSet<&Id> = HashSet::new();
        let mut seen_handles: HashSet<String> = HashSet::new();
        for (i, domain) in self.domains.iter().enumerate() {
            let base = format!("domains[{i}]");
            if !seen_domain_ids.insert(&domain.id) {
                report.error(
                    format!("{base}.id"),
                    "duplicate_id",
                    format!("duplicate ACME domain id: {}", domain.id),
                );
            }
            if !valid_handle(&domain.handle) {
                report.error(
                    format!("{base}.handle"),
                    "invalid_handle",
                    format!(
                        "domain handle must match ^[A-Za-z0-9][A-Za-z0-9._-]*$: {:?}",
                        domain.handle
                    ),
                );
            } else if !seen_handles.insert(domain.handle.to_ascii_lowercase()) {
                report.error(
                    format!("{base}.handle"),
                    "duplicate_handle",
                    format!("duplicate ACME domain handle: {:?}", domain.handle),
                );
            }
            match &domain.domain {
                Some(name) => {
                    if !valid_dns_name(name) {
                        report.error(
                            format!("{base}.domain"),
                            "invalid_domain",
                            format!("invalid DNS domain name: {name:?}"),
                        );
                    }
                }
                None => {
                    if !valid_dns_name(&domain.handle) {
                        report.error(
                            format!("{base}.handle"),
                            "invalid_domain_handle",
                            "domain handle must be a DNS name when no explicit domain is set",
                        );
                    }
                }
            }
            for (j, alt) in domain.alternative_names.iter().enumerate() {
                if !valid_dns_name(alt) {
                    report.error(
                        format!("{base}.alternative_names[{j}]"),
                        "invalid_domain",
                        format!("invalid alternative DNS name: {alt:?}"),
                    );
                }
            }
            for (field, path) in [
                ("domain_key_path", &domain.domain_key_path),
                ("certificate_path", &domain.certificate_path),
                ("full_chain_path", &domain.full_chain_path),
            ] {
                if !valid_managed_path(path, ACME_MANAGED_ROOTS) {
                    report.error(
                        format!("{base}.{field}"),
                        "invalid_path",
                        format!(
                            "{field} must be under an ACME-managed directory (/etc/opnrs/acme, /etc/acme or /var/opnrs/acme): {path:?}"
                        ),
                    );
                }
            }
            if let Some(dir) = &domain.challenge_dir {
                if !valid_managed_path(dir, ACME_CHALLENGE_ROOTS) {
                    report.error(
                        format!("{base}.challenge_dir"),
                        "invalid_path",
                        format!(
                            "challenge directory must be under an ACME-managed directory (/etc/opnrs/acme, /etc/acme, /var/opnrs/acme or /var/www/acme): {dir:?}"
                        ),
                    );
                }
            }
            if let Some(profile) = &domain.profile {
                if !valid_safe_identifier(profile, 64) {
                    report.error(
                        format!("{base}.profile"),
                        "invalid_profile",
                        format!("invalid ACME profile identifier: {profile:?}"),
                    );
                }
            }
            if let Some(authority) = &domain.authority {
                if !self.authorities.iter().any(|item| item.name == *authority) {
                    report.error(
                        format!("{base}.authority"),
                        "invalid_authority",
                        format!("unknown ACME authority reference: {authority:?}"),
                    );
                }
            }
            if !valid_description(&domain.description) {
                report.error(
                    format!("{base}.description"),
                    "invalid_description",
                    "description must be at most 128 characters without control characters",
                );
            }
        }

        crate::util::log_validation("acme", &report);
        report
    }

    /// Handles of enabled domains, in configuration order, suitable for
    /// `acme-client -n` validation and issuance commands.
    pub fn validation_handles(&self) -> Vec<String> {
        self.domains
            .iter()
            .filter(|domain| domain.enabled)
            .map(|domain| domain.handle.clone())
            .collect()
    }

    pub fn render(&self) -> String {
        render_acme_client_conf(self)
    }
}

/// Render an OpenBSD `acme-client.conf(5)` file. Only enabled domain blocks
/// are emitted; all authorities are emitted. Logs authority/domain counts and
/// output size at `debug` without paths or URLs.
pub fn render_acme_client_conf(config: &AcmeConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    let mut authority_count = 0usize;
    for authority in &config.authorities {
        authority_count += 1;
        let _ = writeln!(out, "authority {} {{", authority.name);
        let _ = writeln!(out, "    api url \"{}\"", escape_quoted(&authority.api_url));
        let _ = writeln!(
            out,
            "    account key \"{}\"",
            escape_quoted(&authority.account_key_path)
        );
        if !authority.contact.is_empty() {
            // acme-client(1) accepts only one `contact` directive per
            // authority and rejects a second line as "duplicate contact".
            let contacts = authority
                .contact
                .iter()
                .map(|contact| escape_quoted(contact))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(out, "    contact \"{contacts}\"");
        }
        out.push_str("}\n\n");
    }

    let mut domain_count = 0usize;
    for domain in config.domains.iter().filter(|domain| domain.enabled) {
        domain_count += 1;
        let _ = writeln!(out, "domain {} {{", domain.handle);
        if let Some(name) = &domain.domain {
            let _ = writeln!(out, "    domain name \"{}\"", escape_quoted(name));
        }
        if !domain.alternative_names.is_empty() {
            let names = domain
                .alternative_names
                .iter()
                .map(|name| escape_quoted(name))
                .collect::<Vec<_>>()
                .join(" ");
            let _ = writeln!(out, "    alternative names {{ {names} }}");
        }
        let _ = writeln!(
            out,
            "    domain key \"{}\"",
            escape_quoted(&domain.domain_key_path)
        );
        let _ = writeln!(
            out,
            "    domain certificate \"{}\"",
            escape_quoted(&domain.certificate_path)
        );
        let _ = writeln!(
            out,
            "    domain full chain certificate \"{}\"",
            escape_quoted(&domain.full_chain_path)
        );
        if let Some(profile) = &domain.profile {
            let _ = writeln!(out, "    profile \"{}\"", escape_quoted(profile));
        }
        let challenge_dir = domain
            .challenge_dir
            .as_ref()
            .or(config.challenge_dir.as_ref());
        if let Some(dir) = challenge_dir {
            let _ = writeln!(out, "    challengedir \"{}\"", escape_quoted(dir));
        }
        if let Some(authority) = &domain.authority {
            let _ = writeln!(out, "    sign with {}", authority);
        }
        out.push_str("}\n\n");
    }

    tracing::debug!(
        artifact = "acme-client.conf",
        authorities = authority_count,
        domains = domain_count,
        bytes = out.len(),
        "rendered acme-client configuration"
    );
    out
}
