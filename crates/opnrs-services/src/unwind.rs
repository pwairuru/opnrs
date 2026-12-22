//! Validating DNS resolver (`unwind(8)`) configuration model and renderer.

use crate::util::{escape_quoted, valid_dns_name, valid_usable_ip};
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnwindForwarder {
    pub address: IpAddr,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub auth_name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UnwindResolverType {
    #[serde(rename = "DoT")]
    Dot,
    #[serde(rename = "oDoT-forwarder")]
    OdotForwarder,
    #[serde(rename = "forwarder")]
    Forwarder,
    #[serde(rename = "recursor")]
    Recursor,
    #[serde(rename = "oDoT-autoconf")]
    OdotAutoconf,
    #[serde(rename = "autoconf")]
    Autoconf,
    #[serde(rename = "stub")]
    Stub,
}

impl UnwindResolverType {
    pub fn as_str(self) -> &'static str {
        match self {
            UnwindResolverType::Dot => "DoT",
            UnwindResolverType::OdotForwarder => "oDoT-forwarder",
            UnwindResolverType::Forwarder => "forwarder",
            UnwindResolverType::Recursor => "recursor",
            UnwindResolverType::OdotAutoconf => "oDoT-autoconf",
            UnwindResolverType::Autoconf => "autoconf",
            UnwindResolverType::Stub => "stub",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "DoT" | "dot" => Some(UnwindResolverType::Dot),
            "oDoT-forwarder" | "odot-forwarder" => Some(UnwindResolverType::OdotForwarder),
            "forwarder" => Some(UnwindResolverType::Forwarder),
            "recursor" => Some(UnwindResolverType::Recursor),
            "oDoT-autoconf" | "odot-autoconf" => Some(UnwindResolverType::OdotAutoconf),
            "autoconf" => Some(UnwindResolverType::Autoconf),
            "stub" => Some(UnwindResolverType::Stub),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnwindForce {
    pub resolver: UnwindResolverType,
    pub domains: Vec<String>,
    #[serde(default)]
    pub accept_bogus: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct UnwindConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub forwarders: Vec<UnwindForwarder>,
    #[serde(default)]
    pub blocklist: Vec<String>,
    #[serde(default)]
    pub log_blocked: bool,
    #[serde(default)]
    pub force: Vec<UnwindForce>,
}

fn valid_block_domain(domain: &str) -> bool {
    if let Some(rest) = domain.strip_prefix('.') {
        valid_dns_name(rest)
    } else {
        valid_dns_name(domain)
    }
}

impl UnwindConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        let mut seen = HashSet::new();
        for (i, fwd) in self.forwarders.iter().enumerate() {
            let base = format!("forwarders[{i}]");
            if !valid_usable_ip(fwd.address) {
                report.error(
                    format!("{base}.address"),
                    "invalid_address",
                    format!("{} is not a usable DNS forwarder address", fwd.address),
                );
            }
            if fwd.port == Some(0) {
                report.error(
                    format!("{base}.port"),
                    "invalid_port",
                    "forwarder port must not be 0",
                );
            }
            match (&fwd.auth_name, fwd.tls) {
                (Some(name), _) if !valid_dns_name(name) => {
                    report.error(
                        format!("{base}.auth_name"),
                        "invalid_auth_name",
                        format!("invalid DoT authentication name: {:?}", name),
                    );
                }
                (None, true) => {
                    report.error(
                        format!("{base}.auth_name"),
                        "auth_name_required",
                        "DoT forwarders require an authentication name",
                    );
                }
                _ => {}
            }
            let port = fwd.port.unwrap_or(if fwd.tls { 853 } else { 53 });
            if !seen.insert((fwd.address, port, fwd.tls)) {
                report.error(
                    base.to_string(),
                    "duplicate_forwarder",
                    format!("duplicate forwarder {addr}:{port}", addr = fwd.address),
                );
            }
        }
        if self.forwarders.len() > 32 {
            report.error(
                "forwarders",
                "too_many_forwarders",
                "at most 32 forwarders are supported",
            );
        }

        let mut domains = HashSet::new();
        if self.blocklist.len() > 500 {
            report.error(
                "blocklist",
                "blocklist_too_large",
                "at most 500 blocklist entries are supported",
            );
        }
        for (i, domain) in self.blocklist.iter().enumerate() {
            if !valid_block_domain(domain) {
                report.error(
                    format!("blocklist[{i}]"),
                    "invalid_domain",
                    format!("invalid domain in blocklist: {:?}", domain),
                );
            }
            if !domains.insert(domain.to_ascii_lowercase()) {
                report.error(
                    format!("blocklist[{i}]"),
                    "duplicate_domain",
                    format!("duplicate blocklist entry: {:?}", domain),
                );
            }
        }

        if self.force.len() > 32 {
            report.error(
                "force",
                "too_many_force_rules",
                "at most 32 force rules are supported",
            );
        }
        for (i, force) in self.force.iter().enumerate() {
            let base = format!("force[{i}]");
            if force.domains.is_empty() {
                report.error(
                    format!("{base}.domains"),
                    "domains_required",
                    "at least one domain is required per force rule",
                );
            }
            if force.domains.len() > 64 {
                report.error(
                    format!("{base}.domains"),
                    "too_many_domains",
                    "at most 64 domains per force rule are supported",
                );
            }
            let mut seen_domains = HashSet::new();
            for (j, domain) in force.domains.iter().enumerate() {
                let valid = domain == "." || valid_dns_name(domain);
                if !valid {
                    report.error(
                        format!("{base}.domains[{j}]"),
                        "invalid_domain",
                        format!("invalid force domain: {:?}", domain),
                    );
                }
                if !seen_domains.insert(domain.to_ascii_lowercase()) {
                    report.error(
                        format!("{base}.domains[{j}]"),
                        "duplicate_domain",
                        format!("duplicate force domain: {:?}", domain),
                    );
                }
            }
        }

        crate::util::log_validation("unwind", &report);
        report
    }

    pub fn render(&self) -> String {
        render_unwind_conf(self)
    }

    pub fn render_unwind_conf(&self) -> String {
        render_unwind_conf(self)
    }

    pub fn render_blocklist(&self) -> String {
        let mut out = String::new();
        for domain in &self.blocklist {
            let _ = writeln!(out, "{domain}");
        }
        out
    }
}

/// Render an OpenBSD `unwind.conf(5)` file.
pub fn render_unwind_conf(config: &UnwindConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    if !config.forwarders.is_empty() {
        out.push_str("forwarder {");
        for fwd in &config.forwarders {
            let _ = write!(out, " {}", fwd.address);
            if let Some(port) = fwd.port {
                let _ = write!(out, " port {port}");
            }
            if fwd.tls {
                if let Some(name) = &fwd.auth_name {
                    let _ = write!(out, " authentication name \"{}\"", escape_quoted(name));
                }
                out.push_str(" DoT");
            }
        }
        out.push_str(" }\n");
    }
    if !config.blocklist.is_empty() {
        let _ = writeln!(
            out,
            "block list \"/etc/opnrs/unwind-blocklist\"{}",
            if config.log_blocked { " log" } else { "" }
        );
    }
    for force in &config.force {
        let _ = write!(out, "force ");
        if force.accept_bogus {
            out.push_str("accept bogus ");
        }
        let _ = writeln!(
            out,
            "{} {{ {} }}",
            force.resolver.as_str(),
            force.domains.join(" ")
        );
    }
    tracing::debug!(
        artifact = "unwind.conf",
        forwarders = config.forwarders.len(),
        blocklist = config.blocklist.len(),
        bytes = out.len(),
        "rendered unwind configuration"
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_dot_blocklist_and_force() {
        let cfg = UnwindConfig {
            enabled: true,
            forwarders: vec![UnwindForwarder {
                address: "192.0.2.53".parse().unwrap(),
                port: Some(853),
                tls: true,
                auth_name: Some("dns.example.test".into()),
            }],
            blocklist: vec!["ads.example.test".into(), ".tracking.example.test".into()],
            log_blocked: true,
            force: vec![UnwindForce {
                resolver: UnwindResolverType::Forwarder,
                domains: vec!["home.arpa".into()],
                accept_bogus: true,
            }],
        };
        assert!(
            cfg.validate().is_valid(),
            "{:?}",
            cfg.validate().errors().collect::<Vec<_>>()
        );
        let text = cfg.render();
        assert!(text.contains(
            "forwarder { 192.0.2.53 port 853 authentication name \"dns.example.test\" DoT }\n"
        ));
        assert!(text.contains("block list \"/etc/opnrs/unwind-blocklist\" log\n"));
        assert!(text.contains("force accept bogus forwarder { home.arpa }\n"));
        assert_eq!(
            cfg.render_blocklist(),
            "ads.example.test\n.tracking.example.test\n"
        );
    }

    #[test]
    fn rejects_tls_without_auth_name() {
        let cfg = UnwindConfig {
            enabled: true,
            forwarders: vec![UnwindForwarder {
                address: "192.0.2.53".parse().unwrap(),
                port: None,
                tls: true,
                auth_name: None,
            }],
            ..Default::default()
        };
        assert!(cfg
            .validate()
            .errors()
            .any(|i| i.code == "auth_name_required"));
    }
}
