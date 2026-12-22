//! Suricata IDS/IPS configuration model and renderer.
//!
//! Suricata is installed from the OpenBSD `suricata` package. OPNrs renders a
//! standalone YAML configuration and validates it with `suricata -T`.

use crate::util::{valid_description, valid_ifname, valid_managed_path, valid_safe_identifier};
use ipnet::IpNet;
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::Write as _;

pub const SURICATA_CONF_PATH: &str = "etc/opnrs/suricata.yaml";
pub const SURICATA_DEFAULT_RULE_PATH: &str = "/var/db/opnrs/suricata/rules";

const SURICATA_MANAGED_ROOTS: &[&str] = &[
    "/var/log/opnrs/suricata",
    "/var/db/opnrs/suricata",
    "/var/db/suricata",
    "/etc/opnrs/suricata",
];

fn default_rule_path() -> String {
    SURICATA_DEFAULT_RULE_PATH.to_string()
}

fn default_eve_path() -> String {
    "/var/log/opnrs/suricata/eve.json".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SuricataMode {
    #[default]
    Ids,
    Ips,
}

impl SuricataMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SuricataMode::Ids => "ids",
            SuricataMode::Ips => "ips",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SuricataConfig {
    pub enabled: bool,
    pub interfaces: Vec<String>,
    pub mode: SuricataMode,
    pub home_net: Vec<String>,
    pub external_net: Vec<String>,
    pub rule_files: Vec<String>,
    pub default_rule_path: String,
    pub update_interval_hours: u32,
    pub eve_enabled: bool,
    pub eve_path: String,
    pub description: String,
}

impl Default for SuricataConfig {
    fn default() -> Self {
        SuricataConfig {
            enabled: false,
            interfaces: Vec::new(),
            mode: SuricataMode::Ids,
            home_net: vec![
                "192.168.0.0/16".into(),
                "10.0.0.0/8".into(),
                "172.16.0.0/12".into(),
            ],
            external_net: vec!["!$HOME_NET".into()],
            rule_files: vec!["suricata.rules".into()],
            default_rule_path: default_rule_path(),
            update_interval_hours: 24,
            eve_enabled: true,
            eve_path: default_eve_path(),
            description: String::new(),
        }
    }
}

fn valid_rule_file(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !name.contains("..")
}

impl SuricataConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();
        let mut seen_ifaces = HashSet::new();
        for (i, iface) in self.interfaces.iter().enumerate() {
            if !valid_ifname(iface) {
                report.error(
                    format!("interfaces[{i}]"),
                    "invalid_ifname",
                    format!("invalid capture interface: {iface:?}"),
                );
            } else if !seen_ifaces.insert(iface.as_str()) {
                report.error(
                    format!("interfaces[{i}]"),
                    "duplicate_interface",
                    format!("duplicate capture interface: {iface:?}"),
                );
            }
        }
        if self.enabled && self.interfaces.is_empty() {
            report.error(
                "interfaces",
                "interfaces_required",
                "at least one capture interface is required when Suricata is enabled",
            );
        }
        if self.enabled && self.mode == SuricataMode::Ips {
            report.error(
                "mode",
                "ips_unsupported",
                "Suricata IPS mode is not implemented in this build; use IDS mode",
            );
        }
        for (field, list) in [
            ("home_net", &self.home_net),
            ("external_net", &self.external_net),
        ] {
            for (i, entry) in list.iter().enumerate() {
                let raw = entry.trim();
                let negated = raw.starts_with('!');
                let rest = if negated { &raw[1..] } else { raw };
                if rest == "$HOME_NET" {
                    continue;
                }
                if rest.parse::<IpNet>().is_err() {
                    report.error(
                        format!("{field}[{i}]"),
                        "invalid_network",
                        format!("{field} entry must be a CIDR network, !$HOME_NET or $HOME_NET: {entry:?}"),
                    );
                }
            }
        }
        let mut seen_rules = HashSet::new();
        for (i, rule) in self.rule_files.iter().enumerate() {
            if !valid_rule_file(rule) {
                report.error(
                    format!("rule_files[{i}]"),
                    "invalid_rule_file",
                    format!("rule file must be a safe file name: {rule:?}"),
                );
            } else if !seen_rules.insert(rule.as_str()) {
                report.error(
                    format!("rule_files[{i}]"),
                    "duplicate_rule_file",
                    format!("duplicate rule file: {rule:?}"),
                );
            }
        }
        if self.enabled && self.rule_files.is_empty() {
            report.error(
                "rule_files",
                "rule_files_required",
                "at least one rule file is required",
            );
        }
        if !valid_managed_path(&self.default_rule_path, SURICATA_MANAGED_ROOTS) {
            report.error(
                "default_rule_path",
                "invalid_path",
                "default rule path must be a safe path under a Suricata-managed directory (/var/db/opnrs/suricata, /var/db/suricata, /var/log/opnrs/suricata or /etc/opnrs/suricata)",
            );
        }
        if self.eve_enabled && !valid_managed_path(&self.eve_path, SURICATA_MANAGED_ROOTS) {
            report.error(
                "eve_path",
                "invalid_path",
                "EVE log path must be a safe path under a Suricata-managed directory (/var/log/opnrs/suricata, /var/db/opnrs/suricata, /var/db/suricata or /etc/opnrs/suricata)",
            );
        }
        if !valid_description(&self.description) {
            report.error(
                "description",
                "invalid_description",
                "description must be at most 128 characters without control characters",
            );
        }
        if !(1..=168).contains(&self.update_interval_hours) {
            report.error(
                "update_interval_hours",
                "out_of_range",
                "update interval must be 1..=168 hours",
            );
        }
        crate::util::log_validation("suricata", &report);
        report
    }
}

/// Render `suricata.yaml`.
pub fn render_suricata_yaml(config: &SuricataConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n%YAML 1.1\n---\n");
    out.push_str("runmode: autofp\n");
    out.push_str("vars:\n  address-groups:\n");
    if config.home_net.is_empty() {
        out.push_str("    HOME_NET: \"any\"\n");
    } else {
        let _ = writeln!(
            out,
            "    HOME_NET: \"{}\"",
            config.home_net.join(",").replace('"', "")
        );
    }
    if config.external_net.is_empty() {
        out.push_str("    EXTERNAL_NET: \"any\"\n");
    } else {
        let _ = writeln!(
            out,
            "    EXTERNAL_NET: \"{}\"",
            config.external_net.join(",").replace('"', "")
        );
    }
    out.push_str("pcap:\n");
    for iface in &config.interfaces {
        let _ = writeln!(out, "  - interface: {iface}");
    }
    let _ = writeln!(out, "default-rule-path: {}", config.default_rule_path);
    out.push_str("rule-files:\n");
    for rule in &config.rule_files {
        let _ = writeln!(out, "  - {rule}");
    }
    if config.eve_enabled {
        out.push_str("outputs:\n  - eve-log:\n      enabled: yes\n");
        let _ = writeln!(out, "      filename: {}", config.eve_path);
        out.push_str(
            "      types:\n        - alert\n        - http\n        - dns\n        - tls\n",
        );
    }
    out.push_str("stream:\n  memcap: 64mb\n  checksum-validation: yes\n");
    out.push_str("host-os-policy:\n  default-policy: windows\n");
    tracing::debug!(
        artifact = "suricata.yaml",
        interfaces = config.interfaces.len(),
        rules = config.rule_files.len(),
        mode = config.mode.as_str(),
        bytes = out.len(),
        "rendered suricata configuration"
    );
    out
}

/// Validate the `suricata.yaml` rule file names only (used by tests/UI).
pub fn rule_file_is_safe(name: &str) -> bool {
    valid_safe_identifier(name, 128) || valid_rule_file(name)
}
