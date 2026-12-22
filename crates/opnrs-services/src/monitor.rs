//! Monitoring, Prometheus exposure, alert rules, webhooks and SMTP
//! notification model with validation.
//!
//! No daemon configuration is rendered from this module; it defines the
//! typed model consumed by the sampler, notifier and API/UI layers.
//! `smtp.password` and `prometheus_token` are secret material and must be
//! redacted in API/UI responses by the web layer.

use crate::util::{valid_description, valid_dns_name, valid_url_http, valid_usable_ip};
use opnrs_core::validation::ValidationReport;
use opnrs_core::Id;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;

fn default_true() -> bool {
    true
}

fn default_sample_interval() -> u32 {
    5
}

fn default_retention_days() -> u32 {
    7
}

fn default_duration() -> u32 {
    60
}

fn default_smtp_port() -> u16 {
    25
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertMetric {
    #[serde(alias = "PfStatesHigh", alias = "pfstateshigh")]
    PfStatesHigh,
    #[serde(alias = "Load1High", alias = "load1high")]
    Load1High,
    #[serde(alias = "DiskUsagePercentHigh", alias = "diskusagepercenthigh")]
    DiskUsagePercentHigh,
    #[serde(alias = "InterfaceDown", alias = "interfacedown")]
    InterfaceDown,
    #[serde(alias = "ServiceDown", alias = "servicedown")]
    ServiceDown,
    #[serde(alias = "ConfigDirty", alias = "configdirty")]
    ConfigDirty,
}

impl AlertMetric {
    pub fn as_str(self) -> &'static str {
        match self {
            AlertMetric::PfStatesHigh => "pf_states_high",
            AlertMetric::Load1High => "load1_high",
            AlertMetric::DiskUsagePercentHigh => "disk_usage_percent_high",
            AlertMetric::InterfaceDown => "interface_down",
            AlertMetric::ServiceDown => "service_down",
            AlertMetric::ConfigDirty => "config_dirty",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AlertSeverity {
    #[default]
    #[serde(alias = "Info")]
    Info,
    #[serde(alias = "Warning")]
    Warning,
    #[serde(alias = "Critical")]
    Critical,
}

impl AlertSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            AlertSeverity::Info => "info",
            AlertSeverity::Warning => "warning",
            AlertSeverity::Critical => "critical",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookTarget {
    pub id: Id,
    pub name: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl fmt::Debug for WebhookTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookTarget")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("url", &"<redacted>")
            .field("enabled", &self.enabled)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpConfig {
    pub host: String,
    #[serde(default = "default_smtp_port")]
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    pub from: String,
    #[serde(default)]
    pub to: Vec<String>,
}

impl fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("from", &self.from)
            .field("to", &self.to)
            .finish()
    }
}

impl Default for SmtpConfig {
    fn default() -> Self {
        SmtpConfig {
            host: String::new(),
            port: default_smtp_port(),
            username: None,
            password: None,
            from: String::new(),
            to: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertRule {
    pub id: Id,
    pub name: String,
    pub metric: AlertMetric,
    pub threshold: f64,
    #[serde(default = "default_duration")]
    pub duration_secs: u32,
    #[serde(default)]
    pub severity: AlertSeverity,
    #[serde(default)]
    pub webhooks: Vec<String>,
    #[serde(default)]
    pub emails: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub description: String,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitorConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_sample_interval")]
    pub sample_interval_secs: u32,
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
    #[serde(default)]
    pub prometheus_enabled: bool,
    #[serde(default)]
    pub prometheus_public: bool,
    #[serde(default)]
    pub prometheus_token: Option<String>,
    #[serde(default)]
    pub alert_rules: Vec<AlertRule>,
    #[serde(default)]
    pub webhooks: Vec<WebhookTarget>,
    #[serde(default)]
    pub smtp: Option<SmtpConfig>,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        MonitorConfig {
            enabled: false,
            sample_interval_secs: default_sample_interval(),
            retention_days: default_retention_days(),
            prometheus_enabled: false,
            prometheus_public: false,
            prometheus_token: None,
            alert_rules: Vec::new(),
            webhooks: Vec::new(),
            smtp: None,
        }
    }
}

impl fmt::Debug for MonitorConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MonitorConfig")
            .field("enabled", &self.enabled)
            .field("sample_interval_secs", &self.sample_interval_secs)
            .field("retention_days", &self.retention_days)
            .field("prometheus_enabled", &self.prometheus_enabled)
            .field("prometheus_public", &self.prometheus_public)
            .field(
                "prometheus_token",
                &self.prometheus_token.as_ref().map(|_| "<redacted>"),
            )
            .field("alert_rules", &self.alert_rules)
            .field("webhooks", &self.webhooks)
            .field("smtp", &self.smtp)
            .finish()
    }
}

fn valid_email(value: &str) -> bool {
    if value.is_empty() || value.len() > 254 {
        return false;
    }
    if value.bytes().any(|b| {
        !(0x21..=0x7e).contains(&b)
            || matches!(
                b,
                b'"' | b'\'' | b'\\' | b';' | b',' | b'<' | b'>' | b'(' | b')'
            )
    }) {
        return false;
    }
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty() && !domain.contains('@') && valid_dns_name(domain)
}

fn valid_prometheus_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 256
        && token
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'"' | b'\'' | b'\\' | b'#' | b';'))
}

fn valid_display_name(name: &str) -> bool {
    !name.is_empty() && name.chars().count() <= 128 && !name.chars().any(|c| c.is_control())
}

impl MonitorConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if !(1..=3600).contains(&self.sample_interval_secs) {
            report.error(
                "sample_interval_secs",
                "invalid_sample_interval",
                format!(
                    "sample interval must be between 1 and 3600 seconds, got {}",
                    self.sample_interval_secs
                ),
            );
        }
        if !(1..=365).contains(&self.retention_days) {
            report.error(
                "retention_days",
                "invalid_retention_days",
                format!(
                    "retention days must be between 1 and 365, got {}",
                    self.retention_days
                ),
            );
        }
        if let Some(token) = &self.prometheus_token {
            if !valid_prometheus_token(token) {
                report.error(
                    "prometheus_token",
                    "invalid_token",
                    "prometheus token must be 1..=256 visible ASCII characters without whitespace, control characters or quotes",
                );
            }
        }

        let mut seen_webhook_ids: HashSet<&Id> = HashSet::new();
        let mut seen_webhook_names: HashSet<String> = HashSet::new();
        for (i, webhook) in self.webhooks.iter().enumerate() {
            let base = format!("webhooks[{i}]");
            if !seen_webhook_ids.insert(&webhook.id) {
                report.error(
                    format!("{base}.id"),
                    "duplicate_id",
                    format!("duplicate webhook id: {}", webhook.id),
                );
            }
            if !valid_display_name(&webhook.name) {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    "webhook name must be 1..=128 characters without control characters",
                );
            } else if !seen_webhook_names.insert(webhook.name.to_ascii_lowercase()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    format!("duplicate webhook name: {:?}", webhook.name),
                );
            }
            if !valid_url_http(&webhook.url) {
                report.error(
                    format!("{base}.url"),
                    "invalid_url",
                    "webhook URL must be an http:// or https:// URL",
                );
            }
        }

        let mut seen_rule_ids: HashSet<&Id> = HashSet::new();
        let mut seen_rule_names: HashSet<String> = HashSet::new();
        for (i, rule) in self.alert_rules.iter().enumerate() {
            let base = format!("alert_rules[{i}]");
            if !seen_rule_ids.insert(&rule.id) {
                report.error(
                    format!("{base}.id"),
                    "duplicate_id",
                    format!("duplicate alert rule id: {}", rule.id),
                );
            }
            if !valid_display_name(&rule.name) {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    "alert rule name must be 1..=128 characters without control characters",
                );
            } else if !seen_rule_names.insert(rule.name.to_ascii_lowercase()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    format!("duplicate alert rule name: {:?}", rule.name),
                );
            }
            if !rule.threshold.is_finite() || rule.threshold < 0.0 {
                report.error(
                    format!("{base}.threshold"),
                    "invalid_threshold",
                    "alert threshold must be a finite non-negative number",
                );
            }
            if !(1..=86_400).contains(&rule.duration_secs) {
                report.error(
                    format!("{base}.duration_secs"),
                    "invalid_duration",
                    format!(
                        "alert duration must be between 1 and 86400 seconds, got {}",
                        rule.duration_secs
                    ),
                );
            }
            if !valid_description(&rule.description) {
                report.error(
                    format!("{base}.description"),
                    "invalid_description",
                    "description must be at most 128 characters without control characters",
                );
            }
            let mut rule_webhooks: HashSet<&str> = HashSet::new();
            for (j, reference) in rule.webhooks.iter().enumerate() {
                if !self
                    .webhooks
                    .iter()
                    .any(|webhook| webhook.id.as_str() == reference || webhook.name == *reference)
                {
                    report.error(
                        format!("{base}.webhooks[{j}]"),
                        "unknown_webhook",
                        format!("unknown webhook reference: {reference:?}"),
                    );
                }
                if !rule_webhooks.insert(reference.as_str()) {
                    report.error(
                        format!("{base}.webhooks[{j}]"),
                        "duplicate_webhook",
                        format!("duplicate webhook reference: {reference:?}"),
                    );
                }
            }
            for (j, email) in rule.emails.iter().enumerate() {
                if !valid_email(email) {
                    report.error(
                        format!("{base}.emails[{j}]"),
                        "invalid_email",
                        format!("invalid email address: {email:?}"),
                    );
                }
            }
        }

        if let Some(smtp) = &self.smtp {
            let host_ok = match smtp.host.parse::<IpAddr>() {
                Ok(addr) => valid_usable_ip(addr),
                Err(_) => valid_dns_name(&smtp.host),
            };
            if !host_ok {
                report.error(
                    "smtp.host",
                    "invalid_smtp_host",
                    format!(
                        "SMTP host must be a usable IP address or DNS hostname: {:?}",
                        smtp.host
                    ),
                );
            }
            if smtp.port == 0 {
                report.error("smtp.port", "invalid_smtp_port", "SMTP port must not be 0");
            }
            if let Some(username) = &smtp.username {
                if username.is_empty()
                    || username.len() > 128
                    || username.bytes().any(|b| {
                        !b.is_ascii_graphic() || matches!(b, b'"' | b'\'' | b'\\' | b'#' | b';')
                    })
                {
                    report.error(
                        "smtp.username",
                        "invalid_smtp_username",
                        "SMTP username must be 1..=128 visible ASCII characters without whitespace, control characters or quotes",
                    );
                }
            }
            if let Some(password) = &smtp.password {
                if password.is_empty()
                    || password.len() > 256
                    || password.chars().any(|c| c.is_control())
                {
                    report.error(
                        "smtp.password",
                        "invalid_smtp_password",
                        "SMTP password must be 1..=256 characters without control characters",
                    );
                }
            }
            if !valid_email(&smtp.from) {
                report.error(
                    "smtp.from",
                    "invalid_from",
                    format!("invalid SMTP sender address: {:?}", smtp.from),
                );
            }
            if smtp.to.is_empty() {
                report.error(
                    "smtp.to",
                    "recipients_required",
                    "at least one SMTP recipient is required when SMTP is configured",
                );
            }
            for (i, recipient) in smtp.to.iter().enumerate() {
                if !valid_email(recipient) {
                    report.error(
                        format!("smtp.to[{i}]"),
                        "invalid_to",
                        format!("invalid SMTP recipient address: {recipient:?}"),
                    );
                }
            }
        }

        crate::util::log_validation("monitor", &report);
        report
    }
}
