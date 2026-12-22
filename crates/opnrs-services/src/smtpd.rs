//! SMTP server (`smtpd(8)`) configuration model and renderer.

use crate::util::{escape_quoted, valid_dns_name, valid_usable_ip};
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::net::IpAddr;

fn default_listen_address() -> IpAddr {
    IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
}

fn default_listen_port() -> u16 {
    25
}

fn default_local_delivery() -> bool {
    true
}

fn default_relay_port() -> u16 {
    25
}

fn valid_host(value: &str) -> bool {
    value.parse::<IpAddr>().is_ok() || valid_dns_name(value)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpdRelay {
    pub host: String,
    #[serde(default = "default_relay_port")]
    pub port: u16,
    #[serde(default)]
    pub tls: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpdConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_listen_address")]
    pub listen_address: IpAddr,
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default = "default_local_delivery")]
    pub local_delivery: bool,
    #[serde(default)]
    pub relay: Option<SmtpdRelay>,
}

impl Default for SmtpdConfig {
    fn default() -> Self {
        SmtpdConfig {
            enabled: false,
            listen_address: default_listen_address(),
            listen_port: default_listen_port(),
            hostname: None,
            local_delivery: true,
            relay: None,
        }
    }
}

impl SmtpdConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();
        if !valid_usable_ip(self.listen_address) {
            report.error(
                "listen_address",
                "invalid_listen_address",
                format!(
                    "{} is not a usable SMTP listen address",
                    self.listen_address
                ),
            );
        }
        if self.listen_port == 0 {
            report.error(
                "listen_port",
                "invalid_port",
                "SMTP listen port must not be 0",
            );
        }
        if let Some(hostname) = &self.hostname {
            if !valid_dns_name(hostname) {
                report.error(
                    "hostname",
                    "invalid_hostname",
                    format!("invalid SMTP hostname: {:?}", hostname),
                );
            }
        }
        if let Some(relay) = &self.relay {
            if !valid_host(&relay.host) {
                report.error(
                    "relay.host",
                    "invalid_host",
                    format!(
                        "relay host must be an IP address or DNS hostname: {:?}",
                        relay.host
                    ),
                );
            }
            if relay.port == 0 {
                report.error("relay.port", "invalid_port", "relay port must not be 0");
            }
        }
        if self.enabled && !self.local_delivery && self.relay.is_none() {
            report.error(
                "local_delivery",
                "action_required",
                "enable local delivery or configure a relay target",
            );
        }
        crate::util::log_validation("smtpd", &report);
        report
    }

    pub fn render(&self) -> String {
        render_smtpd_conf(self)
    }

    pub fn render_smtpd_conf(&self) -> String {
        render_smtpd_conf(self)
    }
}

/// Render an OpenBSD `smtpd.conf(5)` file.
pub fn render_smtpd_conf(config: &SmtpdConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    out.push_str("table aliases file:/etc/mail/aliases\n");
    let _ = write!(
        out,
        "listen on {} port {}",
        config.listen_address, config.listen_port
    );
    if let Some(hostname) = &config.hostname {
        let _ = write!(out, " hostname \"{}\"", escape_quoted(hostname));
    }
    out.push('\n');
    if config.local_delivery {
        out.push_str("action \"local\" mbox alias <aliases>\n");
        out.push_str("match from local for local action \"local\"\n");
    }
    if let Some(relay) = &config.relay {
        let scheme = if relay.tls { "smtp+tls" } else { "smtp" };
        let host = match relay.host.parse::<IpAddr>() {
            Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
            _ => relay.host.clone(),
        };
        let _ = writeln!(
            out,
            "action \"relay\" relay host {}://{}:{}",
            scheme, host, relay.port
        );
        out.push_str("match from local for any action \"relay\"\n");
    }
    tracing::debug!(
        artifact = "smtpd.conf",
        local_delivery = config.local_delivery,
        relay = config.relay.is_some(),
        bytes = out.len(),
        "rendered smtpd configuration"
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_listener_and_local_delivery() {
        let cfg = SmtpdConfig {
            enabled: true,
            listen_address: "127.0.0.1".parse().unwrap(),
            listen_port: 2525,
            hostname: Some("mail.example.test".into()),
            local_delivery: true,
            relay: Some(SmtpdRelay {
                host: "192.0.2.25".into(),
                port: 2526,
                tls: false,
            }),
        };
        assert!(cfg.validate().is_valid());
        let text = render_smtpd_conf(&cfg);
        assert!(text.contains("listen on 127.0.0.1 port 2525 hostname \"mail.example.test\"\n"));
        assert!(text.contains("action \"local\" mbox alias <aliases>\n"));
        assert!(text.contains("match from local for local action \"local\"\n"));
        assert!(text.contains("action \"relay\" relay host smtp://192.0.2.25:2526\n"));
        assert!(text.contains("match from local for any action \"relay\"\n"));
    }

    #[test]
    fn requires_action_when_enabled() {
        let cfg = SmtpdConfig {
            enabled: true,
            local_delivery: false,
            relay: None,
            ..Default::default()
        };
        assert!(cfg.validate().errors().any(|i| i.code == "action_required"));
    }
}
