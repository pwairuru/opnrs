//! FTP and TFTP transparent proxy daemons (`ftp-proxy(8)`, `tftp-proxy(8)`).

use crate::util::{valid_ifname, valid_usable_ip};
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};

fn default_ftp_listen_port() -> u16 {
    8021
}

fn default_tftp_listen_port() -> u16 {
    6969
}

fn default_tftp_transwait() -> u32 {
    2
}

fn default_loopback() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

fn valid_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 32
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FtpProxyConfig {
    pub interface: String,
    #[serde(default = "default_loopback")]
    pub listen_address: IpAddr,
    #[serde(default = "default_ftp_listen_port")]
    pub listen_port: u16,
    #[serde(default)]
    pub source_address: Option<IpAddr>,
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default)]
    pub anonymous_only: bool,
    #[serde(default)]
    pub max_sessions: Option<u32>,
    #[serde(default)]
    pub timeout: Option<u32>,
    #[serde(default)]
    pub tag: Option<String>,
}

impl Default for FtpProxyConfig {
    fn default() -> Self {
        FtpProxyConfig {
            interface: String::new(),
            listen_address: default_loopback(),
            listen_port: default_ftp_listen_port(),
            source_address: None,
            ipv6: false,
            anonymous_only: false,
            max_sessions: None,
            timeout: None,
            tag: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TftpProxyConfig {
    pub interface: String,
    #[serde(default = "default_loopback")]
    pub listen_address: IpAddr,
    #[serde(default = "default_tftp_listen_port")]
    pub listen_port: u16,
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default = "default_tftp_transwait")]
    pub transwait: u32,
    #[serde(default)]
    pub verbose: bool,
}

impl Default for TftpProxyConfig {
    fn default() -> Self {
        TftpProxyConfig {
            interface: String::new(),
            listen_address: default_loopback(),
            listen_port: default_tftp_listen_port(),
            ipv6: false,
            transwait: default_tftp_transwait(),
            verbose: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProxiesConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub ftp: Option<FtpProxyConfig>,
    #[serde(default)]
    pub tftp: Option<TftpProxyConfig>,
}

impl FtpProxyConfig {
    fn validate_into(&self, report: &mut ValidationReport) {
        if !valid_ifname(&self.interface) {
            report.error(
                "ftp.interface",
                "invalid_ifname",
                format!("invalid FTP proxy interface: {:?}", self.interface),
            );
        }
        if !valid_usable_ip(self.listen_address) {
            report.error(
                "ftp.listen_address",
                "invalid_listen_address",
                format!("{} is not a usable listen address", self.listen_address),
            );
        }
        if self.listen_address.is_ipv6() != self.ipv6 {
            report.error(
                "ftp.listen_address",
                "address_family_mismatch",
                "listen_address must be IPv6 when ipv6 is enabled and IPv4 otherwise",
            );
        }
        if self.listen_port == 0 {
            report.error(
                "ftp.listen_port",
                "invalid_port",
                "listen port must not be 0",
            );
        }
        if let Some(src) = self.source_address {
            if !valid_usable_ip(src) {
                report.error(
                    "ftp.source_address",
                    "invalid_source_address",
                    format!("{src} is not a usable source address"),
                );
            }
            if src.is_ipv6() != self.ipv6 {
                report.error(
                    "ftp.source_address",
                    "address_family_mismatch",
                    "source_address family must match the proxy address family",
                );
            }
        }
        if let Some(max) = self.max_sessions {
            if !(1..=500).contains(&max) {
                report.error(
                    "ftp.max_sessions",
                    "invalid_max_sessions",
                    "max_sessions must be between 1 and 500",
                );
            }
        }
        if let Some(timeout) = self.timeout {
            if !(1..=86_400).contains(&timeout) {
                report.error(
                    "ftp.timeout",
                    "invalid_timeout",
                    "timeout must be between 1 and 86400 seconds",
                );
            }
        }
        if let Some(tag) = &self.tag {
            if !valid_tag(tag) {
                report.error(
                    "ftp.tag",
                    "invalid_tag",
                    "tag must match ^[A-Za-z0-9_.-]{1,32}$",
                );
            }
        }
    }

    pub fn service_flags(&self) -> Vec<String> {
        let mut flags = Vec::new();
        if self.ipv6 {
            flags.push("-6".to_string());
        }
        if self.anonymous_only {
            flags.push("-A".to_string());
        }
        if let Some(src) = self.source_address {
            flags.push("-a".to_string());
            flags.push(src.to_string());
        }
        flags.push("-b".to_string());
        flags.push(self.listen_address.to_string());
        flags.push("-p".to_string());
        flags.push(self.listen_port.to_string());
        if let Some(max) = self.max_sessions {
            flags.push("-m".to_string());
            flags.push(max.to_string());
        }
        if let Some(timeout) = self.timeout {
            flags.push("-t".to_string());
            flags.push(timeout.to_string());
        }
        if let Some(tag) = &self.tag {
            flags.push("-T".to_string());
            flags.push(tag.clone());
        }
        flags
    }

    pub fn pf_rules(&self) -> String {
        let family = if self.ipv6 { "inet6" } else { "inet" };
        format!(
            "pass in quick on {iface} {family} proto tcp from any to any port 21 divert-to {addr} port {port}\n",
            iface = self.interface,
            addr = self.listen_address,
            port = self.listen_port
        )
    }
}

impl TftpProxyConfig {
    fn validate_into(&self, report: &mut ValidationReport) {
        if !valid_ifname(&self.interface) {
            report.error(
                "tftp.interface",
                "invalid_ifname",
                format!("invalid TFTP proxy interface: {:?}", self.interface),
            );
        }
        if !valid_usable_ip(self.listen_address) {
            report.error(
                "tftp.listen_address",
                "invalid_listen_address",
                format!("{} is not a usable listen address", self.listen_address),
            );
        }
        if self.listen_address.is_ipv6() != self.ipv6 {
            report.error(
                "tftp.listen_address",
                "address_family_mismatch",
                "listen_address must be IPv6 when ipv6 is enabled and IPv4 otherwise",
            );
        }
        if self.listen_port == 0 {
            report.error(
                "tftp.listen_port",
                "invalid_port",
                "listen port must not be 0",
            );
        }
        if !(1..=3600).contains(&self.transwait) {
            report.error(
                "tftp.transwait",
                "invalid_transwait",
                "transwait must be between 1 and 3600 seconds",
            );
        }
    }

    pub fn service_flags(&self) -> Vec<String> {
        let mut flags = Vec::new();
        if self.ipv6 {
            flags.push("-6".to_string());
        }
        flags.push("-l".to_string());
        flags.push(self.listen_address.to_string());
        flags.push("-p".to_string());
        flags.push(self.listen_port.to_string());
        flags.push("-w".to_string());
        flags.push(self.transwait.to_string());
        if self.verbose {
            flags.push("-v".to_string());
        }
        flags
    }

    pub fn pf_rules(&self) -> String {
        let family = if self.ipv6 { "inet6" } else { "inet" };
        format!(
            "pass in quick on {iface} {family} proto udp from any to any port 69 divert-to {addr} port {port}\n",
            iface = self.interface,
            addr = self.listen_address,
            port = self.listen_port
        )
    }
}

impl ProxiesConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();
        if self.enabled && self.ftp.is_none() && self.tftp.is_none() {
            report.error(
                "ftp",
                "proxy_required",
                "configure at least one FTP or TFTP proxy when enabled",
            );
        }
        if let Some(ftp) = &self.ftp {
            ftp.validate_into(&mut report);
        }
        if let Some(tftp) = &self.tftp {
            tftp.validate_into(&mut report);
        }
        crate::util::log_validation("proxies", &report);
        report
    }

    pub fn render_pf_anchor(&self) -> String {
        let mut out = String::new();
        if let Some(ftp) = &self.ftp {
            out.push_str("anchor \"ftp-proxy/*\"\n");
            out.push_str(&ftp.pf_rules());
        }
        if let Some(tftp) = &self.tftp {
            out.push_str("anchor \"tftp-proxy/*\"\n");
            out.push_str(&tftp.pf_rules());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_proxy_flags_and_pf_anchor() {
        let cfg = ProxiesConfig {
            enabled: true,
            ftp: Some(FtpProxyConfig {
                interface: "vether0".into(),
                listen_address: "127.0.0.1".parse().unwrap(),
                listen_port: 8021,
                source_address: Some("10.250.0.1".parse().unwrap()),
                ipv6: false,
                anonymous_only: true,
                max_sessions: Some(50),
                timeout: Some(300),
                tag: Some("ftp-proxy".into()),
            }),
            tftp: Some(TftpProxyConfig {
                interface: "vether0".into(),
                listen_address: "::1".parse().unwrap(),
                listen_port: 6969,
                ipv6: true,
                transwait: 3,
                verbose: true,
            }),
        };
        assert!(
            cfg.validate().is_valid(),
            "{:?}",
            cfg.validate().errors().collect::<Vec<_>>()
        );
        assert_eq!(
            cfg.ftp.as_ref().unwrap().service_flags(),
            vec![
                "-A",
                "-a",
                "10.250.0.1",
                "-b",
                "127.0.0.1",
                "-p",
                "8021",
                "-m",
                "50",
                "-t",
                "300",
                "-T",
                "ftp-proxy"
            ]
        );
        assert_eq!(
            cfg.tftp.as_ref().unwrap().service_flags(),
            vec!["-6", "-l", "::1", "-p", "6969", "-w", "3", "-v"]
        );
        let anchor = cfg.render_pf_anchor();
        assert!(anchor.contains("anchor \"ftp-proxy/*\"\n"));
        assert!(anchor.contains(
            "pass in quick on vether0 inet proto tcp from any to any port 21 divert-to 127.0.0.1 port 8021\n"
        ));
        assert!(anchor.contains(
            "pass in quick on vether0 inet6 proto udp from any to any port 69 divert-to ::1 port 6969\n"
        ));
    }

    #[test]
    fn rejects_family_mismatch() {
        let cfg = ProxiesConfig {
            enabled: true,
            ftp: Some(FtpProxyConfig {
                interface: "vether0".into(),
                listen_address: "::1".parse().unwrap(),
                ipv6: false,
                ..Default::default()
            }),
            tftp: None,
        };
        assert!(cfg
            .validate()
            .errors()
            .any(|i| i.code == "address_family_mismatch"));
    }
}
