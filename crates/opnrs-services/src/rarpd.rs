//! Reverse ARP daemon (`rarpd(8)`) configuration model, validation, renderers
//! for `/etc/ethers` and a managed `/etc/hosts` block, and flag rendering.
//!
//! `rarpd(8)` on OpenBSD 8.0 maps an Ethernet address from `/etc/ethers` to a
//! hostname, then resolves that hostname through `/etc/hosts`. OpenBSD
//! `/etc/rc.d/rarpd` requires a non-empty `/etc/ethers` before starting.
//! RARP is a legacy diskless boot protocol; DHCP and TFTP are the modern
//! replacement.

use crate::dhcp::normalize_mac;
use crate::util::{valid_description, valid_dns_name, valid_ifname, valid_unicast_ipv4};
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::Ipv4Addr;

/// Beginning marker line for the OPNrs-managed block in `/etc/hosts`.
pub const HOSTS_BLOCK_BEGIN: &str = "# BEGIN OPNRS RARPD";
/// Ending marker line for the OPNrs-managed block in `/etc/hosts`.
pub const HOSTS_BLOCK_END: &str = "# END OPNRS RARPD";
/// Maximum number of `/etc/ethers` entries accepted in one configuration.
pub const MAX_RARPD_ENTRIES: usize = 1024;

/// One `/etc/ethers` plus `/etc/hosts` mapping for `rarpd(8)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RarpEntry {
    /// Ethernet address, normalized to lowercase colon-separated octets.
    pub mac: String,
    /// Hostname that maps to `ip` in `/etc/hosts`.
    pub hostname: String,
    /// IPv4 address handed to the client.
    pub ip: Ipv4Addr,
    #[serde(default)]
    pub description: String,
}

impl Default for RarpEntry {
    fn default() -> Self {
        RarpEntry {
            mac: String::new(),
            hostname: String::new(),
            ip: Ipv4Addr::UNSPECIFIED,
            description: String::new(),
        }
    }
}

/// Typed configuration for `rarpd(8)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RarpdConfig {
    pub enabled: bool,
    /// Listen on all attached Ethernet interfaces (`-a`).
    pub all_interfaces: bool,
    /// Explicit Ethernet interfaces to listen on when `all_interfaces` is false.
    pub interfaces: Vec<String>,
    /// Log every request to syslog (`-l`).
    pub log_requests: bool,
    /// Only answer if `/tftpboot/<IP uppercase hex>` exists (`-t`).
    pub check_tftp: bool,
    /// Debug to stderr (`-d`).
    pub debug: bool,
    /// Stay in the foreground (`-f`).
    pub foreground: bool,
    /// MAC to hostname and IPv4 mappings.
    pub entries: Vec<RarpEntry>,
    /// Free-form description shown in the UI.
    pub description: String,
}

impl RarpdConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if self.all_interfaces && !self.interfaces.is_empty() {
            report.error(
                "interfaces",
                "all_interfaces_conflict",
                "explicit interfaces must be empty when all_interfaces (-a) is enabled",
            );
        }
        if self.enabled && !self.all_interfaces && self.interfaces.is_empty() {
            report.error(
                "interfaces",
                "interfaces_required",
                "at least one interface is required when all_interfaces is false",
            );
        }
        let mut seen_interfaces: HashSet<&str> = HashSet::new();
        for (i, iface) in self.interfaces.iter().enumerate() {
            let path = format!("interfaces[{i}]");
            if !valid_ifname(iface) {
                report.error(
                    path.clone(),
                    "invalid_interface",
                    format!("interface name must match an OpenBSD ifname: {iface:?}"),
                );
            } else if !seen_interfaces.insert(iface.as_str()) {
                report.error(
                    path,
                    "duplicate_interface",
                    format!("duplicate interface: {iface:?}"),
                );
            }
        }

        if self.enabled && self.entries.is_empty() {
            report.error(
                "entries",
                "entries_required",
                "at least one rarpd entry is required when rarpd is enabled (/etc/ethers must not be empty)",
            );
        }
        if self.entries.len() > MAX_RARPD_ENTRIES {
            report.error(
                "entries",
                "too_many_entries",
                format!("at most {MAX_RARPD_ENTRIES} rarpd entries are supported"),
            );
        }

        let mut seen_macs: HashSet<String> = HashSet::new();
        let mut seen_hostnames: HashSet<String> = HashSet::new();
        let mut seen_ips: HashSet<Ipv4Addr> = HashSet::new();
        for (i, entry) in self.entries.iter().enumerate() {
            let base = format!("entries[{i}]");

            match normalize_mac(&entry.mac) {
                None => report.error(
                    format!("{base}.mac"),
                    "invalid_mac",
                    "MAC address must be six colon- or hyphen-separated hex octets",
                ),
                Some(mac) => {
                    let first = u8::from_str_radix(&mac[..2], 16).unwrap_or(0);
                    let all_zero = mac == "00:00:00:00:00:00";
                    let broadcast = mac == "ff:ff:ff:ff:ff:ff";
                    if all_zero {
                        report.error(
                            format!("{base}.mac"),
                            "zero_mac",
                            "MAC address must not be all zeroes",
                        );
                    } else if broadcast {
                        report.error(
                            format!("{base}.mac"),
                            "broadcast_mac",
                            "MAC address must be unicast, not broadcast",
                        );
                    } else if first & 1 != 0 {
                        report.error(
                            format!("{base}.mac"),
                            "multicast_mac",
                            "MAC address must be unicast (first octet low bit must be 0)",
                        );
                    }
                    if !seen_macs.insert(mac) {
                        report.error(
                            format!("{base}.mac"),
                            "duplicate_mac",
                            "duplicate MAC address",
                        );
                    }
                }
            }

            if !valid_dns_name(&entry.hostname) {
                report.error(
                    format!("{base}.hostname"),
                    "invalid_hostname",
                    "hostname must be a valid DNS name of dot-separated labels",
                );
            } else if !seen_hostnames.insert(entry.hostname.to_ascii_lowercase()) {
                report.error(
                    format!("{base}.hostname"),
                    "duplicate_hostname",
                    "duplicate hostname",
                );
            }

            if !valid_unicast_ipv4(entry.ip) {
                report.error(
                    format!("{base}.ip"),
                    "invalid_ip",
                    format!("{} is not a usable unicast IPv4 address", entry.ip),
                );
            } else if !seen_ips.insert(entry.ip) {
                report.error(
                    format!("{base}.ip"),
                    "duplicate_ip",
                    "duplicate IPv4 address",
                );
            }

            if !valid_description(&entry.description) {
                report.error(
                    format!("{base}.description"),
                    "invalid_description",
                    "description must be at most 128 characters without control characters",
                );
            }
        }

        if !valid_description(&self.description) {
            report.error(
                "description",
                "invalid_description",
                "description must be at most 128 characters without control characters",
            );
        }

        crate::util::log_validation("rarpd", &report);
        report
    }

    pub fn render_rarpd_flags(&self) -> Vec<String> {
        render_rarpd_flags(self)
    }

    pub fn render_ethers(&self) -> String {
        render_ethers(self)
    }

    pub fn render_hosts_block(&self) -> String {
        render_hosts_block(self)
    }
}

/// Render `rarpd(8)` flags: `-a -d -f -l -t` followed by explicit interface
/// names in configuration order.
pub fn render_rarpd_flags(config: &RarpdConfig) -> Vec<String> {
    let mut flags = Vec::new();
    if config.all_interfaces {
        flags.push("-a".to_string());
    }
    if config.debug {
        flags.push("-d".to_string());
    }
    if config.foreground {
        flags.push("-f".to_string());
    }
    if config.log_requests {
        flags.push("-l".to_string());
    }
    if config.check_tftp {
        flags.push("-t".to_string());
    }
    flags.extend(config.interfaces.iter().cloned());
    tracing::debug!(flags = flags.len(), "rendered rarpd flags");
    flags
}

/// Render `/etc/ethers(5)` with normalized MAC addresses and configured
/// hostnames in entry order.
pub fn render_ethers(config: &RarpdConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    for entry in &config.entries {
        let mac = normalize_mac(&entry.mac).unwrap_or_else(|| entry.mac.to_ascii_lowercase());
        let _ = writeln!(out, "{mac}\t{}", entry.hostname);
    }
    tracing::debug!(
        entries = config.entries.len(),
        bytes = out.len(),
        "rendered rarpd ethers"
    );
    out
}

/// Render the managed `/etc/hosts` block containing `ip<TAB>hostname` lines.
/// The block begins with [`HOSTS_BLOCK_BEGIN`] and ends with
/// [`HOSTS_BLOCK_END`], and is merged into existing `/etc/hosts` files.
pub fn render_hosts_block(config: &RarpdConfig) -> String {
    let mut out = String::from(HOSTS_BLOCK_BEGIN);
    out.push('\n');
    out.push_str("# Managed by opnrs - do not edit\n");
    for entry in &config.entries {
        let _ = writeln!(out, "{}\t{}", entry.ip, entry.hostname);
    }
    out.push_str(HOSTS_BLOCK_END);
    out.push('\n');
    tracing::debug!(
        entries = config.entries.len(),
        bytes = out.len(),
        "rendered rarpd hosts block"
    );
    out
}

/// Uppercase eight-digit hexadecimal IPv4 address used as the `/tftpboot`
/// boot filename for `rarpd -t`.
pub fn hex_boot_filename(ip: Ipv4Addr) -> String {
    format!("{:08X}", u32::from(ip))
}

/// Path of the boot file checked by `rarpd -t` under `/tftpboot`.
pub fn boot_filename_path(ip: Ipv4Addr) -> String {
    format!("/tftpboot/{}", hex_boot_filename(ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(mac: &str, hostname: &str, ip: &str) -> RarpEntry {
        RarpEntry {
            mac: mac.to_string(),
            hostname: hostname.to_string(),
            ip: ip.parse().unwrap(),
            description: String::new(),
        }
    }

    #[test]
    fn defaults_are_disabled_and_valid() {
        let cfg = RarpdConfig::default();
        assert!(!cfg.enabled);
        assert!(!cfg.all_interfaces);
        assert!(cfg.interfaces.is_empty());
        assert!(cfg.entries.is_empty());
        assert!(cfg.validate().is_valid());
        assert!(render_rarpd_flags(&cfg).is_empty());
        assert_eq!(
            render_hosts_block(&cfg),
            "# BEGIN OPNRS RARPD\n# Managed by opnrs - do not edit\n# END OPNRS RARPD\n"
        );
    }

    #[test]
    fn flags_ethers_hosts_and_hex_filename() {
        let cfg = RarpdConfig {
            enabled: true,
            all_interfaces: true,
            interfaces: Vec::new(),
            log_requests: true,
            check_tftp: true,
            debug: true,
            foreground: true,
            entries: vec![
                entry("AA:BB:CC:DD:EE:FF", "diskless1", "192.168.100.140"),
                entry("00-11-22-33-44-55", "diskless2", "192.168.100.141"),
            ],
            description: String::new(),
        };
        assert!(cfg.validate().is_valid());
        assert_eq!(render_rarpd_flags(&cfg), vec!["-a", "-d", "-f", "-l", "-t"]);
        assert_eq!(
            render_ethers(&cfg),
            "# Managed by opnrs - do not edit\naa:bb:cc:dd:ee:ff\tdiskless1\n00:11:22:33:44:55\tdiskless2\n"
        );
        assert_eq!(
            render_hosts_block(&cfg),
            "# BEGIN OPNRS RARPD\n# Managed by opnrs - do not edit\n192.168.100.140\tdiskless1\n192.168.100.141\tdiskless2\n# END OPNRS RARPD\n"
        );
        assert_eq!(
            hex_boot_filename("192.168.100.140".parse().unwrap()),
            "C0A8648C"
        );
        assert_eq!(
            boot_filename_path("192.168.100.140".parse().unwrap()),
            "/tftpboot/C0A8648C"
        );
    }

    #[test]
    fn validation_rejects_bad_entries_and_interfaces() {
        let mut cfg = RarpdConfig {
            enabled: true,
            all_interfaces: false,
            interfaces: vec!["em0".into()],
            entries: vec![entry("01:00:5e:00:00:01", "host1", "192.168.100.140")],
            ..RarpdConfig::default()
        };
        assert!(!cfg.validate().is_valid());
        cfg.entries = vec![
            entry("aa:bb:cc:dd:ee:ff", "host1", "192.168.100.140"),
            entry("AA:BB:CC:DD:EE:FF", "host1", "192.168.100.140"),
        ];
        let report = cfg.validate();
        assert!(report.errors().any(|i| i.code == "duplicate_mac"));
        assert!(report.errors().any(|i| i.code == "duplicate_hostname"));
        assert!(report.errors().any(|i| i.code == "duplicate_ip"));
        cfg.entries.clear();
        assert!(cfg.validate().errors().any(|i| i.path == "entries"));
        cfg.entries = vec![entry("aa:bb:cc:dd:ee:ff", "host1", "192.168.100.140")];
        cfg.all_interfaces = true;
        assert!(cfg.validate().errors().any(|i| i.path == "interfaces"));
    }
}
