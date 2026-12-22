//! Optional ClamAV, c-icap and SquidClamAV antivirus stack configuration.
//!
//! The antivirus integration is disabled by default because the signature
//! database and daemons need substantial RAM. Enabling it renders a clamd
//! configuration, a c-icap configuration and the SquidClamAV service file.

use crate::util::{valid_abs_path, valid_description, valid_usable_ip};
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

fn default_true() -> bool {
    true
}

fn default_max_file_size_mb() -> u32 {
    20
}

fn default_max_archive_depth() -> u8 {
    2
}

fn default_scan_timeout_secs() -> u32 {
    10
}

fn default_signature_update_interval_secs() -> u32 {
    3600
}

fn default_clamd_socket() -> String {
    "/var/run/clamd/clamd.sock".to_string()
}

fn default_icap_host() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

fn default_icap_port() -> u16 {
    1344
}

fn default_icap_service() -> String {
    "squidclamav".to_string()
}

fn default_min_memory_mb() -> u32 {
    1536
}

fn valid_icap_service(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

/// Antivirus scanning settings for the Squid ICAP path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AntivirusConfig {
    pub enabled: bool,
    pub scan_executables: bool,
    pub scan_documents: bool,
    pub scan_archives: bool,
    pub block_encrypted_archives: bool,
    pub max_file_size_mb: u32,
    pub max_archive_depth: u8,
    pub scan_timeout_secs: u32,
    /// Pass traffic when the scanner or ICAP service fails closed/open.
    pub fail_open: bool,
    pub signature_update_interval_secs: u32,
    pub clamd_socket: String,
    pub icap_host: IpAddr,
    pub icap_port: u16,
    pub icap_service: String,
    pub min_memory_mb: u32,
    pub description: String,
}

impl Default for AntivirusConfig {
    fn default() -> Self {
        AntivirusConfig {
            enabled: false,
            scan_executables: default_true(),
            scan_documents: default_true(),
            scan_archives: default_true(),
            block_encrypted_archives: false,
            max_file_size_mb: default_max_file_size_mb(),
            max_archive_depth: default_max_archive_depth(),
            scan_timeout_secs: default_scan_timeout_secs(),
            fail_open: false,
            signature_update_interval_secs: default_signature_update_interval_secs(),
            clamd_socket: default_clamd_socket(),
            icap_host: default_icap_host(),
            icap_port: default_icap_port(),
            icap_service: default_icap_service(),
            min_memory_mb: default_min_memory_mb(),
            description: String::new(),
        }
    }
}

impl AntivirusConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();
        if self.min_memory_mb < 512 {
            report.error(
                "min_memory_mb",
                "memory_too_low",
                "antivirus requires at least 512 MB of memory (1536 MB recommended)",
            );
        } else if self.min_memory_mb < 1536 {
            report.warning(
                "min_memory_mb",
                "memory_below_recommended",
                "antivirus memory check is below the recommended 1536 MB",
            );
        }
        if !(1..=1024).contains(&self.max_file_size_mb) {
            report.error(
                "max_file_size_mb",
                "out_of_range",
                "maximum scan file size must be 1..=1024 MB",
            );
        }
        if self.max_archive_depth > 16 {
            report.error(
                "max_archive_depth",
                "out_of_range",
                "maximum archive recursion depth must be at most 16",
            );
        }
        if !(1..=300).contains(&self.scan_timeout_secs) {
            report.error(
                "scan_timeout_secs",
                "out_of_range",
                "scan timeout must be 1..=300 seconds",
            );
        }
        if self.signature_update_interval_secs < 60 {
            report.error(
                "signature_update_interval_secs",
                "out_of_range",
                "signature update interval must be at least 60 seconds",
            );
        }
        if !valid_abs_path(&self.clamd_socket) {
            report.error(
                "clamd_socket",
                "invalid_path",
                "clamd socket path must be a safe absolute path",
            );
        }
        if !valid_usable_ip(self.icap_host) {
            report.error(
                "icap_host",
                "invalid_ip",
                "ICAP listen address must be a usable unicast address",
            );
        }
        if self.icap_port == 0 {
            report.error("icap_port", "invalid_port", "ICAP port must be 1..=65535");
        }
        if !valid_icap_service(&self.icap_service) {
            report.error(
                "icap_service",
                "invalid_service_name",
                "ICAP service name must be 1..=64 ASCII letters, digits, '.', '_' or '-'",
            );
        }
        if !valid_description(&self.description) {
            report.error(
                "description",
                "invalid_description",
                "description must be at most 128 characters without control characters",
            );
        }
        crate::util::log_validation("antivirus", &report);
        report
    }
}

/// Render the ClamAV `clamd.conf` file.
pub fn render_clamd_conf(config: &AntivirusConfig) -> String {
    let max_size = config.max_file_size_mb;
    let max_scan_size = max_size.saturating_mul(4);
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    let _ = writeln!(out, "LocalSocket {}", config.clamd_socket);
    let _ = writeln!(out, "MaxFileSize {max_size}M");
    let _ = writeln!(out, "MaxScanSize {max_scan_size}M");
    let _ = writeln!(out, "StreamMaxLength {max_size}M");
    let _ = writeln!(out, "MaxRecursion {}", config.max_archive_depth);
    out.push_str("MaxFiles 10000\n");
    let _ = writeln!(out, "ScanArchive {}", yes_no(config.scan_archives));
    let _ = writeln!(out, "ScanPE {}", yes_no(config.scan_executables));
    let _ = writeln!(out, "ScanELF {}", yes_no(config.scan_executables));
    let _ = writeln!(out, "ScanOLE2 {}", yes_no(config.scan_documents));
    let _ = writeln!(out, "ScanPDF {}", yes_no(config.scan_documents));
    let _ = writeln!(out, "ScanHTML {}", yes_no(config.scan_documents));
    let _ = writeln!(
        out,
        "AlertEncryptedArchive {}",
        yes_no(config.block_encrypted_archives)
    );
    out.push_str("SelfCheck 3600\n");
    tracing::debug!(
        artifact = "antivirus/clamd.conf",
        max_file_size_mb = config.max_file_size_mb,
        max_archive_depth = config.max_archive_depth,
        bytes = out.len(),
        "rendered antivirus clamd configuration"
    );
    out
}

/// Render the c-icap server configuration used by Squid request adaptation.
pub fn render_c_icap_conf(config: &AntivirusConfig) -> String {
    let host = match config.icap_host {
        IpAddr::V4(addr) => addr.to_string(),
        IpAddr::V6(addr) => format!("[{addr}]"),
    };
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    out.push_str("PidFile /var/run/c-icap/c-icap.pid\n");
    out.push_str("CommandsSocket /var/run/c-icap/c-icap.ctl\n");
    let _ = writeln!(out, "Timeout {}", config.scan_timeout_secs);
    out.push_str("StartServers 1\n");
    out.push_str("MaxServers 4\n");
    out.push_str("MinSpareServers 1\n");
    out.push_str("MaxSpareServers 2\n");
    out.push_str("MaxRequestsPerChild 0\n");
    let _ = writeln!(out, "Listen {host}:{}", config.icap_port);
    out.push_str("TmpDir /var/tmp\n");
    out.push_str("ServicesDir /usr/local/libexec/c-icap\n");
    out.push_str("ModulesDir /usr/local/lib/c_icap\n");
    out.push_str("Include /etc/opnrs/antivirus/squidclamav.conf\n");
    tracing::debug!(
        artifact = "antivirus/c-icap.conf",
        icap_port = config.icap_port,
        scan_timeout_secs = config.scan_timeout_secs,
        bytes = out.len(),
        "rendered antivirus c-icap configuration"
    );
    out
}

/// Render the SquidClamAV configuration loaded by c-icap.
pub fn render_squidclamav_conf(config: &AntivirusConfig) -> String {
    let max_bytes = (config.max_file_size_mb as u64).saturating_mul(1024 * 1024);
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    let _ = writeln!(out, "clamd_local {}", config.clamd_socket);
    let _ = writeln!(out, "clamd_timeout {}", config.scan_timeout_secs);
    let _ = writeln!(out, "maxsize {max_bytes}");
    out.push_str("log /var/log/squidclamav.log\n");
    let _ = writeln!(out, "abort {}", yes_no(!config.fail_open));
    tracing::debug!(
        artifact = "antivirus/squidclamav.conf",
        max_file_size_mb = config.max_file_size_mb,
        fail_open = config.fail_open,
        bytes = out.len(),
        "rendered antivirus SquidClamAV configuration"
    );
    out
}
