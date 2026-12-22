//! Validated, shell-free diagnostics commands (ping, traceroute, DNS lookup).

use crate::error::ApiError;
use opnrs_core::exec::CommandSpec;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagResult {
    pub command: String,
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Validate a hostname/IP target. Rejects anything that could be interpreted
/// as an option (leading `-`), whitespace, control characters or shell syntax.
pub fn validate_target(input: &str) -> Result<String, ApiError> {
    if input.chars().any(|c| c.is_control()) {
        return Err(ApiError::bad_request(
            "target must not contain control characters",
        ));
    }
    let target = input.trim();
    if target.is_empty() {
        return Err(ApiError::bad_request("target must not be empty"));
    }
    if target.len() > 253 {
        return Err(ApiError::bad_request("target is too long"));
    }
    if target.starts_with('-') {
        return Err(ApiError::bad_request("target must not start with '-'"));
    }
    if let Ok(ip) = target.parse::<std::net::IpAddr>() {
        return Ok(ip.to_string());
    }
    if !valid_hostname(target) {
        return Err(ApiError::bad_request(
            "target must be an IP address or a valid DNS hostname",
        ));
    }
    Ok(target.to_ascii_lowercase())
}

fn valid_hostname(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 || name.ends_with('.') {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// Build a `ping -c <count> <target>` command.
pub fn ping_spec(target: &str, count: u8) -> Result<CommandSpec, ApiError> {
    let host = validate_target(target)?;
    if !(1..=10).contains(&count) {
        return Err(ApiError::bad_request("count must be between 1 and 10"));
    }
    Ok(CommandSpec::new("ping").args(["-c", &count.to_string(), &host]))
}

/// Build a `traceroute -n -m 16 -w 2 <target>` command.
pub fn traceroute_spec(target: &str) -> Result<CommandSpec, ApiError> {
    let host = validate_target(target)?;
    Ok(CommandSpec::new("traceroute").args(["-n", "-m", "16", "-w", "2", &host]))
}

pub const DNS_RECORD_TYPES: &[&str] = &[
    "A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "PTR", "SRV", "CAA",
];

/// Build a `dig +short +time=3 +tries=1 <name> <TYPE>` command.
pub fn dns_lookup_spec(name: &str, rr_type: &str) -> Result<CommandSpec, ApiError> {
    let host = validate_target(name)?;
    let rr = rr_type.trim().to_ascii_uppercase();
    if !DNS_RECORD_TYPES.contains(&rr.as_str()) {
        return Err(ApiError::bad_request(format!(
            "record type must be one of: {}",
            DNS_RECORD_TYPES.join(", ")
        )));
    }
    Ok(CommandSpec::new("dig").args(["+short", "+time=3", "+tries=1", &host, &rr]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_accepts_ips_and_hostnames() {
        assert_eq!(validate_target(" 192.0.2.1 ").unwrap(), "192.0.2.1");
        assert_eq!(validate_target("2001:db8::1").unwrap(), "2001:db8::1");
        assert_eq!(validate_target("Example.COM").unwrap(), "example.com");
        assert_eq!(
            validate_target("fw-01.home.arpa").unwrap(),
            "fw-01.home.arpa"
        );
    }

    #[test]
    fn target_rejects_injection_attempts() {
        for bad in [
            "",
            "   ",
            "-c 100",
            "-f/etc/passwd",
            "example.com; id",
            "example.com && cat /etc/passwd",
            "$(id)",
            "`id`",
            "a b",
            "a\nb",
            "exam_ple.com",
            "-.-",
            "a..b",
            &"a".repeat(254),
        ] {
            assert!(validate_target(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn ping_command_bounds() {
        let spec = ping_spec("192.168.1.1", 3).unwrap();
        assert_eq!(spec.program, "ping");
        assert_eq!(spec.args, vec!["-c", "3", "192.168.1.1"]);
        assert!(ping_spec("192.168.1.1", 0).is_err());
        assert!(ping_spec("192.168.1.1", 11).is_err());
        assert!(ping_spec("-c", 1).is_err());
    }

    #[test]
    fn traceroute_command() {
        let spec = traceroute_spec("example.com").unwrap();
        assert_eq!(spec.program, "traceroute");
        assert_eq!(spec.args, vec!["-n", "-m", "16", "-w", "2", "example.com"]);
    }

    #[test]
    fn dns_command_and_type_whitelist() {
        let spec = dns_lookup_spec("example.com", "aaaa").unwrap();
        assert_eq!(spec.program, "dig");
        assert_eq!(
            spec.args,
            vec!["+short", "+time=3", "+tries=1", "example.com", "AAAA"]
        );
        assert!(dns_lookup_spec("example.com", "ANY").is_err());
        assert!(dns_lookup_spec("example.com", "AXFR").is_err());
        assert!(dns_lookup_spec("-x", "A").is_err());
    }
}
