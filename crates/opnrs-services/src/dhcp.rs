//! DHCPv4 server (`dhcpd(8)`) configuration model, validation and rendering.
//!
//! OpenBSD 8.0 `dhcpd(8)` accepts the standard boot and search options
//! rendered here (`option domain-search`, `next-server`, `filename` and
//! `option tftp-server-name`), verified with `dhcpd -n -c`. It rejects
//! arbitrary custom option definitions such as `option name code N = ...`,
//! so a `custom_options` model field is intentionally not provided.

use crate::util::{
    escape_quoted, ipv4_mask, subnet_bounds, valid_description, valid_dns_label, valid_dns_name,
    valid_ifname, valid_unicast_ipv4,
};
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::Ipv4Addr;

fn default_lease() -> u32 {
    43200
}

fn default_max_lease() -> u32 {
    86400
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DhcpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub authoritative: bool,
    #[serde(default = "default_lease")]
    pub default_lease_time: u32,
    #[serde(default = "default_max_lease")]
    pub max_lease_time: u32,
    #[serde(default)]
    pub interfaces: Vec<DhcpInterface>,
}

impl Default for DhcpConfig {
    fn default() -> Self {
        DhcpConfig {
            enabled: false,
            authoritative: false,
            default_lease_time: default_lease(),
            max_lease_time: default_max_lease(),
            interfaces: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DhcpInterface {
    pub interface: String,
    pub subnet: Ipv4Addr,
    pub subnet_bits: u8,
    pub range_start: Ipv4Addr,
    pub range_end: Ipv4Addr,
    #[serde(default)]
    pub routers: Vec<Ipv4Addr>,
    #[serde(default)]
    pub dns_servers: Vec<Ipv4Addr>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub ntp_servers: Vec<Ipv4Addr>,
    #[serde(default)]
    pub domain_search: Vec<String>,
    #[serde(default)]
    pub next_server: Option<Ipv4Addr>,
    #[serde(default)]
    pub boot_file: Option<String>,
    #[serde(default)]
    pub tftp_server: Option<String>,
    #[serde(default)]
    pub reservations: Vec<DhcpReservation>,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DhcpReservation {
    pub mac: String,
    pub ip: Ipv4Addr,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub description: String,
}

/// Normalize a MAC address to lowercase colon-separated octets.
///
/// Accepts colon- or hyphen-separated input with exactly six two-digit hex
/// octets. Returns `None` for malformed input. Does not reject multicast or
/// all-zero addresses (validation does that separately). Rejected input is
/// logged at `debug` without echoing the address.
pub fn normalize_mac(input: &str) -> Option<String> {
    let separator = if input.contains(':') {
        ':'
    } else if input.contains('-') {
        '-'
    } else {
        tracing::debug!("rejecting MAC address without a colon or hyphen separator");
        return None;
    };
    let parts: Vec<&str> = input.split(separator).collect();
    if parts.len() != 6 {
        tracing::debug!("rejecting MAC address with the wrong number of octets");
        return None;
    }
    let mut octets = [0u8; 6];
    for (slot, part) in octets.iter_mut().zip(parts.iter()) {
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            tracing::debug!("rejecting MAC address with a malformed octet");
            return None;
        }
        let value = u8::from_str_radix(part, 16).ok()?;
        *slot = value;
    }
    let mut out = String::with_capacity(17);
    for (i, octet) in octets.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        let _ = write!(out, "{octet:02x}");
    }
    Some(out)
}

impl DhcpConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if self.default_lease_time == 0 {
            report.error(
                "default_lease_time",
                "invalid_lease_time",
                "default lease time must be greater than 0",
            );
        }
        if self.max_lease_time == 0 {
            report.error(
                "max_lease_time",
                "invalid_lease_time",
                "max lease time must be greater than 0",
            );
        }
        if self.default_lease_time > 0
            && self.max_lease_time > 0
            && self.default_lease_time > self.max_lease_time
        {
            report.error(
                "default_lease_time",
                "lease_time_order",
                "default lease time must not exceed max lease time",
            );
        }

        if self.enabled && self.interfaces.is_empty() {
            report.error(
                "interfaces",
                "interfaces_required",
                "at least one interface is required when DHCP is enabled",
            );
        }

        let mut seen_ifnames: HashSet<&str> = HashSet::new();
        let mut seen_macs: HashSet<String> = HashSet::new();
        let mut seen_ips: HashSet<Ipv4Addr> = HashSet::new();
        // (network, bits, range_start, range_end, interface_index)
        let mut seen_ranges: Vec<(u32, u8, Ipv4Addr, Ipv4Addr, usize)> = Vec::new();

        for (i, iface) in self.interfaces.iter().enumerate() {
            let base = format!("interfaces[{i}]");

            if !valid_ifname(&iface.interface) {
                report.error(
                    format!("{base}.interface"),
                    "invalid_ifname",
                    format!("invalid OpenBSD interface name: {:?}", iface.interface),
                );
            }
            if !seen_ifnames.insert(iface.interface.as_str()) {
                report.error(
                    format!("{base}.interface"),
                    "duplicate_interface",
                    format!("duplicate interface entry: {:?}", iface.interface),
                );
            }

            let bits_ok = (8..=30).contains(&iface.subnet_bits);
            if !bits_ok {
                report.error(
                    format!("{base}.subnet_bits"),
                    "invalid_subnet_bits",
                    format!(
                        "subnet_bits must be between 8 and 30, got {}",
                        iface.subnet_bits
                    ),
                );
            }

            let bounds = if bits_ok {
                let mask = u32::from(ipv4_mask(iface.subnet_bits));
                let raw = u32::from(iface.subnet);
                if raw & !mask != 0 {
                    report.error(
                        format!("{base}.subnet"),
                        "subnet_not_network",
                        format!(
                            "{} is not the network address for /{}",
                            iface.subnet, iface.subnet_bits
                        ),
                    );
                }
                Some(subnet_bounds(iface.subnet, iface.subnet_bits))
            } else {
                None
            };

            if iface.range_start > iface.range_end {
                report.error(
                    format!("{base}.range_start"),
                    "invalid_range",
                    format!(
                        "range start {} is after range end {}",
                        iface.range_start, iface.range_end
                    ),
                );
            }

            if let Some((network, broadcast)) = bounds {
                for (field, addr) in [
                    ("range_start", iface.range_start),
                    ("range_end", iface.range_end),
                ] {
                    if addr < network || addr > broadcast {
                        report.error(
                            format!("{base}.{field}"),
                            "range_outside_subnet",
                            format!("{addr} is outside subnet {network}/{broadcast}"),
                        );
                    } else if addr == network || addr == broadcast {
                        report.error(
                            format!("{base}.{field}"),
                            "range_reserved_address",
                            format!("{addr} is the network or broadcast address"),
                        );
                    }
                }

                if iface.range_start <= iface.range_end {
                    for (prev_net, prev_bits, prev_start, prev_end, _) in &seen_ranges {
                        if *prev_net == u32::from(network)
                            && *prev_bits == iface.subnet_bits
                            && *prev_start <= iface.range_end
                            && iface.range_start <= *prev_end
                        {
                            report.error(
                                format!("{base}.range_start"),
                                "overlapping_range",
                                format!(
                                    "range {} - {} overlaps {} - {} on the same subnet",
                                    iface.range_start, iface.range_end, prev_start, prev_end
                                ),
                            );
                            break;
                        }
                    }
                    seen_ranges.push((
                        u32::from(network),
                        iface.subnet_bits,
                        iface.range_start,
                        iface.range_end,
                        i,
                    ));
                }
            }

            for (field, list) in [
                ("routers", &iface.routers),
                ("dns_servers", &iface.dns_servers),
                ("ntp_servers", &iface.ntp_servers),
            ] {
                for (j, addr) in list.iter().enumerate() {
                    if !valid_unicast_ipv4(*addr) {
                        report.error(
                            format!("{base}.{field}[{j}]"),
                            "invalid_ipv4",
                            format!("{addr} is not a usable unicast IPv4 address"),
                        );
                    }
                }
            }

            if let Some(domain) = &iface.domain {
                if !valid_dns_name(domain) {
                    report.error(
                        format!("{base}.domain"),
                        "invalid_domain",
                        format!("invalid DNS domain name: {domain:?}"),
                    );
                }
            }

            for (j, domain) in iface.domain_search.iter().enumerate() {
                if !valid_dns_name(domain) {
                    report.error(
                        format!("{base}.domain_search[{j}]"),
                        "invalid_domain",
                        format!("invalid domain search name: {domain:?}"),
                    );
                }
            }
            if let Some(next_server) = iface.next_server {
                if !valid_unicast_ipv4(next_server) {
                    report.error(
                        format!("{base}.next_server"),
                        "invalid_ipv4",
                        format!("{next_server} is not a usable unicast IPv4 address"),
                    );
                }
            }
            if let Some(boot_file) = &iface.boot_file {
                if boot_file.is_empty()
                    || boot_file.len() > 255
                    || boot_file.chars().any(|c| c.is_control())
                {
                    report.error(
                        format!("{base}.boot_file"),
                        "invalid_boot_file",
                        "boot file must be 1..=255 characters without control characters",
                    );
                }
            }
            if let Some(tftp_server) = &iface.tftp_server {
                let valid_host = match tftp_server.parse::<Ipv4Addr>() {
                    Ok(ip) => valid_unicast_ipv4(ip),
                    Err(_) => {
                        valid_dns_name(tftp_server)
                            && !tftp_server.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                    }
                };
                if !valid_host {
                    report.error(
                        format!("{base}.tftp_server"),
                        "invalid_host",
                        format!(
                            "TFTP server must be a usable unicast IPv4 address or DNS hostname: {tftp_server:?}"
                        ),
                    );
                }
            }

            if !valid_description(&iface.description) {
                report.error(
                    format!("{base}.description"),
                    "invalid_description",
                    "description must be at most 128 characters without control characters",
                );
            }

            for (j, res) in iface.reservations.iter().enumerate() {
                let rbase = format!("{base}.reservations[{j}]");

                match normalize_mac(&res.mac) {
                    None => report.error(
                        format!("{rbase}.mac"),
                        "invalid_mac",
                        format!("invalid MAC address: {:?}", res.mac),
                    ),
                    Some(normalized) => {
                        let first_octet = u8::from_str_radix(&normalized[..2], 16).unwrap_or(0);
                        if first_octet == 0 && normalized == "00:00:00:00:00:00" {
                            report.error(
                                format!("{rbase}.mac"),
                                "invalid_mac",
                                "MAC address must not be all zero",
                            );
                        } else if first_octet & 1 != 0 {
                            report.error(
                                format!("{rbase}.mac"),
                                "multicast_mac",
                                format!("{normalized} is a multicast MAC address"),
                            );
                        }
                        if !seen_macs.insert(normalized.clone()) {
                            report.error(
                                format!("{rbase}.mac"),
                                "duplicate_mac",
                                format!("duplicate reservation MAC address: {normalized}"),
                            );
                        }
                    }
                }

                if !seen_ips.insert(res.ip) {
                    report.error(
                        format!("{rbase}.ip"),
                        "duplicate_ip",
                        format!("duplicate reservation IP address: {}", res.ip),
                    );
                }

                if let Some((network, broadcast)) = bounds {
                    if res.ip < network || res.ip > broadcast {
                        report.error(
                            format!("{rbase}.ip"),
                            "ip_outside_subnet",
                            format!("{} is outside subnet {network}/{broadcast}", res.ip),
                        );
                    } else if res.ip == network || res.ip == broadcast {
                        report.error(
                            format!("{rbase}.ip"),
                            "ip_reserved_address",
                            format!("{} is the network or broadcast address", res.ip),
                        );
                    }
                }

                if iface.range_start <= iface.range_end
                    && res.ip >= iface.range_start
                    && res.ip <= iface.range_end
                {
                    report.error(
                        format!("{rbase}.ip"),
                        "reservation_in_range",
                        format!(
                            "{} lies inside the dynamic range {} - {}",
                            res.ip, iface.range_start, iface.range_end
                        ),
                    );
                }

                if let Some(hostname) = &res.hostname {
                    if !valid_dns_label(hostname) {
                        report.error(
                            format!("{rbase}.hostname"),
                            "invalid_hostname",
                            format!("invalid hostname label: {hostname:?}"),
                        );
                    }
                }

                if !valid_description(&res.description) {
                    report.error(
                        format!("{rbase}.description"),
                        "invalid_description",
                        "description must be at most 128 characters without control characters",
                    );
                }
            }
        }

        crate::util::log_validation("dhcp", &report);
        report
    }

    pub fn render(&self) -> String {
        render_dhcpd_conf(self)
    }

    /// Alias for [`DhcpConfig::render`] mirroring the free function name.
    pub fn render_dhcpd_conf(&self) -> String {
        render_dhcpd_conf(self)
    }
}

fn join_ipv4(list: &[Ipv4Addr]) -> String {
    list.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Render an OpenBSD `dhcpd.conf(5)` file. Rendering does not require the
/// configuration to be valid or enabled. Logs interface and reservation
/// counts plus the output size at `debug`.
pub fn render_dhcpd_conf(config: &DhcpConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    if config.authoritative {
        out.push_str("authoritative;\n");
    }
    let _ = writeln!(out, "default-lease-time {};", config.default_lease_time);
    let _ = writeln!(out, "max-lease-time {};", config.max_lease_time);

    for iface in &config.interfaces {
        out.push('\n');
        let _ = writeln!(
            out,
            "subnet {} netmask {} {{",
            iface.subnet,
            ipv4_mask(iface.subnet_bits)
        );
        let _ = writeln!(out, "  range {} {};", iface.range_start, iface.range_end);
        if !iface.routers.is_empty() {
            let _ = writeln!(out, "  option routers {};", join_ipv4(&iface.routers));
        }
        if !iface.dns_servers.is_empty() {
            let _ = writeln!(
                out,
                "  option domain-name-servers {};",
                join_ipv4(&iface.dns_servers)
            );
        }
        if let Some(domain) = &iface.domain {
            let _ = writeln!(out, "  option domain-name \"{}\";", escape_quoted(domain));
        }
        if !iface.ntp_servers.is_empty() {
            let _ = writeln!(
                out,
                "  option ntp-servers {};",
                join_ipv4(&iface.ntp_servers)
            );
        }
        if !iface.domain_search.is_empty() {
            let search = iface
                .domain_search
                .iter()
                .map(|domain| format!("\"{}\"", escape_quoted(domain)))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(out, "  option domain-search {search};");
        }
        if let Some(next_server) = iface.next_server {
            let _ = writeln!(out, "  next-server {next_server};");
        }
        if let Some(boot_file) = &iface.boot_file {
            let _ = writeln!(out, "  filename \"{}\";", escape_quoted(boot_file));
        }
        if let Some(tftp_server) = &iface.tftp_server {
            let _ = writeln!(
                out,
                "  option tftp-server-name \"{}\";",
                escape_quoted(tftp_server)
            );
        }
        for res in &iface.reservations {
            let mac = normalize_mac(&res.mac).unwrap_or_else(|| res.mac.to_ascii_lowercase());
            let explicit_hostname = res
                .hostname
                .as_deref()
                .filter(|hostname| !hostname.is_empty());
            let host_name = match explicit_hostname {
                Some(hostname) => hostname.to_string(),
                None => format!("res-{}", res.ip.to_string().replace('.', "-")),
            };
            let _ = writeln!(out, "  host {} {{", escape_quoted(&host_name));
            let _ = writeln!(out, "    hardware ethernet {mac};");
            let _ = writeln!(out, "    fixed-address {};", res.ip);
            if let Some(hostname) = explicit_hostname {
                let _ = writeln!(out, "    option host-name \"{}\";", escape_quoted(hostname));
            }
            out.push_str("  }\n");
        }
        out.push_str("}\n");
    }

    let reservations: usize = config
        .interfaces
        .iter()
        .map(|iface| iface.reservations.len())
        .sum();
    tracing::debug!(
        artifact = "dhcpd.conf",
        interfaces = config.interfaces.len(),
        reservations = reservations,
        bytes = out.len(),
        "rendered dhcpd configuration"
    );
    out
}

/// One active lease parsed from an ISC `dhcpd.leases(5)` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpLease {
    pub ip: Ipv4Addr,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub state: String,
    pub starts: Option<String>,
    pub ends: Option<String>,
}

fn lease_statement_value(value: &str) -> &str {
    value.trim().trim_end_matches(';').trim()
}

fn lease_unquote(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                } else {
                    out.push('\\');
                }
            } else {
                out.push(c);
            }
        }
        out
    } else {
        trimmed.to_string()
    }
}

struct LeaseBuilder {
    ip: Ipv4Addr,
    mac: Option<String>,
    hostname: Option<String>,
    state: Option<String>,
    starts: Option<String>,
    ends: Option<String>,
}

impl LeaseBuilder {
    fn finish(self) -> Option<DhcpLease> {
        let state = self.state?;
        if !state.eq_ignore_ascii_case("active") {
            return None;
        }
        Some(DhcpLease {
            ip: self.ip,
            mac: self.mac,
            hostname: self.hostname,
            state,
            starts: self.starts,
            ends: self.ends,
        })
    }
}

/// Parse an ISC `dhcpd.leases(5)` file and return only leases whose
/// `binding state` is `active`. Abandoned, free, backup and incomplete
/// leases are ignored. `starts`/`ends` retain the timestamp tokens following
/// the keyword. The parser never panics on malformed input.
pub fn parse_dhcpd_leases(text: &str) -> Vec<DhcpLease> {
    let mut leases = Vec::new();
    let mut current: Option<LeaseBuilder> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if current.is_none() {
            if let Some(rest) = line.strip_prefix("lease ") {
                if let Some(token) = rest.split_whitespace().next() {
                    if let Ok(ip) = token.parse::<Ipv4Addr>() {
                        current = Some(LeaseBuilder {
                            ip,
                            mac: None,
                            hostname: None,
                            state: None,
                            starts: None,
                            ends: None,
                        });
                    }
                }
            }
            continue;
        }
        if line.starts_with('}') {
            if let Some(builder) = current.take() {
                if let Some(lease) = builder.finish() {
                    leases.push(lease);
                }
            }
            continue;
        }
        let Some(builder) = current.as_mut() else {
            continue;
        };
        if let Some(rest) = line.strip_prefix("binding state ") {
            builder.state = Some(lease_statement_value(rest).to_string());
        } else if let Some(rest) = line.strip_prefix("starts ") {
            let value = lease_statement_value(rest);
            if !value.is_empty() {
                builder.starts = Some(value.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("ends ") {
            let value = lease_statement_value(rest);
            if !value.is_empty() {
                builder.ends = Some(value.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("hardware ethernet ") {
            let value = lease_statement_value(rest);
            if !value.is_empty() {
                builder.mac = Some(value.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("client-hostname ") {
            let value = lease_unquote(lease_statement_value(rest));
            if !value.is_empty() {
                builder.hostname = Some(value);
            }
        } else if matches!(line, "abandoned;" | "free;" | "released;") {
            builder.state = Some(lease_statement_value(line).to_string());
        }
    }
    if let Some(builder) = current.take() {
        if let Some(lease) = builder.finish() {
            leases.push(lease);
        }
    }
    leases
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_normalization_unit() {
        assert_eq!(
            normalize_mac("AA:BB:CC:DD:EE:FF").as_deref(),
            Some("aa:bb:cc:dd:ee:ff")
        );
        assert_eq!(
            normalize_mac("0a-1b-2c-3d-4e-5f").as_deref(),
            Some("0a:1b:2c:3d:4e:5f")
        );
        assert_eq!(normalize_mac("aa:bb-cc:dd:ee:ff"), None);
        assert_eq!(normalize_mac("a:b:c:d:e:f"), None);
        assert_eq!(normalize_mac(""), None);
    }
}
