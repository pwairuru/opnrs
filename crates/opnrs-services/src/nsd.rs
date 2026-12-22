//! Authoritative DNS daemon (`nsd(8)`) configuration model and renderers.

use crate::util::{escape_quoted, valid_dns_name, valid_usable_ip};
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const NSD_ZONESDIR: &str = "/var/nsd/opnrs/zones";
const NSD_PIDFILE: &str = "/var/run/nsd.pid";
const MAX_TTL: u32 = 2_147_483_647;
const MAX_TXT_LEN: usize = 255;

fn default_ttl() -> u32 {
    3600
}

fn default_nsd_port() -> u16 {
    53
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NsdRecordType {
    A,
    Aaaa,
    Cname,
    Mx,
    Ns,
    Txt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NsdRecord {
    pub name: String,
    pub record_type: NsdRecordType,
    pub value: String,
    #[serde(default)]
    pub ttl: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NsdZone {
    pub name: String,
    #[serde(default = "default_ttl")]
    pub default_ttl: u32,
    #[serde(default)]
    pub records: Vec<NsdRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NsdConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub listen: Vec<IpAddr>,
    #[serde(default = "default_nsd_port")]
    pub port: u16,
    #[serde(default)]
    pub zones: Vec<NsdZone>,
}

impl Default for NsdConfig {
    fn default() -> Self {
        NsdConfig {
            enabled: false,
            listen: Vec::new(),
            port: default_nsd_port(),
            zones: Vec::new(),
        }
    }
}

fn valid_record_name(name: &str) -> bool {
    name == "@" || name == "*" || valid_dns_name(name)
}

fn record_name_fits_zone(zone: &str, name: &str) -> bool {
    if name == "@" {
        return true;
    }
    if name == "*" {
        return zone.len() + 2 <= 253;
    }
    name.len() + 1 + zone.len() <= 253
}

/// DNS name value (NS/CNAME/MX target), with an optional trailing dot.
fn strip_dns_trailing_dot(value: &str) -> Option<&str> {
    let trimmed = value.strip_suffix('.').unwrap_or(value);
    if trimmed.is_empty() || !valid_dns_name(trimmed) {
        return None;
    }
    Some(trimmed)
}

fn parse_mx(value: &str) -> Option<(u16, &str)> {
    if value.chars().any(|c| c.is_control()) {
        return None;
    }
    let mut parts = value.split_whitespace();
    let priority = parts.next()?.parse::<u16>().ok()?;
    let host = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let host = strip_dns_trailing_dot(host)?;
    Some((priority, host))
}

fn valid_txt(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TXT_LEN
        && value
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\')
}

fn valid_record_value(record_type: NsdRecordType, value: &str) -> bool {
    match record_type {
        NsdRecordType::A => value.parse::<Ipv4Addr>().is_ok(),
        NsdRecordType::Aaaa => value.parse::<Ipv6Addr>().is_ok(),
        NsdRecordType::Cname | NsdRecordType::Ns => strip_dns_trailing_dot(value).is_some(),
        NsdRecordType::Mx => parse_mx(value).is_some(),
        NsdRecordType::Txt => valid_txt(value),
    }
}

impl NsdConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        let mut seen_listen: HashSet<IpAddr> = HashSet::new();
        for (i, addr) in self.listen.iter().enumerate() {
            if !valid_usable_ip(*addr) {
                report.error(
                    format!("listen[{i}]"),
                    "invalid_ip",
                    format!("{addr} is not a usable unicast listen address"),
                );
            }
            if !seen_listen.insert(*addr) {
                report.error(
                    format!("listen[{i}]"),
                    "duplicate_listen",
                    format!("duplicate listen address: {addr}"),
                );
            }
        }

        if self.port == 0 {
            report.error("port", "invalid_port", "NSD port must not be 0");
        }

        if self.enabled && self.zones.is_empty() {
            report.error(
                "zones",
                "zones_required",
                "at least one DNS zone is required when NSD is enabled",
            );
        }

        let mut seen_zones: HashSet<String> = HashSet::new();
        for (i, zone) in self.zones.iter().enumerate() {
            let base = format!("zones[{i}]");

            let zone_name_ok = valid_dns_name(&zone.name);
            if !zone_name_ok {
                report.error(
                    format!("{base}.name"),
                    "invalid_zone_name",
                    format!("invalid DNS zone name: {:?}", zone.name),
                );
            } else if !seen_zones.insert(zone.name.to_ascii_lowercase()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_zone",
                    format!("duplicate DNS zone: {:?}", zone.name),
                );
            }

            if zone.default_ttl > MAX_TTL {
                report.error(
                    format!("{base}.default_ttl"),
                    "invalid_ttl",
                    format!(
                        "default_ttl must be at most {MAX_TTL}, got {}",
                        zone.default_ttl
                    ),
                );
            }

            for (j, record) in zone.records.iter().enumerate() {
                let rbase = format!("{base}.records[{j}]");

                let name_ok = valid_record_name(&record.name);
                if !name_ok {
                    report.error(
                        format!("{rbase}.name"),
                        "invalid_record_name",
                        format!("invalid record name: {:?}", record.name),
                    );
                } else if zone_name_ok && !record_name_fits_zone(&zone.name, &record.name) {
                    report.error(
                        format!("{rbase}.name"),
                        "invalid_record_name",
                        format!(
                            "record name {:?} exceeds the maximum DNS name length in zone {:?}",
                            record.name, zone.name
                        ),
                    );
                }

                if let Some(ttl) = record.ttl {
                    if ttl > MAX_TTL {
                        report.error(
                            format!("{rbase}.ttl"),
                            "invalid_ttl",
                            format!("record TTL must be at most {MAX_TTL}, got {ttl}"),
                        );
                    }
                }

                if !valid_record_value(record.record_type, &record.value) {
                    report.error(
                        format!("{rbase}.value"),
                        "invalid_value",
                        format!(
                            "invalid {:?} record value: {:?}",
                            record.record_type, record.value
                        ),
                    );
                }
            }
        }

        crate::util::log_validation("nsd", &report);
        report
    }

    pub fn render(&self) -> String {
        render_nsd_conf(self)
    }

    /// Alias for [`NsdConfig::render`] mirroring the free function name.
    pub fn render_nsd_conf(&self) -> String {
        render_nsd_conf(self)
    }
}

/// Render an OpenBSD `nsd.conf(5)` file. Logs listen address and zone counts
/// plus output size at `debug`.
pub fn render_nsd_conf(config: &NsdConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    out.push_str("server:\n");
    out.push_str("    hide-version: yes\n");
    out.push_str("    username: \"_nsd\"\n");
    out.push_str("    chroot: \"\"\n");
    for addr in &config.listen {
        let _ = writeln!(out, "    ip-address: {addr}");
    }
    let _ = writeln!(out, "    port: {}", config.port);
    let _ = writeln!(out, "    zonesdir: \"{NSD_ZONESDIR}\"");
    let _ = writeln!(out, "    pidfile: \"{NSD_PIDFILE}\"");

    out.push('\n');
    out.push_str("remote-control:\n");
    out.push_str("    control-enable: yes\n");
    out.push_str("    control-interface: /var/run/nsd.sock\n");

    for zone in &config.zones {
        out.push('\n');
        out.push_str("zone:\n");
        let _ = writeln!(out, "    name: \"{}\"", escape_quoted(&zone.name));
        let _ = writeln!(
            out,
            "    zonefile: \"{}\"",
            escape_quoted(&format!("{}.zone", zone.name))
        );
    }

    tracing::debug!(
        artifact = "nsd.conf",
        listen = config.listen.len(),
        zones = config.zones.len(),
        bytes = out.len(),
        "rendered nsd configuration"
    );
    out
}

fn canonical_record_value(record: &NsdRecord) -> String {
    match record.record_type {
        NsdRecordType::A => record
            .value
            .parse::<Ipv4Addr>()
            .map(|addr| addr.to_string())
            .unwrap_or_else(|_| record.value.clone()),
        NsdRecordType::Aaaa => record
            .value
            .parse::<Ipv6Addr>()
            .map(|addr| addr.to_string())
            .unwrap_or_else(|_| record.value.clone()),
        NsdRecordType::Cname | NsdRecordType::Ns => match strip_dns_trailing_dot(&record.value) {
            Some(host) => format!("{host}."),
            None => record.value.clone(),
        },
        NsdRecordType::Mx => match parse_mx(&record.value) {
            Some((priority, host)) => format!("{priority} {host}."),
            None => record.value.clone(),
        },
        NsdRecordType::Txt => format!("\"{}\"", escape_quoted(&record.value)),
    }
}

fn record_type_str(record_type: NsdRecordType) -> &'static str {
    match record_type {
        NsdRecordType::A => "A",
        NsdRecordType::Aaaa => "AAAA",
        NsdRecordType::Cname => "CNAME",
        NsdRecordType::Mx => "MX",
        NsdRecordType::Ns => "NS",
        NsdRecordType::Txt => "TXT",
    }
}

fn fnv1a_feed(hash: &mut u32, bytes: &[u8]) {
    for byte in bytes {
        *hash ^= u32::from(*byte);
        *hash = hash.wrapping_mul(0x0100_0193);
    }
}

fn record_type_tag(record_type: NsdRecordType) -> u8 {
    match record_type {
        NsdRecordType::A => 1,
        NsdRecordType::Aaaa => 2,
        NsdRecordType::Cname => 3,
        NsdRecordType::Mx => 4,
        NsdRecordType::Ns => 5,
        NsdRecordType::Txt => 6,
    }
}

/// Derive a deterministic SOA serial from the zone name, TTL and records.
/// Any change to the zone contents changes the serial so secondary servers
/// notice updates; repeated renders of unchanged content are stable.
fn zone_soa_serial(zone: &NsdZone) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    fnv1a_feed(&mut hash, zone.name.as_bytes());
    fnv1a_feed(&mut hash, &[0]);
    fnv1a_feed(&mut hash, &zone.default_ttl.to_be_bytes());
    for record in &zone.records {
        fnv1a_feed(&mut hash, record.name.as_bytes());
        fnv1a_feed(&mut hash, &[0, record_type_tag(record.record_type)]);
        fnv1a_feed(&mut hash, record.value.as_bytes());
        fnv1a_feed(&mut hash, &[0]);
        match record.ttl {
            Some(ttl) => {
                fnv1a_feed(&mut hash, &[1]);
                fnv1a_feed(&mut hash, &ttl.to_be_bytes());
            }
            None => fnv1a_feed(&mut hash, &[0]),
        }
    }
    if hash == 0 {
        1
    } else {
        hash
    }
}

/// Render the master zone file for an [`NsdZone`]. Logs record count and
/// output size at `debug`; record values are never logged.
pub fn render_nsd_zone(zone: &NsdZone) -> String {
    let mut out = String::new();
    let origin = format!("{}.", zone.name);
    let serial = zone_soa_serial(zone);

    let _ = writeln!(out, "$ORIGIN {origin}");
    let _ = writeln!(out, "$TTL {}", zone.default_ttl);
    let _ = writeln!(out, "@ IN SOA ns1.{origin} hostmaster.{origin} (");
    let _ = writeln!(out, "    {serial} 3600 900 1209600 3600 )");
    let _ = writeln!(out, "@ IN NS ns1.{origin}");

    for record in &zone.records {
        let rtype = record_type_str(record.record_type);
        let value = canonical_record_value(record);
        match record.ttl {
            Some(ttl) => {
                let _ = writeln!(out, "{} {} IN {} {}", record.name, ttl, rtype, value);
            }
            None => {
                let _ = writeln!(out, "{} IN {} {}", record.name, rtype, value);
            }
        }
    }

    tracing::debug!(
        artifact = "nsd zone file",
        records = zone.records.len(),
        bytes = out.len(),
        "rendered nsd zone file"
    );
    out
}
