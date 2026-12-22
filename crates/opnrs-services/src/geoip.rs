//! GeoIP CSV import for country tables.
//!
//! OPNrs does not bundle a proprietary GeoIP database. It reads local CSV
//! exports in either a simple `network,country` form or the MaxMind GeoLite2
//! Country CSV layout (`GeoLite2-Country-Blocks-IPv4.csv` plus
//! `GeoLite2-Country-Locations-en.csv`). The imported networks populate pf
//! tables declared by `geoip` aliases.

use crate::util::valid_abs_path;
use ipnet::IpNet;
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::io::Read as _;

/// Upper bound for any single GeoIP CSV input. Prevents unbounded reads from
/// special files or accidental giant exports.
const MAX_GEOIP_CSV_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GeoIpConfig {
    pub enabled: bool,
    /// Path to GeoLite2-Country-Blocks-IPv4.csv or a simple network,country CSV.
    pub blocks_path: String,
    /// Optional GeoLite2-Country-Locations-en.csv for geoname_id lookups.
    pub locations_path: Option<String>,
    /// Optional separate IPv6 blocks CSV (MaxMind publishes IPv4 and IPv6 apart).
    pub ipv6_blocks_path: Option<String>,
    pub description: String,
}

impl GeoIpConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();
        if self.enabled && self.blocks_path.is_empty() {
            report.error(
                "blocks_path",
                "blocks_path_required",
                "a GeoIP blocks CSV path is required when GeoIP is enabled",
            );
        }
        if !self.blocks_path.is_empty() && !valid_abs_path(&self.blocks_path) {
            report.error(
                "blocks_path",
                "invalid_path",
                "blocks_path must be a safe absolute path",
            );
        }
        if let Some(path) = &self.locations_path {
            if !path.is_empty() && !valid_abs_path(path) {
                report.error(
                    "locations_path",
                    "invalid_path",
                    "locations_path must be a safe absolute path",
                );
            }
        }
        if let Some(path) = &self.ipv6_blocks_path {
            if !path.is_empty() && !valid_abs_path(path) {
                report.error(
                    "ipv6_blocks_path",
                    "invalid_path",
                    "ipv6_blocks_path must be a safe absolute path",
                );
            }
        }
        if !crate::util::valid_description(&self.description) {
            report.error(
                "description",
                "invalid_description",
                "description must be at most 128 characters without control characters",
            );
        }
        crate::util::log_validation("geoip", &report);
        report
    }
}

fn csv_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                current.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => {
                fields.push(std::mem::take(&mut current).trim().to_string());
            }
            _ => current.push(c),
        }
    }
    fields.push(current.trim().to_string());
    fields
}

fn normalize_country(value: &str) -> Option<String> {
    let v = value.trim();
    if v.len() == 2 && v.bytes().all(|b| b.is_ascii_alphabetic()) {
        Some(v.to_ascii_uppercase())
    } else {
        None
    }
}

fn parse_blocks_with_locations(
    text: &str,
    locations: Option<&HashMap<String, String>>,
) -> Result<HashMap<String, Vec<IpNet>>, String> {
    let mut out: HashMap<String, Vec<IpNet>> = HashMap::new();
    let mut header: Option<String> = None;
    for (line_no, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields = csv_fields(line);
        if fields.is_empty() {
            continue;
        }
        if header.is_none() {
            let first = fields[0].to_ascii_lowercase();
            if first == "network" {
                header = Some(line.to_ascii_lowercase());
                continue;
            }
        }
        let network = fields[0]
            .parse::<IpNet>()
            .map_err(|_| format!("line {}: invalid network entry", line_no + 1))?;
        let country = if fields.len() >= 2 && locations.is_none() {
            normalize_country(&fields[1])
        } else {
            let geo_id = fields.get(1).map(String::as_str).unwrap_or("");
            locations
                .and_then(|map| map.get(geo_id).cloned())
                .or_else(|| fields.iter().rev().find_map(|f| normalize_country(f)))
        };
        let Some(country) = country else {
            continue;
        };
        out.entry(country).or_default().push(network);
    }
    Ok(out)
}

fn parse_locations(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut header: Option<Vec<String>> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields = csv_fields(line);
        if header.is_none() {
            let lower: Vec<String> = fields.iter().map(|f| f.to_ascii_lowercase()).collect();
            if lower.iter().any(|f| f == "geoname_id") {
                header = Some(lower);
                continue;
            }
        }
        let headers = header.as_deref().unwrap_or(&[]);
        let id_idx = headers.iter().position(|h| h == "geoname_id").unwrap_or(0);
        let iso_idx = headers
            .iter()
            .position(|h| h == "country_iso_code")
            .or_else(|| fields.iter().position(|f| normalize_country(f).is_some()));
        let (Some(id), Some(iso)) = (fields.get(id_idx), iso_idx.and_then(|i| fields.get(i)))
        else {
            continue;
        };
        if let Some(country) = normalize_country(iso) {
            map.insert(id.clone(), country);
        }
    }
    map
}

fn read_geoip_csv(path: &str, kind: &str) -> Result<String, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    let file = options.open(path).map_err(|e| {
        format!("cannot open GeoIP {kind} {path} as a regular non-symlink file: {e}")
    })?;
    let opened = file
        .metadata()
        .map_err(|e| format!("cannot inspect GeoIP {kind} {path}: {e}"))?;
    if opened.file_type().is_symlink() || !opened.file_type().is_file() {
        return Err(format!("GeoIP {kind} {path} must be a regular file"));
    }
    if opened.len() > MAX_GEOIP_CSV_BYTES {
        return Err(format!(
            "GeoIP {kind} {path} exceeds the {MAX_GEOIP_CSV_BYTES} byte limit"
        ));
    }
    let mut limited = file.take(MAX_GEOIP_CSV_BYTES + 1);
    let mut text = String::new();
    limited
        .read_to_string(&mut text)
        .map_err(|e| format!("cannot read GeoIP {kind} {path}: {e}"))?;
    if text.len() as u64 > MAX_GEOIP_CSV_BYTES {
        return Err(format!(
            "GeoIP {kind} {path} exceeds the {MAX_GEOIP_CSV_BYTES} byte limit"
        ));
    }
    Ok(text)
}

/// Load country networks from the configured CSV files. Each path must be a
/// regular, non-symlink file within the size cap.
pub fn load_country_networks(
    config: &GeoIpConfig,
) -> Result<HashMap<String, BTreeSet<IpNet>>, String> {
    if config.blocks_path.is_empty() {
        return Err("GeoIP blocks_path is not configured".into());
    }
    let locations = match &config.locations_path {
        Some(path) if !path.is_empty() => {
            let text = read_geoip_csv(path, "locations")?;
            Some(parse_locations(&text))
        }
        _ => None,
    };
    let mut combined: HashMap<String, BTreeSet<IpNet>> = HashMap::new();
    for path in [Some(&config.blocks_path), config.ipv6_blocks_path.as_ref()]
        .into_iter()
        .flatten()
        .filter(|p| !p.is_empty())
    {
        let text = read_geoip_csv(path, "blocks")?;
        let parsed = parse_blocks_with_locations(&text, locations.as_ref())?;
        for (country, nets) in parsed {
            combined.entry(country).or_default().extend(nets);
        }
    }
    Ok(combined)
}

/// Render a pf table replacement file containing all networks for the given
/// ISO country codes, sorted and deduplicated.
pub fn render_country_table(
    countries: &[String],
    all: &HashMap<String, BTreeSet<IpNet>>,
) -> (String, usize) {
    let mut out = String::from("# Managed by opnrs - GeoIP table entries\n");
    let mut seen: BTreeSet<IpNet> = BTreeSet::new();
    for code in countries {
        let code = code.to_ascii_uppercase();
        if let Some(nets) = all.get(&code) {
            seen.extend(nets.iter().copied());
        }
    }
    for net in &seen {
        let _ = writeln!(out, "{net}");
    }
    (out, seen.len())
}
