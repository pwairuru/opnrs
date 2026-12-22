//! Unbound DNS resolver (`unbound(8)`) configuration model and renderer.

use crate::dhcp::DhcpLease;
use crate::util::{
    escape_quoted, valid_a_record, valid_description, valid_dns_label, valid_dns_name,
    valid_url_http, valid_usable_ip, valid_usable_ipv6,
};

use ipnet::{IpNet, Ipv6Net};
use opnrs_core::validation::ValidationReport;
use opnrs_core::Id;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn default_dns_port() -> u16 {
    53
}

fn default_true() -> bool {
    true
}

fn default_threads() -> u8 {
    1
}

fn default_msg_cache() -> u64 {
    4_194_304
}

fn default_rrset_cache() -> u64 {
    1_048_576
}

fn default_max_ttl() -> u32 {
    86400
}

fn default_refresh_interval_secs() -> u32 {
    86400
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_dns_port")]
    pub port: u16,
    #[serde(default)]
    pub interfaces: Vec<IpAddr>,
    #[serde(default)]
    pub access_control: Vec<String>,
    #[serde(default = "default_true")]
    pub dnssec: bool,
    #[serde(default = "default_true")]
    pub harden: bool,
    #[serde(default = "default_true")]
    pub hide_identity: bool,
    #[serde(default = "default_true")]
    pub hide_version: bool,
    #[serde(default = "default_true")]
    pub prefetch: bool,
    #[serde(default = "default_true")]
    pub qname_minimisation: bool,
    #[serde(default = "default_threads")]
    pub num_threads: u8,
    #[serde(default = "default_msg_cache")]
    pub msg_cache_size: u64,
    #[serde(default = "default_rrset_cache")]
    pub rrset_cache_size: u64,
    #[serde(default)]
    pub cache_min_ttl: u32,
    #[serde(default = "default_max_ttl")]
    pub cache_max_ttl: u32,
    #[serde(default)]
    pub forwarders: Vec<DnsForwarder>,
    #[serde(default)]
    pub host_overrides: Vec<HostOverride>,
    #[serde(default)]
    pub domain_overrides: Vec<DomainOverride>,
    #[serde(default)]
    pub tls_upstream: bool,
    #[serde(default)]
    pub dns64_prefix: Option<Ipv6Net>,
    #[serde(default)]
    pub blocklists: Vec<DnsBlocklist>,
    #[serde(default)]
    pub subscriptions: Vec<DnsBlocklistSubscription>,
    #[serde(default)]
    pub register_dhcp_leases: bool,
    /// Local domain used to qualify single-label DHCP lease hostnames.
    #[serde(default)]
    pub local_domain: Option<String>,
}

impl Default for DnsConfig {
    fn default() -> Self {
        DnsConfig {
            enabled: false,
            port: default_dns_port(),
            interfaces: Vec::new(),
            access_control: Vec::new(),
            dnssec: true,
            harden: true,
            hide_identity: true,
            hide_version: true,
            prefetch: true,
            qname_minimisation: true,
            num_threads: default_threads(),
            msg_cache_size: default_msg_cache(),
            rrset_cache_size: default_rrset_cache(),
            cache_min_ttl: 0,
            cache_max_ttl: default_max_ttl(),
            forwarders: Vec::new(),
            host_overrides: Vec::new(),
            domain_overrides: Vec::new(),
            tls_upstream: false,
            dns64_prefix: None,
            blocklists: Vec::new(),
            subscriptions: Vec::new(),
            register_dhcp_leases: false,
            local_domain: None,
        }
    }
}

/// Default local domain used when qualifying DHCP lease hostnames if no
/// [`DnsConfig::local_domain`] is configured.
pub const DEFAULT_LEASE_LOCAL_DOMAIN: &str = "lan";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsBlocklist {
    pub id: Id,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub domains: Vec<String>,
}

/// Format of a remote DNS blocklist or threat feed document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DnsFeedFormat {
    Hosts,
    Domains,
    Adblock,
    #[default]
    Auto,
}

impl DnsFeedFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            DnsFeedFormat::Hosts => "hosts",
            DnsFeedFormat::Domains => "domains",
            DnsFeedFormat::Adblock => "adblock",
            DnsFeedFormat::Auto => "auto",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsBlocklistSubscription {
    pub id: Id,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub format: DnsFeedFormat,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_refresh_interval_secs")]
    pub refresh_interval_secs: u32,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub last_synced_at: Option<u64>,
    #[serde(default)]
    pub last_status: Option<String>,
    #[serde(default)]
    pub last_count: usize,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsForwarder {
    pub address: IpAddr,
    #[serde(default)]
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsRecordType {
    A,
    Aaaa,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostOverride {
    pub id: Id,
    pub hostname: String,
    pub domain: String,
    pub record_type: DnsRecordType,
    pub value: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainOverride {
    pub id: Id,
    pub domain: String,
    pub servers: Vec<IpAddr>,
    #[serde(default)]
    pub description: String,
}

fn disallowed_subscription_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || octets[0] == 0
                || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return disallowed_subscription_ip(IpAddr::V4(v4));
            }
            let segments = v6.segments();
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (segments[0] & 0xfe00) == 0xfc00
                || (segments[0] & 0xffc0) == 0xfe80
        }
    }
}

fn disallowed_subscription_hostname(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "localhost" | "local" | "localhost.localdomain" | "ip6-localhost" | "ip6-loopback"
    ) || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".localdomain")
}

/// Validate a blocklist subscription URL and reject loopback, private,
/// link-local, unspecified and multicast literal targets as well as
/// localhost/local hostnames (SSRF hardening).
pub(crate) fn valid_subscription_url(url: &str) -> bool {
    if !valid_url_http(url) {
        return false;
    }
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    if let Some(after_bracket) = host_port.strip_prefix('[') {
        let Some((inner, _tail)) = after_bracket.split_once(']') else {
            return false;
        };
        let Ok(addr) = inner.parse::<Ipv6Addr>() else {
            return false;
        };
        return !disallowed_subscription_ip(IpAddr::V6(addr));
    }
    let host = match host_port.rsplit_once(':') {
        Some((host, _port)) => host,
        None => host_port,
    };
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return !disallowed_subscription_ip(IpAddr::V4(v4));
    }
    if host.parse::<Ipv6Addr>().is_ok() {
        return false;
    }
    // Reject numeric/hex/octal IPv4 encodings that some resolvers treat as
    // addresses even though Rust's Ipv4Addr parser does not.
    let lower_host = host.to_ascii_lowercase();
    if lower_host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || lower_host.split('.').any(|label| label.starts_with("0x"))
    {
        return false;
    }
    valid_dns_name(host) && !disallowed_subscription_hostname(host)
}

impl DnsConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if let Some(local_domain) = &self.local_domain {
            if !valid_dns_name(local_domain)
                || is_local_or_broadcast_name(&local_domain.to_ascii_lowercase())
            {
                report.error(
                    "local_domain",
                    "invalid_domain",
                    format!("invalid local domain name for DHCP leases: {local_domain:?}"),
                );
            }
        }

        if self.port == 0 {
            report.error("port", "invalid_port", "DNS port must not be 0");
        }

        let mut seen_interfaces: HashSet<IpAddr> = HashSet::new();
        for (i, addr) in self.interfaces.iter().enumerate() {
            if !valid_usable_ip(*addr) {
                report.error(
                    format!("interfaces[{i}]"),
                    "invalid_ip",
                    format!("{addr} is not a usable unicast listen address"),
                );
            }
            if !seen_interfaces.insert(*addr) {
                report.error(
                    format!("interfaces[{i}]"),
                    "duplicate_interface",
                    format!("duplicate listen interface: {addr}"),
                );
            }
        }

        let mut seen_cidrs: HashSet<IpNet> = HashSet::new();
        for (i, entry) in self.access_control.iter().enumerate() {
            match entry.parse::<IpNet>() {
                Ok(net) => {
                    if !seen_cidrs.insert(net.trunc()) {
                        report.error(
                            format!("access_control[{i}]"),
                            "duplicate_cidr",
                            format!("duplicate access-control entry: {entry:?}"),
                        );
                    }
                }
                Err(_) => report.error(
                    format!("access_control[{i}]"),
                    "invalid_cidr",
                    format!("invalid CIDR network: {entry:?}"),
                ),
            }
        }

        if !(1..=32).contains(&self.num_threads) {
            report.error(
                "num_threads",
                "invalid_num_threads",
                format!(
                    "num_threads must be between 1 and 32, got {}",
                    self.num_threads
                ),
            );
        }
        if self.msg_cache_size < 4096 {
            report.error(
                "msg_cache_size",
                "cache_too_small",
                format!(
                    "msg_cache_size must be at least 4096, got {}",
                    self.msg_cache_size
                ),
            );
        }
        if self.rrset_cache_size < 4096 {
            report.error(
                "rrset_cache_size",
                "cache_too_small",
                format!(
                    "rrset_cache_size must be at least 4096, got {}",
                    self.rrset_cache_size
                ),
            );
        }
        if self.cache_min_ttl > self.cache_max_ttl {
            report.error(
                "cache_min_ttl",
                "ttl_order",
                format!(
                    "cache_min_ttl {} exceeds cache_max_ttl {}",
                    self.cache_min_ttl, self.cache_max_ttl
                ),
            );
        }

        let mut seen_forwarders: HashSet<(IpAddr, u16)> = HashSet::new();
        let default_forward_port = if self.tls_upstream { 853 } else { 53 };
        for (i, forwarder) in self.forwarders.iter().enumerate() {
            if !valid_usable_ip(forwarder.address) {
                report.error(
                    format!("forwarders[{i}].address"),
                    "invalid_ip",
                    format!("{} is not a usable unicast address", forwarder.address),
                );
            }
            if forwarder.port == Some(0) {
                report.error(
                    format!("forwarders[{i}].port"),
                    "invalid_port",
                    "forwarder port must not be 0",
                );
            }
            let key = (
                forwarder.address,
                forwarder.port.unwrap_or(default_forward_port),
            );
            if !seen_forwarders.insert(key) {
                report.error(
                    format!("forwarders[{i}]"),
                    "duplicate_forwarder",
                    format!("duplicate forwarder {} (port {})", forwarder.address, key.1),
                );
            }
        }

        if self.tls_upstream && self.forwarders.is_empty() {
            report.error(
                "tls_upstream",
                "forwarders_required",
                "DNS-over-TLS upstream requires at least one forwarder",
            );
        }
        if let Some(prefix) = &self.dns64_prefix {
            if prefix.prefix_len() > 96 {
                report.error(
                    "dns64_prefix",
                    "invalid_dns64_prefix",
                    format!(
                        "DNS64 prefix must be /96 or shorter, got /{}",
                        prefix.prefix_len()
                    ),
                );
            }
        }

        let mut seen_blocklist_ids: HashSet<&Id> = HashSet::new();
        let mut seen_blocklist_names: HashSet<String> = HashSet::new();
        for (i, blocklist) in self.blocklists.iter().enumerate() {
            let base = format!("blocklists[{i}]");
            if !seen_blocklist_ids.insert(&blocklist.id) {
                report.error(
                    format!("{base}.id"),
                    "duplicate_id",
                    format!("duplicate blocklist id: {}", blocklist.id),
                );
            }
            if blocklist.name.is_empty()
                || blocklist.name.chars().count() > 128
                || blocklist.name.chars().any(|c| c.is_control())
            {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    "blocklist name must be 1..=128 characters without control characters",
                );
            } else if !seen_blocklist_names.insert(blocklist.name.to_ascii_lowercase()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    format!("duplicate blocklist name: {:?}", blocklist.name),
                );
            }
            for (j, domain) in blocklist.domains.iter().enumerate() {
                let normalized = domain.strip_prefix('.').unwrap_or(domain);
                if !valid_dns_name(normalized) {
                    report.error(
                        format!("{base}.domains[{j}]"),
                        "invalid_domain",
                        format!("invalid blocklist domain: {domain:?}"),
                    );
                }
            }
        }

        let mut seen_subscription_ids: HashSet<&Id> = HashSet::new();
        let mut seen_subscription_names: HashSet<String> = HashSet::new();
        for (i, subscription) in self.subscriptions.iter().enumerate() {
            let base = format!("subscriptions[{i}]");
            if !seen_subscription_ids.insert(&subscription.id) {
                report.error(
                    format!("{base}.id"),
                    "duplicate_id",
                    format!("duplicate subscription id: {}", subscription.id),
                );
            }
            if subscription.name.is_empty()
                || subscription.name.chars().count() > 128
                || subscription.name.chars().any(|c| c.is_control())
            {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    "subscription name must be 1..=128 characters without control characters",
                );
            } else if !seen_subscription_names.insert(subscription.name.to_ascii_lowercase()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    format!("duplicate subscription name: {:?}", subscription.name),
                );
            }
            if !valid_subscription_url(&subscription.url) {
                report.error(
                    format!("{base}.url"),
                    "invalid_url",
                    "subscription URL must be an http:// or https:// URL with a public host",
                );
            }
            if !(300..=604800).contains(&subscription.refresh_interval_secs) {
                report.error(
                    format!("{base}.refresh_interval_secs"),
                    "invalid_refresh_interval",
                    format!(
                        "refresh_interval_secs must be between 300 and 604800, got {}",
                        subscription.refresh_interval_secs
                    ),
                );
            }
            if !valid_description(&subscription.description) {
                report.error(
                    format!("{base}.description"),
                    "invalid_description",
                    "description must be at most 128 characters without control characters",
                );
            }
            for (j, domain) in subscription.domains.iter().enumerate() {
                if normalize_feed_domain(domain).is_none() {
                    report.error(
                        format!("{base}.domains[{j}]"),
                        "invalid_domain",
                        format!("invalid subscription domain: {domain:?}"),
                    );
                }
            }
        }

        let mut seen_host_ids: HashSet<&Id> = HashSet::new();
        let mut seen_pairs: HashSet<(String, String)> = HashSet::new();
        let mut seen_values: HashSet<IpAddr> = HashSet::new();
        for (i, entry) in self.host_overrides.iter().enumerate() {
            let base = format!("host_overrides[{i}]");
            if !seen_host_ids.insert(&entry.id) {
                report.error(
                    format!("{base}.id"),
                    "duplicate_id",
                    format!("duplicate host override id: {}", entry.id),
                );
            }
            if !valid_dns_label(&entry.hostname) {
                report.error(
                    format!("{base}.hostname"),
                    "invalid_hostname",
                    format!("invalid hostname label: {:?}", entry.hostname),
                );
            }
            if !valid_dns_name(&entry.domain) {
                report.error(
                    format!("{base}.domain"),
                    "invalid_domain",
                    format!("invalid domain name: {:?}", entry.domain),
                );
            }
            let parsed_ip: Option<IpAddr> = match entry.record_type {
                DnsRecordType::A => entry
                    .value
                    .parse::<Ipv4Addr>()
                    .ok()
                    .filter(|addr| valid_a_record(*addr))
                    .map(IpAddr::V4),
                DnsRecordType::Aaaa => entry
                    .value
                    .parse::<Ipv6Addr>()
                    .ok()
                    .filter(|addr| valid_usable_ipv6(*addr))
                    .map(IpAddr::V6),
            };
            match parsed_ip {
                None => report.error(
                    format!("{base}.value"),
                    "invalid_value",
                    format!(
                        "invalid {} record value: {:?}",
                        match entry.record_type {
                            DnsRecordType::A => "A",
                            DnsRecordType::Aaaa => "AAAA",
                        },
                        entry.value
                    ),
                ),
                Some(ip) => {
                    if !seen_values.insert(ip) {
                        report.error(
                            format!("{base}.value"),
                            "duplicate_value",
                            format!("duplicate host override IP value: {ip}"),
                        );
                    }
                }
            }
            let pair = (
                entry.hostname.to_ascii_lowercase(),
                entry.domain.to_ascii_lowercase(),
            );
            if !seen_pairs.insert(pair) {
                report.error(
                    format!("{base}.hostname"),
                    "duplicate_host_override",
                    format!(
                        "duplicate host override for {}.{}",
                        entry.hostname, entry.domain
                    ),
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

        let mut seen_domain_ids: HashSet<&Id> = HashSet::new();
        let mut seen_domains: HashSet<String> = HashSet::new();
        for (i, entry) in self.domain_overrides.iter().enumerate() {
            let base = format!("domain_overrides[{i}]");
            if !seen_domain_ids.insert(&entry.id) {
                report.error(
                    format!("{base}.id"),
                    "duplicate_id",
                    format!("duplicate domain override id: {}", entry.id),
                );
            }
            if !valid_dns_name(&entry.domain) {
                report.error(
                    format!("{base}.domain"),
                    "invalid_domain",
                    format!("invalid domain name: {:?}", entry.domain),
                );
            } else if !seen_domains.insert(entry.domain.to_ascii_lowercase()) {
                report.error(
                    format!("{base}.domain"),
                    "duplicate_domain",
                    format!("duplicate domain override: {:?}", entry.domain),
                );
            }
            if entry.servers.is_empty() {
                report.error(
                    format!("{base}.servers"),
                    "servers_required",
                    "domain override requires at least one stub server",
                );
            }
            let mut seen_servers: HashSet<IpAddr> = HashSet::new();
            for (j, server) in entry.servers.iter().enumerate() {
                if !valid_usable_ip(*server) {
                    report.error(
                        format!("{base}.servers[{j}]"),
                        "invalid_ip",
                        format!("{server} is not a usable unicast address"),
                    );
                }
                if !seen_servers.insert(*server) {
                    report.error(
                        format!("{base}.servers[{j}]"),
                        "duplicate_server",
                        format!("duplicate stub server: {server}"),
                    );
                }
            }
            if !valid_description(&entry.description) {
                report.error(
                    format!("{base}.description"),
                    "invalid_description",
                    "description must be at most 128 characters without control characters",
                );
            }
        }

        crate::util::log_validation("dns", &report);
        report
    }

    pub fn render(&self) -> String {
        render_unbound_conf(self)
    }

    /// Alias for [`DnsConfig::render`] mirroring the free function name.
    pub fn render_unbound_conf(&self) -> String {
        render_unbound_conf(self)
    }

    /// Render DHCP lease records qualified under this configuration's local
    /// domain (falling back to [`DEFAULT_LEASE_LOCAL_DOMAIN`]).
    pub fn render_unbound_leases(&self, leases: &[DhcpLease]) -> String {
        let domain = self
            .local_domain
            .as_deref()
            .unwrap_or(DEFAULT_LEASE_LOCAL_DOMAIN);
        render_unbound_leases_for_domain(leases, Some(domain))
    }
}

/// Maximum number of unique domains accepted from a single remote feed.
pub const MAX_FEED_DOMAINS: usize = 200_000;

fn is_sinkhole_host(token: &str) -> bool {
    matches!(token, "0.0.0.0" | "127.0.0.1" | "::")
}

fn is_local_or_broadcast_name(name: &str) -> bool {
    const EXACT: &[&str] = &[
        "localhost",
        "localhost.localdomain",
        "local",
        "broadcast",
        "broadcasthost",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-localnet",
        "ip6-mcastprefix",
        "ip6-allnodes",
        "ip6-allrouters",
        "ip6-allhosts",
    ];
    EXACT.contains(&name)
        || name.ends_with(".localhost")
        || name.ends_with(".localhost.localdomain")
        || name.ends_with(".broadcast")
        || name.ends_with(".broadcasthost")
}

/// Normalize a domain token from a feed: trim whitespace and surrounding dots,
/// lowercase it, reject URLs, wildcards, IP addresses, localhost/broadcast names
/// and names that are not valid DNS names.
fn normalize_feed_domain(raw: &str) -> Option<String> {
    let host = raw.trim().trim_matches('.');
    if host.is_empty() {
        return None;
    }
    let lower = host.to_ascii_lowercase();
    if lower.parse::<IpAddr>().is_ok()
        || !valid_dns_name(&lower)
        || is_local_or_broadcast_name(&lower)
    {
        return None;
    }
    Some(lower)
}

fn parse_adblock_host(line: &str) -> Option<&str> {
    let mut tokens = line.split_whitespace();
    let rule_token = tokens.next()?;
    if let Some(next) = tokens.next() {
        if !next.starts_with('!') && !next.starts_with('#') {
            return None;
        }
    }
    let rule = rule_token.strip_prefix("||")?;
    let end = rule
        .find(['^', '$', '/', '*', '|', '?', '#'])
        .unwrap_or(rule.len());
    let host = &rule[..end];
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

fn push_feed_domain(out: &mut Vec<String>, seen: &mut HashSet<String>, raw: &str) {
    if out.len() >= MAX_FEED_DOMAINS {
        return;
    }
    if let Some(domain) = normalize_feed_domain(raw) {
        if seen.insert(domain.clone()) {
            out.push(domain);
        }
    }
}

fn parse_plain_feed_line(line: &str, out: &mut Vec<String>, seen: &mut HashSet<String>) {
    let mut tokens = line.split_whitespace();
    let Some(first) = tokens.next() else {
        return;
    };
    if let Some(second) = tokens.next() {
        if !second.starts_with('#') && !second.starts_with('!') {
            return;
        }
    }
    if !first.starts_with('#') {
        push_feed_domain(out, seen, first);
    }
}

fn parse_hosts_feed_line(line: &str, out: &mut Vec<String>, seen: &mut HashSet<String>) {
    let mut tokens = line.split_whitespace();
    let Some(first) = tokens.next() else {
        return;
    };
    if is_sinkhole_host(first) {
        for token in tokens {
            if token.starts_with('#') {
                break;
            }
            push_feed_domain(out, seen, token);
        }
    } else if first.parse::<IpAddr>().is_ok() {
        // Hosts entries pointing at non-sinkhole addresses are not blocks.
    } else if !first.starts_with('#') {
        // Some hosts-style lists contain plain domains without an address.
        parse_plain_feed_line(line, out, seen);
    }
}

/// Parse a remote DNS blocklist or threat feed into normalized, unique domains
/// preserving first-seen order. Invalid entries are skipped and the result is
/// capped at [`MAX_FEED_DOMAINS`].
pub fn parse_dns_feed(format: DnsFeedFormat, text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for raw_line in text.lines() {
        if out.len() >= MAX_FEED_DOMAINS {
            break;
        }
        let line = raw_line.trim().trim_start_matches('\u{feff}').trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with('!')
            || line.starts_with('[')
        {
            continue;
        }
        match format {
            DnsFeedFormat::Hosts => parse_hosts_feed_line(line, &mut out, &mut seen),
            DnsFeedFormat::Domains => parse_plain_feed_line(line, &mut out, &mut seen),
            DnsFeedFormat::Adblock => {
                if let Some(host) = parse_adblock_host(line) {
                    push_feed_domain(&mut out, &mut seen, host);
                }
            }
            DnsFeedFormat::Auto => {
                if line.starts_with("||") {
                    if let Some(host) = parse_adblock_host(line) {
                        push_feed_domain(&mut out, &mut seen, host);
                    }
                } else {
                    parse_hosts_feed_line(line, &mut out, &mut seen);
                }
            }
        }
    }
    out
}

fn yes_no(flag: bool) -> &'static str {
    if flag {
        "yes"
    } else {
        "no"
    }
}

fn record_type_str(record_type: DnsRecordType) -> &'static str {
    match record_type {
        DnsRecordType::A => "A",
        DnsRecordType::Aaaa => "AAAA",
    }
}

fn canonical_record_value(entry: &HostOverride) -> String {
    match entry.record_type {
        DnsRecordType::A => entry
            .value
            .parse::<Ipv4Addr>()
            .map(|addr| addr.to_string())
            .unwrap_or_else(|_| entry.value.clone()),
        DnsRecordType::Aaaa => entry
            .value
            .parse::<Ipv6Addr>()
            .map(|addr| addr.to_string())
            .unwrap_or_else(|_| entry.value.clone()),
    }
}

/// Render an OpenBSD `unbound.conf(5)` file. Logs entry counts and the output
/// size at `debug` without logging addresses or override values.
pub fn render_unbound_conf(config: &DnsConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    out.push_str("server:\n");
    out.push_str("    chroot: \"/var/unbound\"\n");
    out.push_str("    verbosity: 0\n");
    if config.interfaces.is_empty() {
        out.push_str("    interface: 127.0.0.1\n");
        out.push_str("    interface: ::1\n");
    } else {
        for addr in &config.interfaces {
            let _ = writeln!(out, "    interface: {addr}");
        }
    }
    let _ = writeln!(out, "    port: {}", config.port);
    out.push_str("    do-ip4: yes\n");
    out.push_str("    do-ip6: yes\n");
    out.push_str("    do-udp: yes\n");
    out.push_str("    do-tcp: yes\n");
    out.push_str("    private-address: 10.0.0.0/8\n");
    out.push_str("    private-address: 172.16.0.0/12\n");
    out.push_str("    private-address: 192.168.0.0/16\n");
    out.push_str("    private-address: 169.254.0.0/16\n");
    out.push_str("    private-address: 127.0.0.0/8\n");
    out.push_str("    private-address: 100.64.0.0/10\n");
    out.push_str("    private-address: fc00::/7\n");
    out.push_str("    private-address: fe80::/10\n");
    out.push_str("    private-address: ::1/128\n");
    out.push_str("    private-address: ::/128\n");
    out.push_str("    private-address: ::ffff:0:0/96\n");
    for entry in &config.access_control {
        let _ = writeln!(out, "    access-control: {entry} allow");
    }
    let _ = writeln!(out, "    hide-identity: {}", yes_no(config.hide_identity));
    let _ = writeln!(out, "    hide-version: {}", yes_no(config.hide_version));
    let _ = writeln!(out, "    harden-glue: {}", yes_no(config.harden));
    let _ = writeln!(out, "    harden-dnssec-stripped: {}", yes_no(config.harden));
    let _ = writeln!(out, "    harden-below-nxdomain: {}", yes_no(config.harden));
    let _ = writeln!(
        out,
        "    qname-minimisation: {}",
        yes_no(config.qname_minimisation)
    );
    // OpenBSD's unbound build enables validation through the validator module and
    // trust anchor rather than the `dnssec-validation` keyword (which it rejects).
    if config.dnssec {
        out.push_str("    auto-trust-anchor-file: \"/var/unbound/db/root.key\"\n");
    }
    match (&config.dns64_prefix, config.dnssec) {
        (Some(_), true) => out.push_str("    module-config: \"dns64 validator iterator\"\n"),
        (Some(_), false) => out.push_str("    module-config: \"dns64 iterator\"\n"),
        (None, true) => {}
        (None, false) => out.push_str("    module-config: \"iterator\"\n"),
    }
    if let Some(prefix) = &config.dns64_prefix {
        let truncated = prefix.trunc();
        let _ = writeln!(
            out,
            "    dns64-prefix: {}/{}",
            truncated.addr(),
            truncated.prefix_len()
        );
    }
    if config.tls_upstream {
        out.push_str("    tls-cert-bundle: \"/etc/ssl/cert.pem\"\n");
    }
    let _ = writeln!(out, "    prefetch: {}", yes_no(config.prefetch));
    let _ = writeln!(out, "    num-threads: {}", config.num_threads);
    let _ = writeln!(out, "    msg-cache-size: {}", config.msg_cache_size);
    let _ = writeln!(out, "    rrset-cache-size: {}", config.rrset_cache_size);
    let _ = writeln!(out, "    cache-min-ttl: {}", config.cache_min_ttl);
    let _ = writeln!(out, "    cache-max-ttl: {}", config.cache_max_ttl);
    if unbound_blocklist_needed(config) {
        out.push_str("    include: \"/etc/opnrs/unbound-blocklist.conf\"\n");
    }
    if config.register_dhcp_leases {
        out.push_str("    include: \"/etc/opnrs/unbound-leases.conf\"\n");
    }

    // Distinct domains in first-seen order for local-zone declarations.
    let mut zones: Vec<&str> = Vec::new();
    let mut seen_zones: HashSet<String> = HashSet::new();
    for entry in &config.host_overrides {
        if seen_zones.insert(entry.domain.to_ascii_lowercase()) {
            zones.push(entry.domain.as_str());
        }
    }
    for domain in &zones {
        let _ = writeln!(out, "    local-zone: \"{}.\" static", escape_quoted(domain));
    }
    for entry in &config.host_overrides {
        let value = canonical_record_value(entry);
        let fqdn = format!("{}.{}.", entry.hostname, entry.domain);
        let data = format!("{fqdn} IN {} {value}", record_type_str(entry.record_type));
        let _ = writeln!(out, "    local-data: \"{}\"", escape_quoted(&data));
        let ptr = format!("{value} {fqdn}");
        let _ = writeln!(out, "    local-data-ptr: \"{}\"", escape_quoted(&ptr));
    }

    if !config.forwarders.is_empty() {
        out.push_str("\nforward-zone:\n");
        out.push_str("    name: \".\"\n");
        if config.tls_upstream {
            out.push_str("    forward-tls-upstream: yes\n");
        }
        for forwarder in &config.forwarders {
            let addr = if config.tls_upstream {
                format!("{}@{}", forwarder.address, forwarder.port.unwrap_or(853))
            } else {
                match forwarder.port {
                    Some(port) if port != 53 => format!("{}@{}", forwarder.address, port),
                    _ => forwarder.address.to_string(),
                }
            };
            let _ = writeln!(out, "    forward-addr: {addr}");
        }
    }

    for entry in &config.domain_overrides {
        out.push_str("\nstub-zone:\n");
        let _ = writeln!(out, "    name: \"{}.\"", escape_quoted(&entry.domain));
        for server in &entry.servers {
            let _ = writeln!(out, "    stub-addr: {server}");
        }
    }

    tracing::debug!(
        artifact = "unbound.conf",
        interfaces = config.interfaces.len(),
        forwarders = config.forwarders.len(),
        host_overrides = config.host_overrides.len(),
        domain_overrides = config.domain_overrides.len(),
        blocklists = config.blocklists.len(),
        bytes = out.len(),
        "rendered unbound configuration"
    );
    out
}

/// True when at least one enabled blocklist or blocklist subscription has
/// cached domains, meaning `unbound.conf` includes
/// `/etc/opnrs/unbound-blocklist.conf` and the orchestration layer must write
/// [`render_unbound_blocklist`] to that path.
pub fn unbound_blocklist_needed(config: &DnsConfig) -> bool {
    config
        .blocklists
        .iter()
        .any(|blocklist| blocklist.enabled && !blocklist.domains.is_empty())
        || config
            .subscriptions
            .iter()
            .any(|subscription| subscription.enabled && !subscription.domains.is_empty())
}

/// Render the blocklist include file consumed by the `include:` directive in
/// `unbound.conf`. Every enabled domain from local blocklists and cached
/// subscription feeds is emitted as an `always_nxdomain` local zone, deduplicated
/// across both sources. Intended to be included inside a `server:` section.
pub fn render_unbound_blocklist(config: &DnsConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    let mut seen: HashSet<String> = HashSet::new();
    for blocklist in config
        .blocklists
        .iter()
        .filter(|blocklist| blocklist.enabled)
    {
        for domain in &blocklist.domains {
            let Some(normalized) = normalize_feed_domain(domain) else {
                continue;
            };
            if !seen.insert(normalized.clone()) {
                continue;
            }
            let _ = writeln!(
                out,
                "local-zone: \"{}.\" always_nxdomain",
                escape_quoted(&normalized)
            );
        }
    }
    for subscription in config
        .subscriptions
        .iter()
        .filter(|subscription| subscription.enabled)
    {
        for domain in &subscription.domains {
            let Some(normalized) = normalize_feed_domain(domain) else {
                continue;
            };
            if !seen.insert(normalized.clone()) {
                continue;
            }
            let _ = writeln!(
                out,
                "local-zone: \"{}.\" always_nxdomain",
                escape_quoted(&normalized)
            );
        }
    }
    tracing::debug!(
        artifact = "unbound-blocklist.conf",
        domains = seen.len(),
        bytes = out.len(),
        "rendered unbound blocklist"
    );
    out
}

/// Normalize a configured local domain for lease qualification. Returns
/// lowercase label form without surrounding dots, or `None` when invalid.
fn normalize_local_domain(domain: &str) -> Option<String> {
    let trimmed = domain.trim().trim_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if !valid_dns_name(&lower) || is_local_or_broadcast_name(&lower) {
        return None;
    }
    Some(lower)
}

/// Render `local-zone`, `local-data` A and `local-data-ptr` entries for DHCP
/// leases that carry a valid single-label hostname, qualified under
/// `local_domain`. Intended to be included inside a `server:` section.
/// Multi-label client-supplied hostnames, invalid labels and invalid IPv4
/// addresses are skipped. If no valid local domain is available, no lease
/// records are emitted (fail closed).
pub fn render_unbound_leases_for_domain(
    leases: &[DhcpLease],
    local_domain: Option<&str>,
) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    let Some(domain) = local_domain.and_then(normalize_local_domain) else {
        tracing::debug!(
            artifact = "unbound-leases.conf",
            leases = leases.len(),
            records = 0usize,
            bytes = out.len(),
            "skipped DHCP lease records without a valid local domain"
        );
        return out;
    };
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut seen_ips: HashSet<Ipv4Addr> = HashSet::new();
    let mut records = 0usize;
    for lease in leases {
        let Some(hostname) = lease.hostname.as_deref().map(str::trim) else {
            continue;
        };
        let hostname = hostname.trim_end_matches('.');
        if hostname.contains('.') || !valid_dns_label(hostname) || !valid_a_record(lease.ip) {
            continue;
        }
        let label = hostname.to_ascii_lowercase();
        let fqdn = format!("{label}.{domain}.");
        if !seen_names.insert(fqdn.clone()) || !seen_ips.insert(lease.ip) {
            continue;
        }
        records += 1;
        let _ = writeln!(out, "local-zone: \"{}\" static", escape_quoted(&fqdn));
        let data = format!("{fqdn} IN A {}", lease.ip);
        let _ = writeln!(out, "local-data: \"{}\"", escape_quoted(&data));
        let ptr = format!("{} {fqdn}", lease.ip);
        let _ = writeln!(out, "local-data-ptr: \"{}\"", escape_quoted(&ptr));
    }
    tracing::debug!(
        artifact = "unbound-leases.conf",
        leases = leases.len(),
        records = records,
        bytes = out.len(),
        "rendered unbound DHCP lease records"
    );
    out
}

/// Render DHCP lease records using the configured [`DnsConfig::local_domain`]
/// or [`DEFAULT_LEASE_LOCAL_DOMAIN`] when none is set.
pub fn render_unbound_leases(leases: &[DhcpLease]) -> String {
    render_unbound_leases_for_domain(leases, Some(DEFAULT_LEASE_LOCAL_DOMAIN))
}
