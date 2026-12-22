//! Squid HTTP proxy configuration model and renderer.
//!
//! Squid is an optional OpenBSD package. OPNrs renders a standalone
//! `squid.conf` with explicit access controls, optional transparent redirect
//! interfaces, proxy authentication, SSL bump, web filtering, ICAP antivirus
//! scanning and delay pools.

use crate::antivirus::AntivirusConfig;
use crate::util::{
    escape_quoted, valid_abs_path, valid_description, valid_dns_name, valid_ifname,
    valid_safe_identifier, valid_usable_ip,
};
use crate::webfilter::{render_squid_webfilter, FilterAction, WebFilterConfig};
use ipnet::IpNet;
use opnrs_auth::md5::md5;
use opnrs_auth::REDACTED;
use opnrs_core::validation::ValidationReport;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fmt::Write as _;
use std::net::IpAddr;

/// On-disk Squid proxy user database consumed by `basic_ncsa_auth`.
pub const SQUID_USERS_PATH: &str = "/etc/opnrs/squid_users";
/// Squid helper that authenticates against the APR1-MD5 crypt user database.
pub const BASIC_NCSA_AUTH_PATH: &str = "/usr/local/libexec/squid/basic_ncsa_auth";
const CRYPT_B64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn default_squid_port() -> u16 {
    3128
}

fn default_listen_address() -> IpAddr {
    IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
}

fn default_cache_mem_mb() -> u32 {
    64
}

fn default_cache_dir_mb() -> u32 {
    256
}

fn default_max_object_mb() -> u32 {
    32
}

fn default_auth_realm() -> String {
    "OPNrs Proxy".to_string()
}

fn default_auth_children() -> u8 {
    5
}

fn default_ssl_bump_port() -> u16 {
    3129
}

fn default_enabled() -> bool {
    true
}

fn default_delay_rate_kbit() -> u32 {
    1000
}

/// Local proxy user authenticated through `basic_ncsa_auth`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ProxyUser {
    pub username: String,
    /// APR1-MD5 crypt password hash (`$apr1$...`). Never logged.
    pub password_hash: String,
    pub groups: Vec<String>,
    pub description: String,
}

impl fmt::Debug for ProxyUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyUser")
            .field("username", &self.username)
            .field("password_hash", &"<redacted>")
            .field("groups", &self.groups)
            .field("description", &self.description)
            .finish()
    }
}

/// Optional SSL bump configuration. Enabling bump requires a CA certificate
/// and private key and warns clients that TLS is being intercepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SslBumpConfig {
    pub enabled: bool,
    pub ca_cert_path: Option<String>,
    pub ca_key_path: Option<String>,
    /// Sites that must never be decrypted, matched with `dstdomain`.
    pub no_bump_domains: Vec<String>,
    pub description: String,
}

/// Which requests a delay pool applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DelayPoolScope {
    #[default]
    All,
    Authenticated,
}

/// Squid delay pool (class 1 aggregate or class 4 per authenticated user).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SquidDelayPool {
    pub name: String,
    pub enabled: bool,
    /// Use a class 4 pool with one bucket per authenticated user.
    pub per_user: bool,
    /// Maximum rate in kbit/s for the bucket.
    pub max_kbit: u32,
    /// Restore rate in kbit/s for the bucket.
    pub restore_kbit: u32,
    pub scope: DelayPoolScope,
    pub description: String,
}

impl Default for SquidDelayPool {
    fn default() -> Self {
        SquidDelayPool {
            name: String::new(),
            enabled: default_enabled(),
            per_user: false,
            max_kbit: default_delay_rate_kbit(),
            restore_kbit: default_delay_rate_kbit(),
            scope: DelayPoolScope::All,
            description: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SquidConfig {
    pub enabled: bool,
    pub listen_port: u16,
    /// Explicit local address to bind. Defaults to loopback; set to an
    /// internal interface address for explicit proxy clients.
    pub listen_address: IpAddr,
    /// Client networks allowed through the proxy (CIDR).
    pub allowed_networks: Vec<String>,
    /// Destination domains blocked with `dstdomain`.
    pub blocked_domains: Vec<String>,
    pub cache_mem_mb: u32,
    pub cache_dir_mb: u32,
    pub max_object_mb: u32,
    /// Interfaces with pf port-80 interception to the proxy port.
    pub transparent_interfaces: Vec<String>,
    /// Interfaces with pf port-443 interception to the SSL bump port.
    #[serde(default)]
    pub transparent_https_interfaces: Vec<String>,
    /// Optional DNS servers used by Squid.
    pub dns_nameservers: Vec<IpAddr>,
    pub cache_enabled: bool,
    /// Local Basic authentication users for proxy access and per-user policies.
    #[serde(default)]
    pub proxy_users: Vec<ProxyUser>,
    #[serde(default = "default_auth_realm")]
    pub auth_realm: String,
    #[serde(default = "default_auth_children")]
    pub auth_children: u8,
    #[serde(default)]
    pub ssl_bump: SslBumpConfig,
    #[serde(default = "default_ssl_bump_port")]
    pub ssl_bump_port: u16,
    #[serde(default)]
    pub delay_pools: Vec<SquidDelayPool>,
    pub description: String,
}

impl Default for SquidConfig {
    fn default() -> Self {
        SquidConfig {
            enabled: false,
            listen_port: default_squid_port(),
            listen_address: default_listen_address(),
            allowed_networks: vec!["192.168.0.0/16".into(), "10.0.0.0/8".into()],
            blocked_domains: Vec::new(),
            cache_mem_mb: default_cache_mem_mb(),
            cache_dir_mb: default_cache_dir_mb(),
            max_object_mb: default_max_object_mb(),
            transparent_interfaces: Vec::new(),
            transparent_https_interfaces: Vec::new(),
            dns_nameservers: Vec::new(),
            cache_enabled: true,
            proxy_users: Vec::new(),
            auth_realm: default_auth_realm(),
            auth_children: default_auth_children(),
            ssl_bump: SslBumpConfig::default(),
            ssl_bump_port: default_ssl_bump_port(),
            delay_pools: Vec::new(),
            description: String::new(),
        }
    }
}

fn valid_domain(value: &str) -> bool {
    let trimmed = value.strip_prefix('.').unwrap_or(value);
    valid_dns_name(trimmed)
}

impl SquidConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();
        if self.listen_port == 0 {
            report.error(
                "listen_port",
                "invalid_port",
                "proxy port must be 1..=65535",
            );
        }
        if !valid_usable_ip(self.listen_address) {
            report.error(
                "listen_address",
                "invalid_listen_address",
                "listen_address must be a specific unicast address, not unspecified or multicast",
            );
        }
        if self.enabled && self.allowed_networks.is_empty() {
            report.error(
                "allowed_networks",
                "allowed_networks_required",
                "at least one allowed client network is required when Squid is enabled",
            );
        }
        let mut has_matching_transparent_network = false;
        for (i, net) in self.allowed_networks.iter().enumerate() {
            match net.parse::<IpNet>() {
                Ok(parsed) => {
                    if parsed.addr().is_ipv6() == self.listen_address.is_ipv6() {
                        has_matching_transparent_network = true;
                    }
                }
                Err(_) => report.error(
                    format!("allowed_networks[{i}]"),
                    "invalid_network",
                    format!("allowed network must be CIDR: {net:?}"),
                ),
            }
        }
        if self.transparent_enabled()
            && !self.allowed_networks.is_empty()
            && !has_matching_transparent_network
        {
            report.error(
                "transparent_interfaces",
                "address_family_mismatch",
                "transparent interception requires an allowed network with the same address family as listen_address",
            );
        }
        if self.ssl_bump.enabled
            && !self.transparent_https_interfaces.is_empty()
            && !self.allowed_networks.is_empty()
            && !has_matching_transparent_network
        {
            report.error(
                "transparent_https_interfaces",
                "address_family_mismatch",
                "transparent HTTPS interception requires an allowed network with the same address family as listen_address",
            );
        }
        for (i, domain) in self.blocked_domains.iter().enumerate() {
            if !valid_domain(domain) {
                report.error(
                    format!("blocked_domains[{i}]"),
                    "invalid_domain",
                    format!("blocked domain is not a valid DNS name: {domain:?}"),
                );
            }
        }
        if self.cache_enabled {
            if !(1..=65536).contains(&self.cache_mem_mb) {
                report.error(
                    "cache_mem_mb",
                    "out_of_range",
                    "cache memory must be 1..=65536 MB",
                );
            }
            if !(16..=1048576).contains(&self.cache_dir_mb) {
                report.error(
                    "cache_dir_mb",
                    "out_of_range",
                    "cache disk must be 16..=1048576 MB",
                );
            }
            if !(1..=4096).contains(&self.max_object_mb) {
                report.error(
                    "max_object_mb",
                    "out_of_range",
                    "maximum object must be 1..=4096 MB",
                );
            }
        }
        let mut seen_ifaces = HashSet::new();
        for (i, iface) in self.transparent_interfaces.iter().enumerate() {
            if !valid_ifname(iface) {
                report.error(
                    format!("transparent_interfaces[{i}]"),
                    "invalid_ifname",
                    format!("invalid interface: {iface:?}"),
                );
            } else if !seen_ifaces.insert(iface.as_str()) {
                report.error(
                    format!("transparent_interfaces[{i}]"),
                    "duplicate_interface",
                    format!("duplicate interface: {iface:?}"),
                );
            }
        }
        let mut seen_https_ifaces = HashSet::new();
        for (i, iface) in self.transparent_https_interfaces.iter().enumerate() {
            if !valid_ifname(iface) {
                report.error(
                    format!("transparent_https_interfaces[{i}]"),
                    "invalid_ifname",
                    format!("invalid interface: {iface:?}"),
                );
            } else if !seen_https_ifaces.insert(iface.as_str()) {
                report.error(
                    format!("transparent_https_interfaces[{i}]"),
                    "duplicate_interface",
                    format!("duplicate interface: {iface:?}"),
                );
            }
        }
        if !self.ssl_bump.enabled && !self.transparent_https_interfaces.is_empty() {
            report.error(
                "transparent_https_interfaces",
                "ssl_bump_required",
                "transparent HTTPS interception requires ssl_bump to be enabled",
            );
        }
        for (i, server) in self.dns_nameservers.iter().enumerate() {
            if !valid_usable_ip(*server) {
                report.error(
                    format!("dns_nameservers[{i}]"),
                    "invalid_ip",
                    format!("{server} is not a usable unicast DNS address"),
                );
            }
        }

        let mut seen_usernames: HashSet<&str> = HashSet::new();
        for (i, user) in self.proxy_users.iter().enumerate() {
            let base = format!("proxy_users[{i}]");
            if !valid_safe_identifier(&user.username, 32) {
                report.error(
                    format!("{base}.username"),
                    "invalid_username",
                    "proxy username must be 1..=32 ASCII letters, digits, '.', '_' or '-' and start with a letter or digit",
                );
            } else if !seen_usernames.insert(user.username.as_str()) {
                report.error(
                    format!("{base}.username"),
                    "duplicate_username",
                    format!("duplicate proxy username: {:?}", user.username),
                );
            }
            if user.password_hash.is_empty() || !user.password_hash.starts_with("$apr1$") {
                report.error(
                    format!("{base}.password_hash"),
                    "invalid_password_hash",
                    "proxy password hash must be a non-empty APR1-MD5 crypt hash starting with $apr1$",
                );
            }
            let mut seen_groups: HashSet<&str> = HashSet::new();
            for (j, group) in user.groups.iter().enumerate() {
                if !valid_safe_identifier(group, 32) {
                    report.error(
                        format!("{base}.groups[{j}]"),
                        "invalid_group",
                        "proxy group must be 1..=32 ASCII letters, digits, '.', '_' or '-' and start with a letter or digit",
                    );
                } else if !seen_groups.insert(group.as_str()) {
                    report.error(
                        format!("{base}.groups[{j}]"),
                        "duplicate_group",
                        format!("duplicate group for proxy user: {group:?}"),
                    );
                }
            }
            if !valid_description(&user.description) {
                report.error(
                    format!("{base}.description"),
                    "invalid_description",
                    "description must be at most 128 characters without control characters",
                );
            }
        }
        if self.auth_realm.is_empty()
            || self.auth_realm.chars().count() > 128
            || self.auth_realm.chars().any(|c| c.is_control())
        {
            report.error(
                "auth_realm",
                "invalid_auth_realm",
                "authentication realm must be 1..=128 characters without control characters",
            );
        }
        if !(1..=64).contains(&self.auth_children) {
            report.error(
                "auth_children",
                "invalid_auth_children",
                "authentication helper children must be 1..=64",
            );
        }

        if !valid_description(&self.ssl_bump.description) {
            report.error(
                "ssl_bump.description",
                "invalid_description",
                "description must be at most 128 characters without control characters",
            );
        }
        for (i, domain) in self.ssl_bump.no_bump_domains.iter().enumerate() {
            if !valid_domain(domain) {
                report.error(
                    format!("ssl_bump.no_bump_domains[{i}]"),
                    "invalid_domain",
                    format!("no-bump domain is not a valid DNS name: {domain:?}"),
                );
            }
        }
        if let Some(path) = &self.ssl_bump.ca_cert_path {
            if !valid_abs_path(path) {
                report.error(
                    "ssl_bump.ca_cert_path",
                    "invalid_path",
                    "SSL bump CA certificate path must be a safe absolute path",
                );
            }
        }
        if let Some(path) = &self.ssl_bump.ca_key_path {
            if !valid_abs_path(path) {
                report.error(
                    "ssl_bump.ca_key_path",
                    "invalid_path",
                    "SSL bump CA private key path must be a safe absolute path",
                );
            }
        }
        if self.ssl_bump_port == 0
            || (self.ssl_bump.enabled && self.ssl_bump_port == self.listen_port)
        {
            report.error(
                "ssl_bump_port",
                "invalid_port",
                "ssl bump port must be 1..=65535 and differ from listen_port",
            );
        }
        if self.ssl_bump.enabled {
            if self.ssl_bump.ca_cert_path.is_none() {
                report.error(
                    "ssl_bump.ca_cert_path",
                    "ssl_bump_ca_cert_required",
                    "SSL bump requires a CA certificate path",
                );
            }
            if self.ssl_bump.ca_key_path.is_none() {
                report.error(
                    "ssl_bump.ca_key_path",
                    "ssl_bump_ca_key_required",
                    "SSL bump requires a CA private key path",
                );
            }
        }

        let has_proxy_users = !self.proxy_users.is_empty();
        let mut seen_pools: HashSet<&str> = HashSet::new();
        for (i, pool) in self.delay_pools.iter().enumerate() {
            let base = format!("delay_pools[{i}]");
            if !valid_safe_identifier(&pool.name, 32) {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    "delay pool name must be 1..=32 ASCII letters, digits, '.', '_' or '-' and start with a letter or digit",
                );
            } else if !seen_pools.insert(pool.name.as_str()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    format!("duplicate delay pool name: {:?}", pool.name),
                );
            }
            if !(1..=10_000_000).contains(&pool.max_kbit) {
                report.error(
                    format!("{base}.max_kbit"),
                    "out_of_range",
                    "delay pool maximum rate must be 1..=10000000 kbit/s",
                );
            }
            if !(1..=10_000_000).contains(&pool.restore_kbit) {
                report.error(
                    format!("{base}.restore_kbit"),
                    "out_of_range",
                    "delay pool restore rate must be 1..=10000000 kbit/s",
                );
            } else if pool.restore_kbit > pool.max_kbit {
                report.error(
                    format!("{base}.restore_kbit"),
                    "restore_exceeds_max",
                    "delay pool restore rate must not exceed its maximum rate",
                );
            }
            if !valid_description(&pool.description) {
                report.error(
                    format!("{base}.description"),
                    "invalid_description",
                    "description must be at most 128 characters without control characters",
                );
            }
            if pool.per_user && !has_proxy_users {
                report.error(
                    format!("{base}.per_user"),
                    "proxy_users_required",
                    "per-user delay pools require at least one proxy user",
                );
            }
            if matches!(pool.scope, DelayPoolScope::Authenticated) && !has_proxy_users {
                report.error(
                    format!("{base}.scope"),
                    "proxy_users_required",
                    "authenticated delay pools require at least one proxy user",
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
        crate::util::log_validation("squid", &report);
        report
    }

    pub fn transparent_enabled(&self) -> bool {
        self.enabled && !self.transparent_interfaces.is_empty()
    }
}

fn push_crypt_b64_24(out: &mut String, b2: u8, b1: u8, b0: u8, chars: usize) {
    let mut w = ((b2 as u32) << 16) | ((b1 as u32) << 8) | (b0 as u32);
    for _ in 0..chars {
        out.push(CRYPT_B64[(w & 0x3f) as usize] as char);
        w >>= 6;
    }
}

/// Compute an Apache APR1-MD5 crypt hash (`$apr1$salt$hash`) compatible with
/// `crypt(3)` variants and OpenBSD Squid `basic_ncsa_auth`.
/// The salt is truncated to 8 characters.
pub fn apr1_crypt(password: &str, salt: &str) -> String {
    let raw_salt = salt.strip_prefix("$apr1$").unwrap_or(salt);
    let salt: String = raw_salt.chars().take(8).collect();
    let password_bytes = password.as_bytes();
    let salt_bytes = salt.as_bytes();

    let mut alt_input = Vec::with_capacity(password_bytes.len() * 2 + salt_bytes.len());
    alt_input.extend_from_slice(password_bytes);
    alt_input.extend_from_slice(salt_bytes);
    alt_input.extend_from_slice(password_bytes);
    let alt = md5(&alt_input);

    let mut initial = Vec::with_capacity(password_bytes.len() + 6 + salt_bytes.len());
    initial.extend_from_slice(password_bytes);
    initial.extend_from_slice(b"$apr1$");
    initial.extend_from_slice(salt_bytes);
    let mut remaining = password_bytes.len();
    while remaining > 0 {
        let take = remaining.min(16);
        initial.extend_from_slice(&alt[..take]);
        remaining -= take;
    }
    let mut bits = password_bytes.len();
    while bits > 0 {
        if bits & 1 != 0 {
            initial.push(0);
        } else if let Some(&first) = password_bytes.first() {
            initial.push(first);
        }
        bits >>= 1;
    }
    let mut digest = md5(&initial);

    for round in 0..1000usize {
        let mut input = Vec::new();
        if round & 1 != 0 {
            input.extend_from_slice(password_bytes);
        } else {
            input.extend_from_slice(&digest);
        }
        if round % 3 != 0 {
            input.extend_from_slice(salt_bytes);
        }
        if round % 7 != 0 {
            input.extend_from_slice(password_bytes);
        }
        if round & 1 != 0 {
            input.extend_from_slice(&digest);
        } else {
            input.extend_from_slice(password_bytes);
        }
        digest = md5(&input);
    }

    let mut out = String::with_capacity(8 + salt.len() + 22);
    out.push_str("$apr1$");
    out.push_str(&salt);
    out.push('$');
    push_crypt_b64_24(&mut out, digest[0], digest[6], digest[12], 4);
    push_crypt_b64_24(&mut out, digest[1], digest[7], digest[13], 4);
    push_crypt_b64_24(&mut out, digest[2], digest[8], digest[14], 4);
    push_crypt_b64_24(&mut out, digest[3], digest[9], digest[15], 4);
    push_crypt_b64_24(&mut out, digest[4], digest[10], digest[5], 4);
    push_crypt_b64_24(&mut out, 0, 0, digest[11], 2);
    out
}

/// Hash a new proxy password with a random 8-character salt.
pub fn hash_proxy_password(password: &str) -> String {
    let mut rng = rand::thread_rng();
    let salt: String = (0..8)
        .map(|_| {
            let index = rng.gen_range(0..CRYPT_B64.len());
            CRYPT_B64[index] as char
        })
        .collect();
    apr1_crypt(password, &salt)
}

/// Render the `basic_ncsa_auth` password file.
pub fn render_squid_users(config: &SquidConfig) -> String {
    let mut out = String::new();
    for user in &config.proxy_users {
        let _ = writeln!(out, "{}:{}", user.username, user.password_hash);
    }
    tracing::debug!(
        artifact = "squid_users",
        users = config.proxy_users.len(),
        bytes = out.len(),
        "rendered squid proxy user database"
    );
    out
}

/// Replace stored proxy password hashes with the `[redacted]` placeholder.
pub fn redact_squid(config: &mut SquidConfig) {
    for user in &mut config.proxy_users {
        if !user.password_hash.is_empty() {
            user.password_hash = REDACTED.to_string();
        }
    }
}

/// Restore stored proxy password hashes when `incoming` carries the
/// `[redacted]` placeholder. Users are matched by username. A placeholder for
/// a user that does not exist in `existing` is cleared so validation rejects
/// it instead of storing the placeholder as a hash.
pub fn preserve_squid_secrets(incoming: &mut SquidConfig, existing: &SquidConfig) {
    for user in &mut incoming.proxy_users {
        if user.password_hash == REDACTED {
            user.password_hash = existing
                .proxy_users
                .iter()
                .find(|old| old.username == user.username)
                .map(|old| old.password_hash.clone())
                .filter(|hash| !hash.is_empty() && hash != REDACTED)
                .unwrap_or_default();
        }
    }
}

fn write_line(out: &mut String, line: &str) {
    let line = line.trim_end_matches(['\r', '\n']);
    if line.trim().is_empty() {
        return;
    }
    out.push_str(line);
    out.push('\n');
}

fn write_acl_line(out: &mut String, seen: &mut HashSet<String>, line: String) {
    let trimmed = line.trim();
    if trimmed.is_empty() || !seen.insert(trimmed.to_string()) {
        return;
    }
    out.push_str(trimmed);
    out.push('\n');
}

fn append_rule_lines(out: &mut String, lines: &[String]) {
    for line in lines {
        write_line(out, line);
    }
}

fn kbit_to_bytes(kbit: u32) -> u64 {
    ((kbit as u64) * 1000 / 8).max(1)
}

/// Render `squid.conf` with optional web filtering and antivirus integration.
pub fn render_squid_conf_full(
    config: &SquidConfig,
    webfilter: Option<&WebFilterConfig>,
    antivirus: Option<&AntivirusConfig>,
) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    let transparent = config.transparent_enabled();
    let ssl_bump_enabled = config.ssl_bump.enabled;
    let bind_addr = match config.listen_address {
        IpAddr::V4(addr) => addr.to_string(),
        IpAddr::V6(addr) => format!("[{addr}]"),
    };
    if transparent {
        let _ = writeln!(
            out,
            "http_port {bind_addr}:{} intercept",
            config.listen_port
        );
    } else {
        let _ = writeln!(out, "http_port {bind_addr}:{}", config.listen_port);
    }
    if ssl_bump_enabled {
        let cert = config.ssl_bump.ca_cert_path.as_deref().unwrap_or("");
        let key = config.ssl_bump.ca_key_path.as_deref().unwrap_or("");
        let _ = writeln!(
            out,
            "http_port {bind_addr}:{} ssl-bump cert={cert} key={key}",
            config.ssl_bump_port
        );
    }
    out.push_str("visible_hostname opnrs\n");
    out.push_str("via off\n");
    out.push_str("forwarded_for delete\n");
    if config.cache_enabled {
        let _ = writeln!(out, "cache_mem {} MB", config.cache_mem_mb);
        let _ = writeln!(out, "maximum_object_size {} MB", config.max_object_mb);
        let _ = writeln!(
            out,
            "cache_dir ufs /var/squid/cache {} 16 256",
            config.cache_dir_mb
        );
        if transparent {
            // Transparently intercepted traffic cannot use the cache safely.
            out.push_str("cache deny all\n");
        }
    } else {
        out.push_str("cache deny all\n");
    }

    let active_webfilter = webfilter.filter(|wf| wf.enabled);
    let proxy_users_info: Vec<(String, Vec<String>)> = config
        .proxy_users
        .iter()
        .map(|user| (user.username.clone(), user.groups.clone()))
        .collect();
    let webfilter_rules = active_webfilter.map(|wf| render_squid_webfilter(wf, &proxy_users_info));
    let require_webfilter_auth = active_webfilter.is_some_and(|wf| wf.require_authentication);
    let webfilter_needs_auth = webfilter_rules
        .as_ref()
        .is_some_and(|rules| rules.uses_proxy_auth)
        || require_webfilter_auth;
    let enabled_delay_pools: Vec<&SquidDelayPool> = config
        .delay_pools
        .iter()
        .filter(|pool| pool.enabled)
        .collect();
    let delay_needs_auth = enabled_delay_pools
        .iter()
        .any(|pool| pool.per_user || matches!(pool.scope, DelayPoolScope::Authenticated));
    let need_proxy_auth =
        !config.proxy_users.is_empty() || webfilter_needs_auth || delay_needs_auth;

    if need_proxy_auth {
        let _ = writeln!(
            out,
            "auth_param basic program {BASIC_NCSA_AUTH_PATH} {SQUID_USERS_PATH}"
        );
        let _ = writeln!(out, "auth_param basic children {}", config.auth_children);
        let _ = writeln!(
            out,
            "auth_param basic realm \"{}\"",
            escape_quoted(&config.auth_realm)
        );
        out.push_str("auth_param basic credentialsttl 2 hours\n");
    }

    let mut emitted_acl_lines: HashSet<String> = HashSet::new();
    if need_proxy_auth {
        write_acl_line(
            &mut out,
            &mut emitted_acl_lines,
            "acl wf_authenticated proxy_auth REQUIRED".to_string(),
        );
    }
    if !config.allowed_networks.is_empty() {
        let mut line = String::from("acl allowed_networks src");
        for net in &config.allowed_networks {
            let _ = write!(line, " {net}");
        }
        write_acl_line(&mut out, &mut emitted_acl_lines, line);
    }
    if !config.blocked_domains.is_empty() {
        let mut line = String::from("acl blocked_domains dstdomain");
        for domain in &config.blocked_domains {
            let value = if domain.starts_with('.') {
                domain.clone()
            } else {
                format!(".{domain}")
            };
            let _ = write!(line, " {value}");
        }
        write_acl_line(&mut out, &mut emitted_acl_lines, line);
        out.push_str("http_access deny blocked_domains\n");
    }
    if ssl_bump_enabled && !config.ssl_bump.no_bump_domains.is_empty() {
        let mut line = String::from("acl ssl_no_bump dstdomain");
        for domain in &config.ssl_bump.no_bump_domains {
            let value = if domain.starts_with('.') {
                domain.clone()
            } else {
                format!(".{domain}")
            };
            let _ = write!(line, " {value}");
        }
        write_acl_line(&mut out, &mut emitted_acl_lines, line);
    }
    write_acl_line(
        &mut out,
        &mut emitted_acl_lines,
        "acl SSL_ports port 443 563".to_string(),
    );
    write_acl_line(
        &mut out,
        &mut emitted_acl_lines,
        "acl Safe_ports port 80 443 563 21 70 210 280 488 591 777 1025-65535".to_string(),
    );
    write_acl_line(
        &mut out,
        &mut emitted_acl_lines,
        "acl CONNECT method CONNECT".to_string(),
    );
    if let Some(rules) = &webfilter_rules {
        for line in &rules.acl_lines {
            let trimmed = line.trim();
            if trimmed.is_empty() || !emitted_acl_lines.insert(trimmed.to_string()) {
                continue;
            }
            out.push_str(trimmed);
            out.push('\n');
        }
    }
    out.push_str("http_access deny !Safe_ports\n");
    out.push_str("http_access deny CONNECT !SSL_ports\n");
    if let Some(rules) = &webfilter_rules {
        append_rule_lines(&mut out, &rules.access_lines);
        append_rule_lines(&mut out, &rules.deny_info_lines);
        if let Some(directory) = &rules.error_directory {
            let _ = writeln!(out, "error_directory {directory}");
        }
        if matches!(rules.default_action, FilterAction::Deny) {
            out.push_str("http_access deny all\n");
        } else if !config.allowed_networks.is_empty() {
            if require_webfilter_auth {
                out.push_str("http_access allow allowed_networks wf_authenticated\n");
            } else {
                out.push_str("http_access allow allowed_networks\n");
            }
            out.push_str("http_access deny all\n");
        } else if require_webfilter_auth {
            out.push_str("http_access allow wf_authenticated\n");
            out.push_str("http_access deny all\n");
        } else {
            out.push_str("http_access deny all\n");
        }
    } else {
        if !config.allowed_networks.is_empty() {
            out.push_str("http_access allow allowed_networks\n");
        }
        out.push_str("http_access deny all\n");
    }
    out.push_str("http_reply_access allow all\n");
    out.push_str("icp_access deny all\n");
    if ssl_bump_enabled {
        if !config.ssl_bump.no_bump_domains.is_empty() {
            out.push_str("ssl_bump splice ssl_no_bump\n");
        }
        out.push_str("ssl_bump bump all\n");
    }
    if !enabled_delay_pools.is_empty() {
        let _ = writeln!(out, "delay_pools {}", enabled_delay_pools.len());
        for (index, pool) in enabled_delay_pools.iter().enumerate() {
            let pool_number = index + 1;
            let class = if pool.per_user { 4 } else { 1 };
            let _ = writeln!(out, "delay_class {pool_number} {class}");
            let max_bytes = kbit_to_bytes(pool.max_kbit);
            let restore_bytes = kbit_to_bytes(pool.restore_kbit);
            if pool.per_user {
                let _ = writeln!(
                    out,
                    "delay_parameters {pool_number} -1/-1 -1/-1 -1/-1 {max_bytes}/{restore_bytes}"
                );
            } else {
                let _ = writeln!(
                    out,
                    "delay_parameters {pool_number} {max_bytes}/{restore_bytes}"
                );
            }
            match pool.scope {
                DelayPoolScope::All => {
                    let _ = writeln!(out, "delay_access {pool_number} allow all");
                }
                DelayPoolScope::Authenticated => {
                    let _ = writeln!(out, "delay_access {pool_number} allow wf_authenticated");
                    let _ = writeln!(out, "delay_access {pool_number} deny all");
                }
            }
        }
    }
    if let Some(av) = antivirus.filter(|av| av.enabled) {
        out.push_str("icap_enable on\n");
        out.push_str("icap_preview_enable on\n");
        out.push_str("icap_preview_size 1024\n");
        let host = match av.icap_host {
            IpAddr::V4(addr) => addr.to_string(),
            IpAddr::V6(addr) => format!("[{addr}]"),
        };
        let bypass = if av.fail_open { "on" } else { "off" };
        let _ = writeln!(
            out,
            "icap_service av_req reqmod_precache bypass={bypass} icap://{host}:{}/{}",
            av.icap_port, av.icap_service
        );
        out.push_str("adaptation_access av_req allow all\n");
    }
    if !config.dns_nameservers.is_empty() {
        out.push_str("dns_nameservers");
        for server in &config.dns_nameservers {
            let _ = write!(out, " {server}");
        }
        out.push('\n');
    }
    out.push_str("coredump_dir /var/squid/cache\n");
    tracing::debug!(
        artifact = "squid.conf",
        transparent_interfaces = config.transparent_interfaces.len(),
        transparent_https_interfaces = config.transparent_https_interfaces.len(),
        blocked_domains = config.blocked_domains.len(),
        proxy_users = config.proxy_users.len(),
        ssl_bump = ssl_bump_enabled,
        delay_pools = enabled_delay_pools.len(),
        webfilter_rules = webfilter_rules
            .as_ref()
            .map_or(0, |rules| rules.acl_lines.len()
                + rules.access_lines.len()
                + rules.deny_info_lines.len()),
        antivirus = antivirus.is_some_and(|av| av.enabled),
        bytes = out.len(),
        "rendered squid configuration"
    );
    out
}

/// Render `squid.conf` without web filter or antivirus integration.
pub fn render_squid_conf(config: &SquidConfig) -> String {
    render_squid_conf_full(config, None, None)
}

/// Render the pf anchor that redirects port 80 (and port 443 when SSL bump is
/// enabled) on transparent interfaces to the local Squid listener.
pub fn render_squid_anchor(config: &SquidConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    let transparent_http = config.transparent_enabled();
    let transparent_https =
        config.ssl_bump.enabled && !config.transparent_https_interfaces.is_empty();
    if !transparent_http && !transparent_https {
        return out;
    }
    let listen_v6 = config.listen_address.is_ipv6();
    let matching: Vec<&str> = config
        .allowed_networks
        .iter()
        .filter(|net| {
            net.parse::<IpNet>()
                .map(|parsed| parsed.addr().is_ipv6() == listen_v6)
                .unwrap_or(false)
        })
        .map(String::as_str)
        .collect();
    if matching.is_empty() {
        return out;
    }
    let source = if matching.len() == 1 {
        matching[0].to_string()
    } else {
        format!("{{ {} }}", matching.join(", "))
    };
    let family = if listen_v6 { "inet6" } else { "inet" };
    if transparent_http {
        for iface in &config.transparent_interfaces {
            let _ = writeln!(
                out,
                "pass in quick on {iface} {family} proto tcp from {source} to any port 80 rdr-to {} port {}",
                config.listen_address, config.listen_port
            );
        }
    }
    if transparent_https {
        for iface in &config.transparent_https_interfaces {
            let _ = writeln!(
                out,
                "pass in quick on {iface} {family} proto tcp from {source} to any port 443 rdr-to {} port {}",
                config.listen_address, config.ssl_bump_port
            );
        }
    }
    tracing::debug!(
        artifact = "squid.anchor",
        transparent_interfaces = config.transparent_interfaces.len(),
        transparent_https_interfaces = config.transparent_https_interfaces.len(),
        bytes = out.len(),
        "rendered squid pf anchor"
    );
    out
}
