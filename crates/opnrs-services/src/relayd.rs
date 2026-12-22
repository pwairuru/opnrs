//! Relay daemon (`relayd(8)`) configuration model and renderer.
//!
//! The renderer targets OpenBSD 8.0 `relayd.conf(5)` syntax. Backends are
//! grouped by port into one table per relay so relayd can actually load
//! balance across hosts in a table instead of selecting only the first
//! single-host forward table.

use crate::util::{
    escape_quoted, valid_abs_path, valid_dns_name, valid_ifname, valid_safe_identifier,
    valid_usable_ip,
};
use ipnet::IpNet;
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RelaydProtocol {
    #[default]
    Http,
    Tcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RelaydRedirectProto {
    #[default]
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum RelaydMode {
    #[default]
    #[serde(rename = "roundrobin", alias = "round-robin")]
    RoundRobin,
    #[serde(rename = "hash")]
    Hash,
    #[serde(rename = "loadbalance", alias = "load-balance")]
    LoadBalance,
    #[serde(rename = "random")]
    Random,
    #[serde(rename = "source-hash", alias = "source_hash", alias = "sourcehash")]
    SourceHash,
    #[serde(rename = "least-states", alias = "least_states", alias = "leaststates")]
    LeastStates,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RelaydProxyProtocol {
    V1,
    V2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RelaydLogLevel {
    #[default]
    Brief,
    Verbose,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpExpect {
    Code(u16),
    Digest(String),
}

impl Default for HttpExpect {
    fn default() -> Self {
        HttpExpect::Code(200)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum RelaydCheck {
    #[default]
    None,
    Tcp,
    Icmp,
    Tls,
    Http {
        path: String,
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        expect: HttpExpect,
    },
    Https {
        path: String,
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        expect: HttpExpect,
    },
    Script {
        path: String,
    },
    Send {
        #[serde(default)]
        data: String,
        expect: String,
        #[serde(default)]
        tls: bool,
    },
    Binary {
        send: String,
        expect: String,
        #[serde(default)]
        tls: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaydBackend {
    pub address: IpAddr,
    pub port: u16,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaydRelay {
    pub name: String,
    pub listen_address: IpAddr,
    pub listen_port: u16,
    #[serde(default)]
    pub protocol: RelaydProtocol,
    pub backends: Vec<RelaydBackend>,
    #[serde(default)]
    pub check_path: Option<String>,
    #[serde(default)]
    pub mode: RelaydMode,
    #[serde(default)]
    pub mode_key: Option<String>,
    #[serde(default)]
    pub check: RelaydCheck,
    #[serde(default)]
    pub listen_tls: bool,
    #[serde(default)]
    pub forward_tls: bool,
    #[serde(default)]
    pub transparent: bool,
    #[serde(default)]
    pub retry: Option<u16>,
    #[serde(default)]
    pub proxy_protocol: Option<RelaydProxyProtocol>,
    #[serde(default)]
    pub session_timeout_secs: Option<u32>,
    #[serde(default)]
    pub table_disabled: bool,
    #[serde(default)]
    pub table_retry: Option<u16>,
    #[serde(default)]
    pub table_timeout_ms: Option<u32>,
    #[serde(default)]
    pub table_interval_secs: Option<u32>,
    #[serde(default)]
    pub demote_group: Option<String>,
    #[serde(default)]
    pub http_websockets: bool,
    #[serde(default)]
    pub http_headerlen: Option<u32>,
    #[serde(default = "default_true")]
    pub tcp_nodelay: bool,
    #[serde(default)]
    pub tcp_sack: bool,
    #[serde(default = "default_true")]
    pub tcp_splice: bool,
    #[serde(default)]
    pub tls_ciphers: Option<String>,
}

impl Default for RelaydRelay {
    fn default() -> Self {
        Self {
            name: String::new(),
            listen_address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            listen_port: 0,
            protocol: RelaydProtocol::default(),
            backends: Vec::new(),
            check_path: None,
            mode: RelaydMode::default(),
            mode_key: None,
            check: RelaydCheck::default(),
            listen_tls: false,
            forward_tls: false,
            transparent: false,
            retry: None,
            proxy_protocol: None,
            session_timeout_secs: None,
            table_disabled: false,
            table_retry: None,
            table_timeout_ms: None,
            table_interval_secs: None,
            demote_group: None,
            http_websockets: false,
            http_headerlen: None,
            tcp_nodelay: true,
            tcp_sack: false,
            tcp_splice: true,
            tls_ciphers: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaydRedirect {
    pub name: String,
    pub listen_address: IpAddr,
    pub listen_port: u16,
    #[serde(default)]
    pub proto: RelaydRedirectProto,
    #[serde(default)]
    pub backends: Vec<RelaydBackend>,
    #[serde(default)]
    pub pftag: Option<String>,
    #[serde(default)]
    pub session_timeout_secs: Option<u32>,
    #[serde(default)]
    pub sticky_address: bool,
    #[serde(default)]
    pub check: RelaydCheck,
    #[serde(default)]
    pub mode: RelaydMode,
    #[serde(default)]
    pub mode_key: Option<String>,
    #[serde(default)]
    pub table_disabled: bool,
    #[serde(default)]
    pub table_retry: Option<u16>,
    #[serde(default)]
    pub table_timeout_ms: Option<u32>,
    #[serde(default)]
    pub table_interval_secs: Option<u32>,
    #[serde(default)]
    pub demote_group: Option<String>,
    #[serde(default)]
    pub disabled: bool,
}

impl Default for RelaydRedirect {
    fn default() -> Self {
        Self {
            name: String::new(),
            listen_address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            listen_port: 0,
            proto: RelaydRedirectProto::default(),
            backends: Vec::new(),
            pftag: None,
            session_timeout_secs: None,
            sticky_address: false,
            check: RelaydCheck::default(),
            mode: RelaydMode::default(),
            mode_key: None,
            table_disabled: false,
            table_retry: None,
            table_timeout_ms: None,
            table_interval_secs: None,
            demote_group: None,
            disabled: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RelaydRouter {
    pub name: String,
    #[serde(default)]
    pub routes: Vec<IpNet>,
    #[serde(default)]
    pub gateways: Vec<RelaydBackend>,
    #[serde(default)]
    pub rtable: Option<u8>,
    #[serde(default)]
    pub rtlabel: Option<String>,
    #[serde(default)]
    pub check: RelaydCheck,
    #[serde(default)]
    pub mode: RelaydMode,
    #[serde(default)]
    pub mode_key: Option<String>,
    #[serde(default)]
    pub table_disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RelaydAgentx {
    #[serde(default)]
    pub context: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RelaydConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub relays: Vec<RelaydRelay>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
    #[serde(default)]
    pub interval_secs: Option<u32>,
    #[serde(default)]
    pub prefork: Option<u32>,
    #[serde(default)]
    pub log_level: Option<RelaydLogLevel>,
    #[serde(default)]
    pub log_state_changes: bool,
    #[serde(default)]
    pub log_host_checks: bool,
    #[serde(default)]
    pub log_connection_errors: bool,
    #[serde(default)]
    pub log_connection: bool,
    #[serde(default)]
    pub socket_path: Option<String>,
    #[serde(default)]
    pub agentx: Option<RelaydAgentx>,
    #[serde(default)]
    pub redirects: Vec<RelaydRedirect>,
    #[serde(default)]
    pub routers: Vec<RelaydRouter>,
}

fn valid_relay_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

fn valid_check_path(path: &str) -> bool {
    if !path.starts_with('/') {
        return false;
    }
    path.bytes().all(|b| {
        (0x21..=0x7e).contains(&b) && !matches!(b, b'"' | b'\'' | b'\\' | b';' | b'{' | b'}')
    })
}

fn valid_host_header(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.parse::<IpAddr>().is_ok() || valid_dns_name(host)
}

fn valid_hex_digest(digest: &str) -> bool {
    matches!(digest.len(), 32 | 40) && digest.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_check_string(value: &str, allow_empty: bool) -> bool {
    if value.is_empty() {
        return allow_empty;
    }
    value.len() <= 255
        && value
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && !matches!(b, b'"' | b'\\'))
}

fn valid_binary_hex(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 254
        && value.len().is_multiple_of(2)
        && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_mode_key(key: &str) -> bool {
    if let Some(hex) = key.strip_prefix("0x") {
        key.len() == 34 && hex.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        !key.is_empty()
            && key.len() <= 128
            && key.bytes().all(|b| {
                b.is_ascii_graphic()
                    && !matches!(b, b'"' | b'\'' | b'\\' | b'#' | b';' | b'{' | b'}' | b'`')
            })
    }
}

fn valid_rtlabel(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 31
        && label.bytes().all(|b| {
            (0x21..=0x7e).contains(&b)
                && !matches!(b, b'"' | b'\'' | b'\\' | b'#' | b';' | b'{' | b'}')
        })
}

fn valid_tls_ciphers(ciphers: &str) -> bool {
    !ciphers.is_empty()
        && ciphers.len() <= 767
        && ciphers.bytes().all(|b| {
            b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'\\' | b'#' | b';' | b'{' | b'}')
        })
}

fn valid_socket_path(path: &str) -> bool {
    valid_abs_path(path) && path.len() <= 103
}

fn validate_check(check: &RelaydCheck, base: &str, report: &mut ValidationReport) {
    match check {
        RelaydCheck::None | RelaydCheck::Tcp | RelaydCheck::Icmp | RelaydCheck::Tls => {}
        RelaydCheck::Http { path, host, expect } | RelaydCheck::Https { path, host, expect } => {
            if !valid_check_path(path) {
                report.error(
                    format!("{base}.path"),
                    "invalid_check_path",
                    format!("invalid HTTP check path: {path:?}"),
                );
            }
            if let Some(host) = host {
                if !valid_host_header(host) {
                    report.error(
                        format!("{base}.host"),
                        "invalid_check_host",
                        format!("invalid check host header: {host:?}"),
                    );
                }
            }
            match expect {
                HttpExpect::Code(code) => {
                    if !(100..=599).contains(code) {
                        report.error(
                            format!("{base}.expect"),
                            "invalid_check_code",
                            format!("HTTP check code must be between 100 and 599: {code}"),
                        );
                    }
                }
                HttpExpect::Digest(digest) => {
                    if !valid_hex_digest(digest) {
                        report.error(
                            format!("{base}.expect"),
                            "invalid_check_digest",
                            "HTTP check digest must be 32 (MD5) or 40 (SHA1) hex characters",
                        );
                    }
                }
            }
        }
        RelaydCheck::Script { path } => {
            if !valid_abs_path(path) {
                report.error(
                    format!("{base}.path"),
                    "invalid_check_script",
                    format!("invalid check script path: {path:?}"),
                );
            }
        }
        RelaydCheck::Send {
            data,
            expect,
            tls: _,
        } => {
            if !valid_check_string(data, true) {
                report.error(
                    format!("{base}.data"),
                    "invalid_check_send",
                    "check send data must be printable ASCII without quotes or backslashes",
                );
            }
            if !valid_check_string(expect, false) {
                report.error(
                    format!("{base}.expect"),
                    "invalid_check_expect",
                    "check send expect must be non-empty printable ASCII without quotes or backslashes",
                );
            }
        }
        RelaydCheck::Binary {
            send,
            expect,
            tls: _,
        } => {
            if !valid_binary_hex(send) {
                report.error(
                    format!("{base}.send"),
                    "invalid_check_binary",
                    "binary check send data must be non-empty even-length hexadecimal",
                );
            }
            if !valid_binary_hex(expect) {
                report.error(
                    format!("{base}.expect"),
                    "invalid_check_binary",
                    "binary check expect data must be non-empty even-length hexadecimal",
                );
            }
        }
    }
}

fn validate_mode_key(
    mode: RelaydMode,
    key: Option<&str>,
    allowed_modes: &[RelaydMode],
    base: &str,
    report: &mut ValidationReport,
) {
    if let Some(key) = key {
        if !allowed_modes.contains(&mode) {
            report.error(
                format!("{base}.mode_key"),
                "mode_key_not_supported",
                "mode key is only supported for hash, loadbalance and source-hash modes",
            );
        } else if !valid_mode_key(key) {
            report.error(
                format!("{base}.mode_key"),
                "invalid_mode_key",
                "mode key must be a 0x-prefixed 32-hex-digit key or a safe token",
            );
        }
    }
}

fn validate_table_interval(
    value: Option<u32>,
    global_interval: u32,
    path: &str,
    report: &mut ValidationReport,
) {
    if let Some(secs) = value {
        if secs == 0 || secs < global_interval || secs % global_interval != 0 {
            report.error(
                path,
                "invalid_table_interval",
                format!(
                    "table interval must be a positive multiple of the global interval ({global_interval}s)"
                ),
            );
        }
    }
}

fn validate_session_timeout(secs: Option<u32>, path: &str, report: &mut ValidationReport) {
    if let Some(secs) = secs {
        if secs == 0 || secs > i32::MAX as u32 {
            report.error(
                path,
                "invalid_session_timeout",
                "session timeout must be between 1 and 2147483647 seconds",
            );
        }
    }
}

impl RelaydConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if self.enabled
            && self.relays.is_empty()
            && self.redirects.is_empty()
            && self.routers.is_empty()
        {
            report.error(
                "relays",
                "relays_required",
                "at least one relay, redirect or router is required when relayd is enabled",
            );
        }

        let raw_interval = self.interval_secs.unwrap_or(10);
        let global_interval = raw_interval.max(1);
        if let Some(secs) = self.interval_secs {
            if secs == 0 || secs > 86400 {
                report.error(
                    "interval_secs",
                    "invalid_interval",
                    "check interval must be between 1 and 86400 seconds",
                );
            }
        }
        if let Some(ms) = self.timeout_ms {
            let max_ms = u64::from(raw_interval.max(1)) * 1000;
            if ms == 0 || u64::from(ms) > max_ms {
                report.error(
                    "timeout_ms",
                    "invalid_timeout",
                    "check timeout must be greater than 0 and not exceed the global interval",
                );
            }
        }
        if let Some(prefork) = self.prefork {
            if prefork == 0 || prefork > 32 {
                report.error(
                    "prefork",
                    "invalid_prefork",
                    "prefork relay count must be between 1 and 32",
                );
            }
        }
        if let Some(path) = &self.socket_path {
            if !valid_socket_path(path) {
                report.error(
                    "socket_path",
                    "invalid_socket_path",
                    "control socket path must be an absolute safe path of at most 103 characters",
                );
            }
        }
        if let Some(agentx) = &self.agentx {
            if let Some(context) = &agentx.context {
                if !valid_safe_identifier(context, 31) {
                    report.error(
                        "agentx.context",
                        "invalid_agentx_context",
                        "agentx context must be a safe token of at most 31 characters",
                    );
                }
            }
            if let Some(path) = &agentx.path {
                if !valid_socket_path(path) {
                    report.error(
                        "agentx.path",
                        "invalid_agentx_path",
                        "agentx socket path must be an absolute safe path of at most 103 characters",
                    );
                }
            }
        }

        let mut seen_relay_names: HashSet<&str> = HashSet::new();
        for (i, relay) in self.relays.iter().enumerate() {
            let base = format!("relays[{i}]");

            if !valid_relay_name(&relay.name) {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    format!(
                        "relay name must match ^[a-z][a-z0-9_]{{0,31}}$: {:?}",
                        relay.name
                    ),
                );
            }
            if !seen_relay_names.insert(relay.name.as_str()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    format!("duplicate relay name: {:?}", relay.name),
                );
            }

            if !valid_usable_ip(relay.listen_address) {
                report.error(
                    format!("{base}.listen_address"),
                    "invalid_listen_address",
                    format!(
                        "{} is not a usable unicast listen address",
                        relay.listen_address
                    ),
                );
            }

            if relay.listen_port == 0 {
                report.error(
                    format!("{base}.listen_port"),
                    "invalid_port",
                    "listen port must not be 0",
                );
            }

            if relay.backends.is_empty() {
                report.error(
                    format!("{base}.backends"),
                    "backends_required",
                    "at least one backend is required",
                );
            }
            let mut seen_backends: HashSet<(IpAddr, u16)> = HashSet::new();
            for (j, backend) in relay.backends.iter().enumerate() {
                if !valid_usable_ip(backend.address) {
                    report.error(
                        format!("{base}.backends[{j}].address"),
                        "invalid_backend_address",
                        format!(
                            "{} is not a usable unicast backend address",
                            backend.address
                        ),
                    );
                }
                if backend.port == 0 {
                    report.error(
                        format!("{base}.backends[{j}].port"),
                        "invalid_port",
                        "backend port must not be 0",
                    );
                }
                if backend.port != 0 && !seen_backends.insert((backend.address, backend.port)) {
                    report.error(
                        format!("{base}.backends[{j}]"),
                        "duplicate_backend",
                        "duplicate backend address and port in the same table",
                    );
                }
            }

            match (&relay.protocol, &relay.check_path) {
                (RelaydProtocol::Http, Some(path)) => {
                    if !valid_check_path(path) {
                        report.error(
                            format!("{base}.check_path"),
                            "invalid_check_path",
                            format!("invalid HTTP check path: {:?}", path),
                        );
                    }
                }
                (RelaydProtocol::Http, None) => {}
                (RelaydProtocol::Tcp, Some(_)) => {
                    report.error(
                        format!("{base}.check_path"),
                        "invalid_check_path",
                        "check_path is only supported for HTTP relays",
                    );
                }
                (RelaydProtocol::Tcp, None) => {}
            }
            validate_check(&relay.check, &format!("{base}.check"), &mut report);

            if relay.mode == RelaydMode::LeastStates {
                report.error(
                    format!("{base}.mode"),
                    "mode_not_supported",
                    "least-states mode is only supported by redirections",
                );
            }
            validate_mode_key(
                relay.mode,
                relay.mode_key.as_deref(),
                &[
                    RelaydMode::Hash,
                    RelaydMode::LoadBalance,
                    RelaydMode::SourceHash,
                ],
                &base,
                &mut report,
            );
            validate_session_timeout(
                relay.session_timeout_secs,
                &format!("{base}.session_timeout_secs"),
                &mut report,
            );
            if let Some(ms) = relay.table_timeout_ms {
                if ms == 0 || ms > 60_000 {
                    report.error(
                        format!("{base}.table_timeout_ms"),
                        "invalid_timeout",
                        "table timeout must be between 1 and 60000 milliseconds",
                    );
                }
            }
            validate_table_interval(
                relay.table_interval_secs,
                global_interval,
                &format!("{base}.table_interval_secs"),
                &mut report,
            );
            if let Some(group) = &relay.demote_group {
                if !valid_ifname(group) {
                    report.error(
                        format!("{base}.demote_group"),
                        "invalid_demote_group",
                        "demote group must match ^[a-z][a-z0-9_]{0,14}$",
                    );
                }
            }
            if let Some(headerlen) = relay.http_headerlen {
                if headerlen == 0 || headerlen > 131_072 {
                    report.error(
                        format!("{base}.http_headerlen"),
                        "invalid_http_headerlen",
                        "HTTP header length must be between 1 and 131072 bytes",
                    );
                }
            }
            if let Some(ciphers) = &relay.tls_ciphers {
                if !valid_tls_ciphers(ciphers) {
                    report.error(
                        format!("{base}.tls_ciphers"),
                        "invalid_tls_ciphers",
                        "TLS cipher string must be a non-empty safe token",
                    );
                }
            }
        }

        let mut seen_redirect_names: HashSet<&str> = HashSet::new();
        for (i, redirect) in self.redirects.iter().enumerate() {
            let base = format!("redirects[{i}]");

            if !valid_relay_name(&redirect.name) {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    format!(
                        "redirect name must match ^[a-z][a-z0-9_]{{0,31}}$: {:?}",
                        redirect.name
                    ),
                );
            }
            if !seen_redirect_names.insert(redirect.name.as_str()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    format!("duplicate redirect name: {:?}", redirect.name),
                );
            }
            if !valid_usable_ip(redirect.listen_address) {
                report.error(
                    format!("{base}.listen_address"),
                    "invalid_listen_address",
                    format!(
                        "{} is not a usable unicast listen address",
                        redirect.listen_address
                    ),
                );
            }
            if redirect.listen_port == 0 {
                report.error(
                    format!("{base}.listen_port"),
                    "invalid_port",
                    "listen port must not be 0",
                );
            }
            if redirect.backends.is_empty() {
                report.error(
                    format!("{base}.backends"),
                    "backends_required",
                    "at least one redirect backend is required",
                );
            }
            let mut seen_backends: HashSet<(IpAddr, u16)> = HashSet::new();
            let mut backend_ports: HashSet<u16> = HashSet::new();
            for (j, backend) in redirect.backends.iter().enumerate() {
                if !valid_usable_ip(backend.address) {
                    report.error(
                        format!("{base}.backends[{j}].address"),
                        "invalid_backend_address",
                        format!(
                            "{} is not a usable unicast backend address",
                            backend.address
                        ),
                    );
                }
                if backend.port == 0 {
                    report.error(
                        format!("{base}.backends[{j}].port"),
                        "invalid_port",
                        "backend port must not be 0",
                    );
                }
                if backend.port != 0 {
                    backend_ports.insert(backend.port);
                    if !seen_backends.insert((backend.address, backend.port)) {
                        report.error(
                            format!("{base}.backends[{j}]"),
                            "duplicate_backend",
                            "duplicate backend address and port in the same table",
                        );
                    }
                }
            }
            if backend_ports.len() > 1 {
                report.error(
                    format!("{base}.backends"),
                    "mixed_backend_ports",
                    "all redirect backends must use the same port",
                );
            }
            if matches!(redirect.check, RelaydCheck::None) {
                report.error(
                    format!("{base}.check"),
                    "check_required",
                    "a health check is required for redirections",
                );
            }
            validate_check(&redirect.check, &format!("{base}.check"), &mut report);
            match redirect.mode {
                RelaydMode::Hash | RelaydMode::LoadBalance => {
                    report.error(
                        format!("{base}.mode"),
                        "mode_not_supported",
                        "hash and loadbalance modes are only supported by relays",
                    );
                }
                _ => {}
            }
            validate_mode_key(
                redirect.mode,
                redirect.mode_key.as_deref(),
                &[RelaydMode::SourceHash],
                &base,
                &mut report,
            );
            if let Some(tag) = &redirect.pftag {
                if !valid_safe_identifier(tag, 63) {
                    report.error(
                        format!("{base}.pftag"),
                        "invalid_pftag",
                        "pftag must be a safe identifier of at most 63 characters",
                    );
                }
            }
            validate_session_timeout(
                redirect.session_timeout_secs,
                &format!("{base}.session_timeout_secs"),
                &mut report,
            );
            if let Some(ms) = redirect.table_timeout_ms {
                if ms == 0 || ms > 60_000 {
                    report.error(
                        format!("{base}.table_timeout_ms"),
                        "invalid_timeout",
                        "table timeout must be between 1 and 60000 milliseconds",
                    );
                }
            }
            validate_table_interval(
                redirect.table_interval_secs,
                global_interval,
                &format!("{base}.table_interval_secs"),
                &mut report,
            );
            if let Some(group) = &redirect.demote_group {
                if !valid_ifname(group) {
                    report.error(
                        format!("{base}.demote_group"),
                        "invalid_demote_group",
                        "demote group must match ^[a-z][a-z0-9_]{0,14}$",
                    );
                }
            }
        }

        let mut seen_router_names: HashSet<&str> = HashSet::new();
        for (i, router) in self.routers.iter().enumerate() {
            let base = format!("routers[{i}]");

            if !valid_relay_name(&router.name) {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    format!(
                        "router name must match ^[a-z][a-z0-9_]{{0,31}}$: {:?}",
                        router.name
                    ),
                );
            }
            if !seen_router_names.insert(router.name.as_str()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    format!("duplicate router name: {:?}", router.name),
                );
            }
            if router.routes.is_empty() {
                report.error(
                    format!("{base}.routes"),
                    "routes_required",
                    "at least one route is required",
                );
            }
            let mut seen_routes: HashSet<String> = HashSet::new();
            let mut route_family: Option<bool> = None;
            for (j, route) in router.routes.iter().enumerate() {
                let is_v4 = route.addr().is_ipv4();
                match route_family {
                    None => route_family = Some(is_v4),
                    Some(family) if family != is_v4 => {
                        report.error(
                            format!("{base}.routes[{j}]"),
                            "mixed_route_family",
                            "all routes in a router must use the same address family",
                        );
                    }
                    _ => {}
                }
                let canonical = format!("{}/{}", route.trunc().addr(), route.prefix_len());
                if !seen_routes.insert(canonical) {
                    report.error(
                        format!("{base}.routes[{j}]"),
                        "duplicate_route",
                        "duplicate route in router",
                    );
                }
            }
            if router.gateways.is_empty() {
                report.error(
                    format!("{base}.gateways"),
                    "gateways_required",
                    "at least one gateway is required",
                );
            }
            let mut seen_gateways: HashSet<IpAddr> = HashSet::new();
            let mut gateway_port: Option<u16> = None;
            let mut gateway_family: Option<bool> = None;
            for (j, gateway) in router.gateways.iter().enumerate() {
                if !valid_usable_ip(gateway.address) {
                    report.error(
                        format!("{base}.gateways[{j}].address"),
                        "invalid_gateway_address",
                        format!(
                            "{} is not a usable unicast gateway address",
                            gateway.address
                        ),
                    );
                }
                if gateway.port == 0 {
                    report.error(
                        format!("{base}.gateways[{j}].port"),
                        "invalid_port",
                        "gateway port must not be 0",
                    );
                }
                match gateway_port {
                    None => gateway_port = Some(gateway.port),
                    Some(port) if port != gateway.port => {
                        report.error(
                            format!("{base}.gateways"),
                            "mixed_gateway_ports",
                            "all router gateways must use the same port",
                        );
                    }
                    _ => {}
                }
                let is_v4 = gateway.address.is_ipv4();
                match gateway_family {
                    None => gateway_family = Some(is_v4),
                    Some(family) if family != is_v4 => {
                        report.error(
                            format!("{base}.gateways[{j}]"),
                            "mixed_gateway_family",
                            "all router gateways must use the same address family",
                        );
                    }
                    _ => {}
                }
                if !seen_gateways.insert(gateway.address) {
                    report.error(
                        format!("{base}.gateways[{j}]"),
                        "duplicate_gateway",
                        "duplicate gateway address in router table",
                    );
                }
            }
            if let (Some(routes_v4), Some(gateways_v4)) = (route_family, gateway_family) {
                if routes_v4 != gateways_v4 {
                    report.error(
                        format!("{base}.gateways"),
                        "gateway_family_mismatch",
                        "router gateways must use the same address family as the routes",
                    );
                }
            }
            if let Some(label) = &router.rtlabel {
                if !valid_rtlabel(label) {
                    report.error(
                        format!("{base}.rtlabel"),
                        "invalid_rtlabel",
                        "rtlabel must be a safe label of at most 31 characters",
                    );
                }
            }
            validate_check(&router.check, &format!("{base}.check"), &mut report);
            if router.mode == RelaydMode::LeastStates {
                report.error(
                    format!("{base}.mode"),
                    "mode_not_supported",
                    "least-states mode is only supported by redirections",
                );
            }
            validate_mode_key(
                router.mode,
                router.mode_key.as_deref(),
                &[
                    RelaydMode::Hash,
                    RelaydMode::LoadBalance,
                    RelaydMode::SourceHash,
                ],
                &base,
                &mut report,
            );
        }

        crate::util::log_validation("relayd", &report);
        report
    }

    pub fn render(&self) -> String {
        render_relayd_conf(self)
    }

    /// Alias for [`RelaydConfig::render`] mirroring the free function name.
    pub fn render_relayd_conf(&self) -> String {
        render_relayd_conf(self)
    }
}

fn effective_check(relay: &RelaydRelay) -> RelaydCheck {
    if !matches!(relay.check, RelaydCheck::None) {
        return relay.check.clone();
    }
    match (&relay.protocol, &relay.check_path) {
        (RelaydProtocol::Http, Some(path)) => RelaydCheck::Http {
            path: path.clone(),
            host: None,
            expect: HttpExpect::Code(200),
        },
        _ => RelaydCheck::None,
    }
}

fn relay_uses_table(relay: &RelaydRelay) -> bool {
    relay.backends.len() > 1
        || !matches!(effective_check(relay), RelaydCheck::None)
        || relay.mode != RelaydMode::RoundRobin
        || relay.mode_key.is_some()
        || relay.table_disabled
        || relay.table_retry.is_some()
        || relay.table_timeout_ms.is_some()
        || relay.table_interval_secs.is_some()
        || relay.demote_group.is_some()
}

fn grouped_backends(backends: &[RelaydBackend]) -> Vec<(u16, Vec<IpAddr>)> {
    let mut grouped: BTreeMap<u16, Vec<IpAddr>> = BTreeMap::new();
    for backend in backends {
        let entry = grouped.entry(backend.port).or_default();
        if !entry.contains(&backend.address) {
            entry.push(backend.address);
        }
    }
    grouped.into_iter().collect()
}

fn dedup_gateways(gateways: &[RelaydBackend]) -> Vec<IpAddr> {
    let mut addresses: Vec<IpAddr> = Vec::new();
    for gateway in gateways {
        if !addresses.contains(&gateway.address) {
            addresses.push(gateway.address);
        }
    }
    addresses
}

fn table_component(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn render_table_line(name: &str, disabled: bool, hosts: &[(IpAddr, Option<u16>)]) -> String {
    let mut line = format!(
        "table <{}>{} {{ ",
        name,
        if disabled { " disable" } else { "" }
    );
    let rendered_hosts: Vec<String> = hosts
        .iter()
        .map(|(address, retry)| match retry {
            Some(retry) => format!("{address} retry {retry}"),
            None => address.to_string(),
        })
        .collect();
    line.push_str(&rendered_hosts.join(", "));
    line.push_str(" }\n");
    line
}

fn render_mode(mode: RelaydMode) -> &'static str {
    match mode {
        RelaydMode::RoundRobin => "roundrobin",
        RelaydMode::Hash => "hash",
        RelaydMode::LoadBalance => "loadbalance",
        RelaydMode::Random => "random",
        RelaydMode::SourceHash => "source-hash",
        RelaydMode::LeastStates => "least-states",
    }
}

fn render_mode_key(key: &str) -> String {
    if key.starts_with("0x") {
        key.to_string()
    } else {
        format!("\"{}\"", escape_quoted(key))
    }
}

fn render_check_phrase(check: &RelaydCheck) -> Option<String> {
    match check {
        RelaydCheck::None => None,
        RelaydCheck::Tcp => Some("check tcp".to_string()),
        RelaydCheck::Icmp => Some("check icmp".to_string()),
        RelaydCheck::Tls => Some("check tls".to_string()),
        RelaydCheck::Http { path, host, expect } | RelaydCheck::Https { path, host, expect } => {
            let scheme = if matches!(check, RelaydCheck::Https { .. }) {
                "https"
            } else {
                "http"
            };
            let mut phrase = format!("check {scheme} \"{}\"", escape_quoted(path));
            if let Some(host) = host {
                if !host.is_empty() {
                    let _ = write!(phrase, " host \"{}\"", escape_quoted(host));
                }
            }
            match expect {
                HttpExpect::Code(code) => {
                    let _ = write!(phrase, " code {code}");
                }
                HttpExpect::Digest(digest) => {
                    let _ = write!(phrase, " digest \"{}\"", escape_quoted(digest));
                }
            }
            Some(phrase)
        }
        RelaydCheck::Script { path } => Some(format!("check script \"{}\"", escape_quoted(path))),
        RelaydCheck::Send { data, expect, tls } => {
            let mut phrase = String::from("check send ");
            if data.is_empty() {
                phrase.push_str("nothing");
            } else {
                let _ = write!(phrase, "\"{}\"", escape_quoted(data));
            }
            let _ = write!(phrase, " expect \"{}\"", escape_quoted(expect));
            if *tls {
                phrase.push_str(" tls");
            }
            Some(phrase)
        }
        RelaydCheck::Binary { send, expect, tls } => {
            let mut phrase = format!(
                "check binary send \"{}\" expect \"{}\"",
                escape_quoted(send),
                escape_quoted(expect)
            );
            if *tls {
                phrase.push_str(" tls");
            }
            Some(phrase)
        }
    }
}

fn render_globals(config: &RelaydConfig) -> Option<String> {
    let mut lines: Vec<String> = Vec::new();
    if let Some(interval) = config.interval_secs {
        lines.push(format!("interval {interval}"));
    }
    if let Some(timeout) = config.timeout_ms {
        lines.push(format!("timeout {timeout}"));
    }
    if let Some(prefork) = config.prefork {
        lines.push(format!("prefork {prefork}"));
    }
    if config.log_state_changes {
        lines.push("log state changes".to_string());
    }
    if config.log_host_checks {
        lines.push("log host checks".to_string());
    }
    if config.log_connection {
        lines.push("log connection".to_string());
    }
    if config.log_connection_errors {
        lines.push("log connection errors".to_string());
    }
    if let Some(level) = config.log_level {
        let name = match level {
            RelaydLogLevel::Brief => "brief",
            RelaydLogLevel::Verbose => "verbose",
        };
        lines.push(format!("log level {name}"));
    }
    if let Some(path) = &config.socket_path {
        lines.push(format!("socket \"{}\"", escape_quoted(path)));
    }
    if let Some(agentx) = &config.agentx {
        let mut line = String::from("agentx");
        if let Some(context) = &agentx.context {
            let _ = write!(line, " context \"{}\"", escape_quoted(context));
        }
        if let Some(path) = &agentx.path {
            let _ = write!(line, " path \"{}\"", escape_quoted(path));
        }
        lines.push(line);
    }
    if lines.is_empty() {
        None
    } else {
        let mut out = String::new();
        for line in lines {
            let _ = writeln!(out, "{line}");
        }
        Some(out)
    }
}

fn render_protocol_block(relay: &RelaydRelay) -> String {
    let mut out = String::new();
    let protocol_name = escape_quoted(&format!("opnrs_{}", relay.name));
    match relay.protocol {
        RelaydProtocol::Http => {
            let _ = writeln!(out, "http protocol \"{protocol_name}\" {{");
            out.push_str("    match header set \"X-Forwarded-For\" value \"$REMOTE_ADDR\"\n");
            if let Some(headerlen) = relay.http_headerlen {
                let _ = writeln!(out, "    http headerlen {headerlen}");
            }
            if relay.http_websockets {
                out.push_str("    http websockets\n");
            }
        }
        RelaydProtocol::Tcp => {
            let _ = writeln!(out, "protocol \"{protocol_name}\" {{");
        }
    }
    if relay.tcp_nodelay {
        out.push_str("    tcp nodelay\n");
    }
    if relay.tcp_sack {
        out.push_str("    tcp sack\n");
    }
    if !relay.tcp_splice {
        out.push_str("    tcp no splice\n");
    }
    if let Some(ciphers) = &relay.tls_ciphers {
        let _ = writeln!(out, "    tls ciphers \"{}\"", escape_quoted(ciphers));
    }
    out.push_str("}\n");
    out
}

fn render_relay_block(relay: &RelaydRelay) -> String {
    let mut out = String::new();
    let name = escape_quoted(&relay.name);
    let _ = writeln!(out, "relay \"{name}\" {{");
    let _ = writeln!(
        out,
        "    listen on {} port {}{}",
        relay.listen_address,
        relay.listen_port,
        if relay.listen_tls { " tls" } else { "" }
    );
    let protocol_name = escape_quoted(&format!("opnrs_{}", relay.name));
    let _ = writeln!(out, "    protocol \"{protocol_name}\"");
    if let Some(timeout) = relay.session_timeout_secs {
        let _ = writeln!(out, "    session timeout {timeout}");
    }

    let prefix = format!(
        "{}{}",
        if relay.transparent {
            "transparent "
        } else {
            ""
        },
        "forward "
    );
    let with_tls = if relay.forward_tls { "with tls " } else { "" };
    let proxy = match relay.proxy_protocol {
        Some(RelaydProxyProtocol::V1) => " proxy-protocol v1",
        Some(RelaydProxyProtocol::V2) => " proxy-protocol v2",
        None => "",
    };

    if relay_uses_table(relay) {
        let check = render_check_phrase(&effective_check(relay));
        for (port, _backends) in grouped_backends(&relay.backends) {
            let table_name = format!("opnrs_{}_{}", table_component(&relay.name), port);
            let mut line = format!(
                "    {prefix}{with_tls}to <{table_name}> port {port} mode {}",
                render_mode(relay.mode)
            );
            if let Some(key) = &relay.mode_key {
                let _ = write!(line, " {}", render_mode_key(key));
            }
            if let Some(check) = &check {
                let _ = write!(line, " {check}");
            }
            if let Some(ms) = relay.table_timeout_ms {
                let _ = write!(line, " timeout {ms}");
            }
            if let Some(group) = &relay.demote_group {
                let _ = write!(line, " demote \"{}\"", escape_quoted(group));
            }
            if let Some(interval) = relay.table_interval_secs {
                let _ = write!(line, " interval {interval}");
            }
            let _ = writeln!(line, "{proxy}");
            out.push_str(&line);
        }
    } else {
        for backend in &relay.backends {
            let mut line = format!(
                "    {prefix}{with_tls}to {} port {}",
                backend.address, backend.port
            );
            if let Some(retry) = relay.retry {
                let _ = write!(line, " retry {retry}");
            }
            let _ = writeln!(line, "{proxy}");
            out.push_str(&line);
        }
    }
    out.push_str("}\n");
    out
}

fn render_redirect_block(redirect: &RelaydRedirect) -> String {
    let mut out = String::new();
    let name = escape_quoted(&redirect.name);
    let _ = writeln!(out, "redirect \"{name}\" {{");
    let proto = match redirect.proto {
        RelaydRedirectProto::Tcp => "tcp",
        RelaydRedirectProto::Udp => "udp",
    };
    let _ = writeln!(
        out,
        "    listen on {} {proto} port {}",
        redirect.listen_address, redirect.listen_port
    );
    if redirect.disabled {
        out.push_str("    disable\n");
    }
    if redirect.sticky_address {
        out.push_str("    sticky-address\n");
    }
    if let Some(tag) = &redirect.pftag {
        let _ = writeln!(out, "    pftag \"{}\"", escape_quoted(tag));
    }
    if let Some(timeout) = redirect.session_timeout_secs {
        let _ = writeln!(out, "    session timeout {timeout}");
    }
    let check = render_check_phrase(&redirect.check);
    for (port, _backends) in grouped_backends(&redirect.backends) {
        let table_name = format!("opnrs_rdr_{}_{}", table_component(&redirect.name), port);
        let mut line = format!(
            "    forward to <{table_name}> port {port} mode {}",
            render_mode(redirect.mode)
        );
        if let Some(key) = &redirect.mode_key {
            let _ = write!(line, " {}", render_mode_key(key));
        }
        if let Some(check) = &check {
            let _ = write!(line, " {check}");
        }
        if let Some(ms) = redirect.table_timeout_ms {
            let _ = write!(line, " timeout {ms}");
        }
        if let Some(group) = &redirect.demote_group {
            let _ = write!(line, " demote \"{}\"", escape_quoted(group));
        }
        if let Some(interval) = redirect.table_interval_secs {
            let _ = write!(line, " interval {interval}");
        }
        line.push('\n');
        out.push_str(&line);
    }
    out.push_str("}\n");
    out
}

fn render_router_block(router: &RelaydRouter) -> String {
    let mut out = String::new();
    let name = escape_quoted(&router.name);
    let _ = writeln!(out, "router \"{name}\" {{");
    for route in &router.routes {
        let _ = writeln!(
            out,
            "    route {}/{}",
            route.trunc().addr(),
            route.prefix_len()
        );
    }
    if let Some(rtable) = router.rtable {
        let _ = writeln!(out, "    rtable {rtable}");
    }
    if let Some(label) = &router.rtlabel {
        let _ = writeln!(out, "    rtlabel \"{}\"", escape_quoted(label));
    }
    let gateway_port = router.gateways.first().map(|g| g.port).unwrap_or(0);
    let table_name = format!(
        "opnrs_rt_{}_{}",
        table_component(&router.name),
        gateway_port
    );
    let mut line = format!(
        "    forward to <{table_name}> port {gateway_port} mode {}",
        render_mode(router.mode)
    );
    if let Some(key) = &router.mode_key {
        let _ = write!(line, " {}", render_mode_key(key));
    }
    if let Some(check) = render_check_phrase(&router.check) {
        let _ = write!(line, " {check}");
    }
    line.push('\n');
    out.push_str(&line);
    out.push_str("}\n");
    out
}

/// Render an OpenBSD `relayd.conf(5)` file.
///
/// Backends for a relay are grouped by port into one table
/// `table <opnrs_<relay>_<port>> { ip1, ip2 }` so relayd's load balancing
/// modes operate over the full set of hosts. A single-backend relay with no
/// table options, non-default mode or check keeps the direct
/// `forward to address` form. OpenBSD `relayd.conf(5)` only accepts `retry`
/// on direct forwards and as a per-host table attribute, so table retries are
/// rendered inside the table host entries. Global settings are emitted before
/// any table definitions, as required by `relayd.conf(5)`.
pub fn render_relayd_conf(config: &RelaydConfig) -> String {
    let mut blocks: Vec<String> = Vec::new();

    if let Some(globals) = render_globals(config) {
        blocks.push(globals);
    }

    let mut table_lines = String::new();
    for relay in &config.relays {
        if !relay_uses_table(relay) {
            continue;
        }
        let retry = relay.table_retry.or(relay.retry);
        for (port, addresses) in grouped_backends(&relay.backends) {
            let hosts: Vec<(IpAddr, Option<u16>)> = addresses
                .into_iter()
                .map(|address| (address, retry))
                .collect();
            table_lines.push_str(&render_table_line(
                &format!("opnrs_{}_{}", table_component(&relay.name), port),
                relay.table_disabled,
                &hosts,
            ));
        }
    }
    for redirect in &config.redirects {
        for (port, addresses) in grouped_backends(&redirect.backends) {
            let hosts: Vec<(IpAddr, Option<u16>)> = addresses
                .into_iter()
                .map(|address| (address, redirect.table_retry))
                .collect();
            table_lines.push_str(&render_table_line(
                &format!("opnrs_rdr_{}_{}", table_component(&redirect.name), port),
                redirect.table_disabled,
                &hosts,
            ));
        }
    }
    for router in &config.routers {
        let gateway_port = router.gateways.first().map(|g| g.port).unwrap_or(0);
        let hosts: Vec<(IpAddr, Option<u16>)> = dedup_gateways(&router.gateways)
            .into_iter()
            .map(|address| (address, None))
            .collect();
        if !hosts.is_empty() {
            table_lines.push_str(&render_table_line(
                &format!(
                    "opnrs_rt_{}_{}",
                    table_component(&router.name),
                    gateway_port
                ),
                router.table_disabled,
                &hosts,
            ));
        }
    }
    if !table_lines.is_empty() {
        blocks.push(table_lines);
    }

    for redirect in &config.redirects {
        blocks.push(render_redirect_block(redirect));
    }
    for relay in &config.relays {
        blocks.push(render_protocol_block(relay));
        blocks.push(render_relay_block(relay));
    }
    for router in &config.routers {
        blocks.push(render_router_block(router));
    }

    let mut out = String::from("# Managed by opnrs - do not edit\n");
    out.push_str(&blocks.join("\n"));

    let backends: usize = config
        .relays
        .iter()
        .map(|relay| relay.backends.len())
        .sum::<usize>()
        + config
            .redirects
            .iter()
            .map(|redirect| redirect.backends.len())
            .sum::<usize>()
        + config
            .routers
            .iter()
            .map(|router| router.gateways.len())
            .sum::<usize>();
    tracing::debug!(
        artifact = "relayd.conf",
        relays = config.relays.len(),
        redirects = config.redirects.len(),
        routers = config.routers.len(),
        backends = backends,
        bytes = out.len(),
        "rendered relayd configuration"
    );
    out
}
