//! Structured validation for the complete pf configuration.
//!
//! [`validate_firewall`] is the single entry point; the inherent `validate`
//! methods on [`FirewallConfig`] and [`NatConfig`] simply call it with the
//! relevant defaults. Issues use dotted paths into the configuration tree,
//! for example `aliases[0].name`, `schedules[0].start_time`,
//! `rules[2].source.address`, `nat.port_forwards[0].destination_port`,
//! `nat.outbound[1].target` or `settings.timeouts.tcp.established`.
//!
//! ## Issue codes
//!
//! Common codes include `duplicate_id`, `invalid_interface`,
//! `invalid_alias_name`, `reserved_alias_name`, `duplicate_alias_name`,
//! `duplicate_alias_name_case_insensitive`, `empty_alias_content`,
//! `invalid_alias_entry`, `invalid_schedule_name`, `empty_schedule_days`,
//! `duplicate_schedule_day`, `invalid_time`, `invalid_time_range`,
//! `unknown_alias`, `alias_disabled`, `wrong_alias_kind`, `invalid_address`,
//! `address_family_mismatch`, `invalid_port`, `invalid_protocol`,
//! `invalid_family`, `port_protocol_mismatch`, `invalid_icmp_type`,
//! `icmp_type_protocol_mismatch`, `protocol_family_mismatch`, `empty_tcp_flags`,
//! `tcp_flags_protocol_mismatch`, `state_not_allowed`, `unknown_schedule`,
//! `duplicate_port_forward`, `label_too_long`, `label_invalid_chars`,
//! `description_too_long`, `description_invalid_chars`, `invalid_limit`,
//! `invalid_timeout_key`, `invalid_timeout_value`, `invalid_gateway_name`,
//! `invalid_reply_to_name`, `conflicting_gateway_reply_to`,
//! `pflow_requires_state`, `state_option_requires_state`,
//! `source_track_incompatible`, `invalid_overload_table`,
//! `reserved_overload_table`, `overload_table_conflicts_alias`,
//! `overload_requires_limit`, `overload_flush_without_table`,
//! `invalid_delay`, `invalid_prio`,
//! `invalid_limiter_name`, `duplicate_limiter_name`,
//! `duplicate_limiter_name_case_insensitive`, `invalid_limiter_id`,
//! `invalid_rate`, `invalid_entries`, `invalid_mask`, `invalid_prefix`,
//! `prefix_length_mismatch`, `unknown_limiter`, `wrong_limiter_kind`,
//! `limiter_not_allowed`, `conflicting_interface_rdomain`,
//! `invalid_queue_name`, `reserved_queue_name`, `duplicate_queue_name`,
//! `duplicate_queue_name_case_insensitive`, `invalid_bandwidth`,
//! `invalid_bandwidth_range`, `invalid_burst`, `invalid_flows`,
//! `invalid_qlimit`, `invalid_queue_parent`, `unknown_queue_parent`,
//! `queue_parent_self`, `queue_parent_cycle`, `child_queue_interface`,
//! `queue_interface_mismatch`, `missing_default_queue`,
//! `duplicate_default_queue`, `duplicate_root_queue`,
//! `default_queue_not_leaf`, `invalid_shaping_policy_name`,
//! `duplicate_shaping_policy_name`,
//! `duplicate_shaping_policy_name_case_insensitive`, `queue_name_collision`,
//! `empty_shaping_sources`, `invalid_shaping_source`, `unknown_queue`.

use crate::alias::{
    is_pf_reserved_word, is_valid_alias_name, is_valid_host_entry, is_valid_interface_name,
    is_valid_limiter_name, is_valid_network_entry, is_valid_port_entry, is_valid_schedule_name,
    is_valid_url_entry, parse_cidr,
};
use crate::model::{
    shaping_source_family, Action, AddressFamily, AddressSpec, Alias, AliasKind, Endpoint,
    FilterRule, FirewallConfig, OverloadFlush, PfSettings, PortSpec, Protocol, RateSpec, Schedule,
    ShaperClass, ShapingScope, SourceLimiter, SourceTrack, StateMode, TrafficQueue,
    TrafficShapingConfig,
};
use crate::nat::{NatConfig, Nptv6Rule, OneToOneNat, OutboundRule, OutboundTarget, PortForward};
use opnrs_core::ValidationReport;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

/// Timeout keys accepted by `set timeout <key> <value>`.
const ALLOWED_TIMEOUTS: &[&str] = &[
    "tcp.first",
    "tcp.opening",
    "tcp.established",
    "tcp.closing",
    "tcp.finwait",
    "tcp.closed",
    "udp.first",
    "udp.single",
    "udp.multiple",
    "icmp.first",
    "icmp.error",
    "other.first",
    "other.single",
    "other.multiple",
    "frag",
    "interval",
    "src.track",
];

/// ICMPv4 types accepted by `icmp-type <t>`.
const ALLOWED_ICMP_TYPES: &[&str] = &[
    "echoreq",
    "echorep",
    "unreach",
    "timex",
    "paramprob",
    "routeradv",
    "routersol",
    "redir",
    "needfrag",
    "ttlzero",
    "ttlrepl",
    "squench",
];

/// ICMPv6 types accepted by `icmp6-type <t>`.
const ALLOWED_ICMP6_TYPES: &[&str] = &[
    "echoreq",
    "echorep",
    "unreach",
    "timex",
    "paramprob",
    "toobig",
    "neighbrsol",
    "neighbradv",
    "routeradv",
    "routersol",
    "redir",
];

/// Maximum length of a description field.
const MAX_DESCRIPTION_LEN: usize = 256;
/// Maximum length of a rule label.
const MAX_LABEL_LEN: usize = 63;

/// Validate a complete firewall and NAT configuration.
///
/// Invalid configurations log a warning with error and warning counts plus
/// section counts. Valid configurations log a debug summary with the same
/// counts. NAT rules share this summary through `validate_firewall`.
pub fn validate_firewall(fw: &FirewallConfig, nat: &NatConfig) -> ValidationReport {
    let mut report = ValidationReport::new();
    validate_settings(&fw.settings, &mut report);
    validate_aliases(&fw.aliases, &mut report);
    validate_schedules(&fw.schedules, &mut report);
    validate_traffic_shaping(&fw.traffic_shaping, &mut report);

    let aliases = AliasResolver::new(&fw.aliases);
    let schedule_names: HashSet<&str> = fw.schedules.iter().map(|s| s.name.as_str()).collect();
    let limiters = LimiterResolver::new(&fw.traffic_shaping);
    let queues = QueueResolver::new(&fw.traffic_shaping);
    let class_names: HashSet<&str> = fw
        .traffic_shaping
        .classes
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    validate_rules(
        &fw.rules,
        &aliases,
        &schedule_names,
        &limiters,
        &queues,
        &class_names,
        &mut report,
    );
    validate_port_forwards(&nat.port_forwards, &aliases, &mut report);
    validate_outbound_rules(&nat.outbound, &aliases, &mut report);
    validate_one_to_one(&nat.one_to_one, &aliases, &mut report);
    validate_nptv6(&nat.nptv6, &aliases, &mut report);

    let errors = report.error_count();
    let warnings = report.warning_count();
    let outbound_mode = nat.mode.as_str();
    let state_limiters = fw.traffic_shaping.state_limiters.len();
    let source_limiters = fw.traffic_shaping.source_limiters.len();
    let traffic_queues = fw.traffic_shaping.queues.len();
    let shaping_policies = fw.traffic_shaping.policies.len();
    let overload_tables = fw
        .rules
        .iter()
        .filter(|rule| rule.enabled && rule.overload_table.is_some())
        .count();
    if errors > 0 {
        tracing::warn!(
            event = "pf.validation_failed",
            errors = errors,
            warnings = warnings,
            rules = fw.rules.len(),
            aliases = fw.aliases.len(),
            schedules = fw.schedules.len(),
            state_limiters = state_limiters,
            source_limiters = source_limiters,
            traffic_queues = traffic_queues,
            shaping_policies = shaping_policies,
            overload_tables = overload_tables,
            port_forwards = nat.port_forwards.len(),
            outbound = nat.outbound.len(),
            one_to_one = nat.one_to_one.len(),
            nptv6 = nat.nptv6.len(),
            outbound_mode = outbound_mode,
            "pf configuration validation failed"
        );
    } else {
        tracing::debug!(
            event = "pf.validation_passed",
            warnings = warnings,
            rules = fw.rules.len(),
            aliases = fw.aliases.len(),
            schedules = fw.schedules.len(),
            state_limiters = state_limiters,
            source_limiters = source_limiters,
            traffic_queues = traffic_queues,
            shaping_policies = shaping_policies,
            overload_tables = overload_tables,
            port_forwards = nat.port_forwards.len(),
            outbound = nat.outbound.len(),
            one_to_one = nat.one_to_one.len(),
            nptv6 = nat.nptv6.len(),
            outbound_mode = outbound_mode,
            "pf configuration validated"
        );
    }
    report
}

impl FirewallConfig {
    /// Validate settings, aliases, schedules and filter rules (without NAT).
    pub fn validate(&self) -> ValidationReport {
        validate_firewall(self, &NatConfig::default())
    }

    /// Validate this firewall together with a NAT configuration.
    pub fn validate_with_nat(&self, nat: &NatConfig) -> ValidationReport {
        validate_firewall(self, nat)
    }
}

impl NatConfig {
    /// Validate NAT rules in isolation (no aliases are in scope).
    ///
    /// The validation result is logged by [`validate_firewall`] with port
    /// forward and outbound rule counts.
    pub fn validate(&self) -> ValidationReport {
        validate_firewall(&FirewallConfig::default(), self)
    }

    /// Validate NAT rules with the aliases of `fw` in scope.
    ///
    /// The validation result is logged by [`validate_firewall`] with port
    /// forward and outbound rule counts.
    pub fn validate_with(&self, fw: &FirewallConfig) -> ValidationReport {
        validate_firewall(fw, self)
    }
}

/// Exact-name alias lookup used while validating references. PF table names
/// are case-sensitive, so accepting a differently-cased reference in
/// validation would render a table name that does not exist at runtime.
struct AliasResolver<'a> {
    exact: HashMap<&'a str, &'a Alias>,
    folded: HashMap<String, &'a Alias>,
}

impl<'a> AliasResolver<'a> {
    fn new(aliases: &'a [Alias]) -> Self {
        let mut exact = HashMap::new();
        let mut folded = HashMap::new();
        for alias in aliases {
            exact.entry(alias.name.as_str()).or_insert(alias);
            folded
                .entry(alias.name.to_ascii_lowercase())
                .or_insert(alias);
        }
        AliasResolver { exact, folded }
    }

    fn find(&self, name: &str) -> Option<&'a Alias> {
        self.exact.get(name).copied()
    }

    /// Case-insensitive alias lookup used for overload table collision checks.
    fn find_case_insensitive(&self, name: &str) -> Option<&'a Alias> {
        self.folded.get(&name.to_ascii_lowercase()).copied()
    }
}

/// Exact-name limiter lookup used while validating rule limiter references.
struct LimiterResolver<'a> {
    state: HashSet<&'a str>,
    source: HashSet<&'a str>,
}

impl<'a> LimiterResolver<'a> {
    fn new(shaping: &'a TrafficShapingConfig) -> Self {
        LimiterResolver {
            state: shaping
                .state_limiters
                .iter()
                .map(|limiter| limiter.name.as_str())
                .collect(),
            source: shaping
                .source_limiters
                .iter()
                .map(|limiter| limiter.name.as_str())
                .collect(),
        }
    }
}

/// Exact-name queue lookup used while validating rule queue references.
struct QueueResolver {
    names: HashSet<String>,
}

impl QueueResolver {
    fn new(shaping: &TrafficShapingConfig) -> Self {
        let mut names: HashSet<String> = shaping
            .queues
            .iter()
            .map(|queue| queue.name.clone())
            .collect();
        for policy in &shaping.policies {
            if policy.enabled {
                names.insert(policy.queue_name());
            }
        }
        QueueResolver { names }
    }

    fn contains(&self, name: &str) -> bool {
        self.names.contains(name)
    }
}

/// Validate a free-form description: at most 256 chars and no control chars
/// (including newlines).
pub(crate) fn validate_description(description: &str, path: &str, report: &mut ValidationReport) {
    if description.chars().count() > MAX_DESCRIPTION_LEN {
        report.error(
            path,
            "description_too_long",
            format!("description must be at most {MAX_DESCRIPTION_LEN} characters"),
        );
    }
    if description.chars().any(char::is_control) {
        report.error(
            path,
            "description_invalid_chars",
            "description must not contain control characters",
        );
    }
}

fn validate_label(label: &str, path: &str, report: &mut ValidationReport) {
    if label.chars().count() > MAX_LABEL_LEN {
        report.error(
            path,
            "label_too_long",
            format!("label must be at most {MAX_LABEL_LEN} characters"),
        );
    }
    if label.chars().any(|c| c.is_control() || c == '"') {
        report.error(
            path,
            "label_invalid_chars",
            "label must not contain quotes or control characters",
        );
    }
}

fn validate_settings(settings: &PfSettings, report: &mut ValidationReport) {
    for (i, iface) in settings.skip_interfaces.iter().enumerate() {
        if !is_valid_interface_name(iface) {
            report.error(
                format!("settings.skip_interfaces[{i}]"),
                "invalid_interface",
                format!("invalid interface name `{iface}`"),
            );
        }
    }
    let limits = [
        ("limit_states", settings.limit_states),
        ("limit_src_nodes", settings.limit_src_nodes),
        ("limit_frags", settings.limit_frags),
        ("limit_tables", settings.limit_tables),
        ("limit_table_entries", settings.limit_table_entries),
        ("limit_anchors", settings.limit_anchors),
        ("limit_pktdelay_pkts", settings.limit_pktdelay_pkts),
    ];
    for (field, value) in limits {
        if value == Some(0) {
            report.error(
                format!("settings.{field}"),
                "invalid_limit",
                format!("{field} must be at least 1"),
            );
        }
    }
    if let Some(iface) = &settings.log_interface {
        if !is_valid_interface_name(iface) {
            report.error(
                "settings.log_interface",
                "invalid_interface",
                format!("invalid interface name `{iface}`"),
            );
        }
    }
    for (key, value) in &settings.timeouts {
        let path = format!("settings.timeouts.{key}");
        if !ALLOWED_TIMEOUTS.contains(&key.as_str()) {
            report.error(
                &path,
                "invalid_timeout_key",
                format!("unknown timeout key `{key}`"),
            );
        }
        if *value == 0 || *value > 86_400 {
            report.error(
                &path,
                "invalid_timeout_value",
                format!("timeout `{key}` must be between 1 and 86400"),
            );
        }
    }
}

fn validate_rate(rate: &Option<RateSpec>, path: &str, report: &mut ValidationReport) {
    if let Some(rate) = rate {
        if rate.count == 0 {
            report.error(
                format!("{path}.count"),
                "invalid_rate",
                "rate count must be at least 1",
            );
        }
        if rate.seconds == 0 {
            report.error(
                format!("{path}.seconds"),
                "invalid_rate",
                "rate seconds must be at least 1",
            );
        }
    }
}

struct LimiterRegistry {
    ids: HashMap<u8, String>,
    names_exact: HashMap<String, String>,
    names_folded: HashMap<String, String>,
}

impl LimiterRegistry {
    fn new() -> Self {
        LimiterRegistry {
            ids: HashMap::new(),
            names_exact: HashMap::new(),
            names_folded: HashMap::new(),
        }
    }

    fn validate_identity(
        &mut self,
        name: &str,
        id: u8,
        base: &str,
        kind: &str,
        report: &mut ValidationReport,
    ) {
        let name_path = format!("{base}.name");
        if !is_valid_limiter_name(name) {
            report.error(
                &name_path,
                "invalid_limiter_name",
                format!("limiter name `{name}` must match ^[A-Za-z][A-Za-z0-9_-]{{0,30}}$"),
            );
        }
        let lowered = name.to_ascii_lowercase();
        if let Some(prev) = self.names_exact.get(name) {
            report.error(
                &name_path,
                "duplicate_limiter_name",
                format!("limiter name `{name}` duplicates {prev}"),
            );
        } else if let Some(prev) = self.names_folded.get(&lowered) {
            report.error(
                &name_path,
                "duplicate_limiter_name_case_insensitive",
                format!("limiter name `{name}` conflicts case-insensitively with {prev}"),
            );
        }
        self.names_exact.insert(name.to_string(), base.to_string());
        self.names_folded.insert(lowered, base.to_string());

        let id_path = format!("{base}.id");
        if id == 0 {
            report.error(
                &id_path,
                "invalid_limiter_id",
                format!("{kind} limiter id must be between 1 and 255"),
            );
        }
        if let Some(prev) = self.ids.get(&id) {
            report.error(
                &id_path,
                "duplicate_id",
                format!("limiter id {id} duplicates {prev}"),
            );
        } else {
            self.ids.insert(id, base.to_string());
        }
    }
}

fn validate_traffic_shaping(shaping: &TrafficShapingConfig, report: &mut ValidationReport) {
    let mut registry = LimiterRegistry::new();

    for (i, limiter) in shaping.state_limiters.iter().enumerate() {
        let base = format!("traffic_shaping.state_limiters[{i}]");
        registry.validate_identity(&limiter.name, limiter.id, &base, "state", report);
        if limiter.limit == 0 {
            report.error(
                format!("{base}.limit"),
                "invalid_limit",
                "state limiter limit must be at least 1",
            );
        }
        validate_rate(&limiter.rate, &format!("{base}.rate"), report);
        validate_description(&limiter.description, &format!("{base}.description"), report);
    }

    for (i, limiter) in shaping.source_limiters.iter().enumerate() {
        let base = format!("traffic_shaping.source_limiters[{i}]");
        registry.validate_identity(&limiter.name, limiter.id, &base, "source", report);
        validate_source_limiter_limits(limiter, &base, report);
        validate_description(&limiter.description, &format!("{base}.description"), report);
    }

    let mut class_names: HashSet<String> = HashSet::new();
    for (i, class) in shaping.classes.iter().enumerate() {
        let base = format!("traffic_shaping.classes[{i}]");
        validate_shaper_class(class, &base, report);
        if !is_valid_limiter_name(&class.name) {
            report.error(
                format!("{base}.name"),
                "invalid_shaper_class_name",
                format!(
                    "class name `{}` must match ^[A-Za-z][A-Za-z0-9_-]{{0,30}}$",
                    class.name
                ),
            );
        } else if !class_names.insert(class.name.to_ascii_lowercase()) {
            report.error(
                format!("{base}.name"),
                "duplicate_shaper_class_name",
                format!("duplicate traffic shaping class `{}`", class.name),
            );
        }
        validate_description(&class.description, &format!("{base}.description"), report);
    }

    validate_queues_and_policies(shaping, report);
}

fn is_valid_shaping_policy_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 27 {
        return false;
    }
    bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
}

fn is_reserved_queue_name(name: &str) -> bool {
    is_pf_reserved_word(name)
        || [
            "bandwidth",
            "burst",
            "default",
            "flows",
            "max",
            "min",
            "parent",
            "qlimit",
            "quantum",
        ]
        .iter()
        .any(|word| word.eq_ignore_ascii_case(name))
}

fn validate_shaping_bandwidth(
    bandwidth_kbit: u32,
    min_kbit: Option<u32>,
    max_kbit: Option<u32>,
    burst_kbit: Option<u32>,
    burst_ms: Option<u32>,
    base: &str,
    report: &mut ValidationReport,
) {
    if bandwidth_kbit == 0 {
        report.error(
            format!("{base}.bandwidth_kbit"),
            "invalid_bandwidth",
            "bandwidth_kbit must be at least 1",
        );
    }
    if let Some(min) = min_kbit {
        if min == 0 {
            report.error(
                format!("{base}.min_kbit"),
                "invalid_bandwidth",
                "min_kbit must be at least 1",
            );
        } else if bandwidth_kbit > 0 && min > bandwidth_kbit {
            report.error(
                format!("{base}.min_kbit"),
                "invalid_bandwidth_range",
                "min_kbit must not exceed bandwidth_kbit",
            );
        }
    }
    if let Some(max) = max_kbit {
        if max == 0 {
            report.error(
                format!("{base}.max_kbit"),
                "invalid_bandwidth",
                "max_kbit must be at least 1",
            );
        } else if bandwidth_kbit > 0 && max < bandwidth_kbit {
            report.error(
                format!("{base}.max_kbit"),
                "invalid_bandwidth_range",
                "max_kbit must be at least bandwidth_kbit",
            );
        }
    }
    if let (Some(min), Some(max)) = (min_kbit, max_kbit) {
        if min > 0 && max > 0 && min > max {
            report.error(
                format!("{base}.min_kbit"),
                "invalid_bandwidth_range",
                "min_kbit must not exceed max_kbit",
            );
        }
    }
    match (burst_kbit, burst_ms) {
        (Some(kbit), Some(ms)) => {
            if kbit == 0 {
                report.error(
                    format!("{base}.burst_kbit"),
                    "invalid_burst",
                    "burst_kbit must be at least 1",
                );
            }
            if ms == 0 || ms > 60_000 {
                report.error(
                    format!("{base}.burst_ms"),
                    "invalid_burst",
                    "burst_ms must be between 1 and 60000",
                );
            }
        }
        (Some(_), None) => {
            report.error(
                format!("{base}.burst_ms"),
                "invalid_burst",
                "burst_kbit requires burst_ms",
            );
        }
        (None, Some(_)) => {
            report.error(
                format!("{base}.burst_kbit"),
                "invalid_burst",
                "burst_ms requires burst_kbit",
            );
        }
        (None, None) => {}
    }
}

fn validate_traffic_queue_fields(queue: &TrafficQueue, base: &str, report: &mut ValidationReport) {
    validate_shaping_bandwidth(
        queue.bandwidth_kbit,
        queue.min_kbit,
        queue.max_kbit,
        queue.burst_kbit,
        queue.burst_ms,
        base,
        report,
    );
    if let Some(flows) = queue.flows {
        if !(1..=65_535).contains(&flows) {
            report.error(
                format!("{base}.flows"),
                "invalid_flows",
                "flows must be between 1 and 65535",
            );
        }
    }
    if let Some(qlimit) = queue.qlimit {
        if !(1..=1_000_000).contains(&qlimit) {
            report.error(
                format!("{base}.qlimit"),
                "invalid_qlimit",
                "qlimit must be between 1 and 1000000",
            );
        }
    }
}

fn resolve_queue_interface(
    name: &str,
    parent_map: &HashMap<String, Option<String>>,
    root_ifaces: &HashMap<String, String>,
) -> Option<String> {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut current = name;
    loop {
        if !seen.insert(current) {
            return None;
        }
        match parent_map.get(current) {
            Some(Some(parent)) => current = parent.as_str(),
            Some(None) => return root_ifaces.get(current).cloned(),
            None => return None,
        }
    }
}

fn validate_queues_and_policies(shaping: &TrafficShapingConfig, report: &mut ValidationReport) {
    let mut explicit_exact: HashMap<String, String> = HashMap::new();
    let mut explicit_folded: HashMap<String, String> = HashMap::new();
    let mut explicit_names: HashSet<String> = HashSet::new();

    for (i, queue) in shaping.queues.iter().enumerate() {
        let base = format!("traffic_shaping.queues[{i}]");
        let name_path = format!("{base}.name");
        if !is_valid_limiter_name(&queue.name) {
            report.error(
                &name_path,
                "invalid_queue_name",
                format!(
                    "queue name `{}` must match ^[A-Za-z][A-Za-z0-9_-]{{0,30}}$",
                    queue.name
                ),
            );
        } else if is_reserved_queue_name(&queue.name) {
            report.error(
                &name_path,
                "reserved_queue_name",
                format!("queue name `{}` is a reserved pf keyword", queue.name),
            );
        }
        let lowered = queue.name.to_ascii_lowercase();
        if let Some(prev) = explicit_exact.get(&queue.name) {
            report.error(
                &name_path,
                "duplicate_queue_name",
                format!("queue name `{}` duplicates {prev}", queue.name),
            );
        } else if let Some(prev) = explicit_folded.get(&lowered) {
            report.error(
                &name_path,
                "duplicate_queue_name_case_insensitive",
                format!(
                    "queue name `{}` conflicts case-insensitively with {prev}",
                    queue.name
                ),
            );
        }
        explicit_exact
            .entry(queue.name.clone())
            .or_insert_with(|| base.clone());
        explicit_folded
            .entry(lowered)
            .or_insert_with(|| base.clone());
        explicit_names.insert(queue.name.clone());

        match queue.parent.as_deref() {
            Some(parent) => {
                if parent.is_empty() {
                    report.error(
                        format!("{base}.parent"),
                        "invalid_queue_parent",
                        "parent queue name must not be empty",
                    );
                } else if parent == queue.name {
                    report.error(
                        format!("{base}.parent"),
                        "queue_parent_self",
                        "queue cannot be its own parent",
                    );
                }
                if !queue.interface.is_empty() {
                    report.error(
                        format!("{base}.interface"),
                        "child_queue_interface",
                        "child queues inherit their interface from the parent and must not set interface",
                    );
                }
            }
            None => {
                if !is_valid_interface_name(&queue.interface) {
                    report.error(
                        format!("{base}.interface"),
                        "invalid_interface",
                        format!("invalid interface name `{}`", queue.interface),
                    );
                }
            }
        }
        validate_traffic_queue_fields(queue, &base, report);
        validate_description(&queue.description, &format!("{base}.description"), report);
    }

    for (i, queue) in shaping.queues.iter().enumerate() {
        let base = format!("traffic_shaping.queues[{i}]");
        if let Some(parent) = queue.parent.as_deref().filter(|parent| !parent.is_empty()) {
            if parent != queue.name && !explicit_names.contains(parent) {
                report.error(
                    format!("{base}.parent"),
                    "unknown_queue_parent",
                    format!("parent queue `{parent}` is not defined"),
                );
            }
        }
    }

    // Combined graph (explicit queues plus every policy generated queue) is
    // used for cycle detection and interface resolution. Disabled policies are
    // included so cycles are rejected before they can be enabled.
    let mut parent_map: HashMap<String, Option<String>> = HashMap::new();
    let mut root_ifaces: HashMap<String, String> = HashMap::new();
    let mut nodes: Vec<(String, String, Option<String>)> = Vec::new();
    for (i, queue) in shaping.queues.iter().enumerate() {
        let base = format!("traffic_shaping.queues[{i}]");
        let parent = queue
            .parent
            .as_deref()
            .filter(|parent| !parent.is_empty())
            .map(str::to_string);
        if parent.is_none() {
            root_ifaces.insert(queue.name.clone(), queue.interface.clone());
        }
        parent_map.insert(queue.name.clone(), parent.clone());
        nodes.push((queue.name.clone(), base, parent));
    }
    for (i, policy) in shaping.policies.iter().enumerate() {
        let base = format!("traffic_shaping.policies[{i}]");
        let generated = policy.queue_name();
        let parent = policy
            .parent
            .as_deref()
            .filter(|parent| !parent.is_empty())
            .map(str::to_string);
        if parent.is_none() {
            root_ifaces.insert(generated.clone(), policy.interface.clone());
        }
        parent_map.insert(generated.clone(), parent.clone());
        nodes.push((generated, base, parent));
    }

    let mut reported_cycles: HashSet<String> = HashSet::new();
    for (name, base, parent) in &nodes {
        if parent.is_none() || reported_cycles.contains(name) {
            continue;
        }
        let mut seen_order: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut current = name.as_str();
        let mut cycle = false;
        loop {
            if !seen.insert(current.to_string()) {
                cycle = true;
                break;
            }
            seen_order.push(current.to_string());
            match parent_map.get(current).and_then(|parent| parent.as_deref()) {
                Some(next) => current = next,
                None => break,
            }
        }
        if cycle {
            report.error(
                format!("{base}.parent"),
                "queue_parent_cycle",
                "queue parent chain contains a cycle",
            );
            reported_cycles.extend(seen_order);
        }
    }

    let mut policy_names_exact: HashMap<String, String> = HashMap::new();
    let mut policy_names_folded: HashMap<String, String> = HashMap::new();
    let mut generated_all: HashSet<String> = HashSet::new();
    let mut generated_enabled: HashSet<String> = HashSet::new();
    let mut generated_folded: HashMap<String, String> = HashMap::new();

    for (i, policy) in shaping.policies.iter().enumerate() {
        let base = format!("traffic_shaping.policies[{i}]");
        let name_path = format!("{base}.name");
        if !is_valid_shaping_policy_name(&policy.name) {
            report.error(
                &name_path,
                "invalid_shaping_policy_name",
                format!(
                    "policy name `{}` must match ^[A-Za-z][A-Za-z0-9_-]{{0,26}}$",
                    policy.name
                ),
            );
        }
        let lowered = policy.name.to_ascii_lowercase();
        let duplicate = if let Some(prev) = policy_names_exact.get(&policy.name) {
            report.error(
                &name_path,
                "duplicate_shaping_policy_name",
                format!("policy name `{}` duplicates {prev}", policy.name),
            );
            true
        } else if let Some(prev) = policy_names_folded.get(&lowered) {
            report.error(
                &name_path,
                "duplicate_shaping_policy_name_case_insensitive",
                format!(
                    "policy name `{}` conflicts case-insensitively with {prev}",
                    policy.name
                ),
            );
            true
        } else {
            false
        };
        policy_names_exact
            .entry(policy.name.clone())
            .or_insert_with(|| base.clone());
        policy_names_folded
            .entry(lowered)
            .or_insert_with(|| base.clone());

        let generated = policy.queue_name();
        let generated_folded_key = generated.to_ascii_lowercase();
        if !duplicate {
            if let Some(prev) = explicit_exact.get(&generated) {
                report.error(
                    &name_path,
                    "queue_name_collision",
                    format!("generated queue `{generated}` collides with explicit queue {prev}"),
                );
            } else if let Some(prev) = explicit_folded.get(&generated_folded_key) {
                report.error(
                    &name_path,
                    "queue_name_collision",
                    format!(
                        "generated queue `{generated}` conflicts case-insensitively with explicit queue {prev}"
                    ),
                );
            } else if let Some(prev) = generated_folded.get(&generated_folded_key) {
                report.error(
                    &name_path,
                    "queue_name_collision",
                    format!(
                        "generated queue `{generated}` conflicts case-insensitively with {prev}"
                    ),
                );
            } else if generated_all.contains(&generated) {
                report.error(
                    &name_path,
                    "queue_name_collision",
                    format!("generated queue `{generated}` duplicates another policy queue"),
                );
            }
        }
        generated_all.insert(generated.clone());
        generated_folded
            .entry(generated_folded_key)
            .or_insert_with(|| base.clone());
        if policy.enabled {
            generated_enabled.insert(generated);
        }

        if !is_valid_interface_name(&policy.interface) {
            report.error(
                format!("{base}.interface"),
                "invalid_interface",
                format!("invalid interface name `{}`", policy.interface),
            );
        }
        validate_shaping_bandwidth(
            policy.bandwidth_kbit,
            policy.min_kbit,
            policy.max_kbit,
            policy.burst_kbit,
            policy.burst_ms,
            &base,
            report,
        );
        match policy.parent.as_deref() {
            Some("") => report.error(
                format!("{base}.parent"),
                "invalid_queue_parent",
                "parent queue name must not be empty",
            ),
            Some(parent) if parent == policy.queue_name() => report.error(
                format!("{base}.parent"),
                "queue_parent_self",
                "policy queue cannot be its own parent",
            ),
            _ => {}
        }
        if policy.sources.is_empty() && policy.scope != ShapingScope::Overall {
            report.error(
                format!("{base}.sources"),
                "empty_shaping_sources",
                "non-overall shaping policies require at least one source address or CIDR",
            );
        }
        for (j, source) in policy.sources.iter().enumerate() {
            if shaping_source_family(source).is_none() {
                report.error(
                    format!("{base}.sources[{j}]"),
                    "invalid_shaping_source",
                    format!("`{source}` is not a valid IPv4/IPv6 address or CIDR"),
                );
            }
        }
        if let Some(priority) = policy.priority {
            if priority > 7 {
                report.error(
                    format!("{base}.priority"),
                    "invalid_prio",
                    "policy priority must be between 0 and 7",
                );
            }
        }
        if let Some(delay) = policy.delay_ms {
            if delay > 65_535 {
                report.error(
                    format!("{base}.delay_ms"),
                    "invalid_delay",
                    "policy delay_ms must be between 0 and 65535",
                );
            }
        }
        validate_description(&policy.description, &format!("{base}.description"), report);
    }

    for (i, policy) in shaping.policies.iter().enumerate() {
        let base = format!("traffic_shaping.policies[{i}]");
        let generated = policy.queue_name();
        if let Some(parent) = policy.parent.as_deref().filter(|parent| !parent.is_empty()) {
            if parent != generated {
                let parent_ok = if policy.enabled {
                    explicit_names.contains(parent) || generated_enabled.contains(parent)
                } else {
                    explicit_names.contains(parent) || generated_all.contains(parent)
                };
                if !parent_ok {
                    report.error(
                        format!("{base}.parent"),
                        "unknown_queue_parent",
                        format!("parent queue `{parent}` is not defined"),
                    );
                } else if let Some(parent_iface) =
                    resolve_queue_interface(parent, &parent_map, &root_ifaces)
                {
                    if parent_iface != policy.interface {
                        report.error(
                            format!("{base}.interface"),
                            "queue_interface_mismatch",
                            format!(
                                "policy interface `{}` does not match parent queue `{parent}` interface `{parent_iface}`",
                                policy.interface
                            ),
                        );
                    }
                }
            }
        }
    }

    // Default queue requirement: every interface with rendered queues must have
    // exactly one queue marked `default` belonging to that interface's tree.
    let mut rendered_parent_map: HashMap<String, Option<String>> = HashMap::new();
    let mut rendered_root_ifaces: HashMap<String, String> = HashMap::new();
    for queue in &shaping.queues {
        let parent = queue
            .parent
            .as_deref()
            .filter(|parent| !parent.is_empty())
            .map(str::to_string);
        if parent.is_none() {
            rendered_root_ifaces.insert(queue.name.clone(), queue.interface.clone());
        }
        rendered_parent_map.insert(queue.name.clone(), parent);
    }
    for policy in &shaping.policies {
        if !policy.enabled {
            continue;
        }
        let generated = policy.queue_name();
        let parent = policy
            .parent
            .as_deref()
            .filter(|parent| !parent.is_empty())
            .map(str::to_string);
        if parent.is_none() {
            rendered_root_ifaces.insert(generated.clone(), policy.interface.clone());
        }
        rendered_parent_map.insert(generated, parent);
    }
    // pfctl allows only one root queue per interface and rejects a default
    // queue that still has children.
    let mut interface_roots: BTreeMap<String, String> = BTreeMap::new();
    for (i, queue) in shaping.queues.iter().enumerate() {
        let is_root = queue
            .parent
            .as_deref()
            .filter(|parent| !parent.is_empty())
            .is_none();
        if !is_root || !is_valid_interface_name(&queue.interface) {
            continue;
        }
        let path = format!("traffic_shaping.queues[{i}].interface");
        if let Some(first) = interface_roots.get(&queue.interface) {
            report.error(
                &path,
                "duplicate_root_queue",
                format!(
                    "interface `{}` already has root queue at {first}",
                    queue.interface
                ),
            );
        } else {
            interface_roots.insert(queue.interface.clone(), path);
        }
    }
    for (i, policy) in shaping.policies.iter().enumerate() {
        if !policy.enabled {
            continue;
        }
        let is_root = policy
            .parent
            .as_deref()
            .filter(|parent| !parent.is_empty())
            .is_none();
        if !is_root || !is_valid_interface_name(&policy.interface) {
            continue;
        }
        let path = format!("traffic_shaping.policies[{i}].interface");
        if let Some(first) = interface_roots.get(&policy.interface) {
            report.error(
                &path,
                "duplicate_root_queue",
                format!(
                    "interface `{}` already has root queue at {first}",
                    policy.interface
                ),
            );
        } else {
            interface_roots.insert(policy.interface.clone(), path);
        }
    }
    let mut rendered_children: HashSet<String> = HashSet::new();
    for parent in rendered_parent_map.values().flatten() {
        rendered_children.insert(parent.clone());
    }
    for (i, queue) in shaping.queues.iter().enumerate() {
        if queue.default && rendered_children.contains(&queue.name) {
            report.error(
                format!("traffic_shaping.queues[{i}].default"),
                "default_queue_not_leaf",
                format!("default queue `{}` must not have child queues", queue.name),
            );
        }
    }

    let mut interface_queue_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut interface_defaults: BTreeMap<String, String> = BTreeMap::new();
    for (i, queue) in shaping.queues.iter().enumerate() {
        let Some(iface) =
            resolve_queue_interface(&queue.name, &rendered_parent_map, &rendered_root_ifaces)
        else {
            continue;
        };
        if !is_valid_interface_name(&iface) {
            continue;
        }
        *interface_queue_counts.entry(iface.clone()).or_insert(0) += 1;
        if queue.default {
            let path = format!("traffic_shaping.queues[{i}].default");
            if let Some(first) = interface_defaults.get(&iface) {
                report.error(
                    &path,
                    "duplicate_default_queue",
                    format!("interface `{iface}` already has default queue at {first}"),
                );
            } else {
                interface_defaults.insert(iface, path);
            }
        }
    }
    for policy in &shaping.policies {
        if !policy.enabled {
            continue;
        }
        let generated = policy.queue_name();
        let Some(iface) =
            resolve_queue_interface(&generated, &rendered_parent_map, &rendered_root_ifaces)
        else {
            continue;
        };
        if !is_valid_interface_name(&iface) {
            continue;
        }
        *interface_queue_counts.entry(iface).or_insert(0) += 1;
    }
    for (iface, count) in &interface_queue_counts {
        if *count > 0 && !interface_defaults.contains_key(iface) {
            report.error(
                "traffic_shaping.queues",
                "missing_default_queue",
                format!("interface `{iface}` has queues but no default queue"),
            );
        }
    }
}

fn validate_shaper_class(class: &ShaperClass, base: &str, report: &mut ValidationReport) {
    if class.priority > 7 {
        report.error(
            format!("{base}.priority"),
            "invalid_prio",
            "class priority must be between 0 and 7",
        );
    }
    if let Some(delay) = class.delay_ms {
        if delay > 65_535 {
            report.error(
                format!("{base}.delay_ms"),
                "invalid_delay",
                "class delay_ms must be between 0 and 65535",
            );
        }
    }
}

fn validate_source_limiter_limits(
    limiter: &SourceLimiter,
    base: &str,
    report: &mut ValidationReport,
) {
    if limiter.entries == 0 {
        report.error(
            format!("{base}.entries"),
            "invalid_entries",
            "source limiter entries must be at least 1",
        );
    }
    if limiter.limit == 0 {
        report.error(
            format!("{base}.limit"),
            "invalid_limit",
            "source limiter limit must be at least 1",
        );
    }
    validate_rate(&limiter.rate, &format!("{base}.rate"), report);
    if let Some(mask) = limiter.inet_mask {
        if !(1..=32).contains(&mask) {
            report.error(
                format!("{base}.inet_mask"),
                "invalid_mask",
                "inet_mask must be between 1 and 32",
            );
        }
    }
    if let Some(mask) = limiter.inet6_mask {
        if !(1..=128).contains(&mask) {
            report.error(
                format!("{base}.inet6_mask"),
                "invalid_mask",
                "inet6_mask must be between 1 and 128",
            );
        }
    }
}

fn validate_aliases(aliases: &[Alias], report: &mut ValidationReport) {
    let mut seen_exact: HashMap<&str, usize> = HashMap::new();
    let mut seen_folded: HashMap<String, usize> = HashMap::new();
    for (i, alias) in aliases.iter().enumerate() {
        let base = format!("aliases[{i}]");
        let name_path = format!("{base}.name");
        if !is_valid_alias_name(&alias.name) {
            report.error(
                &name_path,
                "invalid_alias_name",
                format!(
                    "alias name `{}` must match ^[A-Za-z][A-Za-z0-9_]{{0,30}}$",
                    alias.name
                ),
            );
        } else if is_pf_reserved_word(&alias.name) {
            report.error(
                &name_path,
                "reserved_alias_name",
                format!("alias name `{}` is a pf reserved word", alias.name),
            );
        }
        if let Some(prev) = seen_exact.get(alias.name.as_str()) {
            report.error(
                &name_path,
                "duplicate_alias_name",
                format!("alias name `{}` duplicates aliases[{prev}]", alias.name),
            );
        } else if let Some(prev) = seen_folded.get(&alias.name.to_ascii_lowercase()) {
            report.error(
                &name_path,
                "duplicate_alias_name_case_insensitive",
                format!(
                    "alias name `{}` conflicts case-insensitively with aliases[{prev}]",
                    alias.name
                ),
            );
        }
        seen_exact.entry(alias.name.as_str()).or_insert(i);
        seen_folded
            .entry(alias.name.to_ascii_lowercase())
            .or_insert(i);

        if alias.enabled && alias.content.is_empty() {
            report.error(
                format!("{base}.content"),
                "empty_alias_content",
                format!(
                    "enabled alias `{}` must have at least one entry",
                    alias.name
                ),
            );
        }
        for (j, entry) in alias.content.iter().enumerate() {
            let valid = match alias.kind {
                AliasKind::Host => is_valid_host_entry(entry),
                AliasKind::Network => is_valid_network_entry(entry),
                AliasKind::Port => is_valid_port_entry(entry),
                AliasKind::Url => is_valid_url_entry(entry),
                AliasKind::GeoIp => {
                    entry.len() == 2 && entry.bytes().all(|b| b.is_ascii_uppercase())
                }
            };
            if !valid {
                report.error(
                    format!("{base}.content[{j}]"),
                    "invalid_alias_entry",
                    format!(
                        "`{entry}` is not a valid {} alias entry",
                        alias.kind.as_str()
                    ),
                );
            }
        }
        validate_description(&alias.description, &format!("{base}.description"), report);
    }
}

fn validate_schedules(schedules: &[Schedule], report: &mut ValidationReport) {
    let mut ids: HashMap<&str, usize> = HashMap::new();
    let mut names: HashMap<&str, usize> = HashMap::new();
    for (i, schedule) in schedules.iter().enumerate() {
        let base = format!("schedules[{i}]");
        if let Some(prev) = ids.get(schedule.id.as_str()) {
            report.error(
                format!("{base}.id"),
                "duplicate_id",
                format!("schedule id `{}` duplicates schedules[{prev}]", schedule.id),
            );
        } else {
            ids.insert(schedule.id.as_str(), i);
        }
        if !is_valid_schedule_name(&schedule.name) {
            report.error(
                format!("{base}.name"),
                "invalid_schedule_name",
                format!(
                    "schedule name `{}` must match ^[A-Za-z][A-Za-z0-9_]{{0,31}}$",
                    schedule.name
                ),
            );
        }
        if let Some(prev) = names.get(schedule.name.as_str()) {
            report.error(
                format!("{base}.name"),
                "duplicate_schedule_name",
                format!(
                    "schedule name `{}` duplicates schedules[{prev}]",
                    schedule.name
                ),
            );
        } else {
            names.insert(schedule.name.as_str(), i);
        }

        if schedule.days.is_empty() {
            report.error(
                format!("{base}.days"),
                "empty_schedule_days",
                "schedule must include at least one weekday",
            );
        } else {
            let mut seen = HashSet::new();
            for day in &schedule.days {
                if !seen.insert(*day) {
                    report.error(
                        format!("{base}.days"),
                        "duplicate_schedule_day",
                        format!("weekday `{}` appears more than once", day.as_str()),
                    );
                }
            }
        }

        let start = Schedule::parse_hhmm(&schedule.start_time);
        let end = Schedule::parse_hhmm(&schedule.end_time);
        if start.is_none() {
            report.error(
                format!("{base}.start_time"),
                "invalid_time",
                format!(
                    "start time `{}` must be HH:MM (00:00..23:59)",
                    schedule.start_time
                ),
            );
        }
        if end.is_none() {
            report.error(
                format!("{base}.end_time"),
                "invalid_time",
                format!(
                    "end time `{}` must be HH:MM (00:00..23:59)",
                    schedule.end_time
                ),
            );
        }
        if let (Some(start), Some(end)) = (start, end) {
            if start >= end {
                report.error(
                    format!("{base}.start_time"),
                    "invalid_time_range",
                    "schedule start_time must be strictly before end_time (same day)",
                );
            }
        }
        validate_description(
            &schedule.description,
            &format!("{base}.description"),
            report,
        );
    }
}

fn check_address_family(
    family: AddressFamily,
    addr: &IpAddr,
    path: &str,
    report: &mut ValidationReport,
) {
    let matches = match family {
        AddressFamily::Any => true,
        AddressFamily::Inet => addr.is_ipv4(),
        AddressFamily::Inet6 => addr.is_ipv6(),
    };
    if !matches {
        report.error(
            path,
            "address_family_mismatch",
            format!("address `{addr}` does not match address family"),
        );
    }
}

fn validate_address_alias(
    alias_name: &str,
    aliases: &AliasResolver<'_>,
    path: &str,
    report: &mut ValidationReport,
) {
    match aliases.find(alias_name) {
        None => report.error(
            path,
            "unknown_alias",
            format!("alias `{alias_name}` is not defined"),
        ),
        Some(alias) if !alias.enabled => report.error(
            path,
            "alias_disabled",
            format!("alias `{}` is disabled", alias.name),
        ),
        Some(alias)
            if !matches!(
                alias.kind,
                AliasKind::Host | AliasKind::Network | AliasKind::Url | AliasKind::GeoIp
            ) =>
        {
            report.error(
                path,
                "wrong_alias_kind",
                format!(
                    "alias `{}` is a {} alias; address position requires host, network or url",
                    alias.name,
                    alias.kind.as_str()
                ),
            );
        }
        Some(_) => {}
    }
}

fn validate_port_alias(
    alias_name: &str,
    aliases: &AliasResolver<'_>,
    path: &str,
    report: &mut ValidationReport,
) {
    match aliases.find(alias_name) {
        None => report.error(
            path,
            "unknown_alias",
            format!("alias `{alias_name}` is not defined"),
        ),
        Some(alias) if !alias.enabled => report.error(
            path,
            "alias_disabled",
            format!("alias `{}` is disabled", alias.name),
        ),
        Some(alias) if alias.kind != AliasKind::Port => report.error(
            path,
            "wrong_alias_kind",
            format!(
                "alias `{}` is a {} alias; port position requires a port alias",
                alias.name,
                alias.kind.as_str()
            ),
        ),
        Some(_) => {}
    }
}

fn validate_address_spec(
    spec: &AddressSpec,
    family: AddressFamily,
    aliases: &AliasResolver<'_>,
    path: &str,
    report: &mut ValidationReport,
) {
    match spec {
        AddressSpec::Any => {}
        AddressSpec::Host(ip) => match ip.parse::<IpAddr>() {
            Ok(addr) => check_address_family(family, &addr, path, report),
            Err(_) => report.error(
                path,
                "invalid_address",
                format!("`{ip}` is not a valid IP address"),
            ),
        },
        AddressSpec::Network(cidr) => match parse_cidr(cidr) {
            Some(net) => check_address_family(family, &net.addr(), path, report),
            None => report.error(
                path,
                "invalid_address",
                format!("`{cidr}` is not a valid CIDR network"),
            ),
        },
        AddressSpec::Alias(name) => validate_address_alias(name, aliases, path, report),
        AddressSpec::Interface(ifname) => {
            if !is_valid_interface_name(ifname) {
                report.error(
                    path,
                    "invalid_interface",
                    format!("invalid interface name `{ifname}`"),
                );
            }
        }
    }
}

fn validate_port_spec(
    port: &PortSpec,
    aliases: &AliasResolver<'_>,
    path: &str,
    report: &mut ValidationReport,
) {
    match port {
        PortSpec::Any => {}
        PortSpec::Port(0) => report.error(path, "invalid_port", "port must be at least 1"),
        PortSpec::Port(_) => {}
        PortSpec::Range(start, end) => {
            if *start == 0 || *end == 0 || start > end {
                report.error(
                    path,
                    "invalid_port",
                    format!("invalid port range `{start}:{end}`"),
                );
            }
        }
        PortSpec::Alias(name) => validate_port_alias(name, aliases, path, report),
    }
}

fn validate_endpoint(
    endpoint: &Endpoint,
    family: AddressFamily,
    aliases: &AliasResolver<'_>,
    base: &str,
    report: &mut ValidationReport,
) {
    validate_address_spec(
        &endpoint.address,
        family,
        aliases,
        &format!("{base}.address"),
        report,
    );
    validate_port_spec(&endpoint.port, aliases, &format!("{base}.port"), report);
}

fn endpoint_has_port(endpoint: &Endpoint) -> bool {
    !matches!(endpoint.port, PortSpec::Any)
}

/// New state options must be attached to a stateful pass rule.
fn validate_rule_state_options(rule: &FilterRule, base: &str, report: &mut ValidationReport) {
    if rule.action == Action::Pass && rule.state != StateMode::None {
        return;
    }
    let fields = [
        ("max_src_states", rule.max_src_states.is_some()),
        ("max_src_nodes", rule.max_src_nodes.is_some()),
        ("max_src_conn", rule.max_src_conn.is_some()),
        ("max_src_conn_rate", rule.max_src_conn_rate.is_some()),
        ("source_track", rule.source_track.is_some()),
        ("overload_table", rule.overload_table.is_some()),
        ("overload_flush", rule.overload_flush != OverloadFlush::None),
        ("no_sync", rule.no_sync),
    ];
    for (field, present) in fields {
        if present {
            report.error(
                format!("{base}.{field}"),
                "state_option_requires_state",
                format!(
                    "{field} requires a pass rule with state tracking (keep, modulate or synproxy)"
                ),
            );
        }
    }
}

/// Validate DDoS state limits, source tracking and overload table options.
fn validate_rule_ddos_options(
    rule: &FilterRule,
    base: &str,
    aliases: &AliasResolver<'_>,
    report: &mut ValidationReport,
) {
    for (field, value) in [
        ("max_src_states", rule.max_src_states),
        ("max_src_nodes", rule.max_src_nodes),
        ("max_src_conn", rule.max_src_conn),
    ] {
        if value == Some(0) {
            report.error(
                format!("{base}.{field}"),
                "invalid_limit",
                format!("{field} must be at least 1"),
            );
        }
    }
    validate_rate(
        &rule.max_src_conn_rate,
        &format!("{base}.max_src_conn_rate"),
        report,
    );
    if rule.source_track == Some(SourceTrack::Global)
        && (rule.max_src_conn.is_some()
            || rule.max_src_conn_rate.is_some()
            || rule.max_src_nodes.is_some())
    {
        report.error(
            format!("{base}.source_track"),
            "source_track_incompatible",
            "source_track global is incompatible with max_src_conn, max_src_conn_rate and max_src_nodes",
        );
    }
    if let Some(table) = &rule.overload_table {
        if !is_valid_alias_name(table) {
            report.error(
                format!("{base}.overload_table"),
                "invalid_overload_table",
                format!("overload table `{table}` must match ^[A-Za-z][A-Za-z0-9_]{{0,30}}$"),
            );
        } else if is_pf_reserved_word(table) {
            report.error(
                format!("{base}.overload_table"),
                "reserved_overload_table",
                format!("overload table `{table}` is a pf reserved word"),
            );
        } else if let Some(alias) = aliases.find_case_insensitive(table) {
            report.error(
                format!("{base}.overload_table"),
                "overload_table_conflicts_alias",
                format!(
                    "overload table `{table}` conflicts case-insensitively with alias `{}`",
                    alias.name
                ),
            );
        }
        if rule.max_src_conn.is_none() && rule.max_src_conn_rate.is_none() {
            report.error(
                format!("{base}.overload_table"),
                "overload_requires_limit",
                "overload_table requires max_src_conn or max_src_conn_rate",
            );
        }
    }
    if rule.overload_flush != OverloadFlush::None && rule.overload_table.is_none() {
        report.error(
            format!("{base}.overload_flush"),
            "overload_flush_without_table",
            "overload_flush requires overload_table",
        );
    }
}

fn validate_rules(
    rules: &[FilterRule],
    aliases: &AliasResolver<'_>,
    schedule_names: &HashSet<&str>,
    limiters: &LimiterResolver<'_>,
    queues: &QueueResolver,
    class_names: &HashSet<&str>,
    report: &mut ValidationReport,
) {
    let mut ids: HashMap<&str, usize> = HashMap::new();
    for (i, rule) in rules.iter().enumerate() {
        let base = format!("rules[{i}]");
        if let Some(prev) = ids.get(rule.id.as_str()) {
            report.error(
                format!("{base}.id"),
                "duplicate_id",
                format!("rule id `{}` duplicates rules[{prev}]", rule.id),
            );
        } else {
            ids.insert(rule.id.as_str(), i);
        }
        match (rule.rdomain, rule.interface.is_empty()) {
            (Some(_), false) => report.error(
                format!("{base}.rdomain"),
                "conflicting_interface_rdomain",
                "a rule cannot specify both interface and rdomain; use `on rdomain N` without an interface",
            ),
            (None, _) => {
                if !is_valid_interface_name(&rule.interface) {
                    report.error(
                        format!("{base}.interface"),
                        "invalid_interface",
                        format!("invalid interface name `{}`", rule.interface),
                    );
                }
            }
            (Some(_), true) => {}
        }
        validate_endpoint(
            &rule.source,
            rule.family,
            aliases,
            &format!("{base}.source"),
            report,
        );
        validate_endpoint(
            &rule.destination,
            rule.family,
            aliases,
            &format!("{base}.destination"),
            report,
        );
        if (endpoint_has_port(&rule.source) || endpoint_has_port(&rule.destination))
            && !rule.protocol.is_tcp_or_udp()
        {
            report.error(
                format!("{base}.protocol"),
                "port_protocol_mismatch",
                "ports require protocol tcp, udp or tcp_udp",
            );
        }
        match (rule.protocol, rule.family) {
            (Protocol::Icmp, AddressFamily::Inet6) => report.error(
                format!("{base}.protocol"),
                "protocol_family_mismatch",
                "protocol icmp requires family inet or any",
            ),
            (Protocol::Icmp6, AddressFamily::Inet) => report.error(
                format!("{base}.protocol"),
                "protocol_family_mismatch",
                "protocol icmp6 requires family inet6 or any",
            ),
            _ => {}
        }
        if let Some(icmp_type) = &rule.icmp_type {
            let known_v4 = ALLOWED_ICMP_TYPES.contains(&icmp_type.as_str());
            let known_v6 = ALLOWED_ICMP6_TYPES.contains(&icmp_type.as_str());
            if !matches!(rule.protocol, Protocol::Icmp | Protocol::Icmp6) {
                report.error(
                    format!("{base}.icmp_type"),
                    "icmp_type_protocol_mismatch",
                    "icmp_type requires protocol icmp or icmp6",
                );
            }
            if !known_v4 && !known_v6 {
                report.error(
                    format!("{base}.icmp_type"),
                    "invalid_icmp_type",
                    format!("unsupported icmp type `{icmp_type}`"),
                );
            } else if matches!(rule.protocol, Protocol::Icmp | Protocol::Icmp6) {
                let valid = match rule.protocol {
                    Protocol::Icmp => known_v4,
                    Protocol::Icmp6 => known_v6,
                    _ => false,
                };
                if !valid {
                    let expected = if rule.protocol == Protocol::Icmp {
                        "icmp6"
                    } else {
                        "icmp"
                    };
                    report.error(
                        format!("{base}.icmp_type"),
                        "icmp_type_protocol_mismatch",
                        format!("icmp type `{icmp_type}` is only valid with protocol {expected}"),
                    );
                }
            }
        }
        if let Some(flags) = &rule.tcp_flags {
            if rule.protocol != Protocol::Tcp {
                report.error(
                    format!("{base}.tcp_flags"),
                    "tcp_flags_protocol_mismatch",
                    "tcp_flags requires protocol tcp",
                );
            }
            if flags.set.is_empty() {
                report.error(
                    format!("{base}.tcp_flags.set"),
                    "empty_tcp_flags",
                    "tcp_flags requires at least one flag in `set`",
                );
            }
        }
        if matches!(rule.action, Action::Block | Action::Reject | Action::Match)
            && rule.state != StateMode::None
        {
            report.error(
                format!("{base}.state"),
                "state_not_allowed",
                format!("{:?} rules require state `none`", rule.action),
            );
        }
        validate_label(&rule.label, &format!("{base}.label"), report);
        if let Some(schedule) = &rule.schedule {
            if !schedule_names.contains(schedule.as_str()) {
                report.error(
                    format!("{base}.schedule"),
                    "unknown_schedule",
                    format!("schedule `{schedule}` is not defined"),
                );
            }
        }
        if let Some(gateway) = &rule.gateway {
            if !is_valid_alias_name(gateway) {
                report.error(
                    format!("{base}.gateway"),
                    "invalid_gateway_name",
                    "gateway must be a non-empty safe name token",
                );
            }
        }
        if let Some(reply_to) = &rule.reply_to {
            if !is_valid_alias_name(reply_to) {
                report.error(
                    format!("{base}.reply_to"),
                    "invalid_reply_to_name",
                    "reply_to must be a non-empty safe name token",
                );
            }
        }
        if rule.gateway.is_some() && rule.reply_to.is_some() {
            report.error(
                format!("{base}.reply_to"),
                "conflicting_gateway_reply_to",
                "a rule cannot specify both gateway (route-to) and reply_to (reply-to)",
            );
        }
        if rule.pflow && (rule.action != Action::Pass || rule.state == StateMode::None) {
            report.error(
                format!("{base}.pflow"),
                "pflow_requires_state",
                "pflow requires a pass rule with state tracking (keep, modulate or synproxy)",
            );
        }
        validate_rule_state_options(rule, &base, report);
        validate_rule_ddos_options(rule, &base, aliases, report);
        if let Some(delay) = rule.delay_ms {
            if delay > 65_535 {
                report.error(
                    format!("{base}.delay_ms"),
                    "invalid_delay",
                    "delay_ms must be between 0 and 65535",
                );
            }
        }
        if let Some(prio) = rule.prio {
            if prio > 7 {
                report.error(
                    format!("{base}.prio"),
                    "invalid_prio",
                    "prio must be between 0 and 7",
                );
            }
        }
        if let Some(name) = &rule.state_limiter {
            if rule.action != Action::Pass {
                report.error(
                    format!("{base}.state_limiter"),
                    "limiter_not_allowed",
                    "state limiter only applies to pass rules",
                );
            } else if rule.state == StateMode::None {
                report.error(
                    format!("{base}.state_limiter"),
                    "limiter_not_allowed",
                    "state limiter requires state tracking (keep, modulate or synproxy)",
                );
            }
            if !limiters.state.contains(name.as_str()) {
                if limiters.source.contains(name.as_str()) {
                    report.error(
                        format!("{base}.state_limiter"),
                        "wrong_limiter_kind",
                        format!("`{name}` is a source limiter, not a state limiter"),
                    );
                } else {
                    report.error(
                        format!("{base}.state_limiter"),
                        "unknown_limiter",
                        format!("state limiter `{name}` is not defined"),
                    );
                }
            }
        }
        if let Some(name) = &rule.source_limiter {
            if rule.action != Action::Pass {
                report.error(
                    format!("{base}.source_limiter"),
                    "limiter_not_allowed",
                    "source limiter only applies to pass rules",
                );
            } else if rule.state == StateMode::None {
                report.error(
                    format!("{base}.source_limiter"),
                    "limiter_not_allowed",
                    "source limiter requires state tracking (keep, modulate or synproxy)",
                );
            }
            if !limiters.source.contains(name.as_str()) {
                if limiters.state.contains(name.as_str()) {
                    report.error(
                        format!("{base}.source_limiter"),
                        "wrong_limiter_kind",
                        format!("`{name}` is a state limiter, not a source limiter"),
                    );
                } else {
                    report.error(
                        format!("{base}.source_limiter"),
                        "unknown_limiter",
                        format!("source limiter `{name}` is not defined"),
                    );
                }
            }
        }
        if let Some(name) = &rule.shaper_class {
            if !class_names.contains(name.as_str()) {
                report.error(
                    format!("{base}.shaper_class"),
                    "unknown_shaper_class",
                    format!("traffic shaping class `{name}` is not defined"),
                );
            }
        }
        if let Some(name) = &rule.queue {
            if !is_valid_limiter_name(name) {
                report.error(
                    format!("{base}.queue"),
                    "invalid_queue_name",
                    format!("queue name `{name}` must match ^[A-Za-z][A-Za-z0-9_-]{{0,30}}$"),
                );
            } else if !queues.contains(name) {
                report.error(
                    format!("{base}.queue"),
                    "unknown_queue",
                    format!("queue `{name}` is not defined"),
                );
            }
        }
        validate_description(&rule.description, &format!("{base}.description"), report);
    }
}

fn validate_port_forwards(
    forwards: &[PortForward],
    aliases: &AliasResolver<'_>,
    report: &mut ValidationReport,
) {
    let mut ids: HashMap<&str, usize> = HashMap::new();
    let mut tuples: HashMap<(String, AddressFamily, Protocol, AddressSpec, u16), usize> =
        HashMap::new();
    for (i, pf) in forwards.iter().enumerate() {
        let base = format!("nat.port_forwards[{i}]");
        if let Some(prev) = ids.get(pf.id.as_str()) {
            report.error(
                format!("{base}.id"),
                "duplicate_id",
                format!(
                    "port forward id `{}` duplicates nat.port_forwards[{prev}]",
                    pf.id
                ),
            );
        } else {
            ids.insert(pf.id.as_str(), i);
        }
        if !is_valid_interface_name(&pf.interface) {
            report.error(
                format!("{base}.interface"),
                "invalid_interface",
                format!("invalid interface name `{}`", pf.interface),
            );
        }
        if pf.family == AddressFamily::Any {
            report.error(
                format!("{base}.family"),
                "invalid_family",
                "port forwards require family inet or inet6",
            );
        }
        if !pf.protocol.is_tcp_or_udp() {
            report.error(
                format!("{base}.protocol"),
                "invalid_protocol",
                "port forwards require protocol tcp, udp or tcp_udp",
            );
        }
        if pf.destination_port == 0 {
            report.error(
                format!("{base}.destination_port"),
                "invalid_port",
                "destination_port must be at least 1",
            );
        }
        if pf.redirect_port == 0 {
            report.error(
                format!("{base}.redirect_port"),
                "invalid_port",
                "redirect_port must be at least 1",
            );
        }
        let target_matches = match pf.family {
            AddressFamily::Inet => pf.redirect_target.is_ipv4(),
            AddressFamily::Inet6 => pf.redirect_target.is_ipv6(),
            AddressFamily::Any => true,
        };
        if !target_matches {
            report.error(
                format!("{base}.redirect_target"),
                "address_family_mismatch",
                format!(
                    "redirect_target `{}` does not match address family",
                    pf.redirect_target
                ),
            );
        }
        if pf.redirect_target.is_unspecified() || pf.redirect_target.is_multicast() {
            report.error(
                format!("{base}.redirect_target"),
                "invalid_address",
                format!(
                    "`{}` cannot be used as a port-forward redirect target",
                    pf.redirect_target
                ),
            );
        }
        validate_address_spec(
            &pf.source,
            pf.family,
            aliases,
            &format!("{base}.source"),
            report,
        );
        validate_address_spec(
            &pf.destination,
            pf.family,
            aliases,
            &format!("{base}.destination"),
            report,
        );
        for (j, iface) in pf.reflection_interfaces.iter().enumerate() {
            if !is_valid_interface_name(iface) {
                report.error(
                    format!("{base}.reflection_interfaces[{j}]"),
                    "invalid_interface",
                    format!("invalid interface name `{iface}`"),
                );
            }
        }
        let key = (
            pf.interface.clone(),
            pf.family,
            pf.protocol,
            pf.destination.clone(),
            pf.destination_port,
        );
        if let Some(prev) = tuples.get(&key) {
            report.error(
                format!("{base}.destination_port"),
                "duplicate_port_forward",
                format!("duplicate forwarding tuple (also defined by nat.port_forwards[{prev}])"),
            );
        } else {
            tuples.insert(key, i);
        }
        validate_description(&pf.description, &format!("{base}.description"), report);
    }
}

fn validate_outbound_rules(
    rules: &[OutboundRule],
    aliases: &AliasResolver<'_>,
    report: &mut ValidationReport,
) {
    let mut ids: HashMap<&str, usize> = HashMap::new();
    for (i, rule) in rules.iter().enumerate() {
        let base = format!("nat.outbound[{i}]");
        if let Some(prev) = ids.get(rule.id.as_str()) {
            report.error(
                format!("{base}.id"),
                "duplicate_id",
                format!(
                    "outbound NAT id `{}` duplicates nat.outbound[{prev}]",
                    rule.id
                ),
            );
        } else {
            ids.insert(rule.id.as_str(), i);
        }
        if !is_valid_interface_name(&rule.interface) {
            report.error(
                format!("{base}.interface"),
                "invalid_interface",
                format!("invalid interface name `{}`", rule.interface),
            );
        }
        if !matches!(
            rule.protocol,
            Protocol::Any | Protocol::Tcp | Protocol::Udp | Protocol::TcpUdp
        ) {
            report.error(
                format!("{base}.protocol"),
                "invalid_protocol",
                "outbound NAT supports protocols any, tcp, udp or tcp_udp",
            );
        }
        validate_endpoint(
            &rule.source,
            rule.family,
            aliases,
            &format!("{base}.source"),
            report,
        );
        validate_endpoint(
            &rule.destination,
            rule.family,
            aliases,
            &format!("{base}.destination"),
            report,
        );
        if (endpoint_has_port(&rule.source) || endpoint_has_port(&rule.destination))
            && !rule.protocol.is_tcp_or_udp()
        {
            report.error(
                format!("{base}.protocol"),
                "port_protocol_mismatch",
                "ports require protocol tcp, udp or tcp_udp",
            );
        }
        let target_path = format!("{base}.target");
        match &rule.target {
            OutboundTarget::InterfaceAddress(ifname) => {
                if !is_valid_interface_name(ifname) {
                    report.error(
                        &target_path,
                        "invalid_interface",
                        format!("invalid interface name `{ifname}`"),
                    );
                }
            }
            OutboundTarget::Address(ip) => {
                if ip.is_unspecified() || ip.is_multicast() {
                    report.error(
                        &target_path,
                        "invalid_address",
                        format!("`{ip}` cannot be used as a NAT translation address"),
                    );
                }
                let matches = match rule.family {
                    AddressFamily::Any => true,
                    AddressFamily::Inet => ip.is_ipv4(),
                    AddressFamily::Inet6 => ip.is_ipv6(),
                };
                if !matches {
                    report.error(
                        &target_path,
                        "address_family_mismatch",
                        format!("target address `{ip}` does not match address family"),
                    );
                }
            }
            OutboundTarget::Alias(name) => {
                validate_address_alias(name, aliases, &target_path, report);
            }
        }
        validate_description(&rule.description, &format!("{base}.description"), report);
    }
}

fn alias_family(alias: &Alias) -> Option<bool> {
    if !alias.enabled || alias.content.is_empty() {
        return None;
    }
    let mut family: Option<bool> = None;
    for entry in &alias.content {
        let is_v6 = match alias.kind {
            AliasKind::Host => entry.parse::<IpAddr>().ok()?.is_ipv6(),
            AliasKind::Network => parse_cidr(entry)?.addr().is_ipv6(),
            _ => return None,
        };
        match family {
            Some(previous) if previous != is_v6 => return None,
            _ => family = Some(is_v6),
        }
    }
    family
}

fn alias_prefix_len(alias: &Alias) -> Option<u8> {
    if !alias.enabled || alias.content.is_empty() {
        return None;
    }
    let mut prefix: Option<u8> = None;
    for entry in &alias.content {
        let length = match alias.kind {
            AliasKind::Host => {
                let addr = entry.parse::<IpAddr>().ok()?;
                if addr.is_ipv4() {
                    32
                } else {
                    128
                }
            }
            AliasKind::Network => parse_cidr(entry)?.prefix_len(),
            _ => return None,
        };
        match prefix {
            Some(previous) if previous != length => return None,
            _ => prefix = Some(length),
        }
    }
    prefix
}

/// Concrete address family of an endpoint address, if it can be determined
/// from a literal host, CIDR network or uniform IP-literal alias.
fn address_spec_family(spec: &AddressSpec, aliases: &AliasResolver<'_>) -> Option<bool> {
    match spec {
        AddressSpec::Host(ip) => ip.parse::<IpAddr>().ok().map(|addr| addr.is_ipv6()),
        AddressSpec::Network(cidr) => parse_cidr(cidr).map(|net| net.addr().is_ipv6()),
        AddressSpec::Alias(name) => aliases.find(name).and_then(alias_family),
        AddressSpec::Any | AddressSpec::Interface(_) => None,
    }
}

/// Effective prefix length of a host (/32 or /128), CIDR network or uniform
/// enabled alias. Aliases containing hostnames or mixed families/lengths
/// cannot be resolved statically.
fn address_spec_prefix_len(spec: &AddressSpec, aliases: &AliasResolver<'_>) -> Option<u8> {
    match spec {
        AddressSpec::Host(ip) => {
            ip.parse::<IpAddr>()
                .ok()
                .map(|addr| if addr.is_ipv4() { 32 } else { 128 })
        }
        AddressSpec::Network(cidr) => parse_cidr(cidr).map(|net| net.prefix_len()),
        AddressSpec::Alias(name) => aliases.find(name).and_then(alias_prefix_len),
        AddressSpec::Any | AddressSpec::Interface(_) => None,
    }
}

fn validate_one_to_one(
    rules: &[OneToOneNat],
    aliases: &AliasResolver<'_>,
    report: &mut ValidationReport,
) {
    let mut ids: HashMap<&str, usize> = HashMap::new();
    for (i, rule) in rules.iter().enumerate() {
        let base = format!("nat.one_to_one[{i}]");
        if let Some(prev) = ids.get(rule.id.as_str()) {
            report.error(
                format!("{base}.id"),
                "duplicate_id",
                format!(
                    "one-to-one NAT id `{}` duplicates nat.one_to_one[{prev}]",
                    rule.id
                ),
            );
        } else {
            ids.insert(rule.id.as_str(), i);
        }
        if let Some(iface) = &rule.interface {
            if !is_valid_interface_name(iface) {
                report.error(
                    format!("{base}.interface"),
                    "invalid_interface",
                    format!("invalid interface name `{iface}`"),
                );
            }
        }
        validate_address_spec(
            &rule.source,
            AddressFamily::Any,
            aliases,
            &format!("{base}.source"),
            report,
        );
        validate_address_spec(
            &rule.target,
            AddressFamily::Any,
            aliases,
            &format!("{base}.target"),
            report,
        );
        if matches!(rule.source, AddressSpec::Any) {
            report.error(
                format!("{base}.source"),
                "invalid_address",
                "one-to-one NAT requires a source address or prefix",
            );
        }
        if matches!(rule.target, AddressSpec::Any) {
            report.error(
                format!("{base}.target"),
                "invalid_address",
                "one-to-one NAT requires a target address or prefix",
            );
        }
        if let (Some(source_v6), Some(target_v6)) = (
            address_spec_family(&rule.source, aliases),
            address_spec_family(&rule.target, aliases),
        ) {
            if source_v6 != target_v6 {
                report.error(
                    format!("{base}.target"),
                    "address_family_mismatch",
                    "one-to-one NAT source and target must use the same address family",
                );
            }
        }
        if let (Some(source_len), Some(target_len)) = (
            address_spec_prefix_len(&rule.source, aliases),
            address_spec_prefix_len(&rule.target, aliases),
        ) {
            if source_len != target_len {
                report.error(
                    format!("{base}.target"),
                    "prefix_length_mismatch",
                    format!(
                        "one-to-one NAT source prefix length /{source_len} must match target prefix length /{target_len}"
                    ),
                );
            }
        }
        validate_description(&rule.description, &format!("{base}.description"), report);
    }
}

fn validate_nptv6_network(net: &ipnet::IpNet, path: &str, report: &mut ValidationReport) {
    let addr = net.addr();
    if addr.is_unspecified() || addr.is_loopback() || addr.is_multicast() {
        report.error(
            path,
            "invalid_address",
            "NPTv6 prefix must be a unicast IPv6 network",
        );
    }
    if net.prefix_len() == 0 || net.prefix_len() > 64 {
        report.error(
            path,
            "invalid_prefix",
            "NPTv6 prefix length must be between 1 and 64",
        );
    }
}

fn validate_nptv6_prefix(
    spec: &AddressSpec,
    aliases: &AliasResolver<'_>,
    path: &str,
    report: &mut ValidationReport,
) -> Option<u8> {
    match spec {
        AddressSpec::Network(cidr) => match parse_cidr(cidr) {
            Some(net) if net.addr().is_ipv6() => {
                validate_nptv6_network(&net, path, report);
                Some(net.prefix_len())
            }
            Some(_) => {
                report.error(
                    path,
                    "address_family_mismatch",
                    "NPTv6 requires IPv6 prefixes",
                );
                None
            }
            None => {
                report.error(
                    path,
                    "invalid_address",
                    format!("`{cidr}` is not a valid CIDR network"),
                );
                None
            }
        },
        AddressSpec::Alias(name) => match aliases.find(name) {
            None => {
                report.error(
                    path,
                    "unknown_alias",
                    format!("alias `{name}` is not defined"),
                );
                None
            }
            Some(alias) if !alias.enabled => {
                report.error(
                    path,
                    "alias_disabled",
                    format!("alias `{}` is disabled", alias.name),
                );
                None
            }
            Some(alias) if alias.kind != AliasKind::Network => {
                report.error(
                    path,
                    "wrong_alias_kind",
                    format!(
                        "alias `{}` is a {} alias; NPTv6 requires an IPv6 network alias",
                        alias.name,
                        alias.kind.as_str()
                    ),
                );
                None
            }
            Some(alias) => {
                if alias.content.is_empty() {
                    report.error(
                        path,
                        "address_family_mismatch",
                        "NPTv6 requires IPv6 prefixes",
                    );
                    return None;
                }
                let mut lengths = HashSet::new();
                let mut all_ipv6 = true;
                for entry in &alias.content {
                    match parse_cidr(entry) {
                        Some(net) if net.addr().is_ipv6() => {
                            validate_nptv6_network(&net, path, report);
                            lengths.insert(net.prefix_len());
                        }
                        _ => all_ipv6 = false,
                    }
                }
                if !all_ipv6 {
                    report.error(
                        path,
                        "address_family_mismatch",
                        "NPTv6 requires IPv6 prefixes",
                    );
                    return None;
                }
                if lengths.len() != 1 {
                    report.error(
                        path,
                        "prefix_length_mismatch",
                        format!(
                            "NPTv6 network alias `{}` must contain prefixes of a single length",
                            alias.name
                        ),
                    );
                    return None;
                }
                lengths.into_iter().next()
            }
        },
        AddressSpec::Host(_) | AddressSpec::Any => {
            report.error(
                path,
                "invalid_address",
                "NPTv6 requires an IPv6 prefix in CIDR notation",
            );
            None
        }
        AddressSpec::Interface(ifname) => {
            if !is_valid_interface_name(ifname) {
                report.error(
                    path,
                    "invalid_interface",
                    format!("invalid interface name `{ifname}`"),
                );
            } else {
                report.error(
                    path,
                    "invalid_address",
                    "NPTv6 requires an IPv6 prefix in CIDR notation",
                );
            }
            None
        }
    }
}

fn validate_nptv6(rules: &[Nptv6Rule], aliases: &AliasResolver<'_>, report: &mut ValidationReport) {
    let mut ids: HashMap<&str, usize> = HashMap::new();
    for (i, rule) in rules.iter().enumerate() {
        let base = format!("nat.nptv6[{i}]");
        if let Some(prev) = ids.get(rule.id.as_str()) {
            report.error(
                format!("{base}.id"),
                "duplicate_id",
                format!("NPTv6 id `{}` duplicates nat.nptv6[{prev}]", rule.id),
            );
        } else {
            ids.insert(rule.id.as_str(), i);
        }
        if let Some(iface) = &rule.interface {
            if !is_valid_interface_name(iface) {
                report.error(
                    format!("{base}.interface"),
                    "invalid_interface",
                    format!("invalid interface name `{iface}`"),
                );
            }
        }
        let internal_path = format!("{base}.internal");
        let external_path = format!("{base}.external");
        let internal_len = validate_nptv6_prefix(&rule.internal, aliases, &internal_path, report);
        let external_len = validate_nptv6_prefix(&rule.external, aliases, &external_path, report);
        if let (Some(internal), Some(external)) = (internal_len, external_len) {
            if internal != external {
                report.error(
                    external_path,
                    "prefix_length_mismatch",
                    format!(
                        "NPTv6 internal prefix /{internal} and external prefix /{external} must have equal prefix lengths"
                    ),
                );
            }
        }
        validate_description(&rule.description, &format!("{base}.description"), report);
    }
}
