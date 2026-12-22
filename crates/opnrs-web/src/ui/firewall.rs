//! Firewall UI: rules, aliases, schedules, pf settings, NAT.

use super::{
    common_for, form_checkbox, form_field, form_opt_u32, form_required, form_u16, parse_form,
    parse_lines, redirect_flash, render_template, ui_result, verify_form, Flash,
};
use crate::auth::AuthActor;
use crate::error::ApiError;
use crate::state::AppState;
use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Router};
use opnrs_core::Id;
use opnrs_pf::{
    Action, AddressFamily, AddressSpec, Alias, AliasKind, BlockPolicy, Direction, Endpoint,
    FilterRule, OutboundRule, OutboundTarget, OverloadFlush, PfOptimization, PortForward, PortSpec,
    Protocol, RateSpec, Reassembly, Schedule, SourceTrack, StateDefaults, StateMode, StatePolicy,
    Syncookies, TcpFlag, TcpFlags, Weekday,
};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/firewall/rules", get(rules_page))
        .route("/firewall/rules/new", get(rule_new_page).post(rule_create))
        .route(
            "/firewall/rules/{id}/edit",
            get(rule_edit_page).post(rule_update),
        )
        .route("/firewall/rules/{id}/delete", post(rule_delete))
        .route("/firewall/rules/{id}/toggle", post(rule_toggle))
        .route("/firewall/rules/{id}/move/{direction}", post(rule_move))
        .route("/firewall/aliases", get(aliases_page).post(alias_create))
        .route(
            "/firewall/aliases/{id}/edit",
            get(alias_edit_page).post(alias_update),
        )
        .route("/firewall/aliases/{id}/delete", post(alias_delete))
        .route(
            "/firewall/schedules",
            get(schedules_page).post(schedule_create),
        )
        .route(
            "/firewall/schedules/{id}/edit",
            get(schedule_edit_page).post(schedule_update),
        )
        .route("/firewall/schedules/{id}/delete", post(schedule_delete))
        .route("/firewall/settings", get(settings_page).post(settings_save))
        .route("/firewall/nat/port_forward", get(pf_page).post(pf_create))
        .route(
            "/firewall/nat/port_forward/{id}/edit",
            get(pf_edit_page).post(pf_update),
        )
        .route("/firewall/nat/port_forward/{id}/delete", post(pf_delete))
        .route(
            "/firewall/nat/outbound",
            get(outbound_page).post(outbound_create),
        )
        .route(
            "/firewall/nat/outbound/{id}/edit",
            get(outbound_edit_page).post(outbound_update),
        )
        .route("/firewall/nat/outbound/{id}/delete", post(outbound_delete))
}

fn devices(state: &AppState) -> Vec<String> {
    state.config_read(super::configured_device_names)
}

// ------------------------------------------------------------------ enum form mappings

fn action_str(a: Action) -> &'static str {
    match a {
        Action::Pass => "pass",
        Action::Block => "block",
        Action::Reject => "reject",
        Action::Match => "match",
    }
}
fn parse_action(s: &str) -> Result<Action, ApiError> {
    match s {
        "pass" => Ok(Action::Pass),
        "block" => Ok(Action::Block),
        "reject" => Ok(Action::Reject),
        "match" => Ok(Action::Match),
        other => Err(ApiError::bad_request(format!("invalid action: {other}"))),
    }
}
fn family_str(f: AddressFamily) -> &'static str {
    match f {
        AddressFamily::Any => "any",
        AddressFamily::Inet => "inet",
        AddressFamily::Inet6 => "inet6",
    }
}
fn parse_family(s: &str) -> Result<AddressFamily, ApiError> {
    match s {
        "any" | "" => Ok(AddressFamily::Any),
        "inet" => Ok(AddressFamily::Inet),
        "inet6" => Ok(AddressFamily::Inet6),
        other => Err(ApiError::bad_request(format!(
            "invalid address family: {other}"
        ))),
    }
}
fn protocol_str(p: Protocol) -> &'static str {
    match p {
        Protocol::Any => "any",
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        Protocol::TcpUdp => "tcp_udp",
        Protocol::Icmp => "icmp",
        Protocol::Icmp6 => "icmp6",
        Protocol::Gre => "gre",
        Protocol::Esp => "esp",
        Protocol::Ah => "ah",
    }
}
fn parse_protocol(s: &str) -> Result<Protocol, ApiError> {
    match s {
        "any" | "" => Ok(Protocol::Any),
        "tcp" => Ok(Protocol::Tcp),
        "udp" => Ok(Protocol::Udp),
        "tcp_udp" => Ok(Protocol::TcpUdp),
        "icmp" => Ok(Protocol::Icmp),
        "icmp6" => Ok(Protocol::Icmp6),
        "gre" => Ok(Protocol::Gre),
        "esp" => Ok(Protocol::Esp),
        "ah" => Ok(Protocol::Ah),
        other => Err(ApiError::bad_request(format!("invalid protocol: {other}"))),
    }
}
fn direction_str(d: Direction) -> &'static str {
    match d {
        Direction::In => "in",
        Direction::Out => "out",
        Direction::Any => "any",
    }
}
fn parse_direction(s: &str) -> Result<Direction, ApiError> {
    match s {
        "in" | "" => Ok(Direction::In),
        "out" => Ok(Direction::Out),
        "any" => Ok(Direction::Any),
        other => Err(ApiError::bad_request(format!("invalid direction: {other}"))),
    }
}
fn state_str(s: StateMode) -> &'static str {
    match s {
        StateMode::Keep => "keep",
        StateMode::Modulate => "modulate",
        StateMode::Synproxy => "synproxy",
        StateMode::None => "none",
    }
}
fn parse_state(s: &str) -> Result<StateMode, ApiError> {
    match s {
        "keep" | "" => Ok(StateMode::Keep),
        "modulate" => Ok(StateMode::Modulate),
        "synproxy" => Ok(StateMode::Synproxy),
        "none" => Ok(StateMode::None),
        other => Err(ApiError::bad_request(format!(
            "invalid state mode: {other}"
        ))),
    }
}
fn source_track_str(t: &SourceTrack) -> &'static str {
    match t {
        SourceTrack::Rule => "rule",
        SourceTrack::Global => "global",
    }
}
fn parse_source_track(s: &str) -> Result<Option<SourceTrack>, ApiError> {
    match s {
        "" | "none" => Ok(None),
        "rule" => Ok(Some(SourceTrack::Rule)),
        "global" => Ok(Some(SourceTrack::Global)),
        other => Err(ApiError::bad_request(format!(
            "invalid source tracking: {other}"
        ))),
    }
}
fn overload_flush_str(f: &OverloadFlush) -> &'static str {
    match f {
        OverloadFlush::None => "",
        OverloadFlush::Flush => "flush",
        OverloadFlush::Global => "global",
    }
}
fn parse_overload_flush(s: &str) -> Result<OverloadFlush, ApiError> {
    match s {
        "" | "none" => Ok(OverloadFlush::None),
        "flush" => Ok(OverloadFlush::Flush),
        "global" => Ok(OverloadFlush::Global),
        other => Err(ApiError::bad_request(format!(
            "invalid overload flush mode: {other}"
        ))),
    }
}
fn syncookies_str(s: &Syncookies) -> &'static str {
    match s {
        Syncookies::Never => "never",
        Syncookies::Adaptive => "adaptive",
        Syncookies::Always => "always",
    }
}
fn parse_syncookies(s: &str) -> Result<Syncookies, ApiError> {
    match s {
        "" | "adaptive" => Ok(Syncookies::Adaptive),
        "never" => Ok(Syncookies::Never),
        "always" => Ok(Syncookies::Always),
        other => Err(ApiError::bad_request(format!(
            "invalid syncookies mode: {other}"
        ))),
    }
}
fn reassembly_str(r: &Option<Reassembly>) -> &'static str {
    match r {
        None => "default",
        Some(r) if r.enabled && r.no_df => "yes_no_df",
        Some(r) if r.enabled => "yes",
        Some(r) if r.no_df => "no_no_df",
        Some(_) => "no",
    }
}
fn parse_reassembly(s: &str) -> Result<Option<Reassembly>, ApiError> {
    match s {
        "" | "default" => Ok(None),
        "yes" => Ok(Some(Reassembly {
            enabled: true,
            no_df: false,
        })),
        "no" => Ok(Some(Reassembly {
            enabled: false,
            no_df: false,
        })),
        "yes_no_df" => Ok(Some(Reassembly {
            enabled: true,
            no_df: true,
        })),
        "no_no_df" => Ok(Some(Reassembly {
            enabled: false,
            no_df: true,
        })),
        other => Err(ApiError::bad_request(format!(
            "invalid reassembly mode: {other}"
        ))),
    }
}

fn address_to_form(a: &AddressSpec) -> (String, String) {
    match a {
        AddressSpec::Any => ("any".into(), String::new()),
        AddressSpec::Host(v) => ("host".into(), v.clone()),
        AddressSpec::Network(v) => ("network".into(), v.clone()),
        AddressSpec::Alias(v) => ("alias".into(), v.clone()),
        AddressSpec::Interface(v) => ("interface".into(), v.clone()),
    }
}
fn parse_address(kind: &str, value: &str) -> Result<AddressSpec, ApiError> {
    let value = value.trim();
    match kind {
        "any" | "" => Ok(AddressSpec::Any),
        "host" => {
            if value.is_empty() {
                return Err(ApiError::bad_request("host address is required"));
            }
            Ok(AddressSpec::Host(value.to_string()))
        }
        "network" => {
            if value.is_empty() {
                return Err(ApiError::bad_request("network address is required"));
            }
            Ok(AddressSpec::Network(value.to_string()))
        }
        "alias" => {
            if value.is_empty() {
                return Err(ApiError::bad_request("alias name is required"));
            }
            Ok(AddressSpec::Alias(value.to_string()))
        }
        "interface" => {
            if value.is_empty() {
                return Err(ApiError::bad_request("interface name is required"));
            }
            Ok(AddressSpec::Interface(value.to_string()))
        }
        other => Err(ApiError::bad_request(format!(
            "invalid address type: {other}"
        ))),
    }
}
fn address_display(a: &AddressSpec) -> String {
    match a {
        AddressSpec::Any => "any".into(),
        AddressSpec::Host(v) => v.clone(),
        AddressSpec::Network(v) => v.clone(),
        AddressSpec::Alias(v) => format!("<{v}>"),
        AddressSpec::Interface(v) => format!("({v})"),
    }
}
fn port_to_form(p: &PortSpec) -> (String, String) {
    match p {
        PortSpec::Any => ("any".into(), String::new()),
        PortSpec::Port(n) => ("port".into(), n.to_string()),
        PortSpec::Range(a, b) => ("range".into(), format!("{a}:{b}")),
        PortSpec::Alias(v) => ("alias".into(), v.clone()),
    }
}
fn parse_port(kind: &str, value: &str) -> Result<PortSpec, ApiError> {
    let value = value.trim();
    match kind {
        "any" | "" => Ok(PortSpec::Any),
        "port" => Ok(PortSpec::Port(value.parse::<u16>().map_err(|_| {
            ApiError::bad_request("port must be a number 0-65535")
        })?)),
        "range" => {
            let (a, b) = value
                .split_once(':')
                .ok_or_else(|| ApiError::bad_request("port range must be formatted start:end"))?;
            let a: u16 = a
                .trim()
                .parse()
                .map_err(|_| ApiError::bad_request("invalid range start port"))?;
            let b: u16 = b
                .trim()
                .parse()
                .map_err(|_| ApiError::bad_request("invalid range end port"))?;
            Ok(PortSpec::Range(a, b))
        }
        "alias" => {
            if value.is_empty() {
                return Err(ApiError::bad_request("port alias name is required"));
            }
            Ok(PortSpec::Alias(value.to_string()))
        }
        other => Err(ApiError::bad_request(format!("invalid port type: {other}"))),
    }
}
fn port_display(p: &PortSpec) -> String {
    match p {
        PortSpec::Any => String::new(),
        PortSpec::Port(n) => format!("port {n}"),
        PortSpec::Range(a, b) => format!("port {a}:{b}"),
        PortSpec::Alias(v) => format!("port ${v}"),
    }
}
fn parse_endpoint(form: &HashMap<String, String>, prefix: &str) -> Result<Endpoint, ApiError> {
    let negate = form_checkbox(form, &format!("{prefix}_negate"));
    let addr_kind = form_field(form, &format!("{prefix}_addr_type"));
    let addr_value = form_field(form, &format!("{prefix}_addr_value"));
    let port_kind = form_field(form, &format!("{prefix}_port_type"));
    let port_value = form_field(form, &format!("{prefix}_port_value"));
    Ok(Endpoint {
        negate,
        address: parse_address(addr_kind, addr_value)?,
        port: parse_port(port_kind, port_value)?,
    })
}
fn endpoint_display(e: &Endpoint) -> String {
    let mut s = String::new();
    if e.negate {
        s.push_str("! ");
    }
    s.push_str(&address_display(&e.address));
    let p = port_display(&e.port);
    if !p.is_empty() {
        s.push(' ');
        s.push_str(&p);
    }
    s
}

fn parse_flag_letters(input: &str) -> Result<Vec<TcpFlag>, ApiError> {
    let mut out = Vec::new();
    for c in input.chars() {
        let flag = match c.to_ascii_uppercase() {
            'F' => TcpFlag::Fin,
            'S' => TcpFlag::Syn,
            'R' => TcpFlag::Rst,
            'P' => TcpFlag::Psh,
            'A' => TcpFlag::Ack,
            'U' => TcpFlag::Urg,
            ' ' | ',' | '/' => continue,
            other => {
                return Err(ApiError::bad_request(format!(
                    "invalid TCP flag letter: {other}"
                )))
            }
        };
        out.push(flag);
    }
    Ok(out)
}
fn flags_letters(flags: &[TcpFlag]) -> String {
    flags
        .iter()
        .map(|f| match f {
            TcpFlag::Fin => 'F',
            TcpFlag::Syn => 'S',
            TcpFlag::Rst => 'R',
            TcpFlag::Psh => 'P',
            TcpFlag::Ack => 'A',
            TcpFlag::Urg => 'U',
        })
        .collect()
}

struct FlagOption {
    letter: String,
    label: &'static str,
    selected: bool,
}

fn flag_options(selected: &str) -> Vec<FlagOption> {
    let selected = selected.to_ascii_uppercase();
    [
        ('F', "F (FIN)"),
        ('S', "S (SYN)"),
        ('R', "R (RST)"),
        ('P', "P (PSH)"),
        ('A', "A (ACK)"),
        ('U', "U (URG)"),
    ]
    .into_iter()
    .map(|(letter, label)| FlagOption {
        letter: letter.to_string(),
        label,
        selected: selected.contains(letter),
    })
    .collect()
}

// ------------------------------------------------------------------ rules

#[derive(Template)]
#[template(path = "firewall_rules.html")]
#[allow(dead_code)]
struct RulesTemplate {
    common: super::PageCommon,
    rows: Vec<RuleRow>,
    iface_filter: String,
}

struct RuleRow {
    id: String,
    position: usize,
    enabled: bool,
    action: String,
    action_class: String,
    interface: String,
    family: String,
    protocol: String,
    source: String,
    destination: String,
    label: String,
    protection: String,
    description: String,
}

fn rule_protection_summary(rule: &FilterRule) -> String {
    let mut parts = vec![rule.state.render().to_string()];
    if let Some(n) = rule.max_src_states {
        parts.push(format!("max-src-states {n}"));
    }
    if let Some(n) = rule.max_src_nodes {
        parts.push(format!("max-src-nodes {n}"));
    }
    if let Some(n) = rule.max_src_conn {
        parts.push(format!("max-src-conn {n}"));
    }
    if let Some(rate) = rule.max_src_conn_rate.as_ref() {
        parts.push(format!("max-src-conn-rate {}/{}", rate.count, rate.seconds));
    }
    if let Some(track) = rule.source_track.as_ref() {
        parts.push(format!("source-track {}", source_track_str(track)));
    }
    if let Some(table) = rule
        .overload_table
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        let flush = overload_flush_str(&rule.overload_flush);
        if flush.is_empty() {
            parts.push(format!("overload {table}"));
        } else if flush == "global" {
            parts.push(format!("overload {table} flush global"));
        } else {
            parts.push(format!("overload {table} {flush}"));
        }
    }
    if rule.no_sync {
        parts.push("no-sync".into());
    }
    parts.join(", ")
}

#[derive(Template)]
#[template(path = "firewall_rule_edit.html")]
struct RuleEditTemplate {
    common: super::PageCommon,
    is_new: bool,
    id: String,
    enabled: bool,
    action: String,
    direction: String,
    interface_options: Vec<super::InterfaceOption>,
    rdomain: String,
    rtable: String,
    family: String,
    protocol: String,
    src_negate: bool,
    src_addr_type: String,
    src_addr_value: String,
    src_port_type: String,
    src_port_value: String,
    dst_negate: bool,
    dst_addr_type: String,
    dst_addr_value: String,
    dst_port_type: String,
    dst_port_value: String,
    icmp_type: String,
    use_flags: bool,
    flags_set_options: Vec<FlagOption>,
    flags_keep_options: Vec<FlagOption>,
    state: String,
    log: bool,
    quick: bool,
    label: String,
    schedule: String,
    schedules: Vec<String>,
    gateway: String,
    reply_to: String,
    gateways: Vec<String>,
    pflow: bool,
    delay_ms: String,
    prio: String,
    state_limiter: String,
    state_limiters: Vec<String>,
    source_limiter: String,
    source_limiters: Vec<String>,
    shaper_class: String,
    shaper_classes: Vec<String>,
    queue: String,
    shaper_queues: Vec<String>,
    max_src_states: String,
    max_src_nodes: String,
    max_src_conn: String,
    max_src_conn_rate_count: String,
    max_src_conn_rate_seconds: String,
    source_track: String,
    overload_table: String,
    overload_flush: String,
    no_sync: bool,
    description: String,
}

fn scope_to_form_str(scope: &FilterRule) -> String {
    match &scope.schedule {
        Some(s) => s.clone(),
        None => String::new(),
    }
}

fn rule_to_template(
    state: &AppState,
    actor: &AuthActor,
    rule: &FilterRule,
    is_new: bool,
) -> RuleEditTemplate {
    let common = common_for(
        state,
        actor,
        "/firewall/rules",
        if is_new {
            "Add Firewall Rule"
        } else {
            "Edit Firewall Rule"
        },
        None,
    );
    let (src_addr_type, src_addr_value) = address_to_form(&rule.source.address);
    let (src_port_type, src_port_value) = port_to_form(&rule.source.port);
    let (dst_addr_type, dst_addr_value) = address_to_form(&rule.destination.address);
    let (dst_port_type, dst_port_value) = port_to_form(&rule.destination.port);
    let (use_flags, flags_set, flags_keep) = match &rule.tcp_flags {
        Some(f) => (true, flags_letters(&f.set), flags_letters(&f.keep)),
        None => (false, String::new(), String::new()),
    };
    let flag_set_options = flag_options(&flags_set);
    let flag_keep_options = flag_options(&flags_keep);
    let devices = devices(state);
    let interface_options =
        super::interface_options(&devices, std::slice::from_ref(&rule.interface));
    let schedules = state.config_read(|c| {
        c.firewall
            .schedules
            .iter()
            .map(|s| s.name.clone())
            .collect()
    });
    let (
        mut gateways,
        mut state_limiters,
        mut source_limiters,
        mut shaper_classes,
        mut shaper_queues,
    ) = state.config_read(|c| {
        let mut gateways: Vec<String> = c.network.gateways.iter().map(|g| g.name.clone()).collect();
        gateways.extend(c.network.gateway_groups.iter().map(|g| g.name.clone()));
        let shaping = &c.firewall.traffic_shaping;
        let state_limiters: Vec<String> = shaping
            .state_limiters
            .iter()
            .map(|l| l.name.clone())
            .collect();
        let source_limiters: Vec<String> = shaping
            .source_limiters
            .iter()
            .map(|l| l.name.clone())
            .collect();
        let shaper_classes: Vec<String> = shaping.classes.iter().map(|c| c.name.clone()).collect();
        let mut shaper_queues: Vec<String> =
            shaping.queues.iter().map(|q| q.name.clone()).collect();
        for policy in &shaping.policies {
            let name = policy.queue_name();
            if !shaper_queues.iter().any(|q| q == &name) {
                shaper_queues.push(name);
            }
        }
        (
            gateways,
            state_limiters,
            source_limiters,
            shaper_classes,
            shaper_queues,
        )
    });
    if let Some(g) = rule.gateway.as_deref().filter(|g| !g.is_empty()) {
        if !gateways.iter().any(|x| x == g) {
            gateways.push(g.to_string());
        }
    }
    if let Some(g) = rule.reply_to.as_deref().filter(|g| !g.is_empty()) {
        if !gateways.iter().any(|x| x == g) {
            gateways.push(g.to_string());
        }
    }
    if let Some(l) = rule.state_limiter.as_deref().filter(|l| !l.is_empty()) {
        if !state_limiters.iter().any(|x| x == l) {
            state_limiters.push(l.to_string());
        }
    }
    if let Some(l) = rule.source_limiter.as_deref().filter(|l| !l.is_empty()) {
        if !source_limiters.iter().any(|x| x == l) {
            source_limiters.push(l.to_string());
        }
    }
    if let Some(c) = rule.shaper_class.as_deref().filter(|c| !c.is_empty()) {
        if !shaper_classes.iter().any(|x| x == c) {
            shaper_classes.push(c.to_string());
        }
    }
    if let Some(q) = rule.queue.as_deref().filter(|q| !q.is_empty()) {
        if !shaper_queues.iter().any(|x| x == q) {
            shaper_queues.push(q.to_string());
        }
    }
    RuleEditTemplate {
        is_new,
        id: rule.id.to_string(),
        enabled: rule.enabled,
        action: action_str(rule.action).into(),
        direction: direction_str(rule.direction).into(),
        interface_options,
        rdomain: rule.rdomain.map(|v| v.to_string()).unwrap_or_default(),
        rtable: rule.rtable.map(|v| v.to_string()).unwrap_or_default(),
        family: family_str(rule.family).into(),
        protocol: protocol_str(rule.protocol).into(),
        src_negate: rule.source.negate,
        src_addr_type,
        src_addr_value,
        src_port_type,
        src_port_value,
        dst_negate: rule.destination.negate,
        dst_addr_type,
        dst_addr_value,
        dst_port_type,
        dst_port_value,
        icmp_type: rule.icmp_type.clone().unwrap_or_default(),
        use_flags,
        flags_set_options: flag_set_options,
        flags_keep_options: flag_keep_options,
        state: state_str(rule.state).into(),
        log: rule.log,
        quick: rule.quick,
        label: rule.label.clone(),
        schedule: scope_to_form_str(rule),
        schedules,
        gateway: rule.gateway.clone().unwrap_or_default(),
        reply_to: rule.reply_to.clone().unwrap_or_default(),
        gateways,
        pflow: rule.pflow,
        delay_ms: rule.delay_ms.map(|v| v.to_string()).unwrap_or_default(),
        prio: rule.prio.map(|v| v.to_string()).unwrap_or_default(),
        state_limiter: rule.state_limiter.clone().unwrap_or_default(),
        state_limiters,
        source_limiter: rule.source_limiter.clone().unwrap_or_default(),
        source_limiters,
        shaper_class: rule.shaper_class.clone().unwrap_or_default(),
        shaper_classes,
        queue: rule.queue.clone().unwrap_or_default(),
        shaper_queues,
        max_src_states: rule
            .max_src_states
            .map(|v| v.to_string())
            .unwrap_or_default(),
        max_src_nodes: rule
            .max_src_nodes
            .map(|v| v.to_string())
            .unwrap_or_default(),
        max_src_conn: rule.max_src_conn.map(|v| v.to_string()).unwrap_or_default(),
        max_src_conn_rate_count: rule
            .max_src_conn_rate
            .as_ref()
            .map(|r| r.count.to_string())
            .unwrap_or_default(),
        max_src_conn_rate_seconds: rule
            .max_src_conn_rate
            .as_ref()
            .map(|r| r.seconds.to_string())
            .unwrap_or_default(),
        source_track: rule
            .source_track
            .as_ref()
            .map(source_track_str)
            .unwrap_or("")
            .into(),
        overload_table: rule.overload_table.clone().unwrap_or_default(),
        overload_flush: overload_flush_str(&rule.overload_flush).into(),
        no_sync: rule.no_sync,
        description: rule.description.clone(),
        common,
    }
}

fn rule_from_form(
    form: &HashMap<String, String>,
    body: &str,
    id: Id,
) -> Result<FilterRule, ApiError> {
    let icmp_type = {
        let v = form_field(form, "icmp_type");
        if v.is_empty() {
            None
        } else {
            Some(v.to_string())
        }
    };
    let tcp_flags = if form_checkbox(form, "use_flags") {
        let set_raw = super::form_list(body, "flags_set").join("");
        let keep_raw = super::form_list(body, "flags_keep").join("");
        let set = parse_flag_letters(&set_raw)?;
        let keep = parse_flag_letters(&keep_raw)?;
        Some(TcpFlags { set, keep })
    } else {
        None
    };
    let schedule = {
        let v = form_field(form, "schedule");
        if v.is_empty() {
            None
        } else {
            Some(v.to_string())
        }
    };
    let opt_text = |key: &str| {
        let v = form_field(form, key);
        if v.is_empty() {
            None
        } else {
            Some(v.to_string())
        }
    };
    let delay_ms = form_opt_u32(form, "delay_ms", "Packet delay")?;
    let prio = {
        let v = form_field(form, "prio");
        if v.is_empty() {
            None
        } else {
            let parsed: u8 = v
                .parse()
                .map_err(|_| ApiError::bad_request("priority must be a number between 0 and 7"))?;
            Some(parsed)
        }
    };
    let rdomain =
        {
            let v = form_field(form, "rdomain");
            if v.is_empty() {
                None
            } else {
                Some(v.parse::<u8>().map_err(|_| {
                    ApiError::bad_request("rdomain must be a number between 0 and 255")
                })?)
            }
        };
    let rtable =
        {
            let v = form_field(form, "rtable");
            if v.is_empty() {
                None
            } else {
                Some(v.parse::<u8>().map_err(|_| {
                    ApiError::bad_request("rtable must be a number between 0 and 255")
                })?)
            }
        };
    let interface_field = form_field(form, "interface");
    let interface = match rdomain {
        Some(_) => {
            if !interface_field.is_empty() {
                return Err(ApiError::bad_request(
                    "specify either interface or rdomain, not both",
                ));
            }
            String::new()
        }
        None => form_required(form, "interface", "Interface")?,
    };
    let max_src_states = form_opt_u32(form, "max_src_states", "Max source states")?;
    let max_src_nodes = form_opt_u32(form, "max_src_nodes", "Max source nodes")?;
    let max_src_conn = form_opt_u32(form, "max_src_conn", "Max source connections")?;
    let rate_count = form_field(form, "max_src_conn_rate_count");
    let rate_seconds = form_field(form, "max_src_conn_rate_seconds");
    let max_src_conn_rate = match (rate_count.is_empty(), rate_seconds.is_empty()) {
        (true, true) => None,
        (false, false) => {
            let count = rate_count.parse::<u32>().map_err(|_| {
                ApiError::bad_request(
                    "max source connection rate count must be a non-negative integer",
                )
            })?;
            let seconds = rate_seconds.parse::<u32>().map_err(|_| {
                ApiError::bad_request(
                    "max source connection rate seconds must be a non-negative integer",
                )
            })?;
            Some(RateSpec { count, seconds })
        }
        _ => {
            return Err(ApiError::bad_request(
                "max source connection rate requires both count and seconds",
            ))
        }
    };
    let source_track = parse_source_track(form_field(form, "source_track"))?;
    let overload_flush = parse_overload_flush(form_field(form, "overload_flush"))?;
    Ok(FilterRule {
        id,
        enabled: form_checkbox(form, "enabled"),
        action: parse_action(form_field(form, "action"))?,
        direction: parse_direction(form_field(form, "direction"))?,
        interface,
        rdomain,
        rtable,
        family: parse_family(form_field(form, "family"))?,
        protocol: parse_protocol(form_field(form, "protocol"))?,
        source: parse_endpoint(form, "src")?,
        destination: parse_endpoint(form, "dst")?,
        icmp_type,
        tcp_flags,
        state: parse_state(form_field(form, "state"))?,
        log: form_checkbox(form, "log"),
        quick: form_checkbox(form, "quick"),
        label: form_field(form, "label").to_string(),
        schedule,
        gateway: opt_text("gateway"),
        reply_to: opt_text("reply_to"),
        pflow: form_checkbox(form, "pflow"),
        delay_ms,
        prio,
        state_limiter: opt_text("state_limiter"),
        source_limiter: opt_text("source_limiter"),
        shaper_class: opt_text("shaper_class"),
        queue: opt_text("queue"),
        max_src_states,
        max_src_nodes,
        max_src_conn,
        max_src_conn_rate,
        source_track,
        overload_table: opt_text("overload_table"),
        overload_flush,
        no_sync: form_checkbox(form, "no_sync"),
        description: form_field(form, "description").to_string(),
    })
}

async fn rules_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let iface_filter = q.get("iface").cloned().unwrap_or_default();
    let common = common_for(
        &state,
        &actor,
        "/firewall/rules",
        "Firewall Rules",
        flash.as_ref(),
    );
    let rows = state.config_read(|c| {
        c.firewall
            .rules
            .iter()
            .enumerate()
            .filter(|(_, r)| iface_filter.is_empty() || r.interface == iface_filter)
            .map(|(i, r)| RuleRow {
                id: r.id.to_string(),
                position: i + 1,
                enabled: r.enabled,
                action: action_str(r.action).into(),
                action_class: match r.action {
                    Action::Pass => "badge-success",
                    Action::Block | Action::Reject => "badge-danger",
                    Action::Match => "badge-info",
                }
                .into(),
                interface: if let Some(rdomain) = r.rdomain {
                    format!("rdomain {rdomain}")
                } else {
                    r.interface.clone()
                },
                family: family_str(r.family).into(),
                protocol: protocol_str(r.protocol).into(),
                source: endpoint_display(&r.source),
                destination: endpoint_display(&r.destination),
                label: r.label.clone(),
                protection: rule_protection_summary(r),
                description: r.description.clone(),
            })
            .collect()
    });
    render_template(
        StatusCode::OK,
        &RulesTemplate {
            common,
            rows,
            iface_filter,
        },
    )
}

async fn rule_new_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
) -> Response {
    let rule = FilterRule {
        id: Id::new(),
        enabled: true,
        quick: true,
        interface: devices(&state).into_iter().next().unwrap_or_default(),
        ..FilterRule::default()
    };
    let tpl = rule_to_template(&state, &actor, &rule, true);
    render_template(StatusCode::OK, &tpl)
}

async fn rule_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let rule = rule_from_form(&form, &body, Id::new())?;
        let rid = rule.id.to_string();
        state.mutate_config(actor.actor_name(), "rule.create", &rid, None, |cfg| {
            cfg.firewall.rules.push(rule.clone());
            Ok(())
        })?;
        Ok(redirect_flash(
            "/firewall/rules",
            "success",
            "Firewall rule created.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn rule_edit_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let rule = state
            .config_read(|c| {
                c.firewall
                    .rules
                    .iter()
                    .find(|r| r.id.as_str() == id)
                    .cloned()
            })
            .ok_or_else(|| ApiError::not_found(format!("rule `{id}` not found")))?;
        let mut tpl = rule_to_template(&state, &actor, &rule, false);
        if let Some(f) = Flash::from_query(&q) {
            tpl.common.flash_message = f.message;
            tpl.common.flash_kind = f.kind;
        }
        Ok(render_template(StatusCode::OK, &tpl))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn rule_update(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let rid = Id::parse(&id)?;
        let replacement = rule_from_form(&form, &body, rid)?;
        state.mutate_config(actor.actor_name(), "rule.update", &id, None, |cfg| {
            let slot = cfg
                .firewall
                .rules
                .iter_mut()
                .find(|r| r.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("rule `{id}` not found")))?;
            *slot = replacement.clone();
            Ok(())
        })?;
        Ok(redirect_flash(
            "/firewall/rules",
            "success",
            "Firewall rule updated.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn rule_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(actor.actor_name(), "rule.delete", &id, None, |cfg| {
            let pos = cfg
                .firewall
                .rules
                .iter()
                .position(|r| r.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("rule `{id}` not found")))?;
            cfg.firewall.rules.remove(pos);
            Ok(())
        })?;
        Ok(redirect_flash(
            "/firewall/rules",
            "success",
            "Firewall rule deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn rule_toggle(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(actor.actor_name(), "rule.toggle", &id, None, |cfg| {
            let rule = cfg
                .firewall
                .rules
                .iter_mut()
                .find(|r| r.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("rule `{id}` not found")))?;
            rule.enabled = !rule.enabled;
            Ok(())
        })?;
        Ok(redirect_flash(
            "/firewall/rules",
            "success",
            "Rule state changed.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn rule_move(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path((id, direction)): Path<(String, String)>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(actor.actor_name(), "rule.move", &id, None, |cfg| {
            let rules = &mut cfg.firewall.rules;
            let pos = rules
                .iter()
                .position(|r| r.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("rule `{id}` not found")))?;
            match direction.as_str() {
                "up" if pos > 0 => rules.swap(pos, pos - 1),
                "down" if pos + 1 < rules.len() => rules.swap(pos, pos + 1),
                "up" | "down" => {}
                _ => return Err(ApiError::bad_request("direction must be up or down")),
            }
            Ok(())
        })?;
        Ok(redirect_flash(
            "/firewall/rules",
            "success",
            "Rule order updated.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ aliases

#[derive(Template)]
#[template(path = "firewall_aliases.html")]
struct AliasesTemplate {
    common: super::PageCommon,
    rows: Vec<AliasRow>,
}

struct AliasRow {
    id: String,
    name: String,
    kind: String,
    content: String,
    description: String,
    enabled: bool,
}

#[derive(Template)]
#[template(path = "firewall_alias_edit.html")]
#[allow(dead_code)]
struct AliasEditTemplate {
    common: super::PageCommon,
    is_new: bool,
    id: String,
    name: String,
    kind: String,
    content: String,
    description: String,
    enabled: bool,
}

fn alias_kind_str(k: AliasKind) -> &'static str {
    match k {
        AliasKind::Host => "host",
        AliasKind::Network => "network",
        AliasKind::Port => "port",
        AliasKind::Url => "url",
        AliasKind::GeoIp => "geoip",
    }
}
fn parse_alias_kind(s: &str) -> Result<AliasKind, ApiError> {
    match s {
        "host" => Ok(AliasKind::Host),
        "network" => Ok(AliasKind::Network),
        "port" => Ok(AliasKind::Port),
        "url" => Ok(AliasKind::Url),
        "geoip" => Ok(AliasKind::GeoIp),
        other => Err(ApiError::bad_request(format!(
            "invalid alias type: {other}"
        ))),
    }
}

async fn aliases_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/firewall/aliases",
        "Aliases",
        flash.as_ref(),
    );
    let rows = state.config_read(|c| {
        c.firewall
            .aliases
            .iter()
            .map(|a| AliasRow {
                id: a.id.to_string(),
                name: a.name.clone(),
                kind: alias_kind_str(a.kind).into(),
                content: a.content.join(", "),
                description: a.description.clone(),
                enabled: a.enabled,
            })
            .collect()
    });
    render_template(StatusCode::OK, &AliasesTemplate { common, rows })
}

async fn alias_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let alias = Alias {
            id: Id::new(),
            name: form_required(&form, "name", "Alias name")?,
            kind: parse_alias_kind(form_field(&form, "kind"))?,
            content: parse_lines(form_field(&form, "content")),
            description: form_field(&form, "description").to_string(),
            enabled: form_checkbox(&form, "enabled"),
        };
        let name = alias.name.clone();
        state.mutate_config(actor.actor_name(), "alias.create", &name, None, |cfg| {
            cfg.firewall.aliases.push(alias.clone());
            Ok(())
        })?;
        Ok(redirect_flash(
            "/firewall/aliases",
            "success",
            &format!("Alias `{name}` created."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn alias_edit_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let alias = state
            .config_read(|c| {
                c.firewall
                    .aliases
                    .iter()
                    .find(|a| a.id.as_str() == id)
                    .cloned()
            })
            .ok_or_else(|| ApiError::not_found(format!("alias `{id}` not found")))?;
        let mut common = common_for(
            &state,
            &actor,
            "/firewall/aliases",
            "Edit Alias",
            Flash::from_query(&q).as_ref(),
        );
        if let Some(f) = Flash::from_query(&q) {
            common.flash_message = f.message;
            common.flash_kind = f.kind;
        }
        let tpl = AliasEditTemplate {
            is_new: false,
            id: alias.id.to_string(),
            name: alias.name.clone(),
            kind: alias_kind_str(alias.kind).into(),
            content: alias.content.join("\n"),
            description: alias.description.clone(),
            enabled: alias.enabled,
            common,
        };
        Ok(render_template(StatusCode::OK, &tpl))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn alias_update(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let replacement = Alias {
            id: Id::parse(&id)?,
            name: form_required(&form, "name", "Alias name")?,
            kind: parse_alias_kind(form_field(&form, "kind"))?,
            content: parse_lines(form_field(&form, "content")),
            description: form_field(&form, "description").to_string(),
            enabled: form_checkbox(&form, "enabled"),
        };
        let name = replacement.name.clone();
        state.mutate_config(actor.actor_name(), "alias.update", &id, None, |cfg| {
            let slot = cfg
                .firewall
                .aliases
                .iter_mut()
                .find(|a| a.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("alias `{id}` not found")))?;
            *slot = replacement.clone();
            Ok(())
        })?;
        Ok(redirect_flash(
            "/firewall/aliases",
            "success",
            &format!("Alias `{name}` updated."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn alias_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(actor.actor_name(), "alias.delete", &id, None, |cfg| {
            let pos = cfg
                .firewall
                .aliases
                .iter()
                .position(|a| a.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("alias `{id}` not found")))?;
            cfg.firewall.aliases.remove(pos);
            Ok(())
        })?;
        Ok(redirect_flash(
            "/firewall/aliases",
            "success",
            "Alias deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ schedules

#[derive(Template)]
#[template(path = "firewall_schedules.html")]
struct SchedulesTemplate {
    common: super::PageCommon,
    rows: Vec<ScheduleRow>,
}

struct ScheduleRow {
    id: String,
    name: String,
    days: String,
    start_time: String,
    end_time: String,
    description: String,
}

#[derive(Template)]
#[template(path = "firewall_schedule_edit.html")]
struct ScheduleEditTemplate {
    common: super::PageCommon,
    id: String,
    name: String,
    mon: bool,
    tue: bool,
    wed: bool,
    thu: bool,
    fri: bool,
    sat: bool,
    sun: bool,
    start_time: String,
    end_time: String,
    description: String,
}

fn weekday_str(w: Weekday) -> &'static str {
    match w {
        Weekday::Mon => "Mon",
        Weekday::Tue => "Tue",
        Weekday::Wed => "Wed",
        Weekday::Thu => "Thu",
        Weekday::Fri => "Fri",
        Weekday::Sat => "Sat",
        Weekday::Sun => "Sun",
    }
}
fn weekdays_from_form(form: &HashMap<String, String>) -> Vec<Weekday> {
    let mut days = Vec::new();
    for (key, day) in [
        ("mon", Weekday::Mon),
        ("tue", Weekday::Tue),
        ("wed", Weekday::Wed),
        ("thu", Weekday::Thu),
        ("fri", Weekday::Fri),
        ("sat", Weekday::Sat),
        ("sun", Weekday::Sun),
    ] {
        if form_checkbox(form, key) {
            days.push(day);
        }
    }
    days
}

async fn schedules_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/firewall/schedules",
        "Schedules",
        flash.as_ref(),
    );
    let rows = state.config_read(|c| {
        c.firewall
            .schedules
            .iter()
            .map(|s| ScheduleRow {
                id: s.id.to_string(),
                name: s.name.clone(),
                days: s
                    .days
                    .iter()
                    .map(|d| weekday_str(*d))
                    .collect::<Vec<_>>()
                    .join(", "),
                start_time: s.start_time.clone(),
                end_time: s.end_time.clone(),
                description: s.description.clone(),
            })
            .collect()
    });
    render_template(StatusCode::OK, &SchedulesTemplate { common, rows })
}

async fn schedule_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let sched = Schedule {
            id: Id::new(),
            name: form_required(&form, "name", "Schedule name")?,
            days: weekdays_from_form(&form),
            start_time: form_required(&form, "start_time", "Start time")?,
            end_time: form_required(&form, "end_time", "End time")?,
            description: form_field(&form, "description").to_string(),
        };
        let name = sched.name.clone();
        state.mutate_config(actor.actor_name(), "schedule.create", &name, None, |cfg| {
            cfg.firewall.schedules.push(sched.clone());
            Ok(())
        })?;
        Ok(redirect_flash(
            "/firewall/schedules",
            "success",
            &format!("Schedule `{name}` created."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn schedule_edit_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let s = state
            .config_read(|c| {
                c.firewall
                    .schedules
                    .iter()
                    .find(|s| s.id.as_str() == id)
                    .cloned()
            })
            .ok_or_else(|| ApiError::not_found(format!("schedule `{id}` not found")))?;
        let common = common_for(&state, &actor, "/firewall/schedules", "Edit Schedule", None);
        let has = |d: Weekday| s.days.contains(&d);
        let tpl = ScheduleEditTemplate {
            id: s.id.to_string(),
            name: s.name.clone(),
            mon: has(Weekday::Mon),
            tue: has(Weekday::Tue),
            wed: has(Weekday::Wed),
            thu: has(Weekday::Thu),
            fri: has(Weekday::Fri),
            sat: has(Weekday::Sat),
            sun: has(Weekday::Sun),
            start_time: s.start_time.clone(),
            end_time: s.end_time.clone(),
            description: s.description.clone(),
            common,
        };
        Ok(render_template(StatusCode::OK, &tpl))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn schedule_update(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let replacement = Schedule {
            id: Id::parse(&id)?,
            name: form_required(&form, "name", "Schedule name")?,
            days: weekdays_from_form(&form),
            start_time: form_required(&form, "start_time", "Start time")?,
            end_time: form_required(&form, "end_time", "End time")?,
            description: form_field(&form, "description").to_string(),
        };
        let name = replacement.name.clone();
        state.mutate_config(actor.actor_name(), "schedule.update", &id, None, |cfg| {
            let slot = cfg
                .firewall
                .schedules
                .iter_mut()
                .find(|s| s.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("schedule `{id}` not found")))?;
            *slot = replacement.clone();
            Ok(())
        })?;
        Ok(redirect_flash(
            "/firewall/schedules",
            "success",
            &format!("Schedule `{name}` updated."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn schedule_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(actor.actor_name(), "schedule.delete", &id, None, |cfg| {
            let pos = cfg
                .firewall
                .schedules
                .iter()
                .position(|s| s.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("schedule `{id}` not found")))?;
            cfg.firewall.schedules.remove(pos);
            Ok(())
        })?;
        Ok(redirect_flash(
            "/firewall/schedules",
            "success",
            "Schedule deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ pf settings

#[derive(Template)]
#[template(path = "firewall_settings.html")]
struct SettingsTemplate {
    common: super::PageCommon,
    enabled: bool,
    skip_interface_options: Vec<super::InterfaceOption>,
    log_interface_options: Vec<super::InterfaceOption>,
    block_policy: String,
    state_policy: String,
    optimization: String,
    syncookies: String,
    state_defaults_pflow: bool,
    state_defaults_no_sync: bool,
    reassemble: String,
    limit_states: String,
    limit_src_nodes: String,
    limit_frags: String,
    limit_tables: String,
    limit_table_entries: String,
    limit_anchors: String,
    limit_pktdelay_pkts: String,
    log_interface: String,
    timeouts: String,
}

fn block_policy_str(p: BlockPolicy) -> &'static str {
    match p {
        BlockPolicy::Drop => "drop",
        BlockPolicy::Return => "return",
    }
}
fn state_policy_str(p: StatePolicy) -> &'static str {
    match p {
        StatePolicy::Floating => "floating",
        StatePolicy::IfBound => "if-bound",
    }
}
fn optimization_str(p: PfOptimization) -> &'static str {
    match p {
        PfOptimization::Normal => "normal",
        PfOptimization::Conservative => "conservative",
        PfOptimization::Aggressive => "aggressive",
        PfOptimization::HighLatency => "high-latency",
    }
}

async fn settings_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/firewall/settings",
        "Firewall Settings",
        flash.as_ref(),
    );
    let s = state.config().firewall.settings;
    let timeouts = s
        .timeouts
        .iter()
        .map(|(k, v)| format!("{k} {v}"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut devices = devices(&state);
    if !devices.iter().any(|d| d == "lo0") {
        devices.push("lo0".to_string());
    }
    let skip_interface_options = super::interface_options(&devices, &s.skip_interfaces);
    let log_interface_options =
        super::interface_options(&devices, &[s.log_interface.clone().unwrap_or_default()]);
    let tpl = SettingsTemplate {
        enabled: s.enabled,
        skip_interface_options,
        log_interface_options,
        block_policy: block_policy_str(s.block_policy).into(),
        state_policy: state_policy_str(s.state_policy).into(),
        optimization: optimization_str(s.optimization).into(),
        syncookies: syncookies_str(&s.syncookies).into(),
        state_defaults_pflow: s.state_defaults.pflow,
        state_defaults_no_sync: s.state_defaults.no_sync,
        reassemble: reassembly_str(&s.reassemble).into(),
        limit_states: s.limit_states.map(|v| v.to_string()).unwrap_or_default(),
        limit_src_nodes: s.limit_src_nodes.map(|v| v.to_string()).unwrap_or_default(),
        limit_frags: s.limit_frags.map(|v| v.to_string()).unwrap_or_default(),
        limit_tables: s.limit_tables.map(|v| v.to_string()).unwrap_or_default(),
        limit_table_entries: s
            .limit_table_entries
            .map(|v| v.to_string())
            .unwrap_or_default(),
        limit_anchors: s.limit_anchors.map(|v| v.to_string()).unwrap_or_default(),
        limit_pktdelay_pkts: s
            .limit_pktdelay_pkts
            .map(|v| v.to_string())
            .unwrap_or_default(),
        log_interface: s.log_interface.unwrap_or_default(),
        timeouts,
        common,
    };
    render_template(StatusCode::OK, &tpl)
}

fn opt_u32_field(form: &HashMap<String, String>, key: &str) -> Result<Option<u32>, ApiError> {
    let v = form_field(form, key);
    if v.is_empty() {
        return Ok(None);
    }
    v.parse::<u32>()
        .map(Some)
        .map_err(|_| ApiError::bad_request(format!("{key} must be a non-negative integer")))
}

async fn settings_save(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let block_policy = match form_field(&form, "block_policy") {
            "drop" => BlockPolicy::Drop,
            "return" => BlockPolicy::Return,
            other => {
                return Err(ApiError::bad_request(format!(
                    "invalid block policy: {other}"
                )))
            }
        };
        let state_policy = match form_field(&form, "state_policy") {
            "floating" => StatePolicy::Floating,
            "if-bound" => StatePolicy::IfBound,
            other => {
                return Err(ApiError::bad_request(format!(
                    "invalid state policy: {other}"
                )))
            }
        };
        let optimization = match form_field(&form, "optimization") {
            "normal" => PfOptimization::Normal,
            "conservative" => PfOptimization::Conservative,
            "aggressive" => PfOptimization::Aggressive,
            "high-latency" => PfOptimization::HighLatency,
            other => {
                return Err(ApiError::bad_request(format!(
                    "invalid optimization: {other}"
                )))
            }
        };
        let mut timeouts = BTreeMap::new();
        for line in parse_lines(form_field(&form, "timeouts")) {
            let (k, v) = if let Some((k, v)) = line.split_once('=') {
                (k.trim(), v.trim())
            } else if let Some((k, v)) = line.split_once(char::is_whitespace) {
                (k.trim(), v.trim())
            } else {
                return Err(ApiError::bad_request(format!(
                    "invalid timeout line: {line}"
                )));
            };
            let v: u32 = v
                .parse()
                .map_err(|_| ApiError::bad_request(format!("invalid timeout value for {k}")))?;
            timeouts.insert(k.to_string(), v);
        }
        let syncookies = parse_syncookies(form_field(&form, "syncookies"))?;
        let reassemble = parse_reassembly(form_field(&form, "reassemble"))?;
        let state_defaults = StateDefaults {
            pflow: form_checkbox(&form, "state_defaults_pflow"),
            no_sync: form_checkbox(&form, "state_defaults_no_sync"),
        };
        let log_if = form_field(&form, "log_interface");
        let settings = opnrs_pf::PfSettings {
            enabled: form_checkbox(&form, "enabled"),
            skip_interfaces: super::form_list(&body, "skip_interfaces"),
            block_policy,
            state_policy,
            optimization,
            syncookies,
            state_defaults,
            reassemble,
            limit_states: opt_u32_field(&form, "limit_states")?,
            limit_src_nodes: opt_u32_field(&form, "limit_src_nodes")?,
            limit_tables: opt_u32_field(&form, "limit_tables")?,
            limit_table_entries: opt_u32_field(&form, "limit_table_entries")?,
            limit_anchors: opt_u32_field(&form, "limit_anchors")?,
            limit_frags: opt_u32_field(&form, "limit_frags")?,
            limit_pktdelay_pkts: opt_u32_field(&form, "limit_pktdelay_pkts")?,
            log_interface: if log_if.is_empty() {
                None
            } else {
                Some(log_if.to_string())
            },
            timeouts,
        };
        state.mutate_config(
            actor.actor_name(),
            "firewall.settings.update",
            "settings",
            None,
            |cfg| {
                cfg.firewall.settings = settings.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/settings",
            "success",
            "Firewall settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ port forwards

#[derive(Template)]
#[template(path = "firewall_port_forward.html")]
struct PortForwardListTemplate {
    common: super::PageCommon,
    rows: Vec<PfRow>,
    interface_options: Vec<super::InterfaceOption>,
}

struct PfRow {
    id: String,
    enabled: bool,
    interface: String,
    family: String,
    protocol: String,
    destination: String,
    target: String,
    description: String,
}

#[derive(Template)]
#[template(path = "firewall_port_forward_edit.html")]
#[allow(dead_code)]
struct PortForwardEditTemplate {
    common: super::PageCommon,
    is_new: bool,
    id: String,
    enabled: bool,
    interface: String,
    interface_options: Vec<super::InterfaceOption>,
    reflection_interface_options: Vec<super::InterfaceOption>,
    family: String,
    protocol: String,
    source_type: String,
    source_value: String,
    destination_type: String,
    destination_value: String,
    destination_port: String,
    redirect_target: String,
    redirect_port: String,
    nat_reflection: bool,
    reflection_interfaces: String,
    description: String,
}

async fn pf_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/firewall/nat/port_forward",
        "Port Forward",
        flash.as_ref(),
    );
    let rows = state.config_read(|c| {
        c.nat
            .port_forwards
            .iter()
            .map(|p| PfRow {
                id: p.id.to_string(),
                enabled: p.enabled,
                interface: p.interface.clone(),
                family: family_str(p.family).into(),
                protocol: protocol_str(p.protocol).into(),
                destination: format!(
                    "{} port {}",
                    address_display(&p.destination),
                    p.destination_port
                ),
                target: format!("{}:{}", p.redirect_target, p.redirect_port),
                description: p.description.clone(),
            })
            .collect()
    });
    let devices = devices(&state);
    render_template(
        StatusCode::OK,
        &PortForwardListTemplate {
            common,
            rows,
            interface_options: super::interface_options(&devices, &[]),
        },
    )
}

fn pf_parse_common(
    form: &HashMap<String, String>,
    body: &str,
    id: Id,
) -> Result<PortForward, ApiError> {
    let redirect_target: IpAddr = form_required(form, "redirect_target", "Redirect target")?
        .parse()
        .map_err(|_| ApiError::bad_request("redirect target must be an IP address"))?;
    let family = parse_family(form_field(form, "family"))?;
    if matches!(family, AddressFamily::Any) {
        return Err(ApiError::bad_request(
            "port forwards require an inet or inet6 family",
        ));
    }
    let source = parse_address(
        form_field(form, "source_type"),
        form_field(form, "source_value"),
    )?;
    let destination = parse_address(
        form_field(form, "destination_type"),
        form_field(form, "destination_value"),
    )?;
    Ok(PortForward {
        id,
        enabled: form_checkbox(form, "enabled"),
        interface: form_required(form, "interface", "Interface")?,
        family,
        protocol: parse_protocol(form_field(form, "protocol"))?,
        source,
        destination,
        destination_port: form_u16(form, "destination_port", "Destination port")?,
        redirect_target,
        redirect_port: form_u16(form, "redirect_port", "Redirect port")?,
        nat_reflection: form_checkbox(form, "nat_reflection"),
        reflection_interfaces: super::form_list(body, "reflection_interfaces"),
        description: form_field(form, "description").to_string(),
    })
}

async fn pf_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let pf = pf_parse_common(&form, &body, Id::new())?;
        let id = pf.id.to_string();
        state.mutate_config(
            actor.actor_name(),
            "port_forward.create",
            &id,
            None,
            |cfg| {
                cfg.nat.port_forwards.push(pf.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/nat/port_forward",
            "success",
            "Port forward created.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn pf_edit_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let p = state
            .config_read(|c| {
                c.nat
                    .port_forwards
                    .iter()
                    .find(|p| p.id.as_str() == id)
                    .cloned()
            })
            .ok_or_else(|| ApiError::not_found(format!("port forward `{id}` not found")))?;
        let common = common_for(
            &state,
            &actor,
            "/firewall/nat/port_forward",
            "Edit Port Forward",
            None,
        );
        let (source_type, source_value) = address_to_form(&p.source);
        let (destination_type, destination_value) = address_to_form(&p.destination);
        let devices = devices(&state);
        let tpl = PortForwardEditTemplate {
            is_new: false,
            id: p.id.to_string(),
            enabled: p.enabled,
            interface: p.interface.clone(),
            interface_options: super::interface_options(
                &devices,
                std::slice::from_ref(&p.interface),
            ),
            reflection_interface_options: super::interface_options(
                &devices,
                &p.reflection_interfaces,
            ),
            family: family_str(p.family).into(),
            protocol: protocol_str(p.protocol).into(),
            source_type,
            source_value,
            destination_type,
            destination_value,
            destination_port: p.destination_port.to_string(),
            redirect_target: p.redirect_target.to_string(),
            redirect_port: p.redirect_port.to_string(),
            nat_reflection: p.nat_reflection,
            reflection_interfaces: p.reflection_interfaces.join("\n"),
            description: p.description.clone(),
            common,
        };
        Ok(render_template(StatusCode::OK, &tpl))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn pf_update(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let replacement = pf_parse_common(&form, &body, Id::parse(&id)?)?;
        state.mutate_config(
            actor.actor_name(),
            "port_forward.update",
            &id,
            None,
            |cfg| {
                let slot = cfg
                    .nat
                    .port_forwards
                    .iter_mut()
                    .find(|p| p.id.as_str() == id)
                    .ok_or_else(|| ApiError::not_found(format!("port forward `{id}` not found")))?;
                *slot = replacement.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/nat/port_forward",
            "success",
            "Port forward updated.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn pf_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(
            actor.actor_name(),
            "port_forward.delete",
            &id,
            None,
            |cfg| {
                let pos = cfg
                    .nat
                    .port_forwards
                    .iter()
                    .position(|p| p.id.as_str() == id)
                    .ok_or_else(|| ApiError::not_found(format!("port forward `{id}` not found")))?;
                cfg.nat.port_forwards.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/nat/port_forward",
            "success",
            "Port forward deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ outbound NAT

#[derive(Template)]
#[template(path = "firewall_outbound.html")]
struct OutboundListTemplate {
    common: super::PageCommon,
    rows: Vec<OutboundRow>,
    interface_options: Vec<super::InterfaceOption>,
}

struct OutboundRow {
    id: String,
    enabled: bool,
    interface: String,
    family: String,
    protocol: String,
    source: String,
    destination: String,
    target: String,
    description: String,
}

#[derive(Template)]
#[template(path = "firewall_outbound_edit.html")]
#[allow(dead_code)]
struct OutboundEditTemplate {
    common: super::PageCommon,
    is_new: bool,
    id: String,
    enabled: bool,
    interface: String,
    interface_options: Vec<super::InterfaceOption>,
    family: String,
    protocol: String,
    src_negate: bool,
    src_addr_type: String,
    src_addr_value: String,
    src_port_type: String,
    src_port_value: String,
    dst_negate: bool,
    dst_addr_type: String,
    dst_addr_value: String,
    dst_port_type: String,
    dst_port_value: String,
    target_type: String,
    target_value: String,
    static_port: bool,
    description: String,
}

fn target_to_form(t: &OutboundTarget) -> (String, String) {
    match t {
        OutboundTarget::InterfaceAddress(v) => ("interface_address".into(), v.clone()),
        OutboundTarget::Address(v) => ("address".into(), v.to_string()),
        OutboundTarget::Alias(v) => ("alias".into(), v.clone()),
    }
}
fn target_display(t: &OutboundTarget) -> String {
    match t {
        OutboundTarget::InterfaceAddress(v) => format!("({v})"),
        OutboundTarget::Address(v) => v.to_string(),
        OutboundTarget::Alias(v) => format!("<{v}>"),
    }
}

async fn outbound_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/firewall/nat/outbound",
        "Outbound NAT",
        flash.as_ref(),
    );
    let rows = state.config_read(|c| {
        c.nat
            .outbound
            .iter()
            .map(|o| OutboundRow {
                id: o.id.to_string(),
                enabled: o.enabled,
                interface: o.interface.clone(),
                family: family_str(o.family).into(),
                protocol: protocol_str(o.protocol).into(),
                source: endpoint_display(&o.source),
                destination: endpoint_display(&o.destination),
                target: target_display(&o.target),
                description: o.description.clone(),
            })
            .collect()
    });
    let devices = devices(&state);
    render_template(
        StatusCode::OK,
        &OutboundListTemplate {
            common,
            rows,
            interface_options: super::interface_options(&devices, &[]),
        },
    )
}

fn outbound_parse(form: &HashMap<String, String>, id: Id) -> Result<OutboundRule, ApiError> {
    let target_type = form_field(form, "target_type");
    let target_value = form_field(form, "target_value").trim();
    if target_value.is_empty() {
        return Err(ApiError::bad_request("NAT target is required"));
    }
    let target = match target_type {
        "interface_address" => OutboundTarget::InterfaceAddress(target_value.to_string()),
        "address" => OutboundTarget::Address(
            target_value
                .parse::<IpAddr>()
                .map_err(|_| ApiError::bad_request("NAT target address must be an IP address"))?,
        ),
        "alias" => OutboundTarget::Alias(target_value.to_string()),
        other => {
            return Err(ApiError::bad_request(format!(
                "invalid NAT target type: {other}"
            )))
        }
    };
    Ok(OutboundRule {
        id,
        enabled: form_checkbox(form, "enabled"),
        interface: form_required(form, "interface", "Interface")?,
        family: parse_family(form_field(form, "family"))?,
        protocol: parse_protocol(form_field(form, "protocol"))?,
        source: parse_endpoint(form, "src")?,
        destination: parse_endpoint(form, "dst")?,
        target,
        static_port: form_checkbox(form, "static_port"),
        description: form_field(form, "description").to_string(),
    })
}

async fn outbound_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let rule = outbound_parse(&form, Id::new())?;
        let id = rule.id.to_string();
        state.mutate_config(
            actor.actor_name(),
            "outbound_nat.create",
            &id,
            None,
            |cfg| {
                cfg.nat.outbound.push(rule.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/nat/outbound",
            "success",
            "Outbound NAT rule created.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn outbound_edit_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let o = state
            .config_read(|c| c.nat.outbound.iter().find(|o| o.id.as_str() == id).cloned())
            .ok_or_else(|| ApiError::not_found(format!("outbound NAT rule `{id}` not found")))?;
        let common = common_for(
            &state,
            &actor,
            "/firewall/nat/outbound",
            "Edit Outbound NAT",
            None,
        );
        let (src_addr_type, src_addr_value) = address_to_form(&o.source.address);
        let (src_port_type, src_port_value) = port_to_form(&o.source.port);
        let (dst_addr_type, dst_addr_value) = address_to_form(&o.destination.address);
        let (dst_port_type, dst_port_value) = port_to_form(&o.destination.port);
        let (target_type, target_value) = target_to_form(&o.target);
        let devices = devices(&state);
        let tpl = OutboundEditTemplate {
            is_new: false,
            id: o.id.to_string(),
            enabled: o.enabled,
            interface: o.interface.clone(),
            interface_options: super::interface_options(
                &devices,
                std::slice::from_ref(&o.interface),
            ),
            family: family_str(o.family).into(),
            protocol: protocol_str(o.protocol).into(),
            src_negate: o.source.negate,
            src_addr_type,
            src_addr_value,
            src_port_type,
            src_port_value,
            dst_negate: o.destination.negate,
            dst_addr_type,
            dst_addr_value,
            dst_port_type,
            dst_port_value,
            target_type,
            target_value,
            static_port: o.static_port,
            description: o.description.clone(),
            common,
        };
        Ok(render_template(StatusCode::OK, &tpl))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn outbound_update(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let replacement = outbound_parse(&form, Id::parse(&id)?)?;
        state.mutate_config(
            actor.actor_name(),
            "outbound_nat.update",
            &id,
            None,
            |cfg| {
                let slot = cfg
                    .nat
                    .outbound
                    .iter_mut()
                    .find(|o| o.id.as_str() == id)
                    .ok_or_else(|| {
                        ApiError::not_found(format!("outbound NAT rule `{id}` not found"))
                    })?;
                *slot = replacement.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/nat/outbound",
            "success",
            "Outbound NAT rule updated.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn outbound_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(
            actor.actor_name(),
            "outbound_nat.delete",
            &id,
            None,
            |cfg| {
                let pos = cfg
                    .nat
                    .outbound
                    .iter()
                    .position(|o| o.id.as_str() == id)
                    .ok_or_else(|| {
                        ApiError::not_found(format!("outbound NAT rule `{id}` not found"))
                    })?;
                cfg.nat.outbound.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/nat/outbound",
            "success",
            "Outbound NAT rule deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}
