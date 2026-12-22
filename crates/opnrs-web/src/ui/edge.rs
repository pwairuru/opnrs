//! Edge services UI: relayd, NSD, inetd and ifstated.

use super::{
    common_for, form_checkbox, form_field, form_opt_u16, form_opt_u32, form_required, form_u16,
    parse_form, parse_lines, redirect_flash, render_template, ui_result, verify_form, Flash,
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
use ipnet::IpNet;
use opnrs_services::ifstated::{IfstatedState, IfstatedTransition};
use opnrs_services::inetd::{InetdProtocol, InetdService, InetdSocketType};
use opnrs_services::nsd::{NsdRecord, NsdRecordType, NsdZone};
use opnrs_services::relayd::{
    HttpExpect, RelaydAgentx, RelaydBackend, RelaydCheck, RelaydLogLevel, RelaydMode,
    RelaydProtocol, RelaydProxyProtocol, RelaydRedirect, RelaydRedirectProto, RelaydRelay,
    RelaydRouter,
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/services/relayd", get(relayd_page))
        .route("/services/relayd/settings", post(relayd_settings))
        .route("/services/relayd/relays", post(relayd_relay_add))
        .route(
            "/services/relayd/relays/{idx}/delete",
            post(relayd_relay_delete),
        )
        .route("/services/relayd/redirects", post(relayd_redirect_add))
        .route(
            "/services/relayd/redirects/{idx}/delete",
            post(relayd_redirect_delete),
        )
        .route("/services/relayd/routers", post(relayd_router_add))
        .route(
            "/services/relayd/routers/{idx}/delete",
            post(relayd_router_delete),
        )
        .route("/services/nsd", get(nsd_page))
        .route("/services/nsd/settings", post(nsd_settings))
        .route("/services/nsd/zones", post(nsd_zone_add))
        .route("/services/nsd/zones/{idx}/delete", post(nsd_zone_delete))
        .route("/services/nsd/zones/{zidx}/records", post(nsd_record_add))
        .route(
            "/services/nsd/zones/{zidx}/records/{ridx}/delete",
            post(nsd_record_delete),
        )
        .route("/services/inetd", get(inetd_page))
        .route("/services/inetd/settings", post(inetd_settings))
        .route("/services/inetd/services", post(inetd_service_add))
        .route(
            "/services/inetd/services/{idx}/delete",
            post(inetd_service_delete),
        )
        .route("/services/ifstated", get(ifstated_page))
        .route("/services/ifstated/settings", post(ifstated_settings))
        .route("/services/ifstated/states", post(ifstated_state_add))
        .route(
            "/services/ifstated/states/{idx}/delete",
            post(ifstated_state_delete),
        )
        .route(
            "/services/ifstated/states/{sidx}/transitions",
            post(ifstated_transition_add),
        )
        .route(
            "/services/ifstated/states/{sidx}/transitions/{tidx}/delete",
            post(ifstated_transition_delete),
        )
}

fn parse_ip_list(lines: &[String], label: &str) -> Result<Vec<IpAddr>, ApiError> {
    lines
        .iter()
        .map(|s| {
            s.parse::<IpAddr>()
                .map_err(|_| ApiError::bad_request(format!("invalid {label}: {s}")))
        })
        .collect()
}

fn format_endpoint(address: &IpAddr, port: u16) -> String {
    match address {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

// ------------------------------------------------------------------ relayd

#[derive(Template)]
#[template(path = "services_relayd.html")]
struct RelaydTemplate {
    common: super::PageCommon,
    enabled: bool,
    timeout_ms: String,
    interval_secs: String,
    prefork: String,
    log_level: String,
    log_state_changes: bool,
    log_host_checks: bool,
    log_connection: bool,
    log_connection_errors: bool,
    socket_path: String,
    agentx_context: String,
    agentx_path: String,
    relays: Vec<RelaydRow>,
    redirects: Vec<RelaydRedirectRow>,
    routers: Vec<RelaydRouterRow>,
}

struct RelaydRow {
    index: usize,
    name: String,
    listen: String,
    protocol: String,
    backends: String,
    mode: String,
    check: String,
    tls: String,
    options: String,
}

struct RelaydRedirectRow {
    index: usize,
    name: String,
    listen: String,
    proto: String,
    backends: String,
    mode: String,
    check: String,
    options: String,
}

struct RelaydRouterRow {
    index: usize,
    name: String,
    routes: String,
    gateways: String,
    rtable: String,
    rtlabel: String,
    check: String,
    mode: String,
}

fn relayd_protocol_str(protocol: &RelaydProtocol) -> &'static str {
    match protocol {
        RelaydProtocol::Http => "http",
        RelaydProtocol::Tcp => "tcp",
    }
}

fn parse_relayd_protocol(value: &str) -> Result<RelaydProtocol, ApiError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "http" | "" => Ok(RelaydProtocol::Http),
        "tcp" => Ok(RelaydProtocol::Tcp),
        other => Err(ApiError::bad_request(format!(
            "invalid relay protocol: {other}"
        ))),
    }
}

fn relayd_redirect_proto_str(proto: &RelaydRedirectProto) -> &'static str {
    match proto {
        RelaydRedirectProto::Tcp => "tcp",
        RelaydRedirectProto::Udp => "udp",
    }
}

fn parse_relayd_redirect_proto(value: &str) -> Result<RelaydRedirectProto, ApiError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "tcp" | "" => Ok(RelaydRedirectProto::Tcp),
        "udp" => Ok(RelaydRedirectProto::Udp),
        other => Err(ApiError::bad_request(format!(
            "invalid redirect protocol: {other}"
        ))),
    }
}

fn relayd_mode_str(mode: RelaydMode) -> &'static str {
    match mode {
        RelaydMode::RoundRobin => "roundrobin",
        RelaydMode::Hash => "hash",
        RelaydMode::LoadBalance => "loadbalance",
        RelaydMode::Random => "random",
        RelaydMode::SourceHash => "source-hash",
        RelaydMode::LeastStates => "least-states",
    }
}

fn parse_relayd_mode(value: &str) -> Result<RelaydMode, ApiError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "roundrobin" | "round-robin" => Ok(RelaydMode::RoundRobin),
        "hash" => Ok(RelaydMode::Hash),
        "loadbalance" | "load-balance" => Ok(RelaydMode::LoadBalance),
        "random" => Ok(RelaydMode::Random),
        "source-hash" | "source_hash" | "sourcehash" => Ok(RelaydMode::SourceHash),
        "least-states" | "least_states" | "leaststates" => Ok(RelaydMode::LeastStates),
        other => Err(ApiError::bad_request(format!(
            "invalid relay mode: {other}"
        ))),
    }
}

fn parse_relayd_proxy_protocol(value: &str) -> Result<Option<RelaydProxyProtocol>, ApiError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "none" => Ok(None),
        "v1" | "1" => Ok(Some(RelaydProxyProtocol::V1)),
        "v2" | "2" => Ok(Some(RelaydProxyProtocol::V2)),
        other => Err(ApiError::bad_request(format!(
            "invalid proxy protocol version: {other}"
        ))),
    }
}

fn parse_relayd_log_level(value: &str) -> Result<Option<RelaydLogLevel>, ApiError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "none" | "default" => Ok(None),
        "brief" => Ok(Some(RelaydLogLevel::Brief)),
        "verbose" => Ok(Some(RelaydLogLevel::Verbose)),
        other => Err(ApiError::bad_request(format!(
            "invalid relayd log level: {other}"
        ))),
    }
}

fn parse_relayd_backends(input: &str) -> Result<Vec<RelaydBackend>, ApiError> {
    let mut backends = Vec::new();
    for line in parse_lines(input) {
        let (addr_part, port_part) = if let Some(rest) = line.strip_prefix('[') {
            let (addr, after) = rest.split_once(']').ok_or_else(|| {
                ApiError::bad_request(format!("invalid backend (expected ip:port): {line}"))
            })?;
            let port = after.strip_prefix(':').ok_or_else(|| {
                ApiError::bad_request(format!("invalid backend (expected ip:port): {line}"))
            })?;
            (addr, port)
        } else {
            line.rsplit_once(':').ok_or_else(|| {
                ApiError::bad_request(format!("invalid backend (expected ip:port): {line}"))
            })?
        };
        let address: IpAddr = addr_part.trim().parse().map_err(|_| {
            ApiError::bad_request(format!("invalid backend address: {}", addr_part.trim()))
        })?;
        let port: u16 = port_part.trim().parse().map_err(|_| {
            ApiError::bad_request(format!("invalid backend port: {}", port_part.trim()))
        })?;
        backends.push(RelaydBackend { address, port });
    }
    Ok(backends)
}

fn parse_relayd_routes(input: &str) -> Result<Vec<IpNet>, ApiError> {
    parse_lines(input)
        .into_iter()
        .map(|line| {
            line.parse::<IpNet>()
                .map_err(|_| ApiError::bad_request(format!("invalid route network: {line}")))
        })
        .collect()
}

fn relayd_opt_field(form: &HashMap<String, String>, key: &str) -> Option<String> {
    let value = form_field(form, key);
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

fn relayd_bool_default(form: &HashMap<String, String>, key: &str, default: bool) -> bool {
    match form
        .get(key)
        .map(|v| v.trim().to_ascii_lowercase())
        .as_deref()
    {
        None | Some("") => default,
        Some("on") | Some("1") | Some("true") | Some("yes") => true,
        Some(_) => false,
    }
}

fn parse_relayd_rtable(form: &HashMap<String, String>) -> Result<Option<u8>, ApiError> {
    let value = form_field(form, "rtable");
    if value.is_empty() {
        return Ok(None);
    }
    value
        .parse::<u8>()
        .map(Some)
        .map_err(|_| ApiError::bad_request("rtable must be between 0 and 255"))
}

fn parse_relayd_check(
    form: &HashMap<String, String>,
) -> Result<(RelaydCheck, Option<String>), ApiError> {
    let kind = form_field(form, "check_type").to_ascii_lowercase();
    let path = form_field(form, "check_path");
    let check = match kind.as_str() {
        "" | "none" => {
            if path.is_empty() {
                return Ok((RelaydCheck::None, None));
            }
            return Ok((RelaydCheck::None, Some(path.to_string())));
        }
        "tcp" => RelaydCheck::Tcp,
        "icmp" => RelaydCheck::Icmp,
        "tls" => RelaydCheck::Tls,
        "http" | "https" => {
            if path.is_empty() {
                return Err(ApiError::bad_request(
                    "check path is required for HTTP checks",
                ));
            }
            let host = relayd_opt_field(form, "check_host");
            let expect_sel = form_field(form, "check_expect").to_ascii_lowercase();
            let digest_value = form_field(form, "check_digest");
            let expect =
                if expect_sel == "digest" || (!digest_value.is_empty() && expect_sel != "code") {
                    if digest_value.is_empty() {
                        return Err(ApiError::bad_request("check digest is required"));
                    }
                    HttpExpect::Digest(digest_value.to_string())
                } else {
                    let code_value = form_field(form, "check_code");
                    let code = if code_value.is_empty() {
                        200
                    } else {
                        code_value
                            .parse::<u16>()
                            .map_err(|_| ApiError::bad_request("invalid check code"))?
                    };
                    HttpExpect::Code(code)
                };
            if kind == "https" {
                RelaydCheck::Https {
                    path: path.to_string(),
                    host,
                    expect,
                }
            } else {
                RelaydCheck::Http {
                    path: path.to_string(),
                    host,
                    expect,
                }
            }
        }
        "script" => {
            let script = form_field(form, "check_script_path");
            if script.is_empty() {
                return Err(ApiError::bad_request("check script path is required"));
            }
            RelaydCheck::Script {
                path: script.to_string(),
            }
        }
        "send" => {
            let expect = form_field(form, "check_send_expect");
            if expect.is_empty() {
                return Err(ApiError::bad_request("check send expect is required"));
            }
            RelaydCheck::Send {
                data: form_field(form, "check_send_data").to_string(),
                expect: expect.to_string(),
                tls: form_checkbox(form, "check_send_tls"),
            }
        }
        "binary" => {
            let send = form_field(form, "check_binary_send");
            let expect = form_field(form, "check_binary_expect");
            if send.is_empty() || expect.is_empty() {
                return Err(ApiError::bad_request(
                    "binary check send and expect data are required",
                ));
            }
            RelaydCheck::Binary {
                send: send.to_string(),
                expect: expect.to_string(),
                tls: form_checkbox(form, "check_binary_tls"),
            }
        }
        other => {
            return Err(ApiError::bad_request(format!(
                "invalid check type: {other}"
            )))
        }
    };
    Ok((check, None))
}

fn relayd_check_status_text(check: &RelaydCheck) -> String {
    match check {
        RelaydCheck::None => String::new(),
        RelaydCheck::Tcp => "tcp".to_string(),
        RelaydCheck::Icmp => "icmp".to_string(),
        RelaydCheck::Tls => "tls".to_string(),
        RelaydCheck::Http { path, host, expect } | RelaydCheck::Https { path, host, expect } => {
            let scheme = if matches!(check, RelaydCheck::Https { .. }) {
                "https"
            } else {
                "http"
            };
            let mut text = format!("{scheme} {path}");
            if let Some(host) = host {
                if !host.is_empty() {
                    text.push_str(&format!(" host {host}"));
                }
            }
            match expect {
                HttpExpect::Code(code) => text.push_str(&format!(" code {code}")),
                HttpExpect::Digest(digest) => text.push_str(&format!(" digest {digest}")),
            }
            text
        }
        RelaydCheck::Script { path } => format!("script {path}"),
        RelaydCheck::Send { data, expect, tls } => {
            let mut text = if data.is_empty() {
                format!("send nothing expect {expect}")
            } else {
                format!("send {data} expect {expect}")
            };
            if *tls {
                text.push_str(" tls");
            }
            text
        }
        RelaydCheck::Binary { send, expect, tls } => {
            let mut text = format!("binary {send} expect {expect}");
            if *tls {
                text.push_str(" tls");
            }
            text
        }
    }
}

fn relayd_relay_check_text(relay: &RelaydRelay) -> String {
    if !matches!(relay.check, RelaydCheck::None) {
        return relayd_check_status_text(&relay.check);
    }
    match (&relay.protocol, &relay.check_path) {
        (RelaydProtocol::Http, Some(path)) => format!("http {path} code 200"),
        _ => String::new(),
    }
}

fn relayd_mode_text(mode: RelaydMode, mode_key: Option<&str>) -> String {
    let mut text = relayd_mode_str(mode).to_string();
    if let Some(key) = mode_key {
        text.push_str(&format!(" ({key})"));
    }
    text
}

fn relayd_endpoints(backends: &[RelaydBackend]) -> String {
    backends
        .iter()
        .map(|b| format_endpoint(&b.address, b.port))
        .collect::<Vec<_>>()
        .join(", ")
}

fn relayd_log_level_value(level: Option<RelaydLogLevel>) -> String {
    match level {
        Some(RelaydLogLevel::Brief) => "brief".to_string(),
        Some(RelaydLogLevel::Verbose) => "verbose".to_string(),
        None => String::new(),
    }
}

async fn relayd_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(&state, &actor, "/services/relayd", "relayd", flash.as_ref());
    let cfg = state.config();
    let relays = cfg
        .relayd
        .relays
        .iter()
        .enumerate()
        .map(|(index, r)| {
            let mut tls_parts = Vec::new();
            if r.listen_tls {
                tls_parts.push("listen tls");
            }
            if r.forward_tls {
                tls_parts.push("forward tls");
            }
            let mut options = Vec::new();
            if r.transparent {
                options.push("transparent".to_string());
            }
            if let Some(retry) = r.retry {
                options.push(format!("retry {retry}"));
            }
            if let Some(proxy) = r.proxy_protocol {
                options.push(format!(
                    "proxy-protocol {}",
                    match proxy {
                        RelaydProxyProtocol::V1 => "v1",
                        RelaydProxyProtocol::V2 => "v2",
                    }
                ));
            }
            if let Some(timeout) = r.session_timeout_secs {
                options.push(format!("session timeout {timeout}s"));
            }
            if r.table_disabled {
                options.push("table disabled".to_string());
            }
            if let Some(retry) = r.table_retry {
                options.push(format!("table retry {retry}"));
            }
            if let Some(ms) = r.table_timeout_ms {
                options.push(format!("table timeout {ms}ms"));
            }
            if let Some(secs) = r.table_interval_secs {
                options.push(format!("table interval {secs}s"));
            }
            if let Some(group) = &r.demote_group {
                options.push(format!("demote {group}"));
            }
            if r.http_websockets {
                options.push("websockets".to_string());
            }
            if let Some(headerlen) = r.http_headerlen {
                options.push(format!("headerlen {headerlen}"));
            }
            if let Some(ciphers) = &r.tls_ciphers {
                options.push(format!("ciphers {ciphers}"));
            }
            RelaydRow {
                index,
                name: r.name.clone(),
                listen: format_endpoint(&r.listen_address, r.listen_port),
                protocol: relayd_protocol_str(&r.protocol).to_string(),
                backends: relayd_endpoints(&r.backends),
                mode: relayd_mode_text(r.mode, r.mode_key.as_deref()),
                check: relayd_relay_check_text(r),
                tls: tls_parts.join(", "),
                options: options.join(", "),
            }
        })
        .collect();
    let redirects = cfg
        .relayd
        .redirects
        .iter()
        .enumerate()
        .map(|(index, r)| {
            let mut options = Vec::new();
            if let Some(tag) = &r.pftag {
                options.push(format!("pftag {tag}"));
            }
            if let Some(timeout) = r.session_timeout_secs {
                options.push(format!("session timeout {timeout}s"));
            }
            if r.sticky_address {
                options.push("sticky-address".to_string());
            }
            if r.disabled {
                options.push("disabled".to_string());
            }
            if r.table_disabled {
                options.push("table disabled".to_string());
            }
            if let Some(ms) = r.table_timeout_ms {
                options.push(format!("table timeout {ms}ms"));
            }
            RelaydRedirectRow {
                index,
                name: r.name.clone(),
                listen: format_endpoint(&r.listen_address, r.listen_port),
                proto: relayd_redirect_proto_str(&r.proto).to_string(),
                backends: relayd_endpoints(&r.backends),
                mode: relayd_mode_text(r.mode, r.mode_key.as_deref()),
                check: relayd_check_status_text(&r.check),
                options: options.join(", "),
            }
        })
        .collect();
    let routers = cfg
        .relayd
        .routers
        .iter()
        .enumerate()
        .map(|(index, r)| RelaydRouterRow {
            index,
            name: r.name.clone(),
            routes: r
                .routes
                .iter()
                .map(|route| format!("{}/{}", route.trunc().addr(), route.prefix_len()))
                .collect::<Vec<_>>()
                .join(", "),
            gateways: relayd_endpoints(&r.gateways),
            rtable: r.rtable.map(|v| v.to_string()).unwrap_or_default(),
            rtlabel: r.rtlabel.clone().unwrap_or_default(),
            check: relayd_check_status_text(&r.check),
            mode: relayd_mode_text(r.mode, r.mode_key.as_deref()),
        })
        .collect();
    let tpl = RelaydTemplate {
        common,
        enabled: cfg.relayd.enabled,
        timeout_ms: cfg
            .relayd
            .timeout_ms
            .map(|v| v.to_string())
            .unwrap_or_default(),
        interval_secs: cfg
            .relayd
            .interval_secs
            .map(|v| v.to_string())
            .unwrap_or_default(),
        prefork: cfg
            .relayd
            .prefork
            .map(|v| v.to_string())
            .unwrap_or_default(),
        log_level: relayd_log_level_value(cfg.relayd.log_level),
        log_state_changes: cfg.relayd.log_state_changes,
        log_host_checks: cfg.relayd.log_host_checks,
        log_connection: cfg.relayd.log_connection,
        log_connection_errors: cfg.relayd.log_connection_errors,
        socket_path: cfg.relayd.socket_path.clone().unwrap_or_default(),
        agentx_context: cfg
            .relayd
            .agentx
            .as_ref()
            .and_then(|a| a.context.clone())
            .unwrap_or_default(),
        agentx_path: cfg
            .relayd
            .agentx
            .as_ref()
            .and_then(|a| a.path.clone())
            .unwrap_or_default(),
        relays,
        redirects,
        routers,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn relayd_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let timeout_ms = form_opt_u32(&form, "timeout_ms", "Check timeout")?;
        let interval_secs = form_opt_u32(&form, "interval_secs", "Check interval")?;
        let prefork = form_opt_u32(&form, "prefork", "Prefork count")?;
        let log_level = parse_relayd_log_level(form_field(&form, "log_level"))?;
        let log_state_changes = form_checkbox(&form, "log_state_changes");
        let log_host_checks = form_checkbox(&form, "log_host_checks");
        let log_connection = form_checkbox(&form, "log_connection");
        let log_connection_errors = form_checkbox(&form, "log_connection_errors");
        let socket_path = relayd_opt_field(&form, "socket_path");
        let agentx_context = relayd_opt_field(&form, "agentx_context");
        let agentx_path = relayd_opt_field(&form, "agentx_path");
        let agentx = if agentx_context.is_some() || agentx_path.is_some() {
            Some(RelaydAgentx {
                context: agentx_context,
                path: agentx_path,
            })
        } else {
            None
        };
        state.mutate_config(
            actor.actor_name(),
            "relayd.settings.update",
            "relayd",
            None,
            |cfg| {
                cfg.relayd.enabled = enabled;
                cfg.relayd.timeout_ms = timeout_ms;
                cfg.relayd.interval_secs = interval_secs;
                cfg.relayd.prefork = prefork;
                cfg.relayd.log_level = log_level;
                cfg.relayd.log_state_changes = log_state_changes;
                cfg.relayd.log_host_checks = log_host_checks;
                cfg.relayd.log_connection = log_connection;
                cfg.relayd.log_connection_errors = log_connection_errors;
                cfg.relayd.socket_path = socket_path;
                cfg.relayd.agentx = agentx;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/relayd",
            "success",
            "relayd settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn relayd_relay_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Relay name")?;
        let listen_address: IpAddr = form_required(&form, "listen_address", "Listen address")?
            .parse()
            .map_err(|_| ApiError::bad_request("invalid listen address"))?;
        let listen_port = form_u16(&form, "listen_port", "Listen port")?;
        let protocol = parse_relayd_protocol(form_field(&form, "protocol"))?;
        let backends = parse_relayd_backends(form_field(&form, "backends"))?;
        let (check, check_path) = parse_relayd_check(&form)?;
        let mode = parse_relayd_mode(form_field(&form, "mode"))?;
        let mode_key = relayd_opt_field(&form, "mode_key");
        let listen_tls = form_checkbox(&form, "listen_tls");
        let forward_tls = form_checkbox(&form, "forward_tls");
        let transparent = form_checkbox(&form, "transparent");
        let retry = form_opt_u16(&form, "retry", "Retry")?;
        let proxy_protocol = parse_relayd_proxy_protocol(form_field(&form, "proxy_protocol"))?;
        let session_timeout_secs = form_opt_u32(&form, "session_timeout_secs", "Session timeout")?;
        let table_disabled = form_checkbox(&form, "table_disabled");
        let table_retry = form_opt_u16(&form, "table_retry", "Table retry")?;
        let table_timeout_ms = form_opt_u32(&form, "table_timeout_ms", "Table timeout")?;
        let table_interval_secs = form_opt_u32(&form, "table_interval_secs", "Table interval")?;
        let demote_group = relayd_opt_field(&form, "demote_group");
        let http_websockets = form_checkbox(&form, "http_websockets");
        let http_headerlen = form_opt_u32(&form, "http_headerlen", "HTTP header length")?;
        let tcp_nodelay = relayd_bool_default(&form, "tcp_nodelay", true);
        let tcp_sack = form_checkbox(&form, "tcp_sack");
        let tcp_splice = relayd_bool_default(&form, "tcp_splice", true);
        let tls_ciphers = relayd_opt_field(&form, "tls_ciphers");
        let relay = RelaydRelay {
            name,
            listen_address,
            listen_port,
            protocol,
            backends,
            check_path,
            mode,
            mode_key,
            check,
            listen_tls,
            forward_tls,
            transparent,
            retry,
            proxy_protocol,
            session_timeout_secs,
            table_disabled,
            table_retry,
            table_timeout_ms,
            table_interval_secs,
            demote_group,
            http_websockets,
            http_headerlen,
            tcp_nodelay,
            tcp_sack,
            tcp_splice,
            tls_ciphers,
        };
        let target = relay.name.clone();
        state.mutate_config(
            actor.actor_name(),
            "relayd.relay.create",
            &target,
            None,
            |cfg| {
                cfg.relayd.relays.push(relay);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/relayd",
            "success",
            &format!("Relay `{target}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn relayd_relay_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(idx): Path<usize>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(
            actor.actor_name(),
            "relayd.relay.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.relayd.relays.len() {
                    return Err(ApiError::not_found("relay not found"));
                }
                cfg.relayd.relays.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/relayd",
            "success",
            "Relay deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn relayd_redirect_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Redirect name")?;
        let listen_address: IpAddr = form_required(&form, "listen_address", "Listen address")?
            .parse()
            .map_err(|_| ApiError::bad_request("invalid listen address"))?;
        let listen_port = form_u16(&form, "listen_port", "Listen port")?;
        let proto = parse_relayd_redirect_proto(form_field(&form, "proto"))?;
        let backends = parse_relayd_backends(form_field(&form, "backends"))?;
        let (check, _legacy_check_path) = parse_relayd_check(&form)?;
        let mode = parse_relayd_mode(form_field(&form, "mode"))?;
        let mode_key = relayd_opt_field(&form, "mode_key");
        let pftag = relayd_opt_field(&form, "pftag");
        let session_timeout_secs = form_opt_u32(&form, "session_timeout_secs", "Session timeout")?;
        let sticky_address = form_checkbox(&form, "sticky_address");
        let table_disabled = form_checkbox(&form, "table_disabled");
        let table_retry = form_opt_u16(&form, "table_retry", "Table retry")?;
        let table_timeout_ms = form_opt_u32(&form, "table_timeout_ms", "Table timeout")?;
        let table_interval_secs = form_opt_u32(&form, "table_interval_secs", "Table interval")?;
        let demote_group = relayd_opt_field(&form, "demote_group");
        let disabled = form_checkbox(&form, "disabled");
        let redirect = RelaydRedirect {
            name,
            listen_address,
            listen_port,
            proto,
            backends,
            pftag,
            session_timeout_secs,
            sticky_address,
            check,
            mode,
            mode_key,
            table_disabled,
            table_retry,
            table_timeout_ms,
            table_interval_secs,
            demote_group,
            disabled,
        };
        let target = redirect.name.clone();
        state.mutate_config(
            actor.actor_name(),
            "relayd.redirect.create",
            &target,
            None,
            |cfg| {
                cfg.relayd.redirects.push(redirect);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/relayd",
            "success",
            &format!("Redirect `{target}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn relayd_redirect_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(idx): Path<usize>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(
            actor.actor_name(),
            "relayd.redirect.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.relayd.redirects.len() {
                    return Err(ApiError::not_found("redirect not found"));
                }
                cfg.relayd.redirects.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/relayd",
            "success",
            "Redirect deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn relayd_router_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Router name")?;
        let routes = parse_relayd_routes(form_field(&form, "routes"))?;
        let gateways = parse_relayd_backends(form_field(&form, "gateways"))?;
        let rtable = parse_relayd_rtable(&form)?;
        let rtlabel = relayd_opt_field(&form, "rtlabel");
        let (check, _legacy_check_path) = parse_relayd_check(&form)?;
        let mode = parse_relayd_mode(form_field(&form, "mode"))?;
        let mode_key = relayd_opt_field(&form, "mode_key");
        let table_disabled = form_checkbox(&form, "table_disabled");
        let router = RelaydRouter {
            name,
            routes,
            gateways,
            rtable,
            rtlabel,
            check,
            mode,
            mode_key,
            table_disabled,
        };
        let target = router.name.clone();
        state.mutate_config(
            actor.actor_name(),
            "relayd.router.create",
            &target,
            None,
            |cfg| {
                cfg.relayd.routers.push(router);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/relayd",
            "success",
            &format!("Router `{target}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn relayd_router_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(idx): Path<usize>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(
            actor.actor_name(),
            "relayd.router.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.relayd.routers.len() {
                    return Err(ApiError::not_found("router not found"));
                }
                cfg.relayd.routers.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/relayd",
            "success",
            "Router deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ NSD

#[derive(Template)]
#[template(path = "services_nsd.html")]
struct NsdTemplate {
    common: super::PageCommon,
    enabled: bool,
    listen: String,
    port: String,
    zones: Vec<NsdZoneRow>,
}

struct NsdZoneRow {
    index: usize,
    name: String,
    default_ttl: String,
    records_summary: String,
    records: Vec<NsdRecordRow>,
}

struct NsdRecordRow {
    index: usize,
    name: String,
    record_type: String,
    value: String,
    ttl: String,
}

fn nsd_record_type_str(record_type: &NsdRecordType) -> &'static str {
    match record_type {
        NsdRecordType::A => "A",
        NsdRecordType::Aaaa => "AAAA",
        NsdRecordType::Cname => "CNAME",
        NsdRecordType::Mx => "MX",
        NsdRecordType::Ns => "NS",
        NsdRecordType::Txt => "TXT",
    }
}

fn parse_nsd_record_type(value: &str) -> Result<NsdRecordType, ApiError> {
    match value.trim().to_ascii_uppercase().as_str() {
        "A" => Ok(NsdRecordType::A),
        "AAAA" => Ok(NsdRecordType::Aaaa),
        "CNAME" => Ok(NsdRecordType::Cname),
        "MX" => Ok(NsdRecordType::Mx),
        "NS" => Ok(NsdRecordType::Ns),
        "TXT" => Ok(NsdRecordType::Txt),
        other => Err(ApiError::bad_request(format!(
            "invalid record type: {other}"
        ))),
    }
}

async fn nsd_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(&state, &actor, "/services/nsd", "NSD", flash.as_ref());
    let cfg = state.config();
    let zones = cfg
        .nsd
        .zones
        .iter()
        .enumerate()
        .map(|(index, z)| {
            let summary = if z.records.is_empty() {
                "0 records".to_string()
            } else {
                format!(
                    "{} record(s): {}",
                    z.records.len(),
                    z.records
                        .iter()
                        .map(|r| format!("{} {}", r.name, nsd_record_type_str(&r.record_type)))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            NsdZoneRow {
                index,
                name: z.name.clone(),
                default_ttl: z.default_ttl.to_string(),
                records_summary: summary,
                records: z
                    .records
                    .iter()
                    .enumerate()
                    .map(|(ri, r)| NsdRecordRow {
                        index: ri,
                        name: r.name.clone(),
                        record_type: nsd_record_type_str(&r.record_type).to_string(),
                        value: r.value.clone(),
                        ttl: r.ttl.map(|t| t.to_string()).unwrap_or_default(),
                    })
                    .collect(),
            }
        })
        .collect();
    let tpl = NsdTemplate {
        common,
        enabled: cfg.nsd.enabled,
        listen: cfg
            .nsd
            .listen
            .iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join("\n"),
        port: cfg.nsd.port.to_string(),
        zones,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn nsd_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let listen = parse_ip_list(&parse_lines(form_field(&form, "listen")), "listen address")?;
        let port = {
            let value = form_field(&form, "port");
            if value.is_empty() {
                53
            } else {
                value
                    .parse::<u16>()
                    .map_err(|_| ApiError::bad_request("invalid listen port"))?
            }
        };
        state.mutate_config(
            actor.actor_name(),
            "nsd.settings.update",
            "nsd",
            None,
            |cfg| {
                cfg.nsd.enabled = enabled;
                cfg.nsd.listen = listen;
                cfg.nsd.port = port;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/nsd",
            "success",
            "NSD settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn nsd_zone_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Zone name")?;
        let default_ttl = {
            let value = form_field(&form, "default_ttl");
            if value.is_empty() {
                3600
            } else {
                value
                    .parse::<u32>()
                    .map_err(|_| ApiError::bad_request("invalid default TTL"))?
            }
        };
        let zone = NsdZone {
            name,
            default_ttl,
            records: Vec::new(),
        };
        let target = zone.name.clone();
        state.mutate_config(
            actor.actor_name(),
            "nsd.zone.create",
            &target,
            None,
            |cfg| {
                cfg.nsd.zones.push(zone);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/nsd",
            "success",
            &format!("Zone `{target}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn nsd_zone_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(idx): Path<usize>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(
            actor.actor_name(),
            "nsd.zone.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.nsd.zones.len() {
                    return Err(ApiError::not_found("zone not found"));
                }
                cfg.nsd.zones.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash("/services/nsd", "success", "Zone deleted."))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn nsd_record_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(zidx): Path<usize>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let record = NsdRecord {
            name: form_required(&form, "name", "Record name")?,
            record_type: parse_nsd_record_type(form_field(&form, "record_type"))?,
            value: form_required(&form, "value", "Record value")?,
            ttl: form_opt_u32(&form, "ttl", "TTL")?,
        };
        state.mutate_config(
            actor.actor_name(),
            "nsd.record.create",
            &zidx.to_string(),
            None,
            |cfg| {
                let zone = cfg
                    .nsd
                    .zones
                    .get_mut(zidx)
                    .ok_or_else(|| ApiError::not_found("zone not found"))?;
                zone.records.push(record);
                Ok(())
            },
        )?;
        Ok(redirect_flash("/services/nsd", "success", "Record added."))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn nsd_record_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path((zidx, ridx)): Path<(usize, usize)>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(
            actor.actor_name(),
            "nsd.record.delete",
            &format!("{zidx}/{ridx}"),
            None,
            |cfg| {
                let zone = cfg
                    .nsd
                    .zones
                    .get_mut(zidx)
                    .ok_or_else(|| ApiError::not_found("zone not found"))?;
                if ridx >= zone.records.len() {
                    return Err(ApiError::not_found("record not found"));
                }
                zone.records.remove(ridx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/nsd",
            "success",
            "Record deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ inetd

#[derive(Template)]
#[template(path = "services_inetd.html")]
struct InetdTemplate {
    common: super::PageCommon,
    enabled: bool,
    services: Vec<InetdRow>,
}

struct InetdRow {
    index: usize,
    service: String,
    bind: String,
    socket_type: String,
    protocol: String,
    wait_max: String,
    user: String,
    internal: bool,
    program: String,
    args: String,
}

fn inetd_socket_type_str(socket_type: &InetdSocketType) -> &'static str {
    match socket_type {
        InetdSocketType::Stream => "stream",
        InetdSocketType::Dgram => "dgram",
    }
}

fn parse_inetd_socket_type(value: &str) -> Result<InetdSocketType, ApiError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "stream" | "" => Ok(InetdSocketType::Stream),
        "dgram" => Ok(InetdSocketType::Dgram),
        other => Err(ApiError::bad_request(format!(
            "invalid socket type: {other}"
        ))),
    }
}

fn inetd_protocol_str(protocol: &InetdProtocol) -> &'static str {
    match protocol {
        InetdProtocol::Tcp => "tcp",
        InetdProtocol::Udp => "udp",
        InetdProtocol::Tcp6 => "tcp6",
        InetdProtocol::Udp6 => "udp6",
    }
}

fn parse_inetd_protocol(value: &str) -> Result<InetdProtocol, ApiError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "tcp" | "" => Ok(InetdProtocol::Tcp),
        "udp" => Ok(InetdProtocol::Udp),
        "tcp6" => Ok(InetdProtocol::Tcp6),
        "udp6" => Ok(InetdProtocol::Udp6),
        other => Err(ApiError::bad_request(format!("invalid protocol: {other}"))),
    }
}

async fn inetd_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(&state, &actor, "/services/inetd", "inetd", flash.as_ref());
    let cfg = state.config();
    let services = cfg
        .inetd
        .services
        .iter()
        .enumerate()
        .map(|(index, s)| InetdRow {
            index,
            service: s.service.clone(),
            bind: s
                .bind_address
                .map(|a| a.to_string())
                .unwrap_or_else(|| "*".to_string()),
            socket_type: inetd_socket_type_str(&s.socket_type).to_string(),
            protocol: inetd_protocol_str(&s.protocol).to_string(),
            wait_max: format!(
                "{} / {}",
                if s.wait { "wait" } else { "nowait" },
                s.max_instances
                    .map(|m| m.to_string())
                    .unwrap_or_else(|| "-".to_string())
            ),
            user: s.user.clone(),
            internal: s.internal,
            program: s.program.clone(),
            args: s.args.join(" "),
        })
        .collect();
    let tpl = InetdTemplate {
        common,
        enabled: cfg.inetd.enabled,
        services,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn inetd_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        state.mutate_config(
            actor.actor_name(),
            "inetd.settings.update",
            "inetd",
            None,
            |cfg| {
                cfg.inetd.enabled = enabled;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/inetd",
            "success",
            "inetd settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn inetd_service_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let service_name = form_required(&form, "service", "Service name")?;
        let bind_value = form_field(&form, "bind_address").trim();
        if bind_value.is_empty() {
            return Err(ApiError::bad_request(
                "an explicit bind address is required",
            ));
        }
        let bind_address = Some(
            bind_value
                .parse::<IpAddr>()
                .map_err(|_| ApiError::bad_request("invalid bind address"))?,
        );
        let socket_type = parse_inetd_socket_type(form_field(&form, "socket_type"))?;
        let protocol = parse_inetd_protocol(form_field(&form, "protocol"))?;
        let wait = form_checkbox(&form, "wait");
        let max_instances = {
            let value = form_field(&form, "max_instances");
            if value.is_empty() {
                None
            } else {
                Some(
                    value
                        .parse::<u8>()
                        .map_err(|_| ApiError::bad_request("invalid max instances"))?,
                )
            }
        };
        let user = {
            let value = form_field(&form, "user").trim();
            if value.is_empty() {
                "nobody".to_string()
            } else {
                value.to_string()
            }
        };
        let internal = form_checkbox(&form, "internal");
        let program = form_field(&form, "program").to_string();
        let args = form_field(&form, "args")
            .split_whitespace()
            .map(str::to_string)
            .collect::<Vec<_>>();
        let service = InetdService {
            service: service_name,
            bind_address,
            socket_type,
            protocol,
            wait,
            max_instances,
            user,
            internal,
            program,
            args,
        };
        let target = service.service.clone();
        state.mutate_config(
            actor.actor_name(),
            "inetd.service.create",
            &target,
            None,
            |cfg| {
                cfg.inetd.services.push(service);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/inetd",
            "success",
            &format!("inetd service `{target}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn inetd_service_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(idx): Path<usize>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(
            actor.actor_name(),
            "inetd.service.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.inetd.services.len() {
                    return Err(ApiError::not_found("inetd service not found"));
                }
                cfg.inetd.services.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/inetd",
            "success",
            "inetd service deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ ifstated

#[derive(Template)]
#[template(path = "services_ifstated.html")]
struct IfstatedTemplate {
    common: super::PageCommon,
    enabled: bool,
    init_state: String,
    states: Vec<IfstatedStateRow>,
}

struct IfstatedStateRow {
    index: usize,
    name: String,
    init_commands: String,
    transitions: Vec<IfstatedTransitionRow>,
}

struct IfstatedTransitionRow {
    index: usize,
    expression: String,
    commands: String,
    set_state: String,
}

async fn ifstated_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/services/ifstated",
        "ifstated",
        flash.as_ref(),
    );
    let cfg = state.config();
    let states = cfg
        .ifstated
        .states
        .iter()
        .enumerate()
        .map(|(index, s)| IfstatedStateRow {
            index,
            name: s.name.clone(),
            init_commands: s.init_commands.join("\n"),
            transitions: s
                .transitions
                .iter()
                .enumerate()
                .map(|(ti, t)| IfstatedTransitionRow {
                    index: ti,
                    expression: t.expression.clone(),
                    commands: t.commands.join("\n"),
                    set_state: t.set_state.clone().unwrap_or_default(),
                })
                .collect(),
        })
        .collect();
    let tpl = IfstatedTemplate {
        common,
        enabled: cfg.ifstated.enabled,
        init_state: cfg.ifstated.init_state.clone().unwrap_or_default(),
        states,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn ifstated_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let enabled = form_checkbox(&form, "enabled");
        let init_state = {
            let value = form_field(&form, "init_state");
            if value.is_empty() {
                None
            } else {
                Some(value.to_string())
            }
        };
        state.mutate_config(
            actor.actor_name(),
            "ifstated.settings.update",
            "ifstated",
            None,
            |cfg| {
                cfg.ifstated.enabled = enabled;
                cfg.ifstated.init_state = init_state;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/ifstated",
            "success",
            "ifstated settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ifstated_state_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let state_entry = IfstatedState {
            name: form_required(&form, "name", "State name")?,
            init_commands: parse_lines(form_field(&form, "init_commands")),
            transitions: Vec::new(),
        };
        let target = state_entry.name.clone();
        state.mutate_config(
            actor.actor_name(),
            "ifstated.state.create",
            &target,
            None,
            |cfg| {
                cfg.ifstated.states.push(state_entry);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/ifstated",
            "success",
            &format!("State `{target}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ifstated_state_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(idx): Path<usize>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        state.mutate_config(
            actor.actor_name(),
            "ifstated.state.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.ifstated.states.len() {
                    return Err(ApiError::not_found("ifstated state not found"));
                }
                cfg.ifstated.states.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/ifstated",
            "success",
            "State deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ifstated_transition_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(sidx): Path<usize>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let set_state = {
            let value = form_field(&form, "set_state");
            if value.is_empty() {
                None
            } else {
                Some(value.to_string())
            }
        };
        let transition = IfstatedTransition {
            expression: form_required(&form, "expression", "Expression")?,
            commands: parse_lines(form_field(&form, "commands")),
            set_state,
        };
        state.mutate_config(
            actor.actor_name(),
            "ifstated.transition.create",
            &sidx.to_string(),
            None,
            |cfg| {
                let state_entry = cfg
                    .ifstated
                    .states
                    .get_mut(sidx)
                    .ok_or_else(|| ApiError::not_found("ifstated state not found"))?;
                state_entry.transitions.push(transition);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/ifstated",
            "success",
            "Transition added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ifstated_transition_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path((sidx, tidx)): Path<(usize, usize)>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        state.mutate_config(
            actor.actor_name(),
            "ifstated.transition.delete",
            &format!("{sidx}/{tidx}"),
            None,
            |cfg| {
                let state_entry = cfg
                    .ifstated
                    .states
                    .get_mut(sidx)
                    .ok_or_else(|| ApiError::not_found("ifstated state not found"))?;
                if tidx >= state_entry.transitions.len() {
                    return Err(ApiError::not_found("transition not found"));
                }
                state_entry.transitions.remove(tidx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/ifstated",
            "success",
            "Transition deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}
