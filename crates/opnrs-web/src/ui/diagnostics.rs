//! Status pages and diagnostics tools (SSR).

use super::{
    common_for, form_field, parse_form, redirect_flash, render_template, ui_result, verify_form,
    Flash,
};
use crate::auth::AuthActor;
use crate::diagnostics::{dns_lookup_spec, ping_spec, traceroute_spec, DNS_RECORD_TYPES};
use crate::error::ApiError;
use crate::services_runtime::{
    execute_service_action, gather_services_with_enabled, ServiceStatus,
};
use crate::state::AppState;
use crate::status::collect_status;
use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Router};
use opnrs_core::AuditOutcome;
use std::collections::HashMap;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/status/interfaces", get(status_interfaces_page))
        .route("/status/routes", get(status_routes_page))
        .route("/status/services", get(status_services_page))
        .route(
            "/status/services/{name}/{action}",
            post(status_service_action),
        )
        .route("/diagnostics/ping", get(ping_page).post(ping_run))
        .route(
            "/diagnostics/traceroute",
            get(traceroute_page).post(traceroute_run),
        )
        .route("/diagnostics/dns", get(dns_page).post(dns_run))
}

// ------------------------------------------------------------------ status pages

#[derive(Template)]
#[template(path = "status_interfaces.html")]
struct StatusInterfacesTemplate {
    common: super::PageCommon,
    rows: Vec<IfaceDetailRow>,
    errors: Vec<String>,
}

struct IfaceDetailRow {
    name: String,
    flags: String,
    mtu: String,
    mac: String,
    description: String,
    status: String,
    media: String,
    addresses: Vec<String>,
}

async fn status_interfaces_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/status/interfaces",
        "Interfaces",
        flash.as_ref(),
    );
    let status = state
        .status_snapshot()
        .unwrap_or_else(|| collect_status(&state));
    let rows = status
        .interfaces
        .iter()
        .map(|i| IfaceDetailRow {
            name: i.name.clone(),
            flags: i.flags.join(", "),
            mtu: i.mtu.map(|m| m.to_string()).unwrap_or_default(),
            mac: i.mac.clone().unwrap_or_default(),
            description: i.description.clone().unwrap_or_default(),
            status: i.status.clone().unwrap_or_else(|| "unknown".into()),
            media: i.media.clone().unwrap_or_default(),
            addresses: i
                .addresses
                .iter()
                .map(|a| match a.prefix_len {
                    Some(p) => format!("{}/{}", a.address, p),
                    None => a.address.to_string(),
                })
                .collect(),
        })
        .collect();
    let tpl = StatusInterfacesTemplate {
        common,
        rows,
        errors: status.command_errors,
    };
    render_template(StatusCode::OK, &tpl)
}

#[derive(Template)]
#[template(path = "status_routes.html")]
struct StatusRoutesTemplate {
    common: super::PageCommon,
    rows: Vec<RouteDetailRow>,
    errors: Vec<String>,
}

struct RouteDetailRow {
    family: String,
    destination: String,
    gateway: String,
    flags: String,
    interface: String,
    mtu: String,
}

async fn status_routes_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(&state, &actor, "/status/routes", "Routes", flash.as_ref());
    let status = state
        .status_snapshot()
        .unwrap_or_else(|| collect_status(&state));
    let rows = status
        .routes
        .iter()
        .map(|r| RouteDetailRow {
            family: match r.family {
                opnrs_net::NetFamily::Inet => "IPv4".into(),
                opnrs_net::NetFamily::Inet6 => "IPv6".into(),
            },
            destination: r.destination.clone(),
            gateway: r.gateway.clone(),
            flags: r.flags.clone(),
            interface: r.interface.clone().unwrap_or_default(),
            mtu: r.mtu.map(|m| m.to_string()).unwrap_or_default(),
        })
        .collect();
    let tpl = StatusRoutesTemplate {
        common,
        rows,
        errors: status.command_errors,
    };
    render_template(StatusCode::OK, &tpl)
}

#[derive(Template)]
#[template(path = "status_services.html")]
struct StatusServicesTemplate {
    common: super::PageCommon,
    services: Vec<ServiceStatus>,
    enabled_services: Vec<String>,
    errors: Vec<String>,
    pf_status: String,
    pf_entries: String,
    can_write: bool,
}

async fn status_services_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/status/services",
        "Services",
        flash.as_ref(),
    );
    let st = state.clone();
    let (status, snapshot) = tokio::task::spawn_blocking(move || {
        let cached = st.status_snapshot();
        let cached_enabled = cached.as_ref().map(|status| status.services.clone());
        let status = cached.unwrap_or_else(|| collect_status(&st));
        let snapshot = gather_services_with_enabled(&st, cached_enabled);
        (status, snapshot)
    })
    .await
    .unwrap_or_else(|_| {
        let status = state
            .status_snapshot()
            .unwrap_or_else(|| collect_status(&state));
        let snapshot = gather_services_with_enabled(&state, None);
        (status, snapshot)
    });
    let enabled_services = status.services.clone();
    let mut errors = status.command_errors;
    errors.extend(snapshot.errors);
    let tpl = StatusServicesTemplate {
        pf_status: match status.pf.enabled {
            Some(true) => "Enabled".into(),
            Some(false) => "Disabled".into(),
            None => "Unknown".into(),
        },
        pf_entries: status
            .pf
            .current_entries
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".into()),
        services: snapshot.services,
        enabled_services,
        errors,
        can_write: actor.role.can_write(),
        common,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn status_service_action(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path((name, action)): Path<(String, String)>,
    body: String,
) -> Response {
    let result: Result<Response, ApiError> = async {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        let st = state.clone();
        let actor_for_task = actor.clone();
        let name_for_task = name.clone();
        let action_for_task = action.clone();
        let res = tokio::task::spawn_blocking(move || {
            execute_service_action(&st, &actor_for_task, &name_for_task, &action_for_task)
        })
        .await
        .map_err(|e| ApiError::internal(format!("service action task failed: {e}")))??;
        Ok(redirect_flash(
            "/status/services",
            "success",
            &format!("Service {} {} succeeded.", res.service, res.action),
        ))
    }
    .await;
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ diagnostics

#[derive(Template)]
#[template(path = "diagnostics_ping.html")]
struct PingTemplate {
    common: super::PageCommon,
    target: String,
    count: String,
    result: Option<DiagView>,
}

#[derive(Template)]
#[template(path = "diagnostics_traceroute.html")]
struct TracerouteTemplate {
    common: super::PageCommon,
    target: String,
    result: Option<DiagView>,
}

#[derive(Template)]
#[template(path = "diagnostics_dns.html")]
struct DnsTemplate {
    common: super::PageCommon,
    name: String,
    record_type: String,
    record_types: Vec<String>,
    result: Option<DiagView>,
}

struct DiagView {
    command: String,
    output: String,
    ok: bool,
    status: String,
}

async fn ping_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(&state, &actor, "/diagnostics/ping", "Ping", flash.as_ref());
    let tpl = PingTemplate {
        common,
        target: String::new(),
        count: "4".into(),
        result: None,
    };
    render_template(StatusCode::OK, &tpl)
}

/// Run one diagnostics command and render the result page. Command start is
/// implicit in the completion event: successful commands log at info, non-zero
/// exits and executor failures log at warn with actor, action, target, the
/// redacted command and status or error. Command output is never logged.
async fn run_and_render<F>(
    state: &Arc<AppState>,
    actor: &AuthActor,
    form: &HashMap<String, String>,
    action: &str,
    target_label: &str,
    build: F,
    render: impl FnOnce(Option<DiagView>) -> Response,
) -> Response
where
    F: FnOnce() -> Result<opnrs_core::CommandSpec, ApiError>,
{
    let result: Result<Option<DiagView>, ApiError> = async {
        verify_form(actor, form)?;
        actor.require_write()?;
        let spec = build()?;
        let command = spec.redacted();
        let st = state.clone();
        let spec_for_task = spec.clone();
        let exec_result = tokio::task::spawn_blocking(move || st.executor.execute(&spec_for_task))
            .await
            .map_err(|e| ApiError::internal(format!("diagnostic task failed: {e}")))?;
        match exec_result {
            Ok(out) => {
                if out.status == 0 {
                    tracing::info!(
                        actor = %actor.actor_name(),
                        action,
                        target = target_label,
                        command = %command,
                        status = out.status,
                        outcome = "success",
                        "diagnostic command completed"
                    );
                } else {
                    tracing::warn!(
                        actor = %actor.actor_name(),
                        action,
                        target = target_label,
                        command = %command,
                        status = out.status,
                        outcome = "failure",
                        "diagnostic command failed"
                    );
                }
                state.audit_event(
                    actor.actor_name(),
                    action,
                    target_label,
                    if out.status == 0 {
                        AuditOutcome::Success
                    } else {
                        AuditOutcome::Failure
                    },
                );
                let mut combined = String::new();
                if !out.stdout.trim().is_empty() {
                    combined.push_str(out.stdout.trim_end());
                    combined.push('\n');
                }
                if !out.stderr.trim().is_empty() {
                    combined.push_str("[stderr]\n");
                    combined.push_str(out.stderr.trim_end());
                    combined.push('\n');
                }
                if combined.is_empty() {
                    combined.push_str("(no output)\n");
                }
                Ok(Some(DiagView {
                    command,
                    output: combined,
                    ok: out.status == 0,
                    status: out.status.to_string(),
                }))
            }
            Err(e) => {
                tracing::warn!(
                    actor = %actor.actor_name(),
                    action,
                    target = target_label,
                    command = %command,
                    outcome = "failure",
                    error = %e,
                    "diagnostic command failed"
                );
                state.audit_event(
                    actor.actor_name(),
                    action,
                    target_label,
                    AuditOutcome::Failure,
                );
                Ok(Some(DiagView {
                    command,
                    output: format!("command could not be executed: {e}\n"),
                    ok: false,
                    status: "error".into(),
                }))
            }
        }
    }
    .await;
    match result {
        Ok(view) => render(view),
        Err(e) => super::ui_error(state, Some(actor), &e),
    }
}

async fn ping_run(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    let target = form_field(&form, "target").to_string();
    let count_s = form_field(&form, "count").to_string();
    let count: u8 = count_s.parse().unwrap_or(4);
    let target_for_build = target.clone();
    let target_label = target.clone();
    let count_for_build = count;
    let st = state.clone();
    let act = actor.clone();
    run_and_render(
        &state,
        &actor,
        &form,
        "diagnostics.ping",
        &target_label,
        move || ping_spec(&target_for_build, count_for_build),
        move |result| {
            let common = common_for(&st, &act, "/diagnostics/ping", "Ping", None);
            let tpl = PingTemplate {
                common,
                target: target.clone(),
                count: count.to_string(),
                result,
            };
            render_template(StatusCode::OK, &tpl)
        },
    )
    .await
}

async fn traceroute_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/diagnostics/traceroute",
        "Traceroute",
        flash.as_ref(),
    );
    let tpl = TracerouteTemplate {
        common,
        target: String::new(),
        result: None,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn traceroute_run(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    let target = form_field(&form, "target").to_string();
    let target_for_build = target.clone();
    let target_label = target.clone();
    let st = state.clone();
    let act = actor.clone();
    run_and_render(
        &state,
        &actor,
        &form,
        "diagnostics.traceroute",
        &target_label,
        move || traceroute_spec(&target_for_build),
        move |result| {
            let common = common_for(&st, &act, "/diagnostics/traceroute", "Traceroute", None);
            let tpl = TracerouteTemplate {
                common,
                target,
                result,
            };
            render_template(StatusCode::OK, &tpl)
        },
    )
    .await
}

async fn dns_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/diagnostics/dns",
        "DNS Lookup",
        flash.as_ref(),
    );
    let tpl = DnsTemplate {
        common,
        name: String::new(),
        record_type: "A".into(),
        record_types: DNS_RECORD_TYPES.iter().map(|s| s.to_string()).collect(),
        result: None,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn dns_run(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    let name = form_field(&form, "name").to_string();
    let record_type = {
        let rt = form_field(&form, "record_type");
        if rt.is_empty() {
            "A".to_string()
        } else {
            rt.to_string()
        }
    };
    let name_for_build = name.clone();
    let rt_for_build = record_type.clone();
    let name_label = name.clone();
    let st = state.clone();
    let act = actor.clone();
    run_and_render(
        &state,
        &actor,
        &form,
        "diagnostics.dns",
        &name_label,
        move || dns_lookup_spec(&name_for_build, &rt_for_build),
        move |result| {
            let common = common_for(&st, &act, "/diagnostics/dns", "DNS Lookup", None);
            let tpl = DnsTemplate {
                common,
                name,
                record_type,
                record_types: DNS_RECORD_TYPES.iter().map(|s| s.to_string()).collect(),
                result,
            };
            render_template(StatusCode::OK, &tpl)
        },
    )
    .await
}
