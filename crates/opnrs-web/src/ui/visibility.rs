//! SSR pages for firewall visibility and system diagnostics.

use super::{
    common_for, form_field, parse_form, redirect_flash, render_template, ui_error, ui_result,
    verify_form, Flash,
};
use crate::auth::AuthActor;
use crate::error::ApiError;
use crate::state::AppState;
use crate::visibility::*;
use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Router};
use opnrs_core::exec::CommandSpec;
use opnrs_core::AuditOutcome;
use std::collections::HashMap;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/diagnostics/firewall-log", get(firewall_log_page))
        .route("/diagnostics/states", get(states_page))
        .route("/diagnostics/states/kill", post(states_kill))
        .route("/diagnostics/tables", get(tables_page))
        .route("/diagnostics/tables/{name}/add", post(table_add))
        .route("/diagnostics/tables/{name}/delete", post(table_delete))
        .route("/diagnostics/tables/{name}/flush", post(table_flush))
        .route("/diagnostics/capture", get(capture_page).post(capture_run))
        .route("/diagnostics/neighbors", get(neighbors_page))
        .route("/diagnostics/activity", get(activity_page))
        .route("/diagnostics/logs", get(logs_page))
}

pub(super) async fn exec(state: &Arc<AppState>, spec: CommandSpec) -> Result<String, String> {
    let st = state.clone();
    let out = tokio::task::spawn_blocking(move || st.executor.execute(&spec))
        .await
        .map_err(|e| format!("command task failed: {e}"))?
        .map_err(|e| format!("command failed: {e}"))?;
    if out.success() {
        Ok(out.stdout)
    } else {
        let err = out.stderr.trim();
        if err.is_empty() {
            Err(format!("command exited with status {}", out.status))
        } else {
            Err(err.to_string())
        }
    }
}

// ------------------------------------------------------------------ firewall log

#[derive(Template)]
#[template(path = "diagnostics_firewall_log.html")]
struct FirewallLogTemplate {
    common: super::PageCommon,
    entries: Vec<PflogEntry>,
    error: String,
    limit: usize,
}

async fn firewall_log_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/diagnostics/firewall-log",
        "Firewall Log",
        flash.as_ref(),
    );
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(100)
        .clamp(1, MAX_LINES);
    let spec = pflog_read_spec(&state.paths.root, limit);
    match exec(&state, spec).await {
        Ok(stdout) => render_template(
            StatusCode::OK,
            &FirewallLogTemplate {
                common,
                entries: parse_pflog(&stdout),
                error: String::new(),
                limit,
            },
        ),
        Err(error) => render_template(
            StatusCode::OK,
            &FirewallLogTemplate {
                common,
                entries: Vec::new(),
                error,
                limit,
            },
        ),
    }
}

// ------------------------------------------------------------------ states

#[derive(Template)]
#[template(path = "diagnostics_states.html")]
struct StatesTemplate {
    common: super::PageCommon,
    entries: Vec<String>,
    error: String,
    can_write: bool,
}

async fn states_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/diagnostics/states",
        "Firewall States",
        flash.as_ref(),
    );
    let (entries, error) = match exec(&state, pf_states_spec()).await {
        Ok(stdout) => (parse_state_entries(&stdout), String::new()),
        Err(e) => (Vec::new(), e),
    };
    render_template(
        StatusCode::OK,
        &StatesTemplate {
            common,
            entries,
            error,
            can_write: actor.role.can_write(),
        },
    )
}

async fn states_kill(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    if let Err(e) = verify_form(&actor, &form) {
        return ui_error(&state, Some(&actor), &e);
    }
    if let Err(e) = actor.require_write() {
        return ui_error(&state, Some(&actor), &e);
    }
    let kind = form_field(&form, "kind").to_string();
    let value = match form_required_value(&form, "value") {
        Ok(v) => v,
        Err(e) => return ui_error(&state, Some(&actor), &e),
    };
    let (spec, target) = match kind.as_str() {
        "id" => match pf_kill_state_id_spec(&value) {
            Ok(spec) => (spec, format!("id:{value}")),
            Err(e) => return ui_error(&state, Some(&actor), &ApiError::bad_request(e)),
        },
        "address" => match pf_kill_state_address_spec(&value) {
            Ok(spec) => (spec, value.clone()),
            Err(e) => return ui_error(&state, Some(&actor), &ApiError::bad_request(e)),
        },
        _ => {
            return ui_error(
                &state,
                Some(&actor),
                &ApiError::bad_request("invalid state selector"),
            )
        }
    };
    match exec(&state, spec).await {
        Ok(_) => {
            state.audit_event(
                actor.actor_name(),
                "firewall.states.kill",
                &target,
                AuditOutcome::Success,
            );
            redirect_flash("/diagnostics/states", "success", "State entry killed.")
        }
        Err(e) => {
            state.audit_event(
                actor.actor_name(),
                "firewall.states.kill",
                &target,
                AuditOutcome::Failure,
            );
            ui_error(
                &state,
                Some(&actor),
                &ApiError::apply(format!("state kill failed: {e}")),
            )
        }
    }
}

fn form_required_value(form: &HashMap<String, String>, key: &str) -> Result<String, ApiError> {
    let value = form_field(form, key).trim().to_string();
    if value.is_empty() {
        return Err(ApiError::bad_request(format!("{key} is required")));
    }
    Ok(value)
}

// ------------------------------------------------------------------ tables

struct TableRow {
    name: String,
    entries: Vec<String>,
}

#[derive(Template)]
#[template(path = "diagnostics_tables.html")]
struct TablesTemplate {
    common: super::PageCommon,
    tables: Vec<TableRow>,
    error: String,
    can_write: bool,
}

async fn tables_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/diagnostics/tables",
        "Firewall Tables",
        flash.as_ref(),
    );
    let mut error = String::new();
    let mut tables = Vec::new();
    match exec(&state, pf_tables_spec()).await {
        Ok(stdout) => {
            for name in parse_table_names(&stdout).into_iter().take(100) {
                let entries = match pf_table_show_spec(&name) {
                    Ok(spec) => exec(&state, spec)
                        .await
                        .map(|s| parse_table_entries(&s))
                        .unwrap_or_default(),
                    Err(e) => {
                        error = e;
                        Vec::new()
                    }
                };
                tables.push(TableRow { name, entries });
            }
        }
        Err(e) => error = e,
    }
    render_template(
        StatusCode::OK,
        &TablesTemplate {
            common,
            tables,
            error,
            can_write: actor.role.can_write(),
        },
    )
}

async fn table_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(name): Path<String>,
    body: String,
) -> Response {
    table_modify(state, actor, name, "add", body).await
}

async fn table_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(name): Path<String>,
    body: String,
) -> Response {
    table_modify(state, actor, name, "delete", body).await
}

async fn table_modify(
    state: Arc<AppState>,
    actor: AuthActor,
    name: String,
    action: &'static str,
    body: String,
) -> Response {
    let form = parse_form(&body);
    if let Err(e) = verify_form(&actor, &form) {
        return ui_error(&state, Some(&actor), &e);
    }
    if let Err(e) = actor.require_write() {
        return ui_error(&state, Some(&actor), &e);
    }
    let entry = match form_required_value(&form, "entry") {
        Ok(v) => v,
        Err(e) => return ui_error(&state, Some(&actor), &e),
    };
    let spec = match pf_table_modify_spec(action, &name, &entry) {
        Ok(spec) => spec,
        Err(e) => return ui_error(&state, Some(&actor), &ApiError::bad_request(e)),
    };
    let target = format!("{name}:{entry}");
    let audit_action = format!("firewall.table.{action}");
    match exec(&state, spec).await {
        Ok(_) => {
            state.audit_event(
                actor.actor_name(),
                &audit_action,
                &target,
                AuditOutcome::Success,
            );
            redirect_flash(
                "/diagnostics/tables",
                "success",
                &format!("Table `{name}` entry {action}ed."),
            )
        }
        Err(e) => {
            state.audit_event(
                actor.actor_name(),
                &audit_action,
                &target,
                AuditOutcome::Failure,
            );
            ui_error(
                &state,
                Some(&actor),
                &ApiError::apply(format!("table {action} failed: {e}")),
            )
        }
    }
}

async fn table_flush(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(name): Path<String>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    if let Err(e) = verify_form(&actor, &form) {
        return ui_error(&state, Some(&actor), &e);
    }
    if let Err(e) = actor.require_write() {
        return ui_error(&state, Some(&actor), &e);
    }
    let spec = match pf_table_flush_spec(&name) {
        Ok(spec) => spec,
        Err(e) => return ui_error(&state, Some(&actor), &ApiError::bad_request(e)),
    };
    match exec(&state, spec).await {
        Ok(_) => {
            state.audit_event(
                actor.actor_name(),
                "firewall.table.flush",
                &name,
                AuditOutcome::Success,
            );
            redirect_flash(
                "/diagnostics/tables",
                "success",
                &format!("Table `{name}` flushed."),
            )
        }
        Err(e) => {
            state.audit_event(
                actor.actor_name(),
                "firewall.table.flush",
                &name,
                AuditOutcome::Failure,
            );
            ui_error(
                &state,
                Some(&actor),
                &ApiError::apply(format!("table flush failed: {e}")),
            )
        }
    }
}

// ------------------------------------------------------------------ packet capture

#[derive(Template)]
#[template(path = "diagnostics_capture.html")]
struct CaptureTemplate {
    common: super::PageCommon,
    interface: String,
    interface_options: Vec<super::InterfaceOption>,
    devices: Vec<String>,
    count: String,
    snaplen: String,
    filter: String,
    command: String,
    output: String,
    stderr: String,
    ok: bool,
    ran: bool,
}

fn capture_devices(
    state: &AppState,
    interface: &str,
) -> (Vec<String>, Vec<super::InterfaceOption>) {
    let devices = state.config_read(super::configured_device_names);
    let options = super::interface_options(&devices, &[interface.to_string()]);
    (devices, options)
}

async fn capture_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/diagnostics/capture",
        "Packet Capture",
        flash.as_ref(),
    );
    let interface = "em0".to_string();
    let (devices, interface_options) = capture_devices(&state, &interface);
    render_template(
        StatusCode::OK,
        &CaptureTemplate {
            common,
            interface,
            interface_options,
            devices,
            count: "5".into(),
            snaplen: String::new(),
            filter: String::new(),
            command: String::new(),
            output: String::new(),
            stderr: String::new(),
            ok: true,
            ran: false,
        },
    )
}

async fn capture_run(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    if let Err(e) = verify_form(&actor, &form) {
        return ui_error(&state, Some(&actor), &e);
    }
    if let Err(e) = actor.require_write() {
        return ui_error(&state, Some(&actor), &e);
    }
    let interface = form_field(&form, "interface").trim().to_string();
    let count = form_field(&form, "count")
        .trim()
        .parse::<u16>()
        .unwrap_or(5);
    let snaplen = match form_field(&form, "snaplen").trim() {
        "" => None,
        v => match v.parse::<u16>() {
            Ok(v) => Some(v),
            Err(_) => {
                return ui_error(
                    &state,
                    Some(&actor),
                    &ApiError::bad_request("invalid snaplen"),
                )
            }
        },
    };
    let filter = form_field(&form, "filter").trim().to_string();
    let spec = match packet_capture_spec(&interface, count, snaplen, &filter) {
        Ok(spec) => spec,
        Err(e) => return ui_error(&state, Some(&actor), &ApiError::bad_request(e)),
    };
    let command = spec.redacted();
    let common = common_for(
        &state,
        &actor,
        "/diagnostics/capture",
        "Packet Capture",
        None,
    );
    let output = tokio::task::spawn_blocking({
        let st = state.clone();
        let sp = spec.clone();
        move || st.executor.execute(&sp)
    })
    .await;
    let (stdout, stderr, status_ok) = match output {
        Ok(Ok(out)) => {
            let ok = out.success();
            (out.stdout, out.stderr, ok)
        }
        Ok(Err(e)) => (String::new(), e.to_string(), false),
        Err(e) => (String::new(), e.to_string(), false),
    };
    state.audit_event(
        actor.actor_name(),
        "diagnostics.capture",
        &format!("{interface}:{count}"),
        if status_ok {
            AuditOutcome::Success
        } else {
            AuditOutcome::Failure
        },
    );
    let (devices, interface_options) = capture_devices(&state, &interface);
    render_template(
        StatusCode::OK,
        &CaptureTemplate {
            common,
            interface,
            interface_options,
            devices,
            count: count.to_string(),
            snaplen: snaplen.map(|v| v.to_string()).unwrap_or_default(),
            filter,
            command,
            output: stdout,
            stderr,
            ok: status_ok,
            ran: true,
        },
    )
}

// ------------------------------------------------------------------ neighbors

#[derive(Template)]
#[template(path = "diagnostics_neighbors.html")]
struct NeighborsTemplate {
    common: super::PageCommon,
    rows: Vec<NeighborEntry>,
    error: String,
}

async fn neighbors_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/diagnostics/neighbors",
        "ARP / NDP Neighbors",
        flash.as_ref(),
    );
    let mut rows = Vec::new();
    let mut error = String::new();
    match exec(&state, arp_spec()).await {
        Ok(stdout) => rows.extend(parse_neighbors(&stdout)),
        Err(e) => error = e,
    }
    match exec(&state, ndp_spec()).await {
        Ok(stdout) => rows.extend(parse_neighbors(&stdout)),
        Err(e) => {
            if error.is_empty() {
                error = e;
            }
        }
    }
    render_template(
        StatusCode::OK,
        &NeighborsTemplate {
            common,
            rows,
            error,
        },
    )
}

// ------------------------------------------------------------------ activity

#[derive(Template)]
#[template(path = "diagnostics_activity.html")]
struct ActivityTemplate {
    common: super::PageCommon,
    uptime: String,
    vmstat: String,
    ps: String,
    df: String,
    errors: Vec<String>,
}

async fn activity_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/diagnostics/activity",
        "System Activity",
        flash.as_ref(),
    );
    let mut errors = Vec::new();
    let mut uptime = String::new();
    match exec(&state, uptime_spec()).await {
        Ok(out) => uptime = out.trim().to_string(),
        Err(e) => errors.push(format!("uptime: {e}")),
    }
    let mut vmstat = String::new();
    match exec(&state, vmstat_spec()).await {
        Ok(out) => vmstat = out.trim().to_string(),
        Err(e) => errors.push(format!("vmstat: {e}")),
    }
    let mut ps = String::new();
    match exec(&state, ps_spec()).await {
        Ok(out) => ps = sanitize_ps_output(&out).trim().to_string(),
        Err(e) => errors.push(format!("ps: {e}")),
    }
    let mut df = String::new();
    match exec(&state, df_spec()).await {
        Ok(out) => df = out.trim().to_string(),
        Err(e) => errors.push(format!("df: {e}")),
    }
    render_template(
        StatusCode::OK,
        &ActivityTemplate {
            common,
            uptime,
            vmstat,
            ps,
            df,
            errors,
        },
    )
}

// ------------------------------------------------------------------ logs

struct SourceOption {
    value: String,
    selected: bool,
}

#[derive(Template)]
#[template(path = "diagnostics_logs.html")]
struct LogsTemplate {
    common: super::PageCommon,
    sources: Vec<SourceOption>,
    path: String,
    exists: bool,
    lines: Vec<String>,
    limit: usize,
}

async fn logs_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        actor.require_admin()?;
        let flash = Flash::from_query(&q);
        let common = common_for(
            &state,
            &actor,
            "/diagnostics/logs",
            "System Logs",
            flash.as_ref(),
        );
        let source = LogSource::parse(q.get("source").map(String::as_str).unwrap_or("messages"))
            .ok_or_else(|| ApiError::bad_request("unknown log source"))?;
        let limit = q
            .get("lines")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(200)
            .clamp(1, MAX_LINES);
        let tail = read_log_tail(&state.paths.root, source, limit);
        Ok(render_template(
            StatusCode::OK,
            &LogsTemplate {
                common,
                sources: ["messages", "authlog", "daemon", "opnrsd"]
                    .into_iter()
                    .map(|name| SourceOption {
                        value: name.to_string(),
                        selected: name == source.as_str(),
                    })
                    .collect(),
                path: tail.path,
                exists: tail.exists,
                lines: tail.lines,
                limit,
            },
        ))
    })();
    ui_result(&state, Some(&actor), result)
}
