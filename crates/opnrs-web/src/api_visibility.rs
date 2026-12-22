//! REST API for firewall visibility: pf logs, state table, tables, neighbors,
//! packet capture, system activity and system logs.

use crate::auth::AuthActor;
use crate::error::{ok_json, ok_json_meta, ApiError};
use crate::state::AppState;
use crate::visibility::*;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use opnrs_core::exec::{CommandOutput, CommandSpec};
use opnrs_core::AuditOutcome;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/firewall/log", get(get_firewall_log))
        .route("/firewall/states", get(get_states))
        .route("/firewall/states/kill", post(kill_state))
        .route("/firewall/tables", get(get_tables))
        .route("/firewall/tables/{name}", get(get_table))
        .route("/firewall/tables/{name}/add", post(table_add))
        .route("/firewall/tables/{name}/delete", post(table_delete))
        .route("/firewall/tables/{name}/flush", post(table_flush))
        .route("/firewall/neighbors", get(get_neighbors))
        .route("/diagnostics/activity", get(get_activity))
        .route("/diagnostics/capture", post(run_capture))
        .route("/system/logs", get(get_logs))
}

async fn run_command(state: &Arc<AppState>, spec: CommandSpec) -> Result<CommandOutput, ApiError> {
    let st = state.clone();
    let spec_for_log = spec.redacted();
    tokio::task::spawn_blocking(move || st.executor.execute(&spec))
        .await
        .map_err(|e| {
            tracing::error!(command = %spec_for_log, error = %e, "visibility command task failed");
            ApiError::internal("command execution failed")
        })?
        .map_err(|e| {
            tracing::warn!(command = %spec_for_log, error = %e, "visibility command failed");
            ApiError::apply(format!("command failed: {e}"))
        })
}

async fn run_command_timeout(
    state: &Arc<AppState>,
    spec: CommandSpec,
    timeout_secs: u64,
) -> Result<Option<CommandOutput>, ApiError> {
    let st = state.clone();
    match tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        tokio::task::spawn_blocking(move || st.executor.execute(&spec)),
    )
    .await
    {
        Ok(Ok(Ok(out))) => Ok(Some(out)),
        Ok(Ok(Err(e))) => Err(ApiError::apply(format!("command failed: {e}"))),
        Ok(Err(e)) => Err(ApiError::internal(format!("command task failed: {e}"))),
        Err(_) => Ok(None),
    }
}

#[derive(Deserialize)]
struct LimitQuery {
    limit: Option<usize>,
}

async fn get_firewall_log(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
    Query(q): Query<LimitQuery>,
) -> Result<Json<Value>, ApiError> {
    let limit = q.limit.unwrap_or(100).clamp(1, MAX_LINES);
    let spec = pflog_read_spec(&state.paths.root, limit);
    let out = run_command(&state, spec).await?;
    let entries = parse_pflog(&out.stdout);
    let meta = json!({
        "count": entries.len(),
        "status": out.status,
        "stderr": out.stderr.trim(),
        "file": state.paths.root.join("var/log/pflog").to_string_lossy(),
    });
    Ok(ok_json_meta(entries, meta))
}

async fn get_states(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let out = run_command(&state, pf_states_spec()).await?;
    let entries = parse_state_entries(&out.stdout);
    let meta = json!({
        "count": entries.len(),
        "status": out.status,
        "stderr": out.stderr.trim(),
    });
    Ok(ok_json_meta(entries, meta))
}

#[derive(Deserialize)]
pub struct KillStateRequest {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub confirm: bool,
}

async fn kill_state(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(req): Json<KillStateRequest>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    if !req.confirm {
        return Err(ApiError::bad_request("state kill requires confirm=true"));
    }
    let (spec, target) = match (req.id.as_deref(), req.address.as_deref()) {
        (Some(id), None) => (
            pf_kill_state_id_spec(id.trim()).map_err(ApiError::bad_request)?,
            format!("id:{}", id.trim()),
        ),
        (None, Some(addr)) => (
            pf_kill_state_address_spec(addr).map_err(ApiError::bad_request)?,
            addr.trim().to_string(),
        ),
        _ => {
            return Err(ApiError::bad_request(
                "provide exactly one of id or address",
            ))
        }
    };
    let out = run_command(&state, spec).await?;
    let success = out.success();
    state.audit_event(
        actor.actor_name(),
        "firewall.states.kill",
        &target,
        if success {
            AuditOutcome::Success
        } else {
            AuditOutcome::Failure
        },
    );
    if !success {
        return Err(ApiError::apply(format!(
            "pfctl state kill failed: {}",
            out.stderr.trim()
        )));
    }
    Ok(ok_json(json!({ "killed": true, "target": target })))
}

async fn get_tables(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let out = run_command(&state, pf_tables_spec()).await?;
    let tables = parse_table_names(&out.stdout);
    Ok(ok_json_meta(
        tables,
        json!({ "status": out.status, "stderr": out.stderr.trim() }),
    ))
}

async fn get_table(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let spec = pf_table_show_spec(&name).map_err(ApiError::bad_request)?;
    let out = run_command(&state, spec).await?;
    let entries = parse_table_entries(&out.stdout);
    let count = entries.len();
    Ok(ok_json_meta(
        entries,
        json!({ "name": name, "count": count, "status": out.status, "stderr": out.stderr.trim() }),
    ))
}

#[derive(Deserialize)]
pub struct TableEntryRequest {
    pub entry: String,
}

async fn modify_table(
    state: &Arc<AppState>,
    actor: &AuthActor,
    name: &str,
    action: &str,
    req: TableEntryRequest,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let entry = req.entry.trim().to_string();
    let spec = pf_table_modify_spec(action, name, &entry).map_err(ApiError::bad_request)?;
    let out = run_command(state, spec).await?;
    let success = out.success();
    state.audit_event(
        actor.actor_name(),
        &format!("firewall.table.{action}"),
        &format!("{name}:{entry}"),
        if success {
            AuditOutcome::Success
        } else {
            AuditOutcome::Failure
        },
    );
    if !success {
        return Err(ApiError::apply(format!(
            "pfctl table {action} failed: {}",
            out.stderr.trim()
        )));
    }
    Ok(ok_json(
        json!({ "table": name, "entry": entry, "action": action }),
    ))
}

async fn table_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(name): Path<String>,
    Json(req): Json<TableEntryRequest>,
) -> Result<Json<Value>, ApiError> {
    modify_table(&state, &actor, &name, "add", req).await
}

async fn table_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(name): Path<String>,
    Json(req): Json<TableEntryRequest>,
) -> Result<Json<Value>, ApiError> {
    modify_table(&state, &actor, &name, "delete", req).await
}

async fn table_flush(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let spec = pf_table_flush_spec(&name).map_err(ApiError::bad_request)?;
    let out = run_command(&state, spec).await?;
    let success = out.success();
    state.audit_event(
        actor.actor_name(),
        "firewall.table.flush",
        &name,
        if success {
            AuditOutcome::Success
        } else {
            AuditOutcome::Failure
        },
    );
    if !success {
        return Err(ApiError::apply(format!(
            "pfctl table flush failed: {}",
            out.stderr.trim()
        )));
    }
    Ok(ok_json(json!({ "table": name, "flushed": true })))
}

async fn get_neighbors(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let arp = run_command(&state, arp_spec()).await?;
    let ndp = run_command(&state, ndp_spec()).await?;
    let rows = parse_neighbors(&arp.stdout)
        .into_iter()
        .chain(parse_neighbors(&ndp.stdout))
        .collect::<Vec<_>>();
    let count = rows.len();
    Ok(ok_json_meta(
        rows,
        json!({ "count": count, "arp_status": arp.status, "ndp_status": ndp.status }),
    ))
}

async fn get_activity(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let uptime = run_command(&state, uptime_spec()).await?;
    let vmstat = run_command(&state, vmstat_spec()).await?;
    let ps = run_command(&state, ps_spec()).await?;
    let df = run_command(&state, df_spec()).await?;
    Ok(ok_json(json!({
        "uptime": uptime.stdout.trim(),
        "vmstat": vmstat.stdout.trim(),
        "ps": sanitize_ps_output(&ps.stdout).trim(),
        "df": df.stdout.trim(),
        "errors": {
            "uptime": if uptime.success() { Value::Null } else { json!(uptime.stderr.trim()) },
            "vmstat": if vmstat.success() { Value::Null } else { json!(vmstat.stderr.trim()) },
            "ps": if ps.success() { Value::Null } else { json!(ps.stderr.trim()) },
            "df": if df.success() { Value::Null } else { json!(df.stderr.trim()) },
        }
    })))
}

#[derive(Deserialize)]
pub struct CaptureRequest {
    pub interface: String,
    #[serde(default = "default_capture_count")]
    pub count: u16,
    #[serde(default)]
    pub snaplen: Option<u16>,
    #[serde(default)]
    pub filter: String,
}

fn default_capture_count() -> u16 {
    5
}

async fn run_capture(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(req): Json<CaptureRequest>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let spec = packet_capture_spec(&req.interface, req.count, req.snaplen, &req.filter)
        .map_err(ApiError::bad_request)?;
    let command = spec.redacted();
    let target = format!("{}:{}", req.interface, req.count);
    tracing::info!(
        actor = actor.actor_name(),
        action = "diagnostics.capture",
        interface = %req.interface,
        count = req.count,
        "packet capture requested"
    );
    let result = run_command_timeout(&state, spec, 25).await;
    match result {
        Ok(Some(out)) => {
            let success = out.success();
            state.audit_event(
                actor.actor_name(),
                "diagnostics.capture",
                &target,
                if success {
                    AuditOutcome::Success
                } else {
                    AuditOutcome::Failure
                },
            );
            Ok(ok_json(json!({
                "command": command,
                "status": out.status,
                "stdout": out.stdout,
                "stderr": out.stderr,
            })))
        }
        Ok(None) => {
            state.audit_event(
                actor.actor_name(),
                "diagnostics.capture",
                &target,
                AuditOutcome::Failure,
            );
            Err(ApiError::apply("packet capture timed out after 20 seconds"))
        }
        Err(e) => {
            state.audit_event(
                actor.actor_name(),
                "diagnostics.capture",
                &target,
                AuditOutcome::Failure,
            );
            Err(e)
        }
    }
}

#[derive(Deserialize)]
struct LogQuery {
    source: Option<String>,
    lines: Option<usize>,
}

async fn get_logs(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<LogQuery>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let source = LogSource::parse(q.source.as_deref().unwrap_or("messages"))
        .ok_or_else(|| ApiError::bad_request("unknown log source"))?;
    let limit = q.lines.unwrap_or(200).clamp(1, MAX_LINES);
    let tail = read_log_tail(&state.paths.root, source, limit);
    Ok(ok_json(tail))
}
