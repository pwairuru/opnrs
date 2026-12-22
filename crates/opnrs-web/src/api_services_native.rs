//! REST API for ACME, DDNS, captive portal, pflow flow export and syslog.

use crate::auth::AuthActor;
use crate::error::{ok_json, ok_json_meta, ApiError};
use crate::state::{AppState, REDACTED};
use axum::extract::{Path, State};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use opnrs_core::exec::CommandSpec;
use opnrs_core::{AuditOutcome, Id};
use opnrs_services::acme::AcmeConfig;
use opnrs_services::captiveportal::{
    preserve_portal_secrets, redact_portal, BypassKind, CaptivePortalConfig, PortalBypassEntry,
};
use opnrs_services::ddns::{self, DdnsConfig};
use opnrs_services::pflow::PflowConfig;
use opnrs_services::syslog::SyslogConfig;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/acme", get(get_acme).put(put_acme))
        .route("/acme/issue", post(acme_issue))
        .route("/acme/certs", get(acme_certs))
        .route("/ddns", get(get_ddns).put(put_ddns))
        .route("/ddns/update", post(ddns_update))
        .route("/ddns/status", get(ddns_status))
        .route("/captiveportal", get(get_cp).put(put_cp))
        .route("/captiveportal/bypass", post(cp_bypass_create))
        .route("/captiveportal/bypass/{id}", delete(cp_bypass_delete))
        .route("/captiveportal/sessions", get(cp_sessions))
        .route("/captiveportal/sessions/{id}", delete(cp_session_delete))
        .route("/pflow", get(get_pflow).put(put_pflow))
        .route("/pflow/status", get(pflow_status))
        .route("/syslog", get(get_syslog).put(put_syslog))
        .route("/dhcp/leases", get(get_dhcp_leases))
}

// ------------------------------------------------------------------ ACME

async fn get_acme(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    ok_json(state.config().acme)
}

async fn put_acme(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(payload): Json<AcmeConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let value = payload.clone();
    state.mutate_config(actor.actor_name(), "acme.update", "acme", None, |cfg| {
        cfg.acme = value.clone();
        Ok(())
    })?;
    Ok(ok_json(state.config().acme))
}

#[derive(Deserialize)]
pub struct AcmeIssueRequest {
    pub handle: String,
    #[serde(default)]
    pub force: bool,
}

async fn acme_issue(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(req): Json<AcmeIssueRequest>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let cfg = state.config().acme;
    if !cfg.enabled {
        return Err(ApiError::bad_request("ACME is disabled"));
    }
    let handle = req.handle.trim().to_string();
    if !cfg.domains.iter().any(|d| d.enabled && d.handle == handle) {
        return Err(ApiError::not_found(format!(
            "ACME domain handle `{handle}` not found"
        )));
    }
    let conf_path = state
        .paths
        .root
        .join("etc/opnrs/acme-client.conf")
        .to_string_lossy()
        .into_owned();
    let mut args: Vec<String> = Vec::new();
    if req.force {
        args.push("-F".into());
    }
    args.push("-f".into());
    args.push(conf_path);
    args.push(handle.clone());
    let spec = CommandSpec::new("acme-client").args(args);
    let command = spec.redacted();
    let st = state.clone();
    let out = tokio::task::spawn_blocking(move || st.executor.execute(&spec))
        .await
        .map_err(|e| ApiError::internal(format!("acme-client task failed: {e}")))?
        .map_err(|e| ApiError::apply(format!("acme-client failed: {e}")))?;
    let ok = out.success();
    state.audit_event(
        actor.actor_name(),
        "acme.issue",
        &handle,
        if ok {
            AuditOutcome::Success
        } else {
            AuditOutcome::Failure
        },
    );
    tracing::info!(actor = actor.actor_name(), handle = %handle, ok, "ACME issue requested");
    Ok(ok_json(json!({
        "command": command,
        "handle": handle,
        "ok": ok,
        "status": out.status,
        "stdout": out.stdout,
        "stderr": out.stderr,
    })))
}

async fn acme_certs(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    let cfg = state.config().acme;
    let certs: Vec<Value> = cfg
        .domains
        .iter()
        .map(|d| {
            let cert_path = if d.full_chain_path.is_empty() {
                d.certificate_path.clone()
            } else {
                d.full_chain_path.clone()
            };
            let exists = !cert_path.is_empty() && std::path::Path::new(&cert_path).exists();
            json!({
                "id": d.id.to_string(),
                "handle": d.handle,
                "domain": d.domain.clone().unwrap_or_else(|| d.handle.clone()),
                "certificate_path": cert_path,
                "exists": exists,
                "enabled": d.enabled,
            })
        })
        .collect();
    let count = certs.len();
    ok_json_meta(certs, json!({ "count": count }))
}

// ------------------------------------------------------------------ DDNS

fn redact_ddns_config(mut cfg: DdnsConfig) -> DdnsConfig {
    ddns::redact_ddns(&mut cfg);
    for service in &mut cfg.services {
        if let opnrs_services::ddns::DdnsProvider::Http { update_url, .. } = &mut service.provider {
            *update_url = crate::redaction::redact_url_for_display(update_url);
        }
    }
    cfg
}

async fn get_ddns(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    let status = state
        .ddns_status
        .lock()
        .ok()
        .map(|g| g.clone())
        .unwrap_or_default();
    ok_json(json!({
        "config": redact_ddns_config(state.config().ddns),
        "status": status,
    }))
}

async fn put_ddns(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(mut payload): Json<DdnsConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let existing = state.config().ddns;
    ddns::preserve_ddns_secrets(&mut payload, &existing).map_err(ApiError::bad_request)?;
    for service in &mut payload.services {
        let old = existing.services.iter().find(|item| item.id == service.id);
        if let (opnrs_services::ddns::DdnsProvider::Http { update_url, .. }, Some(old_service)) =
            (&mut service.provider, old)
        {
            if let opnrs_services::ddns::DdnsProvider::Http {
                update_url: old_url,
                ..
            } = &old_service.provider
            {
                if crate::redaction::is_redacted_url_input(update_url, old_url) {
                    *update_url = old_url.clone();
                }
            }
        }
    }
    let value = payload.clone();
    state.mutate_config(actor.actor_name(), "ddns.update", "ddns", None, |cfg| {
        cfg.ddns = value.clone();
        Ok(())
    })?;
    Ok(ok_json(redact_ddns_config(state.config().ddns)))
}

#[derive(Deserialize, Default)]
pub struct DdnsUpdateRequest {
    #[serde(default)]
    pub address: Option<std::net::IpAddr>,
}

async fn ddns_update(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: Option<Json<DdnsUpdateRequest>>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    if !state.config().ddns.enabled {
        return Err(ApiError::bad_request("dynamic DNS is disabled"));
    }
    let override_ip = body.and_then(|b| b.0.address);
    let results = crate::ddns_runtime::update_all(&state, override_ip).await;
    let ok = results.iter().all(|r| r["ok"] == true);
    Ok(ok_json(json!({ "ok": ok, "results": results })))
}

async fn ddns_status(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    let status = state
        .ddns_status
        .lock()
        .ok()
        .map(|g| g.clone())
        .unwrap_or_default();
    let count = status.len();
    ok_json_meta(status, json!({ "count": count }))
}

// ------------------------------------------------------------------ captive portal

fn redact_cp(mut cfg: CaptivePortalConfig) -> CaptivePortalConfig {
    redact_portal(&mut cfg);
    cfg
}

async fn get_cp(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    ok_json(redact_cp(state.config().captiveportal))
}

async fn put_cp(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(mut payload): Json<CaptivePortalConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let existing = state.config().captiveportal;
    if !payload.auth_methods.is_empty() {
        payload.auth_mode = payload.auth_methods[0];
    }
    if payload.password_hash.as_deref() == Some(REDACTED) {
        match existing.password_hash.clone() {
            Some(h) => payload.password_hash = Some(h),
            None => {
                return Err(ApiError::bad_request(
                    "cannot use [redacted] as a new portal password",
                ))
            }
        }
    }
    for v in &mut payload.vouchers {
        if v.code == REDACTED {
            match existing
                .vouchers
                .iter()
                .find(|o| o.id == v.id)
                .map(|o| o.code.clone())
            {
                Some(code) => v.code = code,
                None => {
                    return Err(ApiError::bad_request(
                        "cannot use [redacted] as a new voucher code",
                    ))
                }
            }
        }
    }
    if let Some(ldap) = payload.ldap.as_mut() {
        if ldap.bind_password.as_deref() == Some(REDACTED) {
            match existing
                .ldap
                .as_ref()
                .and_then(|old| old.bind_password.clone())
            {
                Some(secret) => ldap.bind_password = Some(secret),
                None => {
                    return Err(ApiError::bad_request(
                        "cannot use [redacted] as a new LDAP bind password",
                    ))
                }
            }
        }
    }
    if let Some(ad) = payload.active_directory.as_mut() {
        if ad.bind_password.as_deref() == Some(REDACTED) {
            match existing
                .active_directory
                .as_ref()
                .and_then(|old| old.bind_password.clone())
            {
                Some(secret) => ad.bind_password = Some(secret),
                None => {
                    return Err(ApiError::bad_request(
                        "cannot use [redacted] as a new Active Directory bind password",
                    ))
                }
            }
        }
    }
    if let Some(radius) = payload.radius.as_mut() {
        if radius.secret == REDACTED {
            match existing
                .radius
                .as_ref()
                .map(|old| old.secret.clone())
                .filter(|secret| !secret.is_empty())
            {
                Some(secret) => radius.secret = secret,
                None => {
                    return Err(ApiError::bad_request(
                        "cannot use [redacted] as a new RADIUS secret",
                    ))
                }
            }
        }
    }
    preserve_portal_secrets(&mut payload, &existing);
    let value = payload.clone();
    state.mutate_config(
        actor.actor_name(),
        "captiveportal.update",
        "captiveportal",
        None,
        |cfg| {
            cfg.captiveportal = value.clone();
            Ok(())
        },
    )?;
    Ok(ok_json(redact_cp(state.config().captiveportal)))
}

#[derive(Deserialize)]
pub struct CpBypassCreateRequest {
    pub kind: BypassKind,
    pub value: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub bandwidth_kbit: Option<u32>,
}

fn default_true() -> bool {
    true
}

async fn cp_bypass_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(payload): Json<CpBypassCreateRequest>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let entry = PortalBypassEntry {
        id: Id::new(),
        kind: payload.kind,
        value: payload.value.trim().to_string(),
        description: payload.description.trim().to_string(),
        enabled: payload.enabled,
        expires_at: payload.expires_at,
        bandwidth_kbit: payload.bandwidth_kbit,
    };
    let target = entry.value.clone();
    state.mutate_config(
        actor.actor_name(),
        "captiveportal.bypass.create",
        &target,
        None,
        |cfg| {
            cfg.captiveportal.bypass_entries.push(entry.clone());
            Ok(())
        },
    )?;
    Ok(ok_json(entry))
}

async fn cp_bypass_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let target = id.clone();
    state.mutate_config(
        actor.actor_name(),
        "captiveportal.bypass.delete",
        &target,
        None,
        |cfg| {
            let pos = cfg
                .captiveportal
                .bypass_entries
                .iter()
                .position(|entry| entry.id.as_str() == target)
                .ok_or_else(|| ApiError::not_found(format!("bypass entry `{target}` not found")))?;
            cfg.captiveportal.bypass_entries.remove(pos);
            Ok(())
        },
    )?;
    Ok(ok_json(json!({ "deleted": id })))
}

async fn cp_sessions(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    // Never return raw voucher codes here: any authenticated viewer or API
    // token with default permissions can read this endpoint. The UI only shows
    // whether a session is voucher-backed.
    let sessions: Vec<Value> = state
        .portal
        .list()
        .into_iter()
        .map(|session| {
            json!({
                "id": session.id,
                "ip": session.ip.to_string(),
                "identity": session.identity,
                "voucher_present": session.voucher.as_deref().is_some_and(|v| !v.is_empty()),
                "started_at": session.started_at,
                "last_seen": session.last_seen,
                "expires_at": session.expires_at,
                "idle_timeout_secs": session.idle_timeout_secs,
            })
        })
        .collect();
    let count = sessions.len();
    ok_json_meta(sessions, json!({ "count": count }))
}

async fn cp_session_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let removed = state
        .portal
        .remove(&id)
        .ok_or_else(|| ApiError::not_found("portal session not found"))?;
    let removed_ok = crate::ui::portal::remove_pf_table_entry(&state, removed.ip).await;
    state.audit_event(
        actor.actor_name(),
        "captiveportal.kick",
        &removed.ip.to_string(),
        if removed_ok {
            AuditOutcome::Success
        } else {
            AuditOutcome::Failure
        },
    );
    if !removed_ok {
        return Err(ApiError::apply(
            "portal session removed from memory but the pf table entry could not be deleted; retry will follow",
        ));
    }
    Ok(ok_json(
        json!({ "deleted": true, "id": id, "ip": removed.ip.to_string() }),
    ))
}

// ------------------------------------------------------------------ pflow

async fn get_pflow(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    ok_json(state.config().pflow)
}

async fn put_pflow(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(payload): Json<PflowConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let value = payload.clone();
    state.mutate_config(actor.actor_name(), "pflow.update", "pflow", None, |cfg| {
        cfg.pflow = value.clone();
        Ok(())
    })?;
    Ok(ok_json(state.config().pflow))
}

async fn pflow_status(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let cfg = state.config().pflow;
    let spec = CommandSpec::new("ifconfig").arg(&cfg.device);
    let st = state.clone();
    let out = tokio::task::spawn_blocking(move || st.executor.execute(&spec))
        .await
        .map_err(|e| ApiError::internal(format!("ifconfig task failed: {e}")))?;
    match out {
        Ok(out) => Ok(ok_json(json!({
            "device": cfg.device,
            "present": out.success(),
            "output": out.stdout.trim(),
            "stderr": out.stderr.trim(),
        }))),
        Err(_) => Ok(ok_json(json!({
            "device": cfg.device,
            "present": false,
            "output": "",
            "stderr": "interface not present",
        }))),
    }
}

// ------------------------------------------------------------------ syslog

async fn get_syslog(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    ok_json(state.config().syslog)
}

async fn put_syslog(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(payload): Json<SyslogConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let value = payload.clone();
    state.mutate_config(actor.actor_name(), "syslog.update", "syslog", None, |cfg| {
        cfg.syslog = value.clone();
        Ok(())
    })?;
    Ok(ok_json(state.config().syslog))
}

async fn get_dhcp_leases(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    let path = state.paths.root.join("var/db/dhcpd.leases");
    let text = tokio::fs::read_to_string(&path).await.unwrap_or_default();
    let leases = opnrs_services::parse_dhcpd_leases(&text);
    let count = leases.len();
    ok_json_meta(
        leases,
        json!({ "count": count, "path": path.to_string_lossy() }),
    )
}
