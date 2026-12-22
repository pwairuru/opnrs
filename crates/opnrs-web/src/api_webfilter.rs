//! REST API for the web filter and optional antivirus stack.
//!
//! Routes are relative to `/api/v1` and are gated by the `webfilter` and
//! `antivirus` plugins through the API authentication middleware. Every
//! mutation goes through `mutate_config`, which validates the configuration,
//! saves a revision and records an audit event.

use crate::auth::AuthActor;
use crate::error::{ok_json, ApiError};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use opnrs_services::antivirus::AntivirusConfig;
use opnrs_services::webfilter::{
    evaluate_webfilter, FilterAction, FilterRequest, WebFilterCategories, WebFilterConfig,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/webfilter", get(get_webfilter).put(put_webfilter))
        .route("/webfilter/test", post(test_webfilter))
        .route("/webfilter/sync", post(sync_due))
        .route("/webfilter/status", get(webfilter_status))
        .route("/webfilter/sources/{name}/sync", post(sync_source))
        .route("/antivirus", get(get_antivirus).put(put_antivirus))
        .route("/antivirus/status", get(antivirus_status))
}

// ------------------------------------------------------------------ Web filter

async fn get_webfilter(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    ok_json(state.config().webfilter)
}

async fn put_webfilter(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(payload): Json<WebFilterConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let value = payload.clone();
    state.mutate_config(
        actor.actor_name(),
        "webfilter.update",
        "webfilter",
        None,
        |cfg| {
            cfg.webfilter = value.clone();
            Ok(())
        },
    )?;
    Ok(ok_json(state.config().webfilter))
}

#[derive(Debug, Default, Deserialize)]
pub struct WebFilterTestRequest {
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub ip: Option<IpAddr>,
    #[serde(default)]
    pub device: Option<String>,
    pub url: String,
}

async fn test_webfilter(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
    Json(req): Json<WebFilterTestRequest>,
) -> Json<Value> {
    let cfg = state.config().webfilter;
    let request = FilterRequest::from_url(
        req.user.as_deref(),
        &req.groups,
        req.ip,
        req.device.as_deref(),
        &req.url,
    );
    let categories = WebFilterCategories::from_config(&cfg);
    let (day, minute) = crate::scheduler::current_schedule_time();
    let active: HashSet<String> = state.config_read(|config| {
        config
            .firewall
            .schedules
            .iter()
            .filter(|schedule| schedule.is_active(day, minute))
            .map(|schedule| schedule.name.clone())
            .collect()
    });
    let decision = evaluate_webfilter(&cfg, &request, &categories, Some(&active));
    ok_json(json!({
        "action": decision.action.as_str(),
        "allowed": decision.action == FilterAction::Allow,
        "matched_policy": decision.matched_policy,
        "reason": decision.reason,
        "block_page": decision.block_page,
        "scan_antivirus": decision.scan_antivirus,
        "specificity": decision.specificity,
    }))
}

fn sync_failure(err: String) -> ApiError {
    match err.as_str() {
        "category source not found" => ApiError::not_found(err),
        "web filter is disabled" | "category source is disabled" => ApiError::bad_request(err),
        _ => ApiError::new(StatusCode::BAD_GATEWAY, "sync_failed", err),
    }
}

async fn sync_source(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let config = crate::webfilter_runtime::sync_source(&state, &name)
        .await
        .map_err(sync_failure)?;
    Ok(ok_json(config))
}

async fn sync_due(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let synced = crate::webfilter_runtime::sync_due_sources(&state).await;
    Ok(ok_json(json!({ "synced": synced })))
}

async fn webfilter_status(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    let cfg = state.config().webfilter;
    let compiled = WebFilterCategories::from_config(&cfg);
    let category_domains: Vec<Value> = compiled
        .categories
        .iter()
        .map(|(name, domains)| {
            json!({
                "name": name,
                "domain_count": domains.len(),
            })
        })
        .collect();
    let sources: Vec<Value> = cfg
        .sources
        .iter()
        .map(|source| {
            json!({
                "name": source.name,
                "enabled": source.enabled,
                "category": source.category,
                "url": source.url,
                "format": source.format,
                "update_interval_secs": source.update_interval_secs,
                "last_updated_at": source.last_updated_at,
                "last_status": source.last_status,
                "last_count": source.last_count,
                "domain_count": source.domains.len(),
            })
        })
        .collect();
    let enabled_policies = cfg.policies.iter().filter(|policy| policy.enabled).count();
    ok_json(json!({
        "enabled": cfg.enabled,
        "default_action": cfg.default_action.as_str(),
        "policy_count": cfg.policies.len(),
        "enabled_policies": enabled_policies,
        "category_count": compiled.categories.len(),
        "category_domains": category_domains,
        "source_count": cfg.sources.len(),
        "sources": sources,
        "block_page_count": cfg.block_pages.len(),
    }))
}

// ------------------------------------------------------------------ Antivirus

async fn get_antivirus(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    ok_json(state.config().antivirus)
}

async fn put_antivirus(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(payload): Json<AntivirusConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let value = payload.clone();
    state.mutate_config(
        actor.actor_name(),
        "antivirus.update",
        "antivirus",
        None,
        |cfg| {
            cfg.antivirus = value.clone();
            Ok(())
        },
    )?;
    Ok(ok_json(state.config().antivirus))
}

async fn antivirus_status(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    ok_json(crate::webfilter_runtime::antivirus_status(&state).await)
}
