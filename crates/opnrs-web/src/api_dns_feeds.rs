//! REST API for DNS security blocklist subscriptions and threat feeds.
//!
//! Routes are relative to `/api/v1` and are gated by the `dns` plugin through
//! the API authentication middleware. Every mutation goes through
//! `mutate_config`, which validates the configuration, saves a revision and
//! records an audit event.

use crate::auth::AuthActor;
use crate::error::{ok_json, ok_json_meta, ApiError};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use opnrs_core::Id;
use opnrs_services::dns::{DnsBlocklistSubscription, DnsFeedFormat};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

fn default_enabled() -> bool {
    true
}

fn default_refresh_interval_secs() -> u32 {
    86400
}

fn redact_subscription(mut sub: DnsBlocklistSubscription) -> DnsBlocklistSubscription {
    sub.url = crate::redaction::redact_url_for_display(&sub.url);
    sub
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/dns/subscriptions", get(list).post(create))
        .route("/dns/subscriptions/sync", post(sync_all))
        .route("/dns/subscriptions/{id}", delete(delete_subscription))
        .route("/dns/subscriptions/{id}/sync", post(sync_now))
}

#[derive(Debug, Deserialize)]
pub struct CreateDnsSubscriptionRequest {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub format: DnsFeedFormat,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default = "default_refresh_interval_secs")]
    pub refresh_interval_secs: u32,
    #[serde(default)]
    pub description: String,
}

async fn list(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    let subscriptions: Vec<_> = state
        .config()
        .dns
        .subscriptions
        .into_iter()
        .map(redact_subscription)
        .collect();
    let count = subscriptions.len();
    ok_json_meta(subscriptions, json!({ "count": count }))
}

async fn create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(req): Json<CreateDnsSubscriptionRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    actor.require_write()?;
    let entry = DnsBlocklistSubscription {
        id: Id::new(),
        name: req.name.trim().to_string(),
        url: req.url.trim().to_string(),
        format: req.format,
        enabled: req.enabled,
        refresh_interval_secs: req.refresh_interval_secs,
        domains: Vec::new(),
        last_synced_at: None,
        last_status: None,
        last_count: 0,
        description: req.description.trim().to_string(),
    };
    let target = entry.name.clone();
    let created = entry.clone();
    state.mutate_config(
        actor.actor_name(),
        "dns.subscription.create",
        &target,
        None,
        move |cfg| {
            cfg.dns.subscriptions.push(created);
            Ok(())
        },
    )?;
    Ok((StatusCode::CREATED, ok_json(redact_subscription(entry))))
}

async fn delete_subscription(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let id_for_cfg = id.clone();
    state.mutate_config(
        actor.actor_name(),
        "dns.subscription.delete",
        &id,
        None,
        move |cfg| {
            let pos = cfg
                .dns
                .subscriptions
                .iter()
                .position(|s| s.id.as_str() == id_for_cfg)
                .ok_or_else(|| ApiError::not_found("DNS subscription not found"))?;
            cfg.dns.subscriptions.remove(pos);
            Ok(())
        },
    )?;
    Ok(ok_json(json!({ "deleted": true, "id": id })))
}

fn sync_failure(err: String) -> ApiError {
    if err == "DNS subscription not found" {
        ApiError::not_found("DNS subscription not found")
    } else if err == "DNS service is disabled" || err == "DNS subscription is disabled" {
        ApiError::bad_request(err)
    } else {
        ApiError::new(StatusCode::BAD_GATEWAY, "sync_failed", err)
    }
}

async fn sync_now(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let subscription = crate::dns_feed_runtime::sync_subscription(&state, &id)
        .await
        .map_err(sync_failure)?;
    Ok(ok_json(redact_subscription(subscription)))
}

async fn sync_all(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let synced = crate::dns_feed_runtime::sync_due_subscriptions(&state).await;
    Ok(ok_json(json!({ "synced": synced })))
}
