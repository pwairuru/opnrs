//! Persistent monitoring, alert history and Prometheus endpoint.

use crate::auth::AuthActor;
use crate::error::{ok_json, ok_json_meta, ApiError};
use crate::state::{AppState, REDACTED};
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use opnrs_core::crypto::constant_time_eq;
use opnrs_core::AuditOutcome;
use opnrs_services::monitor::MonitorConfig;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/monitoring", get(get_config).put(put_config))
        .route("/monitoring/series", get(get_series))
        .route("/monitoring/alerts", get(get_alerts))
        .route("/monitoring/test-notify", post(test_notify))
}

fn redact(cfg: &mut MonitorConfig) {
    if let Some(t) = &mut cfg.prometheus_token {
        if !t.is_empty() {
            *t = REDACTED.into();
        }
    }
    if let Some(smtp) = &mut cfg.smtp {
        if let Some(p) = &mut smtp.password {
            if !p.is_empty() {
                *p = REDACTED.into();
            }
        }
    }
    for webhook in &mut cfg.webhooks {
        webhook.url = crate::redaction::redact_url_for_display(&webhook.url);
    }
}

fn is_placeholder(v: &str) -> bool {
    v == REDACTED
}

async fn get_config(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    let mut cfg = state.config().monitoring;
    redact(&mut cfg);
    ok_json(json!({
        "config": cfg,
        "active_alerts": state.alerts.active_count(),
        "recent_events": state.alerts.events(50),
    }))
}

async fn put_config(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(mut payload): Json<MonitorConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let existing = state.config().monitoring;
    if payload
        .prometheus_token
        .as_deref()
        .is_some_and(is_placeholder)
    {
        match existing.prometheus_token.clone() {
            Some(t) => payload.prometheus_token = Some(t),
            None => {
                return Err(ApiError::bad_request(
                    "cannot use [redacted] as a new Prometheus token",
                ))
            }
        }
    }
    if let Some(smtp) = &mut payload.smtp {
        if smtp.password.as_deref().is_some_and(is_placeholder) {
            match existing.smtp.as_ref().and_then(|s| s.password.clone()) {
                Some(p) => smtp.password = Some(p),
                None => {
                    return Err(ApiError::bad_request(
                        "cannot use [redacted] as a new SMTP password",
                    ))
                }
            }
        }
    }
    for webhook in &mut payload.webhooks {
        if let Some(old) = existing.webhooks.iter().find(|item| item.id == webhook.id) {
            if crate::redaction::is_redacted_url_input(&webhook.url, &old.url) {
                webhook.url = old.url.clone();
            }
        } else if webhook.url == REDACTED {
            return Err(ApiError::bad_request(
                "cannot use [redacted] as a new webhook URL",
            ));
        }
    }
    let value = payload.clone();
    state.mutate_config(
        actor.actor_name(),
        "monitoring.update",
        "monitoring",
        None,
        |cfg| {
            cfg.monitoring = value.clone();
            Ok(())
        },
    )?;
    let mut out = state.config().monitoring;
    redact(&mut out);
    Ok(ok_json(out))
}

#[derive(Deserialize)]
pub struct SeriesQuery {
    pub name: String,
    pub from: Option<u64>,
    pub to: Option<u64>,
    pub max_points: Option<usize>,
    pub interface: Option<String>,
    pub mount: Option<String>,
    pub service: Option<String>,
}

async fn get_series(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
    Query(q): Query<SeriesQuery>,
) -> Result<Json<Value>, ApiError> {
    let now = opnrs_auth::Clock::now_unix(state.clock.as_ref());
    let to = q.to.unwrap_or(now);
    let from = q.from.unwrap_or_else(|| to.saturating_sub(3600));
    if from > to {
        return Err(ApiError::bad_request("from must not be after to"));
    }
    let mut labels = BTreeMap::new();
    if let Some(v) = &q.interface {
        labels.insert("interface".to_string(), v.clone());
    }
    if let Some(v) = &q.mount {
        labels.insert("mount".to_string(), v.clone());
    }
    if let Some(v) = &q.service {
        labels.insert("service".to_string(), v.clone());
    }
    let filter = if labels.is_empty() {
        None
    } else {
        Some(&labels)
    };
    let points = crate::monitor_runtime::query_series(
        &state,
        &q.name,
        from,
        to,
        q.max_points.unwrap_or(300),
        filter,
    )
    .map_err(ApiError::bad_request)?;
    let count = points.len();
    Ok(ok_json_meta(
        points,
        json!({ "count": count, "name": q.name, "from": from, "to": to }),
    ))
}

#[derive(Deserialize)]
struct AlertQuery {
    limit: Option<usize>,
}

async fn get_alerts(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
    Query(q): Query<AlertQuery>,
) -> Json<Value> {
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let events = state.alerts.events(limit);
    let count = events.len();
    ok_json_meta(
        events,
        json!({ "count": count, "active": state.alerts.active_count() }),
    )
}

#[derive(Deserialize)]
pub struct TestNotifyRequest {
    #[serde(default)]
    pub webhook_id: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
}

async fn test_notify(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(req): Json<TestNotifyRequest>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let cfg = state.config().monitoring;
    let payload = json!({
        "event": "test",
        "message": "OPNrs monitoring test notification",
        "hostname": state.config_read(|c| c.system.hostname.clone()),
    });
    let mut sent_webhook = false;
    if let Some(id) = &req.webhook_id {
        let target = cfg
            .webhooks
            .iter()
            .find(|w| w.enabled && (&w.id.to_string() == id || &w.name == id))
            .ok_or_else(|| ApiError::not_found("webhook not found"))?;
        let url = target.url.clone();
        let p = payload.clone();
        let res = tokio::task::spawn_blocking(move || opnrs_runtime::send_webhook(&url, &p, 10))
            .await
            .map_err(|e| ApiError::apply(format!("webhook task failed: {e}")))?;
        match res {
            Ok(r) if (200..300).contains(&r.status) => sent_webhook = true,
            Ok(r) => {
                return Err(ApiError::apply(format!(
                    "webhook returned HTTP {}",
                    r.status
                )))
            }
            Err(e) => return Err(ApiError::apply(format!("webhook failed: {e}"))),
        }
    }
    let mut sent_email = false;
    if let Some(email) = &req.email {
        let smtp = cfg
            .smtp
            .clone()
            .ok_or_else(|| ApiError::bad_request("SMTP is not configured"))?;
        let smtp_cfg = opnrs_runtime::SmtpConfig {
            host: smtp.host,
            port: smtp.port,
            username: smtp.username,
            password: smtp.password,
            from: smtp.from,
            to: vec![email.clone()],
        };
        let res = tokio::task::spawn_blocking(move || {
            opnrs_runtime::send_email(
                &smtp_cfg,
                "OPNrs test alert",
                "OPNrs monitoring test notification",
                10,
            )
        })
        .await
        .map_err(|e| ApiError::apply(format!("email task failed: {e}")))?;
        res.map_err(|e| ApiError::apply(format!("email failed: {e}")))?;
        sent_email = true;
    }
    if !sent_webhook && !sent_email {
        return Err(ApiError::bad_request(
            "provide webhook_id or email to send a test notification",
        ));
    }
    state.audit_event(
        actor.actor_name(),
        "monitoring.test_notify",
        "monitoring",
        AuditOutcome::Success,
    );
    Ok(ok_json(
        json!({ "webhook_sent": sent_webhook, "email_sent": sent_email }),
    ))
}

/// Prometheus scrape endpoint (`/metrics`).
pub async fn metrics_endpoint(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let cfg = state.config_read(|c| c.monitoring.clone());
    let plugin_enabled = state.config_read(|c| c.plugins.enabled.iter().any(|p| p == "monitoring"));
    if !plugin_enabled || !cfg.enabled || !cfg.prometheus_enabled {
        return (
            StatusCode::NOT_FOUND,
            "monitoring Prometheus endpoint is disabled",
        )
            .into_response();
    }
    if !cfg.prometheus_public {
        let token = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("");
        let configured = cfg.prometheus_token.as_deref().unwrap_or("");
        let bearer_ok =
            !configured.is_empty() && constant_time_eq(token.as_bytes(), configured.as_bytes());
        let session_ok = crate::auth::authenticate(&state, &headers).is_some();
        if !bearer_ok && !session_ok {
            return ApiError::unauthorized("Prometheus bearer token required").into_response();
        }
    }
    let now = opnrs_auth::Clock::now_unix(state.clock.as_ref());
    match crate::monitor_runtime::prometheus_text(&state, now) {
        Ok(text) => {
            let mut response = (StatusCode::OK, text).into_response();
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
            );
            response
        }
        Err(e) => ApiError::internal(format!("metrics rendering failed: {e}")).into_response(),
    }
}
