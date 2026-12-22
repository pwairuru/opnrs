//! OPNrs web layer.
//!
//! * [`api`] — versioned JSON REST API under `/api/v1`
//! * [`ui`] — server-rendered OPNsense-like UI using Askama templates
//! * [`auth`], [`state`], [`error`], [`security`], [`status`], [`diagnostics`]
//!
//! Every UI action is backed by the same validation, persistence, audit and
//! apply engine used by the REST API.
//!
//! Request logging records method, path, status and latency. Query strings,
//! headers, cookies and request bodies are never logged in request events.

pub mod alert_state;
pub mod api;
pub mod api_aaa;
pub mod api_backup;
pub mod api_dns_feeds;
pub mod api_extra;
pub mod api_gateway_extra;
pub mod api_monitor;
pub mod api_native;
pub mod api_packages;
pub mod api_parity;
pub mod api_services;
pub mod api_services_native;
pub mod api_spamd;
pub mod api_system_ops;
pub mod api_visibility;
pub mod api_vpn_status;
pub mod api_webfilter;
pub mod api_wireless;
pub mod auth;
pub mod backup_runtime;
pub mod ddns_runtime;
pub mod diagnostics;
pub mod dns_feed_runtime;
pub mod dns_leases_runtime;
pub mod error;
pub mod ha_runtime;
pub mod metrics_parse;
pub mod monitor_runtime;
pub mod multiwan;
pub mod multiwan_runtime;
pub mod packages;
pub mod plugin_gate;
pub mod portal;
pub mod portal_bypass;
pub mod radius_acct;
pub mod redaction;
pub mod scheduler;
pub mod security;
pub mod services_runtime;
pub mod simulated;
pub mod state;
pub mod status;
pub mod ui;
pub mod visibility;
pub mod webfilter_runtime;

use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::Router;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

pub use error::{ok_json, ApiError};
pub use state::{AppPaths, AppState};

/// Build the complete application router (API + UI + security headers and
/// request logging).
pub fn router(state: Arc<AppState>) -> Router {
    let api = api::api_router(state.clone());
    let ui = ui::ui_router(state.clone());
    let metrics = Router::new()
        .route(
            "/metrics",
            axum::routing::get(api_monitor::metrics_endpoint),
        )
        .with_state(state.clone());
    Router::new()
        .merge(api)
        .merge(ui)
        .merge(metrics)
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security::security_headers,
        ))
        .layer(middleware::from_fn_with_state(state.clone(), request_log))
}

/// True for the built-in static asset routes, which are logged at debug level
/// so normal page loads do not fill the info log with asset fetches.
fn is_static_asset_path(path: &str) -> bool {
    path.starts_with("/static/") || path == "/favicon.ico"
}

/// True for the health endpoint. Health polling is logged at debug level to
/// keep monitoring traffic out of the info log.
fn is_health_path(path: &str) -> bool {
    path == "/api/v1/health"
}

/// Log one completed HTTP request and attach the peer address when the server
/// exposes connection metadata.
///
/// Events include the method, path, response status and latency in
/// milliseconds. Only the URI path is logged, never the query string, request
/// body, authorization header, cookies or other headers. Normal dynamic routes
/// log at info level, while static asset requests and health polls log at
/// debug level. The response is returned unchanged, including all headers and
/// status code.
pub(crate) async fn request_log(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    // Paths are untrusted input: strip control characters and cap the length.
    let path = auth::sanitize_log_field(req.uri().path());
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.to_string());
    if let Some(addr) = &peer {
        req.extensions_mut().insert(auth::PeerAddr(addr.clone()));
    }
    // Requests without an Authorization header or session cookie are
    // unauthenticated. Together with error responses they are rate limited so
    // an anonymous client cannot fill the diagnostic log file.
    let unauthenticated = !req.headers().contains_key(header::AUTHORIZATION)
        && !req.headers().contains_key(header::COOKIE);
    let started = Instant::now();
    let response = auth::scope_request_peer(peer.clone(), next.run(req)).await;
    let status = response.status().as_u16();
    let latency_ms = started.elapsed().as_millis() as u64;
    let static_or_health = is_static_asset_path(&path) || is_health_path(&path);
    let capped = (unauthenticated || status >= 400) && !static_or_health;
    if capped && !state.allow_request_log() {
        return response;
    }
    if static_or_health {
        tracing::debug!(
            method = %method,
            path = %path,
            status,
            latency_ms,
            "request completed"
        );
    } else {
        tracing::info!(
            method = %method,
            path = %path,
            status,
            latency_ms,
            "request completed"
        );
    }
    response
}

async fn not_found(req: Request) -> Response {
    let path = req.uri().path();
    if path.starts_with("/api/") {
        let err = ApiError::not_found("endpoint not found");
        err.into_response()
    } else {
        let mut response = (
            StatusCode::NOT_FOUND,
            Html(
                "<!doctype html><html><head><meta charset=\"utf-8\"><title>404 | OPNrs</title><link rel=\"stylesheet\" href=\"/static/app.css\"></head><body><main class=\"login-layout\"><div class=\"login-card\"><div class=\"login-brand\"><div class=\"login-title\">OPN<span>rs</span></div></div><div class=\"alert alert-warning\">The requested page was not found.</div><a class=\"btn btn-primary\" href=\"/\">Back to dashboard</a></div></main></body></html>",
            ),
        )
            .into_response();
        response.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        );
        let _ = &mut response;
        response
    }
}
