//! Versioned JSON REST API (`/api/v1`).

use crate::auth::{
    attempt_login_with_otp_async, authenticate, check_api_csrf, clear_session_cookie, peer_ip,
    peer_label, safe_login_name, sanitize_log_field, session_cookie, AuthActor, AuthVia,
    LoginOutcome, PeerAddr,
};
use crate::diagnostics::{dns_lookup_spec, ping_spec, traceroute_spec, DiagResult};
use crate::error::{ok_json, ok_json_meta, ApiError};
use crate::state::{redact_config, AppState, REDACTED};
use crate::status::collect_status;
use axum::extract::{Path, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use opnrs_apply::build_output_with_routes;
use opnrs_auth::{generate_api_token, ApiToken, Role, User};
use opnrs_config::Config;
use opnrs_core::Id;
use opnrs_net::{
    Aggr, Bridge, Gateway, Interface, MplsInterface, Rdomain, StaticRoute, Trunk, Vlan,
};
use opnrs_pf::{Alias, FilterRule, OutboundRule, PfSettings, PortForward, Schedule};
use opnrs_services::{
    BgpConfig, DhcpConfig, DnsConfig, NtpConfig, OspfConfig, RadConfig, WireGuardConfig,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

// ------------------------------------------------------------------ helpers

/// Authentication + CSRF middleware for protected API routes.
pub async fn api_auth_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(actor) = authenticate(&state, req.headers()) else {
        return ApiError::unauthorized("authentication required").into_response();
    };
    let path = req.uri().path();
    let relative = path.strip_prefix("/api/v1").unwrap_or(path);
    if let Some(plugin) = crate::plugin_gate::plugin_for_api_path(relative) {
        let active = state.config_read(|c| c.plugins.enabled.iter().any(|p| p == plugin));
        if !active {
            return ApiError::not_found(format!("plugin `{plugin}` is disabled")).into_response();
        }
    }
    if let Some(section) = crate::plugin_gate::section_for_api_path(relative) {
        if let Err(e) = actor.require_section(section) {
            return e.into_response();
        }
    }
    let method = req.method().clone();
    if !matches!(
        method,
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    ) {
        if let Err(e) = check_api_csrf(&actor, req.headers()) {
            return e.into_response();
        }
    }
    req.extensions_mut().insert(actor);
    next.run(req).await
}

fn json_response_with_cookie<T: serde::Serialize>(
    data: T,
    cookie: &str,
    status: StatusCode,
) -> Response {
    let mut response = (status, ok_json(data)).into_response();
    if let Ok(value) = HeaderValue::from_str(cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

// ------------------------------------------------------------------ auth

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub otp: Option<String>,
}

async fn health(State(state): State<Arc<AppState>>) -> Json<Value> {
    ok_json(json!({
        "status": "ok",
        "product": "opnrs",
        "version": env!("CARGO_PKG_VERSION"),
        "dirty": state.is_dirty(),
        "simulated": state.is_simulated(),
    }))
}

async fn api_login(
    State(state): State<Arc<AppState>>,
    peer: Option<Extension<PeerAddr>>,
    Json(req): Json<LoginRequest>,
) -> Result<Response, ApiError> {
    let peer_addr = peer_ip(peer.as_ref());
    let audit_user = safe_login_name(&req.username);
    match attempt_login_with_otp_async(
        state.clone(),
        req.username.clone(),
        req.password.clone(),
        req.otp.clone(),
        peer_addr,
    )
    .await
    {
        LoginOutcome::Success { session, user } => {
            state.audit_event(
                &safe_login_name(&user.username),
                "login",
                "session",
                opnrs_core::AuditOutcome::Success,
            );
            tracing::info!(
                username = %user.username,
                peer = %peer_label(&peer),
                via = "session",
                "login succeeded"
            );
            let acct_id = format!("opnrs-{}-{}", user.id, session.session.created_at);
            {
                let acct_state = state.clone();
                let acct_user = user.username.clone();
                tokio::spawn(async move {
                    crate::radius_acct::admin_start(&acct_state, &acct_user, &acct_id).await;
                });
            }
            let cookie = session_cookie(&state, &session.token);
            let data = json!({
                "username": user.username,
                "role": user.role,
                "via": "session",
                "csrf_token": session.session.csrf_token,
                "expires_at": session.session.expires_at,
            });
            Ok(json_response_with_cookie(data, &cookie, StatusCode::OK))
        }
        LoginOutcome::Locked { retry_after_secs } => {
            state.audit_event(
                &audit_user,
                "login",
                "session",
                opnrs_core::AuditOutcome::Denied,
            );
            tracing::warn!(
                username = %safe_login_name(&req.username),
                peer = %peer_label(&peer),
                retry_after_secs,
                "login locked"
            );
            Err(ApiError::too_many_attempts(retry_after_secs))
        }
        LoginOutcome::OtpRequired => {
            state.audit_event(
                &audit_user,
                "login",
                "session",
                opnrs_core::AuditOutcome::Denied,
            );
            tracing::info!(
                username = %safe_login_name(&req.username),
                peer = %peer_label(&peer),
                "login requires TOTP code"
            );
            Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "otp_required",
                "authenticator code required",
            ))
        }
        LoginOutcome::Invalid => {
            state.audit_event(
                &audit_user,
                "login",
                "session",
                opnrs_core::AuditOutcome::Failure,
            );
            tracing::warn!(
                username = %safe_login_name(&req.username),
                peer = %peer_label(&peer),
                "login failed"
            );
            Err(ApiError::unauthorized("invalid username or password"))
        }
    }
}

async fn api_logout_cookie(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    peer: Option<Extension<PeerAddr>>,
    headers: axum::http::HeaderMap,
) -> Response {
    if let AuthVia::Session(session) = &actor.via {
        let acct_id = format!("opnrs-{}-{}", session.user_id, session.created_at);
        let now = state.clock.now_unix();
        let seconds = now.saturating_sub(session.created_at) as u32;
        let acct_state = state.clone();
        let acct_user = actor.username.clone();
        tokio::spawn(async move {
            crate::radius_acct::admin_stop(&acct_state, &acct_user, &acct_id, seconds).await;
        });
    }
    let cookies = crate::auth::parse_cookies(&headers);
    if let Some(raw) = cookies.get(crate::auth::SESSION_COOKIE) {
        state.sessions.revoke(raw);
    }
    state.audit_event(
        actor.actor_name(),
        "logout",
        "session",
        opnrs_core::AuditOutcome::Success,
    );
    tracing::info!(
        actor = actor.actor_name(),
        peer = %peer_label(&peer),
        "logout completed"
    );
    let cookie = clear_session_cookie(&state);
    let mut response = ok_json(json!({ "logged_out": true })).into_response();
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

async fn api_me(
    State(_state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
) -> Json<Value> {
    ok_json(json!({
        "username": actor.username,
        "role": actor.role,
        "via": if actor.is_token() { "token" } else { "session" },
        "user_id": actor.user_id,
        "csrf_token": actor.csrf_token(),
    }))
}

#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

async fn api_change_password(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<Json<Value>, ApiError> {
    let Some(uid) = actor.user_id.clone() else {
        tracing::warn!(
            actor = actor.actor_name(),
            action = "password.change",
            outcome = "failure",
            reason = "password change requires a user session",
            "password change rejected"
        );
        return Err(ApiError::forbidden(
            "password change requires a user session",
        ));
    };
    let throttle_key = format!("password-change:{uid}");
    if let Some(retry_after_secs) = state.limiter.is_locked(&throttle_key) {
        return Err(ApiError::too_many_attempts(retry_after_secs));
    }
    let user = state.config_read(|c| c.users.iter().find(|u| u.id == uid).cloned());
    let Some(user) = user else {
        tracing::warn!(
            actor = actor.actor_name(),
            action = "password.change",
            outcome = "failure",
            reason = "user not found",
            "password change rejected"
        );
        return Err(ApiError::not_found("user not found"));
    };
    let ok = state
        .verify_password_async(req.current_password.clone(), user.password_hash.clone())
        .await?;
    if !ok {
        state.limiter.record_failure(&throttle_key);
        state.audit_event(
            actor.actor_name(),
            "password.change",
            &user.username,
            opnrs_core::AuditOutcome::Failure,
        );
        tracing::warn!(
            actor = actor.actor_name(),
            action = "password.change",
            target = %user.username,
            outcome = "failure",
            reason = "current password is incorrect",
            "password change rejected"
        );
        return Err(ApiError::forbidden("current password is incorrect"));
    }
    state
        .policy
        .validate(&user.username, &req.new_password)
        .inspect_err(|e| {
            tracing::warn!(
                actor = actor.actor_name(),
                action = "password.change",
                target = %user.username,
                outcome = "failure",
                reason = "new password rejected by policy",
                code = %e.code(),
                "password change rejected"
            );
        })?;
    let hash = state.hash_password_async(req.new_password.clone()).await?;
    state.limiter.record_success(&throttle_key);
    let username = user.username.clone();
    state.mutate_config(
        actor.actor_name(),
        "password.change",
        &username,
        None,
        |cfg| {
            let u = cfg
                .users
                .iter_mut()
                .find(|u| u.id == uid)
                .ok_or_else(|| ApiError::not_found("user not found"))?;
            u.password_hash = hash.clone();
            Ok(())
        },
    )?;
    state.sessions.revoke_all_for_user(&uid);
    Ok(ok_json(json!({ "changed": true, "reauth_required": true })))
}

// ------------------------------------------------------------------ config / apply

async fn get_config(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    ok_json(state.redacted_config())
}

async fn validate_config(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
    Json(candidate): Json<Config>,
) -> Result<Json<Value>, ApiError> {
    let report = state.registry.validate_config(&candidate);
    Ok(ok_json(json!({
        "valid": report.is_valid(),
        "error_count": report.error_count(),
        "warning_count": report.warning_count(),
        "issues": report.issues(),
    })))
}

#[derive(Deserialize, Default)]
pub struct ApplyRequest {
    #[serde(default)]
    pub dry_run: bool,
}

async fn apply_config(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: Option<Json<ApplyRequest>>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let dry_run = body.map(|b| b.0.dry_run).unwrap_or(false);
    let report = state
        .apply_config_async(actor.actor_name(), dry_run, None)
        .await?;
    Ok(ok_json(report))
}

async fn get_plan(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let cfg = state.config();
    let routes = state.live_pf_routes(&cfg);
    let plan = build_output_with_routes(&state.registry, &cfg, routes.as_ref())?;
    tracing::debug!(
        artifacts = plan.artifacts.len(),
        validators = plan.validators.len(),
        reloads = plan.reloads.len(),
        "config plan built"
    );
    let artifacts: Vec<Value> = plan
        .artifacts
        .iter()
        .map(|a| {
            json!({
                "path": a.path,
                "mode": format!("{:o}", a.mode),
                "description": a.description,
                "size": a.content.len(),
                "sensitive": a.sensitive,
            })
        })
        .collect();
    Ok(ok_json(json!({
        "artifacts": artifacts,
        "validators": plan.validators.iter().map(|c| c.redacted()).collect::<Vec<_>>(),
        "reloads": plan.reloads.iter().map(|c| c.redacted()).collect::<Vec<_>>(),
        "warnings": plan.warnings,
    })))
}

async fn export_config(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
) -> Result<Response, ApiError> {
    actor.require_admin()?;
    let cfg = state.config();
    state.audit_event(
        actor.actor_name(),
        "config.export",
        "config",
        opnrs_core::AuditOutcome::Success,
    );
    let body = serde_json::to_string_pretty(&cfg).map_err(|e| {
        tracing::warn!(
            actor = actor.actor_name(),
            action = "config.export",
            target = "config",
            outcome = "failure",
            error = %e,
            "config export failed"
        );
        ApiError::internal(e.to_string())
    })?;
    tracing::info!(
        actor = actor.actor_name(),
        action = "config.export",
        target = "config",
        outcome = "success",
        "config export completed"
    );
    let mut response = (StatusCode::OK, body).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"opnrs-config.json\""),
    );
    Ok(response)
}

async fn import_config(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(candidate): Json<Config>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    state.mutate_config(actor.actor_name(), "config.import", "config", None, |cfg| {
        *cfg = candidate.clone();
        Ok(())
    })?;
    Ok(ok_json(state.redacted_config()))
}

async fn list_revisions(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let revisions = state.store.list_revisions()?;
    let count = revisions.len();
    Ok(ok_json_meta(revisions, json!({ "count": count })))
}

async fn get_revision(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let rev = state.store.revision(&id)?;
    let mut cfg = state.store.load_revision(&id)?;
    redact_config(&mut cfg);
    Ok(ok_json(json!({ "revision": rev, "config": cfg })))
}

async fn rollback_revision(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let target = sanitize_log_field(&id);
    let restored = state.store.load_revision(&id).map_err(|e| {
        let code = e.code();
        tracing::warn!(
            actor = %sanitize_log_field(actor.actor_name()),
            action = "config.rollback",
            target = %target,
            outcome = "failure",
            error_code = %code,
            "configuration rollback failed"
        );
        ApiError::from(e)
    })?;
    state.mutate_config(actor.actor_name(), "config.rollback", &id, None, |cfg| {
        *cfg = restored.clone();
        Ok(())
    })?;
    Ok(ok_json(state.redacted_config()))
}

#[derive(Deserialize)]
pub struct AuditQuery {
    #[serde(default = "default_audit_limit")]
    pub limit: usize,
}
fn default_audit_limit() -> usize {
    100
}

async fn get_audit(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    axum::extract::Query(q): axum::extract::Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let limit = q.limit.clamp(1, 1000);
    let (recent, total) = state.audit.read_recent_with_total(limit)?;
    let count = recent.len();
    Ok(ok_json_meta(
        recent,
        json!({ "count": count, "total": total }),
    ))
}

// ------------------------------------------------------------------ singleton sections

macro_rules! singleton {
    ($get:ident, $put:ident, $ty:ty, $acc:expr, $label:expr, $admin:expr) => {
        pub async fn $get(
            State(st): State<Arc<AppState>>,
            Extension(_actor): Extension<AuthActor>,
        ) -> Result<Json<Value>, ApiError> {
            let acc: for<'a> fn(&'a mut Config) -> &'a mut $ty = $acc;
            let mut cfg = st.config();
            let value: $ty = acc(&mut cfg).clone();
            Ok(ok_json(value))
        }

        pub async fn $put(
            State(st): State<Arc<AppState>>,
            Extension(actor): Extension<AuthActor>,
            Json(payload): Json<$ty>,
        ) -> Result<Json<Value>, ApiError> {
            if $admin {
                actor.require_admin()?;
            } else {
                actor.require_write()?;
            }
            let acc: for<'a> fn(&'a mut Config) -> &'a mut $ty = $acc;
            let value = payload.clone();
            st.mutate_config(
                actor.actor_name(),
                concat!($label, ".update"),
                $label,
                None,
                |cfg| {
                    *acc(cfg) = value.clone();
                    Ok(())
                },
            )?;
            let mut cfg = st.config();
            let out: $ty = acc(&mut cfg).clone();
            Ok(ok_json(out))
        }
    };
}

singleton!(
    get_system,
    put_system,
    opnrs_config::SystemConfig,
    |c: &mut Config| &mut c.system,
    "system",
    false
);
singleton!(
    get_firewall_settings,
    put_firewall_settings,
    PfSettings,
    |c: &mut Config| &mut c.firewall.settings,
    "firewall.settings",
    false
);
singleton!(
    get_dhcp,
    put_dhcp,
    DhcpConfig,
    |c: &mut Config| &mut c.dhcp,
    "dhcp",
    false
);
async fn get_dns(
    State(st): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    Ok(ok_json(redact_dns_config(st.config().dns)))
}

async fn put_dns(
    State(st): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(mut payload): Json<DnsConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let existing = st.config().dns;
    for subscription in &mut payload.subscriptions {
        if let Some(old) = existing
            .subscriptions
            .iter()
            .find(|old| old.id == subscription.id)
        {
            if crate::redaction::is_redacted_url_input(&subscription.url, &old.url) {
                subscription.url = old.url.clone();
            }
        }
    }
    let value = payload.clone();
    st.mutate_config(actor.actor_name(), "dns.update", "dns", None, |cfg| {
        cfg.dns = value.clone();
        Ok(())
    })?;
    Ok(ok_json(redact_dns_config(st.config().dns)))
}

fn redact_dns_config(mut cfg: DnsConfig) -> DnsConfig {
    for subscription in &mut cfg.subscriptions {
        subscription.url = crate::redaction::redact_url_for_display(&subscription.url);
    }
    cfg
}
singleton!(
    get_rad,
    put_rad,
    RadConfig,
    |c: &mut Config| &mut c.rad,
    "rad",
    false
);
singleton!(
    get_ntp,
    put_ntp,
    NtpConfig,
    |c: &mut Config| &mut c.ntp,
    "ntp",
    false
);
singleton!(
    get_ospf,
    put_ospf,
    OspfConfig,
    |c: &mut Config| &mut c.ospf,
    "ospf",
    false
);

/// Redact secrets from a wireguard config copy.
fn redact_wireguard(cfg: &mut WireGuardConfig) {
    for wg in &mut cfg.interfaces {
        if !wg.private_key.is_empty() {
            wg.private_key = REDACTED.into();
        }
        for peer in &mut wg.peers {
            if let Some(psk) = &mut peer.preshared_key {
                if !psk.is_empty() {
                    *psk = REDACTED.into();
                }
            }
        }
    }
}

async fn get_wireguard(
    State(st): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let mut cfg = st.config().wireguard;
    redact_wireguard(&mut cfg);
    Ok(ok_json(cfg))
}

async fn put_wireguard(
    State(st): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(mut payload): Json<WireGuardConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let existing = st.config().wireguard;
    // Preserve secrets that were sent back as the redaction placeholder.
    for wg in &mut payload.interfaces {
        if wg.private_key == REDACTED {
            if let Some(old) = existing.interfaces.iter().find(|o| o.id == wg.id) {
                wg.private_key = old.private_key.clone();
            }
        }
        for peer in &mut wg.peers {
            if peer.preshared_key.as_deref() == Some(REDACTED) {
                if let Some(old_peer) = existing
                    .interfaces
                    .iter()
                    .flat_map(|i| i.peers.iter())
                    .find(|p| p.id == peer.id)
                {
                    peer.preshared_key = old_peer.preshared_key.clone();
                }
            }
        }
    }
    let value = payload.clone();
    st.mutate_config(
        actor.actor_name(),
        "wireguard.update",
        "wireguard",
        None,
        |cfg| {
            cfg.wireguard = value.clone();
            Ok(())
        },
    )?;
    let mut out = st.config().wireguard;
    redact_wireguard(&mut out);
    Ok(ok_json(out))
}

/// Redact BGP neighbor passwords in place.
fn redact_bgp(cfg: &mut BgpConfig) {
    for n in &mut cfg.neighbors {
        if let Some(pw) = &mut n.password {
            if !pw.is_empty() {
                *pw = REDACTED.into();
            }
        }
    }
}

async fn get_bgp_redacted(
    State(st): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let mut cfg = st.config().bgp;
    redact_bgp(&mut cfg);
    Ok(ok_json(cfg))
}

async fn put_bgp_redacted(
    State(st): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(mut payload): Json<BgpConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let existing = st.config().bgp;
    for n in &mut payload.neighbors {
        if n.password.as_deref() == Some(REDACTED) {
            let old = existing
                .neighbors
                .iter()
                .find(|o| o.address == n.address)
                .and_then(|o| o.password.clone());
            match old {
                Some(password) => n.password = Some(password),
                None => {
                    return Err(ApiError::bad_request(format!(
                        "cannot use {REDACTED} placeholder for new BGP neighbor `{}`; supply a password",
                        n.address
                    )))
                }
            }
        }
    }
    let value = payload.clone();
    st.mutate_config(actor.actor_name(), "bgp.update", "bgp", None, |cfg| {
        cfg.bgp = value.clone();
        Ok(())
    })?;
    let mut out = st.config().bgp;
    redact_bgp(&mut out);
    Ok(ok_json(out))
}

// ------------------------------------------------------------------ collection CRUD

macro_rules! crud {
    ($modname:ident, $ty:ty, $acc:expr, $key:expr, $label:expr) => {
        pub mod $modname {
            use super::*;

            fn key_of(item: &$ty) -> String {
                ($key)(item)
            }

            fn acc<'a>(cfg: &'a mut Config) -> &'a mut Vec<$ty> {
                let f: for<'f> fn(&'f mut Config) -> &'f mut Vec<$ty> = $acc;
                f(cfg)
            }

            pub async fn list(
                State(st): State<Arc<AppState>>,
                Extension(_actor): Extension<AuthActor>,
            ) -> Result<Json<Value>, ApiError> {
                let mut cfg = st.config();
                let items: Vec<$ty> = acc(&mut cfg).clone();
                let count = items.len();
                Ok(ok_json_meta(items, json!({ "count": count })))
            }

            pub async fn get_one(
                State(st): State<Arc<AppState>>,
                Extension(_actor): Extension<AuthActor>,
                Path(key): Path<String>,
            ) -> Result<Json<Value>, ApiError> {
                let mut cfg = st.config();
                let item = acc(&mut cfg)
                    .iter()
                    .find(|i| key_of(i) == key)
                    .cloned()
                    .ok_or_else(|| ApiError::not_found(format!("{} `{key}` not found", $label)))?;
                Ok(ok_json(item))
            }

            pub async fn create(
                State(st): State<Arc<AppState>>,
                Extension(actor): Extension<AuthActor>,
                Json(item): Json<$ty>,
            ) -> Result<(StatusCode, Json<Value>), ApiError> {
                actor.require_write()?;
                let key = key_of(&item);
                let created = item.clone();
                st.mutate_config(
                    actor.actor_name(),
                    concat!($label, ".create"),
                    &key,
                    None,
                    |cfg| {
                        let list = acc(cfg);
                        if list.iter().any(|i| key_of(i) == key) {
                            return Err(ApiError::conflict(format!(
                                "{} `{key}` already exists",
                                $label
                            )));
                        }
                        list.push(created.clone());
                        Ok(())
                    },
                )?;
                Ok((StatusCode::CREATED, ok_json(item)))
            }

            pub async fn update(
                State(st): State<Arc<AppState>>,
                Extension(actor): Extension<AuthActor>,
                Path(key): Path<String>,
                Json(item): Json<$ty>,
            ) -> Result<Json<Value>, ApiError> {
                actor.require_write()?;
                if key_of(&item) != key {
                    return Err(ApiError::bad_request(format!(
                        "body key `{}` does not match path key `{key}`",
                        key_of(&item)
                    )));
                }
                let replacement = item.clone();
                st.mutate_config(
                    actor.actor_name(),
                    concat!($label, ".update"),
                    &key,
                    None,
                    |cfg| {
                        let list = acc(cfg);
                        let slot = list
                            .iter_mut()
                            .find(|i| key_of(i) == key)
                            .ok_or_else(|| {
                                ApiError::not_found(format!("{} `{key}` not found", $label))
                            })?;
                        *slot = replacement.clone();
                        Ok(())
                    },
                )?;
                Ok(ok_json(item))
            }

            pub async fn delete(
                State(st): State<Arc<AppState>>,
                Extension(actor): Extension<AuthActor>,
                Path(key): Path<String>,
            ) -> Result<Json<Value>, ApiError> {
                actor.require_write()?;
                let mut removed: Option<$ty> = None;
                st.mutate_config(
                    actor.actor_name(),
                    concat!($label, ".delete"),
                    &key,
                    None,
                    |cfg| {
                        let list = acc(cfg);
                        let pos = list.iter().position(|i| key_of(i) == key).ok_or_else(|| {
                            ApiError::not_found(format!("{} `{key}` not found", $label))
                        })?;
                        removed = Some(list.remove(pos));
                        Ok(())
                    },
                )?;
                Ok(ok_json(json!({ "deleted": true, "item": removed })))
            }
        }
    };
}

crud!(
    interfaces,
    Interface,
    |c: &mut Config| &mut c.network.interfaces,
    |i: &Interface| i.name.clone(),
    "interface"
);
crud!(
    vlans,
    Vlan,
    |c: &mut Config| &mut c.network.vlans,
    |v: &Vlan| v.id.to_string(),
    "vlan"
);
crud!(
    bridges,
    Bridge,
    |c: &mut Config| &mut c.network.bridges,
    |b: &Bridge| b.id.to_string(),
    "bridge"
);
crud!(
    trunks,
    Trunk,
    |c: &mut Config| &mut c.network.trunks,
    |t: &Trunk| t.id.to_string(),
    "trunk"
);
crud!(
    aggr,
    Aggr,
    |c: &mut Config| &mut c.network.aggr,
    |a: &Aggr| a.id.to_string(),
    "aggr"
);
crud!(
    rdomains,
    Rdomain,
    |c: &mut Config| &mut c.network.rdomains,
    |r: &Rdomain| r.id.to_string(),
    "rdomain"
);
crud!(
    mpls,
    MplsInterface,
    |c: &mut Config| &mut c.network.mpls_interfaces,
    |m: &MplsInterface| m.id.to_string(),
    "mpls_interface"
);
crud!(
    gateways,
    Gateway,
    |c: &mut Config| &mut c.network.gateways,
    |g: &Gateway| g.id.to_string(),
    "gateway"
);
crud!(
    static_routes,
    StaticRoute,
    |c: &mut Config| &mut c.network.static_routes,
    |r: &StaticRoute| r.id.to_string(),
    "static_route"
);
crud!(
    rules,
    FilterRule,
    |c: &mut Config| &mut c.firewall.rules,
    |r: &FilterRule| r.id.to_string(),
    "rule"
);
crud!(
    aliases,
    Alias,
    |c: &mut Config| &mut c.firewall.aliases,
    |a: &Alias| a.id.to_string(),
    "alias"
);
crud!(
    schedules,
    Schedule,
    |c: &mut Config| &mut c.firewall.schedules,
    |s: &Schedule| s.id.to_string(),
    "schedule"
);
crud!(
    port_forwards,
    PortForward,
    |c: &mut Config| &mut c.nat.port_forwards,
    |p: &PortForward| p.id.to_string(),
    "port_forward"
);
crud!(
    outbound,
    OutboundRule,
    |c: &mut Config| &mut c.nat.outbound,
    |o: &OutboundRule| o.id.to_string(),
    "outbound_nat"
);

/// Toggle `enabled` on a firewall rule or alias.
async fn toggle_rule(
    State(st): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let mut result: Option<FilterRule> = None;
    st.mutate_config(actor.actor_name(), "rule.toggle", &id, None, |cfg| {
        let rule = cfg
            .firewall
            .rules
            .iter_mut()
            .find(|r| r.id.as_str() == id)
            .ok_or_else(|| ApiError::not_found(format!("rule `{id}` not found")))?;
        rule.enabled = !rule.enabled;
        result = Some(rule.clone());
        Ok(())
    })?;
    Ok(ok_json(result))
}

#[derive(Deserialize)]
pub struct MoveRequest {
    pub direction: String,
}

/// Move a firewall rule one position up or down.
async fn move_rule(
    State(st): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    Json(req): Json<MoveRequest>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let mut rules_out: Vec<FilterRule> = Vec::new();
    st.mutate_config(actor.actor_name(), "rule.move", &id, None, |cfg| {
        let rules = &mut cfg.firewall.rules;
        let pos = rules
            .iter()
            .position(|r| r.id.as_str() == id)
            .ok_or_else(|| ApiError::not_found(format!("rule `{id}` not found")))?;
        match req.direction.as_str() {
            "up" if pos > 0 => rules.swap(pos, pos - 1),
            "down" if pos + 1 < rules.len() => rules.swap(pos, pos + 1),
            "up" | "down" => {}
            _ => return Err(ApiError::bad_request("direction must be `up` or `down`")),
        }
        rules_out = rules.clone();
        Ok(())
    })?;
    Ok(ok_json(rules_out))
}

pub async fn get_web(
    State(st): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    Ok(ok_json(st.config().web))
}

pub async fn put_web(
    State(st): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(payload): Json<opnrs_config::WebConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    st.mutate_config(actor.actor_name(), "web.update", "web", None, |cfg| {
        cfg.web = payload.clone();
        Ok(())
    })?;
    let cfg = st.config();
    st.refresh_runtime_web_settings(&cfg);
    Ok(ok_json(cfg.web))
}

// ------------------------------------------------------------------ users

#[derive(serde::Serialize)]
struct UserView {
    id: Id,
    username: String,
    role: Role,
    description: String,
    disabled: bool,
    totp_enabled: bool,
    permissions: Vec<String>,
}

impl From<&User> for UserView {
    fn from(u: &User) -> Self {
        UserView {
            id: u.id.clone(),
            username: u.username.clone(),
            role: u.role,
            description: u.description.clone(),
            disabled: u.disabled,
            totp_enabled: u.totp_enabled,
            permissions: u.permissions.clone(),
        }
    }
}

fn active_admin_count(cfg: &Config) -> usize {
    cfg.users
        .iter()
        .filter(|u| !u.disabled && u.role == Role::Admin)
        .count()
}

async fn list_users(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let users = state.config_read(|c| c.users.iter().map(UserView::from).collect::<Vec<_>>());
    let count = users.len();
    Ok(ok_json_meta(users, json!({ "count": count })))
}

#[derive(Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub password: String,
    pub role: Role,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub permissions: Vec<String>,
}

async fn create_user(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(req): Json<CreateUserRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    actor.require_admin()?;
    if req.username.chars().any(|c| c.is_control()) {
        return Err(ApiError::bad_request(
            "username must not contain control characters",
        ));
    }
    let username = req.username.trim().to_string();
    opnrs_auth::validate_username(&username)?;
    state.policy.validate(&username, &req.password)?;
    if req.description.chars().any(|c| c.is_control()) || req.description.len() > 128 {
        return Err(ApiError::bad_request(
            "description must be <= 128 characters without control characters",
        ));
    }
    for permission in &req.permissions {
        if !opnrs_auth::valid_user_section(permission) {
            return Err(ApiError::bad_request(format!(
                "unknown user section permission: {permission}"
            )));
        }
    }
    let hash = state.hash_password_async(req.password.clone()).await?;
    let user = User {
        id: Id::new(),
        username: username.clone(),
        password_hash: hash,
        role: req.role,
        description: req.description,
        disabled: false,
        totp_secret: None,
        totp_enabled: false,
        permissions: req.permissions,
    };
    let created = user.clone();
    state.mutate_config(
        actor.actor_name(),
        "user.create",
        &username,
        None,
        move |cfg| {
            if cfg
                .users
                .iter()
                .any(|u| u.username.eq_ignore_ascii_case(&created.username))
            {
                return Err(ApiError::conflict(format!(
                    "user `{}` already exists",
                    created.username
                )));
            }
            cfg.users.push(created.clone());
            Ok(())
        },
    )?;
    Ok((StatusCode::CREATED, ok_json(UserView::from(&user))))
}

async fn get_user(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let user = state.config_read(|c| c.users.iter().find(|u| u.id.as_str() == id).cloned());
    let user = user.ok_or_else(|| ApiError::not_found(format!("user `{id}` not found")))?;
    Ok(ok_json(UserView::from(&user)))
}

#[derive(Deserialize)]
pub struct UpdateUserRequest {
    pub role: Option<Role>,
    pub description: Option<String>,
    pub disabled: Option<bool>,
    pub password: Option<String>,
    pub permissions: Option<Vec<String>>,
}

async fn update_user(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    Json(req): Json<UpdateUserRequest>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let existing = state
        .config_read(|c| c.users.iter().find(|u| u.id.as_str() == id).cloned())
        .ok_or_else(|| ApiError::not_found(format!("user `{id}` not found")))?;
    if let Some(desc) = &req.description {
        if desc.chars().any(|c| c.is_control()) || desc.len() > 128 {
            return Err(ApiError::bad_request("invalid description"));
        }
    }
    let mut updated = existing.clone();
    if let Some(role) = req.role {
        updated.role = role;
    }
    if let Some(desc) = req.description {
        updated.description = desc;
    }
    if let Some(disabled) = req.disabled {
        updated.disabled = disabled;
    }
    if let Some(permissions) = &req.permissions {
        for permission in permissions {
            if !opnrs_auth::valid_user_section(permission) {
                return Err(ApiError::bad_request(format!(
                    "unknown user section permission: {permission}"
                )));
            }
        }
        updated.permissions = permissions.clone();
    }
    let password_changed = req.password.is_some();
    if let Some(pw) = &req.password {
        state.policy.validate(&updated.username, pw)?;
        updated.password_hash = state.hash_password_async(pw.clone()).await?;
    }
    let uid = updated.id.clone();
    let username = updated.username.clone();
    let role_changed = updated.role != existing.role;
    state.mutate_config(actor.actor_name(), "user.update", &username, None, |cfg| {
        let idx = cfg
            .users
            .iter()
            .position(|u| u.id == uid)
            .ok_or_else(|| ApiError::not_found(format!("user `{id}` not found")))?;
        let before = cfg.users[idx].clone();
        cfg.users[idx] = updated.clone();
        let was_active_admin = !before.disabled && before.role == Role::Admin;
        let still_active_admin = !updated.disabled && updated.role == Role::Admin;
        if was_active_admin && !still_active_admin && active_admin_count(cfg) == 0 {
            return Err(ApiError::conflict(
                "cannot remove the last active administrator",
            ));
        }
        Ok(())
    })?;
    let disabled_now = updated.disabled;
    if disabled_now || password_changed {
        state.sessions.revoke_all_for_user(&uid);
    } else if role_changed {
        state.sessions.set_role_for_user(&uid, updated.role);
    }
    Ok(ok_json(UserView::from(&updated)))
}

async fn delete_user(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let existing = state
        .config_read(|c| c.users.iter().find(|u| u.id.as_str() == id).cloned())
        .ok_or_else(|| ApiError::not_found(format!("user `{id}` not found")))?;
    let uid = existing.id.clone();
    let username = existing.username.clone();
    state.mutate_config(actor.actor_name(), "user.delete", &username, None, |cfg| {
        let pos = cfg
            .users
            .iter()
            .position(|u| u.id == uid)
            .ok_or_else(|| ApiError::not_found(format!("user `{id}` not found")))?;
        let was_active_admin = !cfg.users[pos].disabled && cfg.users[pos].role == Role::Admin;
        cfg.users.remove(pos);
        if was_active_admin && active_admin_count(cfg) == 0 {
            return Err(ApiError::conflict(
                "cannot delete the last active administrator",
            ));
        }
        Ok(())
    })?;
    state.sessions.revoke_all_for_user(&uid);
    Ok(ok_json(json!({ "deleted": true })))
}

async fn enable_user_totp(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let existing = state
        .config_read(|c| c.users.iter().find(|u| u.id.as_str() == id).cloned())
        .ok_or_else(|| ApiError::not_found(format!("user `{id}` not found")))?;
    if existing.totp_enabled {
        return Err(ApiError::conflict("TOTP is already enabled for this user"));
    }
    let secret = opnrs_auth::generate_totp_secret();
    let uri = opnrs_auth::otpauth_uri(
        "OPNrs",
        &existing.username,
        &secret,
        6,
        30,
        opnrs_auth::TotpAlgorithm::Sha1,
    );
    let uid = existing.id.clone();
    let username = existing.username.clone();
    state.mutate_config(
        actor.actor_name(),
        "user.totp_enroll",
        &username,
        None,
        |cfg| {
            let u = cfg
                .users
                .iter_mut()
                .find(|u| u.id == uid)
                .ok_or_else(|| ApiError::not_found("user not found"))?;
            u.totp_secret = Some(secret.clone());
            u.totp_enabled = false;
            Ok(())
        },
    )?;
    state.audit_event(
        actor.actor_name(),
        "user.totp_enroll",
        &username,
        opnrs_core::AuditOutcome::Success,
    );
    Ok(ok_json(json!({
        "totp_enabled": false,
        "confirmation_required": true,
        "secret": secret,
        "otpauth_uri": uri,
    })))
}

#[derive(Deserialize)]
pub struct TotpConfirmRequest {
    pub code: String,
}

async fn confirm_user_totp(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    Json(req): Json<TotpConfirmRequest>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let existing = state
        .config_read(|c| c.users.iter().find(|u| u.id.as_str() == id).cloned())
        .ok_or_else(|| ApiError::not_found(format!("user `{id}` not found")))?;
    if existing.totp_enabled {
        return Err(ApiError::conflict("TOTP is already enabled for this user"));
    }
    let secret = existing
        .totp_secret
        .as_deref()
        .ok_or_else(|| ApiError::bad_request("TOTP enrollment has not been started"))?;
    let now = state.clock.now_unix();
    let step = opnrs_auth::verify_totp_step(secret, req.code.trim(), now, 1)
        .filter(|step| state.consume_totp_step(&existing.id, *step))
        .ok_or_else(|| ApiError::bad_request("invalid TOTP code"))?;
    let _ = step;
    let uid = existing.id.clone();
    let username = existing.username.clone();
    state.mutate_config(
        actor.actor_name(),
        "user.totp_enable",
        &username,
        None,
        |cfg| {
            let u = cfg
                .users
                .iter_mut()
                .find(|u| u.id == uid)
                .ok_or_else(|| ApiError::not_found("user not found"))?;
            u.totp_enabled = true;
            Ok(())
        },
    )?;
    state.sessions.revoke_all_for_user(&uid);
    state.audit_event(
        actor.actor_name(),
        "user.totp_enable",
        &username,
        opnrs_core::AuditOutcome::Success,
    );
    Ok(ok_json(json!({ "totp_enabled": true })))
}

async fn disable_user_totp(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let existing = state
        .config_read(|c| c.users.iter().find(|u| u.id.as_str() == id).cloned())
        .ok_or_else(|| ApiError::not_found(format!("user `{id}` not found")))?;
    let uid = existing.id.clone();
    let username = existing.username.clone();
    state.mutate_config(
        actor.actor_name(),
        "user.totp_disable",
        &username,
        None,
        |cfg| {
            let u = cfg
                .users
                .iter_mut()
                .find(|u| u.id == uid)
                .ok_or_else(|| ApiError::not_found("user not found"))?;
            u.totp_secret = None;
            u.totp_enabled = false;
            Ok(())
        },
    )?;
    state.sessions.revoke_all_for_user(&uid);
    state.reset_totp_steps(&uid);
    state.audit_event(
        actor.actor_name(),
        "user.totp_disable",
        &username,
        opnrs_core::AuditOutcome::Success,
    );
    Ok(ok_json(json!({ "totp_enabled": false })))
}

// ------------------------------------------------------------------ API tokens

#[derive(serde::Serialize)]
struct TokenView {
    id: Id,
    name: String,
    role: Role,
    description: String,
    disabled: bool,
    created_at: u64,
    expires_at: Option<u64>,
}

impl From<&ApiToken> for TokenView {
    fn from(t: &ApiToken) -> Self {
        TokenView {
            id: t.id.clone(),
            name: t.name.clone(),
            role: t.role,
            description: t.description.clone(),
            disabled: t.disabled,
            created_at: t.created_at,
            expires_at: t.expires_at,
        }
    }
}

async fn list_tokens(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let tokens =
        state.config_read(|c| c.api_tokens.iter().map(TokenView::from).collect::<Vec<_>>());
    let count = tokens.len();
    Ok(ok_json_meta(tokens, json!({ "count": count })))
}

#[derive(Deserialize)]
pub struct CreateTokenRequest {
    pub name: String,
    pub role: Role,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub expires_at: Option<u64>,
}

async fn create_token(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(req): Json<CreateTokenRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    actor.require_admin()?;
    if req.description.chars().any(|c| c.is_control()) || req.description.len() > 128 {
        return Err(ApiError::bad_request("invalid description"));
    }
    let now = state.clock.now_unix();
    let (mut token, secret) = generate_api_token(&req.name, req.role, now, req.expires_at)?;
    token.description = req.description.clone();
    let view = TokenView::from(&token);
    let token_id = token.id.clone();
    state.mutate_config(
        actor.actor_name(),
        "token.create",
        &req.name,
        None,
        move |cfg| {
            if cfg.api_tokens.iter().any(|t| t.name == token.name) {
                return Err(ApiError::conflict(format!(
                    "token name `{}` already exists",
                    token.name
                )));
            }
            cfg.api_tokens.push(token.clone());
            Ok(())
        },
    )?;
    Ok((
        StatusCode::CREATED,
        ok_json(json!({ "token": view, "secret": secret, "id": token_id })),
    ))
}

async fn delete_token(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let name = state
        .config_read(|c| {
            c.api_tokens
                .iter()
                .find(|t| t.id.as_str() == id)
                .map(|t| t.name.clone())
        })
        .ok_or_else(|| ApiError::not_found(format!("token `{id}` not found")))?;
    state.mutate_config(actor.actor_name(), "token.delete", &name, None, |cfg| {
        let pos = cfg
            .api_tokens
            .iter()
            .position(|t| t.id.as_str() == id)
            .ok_or_else(|| ApiError::not_found(format!("token `{id}` not found")))?;
        cfg.api_tokens.remove(pos);
        Ok(())
    })?;
    Ok(ok_json(json!({ "deleted": true })))
}

// ------------------------------------------------------------------ plugins

async fn list_plugins(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    let cfg = state.config_read(|c| c.plugins.enabled.clone());
    let list: Vec<Value> = state
        .registry
        .descriptors()
        .into_iter()
        .map(|d| {
            let enabled = cfg.contains(&d.id);
            json!({
                "id": d.id,
                "name": d.name,
                "version": d.version,
                "description": d.description,
                "author": d.author,
                "builtin": d.builtin,
                "dependencies": d.dependencies,
                "packages": d.packages,
                "menu": d.menu,
                "manpages": d.manpages,
                "enabled": enabled,
            })
        })
        .collect();
    let count = list.len();
    Json(json!({ "data": list, "meta": { "count": count } }))
}

async fn enable_plugin(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    if state.registry.get(&id).is_none() {
        return Err(ApiError::not_found(format!("plugin `{id}` not found")));
    }
    let packages = crate::packages::enable_plugin(&state, actor.actor_name(), &id).await?;
    Ok(ok_json(
        json!({ "id": id, "enabled": true, "packages_installed": packages }),
    ))
}

async fn disable_plugin(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    if state.registry.get(&id).is_none() {
        return Err(ApiError::not_found(format!("plugin `{id}` not found")));
    }
    let packages = crate::packages::disable_plugin(&state, actor.actor_name(), &id).await?;
    Ok(ok_json(
        json!({ "id": id, "enabled": false, "packages_removed": packages }),
    ))
}

// ------------------------------------------------------------------ diagnostics / status

async fn run_diag(
    state: &Arc<AppState>,
    actor: &AuthActor,
    action: &str,
    target: &str,
    spec: opnrs_core::CommandSpec,
) -> Result<Json<Value>, ApiError> {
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
                    target,
                    command = %command,
                    status = out.status,
                    outcome = "success",
                    "diagnostic command completed"
                );
            } else {
                tracing::warn!(
                    actor = %actor.actor_name(),
                    action,
                    target,
                    command = %command,
                    status = out.status,
                    outcome = "failure",
                    "diagnostic command failed"
                );
            }
            state.audit_event(
                actor.actor_name(),
                action,
                target,
                if out.status == 0 {
                    opnrs_core::AuditOutcome::Success
                } else {
                    opnrs_core::AuditOutcome::Failure
                },
            );
            let result = DiagResult {
                command,
                status: out.status,
                stdout: out.stdout,
                stderr: out.stderr,
            };
            Ok(ok_json(result))
        }
        Err(e) => {
            tracing::warn!(
                actor = %actor.actor_name(),
                action,
                target,
                command = %command,
                outcome = "failure",
                error = %e,
                "diagnostic command failed"
            );
            state.audit_event(
                actor.actor_name(),
                action,
                target,
                opnrs_core::AuditOutcome::Failure,
            );
            Err(ApiError::apply(format!("diagnostic command failed: {e}")))
        }
    }
}

#[derive(Deserialize)]
pub struct PingRequest {
    pub target: String,
    #[serde(default = "default_ping_count")]
    pub count: u8,
}
fn default_ping_count() -> u8 {
    4
}

async fn diag_ping(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(req): Json<PingRequest>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let spec = ping_spec(&req.target, req.count)?;
    let host = req.target.trim().to_string();
    run_diag(&state, &actor, "diagnostics.ping", &host, spec).await
}

#[derive(Deserialize)]
pub struct TargetRequest {
    pub target: String,
}

async fn diag_traceroute(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(req): Json<TargetRequest>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let spec = traceroute_spec(&req.target)?;
    let host = req.target.trim().to_string();
    run_diag(&state, &actor, "diagnostics.traceroute", &host, spec).await
}

#[derive(Deserialize)]
pub struct DnsRequest {
    pub name: String,
    #[serde(default = "default_dns_type")]
    pub record_type: String,
}
fn default_dns_type() -> String {
    "A".into()
}

async fn diag_dns(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(req): Json<DnsRequest>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let spec = dns_lookup_spec(&req.name, &req.record_type)?;
    let name = req.name.trim().to_string();
    run_diag(&state, &actor, "diagnostics.dns", &name, spec).await
}

fn current_status(state: &AppState) -> crate::status::SystemStatus {
    state
        .status_snapshot()
        .unwrap_or_else(|| collect_status(state))
}

async fn get_status(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    ok_json(current_status(&state))
}

async fn get_status_interfaces(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    let status = current_status(&state);
    ok_json_meta(
        status.interfaces,
        json!({ "errors": status.command_errors }),
    )
}

async fn get_status_routes(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    let status = current_status(&state);
    ok_json_meta(status.routes, json!({ "errors": status.command_errors }))
}

async fn get_status_services(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    let status = current_status(&state);
    ok_json_meta(status.services, json!({ "errors": status.command_errors }))
}

async fn get_status_charts(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    ok_json(crate::ui::dashboard::live_charts(&state))
}

// ------------------------------------------------------------------ router

/// Build the `/api/v1` router.
pub fn api_router(state: Arc<AppState>) -> Router {
    let public = Router::new()
        .route("/health", get(health))
        .route("/auth/login", post(api_login))
        .route("/config/sync", post(crate::api_native::config_sync_receive));

    let protected = Router::new()
        .route("/auth/logout", post(api_logout_cookie))
        .route("/auth/me", get(api_me))
        .route("/auth/password", post(api_change_password))
        .route("/config", get(get_config))
        .route("/config/validate", post(validate_config))
        .route("/config/apply", post(apply_config))
        .route("/config/plan", get(get_plan))
        .route("/config/export", get(export_config))
        .route("/config/import", post(import_config))
        .route("/revisions", get(list_revisions))
        .route("/revisions/{id}", get(get_revision))
        .route("/revisions/{id}/rollback", post(rollback_revision))
        .route("/audit", get(get_audit))
        .route("/system", get(get_system).put(put_system))
        .route("/web", get(get_web).put(put_web))
        .route(
            "/firewall/settings",
            get(get_firewall_settings).put(put_firewall_settings),
        )
        .route("/dhcp", get(get_dhcp).put(put_dhcp))
        .route("/dns", get(get_dns).put(put_dns))
        .route("/rad", get(get_rad).put(put_rad))
        .route("/ntp", get(get_ntp).put(put_ntp))
        .route("/wireguard", get(get_wireguard).put(put_wireguard))
        .route("/bgp", get(get_bgp_redacted).put(put_bgp_redacted))
        .route("/ospf", get(get_ospf).put(put_ospf))
        .route(
            "/interfaces",
            get(interfaces::list).post(interfaces::create),
        )
        .route(
            "/interfaces/{key}",
            get(interfaces::get_one)
                .put(interfaces::update)
                .delete(interfaces::delete),
        )
        .route("/vlans", get(vlans::list).post(vlans::create))
        .route(
            "/vlans/{key}",
            get(vlans::get_one).put(vlans::update).delete(vlans::delete),
        )
        .route("/bridges", get(bridges::list).post(bridges::create))
        .route(
            "/bridges/{key}",
            get(bridges::get_one)
                .put(bridges::update)
                .delete(bridges::delete),
        )
        .route("/trunks", get(trunks::list).post(trunks::create))
        .route(
            "/trunks/{key}",
            get(trunks::get_one)
                .put(trunks::update)
                .delete(trunks::delete),
        )
        .route("/aggr", get(aggr::list).post(aggr::create))
        .route(
            "/aggr/{key}",
            get(aggr::get_one).put(aggr::update).delete(aggr::delete),
        )
        .route("/rdomains", get(rdomains::list).post(rdomains::create))
        .route(
            "/rdomains/{key}",
            get(rdomains::get_one)
                .put(rdomains::update)
                .delete(rdomains::delete),
        )
        .route("/mpls", get(mpls::list).post(mpls::create))
        .route(
            "/mpls/{key}",
            get(mpls::get_one).put(mpls::update).delete(mpls::delete),
        )
        .route("/gateways", get(gateways::list).post(gateways::create))
        .route(
            "/gateways/{key}",
            get(gateways::get_one)
                .put(gateways::update)
                .delete(gateways::delete),
        )
        .route(
            "/static_routes",
            get(static_routes::list).post(static_routes::create),
        )
        .route(
            "/static_routes/{key}",
            get(static_routes::get_one)
                .put(static_routes::update)
                .delete(static_routes::delete),
        )
        .route("/firewall/rules", get(rules::list).post(rules::create))
        .route(
            "/firewall/rules/{key}",
            get(rules::get_one).put(rules::update).delete(rules::delete),
        )
        .route("/firewall/rules/{key}/toggle", post(toggle_rule))
        .route("/firewall/rules/{key}/move", post(move_rule))
        .route(
            "/firewall/aliases",
            get(aliases::list).post(aliases::create),
        )
        .route(
            "/firewall/aliases/{key}",
            get(aliases::get_one)
                .put(aliases::update)
                .delete(aliases::delete),
        )
        .route(
            "/firewall/schedules",
            get(schedules::list).post(schedules::create),
        )
        .route(
            "/firewall/schedules/{key}",
            get(schedules::get_one)
                .put(schedules::update)
                .delete(schedules::delete),
        )
        .route(
            "/firewall/nat/port_forwards",
            get(port_forwards::list).post(port_forwards::create),
        )
        .route(
            "/firewall/nat/port_forwards/{key}",
            get(port_forwards::get_one)
                .put(port_forwards::update)
                .delete(port_forwards::delete),
        )
        .route(
            "/firewall/nat/outbound",
            get(outbound::list).post(outbound::create),
        )
        .route(
            "/firewall/nat/outbound/{key}",
            get(outbound::get_one)
                .put(outbound::update)
                .delete(outbound::delete),
        )
        .route("/users", get(list_users).post(create_user))
        .route(
            "/users/{id}",
            get(get_user).put(update_user).delete(delete_user),
        )
        .route("/users/{id}/totp/enable", post(enable_user_totp))
        .route("/users/{id}/totp/confirm", post(confirm_user_totp))
        .route("/users/{id}/totp/disable", post(disable_user_totp))
        .route("/tokens", get(list_tokens).post(create_token))
        .route("/tokens/{id}", axum::routing::delete(delete_token))
        .route("/plugins", get(list_plugins))
        .route("/plugins/{id}/enable", post(enable_plugin))
        .route("/plugins/{id}/disable", post(disable_plugin))
        .route("/diagnostics/ping", post(diag_ping))
        .route("/diagnostics/traceroute", post(diag_traceroute))
        .route("/diagnostics/dns", post(diag_dns))
        .merge(crate::api_services::routes())
        .merge(crate::api_extra::routes())
        .merge(crate::api_visibility::routes())
        .merge(crate::api_backup::routes())
        .merge(crate::api_system_ops::routes())
        .merge(crate::api_monitor::routes())
        .merge(crate::api_aaa::routes())
        .merge(crate::api_native::routes())
        .merge(crate::api_services_native::routes())
        .merge(crate::api_gateway_extra::routes())
        .merge(crate::api_spamd::routes())
        .merge(crate::api_packages::routes())
        .merge(crate::api_dns_feeds::routes())
        .merge(crate::api_parity::routes())
        .merge(crate::api_wireless::routes())
        .merge(crate::api_vpn_status::routes())
        .merge(crate::api_webfilter::routes())
        .route("/status", get(get_status))
        .route("/status/interfaces", get(get_status_interfaces))
        .route("/status/routes", get(get_status_routes))
        .route("/status/services", get(get_status_services))
        .route("/status/charts", get(get_status_charts))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            api_auth_middleware,
        ));

    Router::new()
        .nest("/api/v1", public.merge(protected).fallback(api_not_found))
        .with_state(state)
}

async fn api_not_found() -> ApiError {
    ApiError::not_found("endpoint not found")
}
