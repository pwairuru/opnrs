//! LDAP/RADIUS AAA configuration and test endpoint.

use crate::auth::AuthActor;
use crate::error::{ok_json, ApiError};
use crate::state::AppState;
use axum::extract::State;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use opnrs_auth::{
    authenticate_external, preserve_auth_secrets, redact_auth, AuthBackendError, AuthConfig,
};
use opnrs_core::AuditOutcome;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/auth/aaa", get(get_aaa).put(put_aaa))
        .route("/auth/aaa/test", post(test_aaa))
}

async fn get_aaa(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let mut cfg = state.config().aaa;
    redact_auth(&mut cfg);
    Ok(ok_json(cfg))
}

async fn put_aaa(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(mut payload): Json<AuthConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let existing = state.config().aaa;
    preserve_auth_secrets(&mut payload, &existing);
    let value = payload.clone();
    state.mutate_config(actor.actor_name(), "aaa.update", "aaa", None, |cfg| {
        cfg.aaa = value.clone();
        Ok(())
    })?;
    let mut out = state.config().aaa;
    redact_auth(&mut out);
    Ok(ok_json(out))
}

#[derive(Deserialize)]
pub struct AaaTestRequest {
    pub username: String,
    pub password: String,
}

async fn test_aaa(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(req): Json<AaaTestRequest>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let cfg = state.config().aaa;
    if !cfg.enabled {
        return Err(ApiError::bad_request("AAA is disabled"));
    }
    let username = req.username.trim().to_string();
    let password = req.password;
    let username_log = crate::auth::safe_login_name(&username);
    let result =
        tokio::task::spawn_blocking(move || authenticate_external(&cfg, &username, &password))
            .await
            .map_err(|e| ApiError::internal(format!("AAA test task failed: {e}")))?;
    match result {
        Ok(ext) => {
            state.audit_event(
                actor.actor_name(),
                "aaa.test",
                &username_log,
                AuditOutcome::Success,
            );
            tracing::info!(
                actor = actor.actor_name(),
                username = %username_log,
                backend = ext.backend.as_str(),
                role = %ext.role,
                "AAA test authentication succeeded"
            );
            Ok(ok_json(json!({
                "authenticated": true,
                "username": ext.username,
                "backend": ext.backend.as_str(),
                "role": ext.role,
                "groups": ext.groups,
            })))
        }
        Err(AuthBackendError::InvalidCredentials) => {
            state.audit_event(
                actor.actor_name(),
                "aaa.test",
                &username_log,
                AuditOutcome::Failure,
            );
            tracing::info!(
                actor = actor.actor_name(),
                username = %username_log,
                "AAA test authentication rejected"
            );
            Ok(ok_json(json!({
                "authenticated": false,
                "error": "invalid credentials",
            })))
        }
        Err(AuthBackendError::Disabled) => Err(ApiError::bad_request("AAA is disabled")),
        Err(AuthBackendError::Unavailable(detail)) => {
            state.audit_event(
                actor.actor_name(),
                "aaa.test",
                &username_log,
                AuditOutcome::Failure,
            );
            tracing::warn!(
                actor = actor.actor_name(),
                username = %username_log,
                error = %detail,
                "AAA test backend unavailable"
            );
            Err(ApiError::apply(format!(
                "AAA backend unavailable: {detail}"
            )))
        }
    }
}
