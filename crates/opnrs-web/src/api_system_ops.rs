//! Administrative system power operations and encrypted/scheduled backup helpers.

use crate::auth::AuthActor;
use crate::error::{ok_json, ApiError};
use crate::state::AppState;
use axum::extract::State;
use axum::routing::post;
use axum::{Extension, Json, Router};
use opnrs_core::exec::CommandSpec;
use opnrs_core::AuditOutcome;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/system/reboot", post(system_reboot))
        .route("/system/shutdown", post(system_shutdown))
}

#[derive(Deserialize)]
pub struct ConfirmRequest {
    #[serde(default)]
    pub confirm: String,
}

async fn execute_power(
    state: Arc<AppState>,
    actor: AuthActor,
    action: &'static str,
    confirmation: &str,
    spec: CommandSpec,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    if !confirmation.eq_ignore_ascii_case("CONFIRM") {
        return Err(ApiError::bad_request(
            "confirmation must be the literal string CONFIRM",
        ));
    }
    let target = format!("system:{action}");
    let output = tokio::task::spawn_blocking({
        let st = state.clone();
        move || st.executor.execute(&spec)
    })
    .await
    .map_err(|e| ApiError::internal(format!("power command task failed: {e}")))?;
    match output {
        Ok(out) if out.success() => {
            state.audit_event(actor.actor_name(), action, "system", AuditOutcome::Success);
            tracing::warn!(
                actor = actor.actor_name(),
                action = action,
                target = %target,
                "system power action requested"
            );
            Ok(ok_json(json!({ "action": action, "requested": true })))
        }
        Ok(out) => {
            state.audit_event(actor.actor_name(), action, "system", AuditOutcome::Failure);
            Err(ApiError::apply(format!(
                "{} command failed: {}",
                action,
                out.stderr.trim()
            )))
        }
        Err(e) => {
            state.audit_event(actor.actor_name(), action, "system", AuditOutcome::Failure);
            Err(ApiError::apply(format!("{} command failed: {e}", action)))
        }
    }
}

async fn system_reboot(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(req): Json<ConfirmRequest>,
) -> Result<Json<Value>, ApiError> {
    let spec = CommandSpec::new("shutdown").args(["-r", "now"]);
    execute_power(state, actor, "system.reboot", &req.confirm, spec).await
}

async fn system_shutdown(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(req): Json<ConfirmRequest>,
) -> Result<Json<Value>, ApiError> {
    let spec = CommandSpec::new("shutdown").args(["-p", "now"]);
    execute_power(state, actor, "system.shutdown", &req.confirm, spec).await
}
