//! REST API for optional system packages and firmware updates.
//!
//! Package installation and removal run through [`crate::packages`] and the
//! configured command executor. Firmware checks and updates invoke the base
//! system `fw_update` tool (dry run `-n`, install `-a`).

use crate::auth::AuthActor;
use crate::error::{ok_json, ok_json_meta, ApiError};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use opnrs_core::AuditOutcome;
use serde_json::{json, Value};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/packages", get(list_packages))
        .route("/packages/{name}/install", post(install_package))
        .route("/packages/{name}/remove", post(remove_package))
        .route("/firmware", get(get_firmware))
        .route("/firmware/check", post(firmware_check))
        .route("/firmware/update", post(firmware_update))
}

fn required_by_enabled_plugins(state: &AppState, name: &str) -> Vec<String> {
    let enabled = state.config().plugins.enabled;
    state
        .registry
        .dependents_for_package(name)
        .into_iter()
        .filter(|p| enabled.contains(p))
        .collect()
}

async fn list_packages(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    let packages = crate::packages::catalog_status(&state).await;
    let count = packages.len();
    ok_json_meta(packages, json!({ "count": count }))
}

async fn install_package(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let spec = opnrs_services::packages::find(&name)
        .ok_or_else(|| ApiError::not_found(format!("package `{name}` not found")))?;
    let pkg = spec.name.clone();
    match crate::packages::install_package(&state, &pkg).await {
        Ok(_) => {
            state.audit_event(
                actor.actor_name(),
                "package.install",
                &pkg,
                AuditOutcome::Success,
            );
            tracing::info!(
                actor = actor.actor_name(),
                action = "package.install",
                package = %pkg,
                outcome = "success",
                "package installed"
            );
            Ok(ok_json(json!({ "name": pkg, "installed": true })))
        }
        Err(e) => {
            state.audit_event(
                actor.actor_name(),
                "package.install",
                &pkg,
                AuditOutcome::Failure,
            );
            tracing::warn!(
                actor = actor.actor_name(),
                action = "package.install",
                package = %pkg,
                outcome = "failure",
                error_code = %e.code,
                "package installation failed"
            );
            Err(e)
        }
    }
}

async fn remove_package(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let spec = opnrs_services::packages::find(&name)
        .ok_or_else(|| ApiError::not_found(format!("package `{name}` not found")))?;
    let pkg = spec.name.clone();
    let required_by = required_by_enabled_plugins(&state, &pkg);
    if !required_by.is_empty() {
        state.audit_event(
            actor.actor_name(),
            "package.remove",
            &pkg,
            AuditOutcome::Failure,
        );
        tracing::warn!(
            actor = actor.actor_name(),
            action = "package.remove",
            package = %pkg,
            outcome = "failure",
            reason = "required by enabled plugin",
            "package removal rejected"
        );
        return Err(ApiError::conflict(format!(
            "package `{pkg}` is required by enabled plugin(s): {}",
            required_by.join(", ")
        )));
    }
    match crate::packages::remove_package(&state, &pkg).await {
        Ok(_) => {
            state.audit_event(
                actor.actor_name(),
                "package.remove",
                &pkg,
                AuditOutcome::Success,
            );
            tracing::info!(
                actor = actor.actor_name(),
                action = "package.remove",
                package = %pkg,
                outcome = "success",
                "package removed"
            );
            Ok(ok_json(json!({ "name": pkg, "removed": true })))
        }
        Err(e) => {
            state.audit_event(
                actor.actor_name(),
                "package.remove",
                &pkg,
                AuditOutcome::Failure,
            );
            tracing::warn!(
                actor = actor.actor_name(),
                action = "package.remove",
                package = %pkg,
                outcome = "failure",
                error_code = %e.code,
                "package removal failed"
            );
            Err(e)
        }
    }
}

async fn get_firmware(
    State(_state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    ok_json(json!({
        "check_command": "fw_update -n",
        "update_command": "fw_update -a",
    }))
}

async fn run_firmware(
    state: &Arc<AppState>,
    actor: &AuthActor,
    update: bool,
) -> Result<Json<Value>, ApiError> {
    let action = if update {
        "firmware.update"
    } else {
        "firmware.check"
    };
    match crate::packages::firmware_action(state, update).await {
        Ok((status, stdout, stderr)) => {
            let outcome = if status == 0 {
                AuditOutcome::Success
            } else {
                AuditOutcome::Failure
            };
            state.audit_event(actor.actor_name(), action, "firmware", outcome);
            if status == 0 {
                tracing::info!(
                    actor = actor.actor_name(),
                    action,
                    target = "firmware",
                    outcome = "success",
                    status,
                    "firmware command completed"
                );
            } else {
                tracing::warn!(
                    actor = actor.actor_name(),
                    action,
                    target = "firmware",
                    outcome = "failure",
                    status,
                    "firmware command failed"
                );
            }
            Ok(ok_json(json!({
                "status": status,
                "stdout": stdout,
                "stderr": stderr,
            })))
        }
        Err(e) => {
            state.audit_event(
                actor.actor_name(),
                action,
                "firmware",
                AuditOutcome::Failure,
            );
            tracing::warn!(
                actor = actor.actor_name(),
                action,
                target = "firmware",
                outcome = "failure",
                error_code = %e.code,
                "firmware command could not run"
            );
            Err(e)
        }
    }
}

async fn firmware_check(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    run_firmware(&state, &actor, false).await
}

async fn firmware_update(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    run_firmware(&state, &actor, true).await
}
