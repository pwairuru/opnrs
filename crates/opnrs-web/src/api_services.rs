//! Runtime service management REST API (`/api/v1/services`).

use crate::auth::AuthActor;
use crate::error::{ok_json, ok_json_meta, ApiError};
use crate::services_runtime::{execute_service_action, gather_services_with_enabled};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde_json::{json, Value};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/services", get(list_services))
        .route("/services/{name}/{action}", post(service_action))
}

async fn list_services(State(state): State<Arc<AppState>>) -> Json<Value> {
    let cached_enabled = state.status_snapshot().map(|status| status.services);
    let st = state.clone();
    let snapshot =
        tokio::task::spawn_blocking(move || gather_services_with_enabled(&st, cached_enabled))
            .await
            .unwrap_or_default();
    let count = snapshot.services.len();
    ok_json_meta(
        snapshot.services,
        json!({
            "count": count,
            "enabled": snapshot.enabled,
            "errors": snapshot.errors,
        }),
    )
}

async fn service_action(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path((name, action)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let st = state.clone();
    let actor_for_task = actor.clone();
    let name_for_task = name.clone();
    let action_for_task = action.clone();
    let result = tokio::task::spawn_blocking(move || {
        execute_service_action(&st, &actor_for_task, &name_for_task, &action_for_task)
    })
    .await
    .map_err(|e| ApiError::internal(format!("service action task failed: {e}")))??;
    Ok(ok_json(result))
}
