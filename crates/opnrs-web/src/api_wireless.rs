//! REST API for wireless access point radios.

use crate::auth::AuthActor;
use crate::error::{ok_json, ApiError};
use crate::state::AppState;
use axum::extract::State;
use axum::routing::get;
use axum::{Extension, Json, Router};
use opnrs_net::WirelessConfig;
use serde_json::Value;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/wireless", get(get_wireless).put(put_wireless))
}

async fn get_wireless(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    ok_json(crate::ui::wireless::wireless_config_for_api(&state))
}

async fn put_wireless(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(mut payload): Json<WirelessConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let existing = state.config().wireless;
    crate::ui::wireless::preserve_wireless_psks(&mut payload, &existing);
    let value = payload.clone();
    state.mutate_config(
        actor.actor_name(),
        "wireless.update",
        "wireless",
        None,
        |cfg| {
            cfg.wireless = value.clone();
            Ok(())
        },
    )?;
    Ok(ok_json(crate::ui::wireless::wireless_config_for_api(
        &state,
    )))
}
