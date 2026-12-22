//! Spamd configuration REST API (`/api/v1/spamd`).
//!
//! Spamd can run `exec` list commands as root and diverts SMTP traffic through
//! pf, so reads are available to any authenticated user with services access
//! while mutations require an administrator. The synchronization key is
//! write-only: GET responses redact it and a PUT carrying the `[redacted]`
//! placeholder preserves the stored key.

use crate::auth::AuthActor;
use crate::error::{ok_json, ApiError};
use crate::state::AppState;
use axum::extract::State;
use axum::routing::get;
use axum::{Extension, Json, Router};
use opnrs_services::spamd::{preserve_spamd_secrets, redact_spamd, SpamdConfig};
use serde_json::Value;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/spamd", get(get_spamd).put(put_spamd))
}

async fn get_spamd(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let mut cfg = state.config().spamd;
    redact_spamd(&mut cfg);
    Ok(ok_json(cfg))
}

async fn put_spamd(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(mut payload): Json<SpamdConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let existing = state.config().spamd;
    preserve_spamd_secrets(&mut payload, &existing).map_err(|_| {
        ApiError::bad_request(
            "cannot use [redacted] placeholder as a new spamd sync key; supply a key",
        )
    })?;
    let value = payload.clone();
    state.mutate_config(actor.actor_name(), "spamd.update", "spamd", None, |cfg| {
        cfg.spamd = value.clone();
        Ok(())
    })?;
    let mut out = state.config().spamd;
    redact_spamd(&mut out);
    Ok(ok_json(out))
}
