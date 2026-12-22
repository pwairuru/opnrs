//! REST API singleton endpoints for the additional gateway daemons:
//! RADIUS server (`radiusd`), TFTP server (`tftpd`), FTP server (`ftpd`),
//! Reverse ARP daemon (`rarpd`), RPKI-to-Router cache (`rtrd`) and BGP
//! looking glass (`bgplgd`).

use crate::auth::AuthActor;
use crate::error::{ok_json, ApiError};
use crate::state::AppState;
use axum::extract::State;
use axum::routing::get;
use axum::{Extension, Json, Router};
use opnrs_services::bgplgd::BgplgdConfig;
use opnrs_services::ftpd::FtpdConfig;
use opnrs_services::radiusd::{preserve_radiusd_secrets, redact_radiusd, RadiusdConfig};
use opnrs_services::rarpd::RarpdConfig;
use opnrs_services::rtrd::RtrdConfig;
use opnrs_services::tftpd::TftpdConfig;
use serde_json::Value;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/radiusd", get(get_radiusd).put(put_radiusd))
        .route("/tftpd", get(get_tftpd).put(put_tftpd))
        .route("/ftpd", get(get_ftpd).put(put_ftpd))
        .route("/rarpd", get(get_rarpd).put(put_rarpd))
        .route("/rtrd", get(get_rtrd).put(put_rtrd))
        .route("/bgplgd", get(get_bgplgd).put(put_bgplgd))
}

pub async fn get_radiusd(
    State(st): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let mut cfg = st.config().radiusd;
    redact_radiusd(&mut cfg);
    Ok(ok_json(cfg))
}

/// RADIUS configuration can point module paths at root-executed binaries and
/// contains client/module shared secrets, so only administrators may change it.
pub async fn put_radiusd(
    State(st): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(mut payload): Json<RadiusdConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let existing = st.config().radiusd;
    preserve_radiusd_secrets(&mut payload, &existing).map_err(ApiError::bad_request)?;
    let value = payload;
    st.mutate_config(
        actor.actor_name(),
        "radiusd.update",
        "radiusd",
        None,
        |cfg| {
            cfg.radiusd = value.clone();
            Ok(())
        },
    )?;
    let mut out = st.config().radiusd;
    redact_radiusd(&mut out);
    Ok(ok_json(out))
}

pub async fn get_tftpd(
    State(st): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let cfg = st.config();
    Ok(ok_json(cfg.tftpd.clone()))
}

pub async fn put_tftpd(
    State(st): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(payload): Json<TftpdConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    st.mutate_config(actor.actor_name(), "tftpd.update", "tftpd", None, |cfg| {
        cfg.tftpd = payload.clone();
        Ok(())
    })?;
    let cfg = st.config();
    Ok(ok_json(cfg.tftpd.clone()))
}

pub async fn get_ftpd(
    State(st): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let cfg = st.config();
    Ok(ok_json(cfg.ftpd.clone()))
}

pub async fn put_ftpd(
    State(st): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(payload): Json<FtpdConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    st.mutate_config(actor.actor_name(), "ftpd.update", "ftpd", None, |cfg| {
        cfg.ftpd = payload.clone();
        Ok(())
    })?;
    let cfg = st.config();
    Ok(ok_json(cfg.ftpd.clone()))
}

pub async fn get_rarpd(
    State(st): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let cfg = st.config();
    Ok(ok_json(cfg.rarpd.clone()))
}

pub async fn put_rarpd(
    State(st): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(payload): Json<RarpdConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    st.mutate_config(actor.actor_name(), "rarpd.update", "rarpd", None, |cfg| {
        cfg.rarpd = payload.clone();
        Ok(())
    })?;
    let cfg = st.config();
    Ok(ok_json(cfg.rarpd.clone()))
}

pub async fn get_rtrd(
    State(st): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let cfg = st.config();
    Ok(ok_json(cfg.rtrd.clone()))
}

pub async fn put_rtrd(
    State(st): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(payload): Json<RtrdConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    st.mutate_config(actor.actor_name(), "rtrd.update", "rtrd", None, |cfg| {
        cfg.rtrd = payload.clone();
        Ok(())
    })?;
    let cfg = st.config();
    Ok(ok_json(cfg.rtrd.clone()))
}

pub async fn get_bgplgd(
    State(st): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let cfg = st.config();
    Ok(ok_json(cfg.bgplgd.clone()))
}

pub async fn put_bgplgd(
    State(st): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(payload): Json<BgplgdConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    st.mutate_config(actor.actor_name(), "bgplgd.update", "bgplgd", None, |cfg| {
        cfg.bgplgd = payload.clone();
        Ok(())
    })?;
    let cfg = st.config();
    Ok(ok_json(cfg.bgplgd.clone()))
}
