//! REST API for package-backed services: Squid, Suricata, OpenVPN and GeoIP.

use crate::auth::AuthActor;
use crate::error::{ok_json, ApiError};
use crate::state::AppState;
use axum::extract::State;
use axum::routing::get;
use axum::{Extension, Json, Router};
use opnrs_pf::AliasKind;
use opnrs_services::geoip::GeoIpConfig;
use opnrs_services::openvpn::{self, OpenVpnConfig};
use opnrs_services::squid::SquidConfig;
use opnrs_services::suricata::SuricataConfig;
use serde_json::{json, Value};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/squid", get(get_squid).put(put_squid))
        .route("/suricata", get(get_suricata).put(put_suricata))
        .route("/openvpn", get(get_openvpn).put(put_openvpn))
        .route("/geoip", get(get_geoip).put(put_geoip))
        .route("/geoip/status", get(geoip_status))
}

// ------------------------------------------------------------------ Squid

async fn get_squid(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    let mut cfg = state.config().squid;
    opnrs_services::squid::redact_squid(&mut cfg);
    ok_json(cfg)
}

async fn put_squid(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(mut payload): Json<SquidConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let existing = state.config().squid;
    opnrs_services::squid::preserve_squid_secrets(&mut payload, &existing);
    let value = payload.clone();
    state.mutate_config(actor.actor_name(), "squid.update", "squid", None, |cfg| {
        cfg.squid = value.clone();
        Ok(())
    })?;
    let mut out = state.config().squid;
    opnrs_services::squid::redact_squid(&mut out);
    Ok(ok_json(out))
}

// ------------------------------------------------------------------ Suricata

async fn get_suricata(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    ok_json(state.config().suricata)
}

async fn put_suricata(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(payload): Json<SuricataConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    state.mutate_config(
        actor.actor_name(),
        "suricata.update",
        "suricata",
        None,
        |cfg| {
            cfg.suricata = payload.clone();
            Ok(())
        },
    )?;
    Ok(ok_json(state.config().suricata))
}

// ------------------------------------------------------------------ OpenVPN

async fn get_openvpn(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    let mut cfg = state.config().openvpn;
    openvpn::redact_openvpn(&mut cfg);
    ok_json(cfg)
}

async fn put_openvpn(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(mut payload): Json<OpenVpnConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let existing = state.config().openvpn;
    openvpn::preserve_openvpn_secrets(&mut payload, &existing).map_err(ApiError::bad_request)?;
    state.mutate_config(
        actor.actor_name(),
        "openvpn.update",
        "openvpn",
        None,
        |cfg| {
            cfg.openvpn = payload.clone();
            Ok(())
        },
    )?;
    let mut out = state.config().openvpn;
    openvpn::redact_openvpn(&mut out);
    Ok(ok_json(out))
}

// ------------------------------------------------------------------ GeoIP

fn geoip_aliases(state: &AppState) -> Vec<Value> {
    state.config_read(|cfg| {
        cfg.firewall
            .aliases
            .iter()
            .filter(|a| a.kind == AliasKind::GeoIp)
            .map(|a| {
                json!({
                    "id": a.id.to_string(),
                    "name": a.name,
                    "content": a.content,
                    "enabled": a.enabled,
                    "description": a.description,
                })
            })
            .collect()
    })
}

async fn get_geoip(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    let cfg = state.config().geoip;
    let aliases = geoip_aliases(&state);
    ok_json(json!({ "config": cfg, "aliases": aliases }))
}

async fn put_geoip(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(payload): Json<GeoIpConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    state.mutate_config(actor.actor_name(), "geoip.update", "geoip", None, |cfg| {
        cfg.geoip = payload.clone();
        Ok(())
    })?;
    let cfg = state.config().geoip;
    let aliases = geoip_aliases(&state);
    Ok(ok_json(json!({ "config": cfg, "aliases": aliases })))
}

async fn geoip_status(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    let cfg = state.config().geoip;
    let aliases = state.config_read(|c| {
        c.firewall
            .aliases
            .iter()
            .filter(|a| a.kind == AliasKind::GeoIp)
            .map(|a| {
                json!({
                    "id": a.id.to_string(),
                    "name": a.name,
                    "content": a.content,
                    "country_count": a.content.len(),
                    "enabled": a.enabled,
                    "description": a.description,
                })
            })
            .collect::<Vec<_>>()
    });
    let alias_count = aliases.len();
    ok_json(json!({
        "enabled": cfg.enabled,
        "blocks_path": cfg.blocks_path,
        "locations_path": cfg.locations_path,
        "ipv6_blocks_path": cfg.ipv6_blocks_path,
        "alias_count": alias_count,
        "aliases": aliases,
    }))
}
