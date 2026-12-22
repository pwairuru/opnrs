//! REST API for HA, multi-WAN, virtual IPs/PPPoE/tunnels, NAT settings,
//! traffic shaping and HA peer configuration sync.

use crate::auth::AuthActor;
use crate::error::{ok_json, ok_json_meta, ApiError};
use crate::state::{AppState, REDACTED};
use crate::visibility::parse_ifconfig_blocks;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use opnrs_config::Config;
use opnrs_core::exec::CommandSpec;
use opnrs_core::AuditOutcome;
use opnrs_net::{GatewayGroup, IpAlias, PppoeInterface, TunnelInterface};
use opnrs_pf::{Nptv6Rule, OneToOneNat, OutboundNatMode, TrafficShapingConfig};
use opnrs_services::ha::HaConfig;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/ha", get(get_ha).put(put_ha))
        .route("/ha/status", get(ha_status))
        .route("/ha/sync-now", post(ha_sync_now))
        .route("/multiwan/status", get(multiwan_status))
        .route("/nat/settings", get(get_nat_settings).put(put_nat_settings))
        .route("/shaper", get(get_shaper).put(put_shaper))
        .route(
            "/gateway_groups",
            get(gateway_groups::list).post(gateway_groups::create),
        )
        .route(
            "/gateway_groups/{key}",
            get(gateway_groups::get_one)
                .put(gateway_groups::update)
                .delete(gateway_groups::delete),
        )
        .route(
            "/ip_aliases",
            get(ip_aliases::list).post(ip_aliases::create),
        )
        .route(
            "/ip_aliases/{key}",
            get(ip_aliases::get_one)
                .put(ip_aliases::update)
                .delete(ip_aliases::delete),
        )
        .route("/tunnels", get(tunnels::list).post(tunnels::create))
        .route(
            "/tunnels/{key}",
            get(tunnels::get_one)
                .put(tunnels::update)
                .delete(tunnels::delete),
        )
        .route("/pppoe", get(pppoe::list).post(pppoe::create))
        .route(
            "/pppoe/{key}",
            get(pppoe::get_one).put(pppoe::update).delete(pppoe::delete),
        )
}

// ------------------------------------------------------------------ HA

fn redact_ha(mut cfg: HaConfig) -> HaConfig {
    for carp in &mut cfg.carp {
        if let Some(pass) = &mut carp.pass {
            if !pass.is_empty() {
                *pass = REDACTED.into();
            }
        }
    }
    if let Some(token) = &mut cfg.config_sync.peer_token {
        if !token.is_empty() {
            *token = REDACTED.into();
        }
    }
    cfg.config_sync.peer_url = crate::redaction::redact_url_for_display(&cfg.config_sync.peer_url);
    cfg
}

async fn get_ha(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    ok_json(redact_ha(state.config().ha))
}

async fn put_ha(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(mut payload): Json<HaConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let existing = state.config().ha;
    for carp in &mut payload.carp {
        if carp.pass.as_deref() == Some(REDACTED) {
            match existing
                .carp
                .iter()
                .find(|c| c.id == carp.id || c.device == carp.device)
                .and_then(|c| c.pass.clone())
            {
                Some(p) => carp.pass = Some(p),
                None => {
                    return Err(ApiError::bad_request(
                        "cannot use [redacted] as a new CARP passphrase",
                    ))
                }
            }
        }
    }
    if payload.config_sync.peer_token.as_deref() == Some(REDACTED) {
        match existing.config_sync.peer_token.clone() {
            Some(t) => payload.config_sync.peer_token = Some(t),
            None => {
                return Err(ApiError::bad_request(
                    "cannot use [redacted] as a new HA sync token",
                ))
            }
        }
    }
    if payload.config_sync.peer_url == REDACTED {
        match existing.config_sync.peer_url.is_empty() {
            true => {
                return Err(ApiError::bad_request(
                    "cannot use [redacted] as a new HA peer URL",
                ))
            }
            false => {
                payload.config_sync.peer_url = existing.config_sync.peer_url.clone();
            }
        }
    } else if !existing.config_sync.peer_url.is_empty()
        && crate::redaction::is_redacted_url_input(
            &payload.config_sync.peer_url,
            &existing.config_sync.peer_url,
        )
    {
        payload.config_sync.peer_url = existing.config_sync.peer_url.clone();
    }
    let value = payload.clone();
    state.mutate_config(actor.actor_name(), "ha.update", "ha", None, |cfg| {
        cfg.ha = value.clone();
        Ok(())
    })?;
    Ok(ok_json(redact_ha(state.config().ha)))
}

async fn run_ifconfig(state: &Arc<AppState>) -> Result<String, String> {
    let st = state.clone();
    let spec = CommandSpec::new("ifconfig").arg("-a");
    let out = tokio::task::spawn_blocking(move || st.executor.execute(&spec))
        .await
        .map_err(|e| format!("ifconfig task failed: {e}"))?
        .map_err(|e| format!("ifconfig failed: {e}"))?;
    if out.success() {
        Ok(out.stdout)
    } else {
        Err(format!("ifconfig failed: {}", out.stderr.trim()))
    }
}

fn parse_carp_block(name: &str, body: &str) -> Value {
    let mut state = String::new();
    let mut vhid: Option<u32> = None;
    let mut advskew: Option<u32> = None;
    let mut advbase: Option<u32> = None;
    let mut carpdev = String::new();
    let tokens: Vec<&str> = body.split_whitespace().collect();
    for (i, tok) in tokens.iter().enumerate() {
        if *tok == "vhid" {
            vhid = tokens.get(i + 1).and_then(|v| v.parse().ok());
        } else if *tok == "advskew" {
            advskew = tokens.get(i + 1).and_then(|v| v.parse().ok());
        } else if *tok == "advbase" {
            advbase = tokens.get(i + 1).and_then(|v| v.parse().ok());
        } else if *tok == "carpdev" {
            carpdev = tokens.get(i + 1).copied().unwrap_or("").to_string();
        } else if tok.ends_with("MASTER") || *tok == "MASTER" {
            state = "master".into();
        } else if tok.ends_with("BACKUP") || *tok == "BACKUP" {
            state = "backup".into();
        }
    }
    if state.is_empty() {
        if body.contains("carp: MASTER") {
            state = "master".into();
        } else if body.contains("carp: BACKUP") {
            state = "backup".into();
        } else {
            state = "unknown".into();
        }
    }
    json!({
        "interface": name,
        "state": state,
        "vhid": vhid,
        "advskew": advskew,
        "advbase": advbase,
        "carpdev": carpdev,
    })
}

fn parse_pfsync_block(name: &str, body: &str) -> Value {
    let mut syncdev = String::new();
    let mut syncpeer = String::new();
    let mut defer = false;
    let mut maxupd: Option<u32> = None;
    let tokens: Vec<&str> = body.split_whitespace().collect();
    for (i, raw_tok) in tokens.iter().enumerate() {
        let tok = raw_tok.trim_end_matches(':');
        if tok == "syncdev" {
            syncdev = tokens
                .get(i + 1)
                .copied()
                .unwrap_or("")
                .trim_end_matches(':')
                .to_string();
        } else if tok == "syncpeer" {
            syncpeer = tokens
                .get(i + 1)
                .copied()
                .unwrap_or("")
                .trim_end_matches(':')
                .to_string();
        } else if tok == "defer" {
            defer = true;
        } else if tok == "maxupd" {
            maxupd = tokens
                .get(i + 1)
                .and_then(|v| v.trim_end_matches(':').parse::<u32>().ok());
        }
    }
    json!({
        "interface": name,
        "syncdev": syncdev,
        "syncpeer": syncpeer,
        "defer": defer,
        "maxupd": maxupd,
        "raw": body.trim(),
    })
}

async fn ha_status(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let output = run_ifconfig(&state).await.map_err(ApiError::apply)?;
    let mut carp = Vec::new();
    let mut pfsync = Vec::new();
    for (name, body) in parse_ifconfig_blocks(&output) {
        if name.starts_with("carp") {
            carp.push(parse_carp_block(&name, &body));
        } else if name.starts_with("pfsync") {
            pfsync.push(parse_pfsync_block(&name, &body));
        }
    }
    let last_sync = state.ha_sync_status.lock().ok().and_then(|g| g.clone());
    Ok(ok_json(json!({
        "carp": carp,
        "pfsync": pfsync,
        "config_sync": last_sync,
    })))
}

async fn ha_sync_now(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let result = crate::ha_runtime::push_config_to_peer(&state)
        .await
        .map_err(ApiError::apply)?;
    Ok(ok_json(result))
}

/// Receive a configuration pushed by an HA peer. This endpoint is mounted on
/// the public API router and authenticates exclusively with the configured HA
/// peer token; ordinary admin sessions and API tokens are not accepted.
pub async fn config_sync_receive(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(payload): Json<crate::ha_runtime::ConfigSyncPayload>,
) -> Result<Json<Value>, ApiError> {
    const SYNC_AUTH_LIMITER_KEY: &str = "ha-sync:token";
    if let Some(retry_after_secs) = state.limiter.is_locked(SYNC_AUTH_LIMITER_KEY) {
        return Err(ApiError::too_many_attempts(retry_after_secs));
    }
    let cfg = state.config();
    if !cfg.plugins.enabled.iter().any(|p| p == "ha") {
        return Err(ApiError::not_found("HA plugin is disabled"));
    }
    let sync = &cfg.ha.config_sync;
    if !cfg.ha.enabled || !sync.enabled {
        return Err(ApiError::not_found("HA configuration sync is disabled"));
    }
    let expected = sync
        .peer_token
        .as_deref()
        .filter(|token| !token.is_empty())
        .ok_or_else(|| ApiError::unauthorized("invalid HA peer credentials"))?;
    let provided = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim)
        .unwrap_or("");
    if provided.is_empty()
        || !opnrs_core::crypto::constant_time_eq(provided.as_bytes(), expected.as_bytes())
    {
        state.limiter.record_failure(SYNC_AUTH_LIMITER_KEY);
        state.audit_event(
            "ha-peer",
            "config.sync",
            "authentication",
            AuditOutcome::Denied,
        );
        return Err(ApiError::unauthorized("invalid HA peer credentials"));
    }
    state.limiter.record_success(SYNC_AUTH_LIMITER_KEY);
    let mut candidate = payload.config.clone();
    // Preserve the receiver's own peer endpoint/token before validation. The
    // sender strips its local token from the outgoing config, and this peer
    // must supply its own token to satisfy the enabled config-sync checks.
    candidate.ha.config_sync.peer_url = cfg.ha.config_sync.peer_url.clone();
    candidate.ha.config_sync.peer_token = cfg.ha.config_sync.peer_token.clone();
    let report = state.registry.validate_config(&candidate);
    if !report.is_valid() {
        state.audit_event(
            "ha-peer",
            "config.sync",
            &crate::auth::sanitize_log_field(&payload.source_hostname),
            AuditOutcome::Failure,
        );
        return Err(ApiError::validation(&report));
    }
    let source_label = if payload.source_hostname.is_empty() {
        "peer".to_string()
    } else {
        crate::auth::sanitize_log_field(&payload.source_hostname)
    };
    let note = format!("HA config sync from {source_label}");
    let report = state
        .replace_config_and_apply(
            "ha-peer",
            "config.sync",
            &note,
            candidate,
            payload.apply,
            None,
        )
        .await?;
    let applied = report.is_some();
    tracing::info!(
        actor = "ha-peer",
        source = %crate::auth::sanitize_log_field(&payload.source_hostname),
        applied,
        "received HA configuration sync"
    );
    Ok(ok_json(json!({
        "synced": true,
        "applied": applied,
        "config": state.redacted_config(),
    })))
}

// ------------------------------------------------------------------ multi-WAN

async fn multiwan_status(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    ok_json(crate::multiwan_runtime::status_snapshot(&state))
}

// ------------------------------------------------------------------ NAT settings

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatSettings {
    pub mode: OutboundNatMode,
    pub one_to_one: Vec<OneToOneNat>,
    pub nptv6: Vec<Nptv6Rule>,
}

fn nat_settings(cfg: &Config) -> NatSettings {
    NatSettings {
        mode: cfg.nat.mode,
        one_to_one: cfg.nat.one_to_one.clone(),
        nptv6: cfg.nat.nptv6.clone(),
    }
}

async fn get_nat_settings(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    ok_json(nat_settings(&state.config()))
}

async fn put_nat_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(payload): Json<NatSettings>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let value = payload.clone();
    state.mutate_config(
        actor.actor_name(),
        "nat.settings.update",
        "nat",
        None,
        |cfg| {
            cfg.nat.mode = value.mode;
            cfg.nat.one_to_one = value.one_to_one.clone();
            cfg.nat.nptv6 = value.nptv6.clone();
            Ok(())
        },
    )?;
    Ok(ok_json(nat_settings(&state.config())))
}

// ------------------------------------------------------------------ shaper

async fn get_shaper(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Json<Value> {
    ok_json(state.config().firewall.traffic_shaping)
}

async fn put_shaper(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(payload): Json<TrafficShapingConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let value = payload.clone();
    state.mutate_config(actor.actor_name(), "shaper.update", "shaper", None, |cfg| {
        cfg.firewall.traffic_shaping = value.clone();
        Ok(())
    })?;
    Ok(ok_json(state.config().firewall.traffic_shaping))
}

// ------------------------------------------------------------------ collections

macro_rules! native_crud {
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
                    return Err(ApiError::bad_request("body key does not match path key"));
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

native_crud!(
    gateway_groups,
    GatewayGroup,
    |c: &mut Config| &mut c.network.gateway_groups,
    |g: &GatewayGroup| g.id.to_string(),
    "gateway_group"
);
native_crud!(
    ip_aliases,
    IpAlias,
    |c: &mut Config| &mut c.network.ip_aliases,
    |a: &IpAlias| a.id.to_string(),
    "ip_alias"
);
native_crud!(
    tunnels,
    TunnelInterface,
    |c: &mut Config| &mut c.network.tunnels,
    |t: &TunnelInterface| t.id.to_string(),
    "tunnel"
);

pub mod pppoe {
    use super::*;

    fn redact(item: PppoeInterface) -> PppoeInterface {
        // `PppoeInterface::redacted()` masks both auth_key and peer_key.
        item.redacted()
    }

    fn is_placeholder(value: Option<&str>) -> bool {
        matches!(
            value.map(str::trim),
            Some(v) if v == opnrs_net::REDACTED_SECRET || v == REDACTED
        )
    }

    fn reject_new_placeholders(item: &PppoeInterface) -> Result<(), ApiError> {
        if is_placeholder(item.auth_key.as_deref()) {
            return Err(ApiError::bad_request(
                "cannot use [redacted] as a new PPPoE auth key",
            ));
        }
        if is_placeholder(item.peer_key.as_deref()) {
            return Err(ApiError::bad_request(
                "cannot use [redacted] as a new PPPoE peer key",
            ));
        }
        Ok(())
    }

    fn preserve_field(
        field: &mut Option<String>,
        existing: &Option<String>,
        label: &str,
    ) -> Result<(), ApiError> {
        if is_placeholder(field.as_deref()) {
            match existing {
                Some(old) => *field = Some(old.clone()),
                None => {
                    return Err(ApiError::bad_request(format!(
                        "cannot use [redacted] as a new PPPoE {label}"
                    )))
                }
            }
        }
        Ok(())
    }

    fn same_destination(a: &PppoeInterface, b: &PppoeInterface) -> bool {
        a.device == b.device
            && a.parent == b.parent
            && a.ac == b.ac
            && a.service == b.service
            && a.auth_proto == b.auth_proto
            && a.auth_name == b.auth_name
            && a.peer_proto == b.peer_proto
            && a.peer_name == b.peer_name
            && a.rdomain == b.rdomain
    }

    fn preserve(item: &mut PppoeInterface, existing: &PppoeInterface) -> Result<(), ApiError> {
        let reusing_auth = is_placeholder(item.auth_key.as_deref());
        let reusing_peer = is_placeholder(item.peer_key.as_deref());
        if (reusing_auth || reusing_peer) && !same_destination(item, existing) {
            return Err(ApiError::bad_request(
                "cannot reuse a [redacted] PPPoE key after changing the device, parent, access concentrator, service, authentication protocol or identity; supply the key again",
            ));
        }
        preserve_field(&mut item.auth_key, &existing.auth_key, "auth key")?;
        preserve_field(&mut item.peer_key, &existing.peer_key, "peer key")?;
        Ok(())
    }

    pub async fn list(
        State(st): State<Arc<AppState>>,
        Extension(_actor): Extension<AuthActor>,
    ) -> Result<Json<Value>, ApiError> {
        let items: Vec<PppoeInterface> = st
            .redacted_config()
            .network
            .pppoe_interfaces
            .into_iter()
            .map(redact)
            .collect();
        let count = items.len();
        Ok(ok_json_meta(items, json!({ "count": count })))
    }

    pub async fn get_one(
        State(st): State<Arc<AppState>>,
        Extension(_actor): Extension<AuthActor>,
        Path(key): Path<String>,
    ) -> Result<Json<Value>, ApiError> {
        let item = st
            .config()
            .network
            .pppoe_interfaces
            .iter()
            .find(|i| i.id.as_str() == key)
            .cloned()
            .ok_or_else(|| ApiError::not_found(format!("pppoe `{key}` not found")))?;
        Ok(ok_json(redact(item)))
    }

    pub async fn create(
        State(st): State<Arc<AppState>>,
        Extension(actor): Extension<AuthActor>,
        Json(item): Json<PppoeInterface>,
    ) -> Result<(StatusCode, Json<Value>), ApiError> {
        actor.require_write()?;
        reject_new_placeholders(&item)?;
        let key = item.id.to_string();
        let created = item.clone();
        st.mutate_config(actor.actor_name(), "pppoe.create", &key, None, |cfg| {
            if cfg.network.pppoe_interfaces.iter().any(|i| i.id == item.id) {
                return Err(ApiError::conflict(format!("pppoe `{key}` already exists")));
            }
            cfg.network.pppoe_interfaces.push(created.clone());
            Ok(())
        })?;
        Ok((StatusCode::CREATED, ok_json(redact(item))))
    }

    pub async fn update(
        State(st): State<Arc<AppState>>,
        Extension(actor): Extension<AuthActor>,
        Path(key): Path<String>,
        Json(mut item): Json<PppoeInterface>,
    ) -> Result<Json<Value>, ApiError> {
        actor.require_admin()?;
        if item.id.as_str() != key {
            return Err(ApiError::bad_request("body key does not match path key"));
        }
        let existing = st
            .config()
            .network
            .pppoe_interfaces
            .iter()
            .find(|i| i.id.as_str() == key)
            .cloned()
            .ok_or_else(|| ApiError::not_found(format!("pppoe `{key}` not found")))?;
        preserve(&mut item, &existing)?;
        let replacement = item.clone();
        st.mutate_config(actor.actor_name(), "pppoe.update", &key, None, |cfg| {
            let slot = cfg
                .network
                .pppoe_interfaces
                .iter_mut()
                .find(|i| i.id.as_str() == key)
                .ok_or_else(|| ApiError::not_found(format!("pppoe `{key}` not found")))?;
            *slot = replacement.clone();
            Ok(())
        })?;
        Ok(ok_json(redact(item)))
    }

    pub async fn delete(
        State(st): State<Arc<AppState>>,
        Extension(actor): Extension<AuthActor>,
        Path(key): Path<String>,
    ) -> Result<Json<Value>, ApiError> {
        actor.require_write()?;
        let mut removed: Option<PppoeInterface> = None;
        st.mutate_config(actor.actor_name(), "pppoe.delete", &key, None, |cfg| {
            let pos = cfg
                .network
                .pppoe_interfaces
                .iter()
                .position(|i| i.id.as_str() == key)
                .ok_or_else(|| ApiError::not_found(format!("pppoe `{key}` not found")))?;
            removed = Some(redact(cfg.network.pppoe_interfaces.remove(pos)));
            Ok(())
        })?;
        Ok(ok_json(json!({ "deleted": true, "item": removed })))
    }
}
