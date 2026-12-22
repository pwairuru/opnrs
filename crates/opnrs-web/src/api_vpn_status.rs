//! VPN runtime status endpoints for WireGuard and IPsec.

use crate::auth::AuthActor;
use crate::error::{ok_json, ApiError};
use crate::state::AppState;
use crate::visibility::parse_ifconfig_blocks;
use axum::extract::State;
use axum::routing::get;
use axum::{Extension, Json, Router};
use opnrs_core::exec::CommandSpec;
use serde_json::{json, Value};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/vpn/wireguard/status", get(wireguard_status))
        .route("/vpn/ipsec/status", get(ipsec_status))
}

async fn exec(state: &Arc<AppState>, spec: CommandSpec) -> Option<(bool, String, String)> {
    let st = state.clone();
    let out = tokio::task::spawn_blocking(move || st.executor.execute(&spec))
        .await
        .ok()?
        .ok()?;
    Some((out.success(), out.stdout, out.stderr))
}

async fn wireguard_status(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let cfg = state.config().wireguard;
    let output = exec(&state, CommandSpec::new("ifconfig").arg("-a"))
        .await
        .map(|(_, out, _)| out)
        .unwrap_or_default();
    let interfaces: Vec<Value> = parse_ifconfig_blocks(&output)
        .into_iter()
        .filter(|(name, _)| name.starts_with("wg"))
        .map(|(name, raw)| {
            let mut peers = 0usize;
            let mut listening = String::new();
            let tokens: Vec<&str> = raw.split_whitespace().collect();
            for (i, tok) in tokens.iter().enumerate() {
                if *tok == "wgpeer" {
                    peers += 1;
                } else if *tok == "wglocalport" || *tok == "listen" {
                    listening = tokens.get(i + 1).copied().unwrap_or("").to_string();
                }
            }
            json!({
                "interface": name,
                "configured": cfg.interfaces.iter().any(|i| i.name == name),
                "peers": peers,
                "listening": listening,
                "output": raw.trim(),
            })
        })
        .collect();
    let count = interfaces.len();
    Ok(ok_json(json!({ "interfaces": interfaces, "count": count })))
}

async fn ipsec_status(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let iked = exec(&state, CommandSpec::new("ikectl").args(["show", "sa"])).await;
    let ipsec = exec(&state, CommandSpec::new("ipsecctl").arg("-sa")).await;
    let iked_running = exec(&state, CommandSpec::new("rcctl").args(["check", "iked"]))
        .await
        .map(|(ok, _, _)| ok)
        .unwrap_or(false);
    let isakmpd_running = exec(&state, CommandSpec::new("rcctl").args(["check", "isakmpd"]))
        .await
        .map(|(ok, _, _)| ok)
        .unwrap_or(false);
    Ok(ok_json(json!({
        "iked_running": iked_running,
        "isakmpd_running": isakmpd_running,
        "iked_sa": iked.as_ref().map(|(_, out, _)| out.trim()).unwrap_or(""),
        "ipsec_sa": ipsec.as_ref().map(|(_, out, _)| out.trim()).unwrap_or(""),
    })))
}
