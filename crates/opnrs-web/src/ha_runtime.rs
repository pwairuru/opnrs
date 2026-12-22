//! High-availability peer configuration synchronization.

use crate::state::AppState;
use opnrs_config::Config;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

/// JSON envelope exchanged between HA peers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigSyncPayload {
    pub config: Config,
    #[serde(default)]
    pub source_hostname: String,
    #[serde(default = "default_apply")]
    pub apply: bool,
}

fn default_apply() -> bool {
    true
}

/// Push the current configuration to the configured sync peer.
pub async fn push_config_to_peer(state: &Arc<AppState>) -> Result<serde_json::Value, String> {
    let cfg = state.applied_config();
    if !cfg.plugins.enabled.iter().any(|p| p == "ha") {
        return Err("ha plugin is disabled".into());
    }
    let sync = &cfg.ha.config_sync;
    if !cfg.ha.enabled || !sync.enabled {
        return Err("HA configuration sync is not enabled".into());
    }
    if sync.peer_url.trim().is_empty() {
        return Err("HA config sync peer_url is empty".into());
    }
    if !sync
        .peer_url
        .trim()
        .to_ascii_lowercase()
        .starts_with("https://")
    {
        return Err("HA config sync requires an https:// peer_url".into());
    }
    if !sync.verify_tls {
        return Err("HA config sync requires TLS certificate verification".into());
    }
    let token = sync.peer_token.clone().unwrap_or_default();
    if token.is_empty() {
        return Err("HA config sync peer_token is not configured".into());
    }
    let endpoint = format!(
        "{}/api/v1/config/sync",
        sync.peer_url.trim().trim_end_matches('/')
    );
    // Paths and query strings may contain peer credentials and are never
    // logged, audited or returned to other sessions.
    let display_endpoint = crate::redaction::redact_url_for_display(&endpoint);
    // Never send the local peer credential inside the synced configuration;
    // it is presented only in the Authorization header.
    let mut outgoing = cfg.clone();
    outgoing.ha.config_sync.peer_token = None;
    let body = serde_json::to_vec(&ConfigSyncPayload {
        config: outgoing,
        source_hostname: cfg.system.hostname.clone(),
        apply: true,
    })
    .map_err(|_| "cannot serialize configuration for sync".to_string())?;
    let req = opnrs_runtime::HttpRequest {
        method: "POST".into(),
        url: endpoint.clone(),
        headers: vec![
            ("Content-Type".into(), "application/json".into()),
            ("Authorization".into(), format!("Bearer {token}")),
        ],
        body: Some(body),
        timeout_secs: sync.timeout_secs.clamp(1, 120) as u64,
        insecure_skip_tls_verify: false,
        // HA peers are commonly on private management networks and are
        // configured by administrators only.
        allow_private: true,
    };
    let now = opnrs_auth::Clock::now_unix(state.clock.as_ref());
    let result = tokio::task::spawn_blocking(move || opnrs_runtime::request(&req))
        .await
        .map_err(|e| format!("config sync task failed: {e}"))?;
    let status_value = match result {
        Ok(response) if (200..300).contains(&response.status) => {
            state.audit_event(
                "system",
                "ha.config_sync",
                &display_endpoint,
                opnrs_core::AuditOutcome::Success,
            );
            tracing::info!(endpoint = %display_endpoint, status = response.status, "configuration synced to HA peer");
            json!({
                "at": now,
                "ok": true,
                "status": response.status,
                "peer": display_endpoint,
                "message": "configuration synced",
            })
        }
        Ok(response) => {
            state.audit_event(
                "system",
                "ha.config_sync",
                &display_endpoint,
                opnrs_core::AuditOutcome::Failure,
            );
            tracing::warn!(endpoint = %display_endpoint, status = response.status, "HA peer rejected configuration sync");
            json!({
                "at": now,
                "ok": false,
                "status": response.status,
                "peer": display_endpoint,
                "message": format!("peer returned HTTP {}", response.status),
            })
        }
        Err(e) => {
            state.audit_event(
                "system",
                "ha.config_sync",
                &display_endpoint,
                opnrs_core::AuditOutcome::Failure,
            );
            tracing::warn!(endpoint = %display_endpoint, error = %e, "HA configuration sync request failed");
            json!({
                "at": now,
                "ok": false,
                "peer": display_endpoint,
                "message": format!("request failed: {}", e.code()),
            })
        }
    };
    if let Ok(mut guard) = state.ha_sync_status.lock() {
        *guard = Some(status_value.clone());
    }
    if status_value["ok"] == false {
        return Err(status_value["message"]
            .as_str()
            .unwrap_or("configuration sync failed")
            .to_string());
    }
    Ok(status_value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AppPaths;
    use opnrs_core::testing::MockExecutor;

    #[tokio::test]
    async fn saved_unapplied_ha_sync_settings_do_not_push() {
        let root = tempfile::tempdir().unwrap();
        let hasher = opnrs_auth::PasswordHasher::testing();
        let state = Arc::new(
            crate::state::AppState::new(
                crate::state::test_admin_config(&hasher),
                AppPaths::under(root.path()),
                Arc::new(opnrs_plugins::PluginRegistry::with_builtins()),
                Arc::new(MockExecutor::new()),
                hasher,
                Arc::new(opnrs_auth::ManualClock::new(1_700_000_000)),
            )
            .unwrap(),
        );
        state
            .mutate_config("admin", "test.ha", "ha", None, |cfg| {
                cfg.ha.enabled = true;
                cfg.ha.config_sync.enabled = true;
                cfg.ha.config_sync.peer_url = "https://127.0.0.1:9/sync".into();
                cfg.ha.config_sync.peer_token = Some("Saved-Ha-Token-2026".into());
                Ok(())
            })
            .unwrap();
        let err = push_config_to_peer(&state).await.unwrap_err();
        assert!(
            err.contains("not enabled") || err.contains("disabled"),
            "{err}"
        );
    }
}
