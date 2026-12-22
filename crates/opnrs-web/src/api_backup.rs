//! Encrypted configuration backup export and import endpoints.
//!
//! Backups are encrypted with the passphrase supplied in the request using
//! the `opnrs-runtime` Argon2id + AEAD envelope. Passphrases are never logged
//! or written to the audit log.

use crate::auth::AuthActor;
use crate::error::{ok_json, ApiError};
use crate::state::AppState;
use axum::extract::State;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use base64::Engine;
use opnrs_config::Config;
use opnrs_core::AuditOutcome;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/config/backup/encrypt", post(encrypt_export))
        .route("/config/backup/decrypt-import", post(decrypt_import))
        .route("/backup", get(get_backup_config).put(put_backup_config))
        .route("/backup/run", post(run_backup_now))
}

#[derive(Deserialize)]
pub struct EncryptRequest {
    pub passphrase: String,
}

fn validate_passphrase(passphrase: &str) -> Result<(), ApiError> {
    let len = passphrase.chars().count();
    if !(8..=256).contains(&len) {
        return Err(ApiError::bad_request(
            "backup passphrase must be 8-256 characters",
        ));
    }
    Ok(())
}

async fn encrypt_export(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(req): Json<EncryptRequest>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    validate_passphrase(&req.passphrase)?;
    let cfg = state.config();
    let plaintext = serde_json::to_vec_pretty(&cfg)
        .map_err(|_| ApiError::internal("cannot serialize configuration"))?;
    let passphrase = req.passphrase.clone();
    let encrypted = tokio::task::spawn_blocking(move || {
        opnrs_runtime::backup::encrypt_backup(&plaintext, &passphrase)
    })
    .await
    .map_err(|e| ApiError::internal(format!("backup task failed: {e}")))?
    .map_err(|e| ApiError::internal(format!("backup encryption failed: {e}")))?;
    state.audit_event(
        actor.actor_name(),
        "config.backup.encrypt",
        "config",
        AuditOutcome::Success,
    );
    tracing::info!(
        actor = actor.actor_name(),
        action = "config.backup.encrypt",
        bytes = encrypted.len(),
        "encrypted configuration backup created"
    );
    Ok(ok_json(json!({
        "format": "opnrs-backup-v1",
        "data": base64::engine::general_purpose::STANDARD.encode(encrypted),
    })))
}

#[derive(Deserialize)]
pub struct DecryptImportRequest {
    pub passphrase: String,
    pub data: String,
    #[serde(default)]
    pub apply: bool,
}

async fn decrypt_import(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(req): Json<DecryptImportRequest>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    validate_passphrase(&req.passphrase)?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(req.data.trim())
        .map_err(|_| ApiError::bad_request("backup data is not valid base64"))?;
    if raw.len() > 4 * 1024 * 1024 {
        return Err(ApiError::bad_request("backup data is too large"));
    }
    let passphrase = req.passphrase.clone();
    let decrypted = tokio::task::spawn_blocking(move || {
        opnrs_runtime::backup::decrypt_backup(&raw, &passphrase)
    })
    .await
    .map_err(|e| ApiError::internal(format!("backup task failed: {e}")))?
    .map_err(|_| {
        state.audit_event(
            actor.actor_name(),
            "config.backup.decrypt",
            "config",
            AuditOutcome::Failure,
        );
        ApiError::bad_request("cannot decrypt backup (wrong passphrase or corrupt data)")
    })?;
    let text = String::from_utf8(decrypted)
        .map_err(|_| ApiError::bad_request("decrypted backup is not valid UTF-8"))?;
    let candidate = Config::from_json(&text).map_err(|_| {
        ApiError::bad_request("decrypted backup is not a valid OPNrs configuration")
    })?;
    let apply_report = state
        .replace_config_and_apply(
            actor.actor_name(),
            "config.backup.restore",
            "config",
            candidate,
            req.apply,
            None,
        )
        .await?;
    state.audit_event(
        actor.actor_name(),
        "config.backup.decrypt",
        "config",
        AuditOutcome::Success,
    );
    let mut response = json!({
        "restored": true,
        "config": state.redacted_config(),
        "applied": apply_report.is_some(),
    });
    if let Some(report) = apply_report {
        response["apply_report"] = serde_json::to_value(report).unwrap_or(Value::Null);
    }
    Ok(ok_json(response))
}

fn redact_backup(mut cfg: opnrs_config::BackupConfig) -> opnrs_config::BackupConfig {
    if let Some(p) = &mut cfg.passphrase {
        if !p.is_empty() {
            *p = crate::state::REDACTED.to_string();
        }
    }
    if let Some(t) = &mut cfg.remote_token {
        if !t.is_empty() {
            *t = crate::state::REDACTED.to_string();
        }
    }
    if let Some(url) = &mut cfg.remote_url {
        *url = crate::redaction::redact_url_for_display(url);
    }
    cfg
}

async fn get_backup_config(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    Ok(ok_json(redact_backup(state.config().backup)))
}

async fn put_backup_config(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(mut payload): Json<opnrs_config::BackupConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let existing = state.config().backup;
    if payload.passphrase.as_deref() == Some(crate::state::REDACTED) {
        match existing.passphrase.clone() {
            Some(p) => payload.passphrase = Some(p),
            None => {
                return Err(ApiError::bad_request(
                    "cannot use [redacted] placeholder as a new backup passphrase",
                ))
            }
        }
    }
    if payload.remote_token.as_deref() == Some(crate::state::REDACTED) {
        match existing.remote_token.clone() {
            Some(t) => payload.remote_token = Some(t),
            None => {
                return Err(ApiError::bad_request(
                    "cannot use [redacted] placeholder as a new remote backup token",
                ))
            }
        }
    }
    if let Some(url) = payload.remote_url.clone() {
        if url == crate::state::REDACTED {
            match existing.remote_url.clone() {
                Some(old) => payload.remote_url = Some(old),
                None => {
                    return Err(ApiError::bad_request(
                        "cannot use [redacted] placeholder as a new remote backup URL",
                    ))
                }
            }
        } else if let Some(old) = existing.remote_url.as_deref() {
            if crate::redaction::is_redacted_url_input(&url, old) {
                payload.remote_url = Some(old.to_string());
            }
        }
    }
    let value = payload.clone();
    state.mutate_config(actor.actor_name(), "backup.update", "backup", None, |cfg| {
        cfg.backup = value.clone();
        Ok(())
    })?;
    Ok(ok_json(redact_backup(state.config().backup)))
}

async fn run_backup_now(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let result = crate::backup_runtime::run_auto_backup(state.clone())
        .await
        .map_err(ApiError::apply)?;
    match result {
        Some(name) => Ok(ok_json(json!({ "created": true, "file": name }))),
        None => Err(ApiError::bad_request(
            "automatic backup is disabled; enable it first",
        )),
    }
}
