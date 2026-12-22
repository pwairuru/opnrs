//! Automatic encrypted backup settings page.

use super::{
    common_for, form_checkbox, form_field, parse_form, redirect_flash, render_template, ui_error,
    verify_form, Flash,
};
use crate::auth::AuthActor;
use crate::error::ApiError;
use crate::state::{AppState, REDACTED};
use askama::Template;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Router};
use std::collections::HashMap;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/system/backup/auto", get(page).post(save))
        .route("/system/backup/auto/run", post(run_now))
}

#[derive(Template)]
#[template(path = "system_backup_auto.html")]
struct BackupAutoTemplate {
    common: super::PageCommon,
    enabled: bool,
    passphrase_set: bool,
    interval_secs: u32,
    remote_url: String,
    remote_token_set: bool,
    keep: u16,
    last_status: String,
}

async fn page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        actor.require_admin()?;
        let flash = Flash::from_query(&q);
        let common = common_for(
            &state,
            &actor,
            "/system/backup/auto",
            "Automatic Backups",
            flash.as_ref(),
        );
        let cfg = state.config().backup;
        let tpl = BackupAutoTemplate {
            common,
            enabled: cfg.enabled,
            passphrase_set: cfg.passphrase.as_deref().is_some_and(|p| !p.is_empty()),
            interval_secs: cfg.interval_secs,
            remote_url: cfg
                .remote_url
                .as_deref()
                .map(crate::redaction::redact_url_for_display)
                .unwrap_or_default(),
            remote_token_set: cfg.remote_token.as_deref().is_some_and(|t| !t.is_empty()),
            keep: cfg.keep,
            last_status: state
                .audit
                .read_recent(1000)
                .ok()
                .and_then(|events| {
                    events
                        .iter()
                        .rev()
                        .find(|e| e.action == "config.backup.auto")
                        .map(|e| format!("{} {}", e.timestamp, e.target))
                })
                .unwrap_or_else(|| "no automatic backup recorded yet".into()),
        };
        Ok(render_template(StatusCode::OK, &tpl))
    })();
    super::ui_result(&state, Some(&actor), result)
}

async fn save(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    if let Err(e) = verify_form(&actor, &form) {
        return ui_error(&state, Some(&actor), &e);
    }
    if let Err(e) = actor.require_admin() {
        return ui_error(&state, Some(&actor), &e);
    }
    let existing = state.config().backup;
    let mut cfg = existing.clone();
    cfg.enabled = form_checkbox(&form, "enabled");
    let pass = form_field(&form, "passphrase").trim().to_string();
    if !pass.is_empty() && pass != REDACTED {
        cfg.passphrase = Some(pass);
    }
    if form_checkbox(&form, "clear_passphrase") {
        cfg.passphrase = None;
    }
    let interval = form_field(&form, "interval_secs").trim();
    if let Ok(v) = interval.parse::<u32>() {
        cfg.interval_secs = v;
    } else if !interval.is_empty() {
        return ui_error(
            &state,
            Some(&actor),
            &ApiError::bad_request("interval_secs must be a number"),
        );
    }
    let remote_url = form_field(&form, "remote_url").trim().to_string();
    if remote_url == REDACTED
        || existing
            .remote_url
            .as_deref()
            .is_some_and(|old| crate::redaction::is_redacted_url_input(&remote_url, old))
    {
        cfg.remote_url = existing.remote_url.clone();
    } else if remote_url.is_empty() {
        cfg.remote_url = None;
    } else {
        cfg.remote_url = Some(remote_url);
    }
    let token = form_field(&form, "remote_token").trim().to_string();
    if !token.is_empty() && token != REDACTED {
        cfg.remote_token = Some(token);
    }
    if form_checkbox(&form, "clear_remote_token") {
        cfg.remote_token = None;
    }
    let keep = form_field(&form, "keep").trim();
    if let Ok(v) = keep.parse::<u16>() {
        cfg.keep = v;
    } else if !keep.is_empty() {
        return ui_error(
            &state,
            Some(&actor),
            &ApiError::bad_request("keep must be a number"),
        );
    }
    let value = cfg.clone();
    if let Err(e) = state.mutate_config(actor.actor_name(), "backup.update", "backup", None, |c| {
        c.backup = value.clone();
        Ok(())
    }) {
        return ui_error(&state, Some(&actor), &e);
    }
    redirect_flash(
        "/system/backup/auto",
        "success",
        "Automatic backup settings saved.",
    )
}

async fn run_now(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    if let Err(e) = verify_form(&actor, &form) {
        return ui_error(&state, Some(&actor), &e);
    }
    if let Err(e) = actor.require_admin() {
        return ui_error(&state, Some(&actor), &e);
    }
    match crate::backup_runtime::run_auto_backup(state.clone()).await {
        Ok(Some(name)) => redirect_flash(
            "/system/backup/auto",
            "success",
            &format!("Encrypted backup `{name}` created."),
        ),
        Ok(None) => redirect_flash(
            "/system/backup/auto",
            "warning",
            "Enable automatic backups before running one.",
        ),
        Err(e) => ui_error(&state, Some(&actor), &ApiError::apply(e)),
    }
}
