//! System UI for optional packages and firmware updates.

use super::{
    common_for, parse_form, redirect_flash, render_template, ui_result, verify_form, Flash,
};
use crate::auth::AuthActor;
use crate::error::ApiError;
use crate::state::AppState;
use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Router};
use opnrs_core::AuditOutcome;
use std::collections::HashMap;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/system/packages", get(packages_page))
        .route("/system/packages/{name}/install", post(package_install))
        .route("/system/packages/{name}/remove", post(package_remove))
        .route("/system/firmware", get(firmware_page))
        .route("/system/firmware/check", post(firmware_check))
        .route("/system/firmware/update", post(firmware_update))
}

fn required_by_enabled_plugins(state: &AppState, name: &str) -> Vec<String> {
    let enabled = state.config().plugins.enabled;
    state
        .registry
        .dependents_for_package(name)
        .into_iter()
        .filter(|p| enabled.contains(p))
        .collect()
}

fn truncate_chars(input: &str, max: usize) -> String {
    let trimmed = input.trim();
    if trimmed.chars().count() <= max {
        trimmed.to_string()
    } else {
        let mut out: String = trimmed.chars().take(max).collect();
        out.push_str("...");
        out
    }
}

fn output_summary(stdout: &str, stderr: &str) -> String {
    let stdout = stdout.trim();
    let stderr = stderr.trim();
    let mut parts = Vec::new();
    if !stdout.is_empty() {
        parts.push(stdout.to_string());
    }
    if !stderr.is_empty() {
        parts.push(format!("stderr: {stderr}"));
    }
    if parts.is_empty() {
        return "no output".to_string();
    }
    let collapsed = parts
        .join(" | ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    truncate_chars(&collapsed, 300)
}

// ------------------------------------------------------------------ packages

#[derive(Template)]
#[template(path = "system_packages.html")]
struct PackagesTemplate {
    common: super::PageCommon,
    packages: Vec<PackageRow>,
}

struct PackageRow {
    name: String,
    description: String,
    binary: String,
    service: String,
    installed: bool,
    bundled: bool,
    required_by: String,
    in_use: bool,
}

async fn packages_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/system/packages",
        "Packages",
        flash.as_ref(),
    );
    let packages = crate::packages::catalog_status(&state)
        .await
        .into_iter()
        .map(|p| PackageRow {
            in_use: !p.required_by.is_empty(),
            required_by: if p.required_by.is_empty() {
                "-".to_string()
            } else {
                p.required_by.join(", ")
            },
            service: if p.service.is_empty() {
                "-".to_string()
            } else {
                p.service
            },
            binary: if p.binary.is_empty() {
                "-".to_string()
            } else {
                p.binary
            },
            bundled: p.bundled,
            installed: p.installed,
            description: p.description,
            name: p.name,
        })
        .collect();
    let tpl = PackagesTemplate { common, packages };
    render_template(StatusCode::OK, &tpl)
}

async fn package_install(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(name): Path<String>,
    body: String,
) -> Response {
    let result: Result<Response, ApiError> = async {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let spec = opnrs_services::packages::find(&name)
            .ok_or_else(|| ApiError::not_found(format!("package `{name}` not found")))?;
        let pkg = spec.name.clone();
        match crate::packages::install_package(&state, &pkg).await {
            Ok(_) => {
                state.audit_event(
                    actor.actor_name(),
                    "package.install",
                    &pkg,
                    AuditOutcome::Success,
                );
                tracing::info!(
                    actor = actor.actor_name(),
                    action = "package.install",
                    package = %pkg,
                    outcome = "success",
                    "package installed"
                );
                Ok(redirect_flash(
                    "/system/packages",
                    "success",
                    &format!("Package `{pkg}` installed."),
                ))
            }
            Err(e) => {
                state.audit_event(
                    actor.actor_name(),
                    "package.install",
                    &pkg,
                    AuditOutcome::Failure,
                );
                tracing::warn!(
                    actor = actor.actor_name(),
                    action = "package.install",
                    package = %pkg,
                    outcome = "failure",
                    error_code = %e.code,
                    "package installation failed"
                );
                Ok(redirect_flash(
                    "/system/packages",
                    "danger",
                    &format!(
                        "Package `{pkg}` installation failed: {}",
                        truncate_chars(&e.message, 260)
                    ),
                ))
            }
        }
    }
    .await;
    ui_result(&state, Some(&actor), result)
}

async fn package_remove(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(name): Path<String>,
    body: String,
) -> Response {
    let result: Result<Response, ApiError> = async {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let spec = opnrs_services::packages::find(&name)
            .ok_or_else(|| ApiError::not_found(format!("package `{name}` not found")))?;
        let pkg = spec.name.clone();
        let required_by = required_by_enabled_plugins(&state, &pkg);
        if !required_by.is_empty() {
            state.audit_event(
                actor.actor_name(),
                "package.remove",
                &pkg,
                AuditOutcome::Failure,
            );
            tracing::warn!(
                actor = actor.actor_name(),
                action = "package.remove",
                package = %pkg,
                outcome = "failure",
                reason = "required by enabled plugin",
                "package removal rejected"
            );
            return Err(ApiError::conflict(format!(
                "package `{pkg}` is required by enabled plugin(s): {}",
                required_by.join(", ")
            )));
        }
        match crate::packages::remove_package(&state, &pkg).await {
            Ok(_) => {
                state.audit_event(
                    actor.actor_name(),
                    "package.remove",
                    &pkg,
                    AuditOutcome::Success,
                );
                tracing::info!(
                    actor = actor.actor_name(),
                    action = "package.remove",
                    package = %pkg,
                    outcome = "success",
                    "package removed"
                );
                Ok(redirect_flash(
                    "/system/packages",
                    "success",
                    &format!("Package `{pkg}` removed."),
                ))
            }
            Err(e) => {
                state.audit_event(
                    actor.actor_name(),
                    "package.remove",
                    &pkg,
                    AuditOutcome::Failure,
                );
                tracing::warn!(
                    actor = actor.actor_name(),
                    action = "package.remove",
                    package = %pkg,
                    outcome = "failure",
                    error_code = %e.code,
                    "package removal failed"
                );
                Ok(redirect_flash(
                    "/system/packages",
                    "danger",
                    &format!(
                        "Package `{pkg}` removal failed: {}",
                        truncate_chars(&e.message, 260)
                    ),
                ))
            }
        }
    }
    .await;
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ firmware

#[derive(Template)]
#[template(path = "system_firmware.html")]
struct FirmwareTemplate {
    common: super::PageCommon,
}

async fn firmware_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/system/firmware",
        "Firmware Update",
        flash.as_ref(),
    );
    let tpl = FirmwareTemplate { common };
    render_template(StatusCode::OK, &tpl)
}

async fn run_firmware_action(
    state: Arc<AppState>,
    actor: AuthActor,
    body: String,
    update: bool,
) -> Response {
    let result: Result<Response, ApiError> = async {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let (action, label) = if update {
            ("firmware.update", "Firmware update")
        } else {
            ("firmware.check", "Firmware check")
        };
        match crate::packages::firmware_action(&state, update).await {
            Ok((status, stdout, stderr)) => {
                let ok = status == 0;
                let outcome = if ok {
                    AuditOutcome::Success
                } else {
                    AuditOutcome::Failure
                };
                state.audit_event(actor.actor_name(), action, "firmware", outcome);
                if ok {
                    tracing::info!(
                        actor = actor.actor_name(),
                        action,
                        target = "firmware",
                        outcome = "success",
                        status,
                        "firmware command completed"
                    );
                } else {
                    tracing::warn!(
                        actor = actor.actor_name(),
                        action,
                        target = "firmware",
                        outcome = "failure",
                        status,
                        "firmware command failed"
                    );
                }
                let summary = output_summary(&stdout, &stderr);
                let message = if ok {
                    format!("{label} completed (exit {status}): {summary}")
                } else {
                    format!("{label} failed (exit {status}): {summary}")
                };
                Ok(redirect_flash(
                    "/system/firmware",
                    if ok { "success" } else { "danger" },
                    &message,
                ))
            }
            Err(e) => {
                state.audit_event(
                    actor.actor_name(),
                    action,
                    "firmware",
                    AuditOutcome::Failure,
                );
                tracing::warn!(
                    actor = actor.actor_name(),
                    action,
                    target = "firmware",
                    outcome = "failure",
                    error_code = %e.code,
                    "firmware command could not run"
                );
                Ok(redirect_flash(
                    "/system/firmware",
                    "danger",
                    &format!("{label} failed: {}", truncate_chars(&e.message, 260)),
                ))
            }
        }
    }
    .await;
    ui_result(&state, Some(&actor), result)
}

async fn firmware_check(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    run_firmware_action(state, actor, body, false).await
}

async fn firmware_update(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    run_firmware_action(state, actor, body, true).await
}
