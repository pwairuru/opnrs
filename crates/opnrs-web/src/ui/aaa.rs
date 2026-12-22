//! System > Authentication (AAA) settings page.

use super::{
    common_for, form_checkbox, form_field, parse_form, parse_lines, redirect_flash,
    render_template, ui_error, verify_form, Flash,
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
use opnrs_auth::{GroupRoleMapping, Role};
use std::collections::HashMap;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/system/aaa", get(page))
        .route("/system/aaa/save", post(save))
        .route("/system/aaa/test", post(test))
}

#[derive(Template)]
#[template(path = "system_aaa.html")]
struct AaaTemplate {
    common: super::PageCommon,
    enabled: bool,
    fallback_to_local: bool,
    default_role: String,
    roles: Vec<String>,
    ldap_enabled: bool,
    ldap_url: String,
    ldap_bind_dn: String,
    ldap_bind_password_set: bool,
    ldap_base_dn: String,
    ldap_user_filter: String,
    ldap_group_attribute: String,
    ldap_timeout_secs: u32,
    ldap_tls_ca_path: String,
    ldap_verify_tls: bool,
    ldap_description: String,
    radius_enabled: bool,
    radius_server: String,
    radius_port: u16,
    radius_secret_set: bool,
    radius_nas_identifier: String,
    radius_timeout_secs: u32,
    radius_retries: u8,
    radius_group_attribute: String,
    radius_accounting_enabled: bool,
    radius_accounting_port: u16,
    radius_description: String,
    mappings: String,
    test_username: String,
    test_result: String,
    test_ok: bool,
}

fn roles() -> Vec<String> {
    vec!["admin".into(), "operator".into(), "viewer".into()]
}

fn parse_role(input: &str) -> Result<Role, ApiError> {
    match input.trim().to_ascii_lowercase().as_str() {
        "admin" => Ok(Role::Admin),
        "operator" => Ok(Role::Operator),
        "viewer" => Ok(Role::Viewer),
        other => Err(ApiError::bad_request(format!("invalid role: {other}"))),
    }
}

fn format_mappings(mappings: &[GroupRoleMapping]) -> String {
    mappings
        .iter()
        .map(|m| format!("{} = {}", m.attribute_value, m.role))
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_mappings(input: &str) -> Result<Vec<GroupRoleMapping>, ApiError> {
    let mut out = Vec::new();
    for line in parse_lines(input) {
        let (value, role) = line
            .split_once('=')
            .or_else(|| line.rsplit_once(':'))
            .ok_or_else(|| ApiError::bad_request("group mapping lines must be `group = role`"))?;
        let value = value.trim();
        if value.is_empty() {
            return Err(ApiError::bad_request("group mapping value is empty"));
        }
        out.push(GroupRoleMapping {
            attribute_value: value.to_string(),
            role: parse_role(role)?,
        });
    }
    Ok(out)
}

fn template_for(
    state: &AppState,
    user: &AuthActor,
    flash: Option<&Flash>,
    test_result: String,
    test_ok: bool,
) -> AaaTemplate {
    let cfg = state.config().aaa;
    let common = common_for(state, user, "/system/aaa", "Authentication (AAA)", flash);
    let ldap = cfg.ldap.unwrap_or_default();
    let radius = cfg.radius.unwrap_or_default();
    AaaTemplate {
        common,
        enabled: cfg.enabled,
        fallback_to_local: cfg.fallback_to_local,
        default_role: cfg.default_external_role.to_string(),
        roles: roles(),
        ldap_enabled: ldap.enabled,
        ldap_url: ldap.url,
        ldap_bind_dn: ldap.bind_dn.unwrap_or_default(),
        ldap_bind_password_set: !ldap.bind_password.as_deref().unwrap_or("").is_empty(),
        ldap_base_dn: ldap.base_dn,
        ldap_user_filter: ldap.user_filter,
        ldap_group_attribute: ldap.group_attribute,
        ldap_timeout_secs: ldap.timeout_secs,
        ldap_tls_ca_path: ldap.tls_ca_path.unwrap_or_default(),
        ldap_verify_tls: ldap.verify_tls,
        ldap_description: ldap.description,
        radius_enabled: radius.enabled,
        radius_server: radius.server,
        radius_port: radius.port,
        radius_secret_set: !radius.secret.is_empty(),
        radius_nas_identifier: radius.nas_identifier.unwrap_or_default(),
        radius_timeout_secs: radius.timeout_secs,
        radius_retries: radius.retries,
        radius_group_attribute: radius
            .group_attribute
            .map(|v| v.to_string())
            .unwrap_or_else(|| "25".into()),
        radius_accounting_enabled: radius.accounting_enabled,
        radius_accounting_port: radius.accounting_port,
        radius_description: radius.description,
        mappings: format_mappings(&cfg.group_role_mappings),
        test_username: String::new(),
        test_result,
        test_ok,
    }
}

async fn page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(e) = actor.require_admin() {
        return super::ui_error(&state, Some(&actor), &e);
    }
    let flash = Flash::from_query(&q);
    let result = q.get("test_result").cloned().unwrap_or_default();
    let ok = q.get("test_ok").map(String::as_str) == Some("1");
    render_template(
        StatusCode::OK,
        &template_for(&state, &actor, flash.as_ref(), result, ok),
    )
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
    let existing = state.config().aaa;
    let mut updated = existing.clone();
    updated.enabled = form_checkbox(&form, "enabled");
    updated.fallback_to_local = form_checkbox(&form, "fallback_to_local");
    updated.default_external_role = match parse_role(form_field(&form, "default_role")) {
        Ok(r) => r,
        Err(e) => return ui_error(&state, Some(&actor), &e),
    };
    let old_ldap = existing.ldap.clone().unwrap_or_default();
    let mut ldap = old_ldap.clone();
    ldap.enabled = form_checkbox(&form, "ldap_enabled");
    ldap.url = form_field(&form, "ldap_url").trim().to_string();
    ldap.bind_dn = match form_field(&form, "ldap_bind_dn").trim() {
        "" => None,
        v => Some(v.to_string()),
    };
    let bind_pw = form_field(&form, "ldap_bind_password").trim().to_string();
    if !bind_pw.is_empty() && bind_pw != REDACTED {
        ldap.bind_password = Some(bind_pw);
    }
    if form_checkbox(&form, "clear_ldap_bind_password") {
        ldap.bind_password = None;
    }
    ldap.base_dn = form_field(&form, "ldap_base_dn").trim().to_string();
    ldap.user_filter = form_field(&form, "ldap_user_filter").trim().to_string();
    ldap.group_attribute = form_field(&form, "ldap_group_attribute").trim().to_string();
    if let Ok(v) = form_field(&form, "ldap_timeout_secs").trim().parse::<u32>() {
        ldap.timeout_secs = v;
    }
    ldap.tls_ca_path = match form_field(&form, "ldap_tls_ca_path").trim() {
        "" => None,
        v => Some(v.to_string()),
    };
    ldap.verify_tls = form_checkbox(&form, "ldap_verify_tls");
    ldap.description = form_field(&form, "ldap_description").trim().to_string();
    updated.ldap = if ldap.url.is_empty()
        && ldap.base_dn.is_empty()
        && !ldap.enabled
        && existing.ldap.is_none()
    {
        None
    } else {
        Some(ldap)
    };
    let old_radius = existing.radius.clone().unwrap_or_default();
    let mut radius = old_radius.clone();
    radius.enabled = form_checkbox(&form, "radius_enabled");
    radius.server = form_field(&form, "radius_server").trim().to_string();
    if let Ok(v) = form_field(&form, "radius_port").trim().parse::<u16>() {
        radius.port = v;
    }
    let secret = form_field(&form, "radius_secret").trim().to_string();
    if !secret.is_empty() && secret != REDACTED {
        radius.secret = secret;
    }
    if form_checkbox(&form, "clear_radius_secret") {
        radius.secret.clear();
    }
    radius.nas_identifier = match form_field(&form, "radius_nas_identifier").trim() {
        "" => None,
        v => Some(v.to_string()),
    };
    if let Ok(v) = form_field(&form, "radius_timeout_secs")
        .trim()
        .parse::<u32>()
    {
        radius.timeout_secs = v;
    }
    if let Ok(v) = form_field(&form, "radius_retries").trim().parse::<u8>() {
        radius.retries = v;
    }
    radius.group_attribute = match form_field(&form, "radius_group_attribute").trim() {
        "" => Some(25),
        v => v.parse::<u8>().ok(),
    };
    radius.accounting_enabled = form_checkbox(&form, "radius_accounting_enabled");
    if let Ok(v) = form_field(&form, "radius_accounting_port")
        .trim()
        .parse::<u16>()
    {
        radius.accounting_port = v;
    }
    radius.description = form_field(&form, "radius_description").trim().to_string();
    updated.radius = if radius.server.is_empty() && !radius.enabled && existing.radius.is_none() {
        None
    } else {
        Some(radius)
    };
    updated.group_role_mappings = match parse_mappings(form_field(&form, "mappings")) {
        Ok(v) => v,
        Err(e) => return ui_error(&state, Some(&actor), &e),
    };
    let value = updated.clone();
    if let Err(e) = state.mutate_config(actor.actor_name(), "aaa.update", "aaa", None, |cfg| {
        cfg.aaa = value.clone();
        Ok(())
    }) {
        return ui_error(&state, Some(&actor), &e);
    }
    redirect_flash(
        "/system/aaa",
        "success",
        "Authentication (AAA) settings saved.",
    )
}

async fn test(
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
    let username = form_field(&form, "test_username").trim().to_string();
    let password = form.get("test_password").cloned().unwrap_or_default();
    let cfg = state.config().aaa;
    if !cfg.enabled {
        return ui_error(
            &state,
            Some(&actor),
            &ApiError::bad_request("AAA is disabled"),
        );
    }
    let username_for_task = username.clone();
    let user_res = tokio::task::spawn_blocking(move || {
        opnrs_auth::authenticate_external(&cfg, &username_for_task, &password)
    })
    .await;
    let (ok, text) = match user_res {
        Ok(Ok(ext)) => (
            true,
            format!(
                "Authenticated {} via {} with role {}",
                ext.username,
                ext.backend.as_str(),
                ext.role
            ),
        ),
        Ok(Err(opnrs_auth::AuthBackendError::InvalidCredentials)) => {
            (false, "Invalid credentials.".to_string())
        }
        Ok(Err(opnrs_auth::AuthBackendError::Disabled)) => (false, "AAA is disabled.".to_string()),
        Ok(Err(opnrs_auth::AuthBackendError::Unavailable(d))) => {
            (false, format!("Backend unavailable: {d}"))
        }
        Err(_) => (false, "Test task failed.".to_string()),
    };
    state.audit_event(
        actor.actor_name(),
        "aaa.test",
        &crate::auth::safe_login_name(&username),
        if ok {
            opnrs_core::AuditOutcome::Success
        } else {
            opnrs_core::AuditOutcome::Failure
        },
    );
    let flash = Flash {
        kind: if ok {
            "success".into()
        } else {
            "danger".into()
        },
        message: text,
    };
    let common_flash = flash;
    render_template(
        StatusCode::OK,
        &template_for(&state, &actor, Some(&common_flash), String::new(), ok),
    )
}
