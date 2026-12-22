//! System pages: general settings, users, API tokens, plugins, backups, audit, password.

use super::{
    common_for, form_checkbox, form_field, form_required, form_values, parse_form, parse_lines,
    redirect, redirect_flash, render_template, ui_result, verify_form, Flash,
};
use crate::auth::{sanitize_log_field, AuthActor};
use crate::error::ApiError;
use crate::state::AppState;
use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use opnrs_auth::{generate_api_token, validate_username, Role, User};
use opnrs_config::Config;
use opnrs_core::{AuditOutcome, Id};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/system/general", get(general_page).post(general_save))
        .route("/system/reboot", post(system_reboot))
        .route("/system/shutdown", post(system_shutdown))
        .route("/system/users", get(users_page).post(user_create))
        .route(
            "/system/users/{id}/edit",
            get(user_edit_page).post(user_update),
        )
        .route("/system/users/{id}/delete", post(user_delete))
        .route("/system/users/{id}/totp/enable", post(user_totp_enable))
        .route("/system/users/{id}/totp/confirm", post(user_totp_confirm))
        .route("/system/users/{id}/totp/disable", post(user_totp_disable))
        .route("/system/tokens", get(tokens_page).post(token_create))
        .route("/system/tokens/{id}/delete", post(token_delete))
        .route("/system/plugins", get(plugins_page))
        .route("/system/plugins/{id}/enable", post(plugin_enable))
        .route("/system/plugins/{id}/disable", post(plugin_disable))
        .route("/system/backup", get(backup_page))
        .route("/system/backup/export", get(backup_export))
        .route("/system/backup/import", post(backup_import))
        .route("/system/backup/rollback/{id}", post(backup_rollback))
        .route("/system/backup/encrypt", post(backup_encrypt))
        .route("/system/backup/decrypt-import", post(backup_decrypt_import))
        .route("/system/audit", get(audit_page))
        .route("/system/password", get(password_page).post(password_save))
}

// ------------------------------------------------------------------ general

#[derive(Template)]
#[template(path = "system_general.html")]
#[allow(dead_code)]
struct GeneralTemplate {
    common: super::PageCommon,
    hostname: String,
    domain: String,
    timezone: String,
    dns_servers: String,
    tls_cert_path: String,
    tls_key_path: String,
    tls_client_ca_path: String,
    tls_require_client_cert: bool,
}

async fn general_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/system/general",
        "General Settings",
        flash.as_ref(),
    );
    let cfg = state.config();
    let tpl = GeneralTemplate {
        dns_servers: cfg
            .system
            .dns_servers
            .iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join("\n"),
        hostname: cfg.system.hostname.clone(),
        domain: cfg.system.domain.clone(),
        timezone: cfg.system.timezone.clone(),
        tls_cert_path: cfg.web.tls.cert_path.clone().unwrap_or_default(),
        tls_key_path: cfg.web.tls.key_path.clone().unwrap_or_default(),
        tls_client_ca_path: cfg.web.tls.client_ca_path.clone().unwrap_or_default(),
        tls_require_client_cert: cfg.web.tls.require_client_cert,
        common,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn general_save(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let hostname = form_required(&form, "hostname", "Hostname")?;
        let domain = form_required(&form, "domain", "Domain")?;
        let timezone = form_required(&form, "timezone", "Timezone")?;
        let mut dns_servers = Vec::new();
        for item in parse_lines(form_field(&form, "dns_servers")) {
            let ip: IpAddr = item.parse().map_err(|_| {
                ApiError::bad_request(format!("invalid DNS server address: {item}"))
            })?;
            dns_servers.push(ip);
        }
        let opt_path = |key: &str| {
            let v = form_field(&form, key);
            if v.is_empty() {
                None
            } else {
                Some(v.to_string())
            }
        };
        let tls_cert = opt_path("tls_cert_path");
        let tls_key = opt_path("tls_key_path");
        let tls_client_ca = opt_path("tls_client_ca_path");
        let tls_require_client = form_checkbox(&form, "tls_require_client_cert");
        state.mutate_config(actor.actor_name(), "system.update", "system", None, |cfg| {
            cfg.system.hostname = hostname;
            cfg.system.domain = domain;
            cfg.system.timezone = timezone;
            cfg.system.dns_servers = dns_servers;
            cfg.web.tls.cert_path = tls_cert.clone();
            cfg.web.tls.key_path = tls_key.clone();
            cfg.web.tls.client_ca_path = tls_client_ca.clone();
            cfg.web.tls.require_client_cert = tls_require_client;
            Ok(())
        })?;
        Ok(redirect_flash(
            "/system/general",
            "success",
            "System settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn system_power_action(
    state: Arc<AppState>,
    actor: AuthActor,
    body: String,
    reboot: bool,
) -> Response {
    let form = parse_form(&body);
    if let Err(e) = verify_form(&actor, &form) {
        return super::ui_error(&state, Some(&actor), &e);
    }
    if let Err(e) = actor.require_admin() {
        return super::ui_error(&state, Some(&actor), &e);
    }
    if form.get("confirm").map(String::as_str) != Some("CONFIRM") {
        return super::ui_error(
            &state,
            Some(&actor),
            &ApiError::bad_request("confirmation must be CONFIRM"),
        );
    }
    let (args, action) = if reboot {
        (vec!["-r", "now"], "system.reboot")
    } else {
        (vec!["-p", "now"], "system.shutdown")
    };
    let spec = opnrs_core::exec::CommandSpec::new("shutdown").args(args);
    let result = tokio::task::spawn_blocking({
        let st = state.clone();
        move || st.executor.execute(&spec)
    })
    .await;
    match result {
        Ok(Ok(out)) if out.success() => {
            state.audit_event(actor.actor_name(), action, "system", AuditOutcome::Success);
            redirect_flash(
                "/system/general",
                "success",
                if reboot {
                    "Reboot requested."
                } else {
                    "Shutdown requested."
                },
            )
        }
        Ok(Ok(out)) => {
            state.audit_event(actor.actor_name(), action, "system", AuditOutcome::Failure);
            super::ui_error(
                &state,
                Some(&actor),
                &ApiError::apply(format!("{} failed: {}", action, out.stderr.trim())),
            )
        }
        _ => {
            state.audit_event(actor.actor_name(), action, "system", AuditOutcome::Failure);
            super::ui_error(
                &state,
                Some(&actor),
                &ApiError::apply(format!("{} failed", action)),
            )
        }
    }
}

async fn system_reboot(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    system_power_action(state, actor, body, true).await
}

async fn system_shutdown(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    system_power_action(state, actor, body, false).await
}

// ------------------------------------------------------------------ users

#[derive(Template)]
#[template(path = "system_users.html")]
struct UsersTemplate {
    common: super::PageCommon,
    users: Vec<UserRow>,
    roles: Vec<String>,
    permissions: Vec<PermissionOption>,
}

struct UserRow {
    id: String,
    username: String,
    role: String,
    description: String,
    disabled: bool,
}

#[derive(Template)]
#[template(path = "system_user_edit.html")]
struct UserEditTemplate {
    common: super::PageCommon,
    id: String,
    username: String,
    role: String,
    description: String,
    disabled: bool,
    totp_enabled: bool,
    totp_pending: bool,
    enrollment_secret: String,
    enrollment_uri: String,
    roles: Vec<String>,
    permissions: Vec<PermissionOption>,
}

pub struct PermissionOption {
    pub name: String,
    pub checked: bool,
}

fn role_names() -> Vec<String> {
    vec!["admin".into(), "operator".into(), "viewer".into()]
}

fn permission_options(selected: &[String]) -> Vec<PermissionOption> {
    opnrs_auth::USER_SECTIONS
        .iter()
        .map(|name| PermissionOption {
            name: (*name).to_string(),
            checked: selected.iter().any(|p| p == name),
        })
        .collect()
}

fn parse_permissions(values: &[String]) -> Result<Vec<String>, ApiError> {
    let mut out = Vec::new();
    for value in values {
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        if !opnrs_auth::valid_user_section(value) {
            return Err(ApiError::bad_request(format!(
                "unknown user section permission: {value}"
            )));
        }
        if !out.iter().any(|p| p == value) {
            out.push(value.to_string());
        }
    }
    Ok(out)
}

fn parse_role(input: &str) -> Result<Role, ApiError> {
    match input.trim().to_ascii_lowercase().as_str() {
        "admin" => Ok(Role::Admin),
        "operator" => Ok(Role::Operator),
        "viewer" => Ok(Role::Viewer),
        other => Err(ApiError::bad_request(format!("invalid role: {other}"))),
    }
}

async fn users_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        actor.require_admin()?;
        let flash = Flash::from_query(&q);
        let common = common_for(&state, &actor, "/system/users", "Users", flash.as_ref());
        let users = state.config_read(|c| {
            c.users
                .iter()
                .map(|u| UserRow {
                    id: u.id.to_string(),
                    username: u.username.clone(),
                    role: u.role.to_string(),
                    description: u.description.clone(),
                    disabled: u.disabled,
                })
                .collect()
        });
        let tpl = UsersTemplate {
            common,
            users,
            roles: role_names(),
            permissions: permission_options(&[]),
        };
        Ok(render_template(StatusCode::OK, &tpl))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn user_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = async {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let username = form_required(&form, "username", "Username")?.to_ascii_lowercase();
        validate_username(&username)?;
        let password = form.get("password").cloned().unwrap_or_default();
        state.policy.validate(&username, &password)?;
        let role = parse_role(form_field(&form, "role"))?;
        let description = form_field(&form, "description").to_string();
        if description.chars().any(|c| c.is_control()) || description.len() > 128 {
            return Err(ApiError::bad_request("invalid description"));
        }
        let permissions = parse_permissions(&form_values(&body, "permissions"))?;
        let hash = state.hash_password_async(password.clone()).await?;
        let user = User {
            id: Id::new(),
            username: username.clone(),
            password_hash: hash,
            role,
            description,
            disabled: false,
            totp_secret: None,
            totp_enabled: false,
            permissions,
        };
        state.mutate_config(actor.actor_name(), "user.create", &username, None, |cfg| {
            if cfg
                .users
                .iter()
                .any(|u| u.username.eq_ignore_ascii_case(&user.username))
            {
                return Err(ApiError::conflict(format!(
                    "user `{}` already exists",
                    user.username
                )));
            }
            cfg.users.push(user.clone());
            Ok(())
        })?;
        Ok(redirect_flash(
            "/system/users",
            "success",
            &format!("User `{username}` created."),
        ))
    }
    .await;
    ui_result(&state, Some(&actor), result)
}

fn build_user_edit_template(
    state: &AppState,
    actor: &AuthActor,
    user: &User,
    flash: Option<&Flash>,
    enrollment_secret: &str,
    enrollment_uri: &str,
) -> UserEditTemplate {
    let common = common_for(state, actor, "/system/users", "Edit User", flash);
    let totp_pending = !user.totp_enabled && user.totp_secret.is_some();
    UserEditTemplate {
        common,
        id: user.id.to_string(),
        username: user.username.clone(),
        role: user.role.to_string(),
        description: user.description.clone(),
        disabled: user.disabled,
        totp_enabled: user.totp_enabled,
        totp_pending,
        enrollment_secret: enrollment_secret.to_string(),
        enrollment_uri: enrollment_uri.to_string(),
        roles: role_names(),
        permissions: permission_options(&user.permissions),
    }
}

async fn user_edit_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        actor.require_admin()?;
        let user = state
            .config_read(|c| c.users.iter().find(|u| u.id.as_str() == id).cloned())
            .ok_or_else(|| ApiError::not_found(format!("user `{id}` not found")))?;
        let flash = Flash::from_query(&q);
        let tpl = build_user_edit_template(&state, &actor, &user, flash.as_ref(), "", "");
        Ok(render_template(StatusCode::OK, &tpl))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn user_update(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = async {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let existing = state
            .config_read(|c| c.users.iter().find(|u| u.id.as_str() == id).cloned())
            .ok_or_else(|| ApiError::not_found(format!("user `{id}` not found")))?;
        let mut updated = existing.clone();
        updated.role = parse_role(form_field(&form, "role"))?;
        let desc = form_field(&form, "description").to_string();
        if desc.chars().any(|c| c.is_control()) || desc.len() > 128 {
            return Err(ApiError::bad_request("invalid description"));
        }
        updated.description = desc;
        updated.disabled = form_checkbox(&form, "disabled");
        updated.permissions = parse_permissions(&form_values(&body, "permissions"))?;
        let new_password = form.get("password").cloned().unwrap_or_default();
        let password_changed = !new_password.is_empty();
        if password_changed {
            state.policy.validate(&updated.username, &new_password)?;
            updated.password_hash = state.hash_password_async(new_password.clone()).await?;
        }
        let role_changed = updated.role != existing.role;
        let uid = updated.id.clone();
        let username = updated.username.clone();
        let disabled_now = updated.disabled;
        state.mutate_config(actor.actor_name(), "user.update", &username, None, |cfg| {
            let idx = cfg
                .users
                .iter()
                .position(|u| u.id == uid)
                .ok_or_else(|| ApiError::not_found(format!("user `{id}` not found")))?;
            let before = cfg.users[idx].clone();
            cfg.users[idx] = updated.clone();
            let was_admin = !before.disabled && before.role == Role::Admin;
            let still_admin = !updated.disabled && updated.role == Role::Admin;
            let admins = cfg
                .users
                .iter()
                .filter(|u| !u.disabled && u.role == Role::Admin)
                .count();
            if was_admin && !still_admin && admins == 0 {
                return Err(ApiError::conflict(
                    "cannot remove the last active administrator",
                ));
            }
            Ok(())
        })?;
        if disabled_now || password_changed {
            state.sessions.revoke_all_for_user(&uid);
        } else if role_changed {
            state.sessions.set_role_for_user(&uid, updated.role);
        }
        Ok(redirect_flash(
            "/system/users",
            "success",
            &format!("User `{username}` updated."),
        ))
    }
    .await;
    ui_result(&state, Some(&actor), result)
}

async fn user_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let existing = state
            .config_read(|c| c.users.iter().find(|u| u.id.as_str() == id).cloned())
            .ok_or_else(|| ApiError::not_found(format!("user `{id}` not found")))?;
        let uid = existing.id.clone();
        let username = existing.username.clone();
        state.mutate_config(actor.actor_name(), "user.delete", &username, None, |cfg| {
            let pos = cfg
                .users
                .iter()
                .position(|u| u.id == uid)
                .ok_or_else(|| ApiError::not_found(format!("user `{id}` not found")))?;
            let was_admin = !cfg.users[pos].disabled && cfg.users[pos].role == Role::Admin;
            cfg.users.remove(pos);
            let admins = cfg
                .users
                .iter()
                .filter(|u| !u.disabled && u.role == Role::Admin)
                .count();
            if was_admin && admins == 0 {
                return Err(ApiError::conflict(
                    "cannot delete the last active administrator",
                ));
            }
            Ok(())
        })?;
        state.sessions.revoke_all_for_user(&uid);
        Ok(redirect_flash(
            "/system/users",
            "success",
            &format!("User `{username}` deleted."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn user_totp_enable(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let existing = state
            .config_read(|c| c.users.iter().find(|u| u.id.as_str() == id).cloned())
            .ok_or_else(|| ApiError::not_found(format!("user `{id}` not found")))?;
        if existing.totp_enabled {
            return Err(ApiError::conflict("TOTP is already enabled for this user"));
        }
        let secret = opnrs_auth::totp::generate_totp_secret();
        let uri = opnrs_auth::otpauth_uri(
            "OPNrs",
            &existing.username,
            &secret,
            6,
            30,
            opnrs_auth::TotpAlgorithm::Sha1,
        );
        let uid = existing.id.clone();
        let username = existing.username.clone();
        state.mutate_config(
            actor.actor_name(),
            "user.totp_enroll",
            &username,
            None,
            |cfg| {
                let u = cfg
                    .users
                    .iter_mut()
                    .find(|u| u.id == uid)
                    .ok_or_else(|| ApiError::not_found("user not found"))?;
                u.totp_secret = Some(secret.clone());
                u.totp_enabled = false;
                Ok(())
            },
        )?;
        state.audit_event(
            actor.actor_name(),
            "user.totp_enroll",
            &username,
            AuditOutcome::Success,
        );
        let updated = state
            .config_read(|c| c.users.iter().find(|u| u.id == uid).cloned())
            .unwrap_or(existing);
        let tpl = build_user_edit_template(&state, &actor, &updated, None, &secret, &uri);
        Ok(render_template(StatusCode::OK, &tpl))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn user_totp_confirm(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let existing = state
            .config_read(|c| c.users.iter().find(|u| u.id.as_str() == id).cloned())
            .ok_or_else(|| ApiError::not_found(format!("user `{id}` not found")))?;
        if existing.totp_enabled {
            return Err(ApiError::conflict("TOTP is already enabled for this user"));
        }
        let secret = existing
            .totp_secret
            .as_deref()
            .ok_or_else(|| ApiError::bad_request("TOTP enrollment has not been started"))?;
        let code = form_required(&form, "code", "Authenticator code")?;
        let now = state.clock.now_unix();
        let _step = opnrs_auth::verify_totp_step(secret, code.trim(), now, 1)
            .filter(|step| state.consume_totp_step(&existing.id, *step))
            .ok_or_else(|| ApiError::bad_request("invalid TOTP code"))?;
        let uid = existing.id.clone();
        let username = existing.username.clone();
        state.mutate_config(
            actor.actor_name(),
            "user.totp_enable",
            &username,
            None,
            |cfg| {
                let u = cfg
                    .users
                    .iter_mut()
                    .find(|u| u.id == uid)
                    .ok_or_else(|| ApiError::not_found("user not found"))?;
                u.totp_enabled = true;
                Ok(())
            },
        )?;
        state.sessions.revoke_all_for_user(&uid);
        state.audit_event(
            actor.actor_name(),
            "user.totp_enable",
            &username,
            AuditOutcome::Success,
        );
        Ok(redirect_flash(
            &format!("/system/users/{id}/edit"),
            "success",
            "TOTP enabled. Existing sessions were revoked.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn user_totp_disable(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let existing = state
            .config_read(|c| c.users.iter().find(|u| u.id.as_str() == id).cloned())
            .ok_or_else(|| ApiError::not_found(format!("user `{id}` not found")))?;
        let uid = existing.id.clone();
        let username = existing.username.clone();
        state.mutate_config(
            actor.actor_name(),
            "user.totp_disable",
            &username,
            None,
            |cfg| {
                let u = cfg
                    .users
                    .iter_mut()
                    .find(|u| u.id == uid)
                    .ok_or_else(|| ApiError::not_found("user not found"))?;
                u.totp_secret = None;
                u.totp_enabled = false;
                Ok(())
            },
        )?;
        state.sessions.revoke_all_for_user(&uid);
        state.reset_totp_steps(&uid);
        state.audit_event(
            actor.actor_name(),
            "user.totp_disable",
            &username,
            AuditOutcome::Success,
        );
        Ok(redirect_flash(
            &format!("/system/users/{id}/edit"),
            "success",
            "TOTP disabled.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ tokens

#[derive(Template)]
#[template(path = "system_tokens.html")]
struct TokensTemplate {
    common: super::PageCommon,
    tokens: Vec<TokenRow>,
    new_secret: String,
    new_name: String,
    roles: Vec<String>,
}

struct TokenRow {
    id: String,
    name: String,
    role: String,
    description: String,
    created: String,
    expires: String,
}

fn format_unix(ts: u64) -> String {
    chrono::DateTime::from_timestamp(ts as i64, 0)
        .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| ts.to_string())
}

async fn tokens_page(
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
            "/system/tokens",
            "API Tokens",
            flash.as_ref(),
        );
        let tokens = state.config_read(|c| {
            c.api_tokens
                .iter()
                .map(|t| TokenRow {
                    id: t.id.to_string(),
                    name: t.name.clone(),
                    role: t.role.to_string(),
                    description: t.description.clone(),
                    created: if t.created_at == 0 {
                        "-".into()
                    } else {
                        format_unix(t.created_at)
                    },
                    expires: t
                        .expires_at
                        .map(format_unix)
                        .unwrap_or_else(|| "never".into()),
                })
                .collect()
        });
        let tpl = TokensTemplate {
            common,
            tokens,
            new_secret: String::new(),
            new_name: String::new(),
            roles: role_names(),
        };
        Ok(render_template(StatusCode::OK, &tpl))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn token_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let name = form_required(&form, "name", "Name")?;
        let role = parse_role(form_field(&form, "role"))?;
        let description = form_field(&form, "description").to_string();
        if description.chars().any(|c| c.is_control()) || description.len() > 128 {
            return Err(ApiError::bad_request("invalid description"));
        }
        let days_field = form_field(&form, "expires_days");
        let now = state.clock.now_unix();
        let expires_at = if days_field.is_empty() {
            None
        } else {
            let days: u64 = days_field
                .parse()
                .map_err(|_| ApiError::bad_request("expiry must be a number of days"))?;
            if days == 0 || days > 3650 {
                return Err(ApiError::bad_request(
                    "expiry must be between 1 and 3650 days",
                ));
            }
            Some(now + days * 86_400)
        };
        let (mut token, secret) = generate_api_token(&name, role, now, expires_at)?;
        token.description = description;
        let token_name = token.name.clone();
        state.mutate_config(
            actor.actor_name(),
            "token.create",
            &token_name,
            None,
            |cfg| {
                if cfg.api_tokens.iter().any(|t| t.name == token.name) {
                    return Err(ApiError::conflict("token name already exists"));
                }
                cfg.api_tokens.push(token.clone());
                Ok(())
            },
        )?;
        let common = common_for(&state, &actor, "/system/tokens", "API Tokens", None);
        let tokens = state.config_read(|c| {
            c.api_tokens
                .iter()
                .map(|t| TokenRow {
                    id: t.id.to_string(),
                    name: t.name.clone(),
                    role: t.role.to_string(),
                    description: t.description.clone(),
                    created: if t.created_at == 0 {
                        "-".into()
                    } else {
                        format_unix(t.created_at)
                    },
                    expires: t
                        .expires_at
                        .map(format_unix)
                        .unwrap_or_else(|| "never".into()),
                })
                .collect()
        });
        let tpl = TokensTemplate {
            common,
            tokens,
            new_secret: secret,
            new_name: token_name,
            roles: role_names(),
        };
        Ok(render_template(StatusCode::CREATED, &tpl))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn token_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let name = state
            .config_read(|c| {
                c.api_tokens
                    .iter()
                    .find(|t| t.id.as_str() == id)
                    .map(|t| t.name.clone())
            })
            .ok_or_else(|| ApiError::not_found(format!("token `{id}` not found")))?;
        state.mutate_config(actor.actor_name(), "token.delete", &name, None, |cfg| {
            let pos = cfg
                .api_tokens
                .iter()
                .position(|t| t.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("token `{id}` not found")))?;
            cfg.api_tokens.remove(pos);
            Ok(())
        })?;
        Ok(redirect_flash(
            "/system/tokens",
            "success",
            &format!("Token `{name}` deleted."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ plugins

#[derive(Template)]
#[template(path = "system_plugins.html")]
struct PluginsTemplate {
    common: super::PageCommon,
    plugins: Vec<PluginRow>,
}

struct PluginRow {
    id: String,
    name: String,
    version: String,
    description: String,
    dependencies: String,
    packages: String,
    builtin: bool,
    enabled: bool,
}

async fn plugins_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(&state, &actor, "/system/plugins", "Plugins", flash.as_ref());
    let enabled = state.config_read(|c| c.plugins.enabled.clone());
    let plugins = state
        .registry
        .descriptors()
        .into_iter()
        .map(|d| PluginRow {
            id: d.id.clone(),
            name: d.name,
            version: d.version,
            description: d.description,
            dependencies: d.dependencies.join(", "),
            packages: d.packages.join(", "),
            builtin: d.builtin,
            enabled: enabled.contains(&d.id),
        })
        .collect();
    let tpl = PluginsTemplate { common, plugins };
    render_template(StatusCode::OK, &tpl)
}

async fn plugin_toggle(
    state: &AppState,
    actor: &AuthActor,
    id: &str,
    enable: bool,
    form: &HashMap<String, String>,
) -> Result<Response, ApiError> {
    verify_form(actor, form)?;
    actor.require_admin()?;
    if state.registry.get(id).is_none() {
        return Err(ApiError::not_found(format!("plugin `{id}` not found")));
    }
    if enable {
        let packages = crate::packages::enable_plugin(state, actor.actor_name(), id).await?;
        let suffix = if packages.is_empty() {
            String::new()
        } else {
            format!(" Installed package(s): {}.", packages.join(", "))
        };
        Ok(redirect_flash(
            "/system/plugins",
            "success",
            &format!("Plugin `{id}` enabled.{suffix}"),
        ))
    } else {
        let removed = crate::packages::disable_plugin(state, actor.actor_name(), id).await?;
        let suffix = if removed.is_empty() {
            String::new()
        } else {
            format!(" Removed package(s): {}.", removed.join(", "))
        };
        Ok(redirect_flash(
            "/system/plugins",
            "success",
            &format!("Plugin `{id}` disabled.{suffix}"),
        ))
    }
}

async fn plugin_enable(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    let result = plugin_toggle(&state, &actor, &id, true, &form).await;
    ui_result(&state, Some(&actor), result)
}

async fn plugin_disable(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    let result = plugin_toggle(&state, &actor, &id, false, &form).await;
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ backup / revisions

#[derive(Template)]
#[template(path = "system_backup.html")]
struct BackupTemplate {
    common: super::PageCommon,
    revisions: Vec<RevisionRow>,
    encrypted_files: Vec<String>,
}

struct RevisionRow {
    id: String,
    created_at: String,
    note: String,
    sha256_short: String,
}

async fn backup_page(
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
            "/system/backup",
            "Backups & Revisions",
            flash.as_ref(),
        );
        let revisions = state
            .store
            .list_revisions()?
            .into_iter()
            .map(|r| RevisionRow {
                sha256_short: r.sha256.chars().take(12).collect(),
                id: r.id,
                created_at: r.created_at,
                note: r.note,
            })
            .collect();
        let mut encrypted_files = Vec::new();
        let enc_dir = state.paths.root.join("var/db/opnrs/backups/encrypted");
        if let Ok(entries) = std::fs::read_dir(&enc_dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if name.ends_with(".opnrsbak") {
                        encrypted_files.push(name.to_string());
                    }
                }
            }
        }
        encrypted_files.sort();
        let tpl = BackupTemplate {
            common,
            revisions,
            encrypted_files,
        };
        Ok(render_template(StatusCode::OK, &tpl))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn backup_export(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        actor.require_admin()?;
        let cfg = state.config();
        state.audit_event(
            actor.actor_name(),
            "config.export",
            "config",
            AuditOutcome::Success,
        );
        let body = serde_json::to_string_pretty(&cfg).map_err(|e| {
            tracing::warn!(
                actor = actor.actor_name(),
                action = "config.export",
                target = "config",
                outcome = "failure",
                error = %e,
                "config export failed"
            );
            ApiError::internal(e.to_string())
        })?;
        tracing::info!(
            actor = actor.actor_name(),
            action = "config.export",
            target = "config",
            outcome = "success",
            "config export completed"
        );
        let mut response = (StatusCode::OK, body).into_response();
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        response.headers_mut().insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"opnrs-config.json\""),
        );
        Ok(response)
    })();
    ui_result(&state, Some(&actor), result)
}

async fn backup_rollback(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let target = sanitize_log_field(&id);
        let restored = state.store.load_revision(&id).map_err(|e| {
            let code = e.code();
            tracing::warn!(
                actor = %sanitize_log_field(actor.actor_name()),
                action = "config.rollback",
                target = %target,
                outcome = "failure",
                error_code = %code,
                "configuration rollback failed"
            );
            ApiError::from(e)
        })?;
        state.mutate_config(actor.actor_name(), "config.rollback", &id, None, |cfg| {
            *cfg = restored.clone();
            Ok(())
        })?;
        Ok(redirect_flash(
            "/system/backup",
            "success",
            &format!("Configuration rolled back to revision {id}. Apply changes to activate it."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn backup_import(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let text = form.get("config_json").cloned().unwrap_or_default();
        if text.len() > 1_000_000 {
            tracing::warn!(
                actor = actor.actor_name(),
                action = "config.import",
                target = "config",
                outcome = "failure",
                reason = "configuration import is too large",
                "config import rejected"
            );
            return Err(ApiError::bad_request("configuration import is too large"));
        }
        let candidate: Config = Config::from_json(&text).map_err(|e| {
            tracing::warn!(
                actor = actor.actor_name(),
                action = "config.import",
                target = "config",
                outcome = "failure",
                reason = "invalid configuration JSON",
                "config import rejected"
            );
            ApiError::bad_request(format!("invalid configuration JSON: {e}"))
        })?;
        state.mutate_config(actor.actor_name(), "config.import", "config", None, |cfg| {
            *cfg = candidate.clone();
            Ok(())
        })?;
        Ok(redirect_flash(
            "/system/backup",
            "success",
            "Configuration imported. Apply changes to activate it.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ audit

#[derive(Template)]
#[template(path = "system_audit.html")]
struct AuditTemplate {
    common: super::PageCommon,
    events: Vec<AuditRow>,
}

struct AuditRow {
    timestamp: String,
    actor: String,
    action: String,
    target: String,
    outcome: String,
    outcome_class: String,
    detail: String,
}

async fn audit_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        actor.require_admin()?;
        let flash = Flash::from_query(&q);
        let common = common_for(&state, &actor, "/system/audit", "Audit Log", flash.as_ref());
        let mut events = state.audit.read_recent(200)?;
        events.reverse();
        let events = events
            .into_iter()
            .take(200)
            .map(|e| AuditRow {
                timestamp: e.timestamp,
                actor: e.actor,
                action: e.action,
                target: e.target,
                outcome: match e.outcome {
                    AuditOutcome::Success => "success".into(),
                    AuditOutcome::Failure => "failure".into(),
                    AuditOutcome::Denied => "denied".into(),
                },
                outcome_class: match e.outcome {
                    AuditOutcome::Success => "badge-success".into(),
                    AuditOutcome::Failure => "badge-danger".into(),
                    AuditOutcome::Denied => "badge-warning".into(),
                },
                detail: e.detail.unwrap_or_default(),
            })
            .collect();
        let tpl = AuditTemplate { common, events };
        Ok(render_template(StatusCode::OK, &tpl))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ encrypted backups

async fn backup_encrypt(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    if let Err(e) = verify_form(&actor, &form) {
        return super::ui_error(&state, Some(&actor), &e);
    }
    if let Err(e) = actor.require_admin() {
        return super::ui_error(&state, Some(&actor), &e);
    }
    let passphrase = form_field(&form, "passphrase").trim().to_string();
    if passphrase.chars().count() < 8 || passphrase.chars().count() > 256 {
        return super::ui_error(
            &state,
            Some(&actor),
            &ApiError::bad_request("backup passphrase must be 8-256 characters"),
        );
    }
    let cfg = state.config();
    let plaintext = match serde_json::to_vec_pretty(&cfg) {
        Ok(v) => v,
        Err(_) => {
            return super::ui_error(
                &state,
                Some(&actor),
                &ApiError::internal("cannot serialize configuration"),
            )
        }
    };
    let encrypted = match tokio::task::spawn_blocking(move || {
        opnrs_runtime::backup::encrypt_backup(&plaintext, &passphrase)
    })
    .await
    {
        Ok(Ok(v)) => v,
        _ => {
            return super::ui_error(
                &state,
                Some(&actor),
                &ApiError::internal("backup encryption failed"),
            )
        }
    };
    let now = opnrs_auth::Clock::now_unix(state.clock.as_ref());
    let name = format!("backup-{now}.opnrsbak");
    let target = state
        .paths
        .root
        .join("var/db/opnrs/backups/encrypted")
        .join(&name);
    let write_result = (|| -> Result<(), String> {
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        opnrs_core::fs::atomic_write(&target, &encrypted, 0o600).map_err(|e| e.to_string())?;
        Ok(())
    })();
    if write_result.is_err() {
        return super::ui_error(
            &state,
            Some(&actor),
            &ApiError::internal("cannot store encrypted backup"),
        );
    }
    state.audit_event(
        actor.actor_name(),
        "config.backup.encrypt",
        &name,
        AuditOutcome::Success,
    );
    redirect_flash(
        "/system/backup",
        "success",
        &format!("Encrypted backup `{name}` created."),
    )
}

async fn backup_decrypt_import(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    if let Err(e) = verify_form(&actor, &form) {
        return super::ui_error(&state, Some(&actor), &e);
    }
    if let Err(e) = actor.require_admin() {
        return super::ui_error(&state, Some(&actor), &e);
    }
    let passphrase = form_field(&form, "passphrase").trim().to_string();
    let data = form_field(&form, "encrypted_data").trim().to_string();
    if passphrase.chars().count() < 8 || data.is_empty() {
        return super::ui_error(
            &state,
            Some(&actor),
            &ApiError::bad_request("passphrase and encrypted backup data are required"),
        );
    }
    use base64::Engine;
    let raw = match base64::engine::general_purpose::STANDARD.decode(data) {
        Ok(v) => v,
        Err(_) => {
            return super::ui_error(
                &state,
                Some(&actor),
                &ApiError::bad_request("backup data is not valid base64"),
            )
        }
    };
    let decrypted = match tokio::task::spawn_blocking(move || {
        opnrs_runtime::backup::decrypt_backup(&raw, &passphrase)
    })
    .await
    {
        Ok(Ok(v)) => v,
        _ => {
            state.audit_event(
                actor.actor_name(),
                "config.backup.decrypt",
                "config",
                AuditOutcome::Failure,
            );
            return super::ui_error(
                &state,
                Some(&actor),
                &ApiError::bad_request("cannot decrypt backup (wrong passphrase or corrupt data)"),
            );
        }
    };
    let text = match String::from_utf8(decrypted) {
        Ok(v) => v,
        Err(_) => {
            return super::ui_error(
                &state,
                Some(&actor),
                &ApiError::bad_request("decrypted backup is not UTF-8"),
            )
        }
    };
    let candidate = match Config::from_json(&text) {
        Ok(v) => v,
        Err(_) => {
            return super::ui_error(
                &state,
                Some(&actor),
                &ApiError::bad_request("decrypted backup is not a valid configuration"),
            )
        }
    };
    let should_apply = form.get("apply").map(String::as_str) == Some("1");
    if let Err(e) = state
        .replace_config_and_apply(
            actor.actor_name(),
            "config.backup.restore",
            "config",
            candidate,
            should_apply,
            None,
        )
        .await
    {
        return super::ui_error(&state, Some(&actor), &e);
    }
    state.audit_event(
        actor.actor_name(),
        "config.backup.decrypt",
        "config",
        AuditOutcome::Success,
    );
    if should_apply {
        redirect_flash(
            "/system/backup",
            "success",
            "Encrypted backup restored and applied.",
        )
    } else {
        redirect_flash(
            "/system/backup",
            "success",
            "Encrypted backup restored as a new revision. Apply changes when ready.",
        )
    }
}

// ------------------------------------------------------------------ password

#[derive(Template)]
#[template(path = "system_password.html")]
struct PasswordTemplate {
    common: super::PageCommon,
}

async fn password_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/system/password",
        "Change Password",
        flash.as_ref(),
    );
    render_template(StatusCode::OK, &PasswordTemplate { common })
}

async fn password_save(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = async {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        let Some(uid) = actor.user_id.clone() else {
            tracing::warn!(
                actor = actor.actor_name(),
                action = "password.change",
                outcome = "failure",
                reason = "password change requires a user session",
                "password change rejected"
            );
            return Err(ApiError::forbidden(
                "password change requires a user session",
            ));
        };
        let current = form.get("current_password").cloned().unwrap_or_default();
        let new_password = form.get("new_password").cloned().unwrap_or_default();
        let confirm = form.get("confirm_password").cloned().unwrap_or_default();
        if new_password != confirm {
            tracing::warn!(
                actor = actor.actor_name(),
                action = "password.change",
                outcome = "failure",
                reason = "new password and confirmation do not match",
                "password change rejected"
            );
            return Err(ApiError::bad_request(
                "new password and confirmation do not match",
            ));
        }
        let throttle_key = format!("password-change:{uid}");
        if let Some(retry_after_secs) = state.limiter.is_locked(&throttle_key) {
            return Err(ApiError::too_many_attempts(retry_after_secs));
        }
        let user = state
            .config_read(|c| c.users.iter().find(|u| u.id == uid).cloned())
            .ok_or_else(|| {
                tracing::warn!(
                    actor = actor.actor_name(),
                    action = "password.change",
                    outcome = "failure",
                    reason = "user not found",
                    "password change rejected"
                );
                ApiError::not_found("user not found")
            })?;
        let verified = state
            .verify_password_async(current.clone(), user.password_hash.clone())
            .await?;
        if !verified {
            state.limiter.record_failure(&throttle_key);
            tracing::warn!(
                actor = actor.actor_name(),
                action = "password.change",
                target = %user.username,
                outcome = "failure",
                reason = "current password is incorrect",
                "password change rejected"
            );
            return Err(ApiError::forbidden("current password is incorrect"));
        }
        state
            .policy
            .validate(&user.username, &new_password)
            .inspect_err(|e| {
                tracing::warn!(
                    actor = actor.actor_name(),
                    action = "password.change",
                    target = %user.username,
                    outcome = "failure",
                    reason = "new password rejected by policy",
                    code = %e.code(),
                    "password change rejected"
                );
            })?;
        let hash = state.hash_password_async(new_password.clone()).await?;
        state.limiter.record_success(&throttle_key);
        let username = user.username.clone();
        state.mutate_config(
            actor.actor_name(),
            "password.change",
            &username,
            None,
            |cfg| {
                let u = cfg
                    .users
                    .iter_mut()
                    .find(|u| u.id == uid)
                    .ok_or_else(|| ApiError::not_found("user not found"))?;
                u.password_hash = hash.clone();
                Ok(())
            },
        )?;
        state.sessions.revoke_all_for_user(&uid);
        Ok(redirect("/login"))
    }
    .await;
    ui_result(&state, Some(&actor), result)
}
