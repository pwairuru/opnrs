//! Public captive portal pages and session authorization flow.

use super::{form_field, new_login_csrf, parse_cookies, parse_form, render_template};
use crate::auth::{peer_ip, tokens_match, PeerAddr};
use crate::portal::PortalSession;
use crate::state::AppState;
use askama::Template;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use opnrs_auth::{authenticate_ldap, authenticate_radius, LdapError, RadiusError, Role};
use opnrs_core::crypto::constant_time_eq;
use opnrs_core::exec::CommandSpec;
use opnrs_services::captiveportal::{CaptivePortalConfig, PortalAuthMode, CAPTIVE_TABLE};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

pub const PORTAL_CSRF_COOKIE: &str = "opnrs_portal_csrf";

/// Return the portal configuration only when the plugin and portal feature
/// are both enabled. All public portal handlers must use this gate.
fn active_portal_config(state: &AppState) -> Option<CaptivePortalConfig> {
    let cfg = state.applied_config();
    if cfg.plugins.enabled.iter().any(|p| p == "captiveportal") && cfg.captiveportal.enabled {
        Some(cfg.captiveportal)
    } else {
        None
    }
}

/// Public routes merged into the main UI router and the dedicated portal
/// HTTP listener started by `opnrsd serve` when the portal is enabled.
pub fn public_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/portal", get(portal_page).post(portal_auth))
        .route("/portal/auth", post(portal_auth))
        .route("/portal/logout", post(portal_logout))
        .route("/portal/theme.css", get(portal_theme_css))
}

const PORTAL_BASE_CSS: &str = r#"
body.portal-layout-card,
body.portal-layout-split,
body.portal-layout-banner {
  background: var(--portal-bg);
}
body.portal-layout-banner #portal-card {
  border-top: 8px solid var(--portal-accent);
}
body.portal-layout-split .login-main {
  max-width: 960px;
  width: 100%;
}
body.portal-layout-split #portal-card {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  gap: 1.5rem;
  max-width: 900px;
}
body.portal-layout-split #portal-card .login-brand,
body.portal-layout-split #portal-card .login-subtitle,
body.portal-layout-split #portal-card .alert,
body.portal-layout-split #portal-card .form-help {
  grid-column: 1 / -1;
}
#portal-card .btn-primary {
  background: var(--portal-accent);
  border-color: var(--portal-accent);
}
.portal-method {
  margin-bottom: 1rem;
  padding-bottom: 1rem;
  border-bottom: 1px solid rgba(15, 23, 42, 0.08);
}
.portal-method:last-of-type {
  border-bottom: 0;
}
.portal-header,
.portal-footer {
  width: 100%;
  max-width: 960px;
  margin: 0 auto 1rem;
  text-align: center;
}
.portal-footer {
  margin: 1rem auto 0;
}
.portal-terms {
  margin-top: 1rem;
  font-size: 0.85rem;
  color: #475569;
  white-space: pre-wrap;
}
"#;

fn portal_theme_css_text(config: &CaptivePortalConfig) -> String {
    let mut css = format!(
        ":root {{\n  --portal-accent: {};\n  --portal-bg: {};\n}}\n",
        config.template.accent_color, config.template.background_color
    );
    css.push_str(PORTAL_BASE_CSS);
    if !config.template.custom_css.is_empty() {
        css.push('\n');
        css.push_str(&config.template.custom_css);
        css.push('\n');
    }
    css
}

async fn portal_theme_css(State(state): State<Arc<AppState>>) -> Response {
    let Some(config) = active_portal_config(&state) else {
        return (StatusCode::NOT_FOUND, "captive portal is disabled").into_response();
    };
    let mut response = (StatusCode::OK, portal_theme_css_text(&config)).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/css; charset=utf-8"),
    );
    response
}

#[derive(Template)]
#[template(path = "captive_portal.html")]
struct PortalTemplate {
    title: String,
    welcome: String,
    portal_title: String,
    layout: String,
    logo_url: Option<String>,
    header_html: String,
    footer_html: String,
    terms_text: String,
    success_text: String,
    client_ip: String,
    csrf_token: String,
    error: String,
    session: Option<PortalSessionView>,
    has_click_through: bool,
    has_password: bool,
    has_voucher: bool,
    has_local_users: bool,
    has_ldap: bool,
    has_active_directory: bool,
    has_radius: bool,
    has_any_method: bool,
}

struct PortalSessionView {
    identity: String,
    started: String,
    expires: String,
}

fn format_unix(ts: u64) -> String {
    chrono::DateTime::from_timestamp(ts as i64, 0)
        .map(|d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| ts.to_string())
}

/// The dedicated portal listener is plain HTTP, so portal cookies never get
/// the `Secure` attribute even when the admin UI has TLS enabled. Otherwise
/// browsers would refuse to send the CSRF cookie over the portal listener and
/// portal login would always fail its double-submit check. The cookie stays
/// HttpOnly and SameSite=Strict.
fn portal_cookie(csrf: &str) -> String {
    format!("{PORTAL_CSRF_COOKIE}={csrf}; Path=/; HttpOnly; SameSite=Strict; Max-Age=3600")
}

fn with_cookie(mut response: Response, cookie: &str) -> Response {
    if let Ok(v) = HeaderValue::from_str(cookie) {
        response.headers_mut().append(header::SET_COOKIE, v);
    }
    response
}

fn redirect(location: &str) -> Response {
    let mut res = (StatusCode::SEE_OTHER, "").into_response();
    if let Ok(v) = HeaderValue::from_str(location) {
        res.headers_mut().insert(header::LOCATION, v);
    }
    res
}

#[allow(clippy::too_many_arguments)]
fn render_portal(
    status: StatusCode,
    config: &CaptivePortalConfig,
    client_ip: Option<IpAddr>,
    csrf: &str,
    error: &str,
    session: Option<PortalSession>,
    cookie: Option<&str>,
) -> Response {
    let methods = config.effective_auth_methods();
    let has = |mode: PortalAuthMode| methods.contains(&mode);
    let has_any_method = !methods.is_empty();
    let tpl = PortalTemplate {
        title: config.title.clone(),
        welcome: config.welcome_text.clone(),
        portal_title: config.title.clone(),
        layout: config.template.layout.as_str().to_string(),
        logo_url: config.template.logo_url.clone(),
        header_html: config.template.header_html.clone(),
        footer_html: config.template.footer_html.clone(),
        terms_text: config.template.terms_text.clone(),
        success_text: config.template.success_text.clone(),
        client_ip: client_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "unknown".into()),
        csrf_token: csrf.to_string(),
        error: error.to_string(),
        session: session.map(|s| PortalSessionView {
            identity: s.identity,
            started: format_unix(s.started_at),
            expires: format_unix(s.expires_at),
        }),
        has_click_through: has(PortalAuthMode::ClickThrough),
        has_password: has(PortalAuthMode::Password),
        has_voucher: has(PortalAuthMode::Voucher),
        has_local_users: has(PortalAuthMode::LocalUsers),
        has_ldap: has(PortalAuthMode::Ldap),
        has_active_directory: has(PortalAuthMode::ActiveDirectory),
        has_radius: has(PortalAuthMode::Radius),
        has_any_method,
    };
    let response = render_template(status, &tpl);
    match cookie {
        Some(c) => with_cookie(response, c),
        None => response,
    }
}

async fn portal_page(
    State(state): State<Arc<AppState>>,
    peer: Option<Extension<PeerAddr>>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let Some(config) = active_portal_config(&state) else {
        return (StatusCode::NOT_FOUND, "captive portal is disabled").into_response();
    };
    let ip = peer.as_ref().and_then(|p| peer_ip(Some(p)));
    let csrf = new_login_csrf();
    let _ = expire_portal_sessions(&state).await;
    let session = ip.and_then(|ip| state.portal.touch(ip, state.clock.now_unix()));
    let error = q.get("error").map(String::as_str).unwrap_or("");
    let cookie = portal_cookie(&csrf);
    render_portal(
        StatusCode::OK,
        &config,
        ip,
        &csrf,
        error,
        session,
        Some(&cookie),
    )
}

enum MethodOutcome {
    Authorized {
        identity: String,
        voucher: Option<String>,
        timeout: Option<u64>,
    },
    Invalid(String),
    Unavailable,
}

async fn verify_portal_password_async(
    state: &Arc<AppState>,
    password: String,
    hash: String,
) -> bool {
    state
        .run_auth_task(std::time::Duration::from_secs(30), move |hasher| {
            hasher.verify(&password, &hash).unwrap_or(false)
        })
        .await
        .unwrap_or_default()
}

async fn authenticate_method(
    state: &Arc<AppState>,
    config: &CaptivePortalConfig,
    method: PortalAuthMode,
    form: &HashMap<String, String>,
    now: u64,
) -> MethodOutcome {
    match method {
        PortalAuthMode::ClickThrough => MethodOutcome::Authorized {
            identity: "click-through".into(),
            voucher: None,
            timeout: None,
        },
        PortalAuthMode::Password => {
            let password = form.get("password").cloned().unwrap_or_default();
            let hash = config.password_hash.clone().unwrap_or_default();
            let ok = if hash.is_empty() {
                false
            } else {
                verify_portal_password_async(state, password, hash).await
            };
            if ok {
                MethodOutcome::Authorized {
                    identity: "password".into(),
                    voucher: None,
                    timeout: None,
                }
            } else {
                MethodOutcome::Invalid("Invalid portal password.".into())
            }
        }
        PortalAuthMode::Voucher => {
            let code = form_field(form, "voucher").trim().to_string();
            let found = config.vouchers.iter().find(|v| {
                v.enabled
                    && !v.code.is_empty()
                    && constant_time_eq(v.code.as_bytes(), code.as_bytes())
                    && v.expires_at.map(|e| e > now).unwrap_or(true)
            });
            match found {
                Some(v) => MethodOutcome::Authorized {
                    identity: format!("voucher:{}", v.id),
                    voucher: Some(v.code.clone()),
                    timeout: v.session_timeout_secs.map(u64::from),
                },
                None => MethodOutcome::Invalid("Invalid or exhausted voucher code.".into()),
            }
        }
        PortalAuthMode::LocalUsers => {
            let username = form_field(form, "username").to_string();
            let password = form.get("password").cloned().unwrap_or_default();
            let users = state.config().users;
            // The public portal must never authenticate administrative or
            // write-capable accounts with a password-only oracle. Only
            // unprivileged viewer accounts may use local portal login.
            let user = users.iter().find(|u| {
                !u.disabled
                    && u.role == Role::Viewer
                    && !u.totp_enabled
                    && !username.is_empty()
                    && u.username.eq_ignore_ascii_case(&username)
            });
            let (hash, expected_match) = match user {
                Some(user) if !user.password_hash.is_empty() => (user.password_hash.clone(), true),
                _ => (state.dummy_hash().to_string(), false),
            };
            let verified = verify_portal_password_async(state, password, hash).await;
            let ok = expected_match && verified;
            if ok {
                let username = user.map(|u| u.username.clone()).unwrap_or(username);
                MethodOutcome::Authorized {
                    identity: username,
                    voucher: None,
                    timeout: None,
                }
            } else {
                MethodOutcome::Invalid("Invalid username or password.".into())
            }
        }
        PortalAuthMode::Ldap => {
            let ldap = config
                .ldap
                .clone()
                .filter(|cfg| cfg.enabled && !cfg.url.trim().is_empty());
            let Some(ldap) = ldap else {
                tracing::warn!(
                    backend = "ldap",
                    "captive portal LDAP backend is not configured"
                );
                return MethodOutcome::Unavailable;
            };
            let username = form_field(form, "username").to_string();
            let password = form.get("password").cloned().unwrap_or_default();
            let result = tokio::task::spawn_blocking(move || {
                authenticate_ldap(&ldap, &[], &username, &password)
            })
            .await;
            match result {
                Ok(Ok(outcome)) if outcome.authenticated => MethodOutcome::Authorized {
                    identity: format!("{} (ldap)", outcome.username),
                    voucher: None,
                    timeout: None,
                },
                Ok(Ok(_)) => MethodOutcome::Invalid("Invalid username or password.".into()),
                Ok(Err(LdapError::InvalidCredentials)) | Ok(Err(LdapError::NoSuchUser)) => {
                    MethodOutcome::Invalid("Invalid username or password.".into())
                }
                Ok(Err(err)) => {
                    tracing::warn!(
                        backend = "ldap",
                        error = %err,
                        "captive portal LDAP authentication unavailable"
                    );
                    MethodOutcome::Unavailable
                }
                Err(err) => {
                    tracing::warn!(
                        backend = "ldap",
                        error = %err,
                        "captive portal LDAP authentication task failed"
                    );
                    MethodOutcome::Unavailable
                }
            }
        }
        PortalAuthMode::ActiveDirectory => {
            let ad = config
                .active_directory
                .clone()
                .filter(|cfg| cfg.enabled && !cfg.url.trim().is_empty());
            let Some(ad) = ad else {
                tracing::warn!(
                    backend = "active_directory",
                    "captive portal Active Directory backend is not configured"
                );
                return MethodOutcome::Unavailable;
            };
            let username = form_field(form, "username").to_string();
            let password = form.get("password").cloned().unwrap_or_default();
            let result = tokio::task::spawn_blocking(move || {
                authenticate_ldap(&ad, &[], &username, &password)
            })
            .await;
            match result {
                Ok(Ok(outcome)) if outcome.authenticated => MethodOutcome::Authorized {
                    identity: format!("{} (active directory)", outcome.username),
                    voucher: None,
                    timeout: None,
                },
                Ok(Ok(_)) => MethodOutcome::Invalid("Invalid username or password.".into()),
                Ok(Err(LdapError::InvalidCredentials)) | Ok(Err(LdapError::NoSuchUser)) => {
                    MethodOutcome::Invalid("Invalid username or password.".into())
                }
                Ok(Err(err)) => {
                    tracing::warn!(
                        backend = "active_directory",
                        error = %err,
                        "captive portal Active Directory authentication unavailable"
                    );
                    MethodOutcome::Unavailable
                }
                Err(err) => {
                    tracing::warn!(
                        backend = "active_directory",
                        error = %err,
                        "captive portal Active Directory authentication task failed"
                    );
                    MethodOutcome::Unavailable
                }
            }
        }
        PortalAuthMode::Radius => {
            let radius = config
                .radius
                .clone()
                .filter(|cfg| cfg.enabled && !cfg.server.trim().is_empty());
            let Some(radius) = radius else {
                tracing::warn!(
                    backend = "radius",
                    "captive portal RADIUS backend is not configured"
                );
                return MethodOutcome::Unavailable;
            };
            let username = form_field(form, "username").to_string();
            let password = form.get("password").cloned().unwrap_or_default();
            let result = tokio::task::spawn_blocking(move || {
                authenticate_radius(&radius, &[], &username, &password)
            })
            .await;
            match result {
                Ok(Ok(outcome)) if outcome.authenticated => MethodOutcome::Authorized {
                    identity: format!("{} (radius)", outcome.username),
                    voucher: None,
                    timeout: None,
                },
                Ok(Ok(_)) => MethodOutcome::Invalid("Invalid username or password.".into()),
                Ok(Err(RadiusError::Rejected)) | Ok(Err(RadiusError::Challenge)) => {
                    MethodOutcome::Invalid("Invalid username or password.".into())
                }
                Ok(Err(err)) => {
                    tracing::warn!(
                        backend = "radius",
                        error = %err,
                        "captive portal RADIUS authentication unavailable"
                    );
                    MethodOutcome::Unavailable
                }
                Err(err) => {
                    tracing::warn!(
                        backend = "radius",
                        error = %err,
                        "captive portal RADIUS authentication task failed"
                    );
                    MethodOutcome::Unavailable
                }
            }
        }
    }
}

async fn portal_auth(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    peer: Option<Extension<PeerAddr>>,
    body: String,
) -> Response {
    let Some(config) = active_portal_config(&state) else {
        return (StatusCode::NOT_FOUND, "captive portal is disabled").into_response();
    };
    let _ = expire_portal_sessions(&state).await;
    let form = parse_form(&body);
    let ip = match peer.as_ref().and_then(|p| peer_ip(Some(p))) {
        Some(ip) => ip,
        None => {
            return render_portal(
                StatusCode::BAD_REQUEST,
                &config,
                None,
                form_field(&form, "_csrf"),
                "Cannot determine client address.",
                None,
                None,
            )
        }
    };
    let cookies = parse_cookies(&headers);
    let cookie_csrf = cookies.get(PORTAL_CSRF_COOKIE).cloned().unwrap_or_default();
    let form_csrf = form_field(&form, "_csrf");
    if !tokens_match(form_csrf, &cookie_csrf) {
        let fresh = new_login_csrf();
        let cookie = portal_cookie(&fresh);
        return render_portal(
            StatusCode::BAD_REQUEST,
            &config,
            Some(ip),
            &fresh,
            "Your session expired. Please try again.",
            None,
            Some(&cookie),
        );
    }
    let now = state.clock.now_unix();
    let limiter_key = format!("portal:{}", ip);
    if let Some(retry) = state.limiter.is_locked(&limiter_key) {
        return render_portal(
            StatusCode::TOO_MANY_REQUESTS,
            &config,
            Some(ip),
            form_csrf,
            &format!("Too many failed attempts. Try again in {retry} seconds."),
            None,
            None,
        );
    }

    let methods = config.effective_auth_methods();
    let method_raw = form
        .get("method")
        .map(|value| value.trim().to_string())
        .unwrap_or_default();
    let selected = if method_raw.is_empty() {
        match methods.first().copied() {
            Some(mode) => mode,
            None => config.auth_mode,
        }
    } else {
        match PortalAuthMode::parse(&method_raw) {
            Some(mode) if methods.contains(&mode) => mode,
            Some(_) => {
                let fresh = new_login_csrf();
                let cookie = portal_cookie(&fresh);
                return render_portal(
                    StatusCode::BAD_REQUEST,
                    &config,
                    Some(ip),
                    &fresh,
                    "Authentication method is not enabled.",
                    None,
                    Some(&cookie),
                );
            }
            None => {
                let fresh = new_login_csrf();
                let cookie = portal_cookie(&fresh);
                return render_portal(
                    StatusCode::BAD_REQUEST,
                    &config,
                    Some(ip),
                    &fresh,
                    "Invalid authentication method.",
                    None,
                    Some(&cookie),
                );
            }
        }
    };

    let outcome = authenticate_method(&state, &config, selected, &form, now).await;
    let (identity, voucher_opt, timeout) = match outcome {
        MethodOutcome::Authorized {
            identity,
            voucher,
            timeout,
        } => (
            identity,
            voucher,
            timeout.unwrap_or(config.session_timeout_secs as u64),
        ),
        MethodOutcome::Invalid(message) => {
            state.limiter.record_failure(&limiter_key);
            let fresh = new_login_csrf();
            let cookie = portal_cookie(&fresh);
            return render_portal(
                StatusCode::UNAUTHORIZED,
                &config,
                Some(ip),
                &fresh,
                &message,
                None,
                Some(&cookie),
            );
        }
        MethodOutcome::Unavailable => {
            let fresh = new_login_csrf();
            let cookie = portal_cookie(&fresh);
            return render_portal(
                StatusCode::SERVICE_UNAVAILABLE,
                &config,
                Some(ip),
                &fresh,
                "Authentication service unavailable",
                None,
                Some(&cookie),
            );
        }
    };

    state.limiter.record_success(&limiter_key);
    let spec = CommandSpec::new("pfctl").args(["-t", CAPTIVE_TABLE, "-T", "add", &ip.to_string()]);
    let st = state.clone();
    let pf_result = tokio::task::spawn_blocking(move || st.executor.execute(&spec)).await;
    let pf_ok = match pf_result {
        Ok(Ok(out)) => out.success(),
        _ => false,
    };
    if !pf_ok {
        return render_portal(
            StatusCode::BAD_GATEWAY,
            &config,
            Some(ip),
            form_csrf,
            "Could not authorize your device. Contact the administrator.",
            None,
            None,
        );
    }
    let idle_timeout = u64::from(config.idle_timeout_secs);
    let session = if let Some(code) = voucher_opt.as_deref() {
        let max_clients = config
            .vouchers
            .iter()
            .find(|v| v.code == code)
            .map(|v| v.max_clients)
            .unwrap_or(1);
        state.portal.authorize_voucher_limited(
            ip,
            identity.clone(),
            code,
            max_clients,
            now,
            timeout,
            idle_timeout,
        )
    } else {
        Some(state.portal.authorize_with_idle(
            ip,
            identity.clone(),
            None,
            now,
            timeout,
            idle_timeout,
        ))
    };
    let Some(session) = session else {
        // The atomic voucher check found the limit exhausted after the PF
        // table add. Release the just-added table entry (queued for retry if
        // the command fails) and reject the request.
        let _ = remove_pf_table_entry(&state, ip).await;
        let fresh = new_login_csrf();
        let cookie = portal_cookie(&fresh);
        return render_portal(
            StatusCode::UNAUTHORIZED,
            &config,
            Some(ip),
            &fresh,
            "Invalid or exhausted voucher code.",
            None,
            Some(&cookie),
        );
    };
    if selected == PortalAuthMode::Radius {
        let acct_state = state.clone();
        let acct_identity = session.identity.clone();
        let acct_session = session.id.clone();
        tokio::spawn(async move {
            crate::radius_acct::portal_start(&acct_state, &acct_identity, &acct_session, ip).await;
        });
    }
    state.audit_event(
        &format!("portal:{ip}"),
        "captiveportal.authorize",
        &identity,
        opnrs_core::AuditOutcome::Success,
    );
    tracing::info!(
        client = %ip,
        identity = %identity,
        method = selected.as_str(),
        session = %session.id,
        expires_at = session.expires_at,
        "captive portal client authorized"
    );
    let cookie = portal_cookie(form_csrf);
    let target = match &config.redirect_url {
        Some(url) if !url.is_empty() => url.clone(),
        _ => "/portal".to_string(),
    };
    let response = render_portal(
        StatusCode::OK,
        &config,
        Some(ip),
        form_csrf,
        "",
        Some(session),
        Some(&cookie),
    );
    if target == "/portal" {
        response
    } else {
        let mut r = redirect(&target);
        if let Some(c) = response.headers().get(header::SET_COOKIE).cloned() {
            r.headers_mut().append(header::SET_COOKIE, c);
        }
        r
    }
}

async fn portal_logout(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    peer: Option<Extension<PeerAddr>>,
    body: String,
) -> Response {
    let Some(config) = active_portal_config(&state) else {
        return (StatusCode::NOT_FOUND, "captive portal is disabled").into_response();
    };
    let _ = expire_portal_sessions(&state).await;
    let form = parse_form(&body);
    let cookies = parse_cookies(&headers);
    let cookie_csrf = cookies.get(PORTAL_CSRF_COOKIE).cloned().unwrap_or_default();
    let form_csrf = form_field(&form, "_csrf");
    if !tokens_match(form_csrf, &cookie_csrf) {
        let fresh = new_login_csrf();
        let cookie = portal_cookie(&fresh);
        return render_portal(
            StatusCode::BAD_REQUEST,
            &config,
            peer.as_ref().and_then(|p| peer_ip(Some(p))),
            &fresh,
            "Invalid logout request.",
            None,
            Some(&cookie),
        );
    }
    let ip = peer.as_ref().and_then(|p| peer_ip(Some(p)));
    if let Some(ip) = ip {
        if let Some(session) = state.portal.remove_ip(ip) {
            let now = state.clock.now_unix();
            let acct_state = state.clone();
            let acct_identity = session.identity.clone();
            let acct_session = session.id.clone();
            let acct_ip = session.ip;
            let seconds = now.saturating_sub(session.started_at) as u32;
            tokio::spawn(async move {
                crate::radius_acct::portal_stop(
                    &acct_state,
                    &acct_identity,
                    &acct_session,
                    acct_ip,
                    seconds,
                )
                .await;
            });
        }
        let removed = remove_pf_table_entry(&state, ip).await;
        state.audit_event(
            &format!("portal:{ip}"),
            "captiveportal.logout",
            &ip.to_string(),
            if removed {
                opnrs_core::AuditOutcome::Success
            } else {
                opnrs_core::AuditOutcome::Failure
            },
        );
    }
    let fresh = new_login_csrf();
    let cookie = portal_cookie(&fresh);
    let message = if config.template.logged_out_text.trim().is_empty() {
        "You have been signed out.".to_string()
    } else {
        config.template.logged_out_text.clone()
    };
    render_portal(
        StatusCode::OK,
        &config,
        ip,
        &fresh,
        &message,
        None,
        Some(&cookie),
    )
}

/// Execute one `pfctl -t opnrs_cp_authed -T delete <ip>` command.
async fn delete_pf_table_entry(state: &Arc<AppState>, ip: IpAddr) -> bool {
    let spec =
        CommandSpec::new("pfctl").args(["-t", CAPTIVE_TABLE, "-T", "delete", &ip.to_string()]);
    let st = state.clone();
    tokio::task::spawn_blocking(move || st.executor.execute(&spec))
        .await
        .ok()
        .and_then(|r| r.ok())
        .map(|o| o.success())
        .unwrap_or(false)
}

/// Remove a client address from the PF authorized table. On failure the
/// deletion is queued in `PortalState` and retried by `expire_portal_sessions`
/// so a failed `pfctl` run can never leave an expired client authorized
/// permanently. Returns true when the table deletion command succeeded.
pub(crate) async fn remove_pf_table_entry(state: &Arc<AppState>, ip: IpAddr) -> bool {
    let ok = delete_pf_table_entry(state, ip).await;
    if !ok {
        state.portal.queue_pending_delete(ip);
        tracing::warn!(client = %ip, "failed to remove captive portal pf table entry; queued for retry");
    }
    ok
}

/// Expire portal sessions and remove their addresses from the pf table. Failed
/// deletions stay queued in `PortalState` and are retried on later ticks.
pub async fn expire_portal_sessions(state: &Arc<AppState>) -> usize {
    let now = state.clock.now_unix();
    let expired = state.portal.expire(now);
    for session in &expired.sessions {
        let acct_state = state.clone();
        let acct_identity = session.identity.clone();
        let acct_session = session.id.clone();
        let acct_ip = session.ip;
        let seconds = now.saturating_sub(session.started_at) as u32;
        tokio::spawn(async move {
            crate::radius_acct::portal_stop(
                &acct_state,
                &acct_identity,
                &acct_session,
                acct_ip,
                seconds,
            )
            .await;
        });
    }
    let mut ips = expired.removed_ips;
    for ip in state.portal.take_pending_deletes() {
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    let mut count = 0usize;
    for ip in ips {
        // If the client re-authorized after an earlier failed delete, keep the
        // fresh table entry instead of deleting it.
        if state.portal.has_ip(ip) {
            continue;
        }
        if delete_pf_table_entry(state, ip).await {
            count += 1;
            tracing::info!(client = %ip, "captive portal session expired and pf table entry removed");
        } else {
            state.portal.queue_pending_delete(ip);
            tracing::warn!(client = %ip, "failed to remove expired captive portal pf table entry; queued for retry");
        }
    }
    count
}

/// Attach defensive headers to responses from the dedicated portal listener.
async fn portal_security_headers(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; img-src 'self' https: http: data:; style-src 'self'; script-src 'none'; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("geolocation=(), microphone=(), camera=(), payment=(), usb=()"),
    );
    headers.remove(header::SERVER);
    headers.remove("x-powered-by");
    response
}

/// Build the dedicated plain-HTTP portal listener router.
pub fn portal_listener_router(state: Arc<AppState>) -> Router {
    Router::new()
        .merge(public_routes())
        .route("/static/app.css", get(portal_css))
        .route("/static/app.js", get(portal_js))
        .route("/static/logo.svg", get(portal_logo))
        .route("/static/favicon.svg", get(portal_favicon))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::request_log,
        ))
        .layer(axum::middleware::from_fn(portal_security_headers))
        .with_state(state)
}

async fn portal_css() -> Response {
    static_asset(super::APP_CSS, "text/css; charset=utf-8")
}
async fn portal_js() -> Response {
    static_asset(super::APP_JS, "application/javascript; charset=utf-8")
}
async fn portal_logo() -> Response {
    static_asset(super::LOGO_SVG, "image/svg+xml")
}
async fn portal_favicon() -> Response {
    static_asset(super::FAVICON_SVG, "image/svg+xml")
}

fn static_asset(body: &'static str, content_type: &'static str) -> Response {
    let mut response = (StatusCode::OK, body).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
}
