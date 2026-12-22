//! Web authentication glue: cookies, actors, bearer tokens, login and CSRF checks.

use crate::error::ApiError;
use crate::state::AppState;
use axum::http::{header, HeaderMap};
use axum::Extension;
use opnrs_auth::{
    authenticate_external, verify_api_token, verify_csrf, verify_user_totp_step, AuthBackendError,
    AuthConfig, CreatedSession, Role, Session, User,
};
use opnrs_core::crypto::{constant_time_eq, random_token, sha256_hex};
use opnrs_core::Id;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

pub const SESSION_COOKIE: &str = "opnrs_session";
pub const LOGIN_CSRF_COOKIE: &str = "opnrs_csrf";
pub const CSRF_HEADER: &str = "x-csrf-token";

/// Connection peer address captured from request extensions by the request
/// logging middleware when the server exposes `ConnectInfo<SocketAddr>` data.
/// Login and logout events include this address as the `peer` field when it is
/// present.
#[derive(Debug, Clone)]
pub struct PeerAddr(pub String);

tokio::task_local! {
    static REQUEST_PEER: Option<String>;
}

/// Run a request future with its connection peer address visible to audit
/// event helpers in this task.
pub async fn scope_request_peer<F: std::future::Future>(peer: Option<String>, fut: F) -> F::Output {
    REQUEST_PEER.scope(peer, fut).await
}

/// Connection peer captured by the request logging middleware for the current
/// request task, when one is available.
pub fn current_request_peer() -> Option<String> {
    REQUEST_PEER.try_with(|peer| peer.clone()).ok().flatten()
}

/// Parse the connection peer address extension into an IP address.
pub fn peer_ip(peer: Option<&Extension<PeerAddr>>) -> Option<std::net::IpAddr> {
    let raw = peer.map(|Extension(addr)| addr.0.as_str())?;
    if let Ok(sock) = raw.parse::<std::net::SocketAddr>() {
        return Some(sock.ip());
    }
    raw.parse::<std::net::IpAddr>().ok()
}

/// Return the peer address for a log field, or `"-"` when connection metadata
/// was not attached to the request.
pub fn peer_label(peer: &Option<Extension<PeerAddr>>) -> &str {
    peer.as_ref()
        .map(|Extension(addr)| addr.0.as_str())
        .unwrap_or("-")
}

/// Prepare an untrusted value for a log field by trimming surrounding
/// whitespace, replacing control characters with `?`, and capping length at
/// 128 characters. This keeps one value on a single log line and limits log
/// size when request data is attacker-controlled. It must never be used to
/// format secrets for logs.
pub fn sanitize_log_field(value: &str) -> String {
    value
        .trim()
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(128)
        .collect()
}

/// Prepare a user-supplied login name for a log field. This is shorthand for
/// [`sanitize_log_field`].
pub fn safe_login_name(username: &str) -> String {
    sanitize_log_field(username)
}

/// How the current request authenticated.
#[derive(Debug, Clone)]
pub enum AuthVia {
    Session(Session),
    Token { token_id: Id },
}

/// Authenticated principal for a request.
#[derive(Debug, Clone)]
pub struct AuthActor {
    pub user_id: Option<Id>,
    pub username: String,
    pub role: Role,
    pub via: AuthVia,
    /// Optional per-section page restrictions. Empty means role defaults.
    pub permissions: Vec<String>,
}

impl AuthActor {
    pub fn is_token(&self) -> bool {
        matches!(self.via, AuthVia::Token { .. })
    }

    pub fn actor_name(&self) -> &str {
        &self.username
    }

    pub fn csrf_token(&self) -> Option<&str> {
        match &self.via {
            AuthVia::Session(s) => Some(&s.csrf_token),
            AuthVia::Token { .. } => None,
        }
    }

    /// Granular page/section access. Administrators always keep full access
    /// so the appliance cannot lock itself out; an empty permission list keeps
    /// the role's default access to every section.
    pub fn allows_section(&self, section: &str) -> bool {
        if self.role == Role::Admin || self.permissions.is_empty() {
            return true;
        }
        self.permissions.iter().any(|p| p == section)
    }

    pub fn require_section(&self, section: &str) -> Result<(), ApiError> {
        if self.allows_section(section) {
            Ok(())
        } else {
            tracing::warn!(
                actor = %self.username,
                role = %self.role,
                section = section,
                "authorization denied: section privilege required"
            );
            Err(ApiError::forbidden(format!(
                "insufficient privileges for the {section} section"
            )))
        }
    }

    pub fn require_write(&self) -> Result<(), ApiError> {
        if self.role.can_write() {
            Ok(())
        } else {
            tracing::warn!(
                actor = %self.username,
                role = %self.role,
                "authorization denied: write access required"
            );
            Err(ApiError::forbidden(
                "insufficient privileges for this operation",
            ))
        }
    }

    pub fn require_admin(&self) -> Result<(), ApiError> {
        if self.role.can_manage_users() {
            Ok(())
        } else {
            tracing::warn!(
                actor = %self.username,
                role = %self.role,
                "authorization denied: administrator privileges required"
            );
            Err(ApiError::forbidden("administrator privileges required"))
        }
    }
}

/// Parse all `Cookie:` request headers into a map (last value wins).
pub fn parse_cookies(headers: &HeaderMap) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for value in headers.get_all(header::COOKIE).iter() {
        let Ok(text) = value.to_str() else { continue };
        for pair in text.split(';') {
            if let Some((name, val)) = pair.trim().split_once('=') {
                let name = name.trim();
                if name.is_empty() {
                    continue;
                }
                out.insert(name.to_string(), val.trim().trim_matches('"').to_string());
            }
        }
    }
    out
}

/// Whether cookies should carry the `Secure` attribute.
pub fn cookies_secure(state: &AppState) -> bool {
    state.config_read(|c| c.web.tls.is_enabled() || c.web.secure_cookies)
}

fn cookie_attrs(secure: bool) -> String {
    if secure {
        "; Secure".to_string()
    } else {
        String::new()
    }
}

/// `Set-Cookie` value for a freshly created session.
pub fn session_cookie(state: &AppState, token: &str) -> String {
    let max_age = state.config_read(|c| c.web.session_absolute_timeout_secs);
    format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{}",
        cookie_attrs(cookies_secure(state))
    )
}

pub fn clear_session_cookie(state: &AppState) -> String {
    format!(
        "{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}",
        cookie_attrs(cookies_secure(state))
    )
}

/// `Set-Cookie` value for the login form CSRF double-submit token.
pub fn login_csrf_cookie(state: &AppState, token: &str) -> String {
    format!(
        "{LOGIN_CSRF_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=600{}",
        cookie_attrs(cookies_secure(state))
    )
}

pub fn clear_login_csrf_cookie(state: &AppState) -> String {
    format!(
        "{LOGIN_CSRF_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}",
        cookie_attrs(cookies_secure(state))
    )
}

pub fn new_login_csrf() -> String {
    random_token(24)
}

/// Resolve the authenticated principal from an `Authorization: Bearer` token
/// or the session cookie. Returns `None` when unauthenticated or invalid.
pub fn authenticate(state: &AppState, headers: &HeaderMap) -> Option<AuthActor> {
    if let Some(value) = headers.get(header::AUTHORIZATION) {
        let Ok(text) = value.to_str() else {
            tracing::debug!("authorization rejected: header is not valid UTF-8");
            return None;
        };
        let Some(raw) = text.strip_prefix("Bearer ").map(str::trim) else {
            tracing::debug!("authorization rejected: expected Bearer token");
            return None;
        };
        if raw.is_empty() {
            tracing::debug!("authorization rejected: empty bearer token");
            return None;
        }
        let now = state.clock.now_unix();
        let found = state.config_read(|cfg| verify_api_token(raw, &cfg.api_tokens, now).cloned());
        let actor = found.map(|token| AuthActor {
            user_id: None,
            username: format!("token:{}", token.name),
            role: token.role,
            via: AuthVia::Token { token_id: token.id },
            permissions: Vec::new(),
        });
        if actor.is_none() {
            tracing::debug!("authorization rejected: unknown, expired or disabled API token");
        }
        return actor;
    }

    let cookies = parse_cookies(headers);
    let raw = cookies.get(SESSION_COOKIE)?;
    let Some(session) = state.sessions.validate(raw) else {
        tracing::debug!("session cookie rejected: unknown or expired session");
        return None;
    };
    if session.external {
        let allowed = state.config_read(|cfg| {
            cfg.plugins.enabled.iter().any(|p| p == "aaa")
                && cfg.aaa.enabled
                && (cfg.aaa.ldap.as_ref().is_some_and(|l| l.enabled)
                    || cfg.aaa.radius.as_ref().is_some_and(|r| r.enabled))
        });
        if !allowed {
            tracing::debug!(
                username = %session.username,
                "session revoked: external AAA is disabled or has no active backend"
            );
            state.sessions.revoke(raw);
            return None;
        }
        return Some(AuthActor {
            user_id: Some(session.user_id.clone()),
            username: session.username.clone(),
            role: session.role,
            via: AuthVia::Session(session),
            permissions: Vec::new(),
        });
    }
    // Confirm the backing user still exists, is enabled and use its current role.
    let user: Option<User> = state.config_read(|cfg| {
        cfg.users
            .iter()
            .find(|u| u.id == session.user_id)
            .filter(|u| !u.disabled)
            .cloned()
    });
    let Some(user) = user else {
        tracing::debug!(
            username = %session.username,
            "session revoked: backing user is missing or disabled"
        );
        state.sessions.revoke(raw);
        return None;
    };
    Some(AuthActor {
        user_id: Some(user.id.clone()),
        username: user.username.clone(),
        role: user.role,
        permissions: user.permissions.clone(),
        via: AuthVia::Session(Session {
            role: user.role,
            username: user.username,
            ..session
        }),
    })
}

/// Check CSRF protection for an API request from a cookie session. API token
/// requests are exempt because they do not rely on ambient browser credentials.
pub fn check_api_csrf(actor: &AuthActor, headers: &HeaderMap) -> Result<(), ApiError> {
    match &actor.via {
        AuthVia::Token { .. } => Ok(()),
        AuthVia::Session(session) => {
            let provided = headers
                .get(CSRF_HEADER)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !provided.is_empty() && verify_csrf(session, provided) {
                Ok(())
            } else {
                tracing::warn!(
                    actor = %actor.actor_name(),
                    "API CSRF check failed"
                );
                Err(ApiError::csrf())
            }
        }
    }
}

/// Check CSRF protection for an HTML form submission (`_csrf` hidden field).
pub fn check_form_csrf(actor: &AuthActor, form_token: &str) -> Result<(), ApiError> {
    match &actor.via {
        AuthVia::Token { .. } => Ok(()),
        AuthVia::Session(session) => {
            if !form_token.is_empty() && verify_csrf(session, form_token) {
                Ok(())
            } else {
                tracing::warn!(
                    actor = %actor.actor_name(),
                    "form CSRF check failed"
                );
                Err(ApiError::csrf())
            }
        }
    }
}

/// Constant-time comparison used by the login form double-submit check.
pub fn tokens_match(a: &str, b: &str) -> bool {
    !a.is_empty() && constant_time_eq(a.as_bytes(), b.as_bytes())
}

/// Outcome of a login attempt.
#[allow(clippy::large_enum_variant)]
pub enum LoginOutcome {
    Success {
        session: CreatedSession,
        user: User,
    },
    Locked {
        retry_after_secs: u64,
    },
    /// Password verified; a TOTP code is required.
    OtpRequired,
    Invalid,
}

/// Maximum login username length accepted before limiter/audit handling.
pub const MAX_LOGIN_USERNAME_CHARS: usize = 128;

/// Attempt a username/password login with throttling and timing equalization.
pub fn attempt_login(state: &AppState, username: &str, password: &str) -> LoginOutcome {
    attempt_login_with_otp(state, username, password, None)
}

fn external_login(
    aaa: &AuthConfig,
    username: &str,
    password: &str,
) -> Option<Result<opnrs_auth::ExternalAuthResult, AuthBackendError>> {
    if !aaa.enabled {
        return None;
    }
    let result = authenticate_external(aaa, username, password);
    match result {
        Ok(r) => Some(Ok(r)),
        Err(AuthBackendError::Disabled) => None,
        Err(e) => Some(Err(e)),
    }
}

/// Attempt a login with an optional TOTP code and optional LDAP/RADIUS AAA
/// backend fallback (when the AAA plugin and configuration are enabled).
pub fn attempt_login_with_otp(
    state: &AppState,
    username: &str,
    password: &str,
    otp: Option<&str>,
) -> LoginOutcome {
    attempt_login_with_otp_and_peer(state, username, password, otp, None)
}

/// Run the blocking password hashing and AAA network calls on a dedicated
/// worker thread with a timeout so unauthenticated requests cannot stall the
/// async HTTP runtime.
pub fn precheck_login_lockout(
    state: &AppState,
    username: &str,
    peer: Option<IpAddr>,
) -> Option<LoginOutcome> {
    let username_clean = username.trim();
    if username_clean.chars().count() > MAX_LOGIN_USERNAME_CHARS
        || username_clean.chars().any(char::is_control)
    {
        return None;
    }
    if let Some(peer_key) = peer.map(|ip| format!("peer:{ip}")) {
        if let Some(retry_after_secs) = state.login_peer_limiter.is_locked(&peer_key) {
            return Some(LoginOutcome::Locked { retry_after_secs });
        }
    }
    let key = format!(
        "user:{}",
        sha256_hex(username_clean.to_ascii_lowercase().as_bytes())
    );
    if let Some(retry_after_secs) = state.limiter.is_locked(&key) {
        return Some(LoginOutcome::Locked { retry_after_secs });
    }
    let (aaa_active, user_exists) = state.config_read(|cfg| {
        (
            cfg.plugins.enabled.iter().any(|p| p == "aaa") && cfg.aaa.enabled,
            cfg.users.iter().any(|u| u.username == username_clean),
        )
    });
    if !user_exists && !aaa_active {
        if let Some(retry_after_secs) = state.login_global_limiter.is_locked("global:login") {
            return Some(LoginOutcome::Locked { retry_after_secs });
        }
    }
    None
}

pub async fn attempt_login_with_otp_async(
    state: Arc<AppState>,
    username: String,
    password: String,
    otp: Option<String>,
    peer: Option<IpAddr>,
) -> LoginOutcome {
    // Reject already locked identities/peers before queuing expensive hashing
    // or AAA network work, then bound concurrent attempts with the shared auth
    // semaphore.
    if let Some(outcome) = precheck_login_lockout(&state, &username, peer) {
        return outcome;
    }
    let st = state.clone();
    match state
        .run_auth_task(std::time::Duration::from_secs(120), move |_hasher| {
            attempt_login_with_otp_and_peer(&st, &username, &password, otp.as_deref(), peer)
        })
        .await
    {
        Ok(outcome) => outcome,
        Err(e) => {
            tracing::warn!(code = %e.code, "login worker task failed or timed out");
            LoginOutcome::Invalid
        }
    }
}

/// Attempt a login with an optional TOTP code, optional peer IP for extra
/// rate limiting, and LDAP/RADIUS AAA fallback.
pub fn attempt_login_with_otp_and_peer(
    state: &AppState,
    username: &str,
    password: &str,
    otp: Option<&str>,
    peer: Option<IpAddr>,
) -> LoginOutcome {
    let username_clean = username.trim();
    let peer_key = peer.map(|ip| format!("peer:{ip}"));
    let global_key = "global:login";
    if let Some(retry_after_secs) = peer_key
        .as_deref()
        .and_then(|k| state.login_peer_limiter.is_locked(k))
    {
        tracing::debug!(
            username = %safe_login_name(username_clean),
            retry_after_secs,
            "login attempt refused while peer locked"
        );
        return LoginOutcome::Locked { retry_after_secs };
    }
    if username_clean.chars().count() > MAX_LOGIN_USERNAME_CHARS
        || username_clean.chars().any(char::is_control)
    {
        if let Some(peer_key) = &peer_key {
            state.login_peer_limiter.record_failure(peer_key);
        }
        state.login_global_limiter.record_failure(global_key);
        tracing::debug!(
            username = %safe_login_name(username_clean),
            "login rejected: invalid username"
        );
        return LoginOutcome::Invalid;
    }
    let key = format!(
        "user:{}",
        sha256_hex(username_clean.to_ascii_lowercase().as_bytes())
    );
    if let Some(retry_after_secs) = state.limiter.is_locked(&key) {
        tracing::debug!(
            username = %safe_login_name(username_clean),
            retry_after_secs,
            "login attempt refused while locked"
        );
        return LoginOutcome::Locked { retry_after_secs };
    }
    let record_failure = || {
        state.limiter.record_failure(&key);
        if let Some(peer_key) = &peer_key {
            state.login_peer_limiter.record_failure(peer_key);
        }
        state.login_global_limiter.record_failure(global_key);
    };
    let record_success = || {
        // Only clear the authenticated account's own failure window. Clearing
        // the shared peer key here would let one valid low-privilege login
        // reset peer throttling for a distributed username probe.
        state.limiter.record_success(&key);
    };

    let aaa = state.config_read(|cfg| cfg.aaa.clone());
    let plugin_active = state.config_read(|cfg| cfg.plugins.enabled.iter().any(|p| p == "aaa"));
    let aaa_active = plugin_active && aaa.enabled;
    let local_allowed = !aaa_active || aaa.fallback_to_local;
    let user = if local_allowed {
        state.config_read(|cfg| {
            cfg.users
                .iter()
                .find(|u| u.username == username_clean)
                .cloned()
        })
    } else {
        None
    };
    // The global limiter only throttles unauthenticated random local usernames.
    // It must never let an attacker lock out a known local administrator or all
    // external AAA logins; per-user and per-peer limiters still apply there.
    if user.is_none() && !aaa_active {
        if let Some(retry_after_secs) = state.login_global_limiter.is_locked(global_key) {
            tracing::debug!(
                username = %safe_login_name(username_clean),
                retry_after_secs,
                "login attempt refused while global limiter is active"
            );
            return LoginOutcome::Locked { retry_after_secs };
        }
    }
    let (verified, found_user) = match user {
        Some(user) => {
            let ok = state
                .hasher
                .verify(password, &user.password_hash)
                .unwrap_or(false);
            (ok, Some(user))
        }
        None => {
            // Burn comparable CPU time so unknown usernames are not distinguishable.
            let _ = state.hasher.verify(password, state.dummy_hash());
            (false, None)
        }
    };
    if let Some(user) = &found_user {
        if verified && !user.disabled {
            if user.totp_enabled {
                let now = state.clock.now_unix();
                let code = otp.unwrap_or("").trim();
                if code.is_empty() {
                    return LoginOutcome::OtpRequired;
                }
                let verified_step = verify_user_totp_step(user, code, now)
                    .filter(|step| state.consume_totp_step(&user.id, *step));
                if verified_step.is_none() {
                    record_failure();
                    return LoginOutcome::Invalid;
                }
            }
            return match state.sessions.create(user) {
                Ok(session) => {
                    record_success();
                    LoginOutcome::Success {
                        session,
                        user: user.clone(),
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        username = %user.username,
                        error = %e,
                        "session creation failed during login"
                    );
                    LoginOutcome::Invalid
                }
            };
        }
        if user.disabled {
            record_failure();
            return LoginOutcome::Invalid;
        }
    }
    // Local authentication failed or is disabled: try LDAP/RADIUS AAA.
    if aaa_active {
        if let Some(retry_after_secs) = state.login_global_limiter.is_locked(global_key) {
            tracing::debug!(
                username = %safe_login_name(username_clean),
                retry_after_secs,
                "external AAA login refused while global limiter is active"
            );
            return LoginOutcome::Locked { retry_after_secs };
        }
        if let Some(result) = external_login(&aaa, username_clean, password) {
            match result {
                Ok(ext) => {
                    let session = match state.sessions.create_external(&ext.username, ext.role) {
                        Ok(s) => s,
                        Err(e) => {
                            tracing::warn!(error = %e, "external session creation failed");
                            return LoginOutcome::Invalid;
                        }
                    };
                    record_success();
                    tracing::info!(
                        username = %ext.username,
                        backend = ext.backend.as_str(),
                        role = %ext.role,
                        groups = ext.groups.len(),
                        "external AAA login succeeded"
                    );
                    let user = User {
                        id: session.session.user_id.clone(),
                        username: ext.username,
                        password_hash: String::new(),
                        role: ext.role,
                        description: format!("external:{}", ext.backend.as_str()),
                        disabled: false,
                        totp_secret: None,
                        totp_enabled: false,
                        permissions: Vec::new(),
                    };
                    return LoginOutcome::Success { session, user };
                }
                Err(e) => {
                    tracing::debug!(
                        username = %safe_login_name(username_clean),
                        error = %e,
                        "external AAA authentication failed"
                    );
                }
            }
        }
    }
    record_failure();
    LoginOutcome::Invalid
}
