//! Server-rendered OPNsense-like web UI.

pub mod aaa;
pub mod backup_auto;
pub mod dashboard;
pub mod ddos;
pub mod diagnostics;
pub mod docs;
pub mod edge;
pub mod firewall;
pub mod gateway_extra;
pub mod ipsec;
pub mod native_firewall;
pub mod native_network;
pub mod native_services;
pub mod net_extra;
pub mod network;
pub mod npppd;
pub mod packages;
pub mod parity;
pub mod portal;
pub mod routing_extra;
pub mod services;
pub mod spamd;
pub mod system;
pub mod visibility;
pub mod webfilter;
pub mod wireless;

use crate::auth::{
    attempt_login_with_otp_async, authenticate, check_form_csrf, clear_login_csrf_cookie,
    clear_session_cookie, login_csrf_cookie, new_login_csrf, parse_cookies, peer_ip, peer_label,
    safe_login_name, session_cookie, tokens_match, AuthActor, AuthVia, LoginOutcome, PeerAddr,
    LOGIN_CSRF_COOKIE, SESSION_COOKIE,
};
use crate::error::ApiError;
use crate::state::AppState;
use askama::Template;
use axum::extract::{Query, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use opnrs_core::AuditOutcome;
use std::collections::HashMap;
use std::sync::Arc;

pub type FormData = HashMap<String, String>;

/// Option row for an interface/device multi-select.
#[derive(Debug, Clone)]
pub struct InterfaceOption {
    pub name: String,
    pub selected: bool,
}

/// Build select options for a multi-valued interface field, preserving any
/// previously stored values that are not present in the configured device list.
pub fn interface_options(devices: &[String], selected: &[String]) -> Vec<InterfaceOption> {
    let mut options: Vec<InterfaceOption> = Vec::new();
    for device in devices {
        options.push(InterfaceOption {
            name: device.clone(),
            selected: selected.iter().any(|value| value == device),
        });
    }
    for value in selected {
        if !value.is_empty() && !options.iter().any(|option| &option.name == value) {
            options.push(InterfaceOption {
                name: value.clone(),
                selected: true,
            });
        }
    }
    options
}

// ------------------------------------------------------------------ static assets

pub const APP_CSS: &str = include_str!("../../static/app.css");
pub const APP_JS: &str = include_str!("../../static/app.js");
pub const THEME_JS: &str = include_str!("../../static/theme.js");
pub const LOGO_SVG: &str = include_str!("../../static/logo.svg");
pub const FAVICON_SVG: &str = include_str!("../../static/favicon.svg");

fn static_response(body: &'static str, content_type: &'static str) -> Response {
    let mut response = (StatusCode::OK, body).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=0, must-revalidate"),
    );
    response
}

async fn static_css() -> Response {
    static_response(APP_CSS, "text/css; charset=utf-8")
}
async fn static_js() -> Response {
    static_response(APP_JS, "application/javascript; charset=utf-8")
}
async fn static_theme_js() -> Response {
    static_response(THEME_JS, "application/javascript; charset=utf-8")
}
async fn static_logo() -> Response {
    static_response(LOGO_SVG, "image/svg+xml")
}
async fn static_favicon() -> Response {
    static_response(FAVICON_SVG, "image/svg+xml")
}

// ------------------------------------------------------------------ common template data

#[derive(Debug, Clone, Default)]
pub struct MenuItemView {
    pub label: String,
    pub path: String,
    pub active: bool,
}

#[derive(Debug, Clone, Default)]
pub struct MenuSectionView {
    pub id: String,
    pub label: String,
    pub icon: String,
    pub active: bool,
    pub items: Vec<MenuItemView>,
}

#[derive(Debug, Clone, Default)]
pub struct PageCommon {
    pub username: String,
    pub role: String,
    pub csrf_token: String,
    pub theme: String,
    pub app_version: String,
    pub hostname: String,
    pub domain: String,
    pub title: String,
    pub section_label: String,
    pub page_label: String,
    pub menu: Vec<MenuSectionView>,
    pub dirty: bool,
    pub flash_message: String,
    pub flash_kind: String,
    pub error_message: String,
    pub simulated: bool,
    pub docs: Vec<docs::DocLink>,
    pub docs_first_href: String,
    /// All configured interface/device names available to this session.
    pub devices: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Flash {
    pub kind: String,
    pub message: String,
}

impl Flash {
    pub fn from_query(q: &HashMap<String, String>) -> Option<Flash> {
        let message = q.get("flash")?.trim().to_string();
        if message.is_empty() {
            return None;
        }
        let kind = match q.get("kind").map(String::as_str) {
            Some("danger") => "danger",
            Some("warning") => "warning",
            Some("success") => "success",
            _ => "info",
        };
        Some(Flash {
            kind: kind.to_string(),
            message: message.chars().take(400).collect(),
        })
    }
}

const SECTION_ORDER: &[&str] = &[
    "Lobby",
    "System",
    "Interfaces",
    "Firewall",
    "Services",
    "VPN",
    "Routing",
    "Status",
    "Diagnostics",
];

fn section_icon(label: &str) -> &'static str {
    match label {
        "Lobby" => "laptop",
        "System" => "server",
        "Interfaces" => "network",
        "Firewall" => "shield",
        "Services" => "services",
        "VPN" => "lock",
        "Routing" => "route",
        "Status" => "activity",
        "Diagnostics" => "tool",
        _ => "server",
    }
}

fn section_id(label: &str) -> String {
    label.to_ascii_lowercase()
}

/// Core menu entries not contributed by plugins.
fn core_menu() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        ("Lobby", "Dashboard", "/"),
        ("System", "General Settings", "/system/general"),
        ("System", "Users", "/system/users"),
        ("System", "Change Password", "/system/password"),
        ("System", "API Tokens", "/system/tokens"),
        ("System", "Plugins", "/system/plugins"),
        ("System", "Packages", "/system/packages"),
        ("System", "Firmware Update", "/system/firmware"),
        ("System", "Backups & Revisions", "/system/backup"),
        ("System", "Audit Log", "/system/audit"),
        ("Status", "Interfaces", "/status/interfaces"),
        ("Status", "Routes", "/status/routes"),
        ("Status", "Services", "/status/services"),
        ("Diagnostics", "Ping", "/diagnostics/ping"),
        ("Diagnostics", "Traceroute", "/diagnostics/traceroute"),
        ("Diagnostics", "DNS Lookup", "/diagnostics/dns"),
        ("Diagnostics", "Firewall Log", "/diagnostics/firewall-log"),
        ("Diagnostics", "Firewall States", "/diagnostics/states"),
        ("Diagnostics", "Firewall Tables", "/diagnostics/tables"),
        ("Diagnostics", "Packet Capture", "/diagnostics/capture"),
        (
            "Diagnostics",
            "ARP / NDP Neighbors",
            "/diagnostics/neighbors",
        ),
        ("Diagnostics", "System Activity", "/diagnostics/activity"),
        ("Diagnostics", "System Logs", "/diagnostics/logs"),
    ]
}

fn section_for_path(path: &str) -> &'static str {
    if path == "/" {
        "Lobby"
    } else if path.starts_with("/system") {
        "System"
    } else if path.starts_with("/interfaces") {
        "Interfaces"
    } else if path.starts_with("/firewall") {
        "Firewall"
    } else if path.starts_with("/services") {
        "Services"
    } else if path.starts_with("/vpn") {
        "VPN"
    } else if path.starts_with("/routing") {
        "Routing"
    } else if path.starts_with("/status") {
        "Status"
    } else if path.starts_with("/diagnostics") {
        "Diagnostics"
    } else {
        "Lobby"
    }
}

fn item_active(item_path: &str, current: &str) -> bool {
    if item_path == "/" {
        current == "/"
    } else {
        current == item_path || current.starts_with(&format!("{item_path}/"))
    }
}

fn section_permission(label: &str) -> Option<&'static str> {
    match label {
        "System" => Some("system"),
        "Interfaces" => Some("interfaces"),
        "Firewall" => Some("firewall"),
        "Services" => Some("services"),
        "VPN" => Some("vpn"),
        "Routing" => Some("routing"),
        "Status" => Some("status"),
        "Diagnostics" => Some("diagnostics"),
        _ => None,
    }
}

fn build_menu(state: &AppState, current: &str, actor: &AuthActor) -> Vec<MenuSectionView> {
    let cfg = state.config();
    let mut entries: Vec<(String, String, String)> = core_menu()
        .into_iter()
        .map(|(s, l, p)| (s.to_string(), l.to_string(), p.to_string()))
        .collect();
    for m in state.registry.menu(&cfg) {
        entries.push((m.section, m.label, m.path));
    }
    entries.retain(|(section, _, _)| {
        section_permission(section)
            .map(|permission| actor.allows_section(permission))
            .unwrap_or(true)
    });
    // When multiple menu paths match the current URL (for example
    // /system/backup and /system/backup/auto), mark only the most specific
    // matching path as active.
    let longest_match = entries
        .iter()
        .filter(|(_, _, p)| item_active(p, current))
        .map(|(_, _, p)| p.len())
        .max()
        .unwrap_or(0);
    let mut sections: Vec<MenuSectionView> = Vec::new();
    for section in SECTION_ORDER {
        let mut items: Vec<MenuItemView> = entries
            .iter()
            .filter(|(s, _, _)| s == section)
            .map(|(_, l, p)| MenuItemView {
                label: l.clone(),
                path: p.clone(),
                active: item_active(p, current) && p.len() == longest_match,
            })
            .collect();
        if items.is_empty() {
            continue;
        }
        // Put the active item first? Keep stable order: plugin menu entries were
        // pre-sorted by order; core entries before plugin entries for the same
        // section is fine because System/Status/Diagnostics have no plugin entries.
        let active = *section == section_for_path(current);

        fn dedup(items: &mut Vec<MenuItemView>) {
            let mut seen = std::collections::HashSet::new();
            items.retain(|i| seen.insert(i.path.clone()));
        }
        dedup(&mut items);
        sections.push(MenuSectionView {
            id: section_id(section),
            label: section.to_string(),
            icon: section_icon(section).to_string(),
            active,
            items,
        });
    }
    sections
}

/// Build common page data for an authenticated user.
pub fn common_for(
    state: &AppState,
    actor: &AuthActor,
    path: &str,
    title: &str,
    flash: Option<&Flash>,
) -> PageCommon {
    let cfg = state.config();
    let section = section_for_path(path);
    let csrf = match &actor.via {
        AuthVia::Session(s) => s.csrf_token.clone(),
        AuthVia::Token { .. } => String::new(),
    };
    let docs = docs::for_path(state, path);
    let docs_first_href = docs.first().map(|doc| doc.href.clone()).unwrap_or_default();
    let devices = configured_device_names(&cfg);
    PageCommon {
        username: actor.username.clone(),
        role: actor.role.to_string(),
        csrf_token: csrf,
        theme: cfg.web.theme.as_str().to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        hostname: cfg.system.hostname.clone(),
        domain: cfg.system.domain.clone(),
        title: title.to_string(),
        section_label: section.to_string(),
        page_label: title.to_string(),
        menu: build_menu(state, path, actor),
        dirty: state.is_dirty(),
        flash_message: flash.map(|f| f.message.clone()).unwrap_or_default(),
        flash_kind: flash
            .map(|f| f.kind.clone())
            .unwrap_or_else(|| "info".into()),
        error_message: String::new(),
        simulated: state.is_simulated(),
        docs,
        docs_first_href,
        devices,
    }
}

/// All configured interface/device names, in configuration order.
pub fn configured_device_names(cfg: &opnrs_config::Config) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let mut push = |name: &str| {
        if !name.is_empty() && !names.iter().any(|existing| existing == name) {
            names.push(name.to_string());
        }
    };
    for iface in &cfg.network.interfaces {
        push(&iface.name);
    }
    for vlan in &cfg.network.vlans {
        push(&vlan.device);
    }
    for bridge in &cfg.network.bridges {
        push(&bridge.device);
    }
    for trunk in &cfg.network.trunks {
        push(&trunk.device);
    }
    for aggr in &cfg.network.aggr {
        push(&aggr.device);
    }
    for pppoe in &cfg.network.pppoe_interfaces {
        push(&pppoe.device);
    }
    for tunnel in &cfg.network.tunnels {
        push(&tunnel.device);
    }
    for mpls in &cfg.network.mpls_interfaces {
        push(&mpls.device);
    }
    names
}

pub fn render_template<T: Template>(status: StatusCode, tpl: &T) -> Response {
    match tpl.render() {
        Ok(html) => {
            let mut response = (status, Html(html)).into_response();
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Err(e) => {
            tracing::error!(error = %e, "template render failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "template render error").into_response()
        }
    }
}

pub fn redirect(location: &str) -> Response {
    (
        StatusCode::SEE_OTHER,
        [(header::LOCATION, location.to_string())],
    )
        .into_response()
}

fn encode_component(s: &str) -> String {
    form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

pub fn redirect_flash(location: &str, kind: &str, message: &str) -> Response {
    let sep = if location.contains('?') { '&' } else { '?' };
    let target = format!(
        "{location}{sep}flash={}&kind={}",
        encode_component(message),
        encode_component(kind)
    );
    redirect(&target)
}

fn with_cookie(mut response: Response, cookie: &str) -> Response {
    if let Ok(value) = HeaderValue::from_str(cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

/// Safe redirect target after login (local absolute path only).
pub fn safe_next(next: &str) -> String {
    let next = next.trim();
    if next.starts_with('/')
        && !next.starts_with("//")
        && !next.contains('\\')
        && !next.contains("://")
        && !next.chars().any(|c| c.is_control())
    {
        next.to_string()
    } else {
        "/".to_string()
    }
}

// ------------------------------------------------------------------ form helpers

pub fn parse_form(body: &str) -> FormData {
    form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect()
}

/// Collect every submitted value for a repeated form key (for example a list
/// of checkboxes). `parse_form` keeps only the last value per key.
pub fn form_values(body: &str, key: &str) -> Vec<String> {
    form_urlencoded::parse(body.as_bytes())
        .filter(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
        .collect()
}

pub fn form_checkbox(form: &FormData, key: &str) -> bool {
    matches!(
        form.get(key)
            .map(|v| v.trim().to_ascii_lowercase())
            .as_deref(),
        Some("on") | Some("1") | Some("true") | Some("yes")
    )
}

pub fn form_field<'a>(form: &'a FormData, key: &str) -> &'a str {
    form.get(key).map(String::as_str).unwrap_or("").trim()
}

pub fn form_required(form: &FormData, key: &str, label: &str) -> Result<String, ApiError> {
    let v = form_field(form, key);
    if v.is_empty() {
        Err(ApiError::bad_request(format!("{label} is required")))
    } else {
        Ok(v.to_string())
    }
}

pub fn form_u32(form: &FormData, key: &str, label: &str) -> Result<u32, ApiError> {
    let v = form_field(form, key);
    v.parse::<u32>()
        .map_err(|_| ApiError::bad_request(format!("{label} must be a non-negative integer")))
}

pub fn form_opt_u32(form: &FormData, key: &str, label: &str) -> Result<Option<u32>, ApiError> {
    let v = form_field(form, key);
    if v.is_empty() {
        return Ok(None);
    }
    v.parse::<u32>()
        .map(Some)
        .map_err(|_| ApiError::bad_request(format!("{label} must be a non-negative integer")))
}

pub fn form_opt_u16(form: &FormData, key: &str, label: &str) -> Result<Option<u16>, ApiError> {
    let v = form_field(form, key);
    if v.is_empty() {
        return Ok(None);
    }
    v.parse::<u16>()
        .map(Some)
        .map_err(|_| ApiError::bad_request(format!("{label} must be a number between 0 and 65535")))
}

pub fn form_u16(form: &FormData, key: &str, label: &str) -> Result<u16, ApiError> {
    let v = form_field(form, key);
    v.parse::<u16>()
        .map_err(|_| ApiError::bad_request(format!("{label} must be a number between 0 and 65535")))
}

pub fn form_u8(form: &FormData, key: &str, label: &str) -> Result<u8, ApiError> {
    let v = form_field(form, key);
    v.parse::<u8>()
        .map_err(|_| ApiError::bad_request(format!("{label} must be a number between 0 and 255")))
}

pub fn parse_lines(input: &str) -> Vec<String> {
    input
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// Collect a list-valued form field. Supports both repeated keys from a
/// `<select multiple>` and newline-separated values from legacy textareas.
pub fn form_list(body: &str, key: &str) -> Vec<String> {
    let mut values = Vec::new();
    for raw in form_values(body, key) {
        for item in parse_csv_or_lines(&raw) {
            values.push(item);
        }
    }
    values
}

pub fn parse_csv_or_lines(input: &str) -> Vec<String> {
    input
        .split([',', '\n', '\r'])
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn verify_form(actor: &AuthActor, form: &FormData) -> Result<(), ApiError> {
    check_form_csrf(actor, form.get("_csrf").map(String::as_str).unwrap_or(""))
}

// ------------------------------------------------------------------ error page

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorTemplate {
    common: PageCommon,
    status: u16,
    message: String,
    details: Vec<String>,
}

/// Render an HTML error page from an API error.
pub fn ui_error(state: &AppState, actor: Option<&AuthActor>, err: &ApiError) -> Response {
    let mut common = match actor {
        Some(a) => common_for(state, a, "", "Error", None),
        None => {
            let cfg = state.config();
            PageCommon {
                username: String::new(),
                theme: cfg.web.theme.as_str().to_string(),
                app_version: env!("CARGO_PKG_VERSION").to_string(),
                hostname: cfg.system.hostname.clone(),
                domain: cfg.system.domain.clone(),
                title: "Error".into(),
                simulated: state.is_simulated(),
                ..PageCommon::default()
            }
        }
    };
    let mut details = Vec::new();
    if let Some(d) = &err.details {
        if let Some(issues) = d.get("issues").and_then(|v| v.as_array()) {
            for issue in issues {
                let path = issue.get("path").and_then(|v| v.as_str()).unwrap_or("");
                let message = issue.get("message").and_then(|v| v.as_str()).unwrap_or("");
                details.push(format!("{path}: {message}"));
            }
        }
    }
    common.error_message = err.message.clone();
    let status = err.status;
    let tpl = ErrorTemplate {
        common,
        status: status.as_u16(),
        message: err.message.clone(),
        details,
    };
    render_template(status, &tpl)
}

/// Helper for handlers that resolve an `ApiError` into an HTML page.
pub fn ui_result(
    state: &AppState,
    actor: Option<&AuthActor>,
    result: Result<Response, ApiError>,
) -> Response {
    match result {
        Ok(r) => r,
        Err(e) => ui_error(state, actor, &e),
    }
}

// ------------------------------------------------------------------ login / logout / apply

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    common: PageCommon,
    csrf_token: String,
    error: String,
    username: String,
    next: String,
}

fn render_login(
    state: &AppState,
    status: StatusCode,
    csrf_token: &str,
    error: &str,
    username: &str,
    next: &str,
    set_cookie: Option<String>,
) -> Response {
    let cfg = state.config();
    let common = PageCommon {
        username: String::new(),
        theme: cfg.web.theme.as_str().to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        hostname: cfg.system.hostname.clone(),
        domain: cfg.system.domain.clone(),
        title: "Login".into(),
        simulated: state.is_simulated(),
        ..PageCommon::default()
    };
    let tpl = LoginTemplate {
        common,
        csrf_token: csrf_token.to_string(),
        error: error.to_string(),
        username: username.to_string(),
        next: next.to_string(),
    };
    let response = render_template(status, &tpl);
    match set_cookie {
        Some(c) => with_cookie(response, &c),
        None => response,
    }
}

async fn login_page(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if authenticate(&state, &headers).is_some() {
        return redirect("/");
    }
    let csrf = new_login_csrf();
    let cookie = login_csrf_cookie(&state, &csrf);
    let next = q.get("next").map(|n| safe_next(n)).unwrap_or_default();
    render_login(&state, StatusCode::OK, &csrf, "", "", &next, Some(cookie))
}

async fn login_submit(
    State(state): State<Arc<AppState>>,
    peer: Option<Extension<PeerAddr>>,
    headers: axum::http::HeaderMap,
    body: String,
) -> Response {
    let form = parse_form(&body);
    let username = form_field(&form, "username").to_string();
    let password = form.get("password").cloned().unwrap_or_default();
    let otp = form.get("otp").cloned().unwrap_or_default();
    let otp_opt = if otp.trim().is_empty() {
        None
    } else {
        Some(otp.trim())
    };
    let next = safe_next(form_field(&form, "next"));
    let cookies = parse_cookies(&headers);
    let cookie_csrf = cookies.get(LOGIN_CSRF_COOKIE).cloned().unwrap_or_default();
    let form_csrf = form_field(&form, "_csrf").to_string();
    if !tokens_match(&form_csrf, &cookie_csrf) {
        tracing::warn!(
            username = %safe_login_name(&username),
            peer = %peer_label(&peer),
            reason = "invalid login CSRF token",
            "login rejected"
        );
        let fresh = new_login_csrf();
        let cookie = login_csrf_cookie(&state, &fresh);
        return render_login(
            &state,
            StatusCode::BAD_REQUEST,
            &fresh,
            "Your login form expired or was invalid. Please try again.",
            &username,
            &next,
            Some(cookie),
        );
    }
    let peer_addr = peer_ip(peer.as_ref());
    let audit_user = safe_login_name(&username);
    match attempt_login_with_otp_async(
        state.clone(),
        username.clone(),
        password,
        otp_opt.map(str::to_string),
        peer_addr,
    )
    .await
    {
        LoginOutcome::Success { session, user } => {
            state.audit_event(
                &safe_login_name(&user.username),
                "login",
                "session",
                AuditOutcome::Success,
            );
            tracing::info!(
                username = %user.username,
                peer = %peer_label(&peer),
                via = "session",
                "login succeeded"
            );
            let acct_id = format!("opnrs-{}-{}", user.id, session.session.created_at);
            {
                let acct_state = state.clone();
                let acct_user = user.username.clone();
                tokio::spawn(async move {
                    crate::radius_acct::admin_start(&acct_state, &acct_user, &acct_id).await;
                });
            }
            let response = redirect(&next);
            let response = with_cookie(response, &session_cookie(&state, &session.token));
            with_cookie(response, &clear_login_csrf_cookie(&state))
        }
        LoginOutcome::Locked { retry_after_secs } => {
            state.audit_event(&audit_user, "login", "session", AuditOutcome::Denied);
            tracing::warn!(
                username = %safe_login_name(&username),
                peer = %peer_label(&peer),
                retry_after_secs,
                "login locked"
            );
            let cookie = login_csrf_cookie(&state, &form_csrf);
            let mut response = render_login(
                &state,
                StatusCode::TOO_MANY_REQUESTS,
                &form_csrf,
                &format!(
                    "Too many failed login attempts. Try again in {retry_after_secs} seconds."
                ),
                &username,
                &next,
                Some(cookie),
            );
            if let Ok(v) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                response.headers_mut().insert(header::RETRY_AFTER, v);
            }
            response
        }
        LoginOutcome::OtpRequired => {
            state.audit_event(&audit_user, "login", "session", AuditOutcome::Denied);
            tracing::info!(
                username = %safe_login_name(&username),
                peer = %peer_label(&peer),
                "login requires TOTP code"
            );
            let cookie = login_csrf_cookie(&state, &form_csrf);
            render_login(
                &state,
                StatusCode::UNAUTHORIZED,
                &form_csrf,
                "Enter your authenticator code.",
                &username,
                &next,
                Some(cookie),
            )
        }
        LoginOutcome::Invalid => {
            state.audit_event(&audit_user, "login", "session", AuditOutcome::Failure);
            tracing::warn!(
                username = %safe_login_name(&username),
                peer = %peer_label(&peer),
                "login failed"
            );
            let cookie = login_csrf_cookie(&state, &form_csrf);
            render_login(
                &state,
                StatusCode::UNAUTHORIZED,
                &form_csrf,
                "Invalid username or password.",
                &username,
                &next,
                Some(cookie),
            )
        }
    }
}

async fn logout_submit(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    peer: Option<Extension<PeerAddr>>,
    headers: axum::http::HeaderMap,
    body: String,
) -> Response {
    let form = parse_form(&body);
    if let Err(e) = verify_form(&actor, &form) {
        return ui_error(&state, Some(&actor), &e);
    }
    if let AuthVia::Session(session) = &actor.via {
        let acct_id = format!("opnrs-{}-{}", session.user_id, session.created_at);
        let now = state.clock.now_unix();
        let seconds = now.saturating_sub(session.created_at) as u32;
        let acct_state = state.clone();
        let acct_user = actor.username.clone();
        tokio::spawn(async move {
            crate::radius_acct::admin_stop(&acct_state, &acct_user, &acct_id, seconds).await;
        });
    }
    let cookies = parse_cookies(&headers);
    if let Some(raw) = cookies.get(SESSION_COOKIE) {
        state.sessions.revoke(raw);
    }
    state.audit_event(
        actor.actor_name(),
        "logout",
        "session",
        AuditOutcome::Success,
    );
    tracing::info!(
        actor = actor.actor_name(),
        peer = %peer_label(&peer),
        "logout completed"
    );
    let response = redirect("/login");
    with_cookie(response, &clear_session_cookie(&state))
}

async fn apply_submit(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    if let Err(e) = verify_form(&actor, &form) {
        return ui_error(&state, Some(&actor), &e);
    }
    if let Err(e) = actor.require_write() {
        return ui_error(&state, Some(&actor), &e);
    }
    match state
        .apply_config_async(actor.actor_name(), false, None)
        .await
    {
        Ok(report) => redirect_flash(
            "/",
            "success",
            &format!(
                "Configuration applied: {} files written, {} validators, {} reload commands executed.",
                report.artifacts_written, report.validators_run, report.reloads_run
            ),
        ),
        Err(e) => redirect_flash("/", "danger", &format!("Apply failed: {}", e.message)),
    }
}

// ------------------------------------------------------------------ auth middleware

pub async fn ui_auth_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(actor) = authenticate(&state, req.headers()) else {
        let target = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");
        let location = if target == "/" {
            "/login".to_string()
        } else {
            format!("/login?next={}", encode_component(target))
        };
        return redirect(&location);
    };
    if let Some(plugin) = crate::plugin_gate::plugin_for_ui_path(req.uri().path()) {
        let active = state.config_read(|c| c.plugins.enabled.iter().any(|p| p == plugin));
        if !active {
            let err = ApiError::not_found(format!("plugin `{plugin}` is disabled"));
            return ui_error(&state, Some(&actor), &err);
        }
    }
    if let Some(section) = crate::plugin_gate::section_for_ui_path(req.uri().path()) {
        if let Err(err) = actor.require_section(section) {
            return ui_error(&state, Some(&actor), &err);
        }
    }
    req.extensions_mut().insert(actor);
    next.run(req).await
}

// ------------------------------------------------------------------ router

/// Build the complete UI router (static assets, login, protected pages).
pub fn ui_router(state: Arc<AppState>) -> Router {
    let public = Router::new()
        .route("/login", get(login_page).post(login_submit))
        .route("/static/app.css", get(static_css))
        .route("/static/app.js", get(static_js))
        .route("/static/theme.js", get(static_theme_js))
        .route("/static/logo.svg", get(static_logo))
        .route("/static/favicon.svg", get(static_favicon))
        .route("/favicon.ico", get(static_favicon));

    let protected = Router::new()
        .route("/", get(dashboard::dashboard_page))
        .route("/apply", post(apply_submit))
        .route("/logout", post(logout_submit))
        .merge(system::routes())
        .merge(backup_auto::routes())
        .merge(aaa::routes())
        .merge(network::routes())
        .merge(firewall::routes())
        .merge(ddos::routes())
        .merge(services::routes())
        .merge(routing_extra::routes())
        .merge(ipsec::routes())
        .merge(npppd::routes())
        .merge(edge::routes())
        .merge(gateway_extra::routes())
        .merge(spamd::routes())
        .merge(net_extra::routes())
        .merge(diagnostics::routes())
        .merge(visibility::routes())
        .merge(native_firewall::routes())
        .merge(native_network::routes())
        .merge(native_services::routes())
        .merge(packages::routes())
        .merge(webfilter::routes())
        .merge(parity::routes())
        .merge(wireless::routes())
        .merge(docs::routes())
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            ui_auth_middleware,
        ));

    public.merge(protected).with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_list_parses_repeated_multiselect_values_and_legacy_lists() {
        let body = "_csrf=t&interfaces=em0&interfaces=em1%2F64&members=em2%2Cem3&legacy=em4%0Aem5";
        assert_eq!(form_list(body, "interfaces"), vec!["em0", "em1/64"]);
        assert_eq!(form_list(body, "members"), vec!["em2", "em3"]);
        assert_eq!(form_list(body, "legacy"), vec!["em4", "em5"]);
        assert!(form_list(body, "missing").is_empty());
    }

    #[test]
    fn interface_options_marks_selected_and_preserves_unconfigured_values() {
        let devices = vec!["em0".to_string(), "em1".to_string()];
        let selected = vec!["em1".to_string(), "vether9".to_string()];

        let options = interface_options(&devices, &selected);
        let names: Vec<&str> = options.iter().map(|o| o.name.as_str()).collect();
        assert_eq!(names, vec!["em0", "em1", "vether9"]);
        assert!(!options[0].selected);
        assert!(options[1].selected);
        assert!(options[2].selected);
    }
}
