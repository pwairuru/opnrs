//! Spamd UI: OpenBSD spamd(8), spamd-setup(8) and spamlogd(8) configuration.

use super::{
    common_for, form_checkbox, form_field, form_required, parse_csv_or_lines, parse_form,
    parse_lines, redirect_flash, render_template, ui_result, verify_form, Flash, FormData,
};
use crate::auth::AuthActor;
use crate::error::ApiError;
use crate::state::{AppState, REDACTED};
use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Router};
use opnrs_services::spamd::{
    SpamdConfig, SpamdErrorCode, SpamdList, SpamdListCapability, SpamdListMethod, SpamdMode,
    REDACTED as SPAMD_REDACTED,
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/services/spamd", get(spamd_page))
        .route("/services/spamd/settings", post(spamd_settings))
        .route("/services/spamd/lists", post(spamd_list_add))
        .route(
            "/services/spamd/lists/{idx}/delete",
            post(spamd_list_delete),
        )
}

// ------------------------------------------------------------------ parsing helpers

fn opt_trim_value(form: &FormData, key: &str) -> Option<String> {
    form.get(key)
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn opt_str_setting(form: &FormData, key: &str, existing: Option<String>) -> Option<String> {
    match form.get(key) {
        None => existing,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
    }
}

fn setting_u32(form: &FormData, key: &str, fallback: u32, label: &str) -> Result<u32, ApiError> {
    match form.get(key) {
        None => Ok(fallback),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(fallback)
            } else {
                trimmed.parse::<u32>().map_err(|_| {
                    ApiError::bad_request(format!("{label} must be a non-negative integer"))
                })
            }
        }
    }
}

fn setting_u16(form: &FormData, key: &str, fallback: u16, label: &str) -> Result<u16, ApiError> {
    match form.get(key) {
        None => Ok(fallback),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(fallback)
            } else {
                trimmed.parse::<u16>().map_err(|_| {
                    ApiError::bad_request(format!("{label} must be a number between 0 and 65535"))
                })
            }
        }
    }
}

fn opt_u32_setting(
    form: &FormData,
    key: &str,
    existing: Option<u32>,
    label: &str,
) -> Result<Option<u32>, ApiError> {
    match form.get(key) {
        None => Ok(existing),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                trimmed.parse::<u32>().map(Some).map_err(|_| {
                    ApiError::bad_request(format!("{label} must be a non-negative integer"))
                })
            }
        }
    }
}

fn opt_u16_setting(
    form: &FormData,
    key: &str,
    existing: Option<u16>,
    label: &str,
) -> Result<Option<u16>, ApiError> {
    match form.get(key) {
        None => Ok(existing),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                trimmed.parse::<u16>().map(Some).map_err(|_| {
                    ApiError::bad_request(format!("{label} must be a number between 0 and 65535"))
                })
            }
        }
    }
}

fn ip_setting(
    form: &FormData,
    key: &str,
    fallback: IpAddr,
    label: &str,
) -> Result<IpAddr, ApiError> {
    match form.get(key) {
        None => Ok(fallback),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(fallback)
            } else {
                trimmed
                    .parse::<IpAddr>()
                    .map_err(|_| ApiError::bad_request(format!("invalid {label}")))
            }
        }
    }
}

fn opt_ip_setting(
    form: &FormData,
    key: &str,
    existing: Option<IpAddr>,
    label: &str,
) -> Result<Option<IpAddr>, ApiError> {
    match form.get(key) {
        None => Ok(existing),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                trimmed
                    .parse::<IpAddr>()
                    .map(Some)
                    .map_err(|_| ApiError::bad_request(format!("invalid {label}")))
            }
        }
    }
}

fn lines_setting(form: &FormData, key: &str, existing: &[String]) -> Vec<String> {
    match form.get(key) {
        None => existing.to_vec(),
        Some(raw) => parse_lines(raw),
    }
}

fn order_setting(form: &FormData, key: &str, existing: &[String]) -> Vec<String> {
    match form.get(key) {
        None => existing.to_vec(),
        Some(raw) => parse_csv_or_lines(raw),
    }
}

fn parse_mode(form: &FormData, existing: SpamdMode) -> Result<SpamdMode, ApiError> {
    let raw = form
        .get("mode")
        .map(|value| value.trim().to_ascii_lowercase())
        .unwrap_or_default();
    match raw.as_str() {
        "" => Ok(existing),
        "greylist" => Ok(SpamdMode::Greylist),
        "blacklist_only" | "blacklist-only" | "blacklistonly" => Ok(SpamdMode::BlacklistOnly),
        _ => Err(ApiError::bad_request(
            "mode must be greylist or blacklist_only",
        )),
    }
}

fn parse_error_code(form: &FormData, existing: SpamdErrorCode) -> Result<SpamdErrorCode, ApiError> {
    let raw = form
        .get("error_code")
        .map(|value| value.trim().to_string())
        .unwrap_or_default();
    match raw.as_str() {
        "" => Ok(existing),
        "450" | "Code450" => Ok(SpamdErrorCode::Code450),
        "550" | "Code550" => Ok(SpamdErrorCode::Code550),
        _ => Err(ApiError::bad_request("error_code must be 450 or 550")),
    }
}

fn parse_capability(raw: &str) -> Result<SpamdListCapability, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "black" => Ok(SpamdListCapability::Black),
        "white" => Ok(SpamdListCapability::White),
        _ => Err(ApiError::bad_request(
            "list capability must be black or white",
        )),
    }
}

fn parse_method(raw: &str) -> Result<SpamdListMethod, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "file" => Ok(SpamdListMethod::File),
        "http" => Ok(SpamdListMethod::Http),
        "https" => Ok(SpamdListMethod::Https),
        "ftp" => Ok(SpamdListMethod::Ftp),
        "exec" => Ok(SpamdListMethod::Exec),
        _ => Err(ApiError::bad_request(
            "list method must be file, http, https, ftp or exec",
        )),
    }
}

fn mode_str(mode: SpamdMode) -> &'static str {
    match mode {
        SpamdMode::Greylist => "greylist",
        SpamdMode::BlacklistOnly => "blacklist_only",
    }
}

fn summarize_message(list: &SpamdList) -> String {
    if let Some(path) = &list.message_file {
        return format!("file: {path}");
    }
    if let Some(message) = &list.message {
        let trimmed = message.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let first = trimmed.lines().next().unwrap_or("").trim();
        let mut summary: String = first.chars().take(80).collect();
        if trimmed.chars().count() > summary.chars().count() {
            summary.push_str("...");
        }
        return summary;
    }
    String::new()
}

fn build_warnings(cfg: &SpamdConfig) -> Vec<String> {
    let mut warnings = Vec::new();
    if cfg.lists.is_empty() {
        warnings.push(
            "No lists configured yet. Add a blacklist below; greylist and blacklist filtering need at least one list."
                .to_string(),
        );
    }
    if !cfg.lists.is_empty() && cfg.all_order.is_empty() {
        warnings.push(
            "The all: list order is empty. Add list names to All list order in the settings above and save so spamd-setup loads them."
                .to_string(),
        );
    }
    if !cfg.lists.is_empty() && !cfg.all_order.is_empty() {
        let missing: Vec<&str> = cfg
            .lists
            .iter()
            .filter(|list| !cfg.all_order.iter().any(|name| name == &list.name))
            .map(|list| list.name.as_str())
            .collect();
        if !missing.is_empty() {
            warnings.push(format!(
                "Lists not referenced by the all: order: {}. Add them to All list order.",
                missing.join(", ")
            ));
        }
    }
    if cfg.enabled && cfg.pf_interfaces.is_empty() {
        warnings.push(
            "Spamd is enabled but no PF diversion interfaces are configured; SMTP traffic will not be redirected to spamd."
                .to_string(),
        );
    }
    warnings
}

// ------------------------------------------------------------------ template

struct SpamdListRow {
    index: usize,
    name: String,
    capability: String,
    method: String,
    source: String,
    message_summary: String,
}

#[derive(Template)]
#[template(path = "services_spamd.html")]
struct SpamdTemplate {
    common: super::PageCommon,
    interface_options: Vec<super::InterfaceOption>,
    sync_listen_options: Vec<super::InterfaceOption>,
    spamlogd_interface_options: Vec<super::InterfaceOption>,
    spamlogd_pflog_interface_options: Vec<super::InterfaceOption>,
    enabled: bool,
    mode: String,
    error_code: String,
    max_connections: u32,
    max_black: String,
    bind_address: String,
    port: u16,
    banner_hostname: String,
    banner_version: String,
    tls_cert: String,
    tls_key: String,
    passtime_minutes: u32,
    greyexp_hours: u32,
    whiteexp_hours: u32,
    grey_stutter_seconds: u32,
    char_delay_seconds: u32,
    receive_window: String,
    verbose: bool,
    debug: bool,
    low_priority_mx: String,
    sync_targets: String,
    sync_key_set: bool,
    allowed_domains: String,
    all_order: String,
    all_order_display: String,
    pf_smtp_port: u16,
    spamlogd_enabled: bool,
    spamlogd_debug: bool,
    spamlogd_inbound_only: bool,
    spamlogd_whiteexp: String,
    spamlogd_sync_targets: String,
    lists: Vec<SpamdListRow>,
    warnings: Vec<String>,
}

fn build_template(state: &AppState, actor: &AuthActor, flash: Option<&Flash>) -> SpamdTemplate {
    let common = common_for(state, actor, "/services/spamd", "Spamd", flash);
    let cfg_all = state.config();
    let devices = super::configured_device_names(&cfg_all);
    let interface_options = super::interface_options(&devices, &cfg_all.spamd.pf_interfaces);
    let sync_listen_options = super::interface_options(
        &devices,
        &[cfg_all.spamd.sync_listen.clone().unwrap_or_default()],
    );
    let spamlogd_interface_options = super::interface_options(
        &devices,
        &[cfg_all.spamd.spamlogd_interface.clone().unwrap_or_default()],
    );
    let spamlogd_pflog_interface_options = {
        let selected = cfg_all.spamd.spamlogd_pflog_interface.clone();
        let mut pflog_devices = vec!["pflog0".to_string()];
        for device in &devices {
            if !pflog_devices.iter().any(|existing| existing == device) {
                pflog_devices.push(device.clone());
            }
        }
        super::interface_options(&pflog_devices, &[selected])
    };
    let cfg = cfg_all.spamd;
    let lists = cfg
        .lists
        .iter()
        .enumerate()
        .map(|(index, list)| SpamdListRow {
            index,
            name: list.name.clone(),
            capability: list.capability.as_str().to_string(),
            method: list.method.as_str().to_string(),
            source: list.source.clone(),
            message_summary: summarize_message(list),
        })
        .collect();
    let all_order_display = if cfg.all_order.is_empty() {
        "not configured".to_string()
    } else {
        cfg.all_order.join(" : ")
    };
    SpamdTemplate {
        common,
        interface_options,
        sync_listen_options,
        spamlogd_interface_options,
        spamlogd_pflog_interface_options,
        enabled: cfg.enabled,
        mode: mode_str(cfg.mode).to_string(),
        error_code: cfg.error_code.as_u16().to_string(),
        max_connections: cfg.max_connections,
        max_black: cfg.max_black.map(|v| v.to_string()).unwrap_or_default(),
        bind_address: cfg.bind_address.to_string(),
        port: cfg.port,
        banner_hostname: cfg.banner_hostname.clone().unwrap_or_default(),
        banner_version: cfg.banner_version.clone().unwrap_or_default(),
        tls_cert: cfg.tls_cert.clone().unwrap_or_default(),
        tls_key: cfg.tls_key.clone().unwrap_or_default(),
        passtime_minutes: cfg.passtime_minutes,
        greyexp_hours: cfg.greyexp_hours,
        whiteexp_hours: cfg.whiteexp_hours,
        grey_stutter_seconds: cfg.grey_stutter_seconds,
        char_delay_seconds: cfg.char_delay_seconds,
        receive_window: cfg
            .receive_window
            .map(|v| v.to_string())
            .unwrap_or_default(),
        verbose: cfg.verbose,
        debug: cfg.debug,
        low_priority_mx: cfg
            .low_priority_mx
            .map(|addr| addr.to_string())
            .unwrap_or_default(),
        sync_targets: cfg.sync_targets.join("\n"),
        sync_key_set: cfg.sync_key.as_deref().is_some_and(|key| !key.is_empty()),
        allowed_domains: cfg.allowed_domains.join("\n"),
        all_order: cfg.all_order.join("\n"),
        all_order_display,
        pf_smtp_port: cfg.pf_smtp_port,
        spamlogd_enabled: cfg.spamlogd_enabled,
        spamlogd_debug: cfg.spamlogd_debug,
        spamlogd_inbound_only: cfg.spamlogd_inbound_only,
        spamlogd_whiteexp: cfg
            .spamlogd_whiteexp
            .map(|v| v.to_string())
            .unwrap_or_default(),
        spamlogd_sync_targets: cfg.spamlogd_sync_targets.join("\n"),
        lists,
        warnings: build_warnings(&cfg),
    }
}

async fn spamd_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let tpl = build_template(&state, &actor, flash.as_ref());
    render_template(StatusCode::OK, &tpl)
}

async fn spamd_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let existing = state.config().spamd;
        let mut updated = existing.clone();

        updated.enabled = form_checkbox(&form, "enabled");
        updated.mode = parse_mode(&form, existing.mode)?;
        updated.error_code = parse_error_code(&form, existing.error_code)?;
        updated.max_connections = setting_u32(
            &form,
            "max_connections",
            existing.max_connections,
            "Maximum connections",
        )?;
        updated.max_black = opt_u32_setting(
            &form,
            "max_black",
            existing.max_black,
            "Maximum blacklist connections",
        )?;
        updated.bind_address =
            ip_setting(&form, "bind_address", existing.bind_address, "bind address")?;
        updated.port = setting_u16(&form, "port", existing.port, "Spamd port")?;
        updated.banner_hostname =
            opt_str_setting(&form, "banner_hostname", existing.banner_hostname.clone());
        updated.banner_version =
            opt_str_setting(&form, "banner_version", existing.banner_version.clone());
        updated.tls_cert = opt_str_setting(&form, "tls_cert", existing.tls_cert.clone());
        updated.tls_key = opt_str_setting(&form, "tls_key", existing.tls_key.clone());
        updated.passtime_minutes = setting_u32(
            &form,
            "passtime_minutes",
            existing.passtime_minutes,
            "Greylist passtime",
        )?;
        updated.greyexp_hours = setting_u32(
            &form,
            "greyexp_hours",
            existing.greyexp_hours,
            "Greylist expiry",
        )?;
        updated.whiteexp_hours = setting_u32(
            &form,
            "whiteexp_hours",
            existing.whiteexp_hours,
            "Greylist whitelist expiry",
        )?;
        updated.grey_stutter_seconds = setting_u32(
            &form,
            "grey_stutter_seconds",
            existing.grey_stutter_seconds,
            "Grey stutter",
        )?;
        updated.char_delay_seconds = setting_u32(
            &form,
            "char_delay_seconds",
            existing.char_delay_seconds,
            "Character delay",
        )?;
        updated.receive_window = opt_u32_setting(
            &form,
            "receive_window",
            existing.receive_window,
            "Receive window",
        )?;
        updated.verbose = form_checkbox(&form, "verbose");
        updated.debug = form_checkbox(&form, "debug");
        updated.low_priority_mx = opt_ip_setting(
            &form,
            "low_priority_mx",
            existing.low_priority_mx,
            "low priority MX address",
        )?;
        updated.sync_listen = opt_str_setting(&form, "sync_listen", existing.sync_listen.clone());
        updated.sync_targets = lines_setting(&form, "sync_targets", &existing.sync_targets);
        updated.sync_key = match form.get("sync_key") {
            None => existing.sync_key.clone(),
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed == REDACTED || trimmed == SPAMD_REDACTED {
                    existing.sync_key.clone()
                } else {
                    Some(raw.clone())
                }
            }
        };
        updated.allowed_domains =
            lines_setting(&form, "allowed_domains", &existing.allowed_domains);
        updated.all_order = order_setting(&form, "all_order", &existing.all_order);
        updated.pf_interfaces = super::form_list(&body, "pf_interfaces");
        updated.pf_smtp_port =
            setting_u16(&form, "pf_smtp_port", existing.pf_smtp_port, "PF SMTP port")?;
        updated.spamlogd_enabled = form_checkbox(&form, "spamlogd_enabled");
        updated.spamlogd_debug = form_checkbox(&form, "spamlogd_debug");
        updated.spamlogd_inbound_only = form_checkbox(&form, "spamlogd_inbound_only");
        updated.spamlogd_interface = opt_str_setting(
            &form,
            "spamlogd_interface",
            existing.spamlogd_interface.clone(),
        );
        updated.spamlogd_pflog_interface = opt_str_setting(
            &form,
            "spamlogd_pflog_interface",
            Some(existing.spamlogd_pflog_interface.clone()),
        )
        .unwrap_or_else(|| existing.spamlogd_pflog_interface.clone());
        updated.spamlogd_whiteexp = opt_u16_setting(
            &form,
            "spamlogd_whiteexp",
            existing.spamlogd_whiteexp,
            "spamlogd whitelist expiry",
        )?;
        updated.spamlogd_sync_targets = lines_setting(
            &form,
            "spamlogd_sync_targets",
            &existing.spamlogd_sync_targets,
        );

        let value = updated;
        state.mutate_config(
            actor.actor_name(),
            "spamd.settings.update",
            "spamd",
            None,
            |cfg| {
                cfg.spamd = value.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/spamd",
            "success",
            "Spamd settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn spamd_list_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let name = form_required(&form, "name", "List name")?;
        let capability = parse_capability(form_field(&form, "capability"))?;
        let method = parse_method(form_field(&form, "method"))?;
        let source = form_required(&form, "source", "List source")?;
        let message = opt_trim_value(&form, "message");
        let message_file = opt_trim_value(&form, "message_file");
        let list = SpamdList {
            name: name.clone(),
            capability,
            message,
            message_file,
            method,
            source,
        };
        let list_for_update = list.clone();
        state.mutate_config(
            actor.actor_name(),
            "spamd.list.create",
            &name,
            None,
            |cfg| {
                cfg.spamd.lists.push(list_for_update.clone());
                if !cfg
                    .spamd
                    .all_order
                    .iter()
                    .any(|configured| configured == &list_for_update.name)
                {
                    cfg.spamd.all_order.push(list_for_update.name.clone());
                }
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/spamd",
            "success",
            &format!("Spamd list `{name}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn spamd_list_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(idx): Path<usize>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        state.mutate_config(
            actor.actor_name(),
            "spamd.list.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.spamd.lists.len() {
                    return Err(ApiError::not_found("spamd list not found"));
                }
                let removed = cfg.spamd.lists.remove(idx);
                cfg.spamd
                    .all_order
                    .retain(|configured| configured != &removed.name);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/spamd",
            "success",
            "Spamd list deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}
