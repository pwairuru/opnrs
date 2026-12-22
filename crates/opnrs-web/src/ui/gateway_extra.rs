//! Additional gateway daemon UI: RADIUS server (`radiusd`), TFTP server
//! (`tftpd`), RPKI-to-Router cache (`rtrd`) and BGP looking glass (`bgplgd`).

use super::{
    common_for, form_checkbox, form_field, form_list, form_opt_u16, form_required, parse_form,
    parse_lines, redirect_flash, render_template, ui_result, verify_form, Flash, FormData,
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
use ipnet::IpNet;
use opnrs_services::bgplgd::BgplgdConfig;
use opnrs_services::ftpd::{render_ftpd_flags, render_inetd_entry, FtpdConfig};
use opnrs_services::radiusd::{
    RadiusdAccountRule, RadiusdAuthRule, RadiusdClient, RadiusdListener, RadiusdModule,
    RadiusdModuleOption, REDACTED,
};
use opnrs_services::rarpd::{render_rarpd_flags, RarpEntry};
use opnrs_services::rtrd::RtrdConfig;
use opnrs_services::tftpd::{render_tftpd_flags, TftpdConfig};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/services/radiusd", get(radiusd_page))
        .route("/services/radiusd/settings", post(radiusd_settings))
        .route("/services/radiusd/clients", post(radiusd_client_add))
        .route(
            "/services/radiusd/clients/{idx}/delete",
            post(radiusd_client_delete),
        )
        .route("/services/radiusd/modules", post(radiusd_module_add))
        .route(
            "/services/radiusd/modules/{idx}/delete",
            post(radiusd_module_delete),
        )
        .route("/services/tftpd", get(tftpd_page))
        .route("/services/tftpd/settings", post(tftpd_settings))
        .route("/services/ftpd", get(ftpd_page))
        .route("/services/ftpd/settings", post(ftpd_settings))
        .route("/services/rarpd", get(rarpd_page))
        .route("/services/rarpd/settings", post(rarpd_settings))
        .route("/services/rarpd/entries", post(rarpd_entry_add))
        .route(
            "/services/rarpd/entries/{idx}/delete",
            post(rarpd_entry_delete),
        )
        .route("/routing/rtrd", get(rtrd_page))
        .route("/routing/rtrd/settings", post(rtrd_settings))
        .route("/services/bgplgd", get(bgplgd_page))
        .route("/services/bgplgd/settings", post(bgplgd_settings))
}

fn form_bool_default(form: &FormData, key: &str, default: bool) -> bool {
    match form
        .get(key)
        .map(|v| v.trim().to_ascii_lowercase())
        .as_deref()
    {
        None => default,
        Some("on") | Some("1") | Some("true") | Some("yes") => true,
        Some(_) => false,
    }
}

fn opt_form_value(form: &FormData, key: &str) -> Option<String> {
    let value = form_field(form, key);
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

fn form_u8_or_default(
    form: &FormData,
    key: &str,
    default: u8,
    label: &str,
) -> Result<u8, ApiError> {
    let value = form_field(form, key);
    if value.is_empty() {
        Ok(default)
    } else {
        value.parse::<u8>().map_err(|_| {
            ApiError::bad_request(format!("{label} must be a number between 0 and 255"))
        })
    }
}

fn form_u32_or_default(
    form: &FormData,
    key: &str,
    default: u32,
    label: &str,
) -> Result<u32, ApiError> {
    let value = form_field(form, key);
    if value.is_empty() {
        Ok(default)
    } else {
        value
            .parse::<u32>()
            .map_err(|_| ApiError::bad_request(format!("{label} must be a non-negative integer")))
    }
}

fn form_opt_umask(form: &FormData) -> Result<Option<u16>, ApiError> {
    let raw = form_field(form, "umask");
    if raw.is_empty() {
        return Ok(None);
    }
    let digits = raw
        .strip_prefix("0o")
        .or_else(|| raw.strip_prefix("0O"))
        .unwrap_or(raw);
    if digits.is_empty() {
        return Err(ApiError::bad_request(
            "umask must be an octal mask such as 022",
        ));
    }
    u16::from_str_radix(digits, 8)
        .map(Some)
        .map_err(|_| ApiError::bad_request("umask must be an octal mask such as 022"))
}

// ------------------------------------------------------------------ radiusd

#[derive(Template)]
#[template(path = "services_radiusd.html")]
struct RadiusdTemplate {
    common: super::PageCommon,
    enabled: bool,
    listeners: String,
    clients: Vec<RadiusdClientRow>,
    modules: Vec<RadiusdModuleRow>,
    authenticate: String,
    authentication_filters: String,
    accounting: String,
}

struct RadiusdClientRow {
    index: usize,
    network: String,
    msgauth_required: bool,
    secret_configured: bool,
}

struct RadiusdModuleRow {
    index: usize,
    name: String,
    path: String,
    options: Vec<RadiusdOptionRow>,
}

struct RadiusdOptionRow {
    key: String,
    display: String,
    secret: bool,
}

fn is_secret_option_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("secret") || lower.contains("password")
}

fn format_radiusd_listener(listener: &RadiusdListener) -> String {
    let mut line = listener.address.to_string();
    if listener.accounting {
        line.push_str(" accounting");
    }
    if let Some(port) = listener.port {
        let _ = write!(line, " port {port}");
    }
    line
}

fn parse_radiusd_listeners(input: &str) -> Result<Vec<RadiusdListener>, ApiError> {
    let mut listeners = Vec::new();
    for line in parse_lines(input) {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let address_text = tokens
            .first()
            .ok_or_else(|| ApiError::bad_request("empty RADIUS listener line"))?;
        let address: IpAddr = address_text.parse().map_err(|_| {
            ApiError::bad_request(format!("invalid RADIUS listen address: {address_text}"))
        })?;
        let mut accounting = false;
        let mut port = None;
        let mut i = 1;
        while i < tokens.len() {
            match tokens[i] {
                "accounting" => {
                    if accounting {
                        return Err(ApiError::bad_request(format!(
                            "duplicate accounting flag in RADIUS listener: {line}"
                        )));
                    }
                    accounting = true;
                    i += 1;
                }
                "port" => {
                    if port.is_some() {
                        return Err(ApiError::bad_request(format!(
                            "duplicate port in RADIUS listener: {line}"
                        )));
                    }
                    let value = tokens.get(i + 1).ok_or_else(|| {
                        ApiError::bad_request(format!(
                            "RADIUS listener port requires a number: {line}"
                        ))
                    })?;
                    let parsed = value.parse::<u16>().map_err(|_| {
                        ApiError::bad_request(format!("invalid RADIUS listener port: {value}"))
                    })?;
                    port = Some(parsed);
                    i += 2;
                }
                other => {
                    return Err(ApiError::bad_request(format!(
                        "invalid RADIUS listener option `{other}` (expected accounting or port N): {line}"
                    )));
                }
            }
        }
        listeners.push(RadiusdListener {
            address,
            accounting,
            port,
        });
    }
    Ok(listeners)
}

fn parse_decorate_by(rest: &[&str], line: &str) -> Result<Vec<String>, ApiError> {
    if rest.is_empty() {
        return Ok(Vec::new());
    }
    if rest[0] != "decorate-by" {
        return Err(ApiError::bad_request(format!(
            "invalid RADIUS rule (unexpected token `{}`; expected decorate-by): {line}",
            rest[0]
        )));
    }
    if rest.len() < 2 {
        return Err(ApiError::bad_request(format!(
            "RADIUS rule decorate-by requires at least one module: {line}"
        )));
    }
    Ok(rest[1..].iter().map(|s| (*s).to_string()).collect())
}

fn parse_radiusd_auth_rules(input: &str) -> Result<Vec<RadiusdAuthRule>, ApiError> {
    let mut rules = Vec::new();
    for line in parse_lines(input) {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let by_pos = tokens.iter().position(|&t| t == "by").ok_or_else(|| {
            ApiError::bad_request(format!(
                "invalid RADIUS rule (expected `patterns by module [decorate-by ...]`): {line}"
            ))
        })?;
        if by_pos == 0 {
            return Err(ApiError::bad_request(format!(
                "RADIUS rule requires at least one username pattern: {line}"
            )));
        }
        let module = tokens.get(by_pos + 1).ok_or_else(|| {
            ApiError::bad_request(format!("RADIUS rule requires a module after `by`: {line}"))
        })?;
        let decorate_by = parse_decorate_by(&tokens[by_pos + 2..], &line)?;
        rules.push(RadiusdAuthRule {
            patterns: tokens[..by_pos].iter().map(|s| (*s).to_string()).collect(),
            module: (*module).to_string(),
            decorate_by,
        });
    }
    Ok(rules)
}

fn parse_radiusd_account_rules(input: &str) -> Result<Vec<RadiusdAccountRule>, ApiError> {
    let mut rules = Vec::new();
    for line in parse_lines(input) {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let (quick, start) = if tokens.first().copied() == Some("quick") {
            (true, 1)
        } else {
            (false, 0)
        };
        if start >= tokens.len() {
            return Err(ApiError::bad_request(format!(
                "invalid RADIUS accounting rule: {line}"
            )));
        }
        let to_pos = tokens[start..]
            .iter()
            .position(|&t| t == "to")
            .map(|pos| pos + start)
            .ok_or_else(|| {
                ApiError::bad_request(format!(
                    "invalid RADIUS accounting rule (expected `[quick] patterns to module [decorate-by ...]`): {line}"
                ))
            })?;
        if to_pos == start {
            return Err(ApiError::bad_request(format!(
                "RADIUS accounting rule requires at least one username pattern: {line}"
            )));
        }
        let module = tokens.get(to_pos + 1).ok_or_else(|| {
            ApiError::bad_request(format!(
                "RADIUS accounting rule requires a module after `to`: {line}"
            ))
        })?;
        let decorate_by = parse_decorate_by(&tokens[to_pos + 2..], &line)?;
        rules.push(RadiusdAccountRule {
            quick,
            patterns: tokens[start..to_pos]
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            module: (*module).to_string(),
            decorate_by,
        });
    }
    Ok(rules)
}

fn format_radiusd_auth_rule(rule: &RadiusdAuthRule) -> String {
    let mut line = format!("{} by {}", rule.patterns.join(" "), rule.module);
    if !rule.decorate_by.is_empty() {
        let _ = write!(line, " decorate-by {}", rule.decorate_by.join(" "));
    }
    line
}

fn format_radiusd_account_rule(rule: &RadiusdAccountRule) -> String {
    let mut line = String::new();
    if rule.quick {
        line.push_str("quick ");
    }
    let _ = write!(line, "{} to {}", rule.patterns.join(" "), rule.module);
    if !rule.decorate_by.is_empty() {
        let _ = write!(line, " decorate-by {}", rule.decorate_by.join(" "));
    }
    line
}

fn parse_radiusd_module_options(input: &str) -> Result<Vec<RadiusdModuleOption>, ApiError> {
    let mut options = Vec::new();
    for line in parse_lines(input) {
        let (key, value) = line.split_once('=').ok_or_else(|| {
            ApiError::bad_request(format!(
                "invalid RADIUS module option (expected `key=value`): {line}"
            ))
        })?;
        let key = key.trim();
        if key.is_empty() {
            return Err(ApiError::bad_request(format!(
                "RADIUS module option key is required: {line}"
            )));
        }
        options.push(RadiusdModuleOption {
            key: key.to_string(),
            value: value.trim().to_string(),
        });
    }
    Ok(options)
}

async fn radiusd_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/services/radiusd",
        "RADIUS Server",
        flash.as_ref(),
    );
    let cfg = state.config();
    let radiusd = &cfg.radiusd;
    let clients = radiusd
        .clients
        .iter()
        .enumerate()
        .map(|(index, client)| RadiusdClientRow {
            index,
            network: client.network.trunc().to_string(),
            msgauth_required: client.msgauth_required,
            secret_configured: !client.secret.is_empty(),
        })
        .collect();
    let modules = radiusd
        .modules
        .iter()
        .enumerate()
        .map(|(index, module)| RadiusdModuleRow {
            index,
            name: module.name.clone(),
            path: module.path.clone().unwrap_or_default(),
            options: module
                .options
                .iter()
                .map(|option| {
                    let secret = is_secret_option_key(&option.key);
                    RadiusdOptionRow {
                        key: option.key.clone(),
                        display: if secret {
                            REDACTED.to_string()
                        } else {
                            option.value.clone()
                        },
                        secret,
                    }
                })
                .collect(),
        })
        .collect();
    let tpl = RadiusdTemplate {
        common,
        enabled: radiusd.enabled,
        listeners: radiusd
            .listeners
            .iter()
            .map(format_radiusd_listener)
            .collect::<Vec<_>>()
            .join("\n"),
        clients,
        modules,
        authenticate: radiusd
            .authenticate
            .iter()
            .map(format_radiusd_auth_rule)
            .collect::<Vec<_>>()
            .join("\n"),
        authentication_filters: radiusd
            .authentication_filters
            .iter()
            .map(format_radiusd_auth_rule)
            .collect::<Vec<_>>()
            .join("\n"),
        accounting: radiusd
            .accounting
            .iter()
            .map(format_radiusd_account_rule)
            .collect::<Vec<_>>()
            .join("\n"),
    };
    render_template(StatusCode::OK, &tpl)
}

async fn radiusd_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let enabled = form_checkbox(&form, "enabled");
        let listeners = parse_radiusd_listeners(form_field(&form, "listeners"))?;
        let authenticate = parse_radiusd_auth_rules(form_field(&form, "authenticate"))?;
        let authentication_filters =
            parse_radiusd_auth_rules(form_field(&form, "authentication_filters"))?;
        let accounting = parse_radiusd_account_rules(form_field(&form, "accounting"))?;
        state.mutate_config(
            actor.actor_name(),
            "radiusd.settings.update",
            "radiusd",
            None,
            |cfg| {
                // Clients and modules are managed by their dedicated handlers
                // so saving settings never drops stored secrets.
                cfg.radiusd.enabled = enabled;
                cfg.radiusd.listeners = listeners;
                cfg.radiusd.authenticate = authenticate;
                cfg.radiusd.authentication_filters = authentication_filters;
                cfg.radiusd.accounting = accounting;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/radiusd",
            "success",
            "RADIUS server settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn radiusd_client_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let network_text = form_required(&form, "network", "RADIUS client network")?;
        let network: IpNet = network_text.parse().map_err(|_| {
            ApiError::bad_request(format!("invalid RADIUS client network: {network_text}"))
        })?;
        let secret = form
            .get("secret")
            .cloned()
            .unwrap_or_default()
            .trim()
            .to_string();
        if secret.is_empty() {
            return Err(ApiError::bad_request("RADIUS client secret is required"));
        }
        let msgauth_required = form_bool_default(&form, "msgauth_required", true);
        let target = network.trunc().to_string();
        let client = RadiusdClient {
            network,
            secret,
            msgauth_required,
        };
        state.mutate_config(
            actor.actor_name(),
            "radiusd.client.create",
            &target,
            None,
            |cfg| {
                cfg.radiusd.clients.push(client);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/radiusd",
            "success",
            &format!("RADIUS client `{target}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn radiusd_client_delete(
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
            "radiusd.client.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.radiusd.clients.len() {
                    return Err(ApiError::not_found("RADIUS client not found"));
                }
                cfg.radiusd.clients.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/radiusd",
            "success",
            "RADIUS client deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn radiusd_module_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let name = form_required(&form, "name", "RADIUS module name")?;
        let path = opt_form_value(&form, "path");
        let options = parse_radiusd_module_options(form_field(&form, "options"))?;
        let module = RadiusdModule {
            name,
            path,
            options,
        };
        let target = module.name.clone();
        state.mutate_config(
            actor.actor_name(),
            "radiusd.module.create",
            &target,
            None,
            |cfg| {
                cfg.radiusd.modules.push(module);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/radiusd",
            "success",
            &format!("RADIUS module `{target}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn radiusd_module_delete(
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
            "radiusd.module.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.radiusd.modules.len() {
                    return Err(ApiError::not_found("RADIUS module not found"));
                }
                cfg.radiusd.modules.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/radiusd",
            "success",
            "RADIUS module deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ tftpd

#[derive(Template)]
#[template(path = "services_tftpd.html")]
struct TftpdTemplate {
    common: super::PageCommon,
    enabled: bool,
    directory: String,
    listen_address: String,
    port: String,
    ipv4_only: bool,
    ipv6_only: bool,
    create_files: bool,
    write: bool,
    ip_subdirs: bool,
    rewrite_socket: String,
    verbose: bool,
    foreground: bool,
    flags_preview: String,
}

async fn tftpd_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/services/tftpd",
        "TFTP Server",
        flash.as_ref(),
    );
    let cfg = state.config().tftpd;
    let flags_preview = render_tftpd_flags(&cfg).join(" ");
    let tpl = TftpdTemplate {
        common,
        enabled: cfg.enabled,
        directory: cfg.directory,
        listen_address: cfg
            .listen_address
            .map(|addr| addr.to_string())
            .unwrap_or_default(),
        port: cfg.port.map(|p| p.to_string()).unwrap_or_default(),
        ipv4_only: cfg.ipv4_only,
        ipv6_only: cfg.ipv6_only,
        create_files: cfg.create_files,
        write: cfg.write,
        ip_subdirs: cfg.ip_subdirs,
        rewrite_socket: cfg.rewrite_socket.unwrap_or_default(),
        verbose: cfg.verbose,
        foreground: cfg.foreground,
        flags_preview,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn tftpd_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let listen_address = match opt_form_value(&form, "listen_address") {
            Some(value) => Some(value.parse::<IpAddr>().map_err(|_| {
                ApiError::bad_request("tftpd listen address must be a valid IP address")
            })?),
            None => None,
        };
        let port = form_opt_u16(&form, "port", "tftpd port")?;
        let rewrite_socket = opt_form_value(&form, "rewrite_socket");
        let cfg = TftpdConfig {
            enabled: form_checkbox(&form, "enabled"),
            directory: form_field(&form, "directory").to_string(),
            listen_address,
            port,
            ipv4_only: form_checkbox(&form, "ipv4_only"),
            ipv6_only: form_checkbox(&form, "ipv6_only"),
            create_files: form_checkbox(&form, "create_files"),
            write: form_checkbox(&form, "write"),
            ip_subdirs: form_checkbox(&form, "ip_subdirs"),
            rewrite_socket,
            verbose: form_checkbox(&form, "verbose"),
            foreground: form_checkbox(&form, "foreground"),
        };
        state.mutate_config(
            actor.actor_name(),
            "tftpd.settings.update",
            "tftpd",
            None,
            |state_cfg| {
                state_cfg.tftpd = cfg.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/tftpd",
            "success",
            "TFTP server settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ ftpd

#[derive(Template)]
#[template(path = "services_ftpd.html")]
struct FtpdTemplate {
    common: super::PageCommon,
    enabled: bool,
    standalone: bool,
    ipv4_only: bool,
    ipv6_only: bool,
    anonymous_only: bool,
    no_anonymous: bool,
    confirm_anonymous: bool,
    debug: bool,
    log_sessions: u8,
    multihomed: bool,
    min_uid: u32,
    permit_port: bool,
    log_anonymous_downloads: bool,
    max_timeout_secs: u32,
    idle_timeout_secs: u32,
    log_utmp: bool,
    no_wtmp: bool,
    umask: String,
    anonymous_root: String,
    passive_port_first: String,
    passive_port_last: String,
    allowed_networks: String,
    description: String,
    flags_preview: String,
    inetd_preview: String,
}

async fn ftpd_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/services/ftpd",
        "FTP Server",
        flash.as_ref(),
    );
    let cfg = state.config().ftpd;
    let flags_preview = render_ftpd_flags(&cfg).join(" ");
    let inetd_preview = render_inetd_entry(&cfg).trim().to_string();
    let tpl = FtpdTemplate {
        common,
        enabled: cfg.enabled,
        standalone: cfg.standalone,
        ipv4_only: cfg.ipv4_only,
        ipv6_only: cfg.ipv6_only,
        anonymous_only: cfg.anonymous_only,
        no_anonymous: cfg.no_anonymous,
        confirm_anonymous: cfg.confirm_anonymous,
        debug: cfg.debug,
        log_sessions: cfg.log_sessions,
        multihomed: cfg.multihomed,
        min_uid: cfg.min_uid,
        permit_port: cfg.permit_port,
        log_anonymous_downloads: cfg.log_anonymous_downloads,
        max_timeout_secs: cfg.max_timeout_secs,
        idle_timeout_secs: cfg.idle_timeout_secs,
        log_utmp: cfg.log_utmp,
        no_wtmp: cfg.no_wtmp,
        umask: cfg
            .umask
            .map(|mask| format!("{mask:03o}"))
            .unwrap_or_default(),
        anonymous_root: cfg.anonymous_root,
        passive_port_first: cfg
            .passive_port_first
            .map(|port| port.to_string())
            .unwrap_or_default(),
        passive_port_last: cfg
            .passive_port_last
            .map(|port| port.to_string())
            .unwrap_or_default(),
        allowed_networks: cfg.allowed_networks.join("\n"),
        description: cfg.description,
        flags_preview,
        inetd_preview,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn ftpd_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let log_sessions = form_u8_or_default(&form, "log_sessions", 0, "log_sessions")?;
        let min_uid = form_u32_or_default(&form, "min_uid", 1000, "min_uid")?;
        let max_timeout_secs =
            form_u32_or_default(&form, "max_timeout_secs", 7200, "max_timeout_secs")?;
        let idle_timeout_secs =
            form_u32_or_default(&form, "idle_timeout_secs", 900, "idle_timeout_secs")?;
        let umask = form_opt_umask(&form)?;
        let anonymous_root = match form_field(&form, "anonymous_root") {
            "" => "/var/ftp".to_string(),
            value => value.to_string(),
        };
        let passive_port_first = form_opt_u16(&form, "passive_port_first", "Passive port first")?;
        let passive_port_last = form_opt_u16(&form, "passive_port_last", "Passive port last")?;
        let allowed_networks = parse_lines(form_field(&form, "allowed_networks"));
        let next = FtpdConfig {
            enabled: form_checkbox(&form, "enabled"),
            standalone: form_checkbox(&form, "standalone"),
            ipv4_only: form_checkbox(&form, "ipv4_only"),
            ipv6_only: form_checkbox(&form, "ipv6_only"),
            anonymous_only: form_checkbox(&form, "anonymous_only"),
            no_anonymous: form_checkbox(&form, "no_anonymous"),
            confirm_anonymous: form_checkbox(&form, "confirm_anonymous"),
            debug: form_checkbox(&form, "debug"),
            log_sessions,
            multihomed: form_checkbox(&form, "multihomed"),
            min_uid,
            permit_port: form_checkbox(&form, "permit_port"),
            log_anonymous_downloads: form_checkbox(&form, "log_anonymous_downloads"),
            max_timeout_secs,
            idle_timeout_secs,
            log_utmp: form_checkbox(&form, "log_utmp"),
            no_wtmp: form_checkbox(&form, "no_wtmp"),
            umask,
            anonymous_root,
            passive_port_first,
            passive_port_last,
            allowed_networks,
            description: form_field(&form, "description").to_string(),
        };
        state.mutate_config(
            actor.actor_name(),
            "ftpd.settings.update",
            "ftpd",
            None,
            |state_cfg| {
                state_cfg.ftpd = next;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/ftpd",
            "success",
            "FTP server settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ rarpd

#[derive(Template)]
#[template(path = "services_rarpd.html")]
struct RarpdTemplate {
    common: super::PageCommon,
    enabled: bool,
    all_interfaces: bool,
    interface_options: Vec<super::InterfaceOption>,
    log_requests: bool,
    check_tftp: bool,
    debug: bool,
    foreground: bool,
    description: String,
    entries: Vec<RarpdEntryRow>,
    flags_preview: String,
}

struct RarpdEntryRow {
    index: usize,
    mac: String,
    hostname: String,
    ip: String,
    description: String,
}

async fn rarpd_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/services/rarpd",
        "Reverse ARP (rarpd)",
        flash.as_ref(),
    );
    let cfg = state.config();
    let rarpd = &cfg.rarpd;
    let devices = super::configured_device_names(&cfg);
    let interface_options = super::interface_options(&devices, &rarpd.interfaces);
    let flags = render_rarpd_flags(rarpd);
    let flags_preview = if flags.is_empty() {
        "none".to_string()
    } else {
        flags.join(" ")
    };
    let entries = rarpd
        .entries
        .iter()
        .enumerate()
        .map(|(index, entry)| RarpdEntryRow {
            index,
            mac: entry.mac.clone(),
            hostname: entry.hostname.clone(),
            ip: entry.ip.to_string(),
            description: entry.description.clone(),
        })
        .collect();
    let tpl = RarpdTemplate {
        common,
        enabled: rarpd.enabled,
        all_interfaces: rarpd.all_interfaces,
        interface_options,
        log_requests: rarpd.log_requests,
        check_tftp: rarpd.check_tftp,
        debug: rarpd.debug,
        foreground: rarpd.foreground,
        description: rarpd.description.clone(),
        entries,
        flags_preview,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn rarpd_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let all_interfaces = form_checkbox(&form, "all_interfaces");
        let interfaces = form_list(&body, "interfaces");
        let log_requests = form_checkbox(&form, "log_requests");
        let check_tftp = form_checkbox(&form, "check_tftp");
        let debug = form_checkbox(&form, "debug");
        let foreground = form_checkbox(&form, "foreground");
        let description = form_field(&form, "description").to_string();
        state.mutate_config(
            actor.actor_name(),
            "rarpd.settings.update",
            "rarpd",
            None,
            |state_cfg| {
                let rarpd = &mut state_cfg.rarpd;
                rarpd.enabled = enabled;
                rarpd.all_interfaces = all_interfaces;
                rarpd.interfaces = interfaces;
                rarpd.log_requests = log_requests;
                rarpd.check_tftp = check_tftp;
                rarpd.debug = debug;
                rarpd.foreground = foreground;
                rarpd.description = description;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/rarpd",
            "success",
            "RARP server settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn rarpd_entry_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let mac = form_required(&form, "mac", "MAC address")?;
        let hostname = form_required(&form, "hostname", "Hostname")?;
        let ip_text = form_required(&form, "ip", "IPv4 address")?;
        let ip: Ipv4Addr = ip_text
            .parse()
            .map_err(|_| ApiError::bad_request(format!("IPv4 address is not valid: {ip_text}")))?;
        let description = form_field(&form, "description").to_string();
        let target = mac.clone();
        let entry = RarpEntry {
            mac,
            hostname,
            ip,
            description,
        };
        state.mutate_config(
            actor.actor_name(),
            "rarpd.entry.create",
            &target,
            None,
            |state_cfg| {
                state_cfg.rarpd.entries.push(entry);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/rarpd",
            "success",
            "RARP entry added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn rarpd_entry_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(idx): Path<usize>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(
            actor.actor_name(),
            "rarpd.entry.delete",
            &idx.to_string(),
            None,
            |state_cfg| {
                if idx >= state_cfg.rarpd.entries.len() {
                    return Err(ApiError::not_found("RARP entry not found"));
                }
                state_cfg.rarpd.entries.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/rarpd",
            "success",
            "RARP entry deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ rtrd

#[derive(Template)]
#[template(path = "routing_rtrd.html")]
struct RtrdTemplate {
    common: super::PageCommon,
    enabled: bool,
    bind_address: String,
    max_version: u8,
    port: String,
    socket: String,
    verbose: bool,
    foreground: bool,
    flags_preview: String,
}

async fn rtrd_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/routing/rtrd",
        "RPKI-to-Router (rtrd)",
        flash.as_ref(),
    );
    let cfg = state.config().rtrd;
    let flags_preview = cfg.render_rtrd_flags().join(" ");
    let tpl = RtrdTemplate {
        common,
        enabled: cfg.enabled,
        bind_address: cfg.bind_address.to_string(),
        max_version: cfg.max_version,
        port: cfg.port.to_string(),
        socket: cfg.socket.unwrap_or_default(),
        verbose: cfg.verbose,
        foreground: cfg.foreground,
        flags_preview,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn rtrd_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let bind_text = form_required(&form, "bind_address", "rtrd bind address")?;
        let bind_address: IpAddr = bind_text
            .parse()
            .map_err(|_| ApiError::bad_request("invalid rtrd bind address"))?;
        let max_text = form_required(&form, "max_version", "rtrd max version")?;
        let max_version: u8 = max_text
            .parse()
            .map_err(|_| ApiError::bad_request("rtrd max version must be 0, 1 or 2"))?;
        let port_text = form_required(&form, "port", "rtrd port")?;
        let port: u16 = port_text
            .parse()
            .map_err(|_| ApiError::bad_request("rtrd port must be between 1 and 65535"))?;
        let cfg = RtrdConfig {
            enabled: form_checkbox(&form, "enabled"),
            bind_address,
            max_version,
            port,
            socket: opt_form_value(&form, "socket"),
            verbose: form_checkbox(&form, "verbose"),
            foreground: form_checkbox(&form, "foreground"),
        };
        state.mutate_config(
            actor.actor_name(),
            "rtrd.settings.update",
            "rtrd",
            None,
            |state_cfg| {
                state_cfg.rtrd = cfg.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/rtrd",
            "success",
            "rtrd settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ bgplgd

#[derive(Template)]
#[template(path = "services_bgplgd.html")]
struct BgplgdTemplate {
    common: super::PageCommon,
    enabled: bool,
    socket: String,
    bgpd_socket: String,
    bgpctl_path: String,
    user: String,
    foreground: bool,
}

async fn bgplgd_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/services/bgplgd",
        "BGP Looking Glass (bgplgd)",
        flash.as_ref(),
    );
    let cfg = state.config().bgplgd;
    let tpl = BgplgdTemplate {
        common,
        enabled: cfg.enabled,
        socket: cfg.socket.unwrap_or_default(),
        bgpd_socket: cfg.bgpd_socket.unwrap_or_default(),
        bgpctl_path: cfg.bgpctl_path.unwrap_or_default(),
        user: cfg.user.unwrap_or_default(),
        foreground: cfg.foreground,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn bgplgd_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let cfg = BgplgdConfig {
            enabled: form_checkbox(&form, "enabled"),
            socket: opt_form_value(&form, "socket"),
            bgpd_socket: opt_form_value(&form, "bgpd_socket"),
            bgpctl_path: opt_form_value(&form, "bgpctl_path"),
            user: opt_form_value(&form, "user"),
            foreground: form_checkbox(&form, "foreground"),
        };
        state.mutate_config(
            actor.actor_name(),
            "bgplgd.settings.update",
            "bgplgd",
            None,
            |state_cfg| {
                state_cfg.bgplgd = cfg.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/bgplgd",
            "success",
            "bgplgd settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}
