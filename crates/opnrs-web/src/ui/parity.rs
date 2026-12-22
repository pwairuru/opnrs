//! Package-backed service UIs: Squid, Suricata, OpenVPN and GeoIP.

use super::{
    common_for, form_checkbox, form_field, form_list, form_opt_u16, form_required, form_u16,
    form_u32, form_u8, parse_csv_or_lines, parse_form, parse_lines, redirect_flash,
    render_template, ui_result, verify_form, Flash, FormData,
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
use ipnet::IpNet;
use opnrs_core::Id;
use opnrs_pf::{Alias, AliasKind};
use opnrs_services::openvpn::{OpenVpnInstance, OpenVpnProto, OpenVpnRole};
use opnrs_services::squid::{
    hash_proxy_password, DelayPoolScope, ProxyUser, SquidDelayPool, SslBumpConfig,
};
use opnrs_services::suricata::SuricataMode;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/services/squid", get(squid_page))
        .route("/services/squid/settings", post(squid_settings))
        .route("/services/squid/proxy-users", post(squid_proxy_user_save))
        .route(
            "/services/squid/proxy-users/{username}/delete",
            post(squid_proxy_user_delete),
        )
        .route("/services/squid/delay-pools", post(squid_delay_pool_save))
        .route(
            "/services/squid/delay-pools/{name}/delete",
            post(squid_delay_pool_delete),
        )
        .route("/services/suricata", get(suricata_page))
        .route("/services/suricata/settings", post(suricata_settings))
        .route("/vpn/openvpn", get(openvpn_page))
        .route("/vpn/openvpn/settings", post(openvpn_settings))
        .route("/vpn/openvpn/instances", post(openvpn_instance_add))
        .route(
            "/vpn/openvpn/instances/{id}/delete",
            post(openvpn_instance_delete),
        )
        .route("/firewall/geoip", get(geoip_page))
        .route("/firewall/geoip/settings", post(geoip_settings))
        .route("/firewall/geoip/aliases", post(geoip_alias_add))
        .route(
            "/firewall/geoip/aliases/{id}/delete",
            post(geoip_alias_delete),
        )
}

// ------------------------------------------------------------------ helpers

fn opt_trim(form: &FormData, key: &str) -> Option<String> {
    let value = form_field(form, key);
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

fn raw_field<'a>(form: &'a FormData, key: &str) -> &'a str {
    form.get(key).map(String::as_str).unwrap_or("")
}

fn parse_default_u16(
    form: &FormData,
    key: &str,
    default: u16,
    label: &str,
) -> Result<u16, ApiError> {
    let value = form_field(form, key);
    if value.is_empty() {
        return Ok(default);
    }
    value
        .parse::<u16>()
        .map_err(|_| ApiError::bad_request(format!("{label} must be a number between 0 and 65535")))
}

fn parse_default_u32(
    form: &FormData,
    key: &str,
    default: u32,
    label: &str,
) -> Result<u32, ApiError> {
    let value = form_field(form, key);
    if value.is_empty() {
        return Ok(default);
    }
    value
        .parse::<u32>()
        .map_err(|_| ApiError::bad_request(format!("{label} must be a non-negative integer")))
}

// ------------------------------------------------------------------ Squid

struct ProxyUserRow {
    username: String,
    groups: String,
    description: String,
    has_hash: bool,
}

struct DelayPoolRow {
    name: String,
    scope: String,
    per_user: bool,
    max_kbit: u32,
    restore_kbit: u32,
    enabled: bool,
    description: String,
}

#[derive(Template)]
#[template(path = "services_squid.html")]
struct SquidTemplate {
    common: super::PageCommon,
    interface_options: Vec<super::InterfaceOption>,
    transparent_https_options: Vec<super::InterfaceOption>,
    enabled: bool,
    listen_port: u16,
    listen_address: String,
    allowed_networks: String,
    blocked_domains: String,
    cache_enabled: bool,
    cache_mem_mb: u32,
    cache_dir_mb: u32,
    max_object_mb: u32,
    dns_nameservers: String,
    auth_realm: String,
    auth_children: u8,
    proxy_users: Vec<ProxyUserRow>,
    ssl_bump_enabled: bool,
    ssl_bump_ca_cert_path: String,
    ssl_bump_ca_key_path: String,
    ssl_bump_no_bump_domains: String,
    ssl_bump_port: u16,
    delay_pools: Vec<DelayPoolRow>,
    description: String,
}

async fn squid_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/services/squid",
        "Squid Proxy",
        flash.as_ref(),
    );
    let cfg_all = state.config();
    let devices = super::configured_device_names(&cfg_all);
    let interface_options =
        super::interface_options(&devices, &cfg_all.squid.transparent_interfaces);
    let transparent_https_options =
        super::interface_options(&devices, &cfg_all.squid.transparent_https_interfaces);
    let cfg = cfg_all.squid;
    let proxy_users = cfg
        .proxy_users
        .iter()
        .map(|u| ProxyUserRow {
            username: u.username.clone(),
            groups: u.groups.join(", "),
            description: u.description.clone(),
            has_hash: !u.password_hash.is_empty(),
        })
        .collect();
    let delay_pools = cfg
        .delay_pools
        .iter()
        .map(|p| DelayPoolRow {
            name: p.name.clone(),
            scope: match p.scope {
                DelayPoolScope::All => "all".to_string(),
                DelayPoolScope::Authenticated => "authenticated".to_string(),
            },
            per_user: p.per_user,
            max_kbit: p.max_kbit,
            restore_kbit: p.restore_kbit,
            enabled: p.enabled,
            description: p.description.clone(),
        })
        .collect();
    let tpl = SquidTemplate {
        common,
        interface_options,
        transparent_https_options,
        enabled: cfg.enabled,
        listen_port: cfg.listen_port,
        listen_address: cfg.listen_address.to_string(),
        allowed_networks: cfg.allowed_networks.join("\n"),
        blocked_domains: cfg.blocked_domains.join("\n"),
        cache_enabled: cfg.cache_enabled,
        cache_mem_mb: cfg.cache_mem_mb,
        cache_dir_mb: cfg.cache_dir_mb,
        max_object_mb: cfg.max_object_mb,
        dns_nameservers: cfg
            .dns_nameservers
            .iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join("\n"),
        auth_realm: cfg.auth_realm,
        auth_children: cfg.auth_children,
        proxy_users,
        ssl_bump_enabled: cfg.ssl_bump.enabled,
        ssl_bump_ca_cert_path: cfg.ssl_bump.ca_cert_path.unwrap_or_default(),
        ssl_bump_ca_key_path: cfg.ssl_bump.ca_key_path.unwrap_or_default(),
        ssl_bump_no_bump_domains: cfg.ssl_bump.no_bump_domains.join("\n"),
        ssl_bump_port: cfg.ssl_bump_port,
        delay_pools,
        description: cfg.description,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn squid_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let existing = state.config().squid;
        let enabled = form_checkbox(&form, "enabled");
        let listen_port = form_u16(&form, "listen_port", "Listen port")?;
        let listen_address = match form_field(&form, "listen_address").trim() {
            "" => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            value => value
                .parse::<IpAddr>()
                .map_err(|_| ApiError::bad_request("listen_address must be an IP address"))?,
        };
        let allowed_networks = parse_lines(form_field(&form, "allowed_networks"));
        let blocked_domains = parse_lines(form_field(&form, "blocked_domains"));
        let cache_enabled = form_checkbox(&form, "cache_enabled");
        let cache_mem_mb = form_u32(&form, "cache_mem_mb", "Cache memory")?;
        let cache_dir_mb = form_u32(&form, "cache_dir_mb", "Cache disk")?;
        let max_object_mb = form_u32(&form, "max_object_mb", "Maximum object size")?;
        let transparent_interfaces = form_list(&body, "transparent_interfaces");
        let mut dns_nameservers = Vec::new();
        for item in parse_lines(form_field(&form, "dns_nameservers")) {
            let ip: IpAddr = item.parse().map_err(|_| {
                ApiError::bad_request(format!("invalid DNS server address: {item}"))
            })?;
            dns_nameservers.push(ip);
        }
        let description = form_field(&form, "description").to_string();

        // New authentication and SSL bump fields are optional for legacy form
        // submissions: preserve existing values when they are not present.
        let (auth_realm, auth_children) =
            if form.contains_key("auth_realm") || form.contains_key("auth_children") {
                let realm = match form.get("auth_realm") {
                    Some(value) => value.trim().to_string(),
                    None => existing.auth_realm.clone(),
                };
                let children = if form.contains_key("auth_children") {
                    form_u8(&form, "auth_children", "Authentication children")?
                } else {
                    existing.auth_children
                };
                (realm, children)
            } else {
                (existing.auth_realm.clone(), existing.auth_children)
            };
        let has_ssl_fields = form.contains_key("ssl_bump_enabled")
            || form.contains_key("ssl_bump_ca_cert_path")
            || form.contains_key("ssl_bump_ca_key_path")
            || form.contains_key("ssl_bump_no_bump_domains")
            || form.contains_key("ssl_bump_port")
            || form.contains_key("transparent_https_interfaces");
        let (ssl_bump, mut ssl_bump_port, transparent_https_interfaces) = if has_ssl_fields {
            let ssl_bump = SslBumpConfig {
                enabled: form_checkbox(&form, "ssl_bump_enabled"),
                ca_cert_path: opt_trim(&form, "ssl_bump_ca_cert_path"),
                ca_key_path: opt_trim(&form, "ssl_bump_ca_key_path"),
                no_bump_domains: parse_lines(form_field(&form, "ssl_bump_no_bump_domains")),
                description: existing.ssl_bump.description.clone(),
            };
            let ssl_bump_port = parse_default_u16(
                &form,
                "ssl_bump_port",
                existing.ssl_bump_port,
                "SSL bump port",
            )?;
            let https_interfaces = form_list(&body, "transparent_https_interfaces");
            (ssl_bump, ssl_bump_port, https_interfaces)
        } else {
            (
                existing.ssl_bump.clone(),
                existing.ssl_bump_port,
                existing.transparent_https_interfaces.clone(),
            )
        };
        // Legacy submissions predating the SSL bump fields keep a valid
        // distinct bump port when the listen port takes the old default.
        if !has_ssl_fields && ssl_bump_port == listen_port {
            ssl_bump_port = if listen_port == 3129 { 3130 } else { 3129 };
        }

        state.mutate_config(
            actor.actor_name(),
            "squid.settings.update",
            "squid",
            None,
            move |cfg| {
                cfg.squid.enabled = enabled;
                cfg.squid.listen_port = listen_port;
                cfg.squid.listen_address = listen_address;
                cfg.squid.allowed_networks = allowed_networks;
                cfg.squid.blocked_domains = blocked_domains;
                cfg.squid.cache_enabled = cache_enabled;
                cfg.squid.cache_mem_mb = cache_mem_mb;
                cfg.squid.cache_dir_mb = cache_dir_mb;
                cfg.squid.max_object_mb = max_object_mb;
                cfg.squid.transparent_interfaces = transparent_interfaces;
                cfg.squid.transparent_https_interfaces = transparent_https_interfaces;
                cfg.squid.dns_nameservers = dns_nameservers;
                cfg.squid.auth_realm = auth_realm;
                cfg.squid.auth_children = auth_children;
                cfg.squid.ssl_bump = ssl_bump;
                cfg.squid.ssl_bump_port = ssl_bump_port;
                cfg.squid.description = description;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/squid",
            "success",
            "Squid settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn squid_proxy_user_save(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let username = form_required(&form, "username", "Proxy username")?;
        let password = form.get("password").map(String::as_str).unwrap_or("");
        if password == REDACTED {
            return Err(ApiError::bad_request(
                "cannot use [redacted] as a proxy password",
            ));
        }
        let groups = parse_csv_or_lines(form_field(&form, "groups"));
        let description = form_field(&form, "description").to_string();
        let existing = state
            .config()
            .squid
            .proxy_users
            .iter()
            .find(|u| u.username == username)
            .cloned();
        let (password_hash, action) = match existing {
            Some(old) => {
                let hash = if password.is_empty() {
                    old.password_hash
                } else {
                    hash_proxy_password(password)
                };
                (hash, "squid.proxy_user.update")
            }
            None => {
                if password.is_empty() {
                    return Err(ApiError::bad_request(
                        "Password is required for a new proxy user",
                    ));
                }
                (hash_proxy_password(password), "squid.proxy_user.create")
            }
        };
        let user = ProxyUser {
            username: username.clone(),
            password_hash,
            groups,
            description,
        };
        state.mutate_config(actor.actor_name(), action, &username, None, |cfg| {
            if let Some(pos) = cfg
                .squid
                .proxy_users
                .iter()
                .position(|u| u.username == user.username)
            {
                cfg.squid.proxy_users[pos] = user.clone();
            } else {
                cfg.squid.proxy_users.push(user.clone());
            }
            Ok(())
        })?;
        Ok(redirect_flash(
            "/services/squid",
            "success",
            &format!("Proxy user `{username}` saved."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn squid_proxy_user_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(username): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let target = username.clone();
        state.mutate_config(
            actor.actor_name(),
            "squid.proxy_user.delete",
            &target,
            None,
            |cfg| {
                let pos = cfg
                    .squid
                    .proxy_users
                    .iter()
                    .position(|u| u.username == target)
                    .ok_or_else(|| ApiError::not_found("proxy user not found"))?;
                cfg.squid.proxy_users.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/squid",
            "success",
            &format!("Proxy user `{username}` deleted."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn squid_delay_pool_save(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Delay pool name")?;
        let scope = match form_field(&form, "scope")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "all" => DelayPoolScope::All,
            "authenticated" => DelayPoolScope::Authenticated,
            _ => return Err(ApiError::bad_request("invalid delay pool scope")),
        };
        let per_user = form_checkbox(&form, "per_user");
        let max_kbit = parse_default_u32(&form, "max_kbit", 1000, "Maximum rate")?;
        let restore_kbit = parse_default_u32(&form, "restore_kbit", 1000, "Restore rate")?;
        let enabled = form_checkbox(&form, "enabled");
        let description = form_field(&form, "description").to_string();
        let exists = state
            .config()
            .squid
            .delay_pools
            .iter()
            .any(|p| p.name == name);
        let action = if exists {
            "squid.delay_pool.update"
        } else {
            "squid.delay_pool.create"
        };
        let pool_name = name.clone();
        let pool = SquidDelayPool {
            name,
            enabled,
            per_user,
            max_kbit,
            restore_kbit,
            scope,
            description,
        };
        state.mutate_config(actor.actor_name(), action, &pool_name, None, |cfg| {
            if let Some(pos) = cfg
                .squid
                .delay_pools
                .iter()
                .position(|p| p.name == pool.name)
            {
                cfg.squid.delay_pools[pos] = pool.clone();
            } else {
                cfg.squid.delay_pools.push(pool.clone());
            }
            Ok(())
        })?;
        Ok(redirect_flash(
            "/services/squid",
            "success",
            &format!("Delay pool `{pool_name}` saved."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn squid_delay_pool_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(name): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let target = name.clone();
        state.mutate_config(
            actor.actor_name(),
            "squid.delay_pool.delete",
            &target,
            None,
            |cfg| {
                let pos = cfg
                    .squid
                    .delay_pools
                    .iter()
                    .position(|p| p.name == target)
                    .ok_or_else(|| ApiError::not_found("delay pool not found"))?;
                cfg.squid.delay_pools.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/squid",
            "success",
            &format!("Delay pool `{name}` deleted."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ Suricata

#[derive(Template)]
#[template(path = "services_suricata.html")]
struct SuricataTemplate {
    common: super::PageCommon,
    interface_options: Vec<super::InterfaceOption>,
    enabled: bool,
    home_net: String,
    external_net: String,
    rule_files: String,
    default_rule_path: String,
    update_interval_hours: u32,
    eve_enabled: bool,
    eve_path: String,
    description: String,
}

async fn suricata_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/services/suricata",
        "Suricata IDS",
        flash.as_ref(),
    );
    let cfg_all = state.config();
    let devices = super::configured_device_names(&cfg_all);
    let interface_options = super::interface_options(&devices, &cfg_all.suricata.interfaces);
    let cfg = cfg_all.suricata;
    let tpl = SuricataTemplate {
        common,
        interface_options,
        enabled: cfg.enabled,
        home_net: cfg.home_net.join("\n"),
        external_net: cfg.external_net.join("\n"),
        rule_files: cfg.rule_files.join("\n"),
        default_rule_path: cfg.default_rule_path,
        update_interval_hours: cfg.update_interval_hours,
        eve_enabled: cfg.eve_enabled,
        eve_path: cfg.eve_path,
        description: cfg.description,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn suricata_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let interfaces = form_list(&body, "interfaces");
        let mode = match form_field(&form, "mode")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "ids" => SuricataMode::Ids,
            "ips" => {
                return Err(ApiError::bad_request(
                    "Suricata IPS mode is not implemented; use IDS mode",
                ))
            }
            _ => return Err(ApiError::bad_request("invalid Suricata mode")),
        };
        let home_net = parse_lines(form_field(&form, "home_net"));
        let external_net = parse_lines(form_field(&form, "external_net"));
        let rule_files = parse_lines(form_field(&form, "rule_files"));
        let default_rule_path = form_field(&form, "default_rule_path").to_string();
        let update_interval_hours = form_u32(&form, "update_interval_hours", "Update interval")?;
        let eve_enabled = form_checkbox(&form, "eve_enabled");
        let eve_path = form_field(&form, "eve_path").to_string();
        let description = form_field(&form, "description").to_string();
        state.mutate_config(
            actor.actor_name(),
            "suricata.settings.update",
            "suricata",
            None,
            move |cfg| {
                cfg.suricata.enabled = enabled;
                cfg.suricata.interfaces = interfaces;
                cfg.suricata.mode = mode;
                cfg.suricata.home_net = home_net;
                cfg.suricata.external_net = external_net;
                cfg.suricata.rule_files = rule_files;
                cfg.suricata.default_rule_path = default_rule_path;
                cfg.suricata.update_interval_hours = update_interval_hours;
                cfg.suricata.eve_enabled = eve_enabled;
                cfg.suricata.eve_path = eve_path;
                cfg.suricata.description = description;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/suricata",
            "success",
            "Suricata settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ OpenVPN

struct OpenVpnRow {
    id: String,
    name: String,
    enabled: bool,
    role: String,
    proto: String,
    port: u16,
    dev: String,
    endpoint: String,
    has_secret: bool,
    description: String,
}

#[derive(Template)]
#[template(path = "vpn_openvpn.html")]
struct OpenVpnTemplate {
    common: super::PageCommon,
    devices: Vec<String>,
    enabled: bool,
    instances: Vec<OpenVpnRow>,
}

async fn openvpn_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(&state, &actor, "/vpn/openvpn", "OpenVPN", flash.as_ref());
    let cfg_all = state.config();
    let devices = super::configured_device_names(&cfg_all);
    let cfg = cfg_all.openvpn;
    let instances = cfg
        .instances
        .iter()
        .map(|inst| {
            let endpoint = match inst.role {
                OpenVpnRole::Server => inst
                    .server_network
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "(not set)".to_string()),
                OpenVpnRole::Client => match (&inst.remote_host, inst.remote_port) {
                    (Some(host), Some(port)) => format!("{host}:{port}"),
                    (Some(host), None) => format!("{host}:{}", inst.port),
                    (None, _) => "(not set)".to_string(),
                },
            };
            OpenVpnRow {
                id: inst.id.to_string(),
                name: inst.name.clone(),
                enabled: inst.enabled,
                role: match inst.role {
                    OpenVpnRole::Server => "server",
                    OpenVpnRole::Client => "client",
                }
                .to_string(),
                proto: inst.proto.as_str().to_string(),
                port: inst.port,
                dev: inst.dev.clone(),
                endpoint,
                has_secret: inst.has_secret(),
                description: inst.description.clone(),
            }
        })
        .collect();
    let tpl = OpenVpnTemplate {
        common,
        devices,
        enabled: cfg.enabled,
        instances,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn openvpn_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        state.mutate_config(
            actor.actor_name(),
            "openvpn.settings.update",
            "openvpn",
            None,
            move |cfg| {
                cfg.openvpn.enabled = enabled;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/vpn/openvpn",
            "success",
            "OpenVPN settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

fn parse_openvpn_role(raw: &str) -> Result<OpenVpnRole, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "server" => Ok(OpenVpnRole::Server),
        "client" => Ok(OpenVpnRole::Client),
        other => Err(ApiError::bad_request(format!(
            "invalid OpenVPN role: {other}"
        ))),
    }
}

fn parse_openvpn_proto(raw: &str) -> Result<OpenVpnProto, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "udp" => Ok(OpenVpnProto::Udp),
        "tcp" => Ok(OpenVpnProto::Tcp),
        other => Err(ApiError::bad_request(format!(
            "invalid OpenVPN protocol: {other}"
        ))),
    }
}

async fn openvpn_instance_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Instance name")?;
        let role = parse_openvpn_role(form_field(&form, "role"))?;
        let proto = parse_openvpn_proto(form_field(&form, "proto"))?;
        let port = parse_default_u16(&form, "port", 1194, "Port")?;
        let dev = {
            let raw = form_field(&form, "dev");
            if raw.is_empty() {
                "tun".to_string()
            } else {
                raw.to_string()
            }
        };
        let server_network = {
            let raw = form_field(&form, "server_network");
            if raw.is_empty() {
                None
            } else {
                Some(raw.parse::<IpNet>().map_err(|_| {
                    ApiError::bad_request(format!("server network must be CIDR: {raw}"))
                })?)
            }
        };
        let remote_host = opt_trim(&form, "remote_host");
        let remote_port = form_opt_u16(&form, "remote_port", "Remote port")?;
        let ca_path = form_field(&form, "ca_path").to_string();
        let cert_path = form_field(&form, "cert_path").to_string();
        let key_path = form_field(&form, "key_path").to_string();
        let tls_key_path = opt_trim(&form, "tls_key_path");
        let auth_user = opt_trim(&form, "auth_user");
        let auth_password = {
            let raw = raw_field(&form, "auth_password");
            if raw.is_empty() {
                None
            } else if raw == REDACTED || raw == opnrs_net::REDACTED_SECRET {
                return Err(ApiError::bad_request(
                    "cannot use [redacted] as a new OpenVPN auth password",
                ));
            } else {
                Some(raw.to_string())
            }
        };
        let cipher = {
            let raw = form_field(&form, "cipher");
            if raw.is_empty() {
                "AES-256-GCM".to_string()
            } else {
                raw.to_string()
            }
        };
        let auth = {
            let raw = form_field(&form, "auth");
            if raw.is_empty() {
                "SHA256".to_string()
            } else {
                raw.to_string()
            }
        };
        let client_to_client = form_checkbox(&form, "client_to_client");
        let redirect_gateway = form_checkbox(&form, "redirect_gateway");
        let mut push_routes = Vec::new();
        for item in parse_lines(form_field(&form, "push_routes")) {
            let net: IpNet = item.parse().map_err(|_| {
                ApiError::bad_request(format!("invalid push route (expected CIDR): {item}"))
            })?;
            push_routes.push(net);
        }
        let mut push_dns = Vec::new();
        for item in parse_lines(form_field(&form, "push_dns")) {
            let ip: IpAddr = item
                .parse()
                .map_err(|_| ApiError::bad_request(format!("invalid push DNS address: {item}")))?;
            push_dns.push(ip);
        }
        let keepalive_interval =
            parse_default_u32(&form, "keepalive_interval", 10, "Keepalive interval")?;
        let keepalive_timeout =
            parse_default_u32(&form, "keepalive_timeout", 120, "Keepalive timeout")?;
        let description = form_field(&form, "description").to_string();
        let instance = OpenVpnInstance {
            id: Id::new(),
            name: name.clone(),
            enabled: form_checkbox(&form, "enabled"),
            role,
            proto,
            port,
            dev,
            server_network,
            remote_host,
            remote_port,
            ca_path,
            cert_path,
            key_path,
            tls_key_path,
            auth_user,
            auth_password,
            cipher,
            auth,
            client_to_client,
            redirect_gateway,
            push_routes,
            push_dns,
            keepalive_interval,
            keepalive_timeout,
            description,
        };
        state.mutate_config(
            actor.actor_name(),
            "openvpn.instance.create",
            &name,
            None,
            move |cfg| {
                cfg.openvpn.instances.push(instance);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/vpn/openvpn",
            "success",
            "OpenVPN instance added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn openvpn_instance_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(
            actor.actor_name(),
            "openvpn.instance.delete",
            &id,
            None,
            |cfg| {
                let pos = cfg
                    .openvpn
                    .instances
                    .iter()
                    .position(|i| i.id.as_str() == id)
                    .ok_or_else(|| ApiError::not_found("OpenVPN instance not found"))?;
                cfg.openvpn.instances.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/vpn/openvpn",
            "success",
            "OpenVPN instance deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ GeoIP

struct GeoAliasRow {
    id: String,
    name: String,
    content: String,
    description: String,
    enabled: bool,
    count: usize,
}

#[derive(Template)]
#[template(path = "firewall_geoip.html")]
struct GeoIpTemplate {
    common: super::PageCommon,
    enabled: bool,
    blocks_path: String,
    locations_path: String,
    ipv6_blocks_path: String,
    description: String,
    aliases: Vec<GeoAliasRow>,
}

async fn geoip_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(&state, &actor, "/firewall/geoip", "GeoIP", flash.as_ref());
    let cfg = state.config();
    let geo = cfg.geoip;
    let aliases = cfg
        .firewall
        .aliases
        .iter()
        .filter(|a| a.kind == AliasKind::GeoIp)
        .map(|a| GeoAliasRow {
            id: a.id.to_string(),
            name: a.name.clone(),
            content: a.content.join(", "),
            description: a.description.clone(),
            enabled: a.enabled,
            count: a.content.len(),
        })
        .collect();
    let tpl = GeoIpTemplate {
        common,
        enabled: geo.enabled,
        blocks_path: geo.blocks_path,
        locations_path: geo.locations_path.unwrap_or_default(),
        ipv6_blocks_path: geo.ipv6_blocks_path.unwrap_or_default(),
        description: geo.description,
        aliases,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn geoip_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let blocks_path = form_field(&form, "blocks_path").to_string();
        let locations_path = opt_trim(&form, "locations_path");
        let ipv6_blocks_path = opt_trim(&form, "ipv6_blocks_path");
        let description = form_field(&form, "description").to_string();
        state.mutate_config(
            actor.actor_name(),
            "geoip.settings.update",
            "geoip",
            None,
            move |cfg| {
                cfg.geoip.enabled = enabled;
                cfg.geoip.blocks_path = blocks_path;
                cfg.geoip.locations_path = locations_path;
                cfg.geoip.ipv6_blocks_path = ipv6_blocks_path;
                cfg.geoip.description = description;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/geoip",
            "success",
            "GeoIP settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

fn parse_country_codes(input: &str) -> Result<Vec<String>, ApiError> {
    let mut codes = Vec::new();
    for part in input.split(|c: char| c == ',' || c.is_whitespace()) {
        let code = part.trim();
        if code.is_empty() {
            continue;
        }
        if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err(ApiError::bad_request(format!(
                "invalid ISO country code: {code}"
            )));
        }
        let upper = code.to_ascii_uppercase();
        if !codes.contains(&upper) {
            codes.push(upper);
        }
    }
    if codes.is_empty() {
        return Err(ApiError::bad_request(
            "at least one ISO country code is required",
        ));
    }
    Ok(codes)
}

async fn geoip_alias_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Alias name")?;
        let content = parse_country_codes(form_field(&form, "countries"))?;
        let description = form_field(&form, "description").to_string();
        let alias = Alias {
            id: Id::new(),
            name: name.clone(),
            kind: AliasKind::GeoIp,
            content,
            description,
            enabled: true,
        };
        state.mutate_config(
            actor.actor_name(),
            "geoip.alias.create",
            &name,
            None,
            move |cfg| {
                cfg.firewall.aliases.push(alias);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/geoip",
            "success",
            "GeoIP alias added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn geoip_alias_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(actor.actor_name(), "geoip.alias.delete", &id, None, |cfg| {
            let pos = cfg
                .firewall
                .aliases
                .iter()
                .position(|a| a.id.as_str() == id && a.kind == AliasKind::GeoIp)
                .ok_or_else(|| ApiError::not_found("GeoIP alias not found"))?;
            cfg.firewall.aliases.remove(pos);
            Ok(())
        })?;
        Ok(redirect_flash(
            "/firewall/geoip",
            "success",
            "GeoIP alias deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}
