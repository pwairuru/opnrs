//! NPPPD UI: PPTP/L2TP PPP access concentrator (npppd).

use super::{
    common_for, form_checkbox, form_field, form_opt_u32, form_required, parse_form, parse_lines,
    redirect_flash, render_template, ui_result, verify_form, Flash,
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
use opnrs_services::npppd::{NpppdProtocol, NpppdUser};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/vpn/npppd", get(npppd_page))
        .route("/vpn/npppd/settings", post(npppd_settings))
        .route("/vpn/npppd/users", post(npppd_user_add))
        .route("/vpn/npppd/users/{idx}/delete", post(npppd_user_delete))
}

fn parse_ip_list<T: std::str::FromStr>(lines: &[String], label: &str) -> Result<Vec<T>, ApiError> {
    lines
        .iter()
        .map(|s| {
            s.parse::<T>()
                .map_err(|_| ApiError::bad_request(format!("invalid {label}: {s}")))
        })
        .collect()
}

fn parse_opt_ipv4(
    form: &HashMap<String, String>,
    key: &str,
    label: &str,
) -> Result<Option<Ipv4Addr>, ApiError> {
    let raw = form_field(form, key);
    if raw.is_empty() {
        return Ok(None);
    }
    raw.parse::<Ipv4Addr>()
        .map(Some)
        .map_err(|_| ApiError::bad_request(format!("invalid {label}")))
}

#[derive(Template)]
#[template(path = "vpn_npppd.html")]
struct NpppdTemplate {
    common: super::PageCommon,
    enabled: bool,
    protocol: String,
    listen: String,
    max_sessions: String,
    pool_start: String,
    pool_end: String,
    local_address: String,
    dns_servers: String,
    pppx_interface_options: Vec<super::InterfaceOption>,
    users: Vec<NpppdUserRow>,
}

struct NpppdUserRow {
    index: usize,
    name: String,
    framed_ip: String,
    password_set: bool,
}

fn protocol_str(p: NpppdProtocol) -> &'static str {
    match p {
        NpppdProtocol::L2tp => "l2tp",
        NpppdProtocol::Pptp => "pptp",
    }
}

fn parse_protocol(s: &str) -> Result<NpppdProtocol, ApiError> {
    match s {
        "l2tp" | "" => Ok(NpppdProtocol::L2tp),
        "pptp" => Ok(NpppdProtocol::Pptp),
        other => Err(ApiError::bad_request(format!(
            "invalid npppd protocol: {other}"
        ))),
    }
}

async fn npppd_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/vpn/npppd",
        "PPTP/L2TP (NPPPD)",
        flash.as_ref(),
    );
    let cfg = state.config();
    let n = cfg.npppd.clone();
    let mut pppx_devices = super::configured_device_names(&cfg);
    for index in 0..10 {
        let name = format!("pppx{index}");
        if !pppx_devices.iter().any(|device| device == &name) {
            pppx_devices.push(name);
        }
    }
    let pppx_interface_options =
        super::interface_options(&pppx_devices, std::slice::from_ref(&n.pppx_interface));
    let users = n
        .users
        .iter()
        .enumerate()
        .map(|(index, u)| NpppdUserRow {
            index,
            name: u.name.clone(),
            framed_ip: u.framed_ip.map(|ip| ip.to_string()).unwrap_or_default(),
            password_set: !u.password.is_empty(),
        })
        .collect();
    let tpl = NpppdTemplate {
        enabled: n.enabled,
        protocol: protocol_str(n.protocol).into(),
        listen: n
            .listen
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join("\n"),
        max_sessions: n.max_sessions.map(|v| v.to_string()).unwrap_or_default(),
        pool_start: n.pool_start.map(|v| v.to_string()).unwrap_or_default(),
        pool_end: n.pool_end.map(|v| v.to_string()).unwrap_or_default(),
        local_address: n.local_address.map(|v| v.to_string()).unwrap_or_default(),
        dns_servers: n
            .dns_servers
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join("\n"),
        pppx_interface_options,
        users,
        common,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn npppd_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let protocol = parse_protocol(form_field(&form, "protocol"))?;
        let listen: Vec<IpAddr> =
            parse_ip_list(&parse_lines(form_field(&form, "listen")), "listen address")?;
        let max_sessions = form_opt_u32(&form, "max_sessions", "Maximum sessions")?;
        let pool_start = parse_opt_ipv4(&form, "pool_start", "pool start address")?;
        let pool_end = parse_opt_ipv4(&form, "pool_end", "pool end address")?;
        let local_address = parse_opt_ipv4(&form, "local_address", "local address")?;
        let dns_servers: Vec<IpAddr> = parse_ip_list(
            &parse_lines(form_field(&form, "dns_servers")),
            "DNS server address",
        )?;
        let pppx_interface = form_required(&form, "pppx_interface", "pppx interface")?;
        state.mutate_config(
            actor.actor_name(),
            "npppd.settings.update",
            "npppd",
            None,
            |cfg| {
                cfg.npppd.enabled = enabled;
                cfg.npppd.protocol = protocol;
                cfg.npppd.listen = listen.clone();
                cfg.npppd.max_sessions = max_sessions;
                cfg.npppd.pool_start = pool_start;
                cfg.npppd.pool_end = pool_end;
                cfg.npppd.local_address = local_address;
                cfg.npppd.dns_servers = dns_servers.clone();
                cfg.npppd.pppx_interface = pppx_interface.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/vpn/npppd",
            "success",
            "NPPPD settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn npppd_user_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Username")?;
        let password = form.get("password").cloned().unwrap_or_default();
        if password.is_empty() {
            return Err(ApiError::bad_request("Password is required"));
        }
        let framed_ip = parse_opt_ipv4(&form, "framed_ip", "framed IP address")?;
        let user = NpppdUser {
            name: name.clone(),
            password,
            framed_ip,
        };
        state.mutate_config(
            actor.actor_name(),
            "npppd.user.create",
            &name,
            None,
            |cfg| {
                cfg.npppd.users.push(user.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/vpn/npppd",
            "success",
            &format!("NPPPD user `{name}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn npppd_user_delete(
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
            "npppd.user.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.npppd.users.len() {
                    return Err(ApiError::not_found("NPPPD user not found"));
                }
                cfg.npppd.users.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/vpn/npppd",
            "success",
            "NPPPD user deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}
