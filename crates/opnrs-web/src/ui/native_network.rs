//! Extended network pages: virtual IP aliases, PPPoE, tunnels, multi-WAN
//! gateway groups and HA (CARP, pfsync, config sync).

use super::{
    common_for, form_checkbox, form_field, form_opt_u16, form_opt_u32, form_required, form_u8,
    parse_form, parse_lines, redirect, redirect_flash, render_template, ui_result, verify_form,
    Flash,
};
use crate::auth::AuthActor;
use crate::error::ApiError;
use crate::state::{AppState, REDACTED};
use crate::visibility::parse_ifconfig_blocks;
use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Router};
use opnrs_core::exec::CommandSpec;
use opnrs_core::Id;
use opnrs_net::{
    GatewayGroup, GatewayGroupMember, GatewayGroupMode, IpAlias, Ipv4Config, Ipv4Mode, Ipv6Config,
    Ipv6Mode, PppoeAuthProto, PppoeInterface, PppoePeerFlag, TunnelInterface, TunnelKeepalive,
    TunnelKind, TunnelPrio, VxlanEndpoint, VxlanMode,
};
use opnrs_services::ha::{CarpInterface, HaConfig, HaConfigSync, PfsyncConfig};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/interfaces/virtual_ips",
            get(virtual_ips_page).post(virtual_ip_create),
        )
        .route(
            "/interfaces/virtual_ips/{id}/delete",
            post(virtual_ip_delete),
        )
        .route("/interfaces/pppoe", get(pppoe_page).post(pppoe_create))
        .route("/interfaces/pppoe/{id}/delete", post(pppoe_delete))
        .route("/interfaces/tunnels", get(tunnels_page).post(tunnel_create))
        .route("/interfaces/tunnels/{id}/delete", post(tunnel_delete))
        .route(
            "/interfaces/multiwan",
            get(multiwan_page).post(gateway_group_create),
        )
        .route(
            "/interfaces/multiwan/{id}/delete",
            post(gateway_group_delete),
        )
        .route(
            "/interfaces/gateway_groups",
            get(gateway_groups_redirect).post(gateway_group_create),
        )
        .route(
            "/interfaces/gateway_groups/{id}/delete",
            post(gateway_group_delete),
        )
        .route("/interfaces/ha", get(ha_page))
        .route("/interfaces/ha/settings", post(ha_settings_save))
        .route("/interfaces/ha/carp", post(ha_carp_create))
        .route("/interfaces/ha/carp/{id}/delete", post(ha_carp_delete))
}

// ------------------------------------------------------------------ shared helpers

fn opt_string(form: &HashMap<String, String>, key: &str) -> Option<String> {
    let value = form_field(form, key);
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

fn opt_u8_field(
    form: &HashMap<String, String>,
    key: &str,
    label: &str,
) -> Result<Option<u8>, ApiError> {
    let value = form_field(form, key);
    if value.is_empty() {
        return Ok(None);
    }
    value
        .parse::<u8>()
        .map(Some)
        .map_err(|_| ApiError::bad_request(format!("{label} must be a number between 0 and 255")))
}

fn parse_u32_or(
    form: &HashMap<String, String>,
    key: &str,
    label: &str,
    default: u32,
) -> Result<u32, ApiError> {
    let value = form_field(form, key);
    if value.is_empty() {
        return Ok(default);
    }
    value
        .parse::<u32>()
        .map_err(|_| ApiError::bad_request(format!("{label} must be a non-negative integer")))
}

fn is_redacted_placeholder(value: &str) -> bool {
    let value = value.trim();
    value == REDACTED || value == opnrs_net::REDACTED_SECRET
}

fn resolve_secret(input: &str, existing: Option<String>) -> Option<String> {
    let value = input.trim();
    if value.is_empty() || is_redacted_placeholder(value) {
        existing
    } else {
        Some(value.to_string())
    }
}

fn alias_parent_names(state: &AppState) -> Vec<String> {
    state.config_read(|c| {
        let mut names: Vec<String> = c
            .network
            .interfaces
            .iter()
            .map(|i| i.name.clone())
            .collect();
        names.extend(c.network.vlans.iter().map(|v| v.device.clone()));
        names.extend(c.network.bridges.iter().map(|b| b.device.clone()));
        names.extend(c.network.trunks.iter().map(|t| t.device.clone()));
        names.extend(c.network.aggr.iter().map(|a| a.device.clone()));
        names.extend(c.network.mpls_interfaces.iter().map(|m| m.device.clone()));
        names
    })
}

fn all_device_names(state: &AppState) -> Vec<String> {
    state.config_read(|c| {
        let mut names: Vec<String> = c
            .network
            .interfaces
            .iter()
            .map(|i| i.name.clone())
            .collect();
        names.extend(c.network.vlans.iter().map(|v| v.device.clone()));
        names.extend(c.network.bridges.iter().map(|b| b.device.clone()));
        names.extend(c.network.trunks.iter().map(|t| t.device.clone()));
        names.extend(c.network.aggr.iter().map(|a| a.device.clone()));
        names.extend(c.network.pppoe_interfaces.iter().map(|p| p.device.clone()));
        names.extend(c.network.tunnels.iter().map(|t| t.device.clone()));
        names.extend(c.network.mpls_interfaces.iter().map(|m| m.device.clone()));
        names
    })
}

struct RdomainOption {
    id: u8,
    label: String,
}

fn rdomain_options(state: &AppState) -> Vec<RdomainOption> {
    state.config_read(|c| {
        c.network
            .rdomains
            .iter()
            .filter(|r| r.enabled)
            .map(|r| RdomainOption {
                id: r.id,
                label: if r.name.is_empty() {
                    format!("rdomain {}", r.id)
                } else {
                    format!("{} (rdomain {})", r.name, r.id)
                },
            })
            .collect()
    })
}

fn gateway_names(state: &AppState) -> Vec<String> {
    state.config_read(|c| c.network.gateways.iter().map(|g| g.name.clone()).collect())
}

fn ipv4_summary(cfg: &Ipv4Config) -> String {
    match cfg.mode {
        Ipv4Mode::None => String::new(),
        Ipv4Mode::Dhcp => "DHCP".into(),
        Ipv4Mode::Static => match (cfg.address, cfg.subnet_bits) {
            (Some(a), Some(b)) => format!("{a}/{b}"),
            _ => String::new(),
        },
    }
}

fn ipv6_summary(cfg: &Ipv6Config) -> String {
    match cfg.mode {
        Ipv6Mode::None => String::new(),
        Ipv6Mode::Autoconf => "SLAAC".into(),
        Ipv6Mode::Dhcp6 => "DHCPv6".into(),
        Ipv6Mode::Static => match (cfg.address, cfg.prefix_len) {
            (Some(a), Some(b)) => format!("{a}/{b}"),
            _ => String::new(),
        },
    }
}

fn parse_tunnel_ipv4_form(form: &HashMap<String, String>) -> Result<Ipv4Config, ApiError> {
    match form_field(form, "ipv4_mode") {
        "none" | "" => Ok(Ipv4Config::none()),
        "static" => {
            let addr: Ipv4Addr = form_required(form, "ipv4_address", "IPv4 address")?
                .parse()
                .map_err(|_| ApiError::bad_request("invalid IPv4 address"))?;
            let bits = form_u8(form, "ipv4_subnet_bits", "IPv4 prefix length")?;
            Ok(Ipv4Config::static_address(addr, bits))
        }
        other => Err(ApiError::bad_request(format!(
            "invalid tunnel IPv4 mode: {other}"
        ))),
    }
}

fn parse_tunnel_ipv6_form(form: &HashMap<String, String>) -> Result<Ipv6Config, ApiError> {
    match form_field(form, "ipv6_mode") {
        "none" | "" => Ok(Ipv6Config::none()),
        "static" => {
            let addr: Ipv6Addr = form_required(form, "ipv6_address", "IPv6 address")?
                .parse()
                .map_err(|_| ApiError::bad_request("invalid IPv6 address"))?;
            let prefix = form_u8(form, "ipv6_prefix_len", "IPv6 prefix length")?;
            Ok(Ipv6Config::static_address(addr, prefix))
        }
        other => Err(ApiError::bad_request(format!(
            "invalid tunnel IPv6 mode: {other}"
        ))),
    }
}

// ------------------------------------------------------------------ virtual IP aliases

#[derive(Template)]
#[template(path = "network_virtual_ips.html")]
struct VirtualIpsTemplate {
    common: super::PageCommon,
    rows: Vec<VirtualIpRow>,
    parents: Vec<String>,
}

struct VirtualIpRow {
    id: String,
    interface: String,
    address: String,
    family: String,
    description: String,
    enabled: bool,
}

async fn virtual_ips_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/interfaces/virtual_ips",
        "Virtual IPs",
        flash.as_ref(),
    );
    let rows = state.config_read(|c| {
        c.network
            .ip_aliases
            .iter()
            .map(|a| VirtualIpRow {
                id: a.id.to_string(),
                interface: a.interface.clone(),
                address: a.address.to_string(),
                family: if a.address.is_ipv4() { "inet" } else { "inet6" }.into(),
                description: a.description.clone(),
                enabled: a.enabled,
            })
            .collect()
    });
    render_template(
        StatusCode::OK,
        &VirtualIpsTemplate {
            common,
            rows,
            parents: alias_parent_names(&state),
        },
    )
}

fn parse_virtual_ip_form(form: &HashMap<String, String>, id: Id) -> Result<IpAlias, ApiError> {
    let address: IpAddr = form_required(form, "address", "Alias address")?
        .parse()
        .map_err(|_| ApiError::bad_request("alias address must be an IP address"))?;
    Ok(IpAlias {
        id,
        interface: form_required(form, "interface", "Interface")?,
        address,
        description: form_field(form, "description").to_string(),
        enabled: form_checkbox(form, "enabled"),
    })
}

async fn virtual_ip_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let alias = parse_virtual_ip_form(&form, Id::new())?;
        let id = alias.id.to_string();
        let address = alias.address.to_string();
        state.mutate_config(actor.actor_name(), "ip_alias.create", &id, None, |cfg| {
            cfg.network.ip_aliases.push(alias.clone());
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/virtual_ips",
            "success",
            &format!("Virtual IP `{address}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn virtual_ip_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let target = id.clone();
        state.mutate_config(
            actor.actor_name(),
            "ip_alias.delete",
            &target,
            None,
            |cfg| {
                let pos = cfg
                    .network
                    .ip_aliases
                    .iter()
                    .position(|a| a.id.as_str() == target)
                    .ok_or_else(|| {
                        ApiError::not_found(format!("virtual IP `{target}` not found"))
                    })?;
                cfg.network.ip_aliases.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/interfaces/virtual_ips",
            "success",
            "Virtual IP deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ PPPoE

#[derive(Template)]
#[template(path = "network_pppoe.html")]
struct PppoeTemplate {
    common: super::PageCommon,
    rows: Vec<PppoeRow>,
    parents: Vec<String>,
    rdomains: Vec<RdomainOption>,
}

struct PppoeRow {
    id: String,
    device: String,
    parent: String,
    auth_proto: String,
    auth_name: String,
    auth_key_set: bool,
    peer_proto: String,
    peer_name: String,
    peer_key_set: bool,
    peer_flags: String,
    dial_on_demand: bool,
    add_ipv6_default_route: bool,
    rdomain: String,
    service: String,
    ac: String,
    mtu: String,
    ipv6_eui64: bool,
    add_default_route: bool,
    description: String,
    enabled: bool,
}

fn pppoe_auth_proto_str(proto: PppoeAuthProto) -> &'static str {
    match proto {
        PppoeAuthProto::Pap => "pap",
        PppoeAuthProto::Chap => "chap",
        PppoeAuthProto::None => "none",
    }
}

fn parse_pppoe_auth_proto(input: &str) -> Result<PppoeAuthProto, ApiError> {
    match input {
        "" | "pap" => Ok(PppoeAuthProto::Pap),
        "chap" => Ok(PppoeAuthProto::Chap),
        "none" => Ok(PppoeAuthProto::None),
        other => Err(ApiError::bad_request(format!(
            "invalid PPPoE authentication protocol: {other}"
        ))),
    }
}

fn parse_pppoe_peer_proto(input: &str) -> Result<Option<PppoeAuthProto>, ApiError> {
    match input {
        "" => Ok(None),
        "pap" => Ok(Some(PppoeAuthProto::Pap)),
        "chap" => Ok(Some(PppoeAuthProto::Chap)),
        "none" => Ok(Some(PppoeAuthProto::None)),
        other => Err(ApiError::bad_request(format!(
            "invalid PPPoE peer authentication protocol: {other}"
        ))),
    }
}

fn parse_pppoe_secret(
    form: &HashMap<String, String>,
    key: &str,
    label: &str,
) -> Result<Option<String>, ApiError> {
    let value = form_field(form, key);
    if value.is_empty() {
        Ok(None)
    } else if is_redacted_placeholder(value) {
        Err(ApiError::bad_request(format!(
            "cannot use a redacted placeholder as a new PPPoE {label}"
        )))
    } else {
        Ok(Some(value.to_string()))
    }
}

fn parse_pppoe_form(form: &HashMap<String, String>, id: Id) -> Result<PppoeInterface, ApiError> {
    let auth_key = parse_pppoe_secret(form, "auth_key", "auth key")?;
    let peer_key = parse_pppoe_secret(form, "peer_key", "peer key")?;
    let mut peer_flags = Vec::new();
    if form_checkbox(form, "peer_flag_callin") {
        peer_flags.push(PppoePeerFlag::Callin);
    }
    if form_checkbox(form, "peer_flag_norechallenge") {
        peer_flags.push(PppoePeerFlag::Norechallenge);
    }
    Ok(PppoeInterface {
        id,
        device: form_required(form, "device", "PPPoE device")?,
        parent: form_required(form, "parent", "Parent interface")?,
        description: form_field(form, "description").to_string(),
        enabled: form_checkbox(form, "enabled"),
        auth_proto: parse_pppoe_auth_proto(form_field(form, "auth_proto"))?,
        auth_name: form_field(form, "auth_name").to_string(),
        auth_key,
        peer_proto: parse_pppoe_peer_proto(form_field(form, "peer_proto"))?,
        peer_name: form_field(form, "peer_name").to_string(),
        peer_key,
        peer_flags,
        service: opt_string(form, "service"),
        ac: opt_string(form, "ac"),
        mtu: form_opt_u16(form, "mtu", "MTU")?,
        ipv6_eui64: form_checkbox(form, "ipv6_eui64"),
        add_default_route: form_checkbox(form, "add_default_route"),
        dial_on_demand: form_checkbox(form, "dial_on_demand"),
        add_ipv6_default_route: form_checkbox(form, "add_ipv6_default_route"),
        rdomain: opt_u8_field(form, "rdomain", "Routing domain")?,
    })
}

async fn pppoe_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/interfaces/pppoe",
        "PPPoE Interfaces",
        flash.as_ref(),
    );
    let rows = state.config_read(|c| {
        c.network
            .pppoe_interfaces
            .iter()
            .map(|p| PppoeRow {
                id: p.id.to_string(),
                device: p.device.clone(),
                parent: p.parent.clone(),
                auth_proto: pppoe_auth_proto_str(p.auth_proto).into(),
                auth_name: p.auth_name.clone(),
                auth_key_set: p.auth_key.as_deref().is_some_and(|k| !k.is_empty()),
                peer_proto: p
                    .peer_proto
                    .map(pppoe_auth_proto_str)
                    .unwrap_or_default()
                    .into(),
                peer_name: p.peer_name.clone(),
                peer_key_set: p.peer_key.as_deref().is_some_and(|k| !k.is_empty()),
                peer_flags: p
                    .peer_flags
                    .iter()
                    .map(|flag| flag.as_ifconfig_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                dial_on_demand: p.dial_on_demand,
                add_ipv6_default_route: p.add_ipv6_default_route,
                rdomain: p.rdomain.map(|v| v.to_string()).unwrap_or_default(),
                service: p.service.clone().unwrap_or_default(),
                ac: p.ac.clone().unwrap_or_default(),
                mtu: p.mtu.map(|v| v.to_string()).unwrap_or_default(),
                ipv6_eui64: p.ipv6_eui64,
                add_default_route: p.add_default_route,
                description: p.description.clone(),
                enabled: p.enabled,
            })
            .collect()
    });
    let rdomains = rdomain_options(&state);
    render_template(
        StatusCode::OK,
        &PppoeTemplate {
            common,
            rows,
            parents: all_device_names(&state),
            rdomains,
        },
    )
}

async fn pppoe_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let iface = parse_pppoe_form(&form, Id::new())?;
        let id = iface.id.to_string();
        let device = iface.device.clone();
        state.mutate_config(actor.actor_name(), "pppoe.create", &id, None, |cfg| {
            if cfg
                .network
                .pppoe_interfaces
                .iter()
                .any(|p| p.device == iface.device)
            {
                return Err(ApiError::conflict(format!(
                    "PPPoE interface `{}` already exists",
                    iface.device
                )));
            }
            cfg.network.pppoe_interfaces.push(iface.clone());
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/pppoe",
            "success",
            &format!("PPPoE interface `{device}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn pppoe_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let target = id.clone();
        state.mutate_config(actor.actor_name(), "pppoe.delete", &target, None, |cfg| {
            let pos = cfg
                .network
                .pppoe_interfaces
                .iter()
                .position(|p| p.id.as_str() == target)
                .ok_or_else(|| {
                    ApiError::not_found(format!("PPPoE interface `{target}` not found"))
                })?;
            cfg.network.pppoe_interfaces.remove(pos);
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/pppoe",
            "success",
            "PPPoE interface deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ tunnels

#[derive(Template)]
#[template(path = "network_tunnels.html")]
struct TunnelsTemplate {
    common: super::PageCommon,
    rows: Vec<TunnelRow>,
    parents: Vec<String>,
    rdomains: Vec<RdomainOption>,
}

struct TunnelRow {
    id: String,
    device: String,
    kind: String,
    mode: String,
    local: String,
    remote: String,
    parent: String,
    vxlan: String,
    endpoints_count: usize,
    ttl: String,
    mtu: String,
    rdomain: String,
    tunneldomain: String,
    keepalive: String,
    df: bool,
    prio: String,
    vnetflowid: bool,
    ipv4: String,
    ipv6: String,
    description: String,
    enabled: bool,
}

fn tunnel_kind_str(kind: TunnelKind) -> &'static str {
    kind.as_str()
}

fn vxlan_mode_str(mode: Option<VxlanMode>) -> &'static str {
    match mode {
        Some(VxlanMode::PointToPoint) => "p2p",
        Some(VxlanMode::Learning) => "learning",
        Some(VxlanMode::Endpoint) => "endpoint",
        None => "",
    }
}

fn parse_tunnel_kind(input: &str) -> Result<TunnelKind, ApiError> {
    match input {
        "gif" | "" => Ok(TunnelKind::Gif),
        "gre" => Ok(TunnelKind::Gre),
        "mgre" => Ok(TunnelKind::Mgre),
        "egre" => Ok(TunnelKind::Egre),
        "nvgre" => Ok(TunnelKind::Nvgre),
        "vxlan" => Ok(TunnelKind::Vxlan),
        other => Err(ApiError::bad_request(format!(
            "invalid tunnel kind: {other}"
        ))),
    }
}

fn parse_tunnel_prio(input: &str, label: &str) -> Result<Option<TunnelPrio>, ApiError> {
    let value = input.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let prio = match value {
        "packet" => TunnelPrio::Packet,
        "outer" => TunnelPrio::Outer,
        "payload" => TunnelPrio::Payload,
        other => other
            .parse::<u8>()
            .ok()
            .and_then(TunnelPrio::from_number)
            .ok_or_else(|| {
                ApiError::bad_request(format!("{label} must be 0-7, packet, outer or payload"))
            })?,
    };
    Ok(Some(prio))
}

fn parse_vxlan_endpoints(input: &str) -> Result<Vec<VxlanEndpoint>, ApiError> {
    let mut endpoints = Vec::new();
    for line in parse_lines(input) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 2 {
            return Err(ApiError::bad_request(format!(
                "each VXLAN endpoint line must be `dest_address dest_mac`: `{line}`"
            )));
        }
        let dest_address: IpAddr = parts[0].parse().map_err(|_| {
            ApiError::bad_request(format!(
                "VXLAN endpoint destination address `{}` must be an IP address",
                parts[0]
            ))
        })?;
        let dest_mac = parts[1].to_string();
        endpoints.push(VxlanEndpoint {
            dest_address,
            dest_mac,
        });
    }
    Ok(endpoints)
}

fn parse_tunnel_keepalive(
    form: &HashMap<String, String>,
) -> Result<Option<TunnelKeepalive>, ApiError> {
    let period = form_opt_u16(form, "keepalive_period", "Keepalive period")?;
    let count = form_opt_u16(form, "keepalive_count", "Keepalive count")?;
    match (period, count) {
        (Some(period), Some(count)) => Ok(Some(TunnelKeepalive { period, count })),
        (None, None) => Ok(None),
        (Some(_), None) => Err(ApiError::bad_request(
            "keepalive count is required when keepalive period is set",
        )),
        (None, Some(_)) => Err(ApiError::bad_request(
            "keepalive period is required when keepalive count is set",
        )),
    }
}

fn parse_tunnel_form(form: &HashMap<String, String>, id: Id) -> Result<TunnelInterface, ApiError> {
    let local: IpAddr = form_required(form, "local", "Local address")?
        .parse()
        .map_err(|_| ApiError::bad_request("local address must be an IP address"))?;
    let remote = match form_field(form, "remote") {
        "" => None,
        value => Some(
            value
                .parse::<IpAddr>()
                .map_err(|_| ApiError::bad_request("remote address must be an IP address"))?,
        ),
    };
    let remote_port = form_opt_u16(form, "remote_port", "Remote port")?;
    let vnetid = form_opt_u32(form, "vnetid", "VXLAN VNET ID")?;
    let ttl = opt_u8_field(form, "ttl", "TTL")?;
    let mtu = form_opt_u16(form, "mtu", "MTU")?;
    Ok(TunnelInterface {
        id,
        device: form_required(form, "device", "Tunnel device")?,
        kind: parse_tunnel_kind(form_field(form, "kind"))?,
        description: form_field(form, "description").to_string(),
        enabled: form_checkbox(form, "enabled"),
        parent: opt_string(form, "parent"),
        local,
        remote,
        remote_port,
        vnetid,
        ttl,
        mtu,
        ipv4: parse_tunnel_ipv4_form(form)?,
        ipv6: parse_tunnel_ipv6_form(form)?,
        rdomain: opt_u8_field(form, "rdomain", "Routing domain")?,
        tunneldomain: opt_u8_field(form, "tunneldomain", "Tunnel domain")?,
        df: form_checkbox(form, "df"),
        keepalive: parse_tunnel_keepalive(form)?,
        rxprio: parse_tunnel_prio(form_field(form, "rxprio"), "Receive priority")?,
        txprio: parse_tunnel_prio(form_field(form, "txprio"), "Transmit priority")?,
        vnetflowid: form_checkbox(form, "vnetflowid"),
        endpoints: parse_vxlan_endpoints(form_field(form, "endpoints"))?,
    })
}

async fn tunnels_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/interfaces/tunnels",
        "Tunnels",
        flash.as_ref(),
    );
    let rows = state.config_read(|c| {
        c.network
            .tunnels
            .iter()
            .map(|t| {
                let mut vxlan_parts = Vec::new();
                if let Some(vnetid) = t.vnetid {
                    vxlan_parts.push(format!("vnetid {vnetid}"));
                }
                if let Some(port) = t.remote_port {
                    vxlan_parts.push(format!("port {port}"));
                }
                let mut prio_parts = Vec::new();
                if let Some(prio) = t.rxprio {
                    prio_parts.push(format!("rx {prio}"));
                }
                if let Some(prio) = t.txprio {
                    prio_parts.push(format!("tx {prio}"));
                }
                TunnelRow {
                    id: t.id.to_string(),
                    device: t.device.clone(),
                    kind: tunnel_kind_str(t.kind).into(),
                    mode: vxlan_mode_str(t.vxlan_mode()).into(),
                    local: t.local.to_string(),
                    remote: t.remote.map(|v| v.to_string()).unwrap_or_default(),
                    parent: t.parent.clone().unwrap_or_default(),
                    vxlan: vxlan_parts.join(", "),
                    endpoints_count: t.endpoints.len(),
                    ttl: t.ttl.map(|v| v.to_string()).unwrap_or_default(),
                    mtu: t.mtu.map(|v| v.to_string()).unwrap_or_default(),
                    rdomain: t.rdomain.map(|v| v.to_string()).unwrap_or_default(),
                    tunneldomain: t.tunneldomain.map(|v| v.to_string()).unwrap_or_default(),
                    keepalive: t
                        .keepalive
                        .as_ref()
                        .map(|k| format!("{}s x{}", k.period, k.count))
                        .unwrap_or_default(),
                    df: t.df,
                    prio: prio_parts.join(", "),
                    vnetflowid: t.vnetflowid,
                    ipv4: ipv4_summary(&t.ipv4),
                    ipv6: ipv6_summary(&t.ipv6),
                    description: t.description.clone(),
                    enabled: t.enabled,
                }
            })
            .collect()
    });
    let rdomains = rdomain_options(&state);
    render_template(
        StatusCode::OK,
        &TunnelsTemplate {
            common,
            rows,
            parents: all_device_names(&state),
            rdomains,
        },
    )
}

async fn tunnel_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let tunnel = parse_tunnel_form(&form, Id::new())?;
        let id = tunnel.id.to_string();
        let device = tunnel.device.clone();
        state.mutate_config(actor.actor_name(), "tunnel.create", &id, None, |cfg| {
            if cfg
                .network
                .tunnels
                .iter()
                .any(|t| t.device == tunnel.device)
            {
                return Err(ApiError::conflict(format!(
                    "tunnel device `{}` already exists",
                    tunnel.device
                )));
            }
            cfg.network.tunnels.push(tunnel.clone());
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/tunnels",
            "success",
            &format!("Tunnel `{device}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn tunnel_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let target = id.clone();
        state.mutate_config(actor.actor_name(), "tunnel.delete", &target, None, |cfg| {
            let pos = cfg
                .network
                .tunnels
                .iter()
                .position(|t| t.id.as_str() == target)
                .ok_or_else(|| ApiError::not_found(format!("tunnel `{target}` not found")))?;
            cfg.network.tunnels.remove(pos);
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/tunnels",
            "success",
            "Tunnel deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ multi-WAN gateway groups

#[derive(Debug, Clone, Default, serde::Deserialize)]
struct MultiWanSnapshot {
    #[serde(default)]
    gateways: Vec<HealthSnapshot>,
    #[serde(default)]
    groups: Vec<GroupSnapshot>,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
struct HealthSnapshot {
    #[serde(default)]
    gateway: String,
    #[serde(default)]
    interface: String,
    #[serde(default)]
    address: String,
    #[serde(default)]
    healthy: bool,
    #[serde(default)]
    consecutive_failures: u32,
    #[serde(default)]
    consecutive_successes: u32,
    #[serde(default)]
    last_checked_at: u64,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
struct GroupSnapshot {
    #[serde(default)]
    name: String,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    members: Vec<String>,
    #[serde(default)]
    route_target: Option<String>,
}

#[derive(Template)]
#[template(path = "network_multiwan.html")]
struct MultiWanTemplate {
    common: super::PageCommon,
    rows: Vec<GatewayGroupRow>,
    gateways: Vec<String>,
    health_rows: Vec<HealthRow>,
    group_status_rows: Vec<GroupStatusRow>,
}

struct GatewayGroupRow {
    id: String,
    name: String,
    mode: String,
    enabled: bool,
    members: String,
    check_targets: String,
    thresholds: String,
    timing: String,
    description: String,
}

struct HealthRow {
    gateway: String,
    interface: String,
    address: String,
    healthy: bool,
    failures: u32,
    successes: u32,
    last_checked: String,
}

struct GroupStatusRow {
    name: String,
    mode: String,
    enabled: bool,
    members: String,
    route_target: String,
}

fn gateway_group_mode_str(mode: GatewayGroupMode) -> &'static str {
    match mode {
        GatewayGroupMode::Failover => "failover",
        GatewayGroupMode::LoadBalance => "load_balance",
    }
}

fn parse_gateway_group_mode(input: &str) -> Result<GatewayGroupMode, ApiError> {
    match input {
        "failover" | "" => Ok(GatewayGroupMode::Failover),
        "load_balance" | "loadbalance" | "load-balance" => Ok(GatewayGroupMode::LoadBalance),
        other => Err(ApiError::bad_request(format!(
            "invalid gateway group mode: {other}"
        ))),
    }
}

fn parse_gateway_members(input: &str) -> Result<Vec<GatewayGroupMember>, ApiError> {
    let mut members = Vec::new();
    for line in parse_lines(input) {
        let (gateway, weight) = match line.split_once('=') {
            Some((name, weight)) => {
                let name = name.trim();
                let weight = weight.trim();
                if name.is_empty() {
                    return Err(ApiError::bad_request(format!(
                        "gateway member name is required in `{line}`"
                    )));
                }
                let weight: u16 = weight.parse().map_err(|_| {
                    ApiError::bad_request(format!(
                        "gateway member weight must be a number 1-65535 in `{line}`"
                    ))
                })?;
                (name.to_string(), Some(weight))
            }
            None => (line.clone(), None),
        };
        if gateway.is_empty() {
            return Err(ApiError::bad_request("gateway member name is required"));
        }
        members.push(GatewayGroupMember { gateway, weight });
    }
    Ok(members)
}

fn parse_check_targets(input: &str) -> Result<Vec<IpAddr>, ApiError> {
    let mut targets = Vec::new();
    for line in parse_lines(input) {
        let addr: IpAddr = line.parse().map_err(|_| {
            ApiError::bad_request(format!("check target `{line}` must be an IP address"))
        })?;
        targets.push(addr);
    }
    Ok(targets)
}

fn parse_gateway_group_form(
    form: &HashMap<String, String>,
    id: Id,
) -> Result<GatewayGroup, ApiError> {
    Ok(GatewayGroup {
        id,
        name: form_required(form, "name", "Gateway group name")?,
        mode: parse_gateway_group_mode(form_field(form, "mode"))?,
        members: parse_gateway_members(form_field(form, "members"))?,
        check_targets: parse_check_targets(form_field(form, "check_targets"))?,
        check_interval_secs: parse_u32_or(form, "check_interval_secs", "Check interval", 5)?,
        check_timeout_ms: parse_u32_or(form, "check_timeout_ms", "Check timeout", 1000)?,
        failures_threshold: parse_u32_or(form, "failures_threshold", "Failure threshold", 3)?,
        successes_threshold: parse_u32_or(form, "successes_threshold", "Success threshold", 2)?,
        enabled: form_checkbox(form, "enabled"),
        description: form_field(form, "description").to_string(),
    })
}

async fn gateway_groups_redirect() -> Response {
    redirect("/interfaces/multiwan")
}

async fn multiwan_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/interfaces/multiwan",
        "Multi-WAN",
        flash.as_ref(),
    );
    let rows = state.config_read(|c| {
        c.network
            .gateway_groups
            .iter()
            .map(|g| {
                let members = g
                    .members
                    .iter()
                    .map(|m| match m.weight {
                        Some(w) => format!("{}={w}", m.gateway),
                        None => m.gateway.clone(),
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                let targets = g
                    .check_targets
                    .iter()
                    .map(|t| t.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                GatewayGroupRow {
                    id: g.id.to_string(),
                    name: g.name.clone(),
                    mode: gateway_group_mode_str(g.mode).into(),
                    enabled: g.enabled,
                    members,
                    check_targets: targets,
                    thresholds: format!(
                        "{} fail / {} ok",
                        g.failures_threshold, g.successes_threshold
                    ),
                    timing: format!("{}s / {}ms", g.check_interval_secs, g.check_timeout_ms),
                    description: g.description.clone(),
                }
            })
            .collect()
    });
    let snapshot_value = crate::multiwan_runtime::status_snapshot(&state);
    let snapshot: MultiWanSnapshot = serde_json::from_value(snapshot_value).unwrap_or_default();
    let health_rows = snapshot
        .gateways
        .iter()
        .map(|h| HealthRow {
            gateway: h.gateway.clone(),
            interface: h.interface.clone(),
            address: h.address.clone(),
            healthy: h.healthy,
            failures: h.consecutive_failures,
            successes: h.consecutive_successes,
            last_checked: if h.last_checked_at == 0 {
                "never".into()
            } else {
                h.last_checked_at.to_string()
            },
        })
        .collect();
    let group_status_rows = snapshot
        .groups
        .iter()
        .map(|g| GroupStatusRow {
            name: g.name.clone(),
            mode: g.mode.clone(),
            enabled: g.enabled,
            members: g.members.join(", "),
            route_target: g.route_target.clone().unwrap_or_default(),
        })
        .collect();
    render_template(
        StatusCode::OK,
        &MultiWanTemplate {
            common,
            rows,
            gateways: gateway_names(&state),
            health_rows,
            group_status_rows,
        },
    )
}

async fn gateway_group_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let group = parse_gateway_group_form(&form, Id::new())?;
        let id = group.id.to_string();
        let name = group.name.clone();
        state.mutate_config(
            actor.actor_name(),
            "gateway_group.create",
            &id,
            None,
            |cfg| {
                if cfg
                    .network
                    .gateway_groups
                    .iter()
                    .any(|g| g.name.eq_ignore_ascii_case(&group.name))
                {
                    return Err(ApiError::conflict(format!(
                        "gateway group `{}` already exists",
                        group.name
                    )));
                }
                cfg.network.gateway_groups.push(group.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/interfaces/multiwan",
            "success",
            &format!("Gateway group `{name}` created."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn gateway_group_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let target = id.clone();
        state.mutate_config(
            actor.actor_name(),
            "gateway_group.delete",
            &target,
            None,
            |cfg| {
                let pos = cfg
                    .network
                    .gateway_groups
                    .iter()
                    .position(|g| g.id.as_str() == target)
                    .ok_or_else(|| {
                        ApiError::not_found(format!("gateway group `{target}` not found"))
                    })?;
                cfg.network.gateway_groups.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/interfaces/multiwan",
            "success",
            "Gateway group deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ HA (CARP / pfsync / config sync)

#[derive(Template)]
#[template(path = "network_ha.html")]
struct HaTemplate {
    common: super::PageCommon,
    enabled: bool,
    preempt: bool,
    pfsync_enabled: bool,
    pfsync_device: String,
    pfsync_syncdev: String,
    pfsync_syncdev_options: Vec<super::InterfaceOption>,
    pfsync_syncpeer: String,
    pfsync_defer: bool,
    pfsync_maxupd: String,
    pfsync_description: String,
    config_sync_enabled: bool,
    config_sync_peer_url: String,
    config_sync_peer_token_set: bool,
    config_sync_auto_push: bool,
    config_sync_verify_tls: bool,
    config_sync_timeout_secs: u32,
    carp_rows: Vec<CarpRow>,
    parents: Vec<String>,
    status_error: String,
    carp_status: Vec<CarpStatusRow>,
    pfsync_status: Vec<PfsyncStatusRow>,
    last_sync: String,
}

struct CarpRow {
    id: String,
    device: String,
    parent: String,
    address: String,
    prefix_len: u8,
    vhid: u8,
    advbase: u8,
    advskew: u8,
    pass_set: bool,
    description: String,
    enabled: bool,
}

struct CarpStatusRow {
    interface: String,
    state: String,
    vhid: String,
    advskew: String,
    advbase: String,
    carpdev: String,
}

struct PfsyncStatusRow {
    interface: String,
    syncdev: String,
    syncpeer: String,
    defer: bool,
    maxupd: String,
}

fn parse_carp_status(name: &str, body: &str) -> CarpStatusRow {
    let mut state = String::new();
    let mut vhid = String::new();
    let mut advskew = String::new();
    let mut advbase = String::new();
    let mut carpdev = String::new();
    let tokens: Vec<&str> = body.split_whitespace().collect();
    for (i, tok) in tokens.iter().enumerate() {
        if *tok == "vhid" {
            vhid = tokens.get(i + 1).copied().unwrap_or("").to_string();
        } else if *tok == "advskew" {
            advskew = tokens.get(i + 1).copied().unwrap_or("").to_string();
        } else if *tok == "advbase" {
            advbase = tokens.get(i + 1).copied().unwrap_or("").to_string();
        } else if *tok == "carpdev" {
            carpdev = tokens.get(i + 1).copied().unwrap_or("").to_string();
        } else if *tok == "MASTER" || tok.ends_with("MASTER") {
            state = "master".into();
        } else if *tok == "BACKUP" || tok.ends_with("BACKUP") {
            state = "backup".into();
        } else if *tok == "INIT" || tok.ends_with("INIT") {
            state = "init".into();
        }
    }
    if state.is_empty() {
        if body.contains("carp: MASTER") {
            state = "master".into();
        } else if body.contains("carp: BACKUP") {
            state = "backup".into();
        } else {
            state = "unknown".into();
        }
    }
    CarpStatusRow {
        interface: name.to_string(),
        state,
        vhid,
        advskew,
        advbase,
        carpdev,
    }
}

fn parse_pfsync_status(name: &str, body: &str) -> PfsyncStatusRow {
    let mut syncdev = String::new();
    let mut syncpeer = String::new();
    let mut defer = false;
    let mut maxupd = String::new();
    let tokens: Vec<&str> = body.split_whitespace().collect();
    for (i, raw_tok) in tokens.iter().enumerate() {
        let tok = raw_tok.trim_end_matches(':');
        if tok == "syncdev" {
            syncdev = tokens
                .get(i + 1)
                .copied()
                .unwrap_or("")
                .trim_end_matches(':')
                .to_string();
        } else if tok == "syncpeer" {
            syncpeer = tokens
                .get(i + 1)
                .copied()
                .unwrap_or("")
                .trim_end_matches(':')
                .to_string();
        } else if tok == "defer" {
            defer = true;
        } else if tok == "maxupd" {
            if let Some(value) = tokens
                .get(i + 1)
                .and_then(|v| v.trim_end_matches(':').parse::<u32>().ok())
            {
                maxupd = value.to_string();
            }
        }
    }
    PfsyncStatusRow {
        interface: name.to_string(),
        syncdev,
        syncpeer,
        defer,
        maxupd,
    }
}

async fn collect_ifconfig_output(state: &Arc<AppState>) -> Result<String, String> {
    let st = state.clone();
    let spec = CommandSpec::new("ifconfig").arg("-a");
    let out = tokio::task::spawn_blocking(move || st.executor.execute(&spec))
        .await
        .map_err(|e| format!("ifconfig task failed: {e}"))?
        .map_err(|e| format!("ifconfig failed: {e}"))?;
    if out.success() {
        Ok(out.stdout)
    } else {
        Err(format!("ifconfig failed: {}", out.stderr.trim()))
    }
}

fn parse_ha_settings_form(
    form: &HashMap<String, String>,
    existing: &HaConfig,
) -> Result<HaConfig, ApiError> {
    let pfsync_device = {
        let value = form_field(form, "pfsync_device");
        if value.is_empty() {
            existing.pfsync.device.clone()
        } else {
            value.to_string()
        }
    };
    let syncpeer = match form_field(form, "pfsync_syncpeer") {
        "" => None,
        value => Some(
            value
                .parse::<IpAddr>()
                .map_err(|_| ApiError::bad_request("pfsync syncpeer must be an IP address"))?,
        ),
    };
    let pfsync = PfsyncConfig {
        enabled: form_checkbox(form, "pfsync_enabled"),
        device: pfsync_device,
        syncdev: opt_string(form, "pfsync_syncdev"),
        syncpeer,
        defer: form_checkbox(form, "pfsync_defer"),
        maxupd: opt_u8_field(form, "pfsync_maxupd", "pfsync maxupd")?,
        description: form_field(form, "pfsync_description").to_string(),
    };
    let timeout_secs = {
        let value = form_field(form, "config_sync_timeout_secs");
        if value.is_empty() {
            existing.config_sync.timeout_secs
        } else {
            value.parse::<u32>().map_err(|_| {
                ApiError::bad_request("config sync timeout must be a non-negative integer")
            })?
        }
    };
    let peer_url_raw = form_field(form, "config_sync_peer_url").trim().to_string();
    let peer_url = if peer_url_raw == REDACTED
        || (!existing.config_sync.peer_url.is_empty()
            && crate::redaction::is_redacted_url_input(
                &peer_url_raw,
                &existing.config_sync.peer_url,
            )) {
        if existing.config_sync.peer_url.is_empty() && peer_url_raw == REDACTED {
            return Err(ApiError::bad_request(
                "cannot use a redacted placeholder as a new HA peer URL",
            ));
        }
        existing.config_sync.peer_url.clone()
    } else {
        peer_url_raw
    };
    let config_sync = HaConfigSync {
        enabled: form_checkbox(form, "config_sync_enabled"),
        peer_url,
        peer_token: resolve_secret(
            form_field(form, "config_sync_peer_token"),
            existing.config_sync.peer_token.clone(),
        ),
        auto_push: form_checkbox(form, "config_sync_auto_push"),
        verify_tls: form_checkbox(form, "config_sync_verify_tls"),
        timeout_secs,
    };
    Ok(HaConfig {
        enabled: form_checkbox(form, "enabled"),
        pfsync,
        config_sync,
        carp: existing.carp.clone(),
        preempt: form_checkbox(form, "preempt"),
    })
}

fn parse_carp_form(form: &HashMap<String, String>, id: Id) -> Result<CarpInterface, ApiError> {
    let address: IpAddr = form_required(form, "address", "CARP address")?
        .parse()
        .map_err(|_| ApiError::bad_request("CARP address must be an IP address"))?;
    let pass = {
        let value = form_field(form, "pass");
        if value.is_empty() {
            None
        } else if is_redacted_placeholder(value) {
            return Err(ApiError::bad_request(
                "cannot use a redacted placeholder as a new CARP passphrase",
            ));
        } else {
            Some(value.to_string())
        }
    };
    Ok(CarpInterface {
        id,
        device: form_required(form, "device", "CARP device")?,
        parent: form_required(form, "parent", "Parent interface")?,
        address,
        prefix_len: form_u8(form, "prefix_len", "Prefix length")?,
        vhid: form_u8(form, "vhid", "VHID")?,
        advbase: opt_u8_field(form, "advbase", "advbase")?.unwrap_or(1),
        advskew: opt_u8_field(form, "advskew", "advskew")?.unwrap_or(0),
        pass,
        description: form_field(form, "description").to_string(),
        enabled: form_checkbox(form, "enabled"),
    })
}

async fn ha_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/interfaces/ha",
        "High Availability",
        flash.as_ref(),
    );
    let ha = state.config().ha;
    let carp_rows = ha
        .carp
        .iter()
        .map(|c| CarpRow {
            id: c.id.to_string(),
            device: c.device.clone(),
            parent: c.parent.clone(),
            address: c.address.to_string(),
            prefix_len: c.prefix_len,
            vhid: c.vhid,
            advbase: c.advbase,
            advskew: c.advskew,
            pass_set: c.pass.as_deref().is_some_and(|p| !p.is_empty()),
            description: c.description.clone(),
            enabled: c.enabled,
        })
        .collect();
    let last_sync = state
        .ha_sync_status
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .map(|v| {
            let ok = v.get("ok").and_then(|b| b.as_bool()).unwrap_or(false);
            let peer = v.get("peer").and_then(|s| s.as_str()).unwrap_or("");
            let message = v.get("message").and_then(|s| s.as_str()).unwrap_or("");
            format!(
                "{} - {} {}",
                if ok { "ok" } else { "failed" },
                peer,
                message
            )
        })
        .unwrap_or_else(|| "No configuration sync push recorded yet.".into());
    let (status_error, carp_status, pfsync_status) = match collect_ifconfig_output(&state).await {
        Ok(output) => {
            let mut carp = Vec::new();
            let mut pfsync = Vec::new();
            for (name, body) in parse_ifconfig_blocks(&output) {
                if name.starts_with("carp") {
                    carp.push(parse_carp_status(&name, &body));
                } else if name.starts_with("pfsync") {
                    pfsync.push(parse_pfsync_status(&name, &body));
                }
            }
            (String::new(), carp, pfsync)
        }
        Err(e) => (e, Vec::new(), Vec::new()),
    };
    let pfsync_syncdev = ha.pfsync.syncdev.clone().unwrap_or_default();
    let pfsync_syncdev_options = super::interface_options(
        &all_device_names(&state),
        std::slice::from_ref(&pfsync_syncdev),
    );
    render_template(
        StatusCode::OK,
        &HaTemplate {
            common,
            enabled: ha.enabled,
            preempt: ha.preempt,
            pfsync_enabled: ha.pfsync.enabled,
            pfsync_device: ha.pfsync.device.clone(),
            pfsync_syncdev,
            pfsync_syncdev_options,
            pfsync_syncpeer: ha
                .pfsync
                .syncpeer
                .map(|v| v.to_string())
                .unwrap_or_default(),
            pfsync_defer: ha.pfsync.defer,
            pfsync_maxupd: ha.pfsync.maxupd.map(|v| v.to_string()).unwrap_or_default(),
            pfsync_description: ha.pfsync.description.clone(),
            config_sync_enabled: ha.config_sync.enabled,
            config_sync_peer_url: crate::redaction::redact_url_for_display(
                &ha.config_sync.peer_url,
            ),
            config_sync_peer_token_set: ha
                .config_sync
                .peer_token
                .as_deref()
                .is_some_and(|t| !t.is_empty()),
            config_sync_auto_push: ha.config_sync.auto_push,
            config_sync_verify_tls: ha.config_sync.verify_tls,
            config_sync_timeout_secs: ha.config_sync.timeout_secs,
            carp_rows,
            parents: alias_parent_names(&state),
            status_error,
            carp_status,
            pfsync_status,
            last_sync,
        },
    )
}

async fn ha_settings_save(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let existing = state.config().ha;
        let updated = parse_ha_settings_form(&form, &existing)?;
        state.mutate_config(actor.actor_name(), "ha.update", "ha", None, |cfg| {
            cfg.ha = updated.clone();
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/ha",
            "success",
            "High availability settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ha_carp_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let entry = parse_carp_form(&form, Id::new())?;
        let device = entry.device.clone();
        state.mutate_config(actor.actor_name(), "ha.carp.create", &device, None, |cfg| {
            if cfg.ha.carp.iter().any(|c| c.device == entry.device) {
                return Err(ApiError::conflict(format!(
                    "CARP device `{}` already exists",
                    entry.device
                )));
            }
            cfg.ha.carp.push(entry.clone());
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/ha",
            "success",
            &format!("CARP interface `{device}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ha_carp_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let target = id.clone();
        state.mutate_config(actor.actor_name(), "ha.carp.delete", &target, None, |cfg| {
            let pos = cfg
                .ha
                .carp
                .iter()
                .position(|c| c.id.as_str() == target)
                .ok_or_else(|| {
                    ApiError::not_found(format!("CARP interface `{target}` not found"))
                })?;
            cfg.ha.carp.remove(pos);
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/ha",
            "success",
            "CARP interface deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn virtual_ip_form_parser_validates_address() {
        let alias = parse_virtual_ip_form(
            &form(&[
                ("interface", "em0"),
                ("address", "192.0.2.20"),
                ("description", "extra"),
                ("enabled", "1"),
            ]),
            Id::new(),
        )
        .unwrap();
        assert_eq!(alias.interface, "em0");
        assert_eq!(alias.address, "192.0.2.20".parse::<IpAddr>().unwrap());
        assert!(alias.enabled);
        assert!(parse_virtual_ip_form(
            &form(&[("interface", "em0"), ("address", "nope")]),
            Id::new()
        )
        .is_err());
        assert!(parse_virtual_ip_form(&form(&[("address", "192.0.2.20")]), Id::new()).is_err());
    }

    #[test]
    fn pppoe_form_parser_defaults_and_rejects_redacted_key() {
        let iface = parse_pppoe_form(
            &form(&[
                ("device", "pppoe0"),
                ("parent", "em1"),
                ("auth_proto", "chap"),
                ("auth_name", "user@isp"),
                ("auth_key", "secret"),
                ("mtu", "1492"),
                ("ipv6_eui64", "1"),
                ("add_default_route", "1"),
                ("enabled", "1"),
            ]),
            Id::new(),
        )
        .unwrap();
        assert_eq!(iface.auth_proto, PppoeAuthProto::Chap);
        assert_eq!(iface.auth_key.as_deref(), Some("secret"));
        assert_eq!(iface.mtu, Some(1492));
        assert!(iface.ipv6_eui64 && iface.add_default_route && iface.enabled);
        assert_eq!(iface.peer_proto, None);
        assert_eq!(iface.peer_name, "");
        assert_eq!(iface.peer_key, None);
        assert!(iface.peer_flags.is_empty());
        assert!(!iface.dial_on_demand && !iface.add_ipv6_default_route);
        assert_eq!(iface.rdomain, None);

        let peer = parse_pppoe_form(
            &form(&[
                ("device", "pppoe2"),
                ("parent", "em1"),
                ("auth_proto", "pap"),
                ("auth_name", "user@isp"),
                ("auth_key", "secret"),
                ("peer_proto", "chap"),
                ("peer_name", "peer@isp"),
                ("peer_key", "peersecret"),
                ("peer_flag_callin", "1"),
                ("peer_flag_norechallenge", "1"),
                ("dial_on_demand", "1"),
                ("add_ipv6_default_route", "1"),
                ("rdomain", "2"),
                ("enabled", "1"),
            ]),
            Id::new(),
        )
        .unwrap();
        assert_eq!(peer.peer_proto, Some(PppoeAuthProto::Chap));
        assert_eq!(peer.peer_name, "peer@isp");
        assert_eq!(peer.peer_key.as_deref(), Some("peersecret"));
        assert_eq!(
            peer.peer_flags,
            vec![PppoePeerFlag::Callin, PppoePeerFlag::Norechallenge]
        );
        assert!(peer.dial_on_demand && peer.add_ipv6_default_route);
        assert_eq!(peer.rdomain, Some(2));

        assert!(parse_pppoe_form(
            &form(&[
                ("device", "pppoe3"),
                ("parent", "em1"),
                ("auth_proto", "none"),
                ("peer_key", "<redacted>")
            ]),
            Id::new()
        )
        .is_err());
        assert!(parse_pppoe_form(
            &form(&[
                ("device", "pppoe3"),
                ("parent", "em1"),
                ("auth_proto", "none"),
                ("peer_proto", "bogus")
            ]),
            Id::new()
        )
        .is_err());

        let none = parse_pppoe_form(
            &form(&[
                ("device", "pppoe1"),
                ("parent", "em2"),
                ("auth_proto", "none"),
                ("auth_key", ""),
            ]),
            Id::new(),
        )
        .unwrap();
        assert_eq!(none.auth_proto, PppoeAuthProto::None);
        assert_eq!(none.auth_key, None);

        assert!(parse_pppoe_form(
            &form(&[
                ("device", "pppoe0"),
                ("parent", "em1"),
                ("auth_key", "[redacted]")
            ]),
            Id::new()
        )
        .is_err());
        assert!(parse_pppoe_form(&form(&[("device", "pppoe0")]), Id::new()).is_err());
    }

    #[test]
    fn tunnel_form_parser_handles_optional_vxlan_fields_and_ip_modes() {
        let tunnel = parse_tunnel_form(
            &form(&[
                ("kind", "vxlan"),
                ("device", "vxlan0"),
                ("parent", "em0"),
                ("local", "192.0.2.1"),
                ("remote", "198.51.100.2"),
                ("remote_port", "4789"),
                ("vnetid", "42"),
                ("ttl", "64"),
                ("mtu", "1400"),
                ("ipv4_mode", "static"),
                ("ipv4_address", "10.0.0.1"),
                ("ipv4_subnet_bits", "24"),
                ("ipv6_mode", "none"),
                ("enabled", "1"),
            ]),
            Id::new(),
        )
        .unwrap();
        assert_eq!(tunnel.kind, TunnelKind::Vxlan);
        assert_eq!(tunnel.parent.as_deref(), Some("em0"));
        assert_eq!(tunnel.remote_port, Some(4789));
        assert_eq!(tunnel.vnetid, Some(42));
        assert_eq!(tunnel.ttl, Some(64));
        assert_eq!(tunnel.mtu, Some(1400));
        assert_eq!(tunnel.ipv4.mode, Ipv4Mode::Static);
        assert_eq!(tunnel.ipv4.subnet_bits, Some(24));
        assert_eq!(tunnel.ipv6.mode, Ipv6Mode::None);
        assert_eq!(tunnel.rdomain, None);
        assert_eq!(tunnel.tunneldomain, None);
        assert!(!tunnel.df && !tunnel.vnetflowid);
        assert_eq!(tunnel.keepalive, None);
        assert_eq!(tunnel.rxprio, None);
        assert_eq!(tunnel.txprio, None);
        assert!(tunnel.endpoints.is_empty());

        let gif = parse_tunnel_form(
            &form(&[
                ("kind", "gif"),
                ("device", "gif0"),
                ("local", "192.0.2.1"),
                ("remote", "198.51.100.2"),
                ("ipv4_mode", "none"),
                ("ipv6_mode", "static"),
                ("ipv6_address", "2001:db8::1"),
                ("ipv6_prefix_len", "64"),
            ]),
            Id::new(),
        )
        .unwrap();
        assert_eq!(gif.kind, TunnelKind::Gif);
        assert_eq!(gif.parent, None);
        assert_eq!(gif.remote_port, None);
        assert_eq!(gif.ipv6.mode, Ipv6Mode::Static);
        assert!(!gif.enabled);

        assert!(parse_tunnel_form(
            &form(&[("device", "gif0"), ("local", "not-an-ip")]),
            Id::new()
        )
        .is_err());
        assert!(parse_tunnel_form(
            &form(&[
                ("device", "gif0"),
                ("local", "192.0.2.1"),
                ("ipv4_mode", "dhcp")
            ]),
            Id::new()
        )
        .is_err());
    }

    #[test]
    fn tunnel_form_parser_supports_new_kinds_options_and_validation() {
        for (input, expected) in [
            ("gif", TunnelKind::Gif),
            ("gre", TunnelKind::Gre),
            ("mgre", TunnelKind::Mgre),
            ("egre", TunnelKind::Egre),
            ("nvgre", TunnelKind::Nvgre),
            ("vxlan", TunnelKind::Vxlan),
        ] {
            assert_eq!(parse_tunnel_kind(input).unwrap(), expected);
        }
        assert!(parse_tunnel_kind("bogus").is_err());

        let gre = parse_tunnel_form(
            &form(&[
                ("kind", "gre"),
                ("device", "gre0"),
                ("local", "192.0.2.1"),
                ("remote", "198.51.100.2"),
                ("keepalive_period", "10"),
                ("keepalive_count", "3"),
                ("rxprio", "outer"),
                ("txprio", "packet"),
                ("df", "1"),
                ("vnetflowid", "1"),
                ("rdomain", "1"),
                ("tunneldomain", "2"),
            ]),
            Id::new(),
        )
        .unwrap();
        assert_eq!(gre.rdomain, Some(1));
        assert_eq!(gre.tunneldomain, Some(2));
        assert_eq!(
            gre.keepalive,
            Some(TunnelKeepalive {
                period: 10,
                count: 3
            })
        );
        assert_eq!(gre.rxprio, Some(TunnelPrio::Outer));
        assert_eq!(gre.txprio, Some(TunnelPrio::Packet));
        assert!(gre.df && gre.vnetflowid);

        let vxlan = parse_tunnel_form(
            &form(&[
                ("kind", "vxlan"),
                ("device", "vxlan1"),
                ("local", "192.0.2.1"),
                ("rxprio", "5"),
                ("txprio", "payload"),
                (
                    "endpoints",
                    "203.0.113.20 02:00:00:00:00:20\n203.0.113.21 02:00:00:00:00:21",
                ),
            ]),
            Id::new(),
        )
        .unwrap();
        assert_eq!(vxlan.remote, None);
        assert_eq!(vxlan.rxprio, Some(TunnelPrio::Prio(5)));
        assert_eq!(vxlan.txprio, Some(TunnelPrio::Payload));
        assert_eq!(vxlan.endpoints.len(), 2);
        assert_eq!(vxlan.endpoints[0].dest_mac, "02:00:00:00:00:20");

        assert!(parse_tunnel_form(
            &form(&[
                ("device", "gre0"),
                ("local", "192.0.2.1"),
                ("remote", "198.51.100.2"),
                ("keepalive_period", "10"),
            ]),
            Id::new()
        )
        .is_err());
        assert!(parse_tunnel_form(
            &form(&[
                ("device", "gre0"),
                ("local", "192.0.2.1"),
                ("remote", "198.51.100.2"),
                ("rxprio", "9"),
            ]),
            Id::new()
        )
        .is_err());
        assert!(parse_tunnel_form(
            &form(&[
                ("device", "vxlan0"),
                ("local", "192.0.2.1"),
                ("endpoints", "203.0.113.20"),
            ]),
            Id::new()
        )
        .is_err());
    }

    #[test]
    fn gateway_group_form_parser_parses_members_targets_and_defaults() {
        let members = parse_gateway_members("WAN1\nWAN2=5\n").unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].gateway, "WAN1");
        assert_eq!(members[0].weight, None);
        assert_eq!(members[1].gateway, "WAN2");
        assert_eq!(members[1].weight, Some(5));
        assert!(parse_gateway_members("WAN1=abc").is_err());

        let targets = parse_check_targets("192.0.2.1\n2001:db8::1").unwrap();
        assert_eq!(targets.len(), 2);
        assert!(parse_check_targets("not-an-ip").is_err());

        let group = parse_gateway_group_form(
            &form(&[
                ("name", "WAN_FAIL"),
                ("mode", "load_balance"),
                ("members", "WAN1=2\nWAN2=1"),
                ("check_targets", "192.0.2.1"),
                ("description", "dual wan"),
                ("enabled", "1"),
            ]),
            Id::new(),
        )
        .unwrap();
        assert_eq!(group.mode, GatewayGroupMode::LoadBalance);
        assert_eq!(group.check_interval_secs, 5);
        assert_eq!(group.check_timeout_ms, 1000);
        assert_eq!(group.failures_threshold, 3);
        assert_eq!(group.successes_threshold, 2);
        assert_eq!(group.members.len(), 2);
        assert!(group.enabled);
        assert!(
            parse_gateway_group_form(&form(&[("name", "x"), ("mode", "bogus")]), Id::new())
                .is_err()
        );
    }

    #[test]
    fn ha_secret_helpers_preserve_blank_or_redacted_values() {
        assert_eq!(resolve_secret("", Some("old".into())), Some("old".into()));
        assert_eq!(
            resolve_secret("[redacted]", Some("old".into())),
            Some("old".into())
        );
        assert_eq!(
            resolve_secret("<redacted>", Some("old".into())),
            Some("old".into())
        );
        assert_eq!(
            resolve_secret("new-token", Some("old".into())),
            Some("new-token".into())
        );
        assert_eq!(resolve_secret("", None), None);
        assert!(is_redacted_placeholder("[redacted]"));
        assert!(!is_redacted_placeholder("token"));
    }

    #[test]
    fn ha_settings_form_preserves_stored_token_and_parses_fields() {
        let mut existing = HaConfig::default();
        existing.config_sync.peer_token = Some("stored-token".into());
        let updated = parse_ha_settings_form(
            &form(&[
                ("enabled", "1"),
                ("preempt", "1"),
                ("pfsync_enabled", "1"),
                ("pfsync_device", "pfsync0"),
                ("pfsync_syncdev", "em2"),
                ("pfsync_syncpeer", "192.0.2.2"),
                ("pfsync_defer", "1"),
                ("pfsync_maxupd", "4"),
                ("config_sync_enabled", "1"),
                ("config_sync_peer_url", "https://peer.example.test"),
                ("config_sync_peer_token", ""),
                ("config_sync_auto_push", "1"),
                ("config_sync_verify_tls", "1"),
                ("config_sync_timeout_secs", "15"),
            ]),
            &existing,
        )
        .unwrap();
        assert!(updated.enabled && updated.preempt);
        assert!(updated.pfsync.enabled && updated.pfsync.defer);
        assert_eq!(updated.pfsync.syncdev.as_deref(), Some("em2"));
        assert_eq!(updated.pfsync.syncpeer, Some("192.0.2.2".parse().unwrap()));
        assert_eq!(updated.pfsync.maxupd, Some(4));
        assert!(updated.config_sync.enabled && updated.config_sync.auto_push);
        assert!(updated.config_sync.verify_tls);
        assert_eq!(updated.config_sync.timeout_secs, 15);
        assert_eq!(
            updated.config_sync.peer_token.as_deref(),
            Some("stored-token")
        );

        let replaced = parse_ha_settings_form(
            &form(&[
                ("config_sync_peer_token", "fresh-token"),
                ("config_sync_peer_url", "https://peer.example.test"),
            ]),
            &existing,
        )
        .unwrap();
        assert_eq!(
            replaced.config_sync.peer_token.as_deref(),
            Some("fresh-token")
        );
        assert!(!replaced.config_sync.verify_tls);
        assert_eq!(
            replaced.config_sync.timeout_secs,
            existing.config_sync.timeout_secs
        );

        assert!(parse_ha_settings_form(&form(&[("pfsync_syncpeer", "bad")]), &existing).is_err());
    }

    #[test]
    fn carp_form_parser_defaults_timing_and_rejects_placeholder_pass() {
        let entry = parse_carp_form(
            &form(&[
                ("device", "carp0"),
                ("parent", "em0"),
                ("address", "192.0.2.1"),
                ("prefix_len", "24"),
                ("vhid", "10"),
                ("pass", "secret"),
                ("enabled", "1"),
            ]),
            Id::new(),
        )
        .unwrap();
        assert_eq!(entry.device, "carp0");
        assert_eq!(entry.advbase, 1);
        assert_eq!(entry.advskew, 0);
        assert_eq!(entry.pass.as_deref(), Some("secret"));

        assert!(parse_carp_form(
            &form(&[
                ("device", "carp0"),
                ("parent", "em0"),
                ("address", "192.0.2.1"),
                ("prefix_len", "24"),
                ("vhid", "10"),
                ("pass", "[redacted]"),
            ]),
            Id::new()
        )
        .is_err());
    }

    #[test]
    fn ifconfig_status_parsers_extract_carp_and_pfsync() {
        let sample = "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 192.0.2.1 netmask 0xffffff00\ncarp0: flags=8943<UP,BROADCAST,RUNNING,PROMISC,SIMPLEX,MULTICAST> mtu 1500\n\tcarp: MASTER carpdev em0 vhid 10 advbase 1 advskew 0\n\tinet 192.0.2.50 netmask 0xffffff00\npfsync0: flags=41<UP,RUNNING> mtu 1500\n\tsyncdev em2 syncpeer 192.0.2.2 defer maxupd 5\n";
        let blocks = parse_ifconfig_blocks(sample);
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[1].0, "carp0");
        let carp = parse_carp_status(&blocks[1].0, &blocks[1].1);
        assert_eq!(carp.state, "master");
        assert_eq!(carp.vhid, "10");
        assert_eq!(carp.advbase, "1");
        assert_eq!(carp.advskew, "0");
        assert_eq!(carp.carpdev, "em0");
        let pfsync = parse_pfsync_status(&blocks[2].0, &blocks[2].1);
        assert_eq!(pfsync.syncdev, "em2");
        assert_eq!(pfsync.syncpeer, "192.0.2.2");
        assert!(pfsync.defer);
        assert_eq!(pfsync.maxupd, "5");

        let colon = parse_pfsync_status("pfsync1", "syncdev: em3 maxupd: 4 syncpeer: 192.0.2.3");
        assert_eq!(colon.syncdev, "em3");
        assert_eq!(colon.syncpeer, "192.0.2.3");
        assert_eq!(colon.maxupd, "4");
    }
}
