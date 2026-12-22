//! Network pages: interfaces, VLANs, bridges, trunks, gateways, static routes.

use super::{
    common_for, form_checkbox, form_field, form_required, form_u16, form_u8, parse_form,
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
use opnrs_core::Id;
use opnrs_net::{
    Aggr, AggrLacpMode, AggrLacpTimeout, Bridge, Gateway, Interface, Ipv4Config, Ipv6Config,
    MplsInterface, MplsKind, MplsNeighbor, NetFamily, Rdomain, StaticRoute, Trunk, TrunkProto,
    Vlan, VlanRxPrio, VlanTxPrio,
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/interfaces/assignments",
            get(interfaces_page).post(interface_create),
        )
        .route(
            "/interfaces/assignments/edit/{name}",
            get(interface_edit_page).post(interface_update),
        )
        .route(
            "/interfaces/assignments/{name}/delete",
            post(interface_delete),
        )
        .route("/interfaces/vlans", get(vlans_page).post(vlan_create))
        .route(
            "/interfaces/vlans/edit/{id}",
            get(vlan_edit_page).post(vlan_update),
        )
        .route("/interfaces/vlans/{id}/delete", post(vlan_delete))
        .route("/interfaces/bridges", get(bridges_page).post(bridge_create))
        .route(
            "/interfaces/bridges/edit/{id}",
            get(bridge_edit_page).post(bridge_update),
        )
        .route("/interfaces/bridges/{id}/delete", post(bridge_delete))
        .route("/interfaces/trunks", get(trunks_page).post(trunk_create))
        .route(
            "/interfaces/trunks/edit/{id}",
            get(trunk_edit_page).post(trunk_update),
        )
        .route("/interfaces/trunks/{id}/delete", post(trunk_delete))
        .route(
            "/interfaces/rdomains",
            get(rdomains_page).post(rdomain_create),
        )
        .route(
            "/interfaces/rdomains/edit/{id}",
            get(rdomain_edit_page).post(rdomain_update),
        )
        .route(
            "/interfaces/rdomains/{id}/edit",
            get(rdomain_edit_page).post(rdomain_update),
        )
        .route("/interfaces/rdomains/{id}/delete", post(rdomain_delete))
        .route("/interfaces/rdomains/services", post(service_rtable_create))
        .route(
            "/interfaces/rdomains/services/{service}/delete",
            post(service_rtable_delete),
        )
        .route("/interfaces/aggr", get(aggr_page).post(aggr_create))
        .route(
            "/interfaces/aggr/edit/{id}",
            get(aggr_edit_page).post(aggr_update),
        )
        .route("/interfaces/aggr/{id}/delete", post(aggr_delete))
        .route("/interfaces/mpls", get(mpls_page).post(mpls_create))
        .route(
            "/interfaces/mpls/edit/{id}",
            get(mpls_edit_page).post(mpls_update),
        )
        .route("/interfaces/mpls/{id}/delete", post(mpls_delete))
        .route(
            "/interfaces/gateways",
            get(gateways_page).post(gateway_create),
        )
        .route(
            "/interfaces/gateways/edit/{id}",
            get(gateway_edit_page).post(gateway_update),
        )
        .route("/interfaces/gateways/{id}/delete", post(gateway_delete))
        .route("/interfaces/routes", get(routes_page).post(route_create))
        .route(
            "/interfaces/routes/edit/{id}",
            get(route_edit_page).post(route_update),
        )
        .route("/interfaces/routes/{id}/delete", post(route_delete))
        .route("/interfaces/settings", get(settings_page))
}

// ------------------------------------------------------------------ form parsing helpers

fn opt_mtu(form: &HashMap<String, String>) -> Result<Option<u16>, ApiError> {
    let v = form_field(form, "mtu");
    if v.is_empty() {
        return Ok(None);
    }
    let mtu: u16 = v
        .parse()
        .map_err(|_| ApiError::bad_request("MTU must be a number"))?;
    Ok(Some(mtu))
}

fn parse_opt_u8(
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

fn parse_opt_rdomain(form: &HashMap<String, String>) -> Result<Option<u8>, ApiError> {
    let value = form_field(form, "rdomain");
    if value == "default" {
        return Ok(None);
    }
    parse_opt_u8(form, "rdomain", "Routing domain")
}

fn rdomain_label(rdomain: Option<u8>) -> String {
    match rdomain {
        None => "default".to_string(),
        Some(0) => "default (0)".to_string(),
        Some(id) => format!("rdomain {id}"),
    }
}

fn rdomain_form_value(rdomain: Option<u8>) -> String {
    rdomain.map(|id| id.to_string()).unwrap_or_default()
}

fn rtable_label(rtable: Option<u8>) -> String {
    match rtable {
        None => "default".to_string(),
        Some(table) => format!("rtable {table}"),
    }
}

#[derive(Clone)]
struct RdomainOption {
    id: String,
    name: String,
    selected: bool,
}

fn rdomain_options(state: &AppState, selected: Option<u8>) -> Vec<RdomainOption> {
    state.config_read(|c| {
        c.network
            .rdomains
            .iter()
            .filter(|rdomain| rdomain.enabled)
            .map(|rdomain| RdomainOption {
                id: rdomain.id.to_string(),
                name: rdomain.name.clone(),
                selected: selected == Some(rdomain.id),
            })
            .collect()
    })
}

fn parse_ipv4_form(form: &HashMap<String, String>) -> Result<Ipv4Config, ApiError> {
    let mode = form_field(form, "ipv4_mode");
    match mode {
        "none" | "" => Ok(Ipv4Config::none()),
        "dhcp" => Ok(Ipv4Config::dhcp()),
        "static" => {
            let addr: Ipv4Addr = form_required(form, "ipv4_address", "IPv4 address")?
                .parse()
                .map_err(|_| ApiError::bad_request("invalid IPv4 address"))?;
            let bits = form_u8(form, "ipv4_subnet_bits", "IPv4 prefix length")
                .map_err(|_| ApiError::bad_request("invalid IPv4 subnet bits"))?;
            Ok(Ipv4Config::static_address(addr, bits))
        }
        other => Err(ApiError::bad_request(format!("invalid IPv4 mode: {other}"))),
    }
}

fn parse_ipv6_form(form: &HashMap<String, String>) -> Result<Ipv6Config, ApiError> {
    let mode = form_field(form, "ipv6_mode");
    match mode {
        "none" | "" => Ok(Ipv6Config::none()),
        "autoconf" => Ok(Ipv6Config::autoconf()),
        "dhcp6" => Ok(Ipv6Config::dhcp6()),
        "static" => {
            let addr: Ipv6Addr = form_required(form, "ipv6_address", "IPv6 address")?
                .parse()
                .map_err(|_| ApiError::bad_request("invalid IPv6 address"))?;
            let len = form_u8(form, "ipv6_prefix_len", "IPv6 prefix length")
                .map_err(|_| ApiError::bad_request("invalid IPv6 prefix length"))?;
            Ok(Ipv6Config::static_address(addr, len))
        }
        other => Err(ApiError::bad_request(format!("invalid IPv6 mode: {other}"))),
    }
}

fn ipv4_mode_str(c: &Ipv4Config) -> String {
    match c.mode {
        opnrs_net::Ipv4Mode::None => "none".into(),
        opnrs_net::Ipv4Mode::Dhcp => "dhcp".into(),
        opnrs_net::Ipv4Mode::Static => "static".into(),
    }
}
fn ipv6_mode_str(c: &Ipv6Config) -> String {
    match c.mode {
        opnrs_net::Ipv6Mode::None => "none".into(),
        opnrs_net::Ipv6Mode::Autoconf => "autoconf".into(),
        opnrs_net::Ipv6Mode::Dhcp6 => "dhcp6".into(),
        opnrs_net::Ipv6Mode::Static => "static".into(),
    }
}

fn ip_summary(v4: &Ipv4Config, v6: &Ipv6Config) -> String {
    let mut parts = Vec::new();
    match v4.mode {
        opnrs_net::Ipv4Mode::None => {}
        opnrs_net::Ipv4Mode::Dhcp => parts.push("DHCP".to_string()),
        opnrs_net::Ipv4Mode::Static => {
            if let (Some(a), Some(b)) = (v4.address, v4.subnet_bits) {
                parts.push(format!("{a}/{b}"));
            }
        }
    }
    match v6.mode {
        opnrs_net::Ipv6Mode::None => {}
        opnrs_net::Ipv6Mode::Autoconf => parts.push("SLAAC".to_string()),
        opnrs_net::Ipv6Mode::Dhcp6 => parts.push("DHCPv6".to_string()),
        opnrs_net::Ipv6Mode::Static => {
            if let (Some(a), Some(b)) = (v6.address, v6.prefix_len) {
                parts.push(format!("{a}/{b}"));
            }
        }
    }
    if parts.is_empty() {
        "none".into()
    } else {
        parts.join(", ")
    }
}

fn all_device_names(state: &AppState) -> Vec<String> {
    state.config_read(super::configured_device_names)
}

fn bridge_member_candidates(state: &AppState, exclude_device: Option<&str>) -> Vec<String> {
    state.config_read(|c| {
        let mut names: Vec<String> = Vec::new();
        let mut push = |name: &str| {
            if name.is_empty() || exclude_device.is_some_and(|excluded| excluded == name) {
                return;
            }
            if !names.iter().any(|existing| existing == name) {
                names.push(name.to_string());
            }
        };
        for iface in &c.network.interfaces {
            push(&iface.name);
        }
        for vlan in &c.network.vlans {
            push(&vlan.device);
        }
        for trunk in &c.network.trunks {
            push(&trunk.device);
        }
        for aggr in &c.network.aggr {
            push(&aggr.device);
        }
        names
    })
}

fn physical_names(state: &AppState) -> Vec<String> {
    state.config_read(|c| {
        c.network
            .interfaces
            .iter()
            .map(|i| i.name.clone())
            .collect()
    })
}

fn vlan_parent_candidates(state: &AppState) -> Vec<String> {
    state.config_read(|c| {
        let mut names: Vec<String> = c
            .network
            .interfaces
            .iter()
            .map(|i| i.name.clone())
            .collect();
        names.extend(c.network.trunks.iter().map(|t| t.device.clone()));
        names.extend(c.network.aggr.iter().map(|a| a.device.clone()));
        names.extend(c.network.vlans.iter().map(|v| v.device.clone()));
        names
    })
}

// ------------------------------------------------------------------ interfaces

#[derive(Template)]
#[template(path = "network_interfaces.html")]
struct InterfacesTemplate {
    common: super::PageCommon,
    rows: Vec<DeviceRow>,
    rdomains: Vec<RdomainOption>,
}

#[allow(dead_code)]
struct DeviceRow {
    key: String,
    device: String,
    description: String,
    address: String,
    mtu: String,
    rdomain: String,
    mpls: bool,
    enabled: bool,
    edit_url: String,
    delete_url: String,
}

#[derive(Template)]
#[template(path = "network_interface_edit.html")]
#[allow(dead_code)]
struct InterfaceEditTemplate {
    common: super::PageCommon,
    name: String,
    description: String,
    enabled: bool,
    ipv4_mode: String,
    ipv4_address: String,
    ipv4_bits: String,
    ipv6_mode: String,
    ipv6_address: String,
    ipv6_prefix: String,
    mtu: String,
    rdomain: String,
    mpls: bool,
    rdomains: Vec<RdomainOption>,
    is_new: bool,
}

fn interface_ctx(
    state: &AppState,
    actor: &AuthActor,
    name: &str,
    desc: &str,
    flash: Option<&Flash>,
) -> super::PageCommon {
    let _ = name;
    common_for(state, actor, "/interfaces/assignments", desc, flash)
}

async fn interfaces_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = interface_ctx(&state, &actor, "", "Interfaces", flash.as_ref());
    let rows = state.config_read(|c| {
        c.network
            .interfaces
            .iter()
            .map(|i| DeviceRow {
                key: i.name.clone(),
                device: i.name.clone(),
                description: i.description.clone(),
                address: ip_summary(&i.ipv4, &i.ipv6),
                mtu: i.mtu.map(|m| m.to_string()).unwrap_or_default(),
                rdomain: rdomain_label(i.rdomain),
                mpls: i.mpls,
                enabled: i.enabled,
                edit_url: format!("/interfaces/assignments/edit/{}", i.name),
                delete_url: format!("/interfaces/assignments/{}/delete", i.name),
            })
            .collect()
    });
    render_template(
        StatusCode::OK,
        &InterfacesTemplate {
            common,
            rows,
            rdomains: rdomain_options(&state, None),
        },
    )
}

// Represent the "add" form on the list page via a separate GET-less form that
// posts to /interfaces/assignments. To keep the UI simple the add form is on
// the interfaces page; the edit template is only used for edits.
// (new interface creation fields live in the list page below)

async fn interface_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Interface name")?;
        let iface = Interface {
            name: name.clone(),
            description: form_field(&form, "description").to_string(),
            enabled: form_checkbox(&form, "enabled"),
            ipv4: parse_ipv4_form(&form)?,
            ipv6: parse_ipv6_form(&form)?,
            mtu: opt_mtu(&form)?,
            rdomain: parse_opt_rdomain(&form)?,
            mpls: form_checkbox(&form, "mpls"),
        };
        state.mutate_config(actor.actor_name(), "interface.create", &name, None, |cfg| {
            if cfg.network.interfaces.iter().any(|i| i.name == iface.name) {
                return Err(ApiError::conflict(format!(
                    "interface `{}` already exists",
                    iface.name
                )));
            }
            cfg.network.interfaces.push(iface.clone());
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/assignments",
            "success",
            &format!("Interface `{name}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn interface_edit_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(name): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let iface = state
            .config_read(|c| {
                c.network
                    .interfaces
                    .iter()
                    .find(|i| i.name == name)
                    .cloned()
            })
            .ok_or_else(|| ApiError::not_found(format!("interface `{name}` not found")))?;
        let flash = Flash::from_query(&q);
        let common = interface_ctx(&state, &actor, "", "Edit Interface", flash.as_ref());
        let tpl = InterfaceEditTemplate {
            name: iface.name.clone(),
            description: iface.description.clone(),
            enabled: iface.enabled,
            ipv4_mode: ipv4_mode_str(&iface.ipv4),
            ipv4_address: iface
                .ipv4
                .address
                .map(|a| a.to_string())
                .unwrap_or_default(),
            ipv4_bits: iface
                .ipv4
                .subnet_bits
                .map(|b| b.to_string())
                .unwrap_or_else(|| "24".into()),
            ipv6_mode: ipv6_mode_str(&iface.ipv6),
            ipv6_address: iface
                .ipv6
                .address
                .map(|a| a.to_string())
                .unwrap_or_default(),
            ipv6_prefix: iface
                .ipv6
                .prefix_len
                .map(|b| b.to_string())
                .unwrap_or_else(|| "64".into()),
            mtu: iface.mtu.map(|m| m.to_string()).unwrap_or_default(),
            rdomain: rdomain_form_value(iface.rdomain),
            mpls: iface.mpls,
            rdomains: rdomain_options(&state, iface.rdomain),
            is_new: false,
            common,
        };
        Ok(render_template(StatusCode::OK, &tpl))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn interface_update(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(name): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let replacement = Interface {
            name: name.clone(),
            description: form_field(&form, "description").to_string(),
            enabled: form_checkbox(&form, "enabled"),
            ipv4: parse_ipv4_form(&form)?,
            ipv6: parse_ipv6_form(&form)?,
            mtu: opt_mtu(&form)?,
            rdomain: parse_opt_rdomain(&form)?,
            mpls: form_checkbox(&form, "mpls"),
        };
        state.mutate_config(actor.actor_name(), "interface.update", &name, None, |cfg| {
            let slot = cfg
                .network
                .interfaces
                .iter_mut()
                .find(|i| i.name == name)
                .ok_or_else(|| ApiError::not_found(format!("interface `{name}` not found")))?;
            *slot = replacement.clone();
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/assignments",
            "success",
            &format!("Interface `{name}` updated."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn interface_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(name): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(actor.actor_name(), "interface.delete", &name, None, |cfg| {
            let pos = cfg
                .network
                .interfaces
                .iter()
                .position(|i| i.name == name)
                .ok_or_else(|| ApiError::not_found(format!("interface `{name}` not found")))?;
            cfg.network.interfaces.remove(pos);
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/assignments",
            "success",
            &format!("Interface `{name}` deleted."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ vlans

fn parse_vlan_rxprio(value: &str) -> Result<Option<VlanRxPrio>, ApiError> {
    match value {
        "" => Ok(None),
        "packet" => Ok(Some(VlanRxPrio::Packet)),
        "outer" => Ok(Some(VlanRxPrio::Outer)),
        other => other
            .parse::<u8>()
            .ok()
            .and_then(VlanRxPrio::from_number)
            .map(Some)
            .ok_or_else(|| ApiError::bad_request("VLAN rxprio must be 0-7, packet or outer")),
    }
}

fn parse_vlan_txprio(value: &str) -> Result<Option<VlanTxPrio>, ApiError> {
    match value {
        "" => Ok(None),
        "packet" => Ok(Some(VlanTxPrio::Packet)),
        other => other
            .parse::<u8>()
            .ok()
            .and_then(VlanTxPrio::from_number)
            .map(Some)
            .ok_or_else(|| ApiError::bad_request("VLAN txprio must be 0-7 or packet")),
    }
}

fn vlan_row_description(v: &Vlan) -> String {
    let mut summary = format!(
        "{} ({} {} on {})",
        v.description,
        v.driver_name(),
        v.tag,
        v.parent
    );
    let mut extras = Vec::new();
    if let Some(rxprio) = v.rxprio {
        extras.push(format!("rxprio {rxprio}"));
    }
    if let Some(txprio) = v.txprio {
        extras.push(format!("txprio {txprio}"));
    }
    if let Some(rdomain) = v.rdomain {
        extras.push(format!("rdomain {rdomain}"));
    }
    if !extras.is_empty() {
        summary.push_str(&format!(" [{}]", extras.join(", ")));
    }
    summary
}

#[derive(Template)]
#[template(path = "network_vlans.html")]
struct VlansTemplate {
    common: super::PageCommon,
    rows: Vec<DeviceRow>,
    parents: Vec<String>,
    rdomains: Vec<RdomainOption>,
}

#[derive(Template)]
#[template(path = "network_vlan_edit.html")]
struct VlanEditTemplate {
    common: super::PageCommon,
    id: String,
    device: String,
    parent: String,
    parents: Vec<String>,
    tag: String,
    description: String,
    enabled: bool,
    rxprio: String,
    txprio: String,
    rdomain: String,
    rdomains: Vec<RdomainOption>,
    ipv4_mode: String,
    ipv4_address: String,
    ipv4_bits: String,
    ipv6_mode: String,
    ipv6_address: String,
    ipv6_prefix: String,
    mtu: String,
}

async fn vlans_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(&state, &actor, "/interfaces/vlans", "VLANs", flash.as_ref());
    let rows = state.config_read(|c| {
        c.network
            .vlans
            .iter()
            .map(|v| DeviceRow {
                key: v.id.to_string(),
                device: v.device.clone(),
                description: vlan_row_description(v),
                address: ip_summary(&v.ipv4, &v.ipv6),
                mtu: v.mtu.map(|m| m.to_string()).unwrap_or_default(),
                rdomain: rdomain_label(v.rdomain),
                mpls: false,
                enabled: v.enabled,
                edit_url: format!("/interfaces/vlans/edit/{}", v.id),
                delete_url: format!("/interfaces/vlans/{}/delete", v.id),
            })
            .collect()
    });
    render_template(
        StatusCode::OK,
        &VlansTemplate {
            common,
            rows,
            parents: vlan_parent_candidates(&state),
            rdomains: rdomain_options(&state, None),
        },
    )
}

async fn vlan_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let vlan = Vlan {
            id: Id::new(),
            device: form_required(&form, "device", "Device")?,
            parent: form_required(&form, "parent", "Parent interface")?,
            tag: form_u16(&form, "tag", "VLAN tag")?,
            description: form_field(&form, "description").to_string(),
            enabled: form_checkbox(&form, "enabled"),
            ipv4: parse_ipv4_form(&form)?,
            ipv6: parse_ipv6_form(&form)?,
            mtu: opt_mtu(&form)?,
            rxprio: parse_vlan_rxprio(form_field(&form, "rxprio"))?,
            txprio: parse_vlan_txprio(form_field(&form, "txprio"))?,
            rdomain: parse_opt_rdomain(&form)?,
        };
        let dev = vlan.device.clone();
        state.mutate_config(actor.actor_name(), "vlan.create", &dev, None, |cfg| {
            cfg.network.vlans.push(vlan.clone());
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/vlans",
            "success",
            &format!("VLAN `{dev}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn vlan_edit_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let vlan = state
            .config_read(|c| {
                c.network
                    .vlans
                    .iter()
                    .find(|v| v.id.as_str() == id)
                    .cloned()
            })
            .ok_or_else(|| ApiError::not_found(format!("VLAN `{id}` not found")))?;
        let flash = Flash::from_query(&q);
        let common = common_for(
            &state,
            &actor,
            "/interfaces/vlans",
            "Edit VLAN",
            flash.as_ref(),
        );
        let tpl = VlanEditTemplate {
            id: vlan.id.to_string(),
            device: vlan.device.clone(),
            parent: vlan.parent.clone(),
            parents: vlan_parent_candidates(&state),
            tag: vlan.tag.to_string(),
            description: vlan.description.clone(),
            enabled: vlan.enabled,
            rxprio: vlan.rxprio.map(|p| p.as_ifconfig_str()).unwrap_or_default(),
            txprio: vlan.txprio.map(|p| p.as_ifconfig_str()).unwrap_or_default(),
            rdomain: rdomain_form_value(vlan.rdomain),
            rdomains: rdomain_options(&state, vlan.rdomain),
            ipv4_mode: ipv4_mode_str(&vlan.ipv4),
            ipv4_address: vlan.ipv4.address.map(|a| a.to_string()).unwrap_or_default(),
            ipv4_bits: vlan
                .ipv4
                .subnet_bits
                .map(|b| b.to_string())
                .unwrap_or_else(|| "24".into()),
            ipv6_mode: ipv6_mode_str(&vlan.ipv6),
            ipv6_address: vlan.ipv6.address.map(|a| a.to_string()).unwrap_or_default(),
            ipv6_prefix: vlan
                .ipv6
                .prefix_len
                .map(|b| b.to_string())
                .unwrap_or_else(|| "64".into()),
            mtu: vlan.mtu.map(|m| m.to_string()).unwrap_or_default(),
            common,
        };
        Ok(render_template(StatusCode::OK, &tpl))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn vlan_update(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let replacement = Vlan {
            id: Id::parse(&id)?,
            device: form_required(&form, "device", "Device")?,
            parent: form_required(&form, "parent", "Parent interface")?,
            tag: form_u16(&form, "tag", "VLAN tag")?,
            description: form_field(&form, "description").to_string(),
            enabled: form_checkbox(&form, "enabled"),
            ipv4: parse_ipv4_form(&form)?,
            ipv6: parse_ipv6_form(&form)?,
            mtu: opt_mtu(&form)?,
            rxprio: parse_vlan_rxprio(form_field(&form, "rxprio"))?,
            txprio: parse_vlan_txprio(form_field(&form, "txprio"))?,
            rdomain: parse_opt_rdomain(&form)?,
        };
        let dev = replacement.device.clone();
        state.mutate_config(actor.actor_name(), "vlan.update", &dev, None, |cfg| {
            let slot = cfg
                .network
                .vlans
                .iter_mut()
                .find(|v| v.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("VLAN `{id}` not found")))?;
            *slot = replacement.clone();
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/vlans",
            "success",
            &format!("VLAN `{dev}` updated."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn vlan_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(actor.actor_name(), "vlan.delete", &id, None, |cfg| {
            let pos = cfg
                .network
                .vlans
                .iter()
                .position(|v| v.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("VLAN `{id}` not found")))?;
            cfg.network.vlans.remove(pos);
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/vlans",
            "success",
            "VLAN deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ bridges

#[derive(Template)]
#[template(path = "network_bridges.html")]
struct BridgesTemplate {
    common: super::PageCommon,
    rows: Vec<DeviceRow>,
    candidates: Vec<String>,
    member_options: Vec<super::InterfaceOption>,
    rdomains: Vec<RdomainOption>,
}

#[derive(Template)]
#[template(path = "network_bridge_edit.html")]
struct BridgeEditTemplate {
    common: super::PageCommon,
    id: String,
    device: String,
    candidates: Vec<String>,
    member_options: Vec<super::InterfaceOption>,
    description: String,
    enabled: bool,
    rdomain: String,
    rdomains: Vec<RdomainOption>,
    ipv4_mode: String,
    ipv4_address: String,
    ipv4_bits: String,
    ipv6_mode: String,
    ipv6_address: String,
    ipv6_prefix: String,
    mtu: String,
}

async fn bridges_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/interfaces/bridges",
        "Bridges",
        flash.as_ref(),
    );
    let rows = state.config_read(|c| {
        c.network
            .bridges
            .iter()
            .map(|b| DeviceRow {
                key: b.id.to_string(),
                device: b.device.clone(),
                description: format!("{} [{}]", b.description, b.members.join(", ")),
                address: ip_summary(&b.ipv4, &b.ipv6),
                mtu: b.mtu.map(|m| m.to_string()).unwrap_or_default(),
                rdomain: rdomain_label(b.rdomain),
                mpls: false,
                enabled: b.enabled,
                edit_url: format!("/interfaces/bridges/edit/{}", b.id),
                delete_url: format!("/interfaces/bridges/{}/delete", b.id),
            })
            .collect()
    });
    let candidates = bridge_member_candidates(&state, None);
    let member_options = super::interface_options(&candidates, &[]);
    render_template(
        StatusCode::OK,
        &BridgesTemplate {
            common,
            rows,
            candidates,
            member_options,
            rdomains: rdomain_options(&state, None),
        },
    )
}

async fn bridge_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let bridge = Bridge {
            id: Id::new(),
            device: form_required(&form, "device", "Device")?,
            members: super::form_list(&body, "members"),
            description: form_field(&form, "description").to_string(),
            enabled: form_checkbox(&form, "enabled"),
            ipv4: parse_ipv4_form(&form)?,
            ipv6: parse_ipv6_form(&form)?,
            mtu: opt_mtu(&form)?,
            rdomain: parse_opt_rdomain(&form)?,
        };
        let dev = bridge.device.clone();
        state.mutate_config(actor.actor_name(), "bridge.create", &dev, None, |cfg| {
            cfg.network.bridges.push(bridge.clone());
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/bridges",
            "success",
            &format!("Bridge `{dev}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn bridge_edit_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let bridge = state
            .config_read(|c| {
                c.network
                    .bridges
                    .iter()
                    .find(|b| b.id.as_str() == id)
                    .cloned()
            })
            .ok_or_else(|| ApiError::not_found(format!("bridge `{id}` not found")))?;
        let flash = Flash::from_query(&q);
        let common = common_for(
            &state,
            &actor,
            "/interfaces/bridges",
            "Edit Bridge",
            flash.as_ref(),
        );
        let candidates = bridge_member_candidates(&state, Some(&bridge.device));
        let member_options = super::interface_options(&candidates, &bridge.members);
        let tpl = BridgeEditTemplate {
            id: bridge.id.to_string(),
            device: bridge.device.clone(),
            candidates,
            member_options,
            description: bridge.description.clone(),
            enabled: bridge.enabled,
            rdomain: rdomain_form_value(bridge.rdomain),
            rdomains: rdomain_options(&state, bridge.rdomain),
            ipv4_mode: ipv4_mode_str(&bridge.ipv4),
            ipv4_address: bridge
                .ipv4
                .address
                .map(|a| a.to_string())
                .unwrap_or_default(),
            ipv4_bits: bridge
                .ipv4
                .subnet_bits
                .map(|b| b.to_string())
                .unwrap_or_else(|| "24".into()),
            ipv6_mode: ipv6_mode_str(&bridge.ipv6),
            ipv6_address: bridge
                .ipv6
                .address
                .map(|a| a.to_string())
                .unwrap_or_default(),
            ipv6_prefix: bridge
                .ipv6
                .prefix_len
                .map(|b| b.to_string())
                .unwrap_or_else(|| "64".into()),
            mtu: bridge.mtu.map(|m| m.to_string()).unwrap_or_default(),
            common,
        };
        Ok(render_template(StatusCode::OK, &tpl))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn bridge_update(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let replacement = Bridge {
            id: Id::parse(&id)?,
            device: form_required(&form, "device", "Device")?,
            members: super::form_list(&body, "members"),
            description: form_field(&form, "description").to_string(),
            enabled: form_checkbox(&form, "enabled"),
            ipv4: parse_ipv4_form(&form)?,
            ipv6: parse_ipv6_form(&form)?,
            mtu: opt_mtu(&form)?,
            rdomain: parse_opt_rdomain(&form)?,
        };
        let dev = replacement.device.clone();
        state.mutate_config(actor.actor_name(), "bridge.update", &dev, None, |cfg| {
            let slot = cfg
                .network
                .bridges
                .iter_mut()
                .find(|b| b.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("bridge `{id}` not found")))?;
            *slot = replacement.clone();
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/bridges",
            "success",
            &format!("Bridge `{dev}` updated."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn bridge_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(actor.actor_name(), "bridge.delete", &id, None, |cfg| {
            let pos = cfg
                .network
                .bridges
                .iter()
                .position(|b| b.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("bridge `{id}` not found")))?;
            cfg.network.bridges.remove(pos);
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/bridges",
            "success",
            "Bridge deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ trunks

#[derive(Template)]
#[template(path = "network_trunks.html")]
struct TrunksTemplate {
    common: super::PageCommon,
    rows: Vec<DeviceRow>,
    candidates: Vec<String>,
    member_options: Vec<super::InterfaceOption>,
    rdomains: Vec<RdomainOption>,
}

#[derive(Template)]
#[template(path = "network_trunk_edit.html")]
struct TrunkEditTemplate {
    common: super::PageCommon,
    id: String,
    device: String,
    candidates: Vec<String>,
    member_options: Vec<super::InterfaceOption>,
    protocol: String,
    description: String,
    enabled: bool,
    rdomain: String,
    rdomains: Vec<RdomainOption>,
    ipv4_mode: String,
    ipv4_address: String,
    ipv4_bits: String,
    ipv6_mode: String,
    ipv6_address: String,
    ipv6_prefix: String,
    mtu: String,
}

fn parse_trunk_proto(s: &str) -> Result<TrunkProto, ApiError> {
    match s {
        "failover" => Ok(TrunkProto::Failover),
        "loadbalance" => Ok(TrunkProto::Loadbalance),
        "roundrobin" => Ok(TrunkProto::Roundrobin),
        "lacp" => Err(ApiError::bad_request(
            "LACP is not supported by trunk(4) on OpenBSD 7.9 and later; configure it on the Link Aggregation (LACP) page (/interfaces/aggr) instead",
        )),
        "broadcast" => Ok(TrunkProto::Broadcast),
        "none" => Ok(TrunkProto::None),
        other => Err(ApiError::bad_request(format!(
            "invalid trunk protocol: {other}"
        ))),
    }
}
fn trunk_proto_str(p: TrunkProto) -> &'static str {
    match p {
        TrunkProto::Failover => "failover",
        TrunkProto::Loadbalance => "loadbalance",
        TrunkProto::Roundrobin => "roundrobin",
        TrunkProto::Lacp => "lacp",
        TrunkProto::Broadcast => "broadcast",
        TrunkProto::None => "none",
    }
}

async fn trunks_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/interfaces/trunks",
        "Trunks",
        flash.as_ref(),
    );
    let rows = state.config_read(|c| {
        c.network
            .trunks
            .iter()
            .map(|t| DeviceRow {
                key: t.id.to_string(),
                device: t.device.clone(),
                description: format!(
                    "{} ({}) [{}]",
                    t.description,
                    trunk_proto_str(t.protocol),
                    t.members.join(", ")
                ),
                address: ip_summary(&t.ipv4, &t.ipv6),
                mtu: t.mtu.map(|m| m.to_string()).unwrap_or_default(),
                rdomain: rdomain_label(t.rdomain),
                mpls: false,
                enabled: t.enabled,
                edit_url: format!("/interfaces/trunks/edit/{}", t.id),
                delete_url: format!("/interfaces/trunks/{}/delete", t.id),
            })
            .collect()
    });
    let candidates = physical_names(&state);
    let member_options = super::interface_options(&candidates, &[]);
    render_template(
        StatusCode::OK,
        &TrunksTemplate {
            common,
            rows,
            candidates,
            member_options,
            rdomains: rdomain_options(&state, None),
        },
    )
}

async fn trunk_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let trunk = Trunk {
            id: Id::new(),
            device: form_required(&form, "device", "Device")?,
            members: super::form_list(&body, "members"),
            protocol: parse_trunk_proto(form_field(&form, "protocol"))?,
            description: form_field(&form, "description").to_string(),
            enabled: form_checkbox(&form, "enabled"),
            ipv4: parse_ipv4_form(&form)?,
            ipv6: parse_ipv6_form(&form)?,
            mtu: opt_mtu(&form)?,
            rdomain: parse_opt_rdomain(&form)?,
        };
        let dev = trunk.device.clone();
        state.mutate_config(actor.actor_name(), "trunk.create", &dev, None, |cfg| {
            cfg.network.trunks.push(trunk.clone());
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/trunks",
            "success",
            &format!("Trunk `{dev}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn trunk_edit_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let trunk = state
            .config_read(|c| {
                c.network
                    .trunks
                    .iter()
                    .find(|t| t.id.as_str() == id)
                    .cloned()
            })
            .ok_or_else(|| ApiError::not_found(format!("trunk `{id}` not found")))?;
        let flash = Flash::from_query(&q);
        let common = common_for(
            &state,
            &actor,
            "/interfaces/trunks",
            "Edit Trunk",
            flash.as_ref(),
        );
        let candidates = physical_names(&state);
        let member_options = super::interface_options(&candidates, &trunk.members);
        let tpl = TrunkEditTemplate {
            id: trunk.id.to_string(),
            device: trunk.device.clone(),
            candidates,
            member_options,
            protocol: trunk_proto_str(trunk.protocol).to_string(),
            description: trunk.description.clone(),
            enabled: trunk.enabled,
            rdomain: rdomain_form_value(trunk.rdomain),
            rdomains: rdomain_options(&state, trunk.rdomain),
            ipv4_mode: ipv4_mode_str(&trunk.ipv4),
            ipv4_address: trunk
                .ipv4
                .address
                .map(|a| a.to_string())
                .unwrap_or_default(),
            ipv4_bits: trunk
                .ipv4
                .subnet_bits
                .map(|b| b.to_string())
                .unwrap_or_else(|| "24".into()),
            ipv6_mode: ipv6_mode_str(&trunk.ipv6),
            ipv6_address: trunk
                .ipv6
                .address
                .map(|a| a.to_string())
                .unwrap_or_default(),
            ipv6_prefix: trunk
                .ipv6
                .prefix_len
                .map(|b| b.to_string())
                .unwrap_or_else(|| "64".into()),
            mtu: trunk.mtu.map(|m| m.to_string()).unwrap_or_default(),
            common,
        };
        Ok(render_template(StatusCode::OK, &tpl))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn trunk_update(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let replacement = Trunk {
            id: Id::parse(&id)?,
            device: form_required(&form, "device", "Device")?,
            members: super::form_list(&body, "members"),
            protocol: parse_trunk_proto(form_field(&form, "protocol"))?,
            description: form_field(&form, "description").to_string(),
            enabled: form_checkbox(&form, "enabled"),
            ipv4: parse_ipv4_form(&form)?,
            ipv6: parse_ipv6_form(&form)?,
            mtu: opt_mtu(&form)?,
            rdomain: parse_opt_rdomain(&form)?,
        };
        let dev = replacement.device.clone();
        state.mutate_config(actor.actor_name(), "trunk.update", &dev, None, |cfg| {
            let slot = cfg
                .network
                .trunks
                .iter_mut()
                .find(|t| t.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("trunk `{id}` not found")))?;
            *slot = replacement.clone();
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/trunks",
            "success",
            &format!("Trunk `{dev}` updated."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn trunk_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(actor.actor_name(), "trunk.delete", &id, None, |cfg| {
            let pos = cfg
                .network
                .trunks
                .iter()
                .position(|t| t.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("trunk `{id}` not found")))?;
            cfg.network.trunks.remove(pos);
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/trunks",
            "success",
            "Trunk deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ gateways

#[derive(Template)]
#[template(path = "network_gateways.html")]
struct GatewaysTemplate {
    common: super::PageCommon,
    rows: Vec<GatewayRow>,
    devices: Vec<String>,
    rdomains: Vec<RdomainOption>,
}

struct GatewayRow {
    id: String,
    name: String,
    interface: String,
    family: String,
    address: String,
    default_gateway: bool,
    enabled: bool,
    description: String,
    rtable: String,
}

#[derive(Template)]
#[template(path = "network_gateway_edit.html")]
struct GatewayEditTemplate {
    common: super::PageCommon,
    id: String,
    name: String,
    interface: String,
    devices: Vec<String>,
    family: String,
    address: String,
    is_default: bool,
    far: bool,
    description: String,
    enabled: bool,
    rtable: String,
    rdomains: Vec<RdomainOption>,
}

async fn gateways_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/interfaces/gateways",
        "Gateways",
        flash.as_ref(),
    );
    let rows = state.config_read(|c| {
        c.network
            .gateways
            .iter()
            .map(|g| GatewayRow {
                id: g.id.to_string(),
                name: g.name.clone(),
                interface: g.interface.clone(),
                family: match g.family {
                    NetFamily::Inet => "inet".into(),
                    NetFamily::Inet6 => "inet6".into(),
                },
                address: g.address.to_string(),
                default_gateway: g.default_gateway,
                enabled: g.enabled,
                description: g.description.clone(),
                rtable: rtable_label(g.rtable),
            })
            .collect()
    });
    render_template(
        StatusCode::OK,
        &GatewaysTemplate {
            common,
            rows,
            devices: all_device_names(&state),
            rdomains: rdomain_options(&state, None),
        },
    )
}

fn parse_family(s: &str) -> Result<NetFamily, ApiError> {
    match s {
        "inet" | "ipv4" => Ok(NetFamily::Inet),
        "inet6" | "ipv6" => Ok(NetFamily::Inet6),
        other => Err(ApiError::bad_request(format!(
            "invalid address family: {other}"
        ))),
    }
}
fn family_str(f: NetFamily) -> &'static str {
    match f {
        NetFamily::Inet => "inet",
        NetFamily::Inet6 => "inet6",
    }
}

async fn gateway_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Gateway name")?;
        let address: IpAddr = form_required(&form, "address", "Gateway address")?
            .parse()
            .map_err(|_| ApiError::bad_request("invalid gateway IP address"))?;
        let gw = Gateway {
            id: Id::new(),
            name: name.clone(),
            interface: form_required(&form, "interface", "Interface")?,
            family: parse_family(form_field(&form, "family"))?,
            address,
            default_gateway: form_checkbox(&form, "default_gateway"),
            far: form_checkbox(&form, "far"),
            description: form_field(&form, "description").to_string(),
            enabled: form_checkbox(&form, "enabled"),
            rtable: parse_opt_u8(&form, "rtable", "Routing table")?,
        };
        state.mutate_config(actor.actor_name(), "gateway.create", &name, None, |cfg| {
            cfg.network.gateways.push(gw.clone());
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/gateways",
            "success",
            &format!("Gateway `{name}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn gateway_edit_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let gw = state
            .config_read(|c| {
                c.network
                    .gateways
                    .iter()
                    .find(|g| g.id.as_str() == id)
                    .cloned()
            })
            .ok_or_else(|| ApiError::not_found(format!("gateway `{id}` not found")))?;
        let flash = Flash::from_query(&q);
        let common = common_for(
            &state,
            &actor,
            "/interfaces/gateways",
            "Edit Gateway",
            flash.as_ref(),
        );
        let mut devices = all_device_names(&state);
        if !gw.interface.is_empty() && !devices.iter().any(|device| device == &gw.interface) {
            devices.push(gw.interface.clone());
        }
        let tpl = GatewayEditTemplate {
            id: gw.id.to_string(),
            name: gw.name.clone(),
            interface: gw.interface.clone(),
            devices,
            family: family_str(gw.family).to_string(),
            address: gw.address.to_string(),
            is_default: gw.default_gateway,
            far: gw.far,
            description: gw.description.clone(),
            enabled: gw.enabled,
            rtable: rdomain_form_value(gw.rtable),
            rdomains: rdomain_options(&state, gw.rtable),
            common,
        };
        Ok(render_template(StatusCode::OK, &tpl))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn gateway_update(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let address: IpAddr = form_required(&form, "address", "Gateway address")?
            .parse()
            .map_err(|_| ApiError::bad_request("invalid gateway IP address"))?;
        let replacement = Gateway {
            id: Id::parse(&id)?,
            name: form_required(&form, "name", "Gateway name")?,
            interface: form_required(&form, "interface", "Interface")?,
            family: parse_family(form_field(&form, "family"))?,
            address,
            default_gateway: form_checkbox(&form, "default_gateway"),
            far: form_checkbox(&form, "far"),
            description: form_field(&form, "description").to_string(),
            enabled: form_checkbox(&form, "enabled"),
            rtable: parse_opt_u8(&form, "rtable", "Routing table")?,
        };
        let name = replacement.name.clone();
        state.mutate_config(actor.actor_name(), "gateway.update", &name, None, |cfg| {
            let slot = cfg
                .network
                .gateways
                .iter_mut()
                .find(|g| g.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("gateway `{id}` not found")))?;
            *slot = replacement.clone();
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/gateways",
            "success",
            &format!("Gateway `{name}` updated."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn gateway_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(actor.actor_name(), "gateway.delete", &id, None, |cfg| {
            let pos = cfg
                .network
                .gateways
                .iter()
                .position(|g| g.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("gateway `{id}` not found")))?;
            cfg.network.gateways.remove(pos);
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/gateways",
            "success",
            "Gateway deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ static routes

#[derive(Template)]
#[template(path = "network_routes.html")]
struct RoutesPageTemplate {
    common: super::PageCommon,
    rows: Vec<RouteRow>,
    gateways: Vec<String>,
    rdomains: Vec<RdomainOption>,
}

struct RouteRow {
    id: String,
    network: String,
    gateway: String,
    description: String,
    enabled: bool,
    rtable: String,
}

#[derive(Template)]
#[template(path = "network_route_edit.html")]
struct RouteEditTemplate {
    common: super::PageCommon,
    id: String,
    network: String,
    gateway: String,
    gateways: Vec<String>,
    description: String,
    enabled: bool,
    rtable: String,
    rdomains: Vec<RdomainOption>,
}

async fn routes_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/interfaces/routes",
        "Static Routes",
        flash.as_ref(),
    );
    let (rows, gateways) = state.config_read(|c| {
        let rows = c
            .network
            .static_routes
            .iter()
            .map(|r| RouteRow {
                id: r.id.to_string(),
                network: r.network.to_string(),
                gateway: r.gateway.clone(),
                description: r.description.clone(),
                enabled: r.enabled,
                rtable: rtable_label(r.rtable),
            })
            .collect();
        let gws = c
            .network
            .gateways
            .iter()
            .filter(|g| g.enabled)
            .map(|g| g.name.clone())
            .collect();
        (rows, gws)
    });
    render_template(
        StatusCode::OK,
        &RoutesPageTemplate {
            common,
            rows,
            gateways,
            rdomains: rdomain_options(&state, None),
        },
    )
}

async fn route_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let network: ipnet::IpNet = form_required(&form, "network", "Network")?
            .parse()
            .map_err(|_| {
                ApiError::bad_request("network must be a CIDR prefix such as 10.0.0.0/24")
            })?;
        let route = StaticRoute {
            id: Id::new(),
            network,
            gateway: form_required(&form, "gateway", "Gateway")?,
            description: form_field(&form, "description").to_string(),
            enabled: form_checkbox(&form, "enabled"),
            rtable: parse_opt_u8(&form, "rtable", "Routing table")?,
        };
        let target = route.network.to_string();
        state.mutate_config(actor.actor_name(), "route.create", &target, None, |cfg| {
            cfg.network.static_routes.push(route.clone());
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/routes",
            "success",
            "Static route added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn route_edit_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let route = state
            .config_read(|c| {
                c.network
                    .static_routes
                    .iter()
                    .find(|r| r.id.as_str() == id)
                    .cloned()
            })
            .ok_or_else(|| ApiError::not_found(format!("static route `{id}` not found")))?;
        let flash = Flash::from_query(&q);
        let common = common_for(
            &state,
            &actor,
            "/interfaces/routes",
            "Edit Static Route",
            flash.as_ref(),
        );
        let mut gateways: Vec<String> = state.config_read(|c| {
            c.network
                .gateways
                .iter()
                .filter(|g| g.enabled)
                .map(|g| g.name.clone())
                .collect()
        });
        if !route.gateway.is_empty() && !gateways.iter().any(|g| g == &route.gateway) {
            gateways.push(route.gateway.clone());
        }
        let tpl = RouteEditTemplate {
            id: route.id.to_string(),
            network: route.network.to_string(),
            gateway: route.gateway.clone(),
            gateways,
            description: route.description.clone(),
            enabled: route.enabled,
            rtable: rdomain_form_value(route.rtable),
            rdomains: rdomain_options(&state, route.rtable),
            common,
        };
        Ok(render_template(StatusCode::OK, &tpl))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn route_update(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let network: ipnet::IpNet = form_required(&form, "network", "Network")?
            .parse()
            .map_err(|_| ApiError::bad_request("network must be a CIDR prefix"))?;
        let replacement = StaticRoute {
            id: Id::parse(&id)?,
            network,
            gateway: form_required(&form, "gateway", "Gateway")?,
            description: form_field(&form, "description").to_string(),
            enabled: form_checkbox(&form, "enabled"),
            rtable: parse_opt_u8(&form, "rtable", "Routing table")?,
        };
        let target = replacement.network.to_string();
        state.mutate_config(actor.actor_name(), "route.update", &target, None, |cfg| {
            let slot = cfg
                .network
                .static_routes
                .iter_mut()
                .find(|r| r.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("static route `{id}` not found")))?;
            *slot = replacement.clone();
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/routes",
            "success",
            "Static route updated.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn route_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(actor.actor_name(), "route.delete", &id, None, |cfg| {
            let pos = cfg
                .network
                .static_routes
                .iter()
                .position(|r| r.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("static route `{id}` not found")))?;
            cfg.network.static_routes.remove(pos);
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/routes",
            "success",
            "Static route deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ routing domains

fn rdomain_usage(net: &opnrs_net::NetworkConfig, id: u8) -> (String, String) {
    let mut devices = Vec::new();
    for iface in &net.interfaces {
        if iface.rdomain == Some(id) {
            devices.push(format!("interface {}", iface.name));
        }
    }
    for vlan in &net.vlans {
        if vlan.rdomain == Some(id) {
            devices.push(format!("{} {}", vlan.driver_name(), vlan.device));
        }
    }
    for bridge in &net.bridges {
        if bridge.rdomain == Some(id) {
            devices.push(format!("bridge {}", bridge.device));
        }
    }
    for trunk in &net.trunks {
        if trunk.rdomain == Some(id) {
            devices.push(format!("trunk {}", trunk.device));
        }
    }
    for aggr in &net.aggr {
        if aggr.rdomain == Some(id) {
            devices.push(format!("aggr {}", aggr.device));
        }
    }
    for pppoe in &net.pppoe_interfaces {
        if pppoe.rdomain == Some(id) {
            devices.push(format!("pppoe {}", pppoe.device));
        }
    }
    for tunnel in &net.tunnels {
        if tunnel.rdomain == Some(id) {
            devices.push(format!("tunnel {}", tunnel.device));
        }
    }
    for mpls in &net.mpls_interfaces {
        if mpls.rdomain == Some(id) {
            devices.push(format!("mpls {}", mpls.device));
        }
    }
    let mut routes = Vec::new();
    for gw in &net.gateways {
        if net.effective_gateway_rtable(gw) == Some(id) {
            routes.push(format!("gateway {}", gw.name));
        }
    }
    for route in &net.static_routes {
        if let Some(gw) = net.gateway_by_name(&route.gateway) {
            if net.effective_static_route_rtable(route, gw) == Some(id) {
                routes.push(format!("route {}", route.network));
            }
        }
    }
    let device_summary = if devices.is_empty() {
        "none".to_string()
    } else {
        devices.join(", ")
    };
    let route_summary = if routes.is_empty() {
        "none".to_string()
    } else {
        routes.join(", ")
    };
    (device_summary, route_summary)
}

#[derive(Template)]
#[template(path = "network_rdomains.html")]
struct RdomainsTemplate {
    common: super::PageCommon,
    rows: Vec<RdomainRow>,
    services: Vec<ServiceRtableRow>,
    rdomains: Vec<RdomainOption>,
    form_action: String,
    form_title: String,
    is_edit: bool,
    edit_id: String,
    name: String,
    description: String,
    enabled: bool,
}

struct RdomainRow {
    id: String,
    name: String,
    description: String,
    devices: String,
    routes: String,
    enabled: bool,
    edit_url: String,
    delete_url: String,
}

struct ServiceRtableRow {
    service: String,
    rtable: String,
    rdomain_name: String,
    delete_url: String,
}

fn render_rdomains(
    state: &AppState,
    actor: &AuthActor,
    flash: Option<&Flash>,
    edit: Option<&Rdomain>,
) -> Response {
    let common = common_for(
        state,
        actor,
        "/interfaces/rdomains",
        "Routing Domains",
        flash,
    );
    let (rows, services, rdomains) = state.config_read(|c| {
        let rows = c
            .network
            .rdomains
            .iter()
            .map(|rdomain| {
                let (devices, routes) = rdomain_usage(&c.network, rdomain.id);
                RdomainRow {
                    id: rdomain.id.to_string(),
                    name: rdomain.name.clone(),
                    description: rdomain.description.clone(),
                    devices,
                    routes,
                    enabled: rdomain.enabled,
                    edit_url: format!("/interfaces/rdomains/{}/edit", rdomain.id),
                    delete_url: format!("/interfaces/rdomains/{}/delete", rdomain.id),
                }
            })
            .collect();
        let services = c
            .service_rtables
            .iter()
            .map(|(service, rtable)| {
                let rdomain_name = c
                    .network
                    .rdomain_by_id(*rtable)
                    .map(|rdomain| rdomain.name.clone())
                    .unwrap_or_else(|| format!("rdomain {rtable}"));
                ServiceRtableRow {
                    service: service.clone(),
                    rtable: rtable.to_string(),
                    rdomain_name,
                    delete_url: format!("/interfaces/rdomains/services/{service}/delete"),
                }
            })
            .collect();
        let rdomains = c
            .network
            .rdomains
            .iter()
            .filter(|rdomain| rdomain.enabled)
            .map(|rdomain| RdomainOption {
                id: rdomain.id.to_string(),
                name: rdomain.name.clone(),
                selected: false,
            })
            .collect();
        (rows, services, rdomains)
    });
    let tpl = if let Some(rdomain) = edit {
        RdomainsTemplate {
            common,
            rows,
            services,
            rdomains,
            form_action: format!("/interfaces/rdomains/{}/edit", rdomain.id),
            form_title: format!("Edit Routing Domain {}", rdomain.id),
            is_edit: true,
            edit_id: rdomain.id.to_string(),
            name: rdomain.name.clone(),
            description: rdomain.description.clone(),
            enabled: rdomain.enabled,
        }
    } else {
        RdomainsTemplate {
            common,
            rows,
            services,
            rdomains,
            form_action: "/interfaces/rdomains".to_string(),
            form_title: "Add Routing Domain".to_string(),
            is_edit: false,
            edit_id: String::new(),
            name: String::new(),
            description: String::new(),
            enabled: true,
        }
    };
    render_template(StatusCode::OK, &tpl)
}

async fn rdomains_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    render_rdomains(&state, &actor, flash.as_ref(), None)
}

async fn rdomain_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let id = form_u8(&form, "id", "Routing domain id")?;
        let name = form_required(&form, "name", "Routing domain name")?;
        let description = form_field(&form, "description").to_string();
        let enabled = form_checkbox(&form, "enabled");
        state.mutate_config(
            actor.actor_name(),
            "rdomain.create",
            &id.to_string(),
            None,
            |cfg| {
                if cfg.network.rdomains.iter().any(|rdomain| rdomain.id == id) {
                    return Err(ApiError::conflict(format!(
                        "routing domain `{id}` already exists"
                    )));
                }
                cfg.network.rdomains.push(Rdomain {
                    id,
                    name: name.clone(),
                    description: description.clone(),
                    enabled,
                });
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/interfaces/rdomains",
            "success",
            &format!("Routing domain `{name}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn rdomain_edit_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let rid: u8 = id
            .parse()
            .map_err(|_| ApiError::not_found(format!("routing domain `{id}` not found")))?;
        let rdomain = state
            .config_read(|c| {
                c.network
                    .rdomains
                    .iter()
                    .find(|rdomain| rdomain.id == rid)
                    .cloned()
            })
            .ok_or_else(|| ApiError::not_found(format!("routing domain `{id}` not found")))?;
        let flash = Flash::from_query(&q);
        let tpl = render_rdomains(&state, &actor, flash.as_ref(), Some(&rdomain));
        Ok(tpl)
    })();
    ui_result(&state, Some(&actor), result)
}

async fn rdomain_update(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let rid: u8 = id
            .parse()
            .map_err(|_| ApiError::not_found(format!("routing domain `{id}` not found")))?;
        let name = form_required(&form, "name", "Routing domain name")?;
        let description = form_field(&form, "description").to_string();
        let enabled = form_checkbox(&form, "enabled");
        state.mutate_config(actor.actor_name(), "rdomain.update", &id, None, |cfg| {
            let slot = cfg
                .network
                .rdomains
                .iter_mut()
                .find(|rdomain| rdomain.id == rid)
                .ok_or_else(|| ApiError::not_found(format!("routing domain `{id}` not found")))?;
            slot.name = name.clone();
            slot.description = description.clone();
            slot.enabled = enabled;
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/rdomains",
            "success",
            &format!("Routing domain `{name}` updated."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn rdomain_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let rid: u8 = id
            .parse()
            .map_err(|_| ApiError::not_found(format!("routing domain `{id}` not found")))?;
        state.mutate_config(actor.actor_name(), "rdomain.delete", &id, None, |cfg| {
            let pos = cfg
                .network
                .rdomains
                .iter()
                .position(|rdomain| rdomain.id == rid)
                .ok_or_else(|| ApiError::not_found(format!("routing domain `{id}` not found")))?;
            cfg.network.rdomains.remove(pos);
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/rdomains",
            "success",
            "Routing domain deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn service_rtable_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let service = form_required(&form, "service", "Service name")?;
        let rtable = form_u8(&form, "rtable", "Routing domain")?;
        state.mutate_config(
            actor.actor_name(),
            "service_rtable.create",
            &service,
            None,
            |cfg| {
                cfg.service_rtables.insert(service.clone(), rtable);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/interfaces/rdomains",
            "success",
            &format!("Service `{service}` mapped to routing domain {rtable}."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn service_rtable_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(service): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(
            actor.actor_name(),
            "service_rtable.delete",
            &service,
            None,
            |cfg| {
                if cfg.service_rtables.remove(&service).is_none() {
                    return Err(ApiError::not_found(format!(
                        "service routing table mapping for `{service}` not found"
                    )));
                }
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/interfaces/rdomains",
            "success",
            &format!("Service routing table mapping for `{service}` removed."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ link aggregation (aggr/LACP)

fn parse_aggr_lacpmode(value: &str) -> Result<AggrLacpMode, ApiError> {
    match value {
        "" | "active" => Ok(AggrLacpMode::Active),
        "passive" => Ok(AggrLacpMode::Passive),
        other => Err(ApiError::bad_request(format!(
            "invalid LACP mode: {other} (expected active or passive)"
        ))),
    }
}

fn parse_aggr_lacptimeout(value: &str) -> Result<AggrLacpTimeout, ApiError> {
    match value {
        "" | "slow" => Ok(AggrLacpTimeout::Slow),
        "fast" => Ok(AggrLacpTimeout::Fast),
        other => Err(ApiError::bad_request(format!(
            "invalid LACP timeout: {other} (expected slow or fast)"
        ))),
    }
}

#[derive(Template)]
#[template(path = "network_aggr.html")]
struct AggrTemplate {
    common: super::PageCommon,
    rows: Vec<AggrRow>,
    candidates: Vec<String>,
    member_options: Vec<super::InterfaceOption>,
    rdomains: Vec<RdomainOption>,
    form_action: String,
    form_title: String,
    is_edit: bool,
    device: String,
    lacpmode: String,
    lacptimeout: String,
    description: String,
    enabled: bool,
    rdomain: String,
    ipv4_mode: String,
    ipv4_address: String,
    ipv4_bits: String,
    ipv6_mode: String,
    ipv6_address: String,
    ipv6_prefix: String,
    mtu: String,
}

struct AggrRow {
    device: String,
    members: String,
    lacpmode: String,
    lacptimeout: String,
    description: String,
    address: String,
    rdomain: String,
    mtu: String,
    enabled: bool,
    edit_url: String,
    delete_url: String,
}

fn aggr_from_form(
    form: &HashMap<String, String>,
    id: Id,
    members: Vec<String>,
) -> Result<Aggr, ApiError> {
    Ok(Aggr {
        id,
        device: form_required(form, "device", "Device")?,
        members,
        lacpmode: parse_aggr_lacpmode(form_field(form, "lacpmode"))?,
        lacptimeout: parse_aggr_lacptimeout(form_field(form, "lacptimeout"))?,
        description: form_field(form, "description").to_string(),
        enabled: form_checkbox(form, "enabled"),
        rdomain: parse_opt_rdomain(form)?,
        mtu: opt_mtu(form)?,
        ipv4: parse_ipv4_form(form)?,
        ipv6: parse_ipv6_form(form)?,
    })
}

fn render_aggr(
    state: &AppState,
    actor: &AuthActor,
    flash: Option<&Flash>,
    edit: Option<&Aggr>,
) -> Response {
    let common = common_for(
        state,
        actor,
        "/interfaces/aggr",
        "Link Aggregation (LACP)",
        flash,
    );
    let rows = state.config_read(|c| {
        c.network
            .aggr
            .iter()
            .map(|aggr| AggrRow {
                device: aggr.device.clone(),
                members: aggr.members.join(", "),
                lacpmode: aggr.lacpmode.as_ifconfig_str().to_string(),
                lacptimeout: aggr.lacptimeout.as_ifconfig_str().to_string(),
                description: aggr.description.clone(),
                address: ip_summary(&aggr.ipv4, &aggr.ipv6),
                rdomain: rdomain_label(aggr.rdomain),
                mtu: aggr.mtu.map(|m| m.to_string()).unwrap_or_default(),
                enabled: aggr.enabled,
                edit_url: format!("/interfaces/aggr/edit/{}", aggr.id),
                delete_url: format!("/interfaces/aggr/{}/delete", aggr.id),
            })
            .collect()
    });
    let selected_members: Vec<String> = edit.map(|aggr| aggr.members.clone()).unwrap_or_default();
    let candidates = physical_names(state);
    let member_options = super::interface_options(&candidates, &selected_members);
    let rdomains = rdomain_options(state, edit.and_then(|aggr| aggr.rdomain));
    let tpl = if let Some(aggr) = edit {
        AggrTemplate {
            common,
            rows,
            candidates,
            member_options,
            rdomains,
            form_action: format!("/interfaces/aggr/edit/{}", aggr.id),
            form_title: format!("Edit Link Aggregation: {}", aggr.device),
            is_edit: true,
            device: aggr.device.clone(),
            lacpmode: aggr.lacpmode.as_ifconfig_str().to_string(),
            lacptimeout: aggr.lacptimeout.as_ifconfig_str().to_string(),
            description: aggr.description.clone(),
            enabled: aggr.enabled,
            rdomain: rdomain_form_value(aggr.rdomain),
            ipv4_mode: ipv4_mode_str(&aggr.ipv4),
            ipv4_address: aggr.ipv4.address.map(|a| a.to_string()).unwrap_or_default(),
            ipv4_bits: aggr
                .ipv4
                .subnet_bits
                .map(|b| b.to_string())
                .unwrap_or_else(|| "24".into()),
            ipv6_mode: ipv6_mode_str(&aggr.ipv6),
            ipv6_address: aggr.ipv6.address.map(|a| a.to_string()).unwrap_or_default(),
            ipv6_prefix: aggr
                .ipv6
                .prefix_len
                .map(|b| b.to_string())
                .unwrap_or_else(|| "64".into()),
            mtu: aggr.mtu.map(|m| m.to_string()).unwrap_or_default(),
        }
    } else {
        AggrTemplate {
            common,
            rows,
            candidates,
            member_options,
            rdomains,
            form_action: "/interfaces/aggr".to_string(),
            form_title: "Add Link Aggregation Interface".to_string(),
            is_edit: false,
            device: String::new(),
            lacpmode: "active".to_string(),
            lacptimeout: "slow".to_string(),
            description: String::new(),
            enabled: true,
            rdomain: String::new(),
            ipv4_mode: "none".to_string(),
            ipv4_address: String::new(),
            ipv4_bits: "24".to_string(),
            ipv6_mode: "none".to_string(),
            ipv6_address: String::new(),
            ipv6_prefix: "64".to_string(),
            mtu: String::new(),
        }
    };
    render_template(StatusCode::OK, &tpl)
}

async fn aggr_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    render_aggr(&state, &actor, flash.as_ref(), None)
}

async fn aggr_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let members = super::form_list(&body, "members");
        let aggr = aggr_from_form(&form, Id::new(), members)?;
        let dev = aggr.device.clone();
        state.mutate_config(actor.actor_name(), "aggr.create", &dev, None, |cfg| {
            if cfg
                .network
                .aggr
                .iter()
                .any(|item| item.device == aggr.device)
            {
                return Err(ApiError::conflict(format!(
                    "aggr interface `{}` already exists",
                    aggr.device
                )));
            }
            cfg.network.aggr.push(aggr.clone());
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/aggr",
            "success",
            &format!("Link aggregation interface `{dev}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn aggr_edit_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let aggr = state
            .config_read(|c| {
                c.network
                    .aggr
                    .iter()
                    .find(|aggr| aggr.id.as_str() == id)
                    .cloned()
            })
            .ok_or_else(|| ApiError::not_found(format!("aggr interface `{id}` not found")))?;
        let flash = Flash::from_query(&q);
        let tpl = render_aggr(&state, &actor, flash.as_ref(), Some(&aggr));
        Ok(tpl)
    })();
    ui_result(&state, Some(&actor), result)
}

async fn aggr_update(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let members = super::form_list(&body, "members");
        let replacement = aggr_from_form(&form, Id::parse(&id)?, members)?;
        let dev = replacement.device.clone();
        state.mutate_config(actor.actor_name(), "aggr.update", &dev, None, |cfg| {
            if cfg
                .network
                .aggr
                .iter()
                .any(|item| item.id.as_str() != id && item.device == replacement.device)
            {
                return Err(ApiError::conflict(format!(
                    "aggr interface `{}` already exists",
                    replacement.device
                )));
            }
            let slot = cfg
                .network
                .aggr
                .iter_mut()
                .find(|item| item.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("aggr interface `{id}` not found")))?;
            *slot = replacement.clone();
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/aggr",
            "success",
            &format!("Link aggregation interface `{dev}` updated."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn aggr_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(actor.actor_name(), "aggr.delete", &id, None, |cfg| {
            let pos = cfg
                .network
                .aggr
                .iter()
                .position(|item| item.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found(format!("aggr interface `{id}` not found")))?;
            cfg.network.aggr.remove(pos);
            Ok(())
        })?;
        Ok(redirect_flash(
            "/interfaces/aggr",
            "success",
            "Link aggregation interface deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ MPLS interfaces

fn parse_mpls_kind(value: &str) -> Result<MplsKind, ApiError> {
    match value {
        "mpe" => Ok(MplsKind::Mpe),
        "mpw" => Ok(MplsKind::Mpw),
        "mpip" => Ok(MplsKind::Mpip),
        other => Err(ApiError::bad_request(format!(
            "invalid MPLS interface kind: {other} (expected mpe, mpw or mpip)"
        ))),
    }
}

fn mpls_from_form(form: &HashMap<String, String>, id: Id) -> Result<MplsInterface, ApiError> {
    let kind = parse_mpls_kind(form_field(form, "kind"))?;
    let mplslabel = match form_field(form, "mplslabel") {
        "" => None,
        value => Some(value.parse::<u32>().map_err(|_| {
            ApiError::bad_request("MPLS label must be a number between 16 and 1048575")
        })?),
    };
    let label_raw = {
        let value = form_field(form, "pweneighbor_label");
        if value.is_empty() {
            form_field(form, "pwe_label")
        } else {
            value
        }
    };
    let neighbor_raw = {
        let value = form_field(form, "pweneighbor_neighbor");
        if !value.is_empty() {
            value
        } else {
            let value = form_field(form, "pweneighbor_ip");
            if !value.is_empty() {
                value
            } else {
                let value = form_field(form, "pweneighbor");
                if !value.is_empty() {
                    value
                } else {
                    form_field(form, "pwe_neighbor")
                }
            }
        }
    };
    let pweneighbor = match (label_raw.is_empty(), neighbor_raw.is_empty()) {
        (true, true) => None,
        (false, false) => {
            let label: u32 = label_raw.parse().map_err(|_| {
                ApiError::bad_request("pweneighbor label must be a number between 16 and 1048575")
            })?;
            let neighbor: IpAddr = neighbor_raw
                .parse()
                .map_err(|_| ApiError::bad_request("invalid pweneighbor IP address"))?;
            Some(MplsNeighbor { label, neighbor })
        }
        _ => {
            return Err(ApiError::bad_request(
                "pseudowire neighbor requires both a label and a neighbor IP address",
            ))
        }
    };
    Ok(MplsInterface {
        id,
        device: form_required(form, "device", "Device")?,
        kind,
        description: form_field(form, "description").to_string(),
        enabled: form_checkbox(form, "enabled"),
        rdomain: parse_opt_rdomain(form)?,
        tunneldomain: parse_opt_u8(form, "tunneldomain", "Tunnel routing domain")?,
        mplslabel,
        pwecw: form_checkbox(form, "pwecw"),
        pwefat: form_checkbox(form, "pwefat"),
        pweneighbor,
        mtu: opt_mtu(form)?,
        ipv4: parse_ipv4_form(form)?,
        ipv6: parse_ipv6_form(form)?,
    })
}

#[derive(Template)]
#[template(path = "network_mpls.html")]
struct MplsTemplate {
    common: super::PageCommon,
    rows: Vec<MplsRow>,
    rdomains: Vec<RdomainOption>,
    tunneldomains: Vec<RdomainOption>,
    form_action: String,
    form_title: String,
    is_edit: bool,
    device: String,
    kind: String,
    description: String,
    enabled: bool,
    mplslabel: String,
    pweneighbor_label: String,
    pweneighbor_neighbor: String,
    pwecw: bool,
    pwefat: bool,
    rdomain: String,
    tunneldomain: String,
    ipv4_mode: String,
    ipv4_address: String,
    ipv4_bits: String,
    ipv6_mode: String,
    ipv6_address: String,
    ipv6_prefix: String,
    mtu: String,
}

struct MplsRow {
    device: String,
    kind: String,
    description: String,
    mplslabel: String,
    pwe: String,
    flags: String,
    routing: String,
    address: String,
    mtu: String,
    enabled: bool,
    edit_url: String,
    delete_url: String,
}

fn render_mpls(
    state: &AppState,
    actor: &AuthActor,
    flash: Option<&Flash>,
    edit: Option<&MplsInterface>,
) -> Response {
    let common = common_for(state, actor, "/interfaces/mpls", "MPLS", flash);
    let rows = state.config_read(|c| {
        c.network
            .mpls_interfaces
            .iter()
            .map(|mpls| {
                let mut routing = Vec::new();
                if let Some(rdomain) = mpls.rdomain {
                    routing.push(format!("rdomain {rdomain}"));
                }
                if let Some(tunneldomain) = mpls.tunneldomain {
                    routing.push(format!("tunneldomain {tunneldomain}"));
                }
                let routing = if routing.is_empty() {
                    "default".to_string()
                } else {
                    routing.join(", ")
                };
                let mut flags = Vec::new();
                if mpls.pwecw {
                    flags.push("pwecw");
                }
                if mpls.pwefat {
                    flags.push("pwefat");
                }
                let flags = if flags.is_empty() {
                    "none".to_string()
                } else {
                    flags.join(", ")
                };
                let pwe = match &mpls.pweneighbor {
                    Some(neighbor) => {
                        format!("{} -> {}", neighbor.label, neighbor.neighbor)
                    }
                    None => "none".to_string(),
                };
                MplsRow {
                    device: mpls.device.clone(),
                    kind: mpls.kind.as_str().to_string(),
                    description: mpls.description.clone(),
                    mplslabel: mpls
                        .mplslabel
                        .map(|label| label.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    pwe,
                    flags,
                    routing,
                    address: ip_summary(&mpls.ipv4, &mpls.ipv6),
                    mtu: mpls.mtu.map(|m| m.to_string()).unwrap_or_default(),
                    enabled: mpls.enabled,
                    edit_url: format!("/interfaces/mpls/edit/{}", mpls.id),
                    delete_url: format!("/interfaces/mpls/{}/delete", mpls.id),
                }
            })
            .collect()
    });
    let rdomains = rdomain_options(state, edit.and_then(|mpls| mpls.rdomain));
    let tunneldomains = rdomain_options(state, edit.and_then(|mpls| mpls.tunneldomain));
    let tpl = if let Some(mpls) = edit {
        let (pweneighbor_label, pweneighbor_neighbor) = match &mpls.pweneighbor {
            Some(neighbor) => (neighbor.label.to_string(), neighbor.neighbor.to_string()),
            None => (String::new(), String::new()),
        };
        MplsTemplate {
            common,
            rows,
            rdomains,
            tunneldomains,
            form_action: format!("/interfaces/mpls/edit/{}", mpls.id),
            form_title: format!("Edit MPLS Interface: {}", mpls.device),
            is_edit: true,
            device: mpls.device.clone(),
            kind: mpls.kind.as_str().to_string(),
            description: mpls.description.clone(),
            enabled: mpls.enabled,
            mplslabel: mpls
                .mplslabel
                .map(|label| label.to_string())
                .unwrap_or_default(),
            pweneighbor_label,
            pweneighbor_neighbor,
            pwecw: mpls.pwecw,
            pwefat: mpls.pwefat,
            rdomain: rdomain_form_value(mpls.rdomain),
            tunneldomain: rdomain_form_value(mpls.tunneldomain),
            ipv4_mode: ipv4_mode_str(&mpls.ipv4),
            ipv4_address: mpls.ipv4.address.map(|a| a.to_string()).unwrap_or_default(),
            ipv4_bits: mpls
                .ipv4
                .subnet_bits
                .map(|b| b.to_string())
                .unwrap_or_else(|| "24".into()),
            ipv6_mode: ipv6_mode_str(&mpls.ipv6),
            ipv6_address: mpls.ipv6.address.map(|a| a.to_string()).unwrap_or_default(),
            ipv6_prefix: mpls
                .ipv6
                .prefix_len
                .map(|b| b.to_string())
                .unwrap_or_else(|| "64".into()),
            mtu: mpls.mtu.map(|m| m.to_string()).unwrap_or_default(),
        }
    } else {
        MplsTemplate {
            common,
            rows,
            rdomains,
            tunneldomains,
            form_action: "/interfaces/mpls".to_string(),
            form_title: "Add MPLS Interface".to_string(),
            is_edit: false,
            device: String::new(),
            kind: "mpe".to_string(),
            description: String::new(),
            enabled: true,
            mplslabel: String::new(),
            pweneighbor_label: String::new(),
            pweneighbor_neighbor: String::new(),
            pwecw: false,
            pwefat: false,
            rdomain: String::new(),
            tunneldomain: String::new(),
            ipv4_mode: "none".to_string(),
            ipv4_address: String::new(),
            ipv4_bits: "24".to_string(),
            ipv6_mode: "none".to_string(),
            ipv6_address: String::new(),
            ipv6_prefix: "64".to_string(),
            mtu: String::new(),
        }
    };
    render_template(StatusCode::OK, &tpl)
}

async fn mpls_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    render_mpls(&state, &actor, flash.as_ref(), None)
}

async fn mpls_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let mpls = mpls_from_form(&form, Id::new())?;
        let dev = mpls.device.clone();
        state.mutate_config(
            actor.actor_name(),
            "mpls_interface.create",
            &dev,
            None,
            |cfg| {
                if cfg
                    .network
                    .mpls_interfaces
                    .iter()
                    .any(|item| item.device == mpls.device)
                {
                    return Err(ApiError::conflict(format!(
                        "MPLS interface `{}` already exists",
                        mpls.device
                    )));
                }
                cfg.network.mpls_interfaces.push(mpls.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/interfaces/mpls",
            "success",
            &format!("MPLS interface `{dev}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn mpls_edit_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let mpls = state
            .config_read(|c| {
                c.network
                    .mpls_interfaces
                    .iter()
                    .find(|mpls| mpls.id.as_str() == id)
                    .cloned()
            })
            .ok_or_else(|| ApiError::not_found(format!("MPLS interface `{id}` not found")))?;
        let flash = Flash::from_query(&q);
        let tpl = render_mpls(&state, &actor, flash.as_ref(), Some(&mpls));
        Ok(tpl)
    })();
    ui_result(&state, Some(&actor), result)
}

async fn mpls_update(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let replacement = mpls_from_form(&form, Id::parse(&id)?)?;
        let dev = replacement.device.clone();
        state.mutate_config(
            actor.actor_name(),
            "mpls_interface.update",
            &dev,
            None,
            |cfg| {
                if cfg
                    .network
                    .mpls_interfaces
                    .iter()
                    .any(|item| item.id.as_str() != id && item.device == replacement.device)
                {
                    return Err(ApiError::conflict(format!(
                        "MPLS interface `{}` already exists",
                        replacement.device
                    )));
                }
                let slot = cfg
                    .network
                    .mpls_interfaces
                    .iter_mut()
                    .find(|item| item.id.as_str() == id)
                    .ok_or_else(|| {
                        ApiError::not_found(format!("MPLS interface `{id}` not found"))
                    })?;
                *slot = replacement.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/interfaces/mpls",
            "success",
            &format!("MPLS interface `{dev}` updated."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn mpls_delete(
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
            "mpls_interface.delete",
            &id,
            None,
            |cfg| {
                let pos = cfg
                    .network
                    .mpls_interfaces
                    .iter()
                    .position(|item| item.id.as_str() == id)
                    .ok_or_else(|| {
                        ApiError::not_found(format!("MPLS interface `{id}` not found"))
                    })?;
                cfg.network.mpls_interfaces.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/interfaces/mpls",
            "success",
            "MPLS interface deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ network settings info

#[derive(Template)]
#[template(path = "network_settings.html")]
struct NetworkSettingsTemplate {
    common: super::PageCommon,
    fqdn: String,
    sysctls: Vec<(String, String)>,
    device_count: usize,
}

async fn settings_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/interfaces/settings",
        "Interface Settings",
        flash.as_ref(),
    );
    let cfg = state.config();
    let sysctls = opnrs_apply::SYSCTL_ENTRIES
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let device_count = cfg.device_names().len();
    let tpl = NetworkSettingsTemplate {
        common,
        fqdn: cfg.system.fqdn(),
        sysctls,
        device_count,
    };
    render_template(StatusCode::OK, &tpl)
}
