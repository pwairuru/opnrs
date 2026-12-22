//! Additional routing daemon UI: RIP, EIGRP, LDP, DVMRP and mrouted.

use super::{
    common_for, form_checkbox, form_field, form_list, form_opt_u16, form_required, parse_form,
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
use ipnet::IpNet;
use opnrs_services::dvmrp::DvmrpInterface;
use opnrs_services::eigrp::EigrpConfig;
use opnrs_services::ldp::{
    LdpInterface, LdpL2vpn, LdpL2vpnKind, LdpMd5Sig, LdpNeighbor, LdpPseudowire, LdpPwType,
    LdpTargetedNeighbor, LdpTransportPreference,
};
use opnrs_services::mrouted::{MroutedInterface, MroutedTunnel};
use opnrs_services::rip::{RipFamily, RipInterface};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/routing/rip", get(rip_page))
        .route("/routing/rip/settings", post(rip_settings))
        .route("/routing/rip/interfaces", post(rip_interface_add))
        .route(
            "/routing/rip/interfaces/{idx}/delete",
            post(rip_interface_delete),
        )
        .route("/routing/eigrp", get(eigrp_page))
        .route("/routing/eigrp/settings", post(eigrp_settings))
        .route("/routing/ldp", get(ldp_page))
        .route("/routing/ldp/settings", post(ldp_settings))
        .route("/routing/ldp/md5sig", post(ldp_md5sig_add))
        .route("/routing/ldp/md5sig/{idx}/delete", post(ldp_md5sig_delete))
        .route("/routing/ldp/neighbors", post(ldp_neighbor_add))
        .route(
            "/routing/ldp/neighbors/{idx}/delete",
            post(ldp_neighbor_delete),
        )
        .route("/routing/ldp/l2vpns", post(ldp_l2vpn_add))
        .route("/routing/ldp/l2vpns/{idx}/delete", post(ldp_l2vpn_delete))
        .route("/routing/dvmrp", get(dvmrp_page))
        .route("/routing/dvmrp/settings", post(dvmrp_settings))
        .route("/routing/dvmrp/interfaces", post(dvmrp_interface_add))
        .route(
            "/routing/dvmrp/interfaces/{idx}/delete",
            post(dvmrp_interface_delete),
        )
        .route("/routing/mrouted", get(mrouted_page))
        .route("/routing/mrouted/settings", post(mrouted_settings))
        .route("/routing/mrouted/interfaces", post(mrouted_interface_add))
        .route(
            "/routing/mrouted/interfaces/{idx}/delete",
            post(mrouted_interface_delete),
        )
        .route("/routing/mrouted/tunnels", post(mrouted_tunnel_add))
        .route(
            "/routing/mrouted/tunnels/{idx}/delete",
            post(mrouted_tunnel_delete),
        )
}

fn parse_opt_u8(form: &FormData, key: &str, label: &str) -> Result<Option<u8>, ApiError> {
    let value = form_field(form, key);
    if value.is_empty() {
        return Ok(None);
    }
    value
        .parse::<u8>()
        .map(Some)
        .map_err(|_| ApiError::bad_request(format!("{label} must be a number between 0 and 255")))
}

fn parse_opt_u32(form: &FormData, key: &str, label: &str) -> Result<Option<u32>, ApiError> {
    let value = form_field(form, key);
    if value.is_empty() {
        return Ok(None);
    }
    value
        .parse::<u32>()
        .map(Some)
        .map_err(|_| ApiError::bad_request(format!("{label} must be a non-negative integer")))
}

fn parse_opt_ip<T: std::str::FromStr>(
    form: &FormData,
    key: &str,
    label: &str,
) -> Result<Option<T>, ApiError> {
    let value = form_field(form, key);
    if value.is_empty() {
        return Ok(None);
    }
    value
        .parse::<T>()
        .map(Some)
        .map_err(|_| ApiError::bad_request(format!("invalid {label}")))
}

// ------------------------------------------------------------------ RIP

#[derive(Template)]
#[template(path = "routing_rip.html")]
struct RipTemplate {
    common: super::PageCommon,
    enabled: bool,
    fib_update: bool,
    redistribute_connected: bool,
    split_horizon: bool,
    ipv6_advertise_statics: bool,
    ipv6_log_updates: bool,
    ipv6_ignore_interface_options: Vec<super::InterfaceOption>,
    rdomain: String,
    interfaces: Vec<RipIfaceRow>,
}

struct RipIfaceRow {
    index: usize,
    name: String,
    family: String,
    cost: String,
}

fn rip_family_str(family: RipFamily) -> &'static str {
    match family {
        RipFamily::Inet => "inet",
        RipFamily::Inet6 => "inet6",
    }
}

async fn rip_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(&state, &actor, "/routing/rip", "RIP", flash.as_ref());
    let r = state.config().rip;
    let ipv6_ignore_interface_options =
        super::interface_options(&common.devices, &r.ipv6_ignore_interfaces);
    let interfaces = r
        .interfaces
        .iter()
        .enumerate()
        .map(|(index, i)| RipIfaceRow {
            index,
            name: i.name.clone(),
            family: rip_family_str(i.family).to_string(),
            cost: i.cost.map(|c| c.to_string()).unwrap_or_default(),
        })
        .collect();
    let tpl = RipTemplate {
        enabled: r.enabled,
        fib_update: r.fib_update,
        redistribute_connected: r.redistribute_connected,
        split_horizon: r.split_horizon,
        ipv6_advertise_statics: r.ipv6_advertise_statics,
        ipv6_log_updates: r.ipv6_log_updates,
        ipv6_ignore_interface_options,
        rdomain: r.rdomain.map(|v| v.to_string()).unwrap_or_default(),
        interfaces,
        common,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn rip_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let fib_update = form_checkbox(&form, "fib_update");
        let redistribute_connected = form_checkbox(&form, "redistribute_connected");
        let split_horizon = form_checkbox(&form, "split_horizon");
        let ipv6_advertise_statics = form_checkbox(&form, "ipv6_advertise_statics");
        let ipv6_log_updates = form_checkbox(&form, "ipv6_log_updates");
        let ipv6_ignore_interfaces = form_list(&body, "ipv6_ignore_interfaces");
        let rdomain = parse_opt_u8(&form, "rdomain", "rdomain")?;
        state.mutate_config(
            actor.actor_name(),
            "rip.settings.update",
            "rip",
            None,
            |cfg| {
                cfg.rip.enabled = enabled;
                cfg.rip.fib_update = fib_update;
                cfg.rip.redistribute_connected = redistribute_connected;
                cfg.rip.split_horizon = split_horizon;
                cfg.rip.ipv6_advertise_statics = ipv6_advertise_statics;
                cfg.rip.ipv6_log_updates = ipv6_log_updates;
                cfg.rip.ipv6_ignore_interfaces = ipv6_ignore_interfaces.clone();
                cfg.rip.rdomain = rdomain;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/rip",
            "success",
            "RIP settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn rip_interface_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Interface")?;
        let family = match form_field(&form, "family") {
            "" | "inet" => RipFamily::Inet,
            "inet6" => RipFamily::Inet6,
            _ => {
                return Err(ApiError::bad_request(
                    "invalid RIP address family (expected inet or inet6)",
                ))
            }
        };
        let cost = parse_opt_u8(&form, "cost", "Cost")?;
        let iface = RipInterface {
            name: name.clone(),
            family,
            cost,
        };
        state.mutate_config(
            actor.actor_name(),
            "rip.interface.create",
            &name,
            None,
            |cfg| {
                cfg.rip.interfaces.push(iface.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/rip",
            "success",
            "RIP interface added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn rip_interface_delete(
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
            "rip.interface.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.rip.interfaces.len() {
                    return Err(ApiError::not_found("RIP interface not found"));
                }
                cfg.rip.interfaces.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/rip",
            "success",
            "RIP interface deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ EIGRP

#[derive(Template)]
#[template(path = "routing_eigrp.html")]
struct EigrpTemplate {
    common: super::PageCommon,
    enabled: bool,
    router_id: String,
    ipv4_asn: String,
    ipv4_interface_options: Vec<super::InterfaceOption>,
    ipv4_redistribute_connected: bool,
    ipv6_asn: String,
    ipv6_interface_options: Vec<super::InterfaceOption>,
    ipv6_redistribute_connected: bool,
    rdomain: String,
}

async fn eigrp_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(&state, &actor, "/routing/eigrp", "EIGRP", flash.as_ref());
    let e = state.config().eigrp;
    let ipv4_interface_options = super::interface_options(&common.devices, &e.ipv4_interfaces);
    let ipv6_interface_options = super::interface_options(&common.devices, &e.ipv6_interfaces);
    let tpl = EigrpTemplate {
        enabled: e.enabled,
        router_id: e.router_id.map(|r| r.to_string()).unwrap_or_default(),
        ipv4_asn: e.ipv4_asn.map(|a| a.to_string()).unwrap_or_default(),
        ipv4_interface_options,
        ipv4_redistribute_connected: e.ipv4_redistribute_connected,
        ipv6_asn: e.ipv6_asn.map(|a| a.to_string()).unwrap_or_default(),
        ipv6_interface_options,
        ipv6_redistribute_connected: e.ipv6_redistribute_connected,
        rdomain: e.rdomain.map(|v| v.to_string()).unwrap_or_default(),
        common,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn eigrp_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let router_id = parse_opt_ip::<Ipv4Addr>(&form, "router_id", "router ID")?;
        let ipv4_asn = parse_opt_u32(&form, "ipv4_asn", "IPv4 ASN")?;
        let ipv4_interfaces = form_list(&body, "ipv4_interfaces");
        let ipv4_redistribute_connected = form_checkbox(&form, "ipv4_redistribute_connected");
        let ipv6_asn = parse_opt_u32(&form, "ipv6_asn", "IPv6 ASN")?;
        let ipv6_interfaces = form_list(&body, "ipv6_interfaces");
        let ipv6_redistribute_connected = form_checkbox(&form, "ipv6_redistribute_connected");
        let rdomain = parse_opt_u8(&form, "rdomain", "rdomain")?;
        state.mutate_config(
            actor.actor_name(),
            "eigrp.settings.update",
            "eigrp",
            None,
            |cfg| {
                cfg.eigrp = EigrpConfig {
                    enabled,
                    router_id,
                    ipv4_asn,
                    ipv4_interfaces: ipv4_interfaces.clone(),
                    ipv4_redistribute_connected,
                    ipv6_asn,
                    ipv6_interfaces: ipv6_interfaces.clone(),
                    ipv6_redistribute_connected,
                    rdomain,
                };
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/eigrp",
            "success",
            "EIGRP settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ LDP

#[derive(Template)]
#[template(path = "routing_ldp.html")]
struct LdpTemplate {
    common: super::PageCommon,
    enabled: bool,
    router_id: String,
    transport_preference: String,
    ds_cisco_interop: bool,
    fib_update: String,
    rdomain: String,
    ipv4_enabled: bool,
    ipv4_interfaces: String,
    ipv4_targeted_neighbors: String,
    ipv4_explicit_null: String,
    ipv4_gtsm_enable: String,
    ipv4_keepalive: String,
    ipv4_targeted_hello_accept: String,
    ipv4_transport_address: String,
    ipv6_enabled: bool,
    ipv6_transport_address: String,
    ipv6_interfaces: String,
    ipv6_targeted_neighbors: String,
    ipv6_explicit_null: String,
    ipv6_gtsm_enable: String,
    ipv6_keepalive: String,
    ipv6_targeted_hello_accept: String,
    md5sig: Vec<LdpMd5SigRow>,
    neighbors: Vec<LdpNeighborRow>,
    l2vpns: Vec<LdpL2vpnRow>,
}

struct LdpMd5SigRow {
    index: usize,
    action: String,
    prefix: String,
    secret_configured: bool,
}

struct LdpNeighborRow {
    index: usize,
    lsr_id: String,
    keepalive: String,
    gtsm_enable: String,
    gtsm_hops: String,
    md5sig_count: usize,
}

struct LdpL2vpnRow {
    index: usize,
    name: String,
    bridge: String,
    interfaces: String,
    mtu: String,
    pw_type: String,
    pseudowires: String,
}

struct LdpTimedEntry {
    target: String,
    holdtime: Option<u16>,
    interval: Option<u16>,
}

fn ldp_transport_str(pref: LdpTransportPreference) -> &'static str {
    match pref {
        LdpTransportPreference::Ipv4 => "ipv4",
        LdpTransportPreference::Ipv6 => "ipv6",
    }
}

fn ldp_tristate_str(value: Option<bool>) -> &'static str {
    match value {
        None => "",
        Some(true) => "yes",
        Some(false) => "no",
    }
}

fn parse_ldp_tristate(form: &FormData, key: &str, label: &str) -> Result<Option<bool>, ApiError> {
    match form_field(form, key) {
        "" => Ok(None),
        "yes" | "1" | "true" | "on" => Ok(Some(true)),
        "no" | "0" | "false" | "off" => Ok(Some(false)),
        _ => Err(ApiError::bad_request(format!(
            "invalid {label} (expected yes or no)"
        ))),
    }
}

fn parse_ldp_timed_entries(input: &str, label: &str) -> Result<Vec<LdpTimedEntry>, ApiError> {
    let mut entries = Vec::new();
    for line in parse_lines(input) {
        let mut parts = line.split_whitespace();
        let Some(target) = parts.next() else {
            continue;
        };
        let mut holdtime = None;
        let mut interval = None;
        for token in parts {
            let Some((key, value)) = token.split_once('=') else {
                return Err(ApiError::bad_request(format!(
                    "invalid {label} option (expected holdtime=N or interval=N)"
                )));
            };
            let parsed = value.parse::<u16>().map_err(|_| {
                ApiError::bad_request(format!("invalid {label} timer (expected 0-65535)"))
            })?;
            match key {
                "holdtime" => {
                    if holdtime.replace(parsed).is_some() {
                        return Err(ApiError::bad_request(format!(
                            "duplicate {label} holdtime option"
                        )));
                    }
                }
                "interval" => {
                    if interval.replace(parsed).is_some() {
                        return Err(ApiError::bad_request(format!(
                            "duplicate {label} interval option"
                        )));
                    }
                }
                _ => return Err(ApiError::bad_request(format!("invalid {label} option"))),
            }
        }
        entries.push(LdpTimedEntry {
            target: target.to_string(),
            holdtime,
            interval,
        });
    }
    Ok(entries)
}

fn parse_ldp_interfaces(input: &str, label: &str) -> Result<Vec<LdpInterface>, ApiError> {
    Ok(parse_ldp_timed_entries(input, label)?
        .into_iter()
        .map(|entry| LdpInterface {
            name: entry.target,
            link_hello_holdtime: entry.holdtime,
            link_hello_interval: entry.interval,
        })
        .collect())
}

fn parse_ldp_targeted_neighbors_v4(input: &str) -> Result<Vec<LdpTargetedNeighbor>, ApiError> {
    parse_ldp_timed_entries(input, "IPv4 targeted neighbor")?
        .into_iter()
        .map(|entry| {
            let address: Ipv4Addr = entry.target.parse().map_err(|_| {
                ApiError::bad_request(format!("invalid IPv4 targeted neighbor: {}", entry.target))
            })?;
            Ok(LdpTargetedNeighbor {
                address: IpAddr::V4(address),
                targeted_hello_holdtime: entry.holdtime,
                targeted_hello_interval: entry.interval,
            })
        })
        .collect()
}

fn parse_ldp_targeted_neighbors_v6(input: &str) -> Result<Vec<LdpTargetedNeighbor>, ApiError> {
    parse_ldp_timed_entries(input, "IPv6 targeted neighbor")?
        .into_iter()
        .map(|entry| {
            let address: Ipv6Addr = entry.target.parse().map_err(|_| {
                ApiError::bad_request(format!("invalid IPv6 targeted neighbor: {}", entry.target))
            })?;
            Ok(LdpTargetedNeighbor {
                address: IpAddr::V6(address),
                targeted_hello_holdtime: entry.holdtime,
                targeted_hello_interval: entry.interval,
            })
        })
        .collect()
}

fn format_ldp_timed(target: &str, holdtime: Option<u16>, interval: Option<u16>) -> String {
    let mut out = target.to_string();
    if let Some(value) = holdtime {
        out.push_str(&format!(" holdtime={value}"));
    }
    if let Some(value) = interval {
        out.push_str(&format!(" interval={value}"));
    }
    out
}

fn format_ldp_interfaces(interfaces: &[LdpInterface]) -> String {
    interfaces
        .iter()
        .map(|iface| {
            format_ldp_timed(
                &iface.name,
                iface.link_hello_holdtime,
                iface.link_hello_interval,
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn format_ldp_targeted_neighbors(neighbors: &[LdpTargetedNeighbor]) -> String {
    neighbors
        .iter()
        .map(|neighbor| {
            format_ldp_timed(
                &neighbor.address.to_string(),
                neighbor.targeted_hello_holdtime,
                neighbor.targeted_hello_interval,
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn md5_action_str(sig: &LdpMd5Sig) -> &'static str {
    match sig {
        LdpMd5Sig::Password { .. } => "password",
        LdpMd5Sig::Key { .. } => "key",
        LdpMd5Sig::Disable { .. } => "disable",
    }
}

fn md5_prefix_str(sig: &LdpMd5Sig) -> String {
    match sig {
        LdpMd5Sig::Password { prefix, .. }
        | LdpMd5Sig::Key { prefix, .. }
        | LdpMd5Sig::Disable { prefix } => {
            prefix.as_ref().map(|p| p.to_string()).unwrap_or_default()
        }
    }
}

fn md5_secret_configured(sig: &LdpMd5Sig) -> bool {
    match sig {
        LdpMd5Sig::Password { secret, .. } | LdpMd5Sig::Key { secret, .. } => !secret.is_empty(),
        LdpMd5Sig::Disable { .. } => false,
    }
}

fn parse_ldp_md5sig_form(form: &FormData) -> Result<LdpMd5Sig, ApiError> {
    let prefix = {
        let value = form_field(form, "prefix");
        if value.is_empty() {
            None
        } else {
            Some(value.parse::<IpNet>().map_err(|_| {
                ApiError::bad_request("invalid TCP MD5 signature prefix (expected CIDR)")
            })?)
        }
    };
    let secret = form_field(form, "secret");
    if secret == REDACTED {
        return Err(ApiError::bad_request(format!(
            "cannot use {REDACTED} placeholder for a new TCP MD5 signature; supply a secret"
        )));
    }
    match form_field(form, "action") {
        "password" => {
            if secret.is_empty() {
                return Err(ApiError::bad_request(
                    "TCP MD5 signature secret is required",
                ));
            }
            Ok(LdpMd5Sig::Password {
                secret: secret.to_string(),
                prefix,
            })
        }
        "key" => {
            if secret.is_empty() {
                return Err(ApiError::bad_request(
                    "TCP MD5 signature secret is required",
                ));
            }
            Ok(LdpMd5Sig::Key {
                secret: secret.to_string(),
                prefix,
            })
        }
        "disable" | "no" | "none" => Ok(LdpMd5Sig::Disable { prefix }),
        _ => Err(ApiError::bad_request(
            "invalid TCP MD5 signature action (expected password, key, or disable)",
        )),
    }
}

const NEIGHBOR_MD5_HELP: &str =
    "invalid neighbor TCP MD5 signature entry (expected `password <secret>`, `key <hex>`, or `no`)";

fn parse_neighbor_md5_lines(input: &str) -> Result<Vec<LdpMd5Sig>, ApiError> {
    let mut entries = Vec::new();
    for line in parse_lines(input) {
        let mut parts = line.split_whitespace();
        let verb = parts.next().unwrap_or("");
        match verb {
            "password" => {
                let secret = parts
                    .next()
                    .ok_or_else(|| ApiError::bad_request(NEIGHBOR_MD5_HELP))?;
                if parts.next().is_some() {
                    return Err(ApiError::bad_request(NEIGHBOR_MD5_HELP));
                }
                if secret == REDACTED {
                    return Err(ApiError::bad_request(format!(
                        "cannot use {REDACTED} placeholder for a new TCP MD5 signature; supply a secret"
                    )));
                }
                entries.push(LdpMd5Sig::Password {
                    secret: secret.to_string(),
                    prefix: None,
                });
            }
            "key" => {
                let secret = parts
                    .next()
                    .ok_or_else(|| ApiError::bad_request(NEIGHBOR_MD5_HELP))?;
                if parts.next().is_some() {
                    return Err(ApiError::bad_request(NEIGHBOR_MD5_HELP));
                }
                if secret == REDACTED {
                    return Err(ApiError::bad_request(format!(
                        "cannot use {REDACTED} placeholder for a new TCP MD5 signature; supply a secret"
                    )));
                }
                entries.push(LdpMd5Sig::Key {
                    secret: secret.to_string(),
                    prefix: None,
                });
            }
            "no" | "disable" => {
                if parts.next().is_some() {
                    return Err(ApiError::bad_request(NEIGHBOR_MD5_HELP));
                }
                entries.push(LdpMd5Sig::Disable { prefix: None });
            }
            _ => return Err(ApiError::bad_request(NEIGHBOR_MD5_HELP)),
        }
    }
    Ok(entries)
}

fn parse_ldp_bool(value: &str, label: &str) -> Result<bool, ApiError> {
    match value {
        "yes" | "true" | "1" | "on" => Ok(true),
        "no" | "false" | "0" | "off" => Ok(false),
        _ => Err(ApiError::bad_request(format!(
            "invalid {label} value (expected yes or no)"
        ))),
    }
}

fn parse_ldp_pseudowires(input: &str) -> Result<Vec<LdpPseudowire>, ApiError> {
    let mut out = Vec::new();
    for line in parse_lines(input) {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 {
            return Err(ApiError::bad_request(
                "invalid pseudowire entry (expected `mpwN pw-id neighbor-id [neighbor-addr=IP] [control-word=yes|no] [status-tlv=yes|no]`)",
            ));
        }
        let interface = tokens[0].to_string();
        let pw_id = tokens[1]
            .parse::<u32>()
            .map_err(|_| ApiError::bad_request("invalid pseudowire pw-id"))?;
        let neighbor_id = if tokens[2] == "-" || tokens[2].eq_ignore_ascii_case("none") {
            None
        } else {
            Some(tokens[2].parse::<Ipv4Addr>().map_err(|_| {
                ApiError::bad_request("invalid pseudowire neighbor-id (expected IPv4 LSR-ID)")
            })?)
        };
        let mut neighbor_addr = None;
        let mut control_word = None;
        let mut status_tlv = None;
        for token in &tokens[3..] {
            let (key, value) = token.split_once('=').ok_or_else(|| {
                ApiError::bad_request("invalid pseudowire option (expected key=value)")
            })?;
            match key {
                "neighbor-addr" => {
                    neighbor_addr =
                        Some(value.parse::<IpAddr>().map_err(|_| {
                            ApiError::bad_request("invalid pseudowire neighbor-addr")
                        })?);
                }
                "control-word" => control_word = Some(parse_ldp_bool(value, "control-word")?),
                "status-tlv" => status_tlv = Some(parse_ldp_bool(value, "status-tlv")?),
                _ => return Err(ApiError::bad_request("invalid pseudowire option")),
            }
        }
        out.push(LdpPseudowire {
            interface,
            pw_id,
            neighbor_id,
            neighbor_addr,
            control_word,
            status_tlv,
        });
    }
    Ok(out)
}

fn format_ldp_pseudowires(pseudowires: &[LdpPseudowire]) -> String {
    pseudowires
        .iter()
        .map(|pw| {
            let mut out = format!(
                "{} {} {}",
                pw.interface,
                pw.pw_id,
                pw.neighbor_id
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| "-".to_string())
            );
            if let Some(addr) = pw.neighbor_addr {
                out.push_str(&format!(" neighbor-addr={addr}"));
            }
            if let Some(value) = pw.control_word {
                out.push_str(if value {
                    " control-word=yes"
                } else {
                    " control-word=no"
                });
            }
            if let Some(value) = pw.status_tlv {
                out.push_str(if value {
                    " status-tlv=yes"
                } else {
                    " status-tlv=no"
                });
            }
            out
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn ldp_pw_type_label(pw_type: Option<LdpPwType>) -> &'static str {
    match pw_type {
        None => "default",
        Some(LdpPwType::Ethernet) => "ethernet",
        Some(LdpPwType::EthernetTagged) => "ethernet-tagged",
    }
}

async fn ldp_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(&state, &actor, "/routing/ldp", "LDP", flash.as_ref());
    let l = state.config().ldp;
    let md5sig = l
        .tcp_md5sig
        .iter()
        .enumerate()
        .map(|(index, sig)| LdpMd5SigRow {
            index,
            action: md5_action_str(sig).to_string(),
            prefix: md5_prefix_str(sig),
            secret_configured: md5_secret_configured(sig),
        })
        .collect();
    let neighbors = l
        .neighbors
        .iter()
        .enumerate()
        .map(|(index, neighbor)| LdpNeighborRow {
            index,
            lsr_id: neighbor.lsr_id.to_string(),
            keepalive: neighbor
                .keepalive
                .map(|v| v.to_string())
                .unwrap_or_default(),
            gtsm_enable: ldp_tristate_str(neighbor.gtsm_enable).to_string(),
            gtsm_hops: neighbor
                .gtsm_hops
                .map(|v| v.to_string())
                .unwrap_or_default(),
            md5sig_count: neighbor.md5sig.len(),
        })
        .collect();
    let l2vpns = l
        .l2vpns
        .iter()
        .enumerate()
        .map(|(index, vpn)| LdpL2vpnRow {
            index,
            name: vpn.name.clone(),
            bridge: vpn.bridge.clone().unwrap_or_default(),
            interfaces: vpn.interfaces.join(", "),
            mtu: vpn.mtu.map(|v| v.to_string()).unwrap_or_default(),
            pw_type: ldp_pw_type_label(vpn.pw_type).to_string(),
            pseudowires: format_ldp_pseudowires(&vpn.pseudowires),
        })
        .collect();
    let tpl = LdpTemplate {
        enabled: l.enabled,
        router_id: l.router_id.map(|r| r.to_string()).unwrap_or_default(),
        transport_preference: ldp_transport_str(l.transport_preference).to_string(),
        ds_cisco_interop: l.ds_cisco_interop,
        fib_update: ldp_tristate_str(l.fib_update).to_string(),
        rdomain: l.rdomain.map(|v| v.to_string()).unwrap_or_default(),
        ipv4_enabled: l.ipv4_enabled,
        ipv4_interfaces: format_ldp_interfaces(&l.ipv4_interfaces),
        ipv4_targeted_neighbors: format_ldp_targeted_neighbors(&l.ipv4_targeted_neighbors),
        ipv4_explicit_null: ldp_tristate_str(l.ipv4_explicit_null).to_string(),
        ipv4_gtsm_enable: ldp_tristate_str(l.ipv4_gtsm_enable).to_string(),
        ipv4_keepalive: l.ipv4_keepalive.map(|v| v.to_string()).unwrap_or_default(),
        ipv4_targeted_hello_accept: ldp_tristate_str(l.ipv4_targeted_hello_accept).to_string(),
        ipv4_transport_address: l
            .ipv4_transport_address
            .map(|a| a.to_string())
            .unwrap_or_default(),
        ipv6_enabled: l.ipv6_enabled,
        ipv6_transport_address: l
            .ipv6_transport_address
            .map(|a| a.to_string())
            .unwrap_or_default(),
        ipv6_interfaces: format_ldp_interfaces(&l.ipv6_interfaces),
        ipv6_targeted_neighbors: format_ldp_targeted_neighbors(&l.ipv6_targeted_neighbors),
        ipv6_explicit_null: ldp_tristate_str(l.ipv6_explicit_null).to_string(),
        ipv6_gtsm_enable: ldp_tristate_str(l.ipv6_gtsm_enable).to_string(),
        ipv6_keepalive: l.ipv6_keepalive.map(|v| v.to_string()).unwrap_or_default(),
        ipv6_targeted_hello_accept: ldp_tristate_str(l.ipv6_targeted_hello_accept).to_string(),
        md5sig,
        neighbors,
        l2vpns,
        common,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn ldp_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let router_id = parse_opt_ip::<Ipv4Addr>(&form, "router_id", "router ID")?;
        let transport_preference = match form_field(&form, "transport_preference") {
            "" | "ipv4" => LdpTransportPreference::Ipv4,
            "ipv6" => LdpTransportPreference::Ipv6,
            _ => {
                return Err(ApiError::bad_request(
                    "invalid LDP transport preference (expected ipv4 or ipv6)",
                ))
            }
        };
        let ds_cisco_interop = form_checkbox(&form, "ds_cisco_interop");
        let fib_update = parse_ldp_tristate(&form, "fib_update", "FIB update")?;
        let rdomain = parse_opt_u8(&form, "rdomain", "rdomain")?;
        let ipv4_enabled = form_checkbox(&form, "ipv4_enabled");
        let ipv4_interfaces =
            parse_ldp_interfaces(form_field(&form, "ipv4_interfaces"), "IPv4 interface")?;
        let ipv4_targeted_neighbors =
            parse_ldp_targeted_neighbors_v4(form_field(&form, "ipv4_targeted_neighbors"))?;
        let ipv4_explicit_null =
            parse_ldp_tristate(&form, "ipv4_explicit_null", "IPv4 explicit-null")?;
        let ipv4_gtsm_enable = parse_ldp_tristate(&form, "ipv4_gtsm_enable", "IPv4 GTSM enable")?;
        let ipv4_keepalive = form_opt_u16(&form, "ipv4_keepalive", "IPv4 keepalive")?;
        let ipv4_targeted_hello_accept = parse_ldp_tristate(
            &form,
            "ipv4_targeted_hello_accept",
            "IPv4 targeted-hello-accept",
        )?;
        let ipv4_transport_address =
            parse_opt_ip::<Ipv4Addr>(&form, "ipv4_transport_address", "IPv4 transport address")?;
        let ipv6_enabled = form_checkbox(&form, "ipv6_enabled");
        let ipv6_transport_address =
            parse_opt_ip::<Ipv6Addr>(&form, "ipv6_transport_address", "IPv6 transport address")?;
        let ipv6_interfaces =
            parse_ldp_interfaces(form_field(&form, "ipv6_interfaces"), "IPv6 interface")?;
        let ipv6_targeted_neighbors =
            parse_ldp_targeted_neighbors_v6(form_field(&form, "ipv6_targeted_neighbors"))?;
        let ipv6_explicit_null =
            parse_ldp_tristate(&form, "ipv6_explicit_null", "IPv6 explicit-null")?;
        let ipv6_gtsm_enable = parse_ldp_tristate(&form, "ipv6_gtsm_enable", "IPv6 GTSM enable")?;
        let ipv6_keepalive = form_opt_u16(&form, "ipv6_keepalive", "IPv6 keepalive")?;
        let ipv6_targeted_hello_accept = parse_ldp_tristate(
            &form,
            "ipv6_targeted_hello_accept",
            "IPv6 targeted-hello-accept",
        )?;
        state.mutate_config(
            actor.actor_name(),
            "ldp.settings.update",
            "ldp",
            None,
            |cfg| {
                cfg.ldp.enabled = enabled;
                cfg.ldp.router_id = router_id;
                cfg.ldp.transport_preference = transport_preference;
                cfg.ldp.ds_cisco_interop = ds_cisco_interop;
                cfg.ldp.fib_update = fib_update;
                cfg.ldp.rdomain = rdomain;
                cfg.ldp.ipv4_enabled = ipv4_enabled;
                cfg.ldp.ipv4_interfaces = ipv4_interfaces;
                cfg.ldp.ipv4_targeted_neighbors = ipv4_targeted_neighbors;
                cfg.ldp.ipv4_explicit_null = ipv4_explicit_null;
                cfg.ldp.ipv4_gtsm_enable = ipv4_gtsm_enable;
                cfg.ldp.ipv4_keepalive = ipv4_keepalive;
                cfg.ldp.ipv4_targeted_hello_accept = ipv4_targeted_hello_accept;
                cfg.ldp.ipv4_transport_address = ipv4_transport_address;
                cfg.ldp.ipv6_enabled = ipv6_enabled;
                cfg.ldp.ipv6_transport_address = ipv6_transport_address;
                cfg.ldp.ipv6_interfaces = ipv6_interfaces;
                cfg.ldp.ipv6_targeted_neighbors = ipv6_targeted_neighbors;
                cfg.ldp.ipv6_explicit_null = ipv6_explicit_null;
                cfg.ldp.ipv6_gtsm_enable = ipv6_gtsm_enable;
                cfg.ldp.ipv6_keepalive = ipv6_keepalive;
                cfg.ldp.ipv6_targeted_hello_accept = ipv6_targeted_hello_accept;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/ldp",
            "success",
            "LDP settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ldp_md5sig_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let sig = parse_ldp_md5sig_form(&form)?;
        let prefix = md5_prefix_str(&sig);
        let target = if prefix.is_empty() {
            "global".to_string()
        } else {
            prefix
        };
        state.mutate_config(
            actor.actor_name(),
            "ldp.md5sig.create",
            &target,
            None,
            |cfg| {
                cfg.ldp.tcp_md5sig.push(sig.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/ldp",
            "success",
            "LDP TCP MD5 signature added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ldp_md5sig_delete(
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
            "ldp.md5sig.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.ldp.tcp_md5sig.len() {
                    return Err(ApiError::not_found("LDP TCP MD5 signature not found"));
                }
                cfg.ldp.tcp_md5sig.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/ldp",
            "success",
            "LDP TCP MD5 signature deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ldp_neighbor_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let lsr_id_s = form_required(&form, "lsr_id", "LSR-ID")?;
        let lsr_id: Ipv4Addr = lsr_id_s
            .parse()
            .map_err(|_| ApiError::bad_request("invalid LSR-ID (expected IPv4 address)"))?;
        let keepalive = form_opt_u16(&form, "keepalive", "Keepalive")?;
        let gtsm_enable = parse_ldp_tristate(&form, "gtsm_enable", "GTSM enable")?;
        let gtsm_hops = parse_opt_u8(&form, "gtsm_hops", "GTSM hops")?;
        let md5sig = parse_neighbor_md5_lines(form_field(&form, "md5sig"))?;
        let neighbor = LdpNeighbor {
            lsr_id,
            keepalive,
            gtsm_enable,
            gtsm_hops,
            md5sig,
        };
        let target = lsr_id.to_string();
        state.mutate_config(
            actor.actor_name(),
            "ldp.neighbor.create",
            &target,
            None,
            |cfg| {
                cfg.ldp.neighbors.push(neighbor.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/ldp",
            "success",
            "LDP neighbor added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ldp_neighbor_delete(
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
            "ldp.neighbor.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.ldp.neighbors.len() {
                    return Err(ApiError::not_found("LDP neighbor not found"));
                }
                cfg.ldp.neighbors.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/ldp",
            "success",
            "LDP neighbor deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ldp_l2vpn_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "L2VPN name")?;
        let bridge = {
            let value = form_field(&form, "bridge");
            if value.is_empty() {
                None
            } else {
                Some(value.to_string())
            }
        };
        let interfaces = form_list(&body, "interfaces");
        let mtu = form_opt_u16(&form, "mtu", "MTU")?;
        let pw_type = match form_field(&form, "pw_type") {
            "" | "default" => None,
            "ethernet" => Some(LdpPwType::Ethernet),
            "ethernet-tagged" => Some(LdpPwType::EthernetTagged),
            _ => {
                return Err(ApiError::bad_request(
                    "invalid pseudowire type (expected ethernet or ethernet-tagged)",
                ))
            }
        };
        let pseudowires = parse_ldp_pseudowires(form_field(&form, "pseudowires"))?;
        let vpn = LdpL2vpn {
            name: name.clone(),
            kind: LdpL2vpnKind::Vpls,
            bridge,
            interfaces,
            mtu,
            pw_type,
            pseudowires,
        };
        state.mutate_config(actor.actor_name(), "ldp.l2vpn.create", &name, None, |cfg| {
            cfg.ldp.l2vpns.push(vpn.clone());
            Ok(())
        })?;
        Ok(redirect_flash(
            "/routing/ldp",
            "success",
            "LDP L2VPN added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ldp_l2vpn_delete(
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
            "ldp.l2vpn.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.ldp.l2vpns.len() {
                    return Err(ApiError::not_found("LDP L2VPN not found"));
                }
                cfg.ldp.l2vpns.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/ldp",
            "success",
            "LDP L2VPN deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ DVMRP

#[derive(Template)]
#[template(path = "routing_dvmrp.html")]
struct DvmrpTemplate {
    common: super::PageCommon,
    enabled: bool,
    mfc_update: bool,
    robustness: String,
    interfaces: Vec<DvmrpIfaceRow>,
}

struct DvmrpIfaceRow {
    index: usize,
    name: String,
    passive: bool,
    metric: String,
    igmp_version: String,
}

async fn dvmrp_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(&state, &actor, "/routing/dvmrp", "DVMRP", flash.as_ref());
    let d = state.config().dvmrp;
    let interfaces = d
        .interfaces
        .iter()
        .enumerate()
        .map(|(index, i)| DvmrpIfaceRow {
            index,
            name: i.name.clone(),
            passive: i.passive,
            metric: i.metric.map(|m| m.to_string()).unwrap_or_default(),
            igmp_version: i.igmp_version.map(|v| v.to_string()).unwrap_or_default(),
        })
        .collect();
    let tpl = DvmrpTemplate {
        enabled: d.enabled,
        mfc_update: d.mfc_update,
        robustness: d.robustness.map(|r| r.to_string()).unwrap_or_default(),
        interfaces,
        common,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn dvmrp_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let mfc_update = form_checkbox(&form, "mfc_update");
        let robustness = parse_opt_u8(&form, "robustness", "Robustness")?;
        state.mutate_config(
            actor.actor_name(),
            "dvmrp.settings.update",
            "dvmrp",
            None,
            |cfg| {
                cfg.dvmrp.enabled = enabled;
                cfg.dvmrp.mfc_update = mfc_update;
                cfg.dvmrp.robustness = robustness;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/dvmrp",
            "success",
            "DVMRP settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn dvmrp_interface_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Interface")?;
        let iface = DvmrpInterface {
            name: name.clone(),
            passive: form_checkbox(&form, "passive"),
            metric: parse_opt_u8(&form, "metric", "Metric")?,
            igmp_version: parse_opt_u8(&form, "igmp_version", "IGMP version")?,
        };
        state.mutate_config(
            actor.actor_name(),
            "dvmrp.interface.create",
            &name,
            None,
            |cfg| {
                cfg.dvmrp.interfaces.push(iface.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/dvmrp",
            "success",
            "DVMRP interface added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn dvmrp_interface_delete(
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
            "dvmrp.interface.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.dvmrp.interfaces.len() {
                    return Err(ApiError::not_found("DVMRP interface not found"));
                }
                cfg.dvmrp.interfaces.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/dvmrp",
            "success",
            "DVMRP interface deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ mrouted

#[derive(Template)]
#[template(path = "routing_mrouted.html")]
struct MroutedTemplate {
    common: super::PageCommon,
    enabled: bool,
    cache_lifetime: String,
    pruning: bool,
    interfaces: Vec<MroutedIfaceRow>,
    tunnels: Vec<MroutedTunnelRow>,
}

struct MroutedIfaceRow {
    index: usize,
    name: String,
    metric: String,
    threshold: String,
}

struct MroutedTunnelRow {
    index: usize,
    local: String,
    remote: String,
    metric: String,
    threshold: String,
}

async fn mrouted_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/routing/mrouted",
        "mrouted",
        flash.as_ref(),
    );
    let m = state.config().mrouted;
    let interfaces = m
        .interfaces
        .iter()
        .enumerate()
        .map(|(index, i)| MroutedIfaceRow {
            index,
            name: i.name.clone(),
            metric: i.metric.map(|v| v.to_string()).unwrap_or_default(),
            threshold: i.threshold.map(|v| v.to_string()).unwrap_or_default(),
        })
        .collect();
    let tunnels = m
        .tunnels
        .iter()
        .enumerate()
        .map(|(index, t)| MroutedTunnelRow {
            index,
            local: t.local.to_string(),
            remote: t.remote.to_string(),
            metric: t.metric.map(|v| v.to_string()).unwrap_or_default(),
            threshold: t.threshold.map(|v| v.to_string()).unwrap_or_default(),
        })
        .collect();
    let tpl = MroutedTemplate {
        enabled: m.enabled,
        cache_lifetime: m.cache_lifetime.map(|v| v.to_string()).unwrap_or_default(),
        pruning: m.pruning,
        interfaces,
        tunnels,
        common,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn mrouted_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let cache_lifetime = parse_opt_u32(&form, "cache_lifetime", "Cache lifetime")?;
        let pruning = form_checkbox(&form, "pruning");
        state.mutate_config(
            actor.actor_name(),
            "mrouted.settings.update",
            "mrouted",
            None,
            |cfg| {
                cfg.mrouted.enabled = enabled;
                cfg.mrouted.cache_lifetime = cache_lifetime;
                cfg.mrouted.pruning = pruning;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/mrouted",
            "success",
            "mrouted settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn mrouted_interface_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Interface")?;
        let iface = MroutedInterface {
            name: name.clone(),
            metric: parse_opt_u8(&form, "metric", "Metric")?,
            threshold: parse_opt_u8(&form, "threshold", "Threshold")?,
        };
        state.mutate_config(
            actor.actor_name(),
            "mrouted.interface.create",
            &name,
            None,
            |cfg| {
                cfg.mrouted.interfaces.push(iface.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/mrouted",
            "success",
            "mrouted interface added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn mrouted_interface_delete(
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
            "mrouted.interface.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.mrouted.interfaces.len() {
                    return Err(ApiError::not_found("mrouted interface not found"));
                }
                cfg.mrouted.interfaces.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/mrouted",
            "success",
            "mrouted interface deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn mrouted_tunnel_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let local: Ipv4Addr = form_required(&form, "local", "Local address")?
            .parse()
            .map_err(|_| ApiError::bad_request("invalid tunnel local address"))?;
        let remote: Ipv4Addr = form_required(&form, "remote", "Remote address")?
            .parse()
            .map_err(|_| ApiError::bad_request("invalid tunnel remote address"))?;
        let tunnel = MroutedTunnel {
            local,
            remote,
            metric: parse_opt_u8(&form, "metric", "Metric")?,
            threshold: parse_opt_u8(&form, "threshold", "Threshold")?,
        };
        let target = format!("{local}-{remote}");
        state.mutate_config(
            actor.actor_name(),
            "mrouted.tunnel.create",
            &target,
            None,
            |cfg| {
                cfg.mrouted.tunnels.push(tunnel.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/mrouted",
            "success",
            "mrouted tunnel added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn mrouted_tunnel_delete(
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
            "mrouted.tunnel.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.mrouted.tunnels.len() {
                    return Err(ApiError::not_found("mrouted tunnel not found"));
                }
                cfg.mrouted.tunnels.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/mrouted",
            "success",
            "mrouted tunnel deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}
