//! IPsec UI: IKEv2 (`iked`), legacy IKEv1 (`isakmpd`) and `sasyncd` failover.

use super::{
    common_for, form_checkbox, form_field, form_opt_u16, form_required, parse_form, parse_lines,
    redirect_flash, render_template, ui_result, verify_form, Flash,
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
use opnrs_services::ipsec::{
    IpsecAuth, IpsecAuthMethod, IpsecIkeVersion, IpsecMode, IpsecRadiusConfig, IpsecTunnel,
    SasyncdControl,
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/vpn/ipsec", get(ipsec_page))
        .route("/vpn/ipsec/settings", post(ipsec_settings))
        .route("/vpn/ipsec/tunnels", post(ipsec_tunnel_add))
        .route("/vpn/ipsec/tunnels/{idx}/delete", post(ipsec_tunnel_delete))
        .route("/vpn/ipsec/sasyncd", post(ipsec_sasyncd_save))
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

#[derive(Template)]
#[template(path = "vpn_ipsec.html")]
struct IpsecTemplate {
    common: super::PageCommon,
    enabled: bool,
    tunnels: Vec<IpsecTunnelRow>,
    radius_server: String,
    radius_port: String,
    radius_secret_set: bool,
    sasyncd_enabled: bool,
    sasyncd_peers: String,
    sasyncd_interface_options: Vec<super::InterfaceOption>,
    sasyncd_sharedkey_set: bool,
    sasyncd_control: String,
}

struct IpsecTunnelRow {
    index: usize,
    name: String,
    version: String,
    mode: String,
    auth: String,
    local_gateway: String,
    local_network: String,
    remote_gateway: String,
    remote_network: String,
    local_cert_path: String,
    local_key_path: String,
    ca_path: String,
    srcid: String,
    dstid: String,
    config_pool: String,
    request_address: bool,
    dns_servers: String,
    ikeauth: String,
    psk_set: bool,
}

fn version_str(v: IpsecIkeVersion) -> &'static str {
    match v {
        IpsecIkeVersion::Ikev2 => "ikev2",
        IpsecIkeVersion::Ikev1 => "ikev1",
    }
}

fn mode_str(m: IpsecMode) -> &'static str {
    match m {
        IpsecMode::Active => "active",
        IpsecMode::Passive => "passive",
    }
}

fn control_str(c: SasyncdControl) -> &'static str {
    match c {
        SasyncdControl::Iked => "iked",
        SasyncdControl::Isakmpd => "isakmpd",
        SasyncdControl::All => "all",
        SasyncdControl::None => "none",
    }
}

fn parse_version(s: &str) -> Result<IpsecIkeVersion, ApiError> {
    match s {
        "ikev2" | "" => Ok(IpsecIkeVersion::Ikev2),
        "ikev1" => Ok(IpsecIkeVersion::Ikev1),
        other => Err(ApiError::bad_request(format!(
            "invalid IKE version: {other}"
        ))),
    }
}

fn parse_mode(s: &str) -> Result<IpsecMode, ApiError> {
    match s {
        "active" | "" => Ok(IpsecMode::Active),
        "passive" => Ok(IpsecMode::Passive),
        other => Err(ApiError::bad_request(format!(
            "invalid IPsec mode: {other}"
        ))),
    }
}

fn parse_control(s: &str) -> Result<SasyncdControl, ApiError> {
    match s {
        "iked" | "" => Ok(SasyncdControl::Iked),
        "isakmpd" => Ok(SasyncdControl::Isakmpd),
        "all" => Ok(SasyncdControl::All),
        "none" => Ok(SasyncdControl::None),
        other => Err(ApiError::bad_request(format!(
            "invalid sasyncd control: {other}"
        ))),
    }
}

fn auth_str(auth: IpsecAuth) -> &'static str {
    match auth {
        IpsecAuth::Psk => "psk",
        IpsecAuth::Certificate => "certificate",
    }
}

fn ikeauth_str(method: Option<IpsecAuthMethod>) -> String {
    match method {
        None => "none".to_string(),
        Some(IpsecAuthMethod::Ecdsa256) => "ecdsa256".to_string(),
        Some(IpsecAuthMethod::Ecdsa384) => "ecdsa384".to_string(),
        Some(IpsecAuthMethod::Ecdsa521) => "ecdsa521".to_string(),
        Some(IpsecAuthMethod::Rsa) => "rsa".to_string(),
        Some(IpsecAuthMethod::EapRadius) => "eap_radius".to_string(),
        Some(IpsecAuthMethod::EapMschapV2) => "eap_mschap_v2".to_string(),
    }
}

fn parse_auth(s: &str) -> Result<IpsecAuth, ApiError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "psk" => Ok(IpsecAuth::Psk),
        "certificate" | "cert" => Ok(IpsecAuth::Certificate),
        other => Err(ApiError::bad_request(format!(
            "invalid IPsec authentication: {other}"
        ))),
    }
}

fn parse_ikeauth(s: &str) -> Result<Option<IpsecAuthMethod>, ApiError> {
    let normalized = s.trim().to_ascii_lowercase().replace('-', "_");
    match normalized.as_str() {
        "" | "none" => Ok(None),
        "ecdsa256" | "ecdsa_256" => Ok(Some(IpsecAuthMethod::Ecdsa256)),
        "ecdsa384" | "ecdsa_384" | "384" => Ok(Some(IpsecAuthMethod::Ecdsa384)),
        "ecdsa521" | "ecdsa_521" | "521" => Ok(Some(IpsecAuthMethod::Ecdsa521)),
        "rsa" => Ok(Some(IpsecAuthMethod::Rsa)),
        "eap_radius" | "eapradius" | "radius" => Ok(Some(IpsecAuthMethod::EapRadius)),
        "eap_mschap_v2" | "eap_mschapv2" | "mschap_v2" | "mschapv2" => {
            Ok(Some(IpsecAuthMethod::EapMschapV2))
        }
        other => Err(ApiError::bad_request(format!(
            "invalid IPsec authentication override: {other}"
        ))),
    }
}

fn opt_field(form: &HashMap<String, String>, keys: &[&str]) -> Option<String> {
    for key in keys {
        let value = form_field(form, key);
        if !value.is_empty() {
            return Some(value.to_string());
        }
    }
    None
}

async fn ipsec_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(&state, &actor, "/vpn/ipsec", "IPsec", flash.as_ref());
    let cfg = state.config();
    let ip = cfg.ipsec.clone();
    let carp_devices = cfg.ha.carp_device_names();
    let sasyncd_interface_options = super::interface_options(
        &carp_devices,
        &[ip.sasyncd_interface.clone().unwrap_or_default()],
    );
    let tunnels = ip
        .tunnels
        .iter()
        .enumerate()
        .map(|(index, t)| IpsecTunnelRow {
            index,
            name: t.name.clone(),
            version: version_str(t.version).into(),
            mode: mode_str(t.mode).into(),
            auth: auth_str(t.auth).into(),
            local_gateway: t.local_gateway.to_string(),
            local_network: t.local_network.to_string(),
            remote_gateway: t.remote_gateway.to_string(),
            remote_network: t.remote_network.to_string(),
            local_cert_path: t.local_cert_path.clone().unwrap_or_default(),
            local_key_path: t.local_key_path.clone().unwrap_or_default(),
            ca_path: t.ca_path.clone().unwrap_or_default(),
            srcid: t.srcid.clone().unwrap_or_default(),
            dstid: t.dstid.clone().unwrap_or_default(),
            config_pool: t.config_pool.map(|p| p.to_string()).unwrap_or_default(),
            request_address: t.request_address,
            dns_servers: t
                .dns_servers
                .iter()
                .map(|d| d.to_string())
                .collect::<Vec<_>>()
                .join(", "),
            ikeauth: ikeauth_str(t.ikeauth),
            psk_set: t.psk.as_ref().map(|p| !p.is_empty()).unwrap_or(false),
        })
        .collect();
    let (radius_server, radius_port, radius_secret_set) = match &ip.radius {
        Some(r) => (
            r.server.to_string(),
            r.port.map(|p| p.to_string()).unwrap_or_default(),
            !r.secret.is_empty(),
        ),
        None => (String::new(), String::new(), false),
    };
    let tpl = IpsecTemplate {
        enabled: ip.enabled,
        tunnels,
        radius_server,
        radius_port,
        radius_secret_set,
        sasyncd_enabled: ip.sasyncd_enabled,
        sasyncd_peers: ip
            .sasyncd_peers
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join("\n"),
        sasyncd_interface_options,
        sasyncd_sharedkey_set: ip
            .sasyncd_sharedkey
            .as_ref()
            .map(|k| !k.is_empty())
            .unwrap_or(false),
        sasyncd_control: control_str(ip.sasyncd_control).into(),
        common,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn ipsec_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let enabled = form_checkbox(&form, "enabled");
        let existing = state.config().ipsec;
        let has_radius_fields = [
            "radius_server",
            "radius_port",
            "radius_secret",
            "radius_nas_id",
        ]
        .iter()
        .any(|key| form.contains_key(*key));
        let radius = if has_radius_fields {
            let server_raw = form_field(&form, "radius_server").trim();
            if server_raw.is_empty() {
                None
            } else {
                let server: IpAddr = server_raw
                    .parse()
                    .map_err(|_| ApiError::bad_request("invalid RADIUS server address"))?;
                let port = form_opt_u16(&form, "radius_port", "RADIUS port")?;
                let old_radius = existing.radius.as_ref();
                let nas_id = opt_field(&form, &["radius_nas_id"])
                    .or_else(|| old_radius.and_then(|r| r.nas_id.clone()));
                let same_destination = old_radius
                    .map(|old| old.server == server && old.port == port && old.nas_id == nas_id)
                    .unwrap_or(false);
                let secret_raw = form.get("radius_secret").map(String::as_str).unwrap_or("");
                let secret = if secret_raw.is_empty() {
                    match old_radius {
                        Some(old) if same_destination && !old.secret.is_empty() => {
                            old.secret.clone()
                        }
                        _ => {
                            return Err(ApiError::bad_request(
                                "RADIUS secret is required when configuring a new server, port or NAS identifier",
                            ))
                        }
                    }
                } else if secret_raw == REDACTED {
                    match old_radius {
                        Some(old) if same_destination && !old.secret.is_empty() => {
                            old.secret.clone()
                        }
                        Some(_) => {
                            return Err(ApiError::bad_request(
                                "cannot reuse [redacted] RADIUS secret after changing the server, port or NAS identifier; supply the secret",
                            ))
                        }
                        None => {
                            return Err(ApiError::bad_request(
                                "cannot use [redacted] as a new IPsec RADIUS secret",
                            ))
                        }
                    }
                } else {
                    secret_raw.to_string()
                };
                Some(IpsecRadiusConfig {
                    server,
                    port,
                    secret,
                    nas_id,
                })
            }
        } else {
            existing.radius.clone()
        };
        state.mutate_config(
            actor.actor_name(),
            "ipsec.settings.update",
            "ipsec",
            None,
            |cfg| {
                cfg.ipsec.enabled = enabled;
                cfg.ipsec.radius = radius.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/vpn/ipsec",
            "success",
            "IPsec settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ipsec_tunnel_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let name = form_required(&form, "name", "Tunnel name")?;
        let version = parse_version(form_field(&form, "version"))?;
        let mode = parse_mode(form_field(&form, "mode"))?;
        let local_gateway: IpAddr = form_required(&form, "local_gateway", "Local gateway")?
            .parse()
            .map_err(|_| ApiError::bad_request("invalid local gateway address"))?;
        let remote_gateway: IpAddr = form_required(&form, "remote_gateway", "Remote gateway")?
            .parse()
            .map_err(|_| ApiError::bad_request("invalid remote gateway address"))?;
        let local_network: ipnet::IpNet = form_required(&form, "local_network", "Local network")?
            .parse()
            .map_err(|_| {
                ApiError::bad_request("invalid local network (expected CIDR, e.g. 192.168.1.0/24)")
            })?;
        let remote_network: ipnet::IpNet =
            form_required(&form, "remote_network", "Remote network")?
                .parse()
                .map_err(|_| {
                    ApiError::bad_request(
                        "invalid remote network (expected CIDR, e.g. 10.0.0.0/24)",
                    )
                })?;
        let psk = form_field(&form, "psk");
        if psk == REDACTED {
            return Err(ApiError::bad_request(
                "cannot use [redacted] as a new IPsec PSK",
            ));
        }
        let auth = parse_auth(form_field(&form, "auth"))?;
        let local_cert_path = opt_field(&form, &["local_cert_path", "cert_path"]);
        let local_key_path = opt_field(&form, &["local_key_path", "key_path"]);
        let ca_path = opt_field(&form, &["ca_path"]);
        let srcid = opt_field(&form, &["srcid"]);
        let dstid = opt_field(&form, &["dstid"]);
        let config_pool =
            {
                let raw = form_field(&form, "config_pool");
                if raw.is_empty() {
                    None
                } else {
                    Some(raw.parse::<ipnet::IpNet>().map_err(|_| {
                        ApiError::bad_request("invalid config pool (expected CIDR)")
                    })?)
                }
            };
        let request_address = form_checkbox(&form, "request_address");
        let dns_servers: Vec<IpAddr> = parse_ip_list(
            &parse_lines(form_field(&form, "dns_servers")),
            "DNS server address",
        )?;
        let ikeauth = parse_ikeauth(form_field(&form, "ikeauth"))?;
        let tunnel = IpsecTunnel {
            name: name.clone(),
            version,
            mode,
            local_gateway,
            remote_gateway,
            local_network,
            remote_network,
            psk: if psk.is_empty() {
                None
            } else {
                Some(psk.to_string())
            },
            auth,
            local_cert_path,
            local_key_path,
            ca_path,
            srcid,
            dstid,
            config_pool,
            request_address,
            dns_servers,
            ikeauth,
        };
        state.mutate_config(
            actor.actor_name(),
            "ipsec.tunnel.create",
            &name,
            None,
            |cfg| {
                cfg.ipsec.tunnels.push(tunnel.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/vpn/ipsec",
            "success",
            &format!("IPsec tunnel `{name}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ipsec_tunnel_delete(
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
            "ipsec.tunnel.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.ipsec.tunnels.len() {
                    return Err(ApiError::not_found("IPsec tunnel not found"));
                }
                cfg.ipsec.tunnels.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/vpn/ipsec",
            "success",
            "IPsec tunnel deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ipsec_sasyncd_save(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let enabled = form_checkbox(&form, "sasyncd_enabled");
        let peers: Vec<IpAddr> = parse_ip_list(
            &parse_lines(form_field(&form, "peers")),
            "sasyncd peer address",
        )?;
        let interface_raw = form_field(&form, "interface");
        let interface = if interface_raw.is_empty() {
            None
        } else {
            Some(interface_raw.to_string())
        };
        let sharedkey = form_field(&form, "sharedkey").to_string();
        let control = parse_control(form_field(&form, "control"))?;
        state.mutate_config(
            actor.actor_name(),
            "ipsec.sasyncd.update",
            "sasyncd",
            None,
            |cfg| {
                cfg.ipsec.sasyncd_enabled = enabled;
                cfg.ipsec.sasyncd_peers = peers.clone();
                cfg.ipsec.sasyncd_interface = interface.clone();
                if !sharedkey.is_empty() {
                    cfg.ipsec.sasyncd_sharedkey = Some(sharedkey.clone());
                }
                cfg.ipsec.sasyncd_control = control;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/vpn/ipsec",
            "success",
            "sasyncd settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}
