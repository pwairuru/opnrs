//! Wireless access point UI: hostap radios and addressing.

use super::{
    common_for, form_checkbox, form_field, form_required, form_u16, parse_form, redirect_flash,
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
use opnrs_core::Id;
use opnrs_net::model::{Ipv4Config, Ipv4Mode, Ipv6Config, Ipv6Mode};
use opnrs_net::wireless::{WirelessBand, WirelessConfig, WirelessRadio, WirelessSecurity};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/interfaces/wireless", get(page))
        .route("/interfaces/wireless/settings", post(settings))
        .route("/interfaces/wireless/radios", post(radio_add))
        .route(
            "/interfaces/wireless/radios/{id}/delete",
            post(radio_delete),
        )
}

#[derive(Template)]
#[template(path = "network_wireless.html")]
struct WirelessTemplate {
    common: super::PageCommon,
    enabled: bool,
    devices: Vec<String>,
    radios: Vec<RadioRow>,
}

struct RadioRow {
    id: String,
    interface: String,
    parent: String,
    description: String,
    enabled: bool,
    ssid: String,
    hidden: bool,
    security: String,
    has_psk: bool,
    channel: u16,
    band: String,
    country: String,
    txpower: String,
    ipv4: String,
    ipv6: String,
}

fn security_str(value: WirelessSecurity) -> &'static str {
    value.as_str()
}

fn parse_security(raw: &str) -> Result<WirelessSecurity, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "open" => Ok(WirelessSecurity::Open),
        "wpa2_psk" | "wpa2" | "wpa2-psk" => Ok(WirelessSecurity::Wpa2Psk),
        "wpa1_wpa2" | "wpa12" | "wpa1-wpa2" => Ok(WirelessSecurity::Wpa1Wpa2),
        other => Err(ApiError::bad_request(format!(
            "invalid wireless security mode: {other}"
        ))),
    }
}

fn parse_band(raw: &str) -> Result<WirelessBand, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "auto" => Ok(WirelessBand::Auto),
        "b" => Ok(WirelessBand::B),
        "g" => Ok(WirelessBand::G),
        "a" => Ok(WirelessBand::A),
        "n" => Ok(WirelessBand::N),
        "ac" => Ok(WirelessBand::Ac),
        other => Err(ApiError::bad_request(format!(
            "invalid wireless band: {other}"
        ))),
    }
}

fn parse_ipv4_fields(form: &FormData) -> Result<Ipv4Config, ApiError> {
    let mode = form_field(form, "ipv4_mode");
    let addr = form_field(form, "ipv4_address");
    let bits = form_field(form, "ipv4_subnet_bits");
    match mode {
        "" | "none" => {
            if addr.is_empty() && bits.is_empty() {
                Ok(Ipv4Config::none())
            } else {
                Err(ApiError::bad_request(
                    "IPv4 address requires static mode; choose none or static",
                ))
            }
        }
        "dhcp" => Ok(Ipv4Config::dhcp()),
        "static" => {
            let address: Ipv4Addr = addr
                .parse()
                .map_err(|_| ApiError::bad_request("IPv4 address is invalid"))?;
            let subnet_bits: u8 = if bits.is_empty() {
                24
            } else {
                bits.parse()
                    .map_err(|_| ApiError::bad_request("IPv4 prefix length is invalid"))?
            };
            Ok(Ipv4Config::static_address(address, subnet_bits))
        }
        other => Err(ApiError::bad_request(format!("invalid IPv4 mode: {other}"))),
    }
}

fn parse_ipv6_fields(form: &FormData) -> Result<Ipv6Config, ApiError> {
    let mode = form_field(form, "ipv6_mode");
    let addr = form_field(form, "ipv6_address");
    let prefix = form_field(form, "ipv6_prefix_len");
    match mode {
        "" | "none" => Ok(Ipv6Config::none()),
        "autoconf" => Ok(Ipv6Config::autoconf()),
        "static" => {
            let address: Ipv6Addr = addr
                .parse()
                .map_err(|_| ApiError::bad_request("IPv6 address is invalid"))?;
            let prefix_len: u8 = if prefix.is_empty() {
                64
            } else {
                prefix
                    .parse()
                    .map_err(|_| ApiError::bad_request("IPv6 prefix length is invalid"))?
            };
            Ok(Ipv6Config::static_address(address, prefix_len))
        }
        other => Err(ApiError::bad_request(format!("invalid IPv6 mode: {other}"))),
    }
}

fn render_page(state: &AppState, actor: &AuthActor, flash: Option<&Flash>) -> Response {
    let cfg = state.config();
    let common = common_for(
        state,
        actor,
        "/interfaces/wireless",
        "Wireless Access Point",
        flash,
    );
    let radios = cfg
        .wireless
        .radios
        .iter()
        .map(|r| {
            let ipv4 = match r.ipv4.mode {
                Ipv4Mode::None => "none".to_string(),
                Ipv4Mode::Dhcp => "dhcp".to_string(),
                Ipv4Mode::Static => format!(
                    "{} / {}",
                    r.ipv4.address.map(|a| a.to_string()).unwrap_or_default(),
                    r.ipv4
                        .subnet_bits
                        .map(|b| b.to_string())
                        .unwrap_or_default()
                ),
            };
            let ipv6 = match r.ipv6.mode {
                Ipv6Mode::None => "none".to_string(),
                Ipv6Mode::Autoconf => "autoconf".to_string(),
                Ipv6Mode::Dhcp6 => "dhcp6".to_string(),
                Ipv6Mode::Static => format!(
                    "{}/{}",
                    r.ipv6.address.map(|a| a.to_string()).unwrap_or_default(),
                    r.ipv6.prefix_len.map(|b| b.to_string()).unwrap_or_default()
                ),
            };
            RadioRow {
                id: r.id.to_string(),
                interface: r.interface.clone(),
                parent: r.parent.clone(),
                description: r.description.clone(),
                enabled: r.enabled,
                ssid: r.ssid.clone(),
                hidden: r.hidden,
                security: security_str(r.security).into(),
                has_psk: r.has_secret(),
                channel: r.channel,
                band: r.band.as_str().into(),
                country: r.country.clone().unwrap_or_default(),
                txpower: r.txpower.map(|v| v.to_string()).unwrap_or_default(),
                ipv4,
                ipv6,
            }
        })
        .collect();
    let devices = super::configured_device_names(&cfg);
    render_template(
        StatusCode::OK,
        &WirelessTemplate {
            common,
            enabled: cfg.wireless.enabled,
            devices,
            radios,
        },
    )
}

async fn page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    render_page(&state, &actor, flash.as_ref())
}

async fn settings(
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
            "wireless.settings.update",
            "wireless",
            None,
            |cfg| {
                cfg.wireless.enabled = enabled;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/interfaces/wireless",
            "success",
            "Wireless settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn radio_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let interface = form_required(&form, "interface", "Wireless interface")?;
        let parent = form_required(&form, "parent", "Parent radio device")?;
        let ssid = form_required(&form, "ssid", "SSID")?;
        let security = parse_security(form_field(&form, "security"))?;
        let psk_raw = form.get("psk").cloned().unwrap_or_default();
        let psk = if psk_raw.is_empty() || psk_raw == REDACTED {
            None
        } else {
            Some(psk_raw)
        };
        let country = {
            let v = form_field(&form, "country").trim().to_ascii_uppercase();
            if v.is_empty() {
                None
            } else {
                Some(v)
            }
        };
        let txpower = match form_field(&form, "txpower") {
            "" => None,
            raw => Some(
                raw.parse::<u8>()
                    .map_err(|_| ApiError::bad_request("txpower must be 1..=20"))?,
            ),
        };
        let radio = WirelessRadio {
            id: Id::new(),
            interface,
            parent,
            description: form_field(&form, "description").to_string(),
            enabled: form_checkbox(&form, "enabled"),
            ssid,
            hidden: form_checkbox(&form, "hidden"),
            security,
            psk,
            channel: form_u16(&form, "channel", "Channel")?,
            band: parse_band(form_field(&form, "band"))?,
            country,
            txpower,
            ipv4: parse_ipv4_fields(&form)?,
            ipv6: parse_ipv6_fields(&form)?,
        };
        let iface = radio.interface.clone();
        state.mutate_config(
            actor.actor_name(),
            "wireless.radio.create",
            &iface,
            None,
            |cfg| {
                if cfg
                    .wireless
                    .radios
                    .iter()
                    .any(|r| r.interface == radio.interface)
                {
                    return Err(ApiError::conflict(format!(
                        "wireless interface `{}` already exists",
                        radio.interface
                    )));
                }
                cfg.wireless.radios.push(radio.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/interfaces/wireless",
            "success",
            &format!("Wireless access point `{iface}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn radio_delete(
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
            "wireless.radio.delete",
            &target,
            None,
            |cfg| {
                let pos = cfg
                    .wireless
                    .radios
                    .iter()
                    .position(|r| r.id.as_str() == target)
                    .ok_or_else(|| ApiError::not_found("wireless radio not found"))?;
                cfg.wireless.radios.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/interfaces/wireless",
            "success",
            "Wireless access point deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

pub(crate) fn wireless_config_for_api(state: &AppState) -> WirelessConfig {
    let mut cfg = state.config().wireless;
    for radio in &mut cfg.radios {
        if radio.psk.as_deref().is_some_and(|p| !p.is_empty()) {
            radio.psk = Some(REDACTED.to_string());
        }
    }
    cfg
}

pub(crate) fn preserve_wireless_psks(payload: &mut WirelessConfig, existing: &WirelessConfig) {
    for radio in &mut payload.radios {
        if radio.psk.as_deref() == Some(REDACTED) {
            radio.psk = existing
                .radios
                .iter()
                .find(|r| r.id == radio.id || r.interface == radio.interface)
                .and_then(|r| r.psk.clone());
        }
    }
}
