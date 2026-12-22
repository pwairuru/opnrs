//! UI pages for additional OpenBSD network daemons: DHCP/SLAAC clients, DHCP
//! relay, httpd, unwind, snmpd, lldpd, smtpd and FTP/TFTP proxies.

use super::{
    common_for, form_checkbox, form_field, form_list, form_opt_u16, form_opt_u32, form_required,
    parse_form, parse_lines, redirect_flash, render_template, ui_result, verify_form, Flash,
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
use opnrs_services::dhcpclient::{Dhcp6Downstream, Dhcp6PrefixDelegation, DhcpV4ClientInterface};
use opnrs_services::dhcrelay::{DhcpRelayV4, DhcpRelayV6};
use opnrs_services::httpd::{HttpdLocation, HttpdServer};
use opnrs_services::proxies::{FtpProxyConfig, TftpProxyConfig};
use opnrs_services::smtpd::SmtpdRelay;
use opnrs_services::snmpd::{
    SnmpAuthProtocol, SnmpEncCipher, SnmpOid, SnmpOidType, SnmpSecLevel, SnmpUser,
};
use opnrs_services::unwind::{UnwindForce, UnwindForwarder, UnwindResolverType};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/services/dhcpclient", get(dhcpclient_page))
        .route("/services/dhcpclient/settings", post(dhcpclient_settings))
        .route("/services/dhcpclient/v4", post(dhcpclient_v4_add))
        .route(
            "/services/dhcpclient/v4/{idx}/delete",
            post(dhcpclient_v4_delete),
        )
        .route("/services/dhcpclient/pd", post(dhcpclient_pd_add))
        .route(
            "/services/dhcpclient/pd/{idx}/delete",
            post(dhcpclient_pd_delete),
        )
        .route("/services/dhcrelay", get(dhcrelay_page))
        .route("/services/dhcrelay/settings", post(dhcrelay_settings))
        .route("/services/httpd", get(httpd_page))
        .route("/services/httpd/settings", post(httpd_settings))
        .route("/services/httpd/servers", post(httpd_server_add))
        .route(
            "/services/httpd/servers/{idx}/delete",
            post(httpd_server_delete),
        )
        .route(
            "/services/httpd/locations",
            post(httpd_location_add_generic),
        )
        .route(
            "/services/httpd/servers/{idx}/locations",
            post(httpd_location_add),
        )
        .route(
            "/services/httpd/servers/{idx}/locations/{lidx}/delete",
            post(httpd_location_delete),
        )
        .route("/services/unwind", get(unwind_page))
        .route("/services/unwind/settings", post(unwind_settings))
        .route("/services/unwind/forwarders", post(unwind_forwarder_add))
        .route(
            "/services/unwind/forwarders/{idx}/delete",
            post(unwind_forwarder_delete),
        )
        .route("/services/unwind/forces", post(unwind_force_add))
        .route(
            "/services/unwind/forces/{idx}/delete",
            post(unwind_force_delete),
        )
        .route("/services/snmpd", get(snmpd_page))
        .route("/services/snmpd/settings", post(snmpd_settings))
        .route("/services/snmpd/users", post(snmpd_user_add))
        .route(
            "/services/snmpd/users/{idx}/delete",
            post(snmpd_user_delete),
        )
        .route("/services/snmpd/oids", post(snmpd_oid_add))
        .route("/services/snmpd/oids/{idx}/delete", post(snmpd_oid_delete))
        .route("/services/lldpd", get(lldpd_page))
        .route("/services/lldpd/settings", post(lldpd_settings))
        .route("/services/smtpd", get(smtpd_page))
        .route("/services/smtpd/settings", post(smtpd_settings))
        .route("/services/proxies", get(proxies_page))
        .route("/services/proxies/settings", post(proxies_settings))
}

fn optional(form: &HashMap<String, String>, key: &str) -> Option<String> {
    let v = form_field(form, key);
    if v.is_empty() {
        None
    } else {
        Some(v.to_string())
    }
}

fn parse_ip(value: &str, label: &str) -> Result<IpAddr, ApiError> {
    value
        .parse::<IpAddr>()
        .map_err(|_| ApiError::bad_request(format!("invalid {label}: {value}")))
}

fn parse_optional_ip(
    form: &HashMap<String, String>,
    key: &str,
    label: &str,
) -> Result<Option<IpAddr>, ApiError> {
    match optional(form, key) {
        Some(v) => Ok(Some(parse_ip(&v, label)?)),
        None => Ok(None),
    }
}

fn parse_opt_u32_field(
    form: &HashMap<String, String>,
    key: &str,
    label: &str,
) -> Result<Option<u32>, ApiError> {
    form_opt_u32(form, key, label)
}

// ------------------------------------------------------------------ dhcpclient

#[derive(Template)]
#[template(path = "services_dhcpclient.html")]
struct DhcpClientTemplate {
    common: super::PageCommon,
    devices: Vec<String>,
    enabled: bool,
    rapid_commit: bool,
    slaacd: bool,
    resolvd: bool,
    v4_interfaces: Vec<DhcpV4Row>,
    delegations: Vec<DhcpPdRow>,
}

struct DhcpV4Row {
    index: usize,
    name: String,
    options: String,
    hostname: String,
    client_id: String,
    vendor_class_id: String,
}

struct DhcpPdRow {
    index: usize,
    upstream: String,
    downstreams: String,
}

async fn dhcpclient_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/services/dhcpclient",
        "DHCP/SLAAC Clients",
        flash.as_ref(),
    );
    let cfg = state.config();
    let c = cfg.dhcpclient.clone();
    let devices = super::configured_device_names(&cfg);
    let v4_interfaces = c
        .v4_interfaces
        .iter()
        .enumerate()
        .map(|(index, i)| {
            let mut opts = Vec::new();
            if i.ignore_dns {
                opts.push("ignore dns");
            }
            if i.ignore_routes {
                opts.push("ignore routes");
            }
            if i.prefer_ipv6 {
                opts.push("prefer ipv6");
            }
            if i.no_hostname {
                opts.push("no hostname");
            }
            DhcpV4Row {
                index,
                name: i.name.clone(),
                options: opts.join(", "),
                hostname: i.send_hostname.clone().unwrap_or_default(),
                client_id: i.client_id.clone().unwrap_or_default(),
                vendor_class_id: i.vendor_class_id.clone().unwrap_or_default(),
            }
        })
        .collect();
    let delegations = c
        .prefix_delegation
        .iter()
        .enumerate()
        .map(|(index, pd)| DhcpPdRow {
            index,
            upstream: pd.upstream_interface.clone(),
            downstreams: pd
                .downstream_interfaces
                .iter()
                .map(|d| format!("{}/{}", d.interface, d.prefix_len))
                .collect::<Vec<_>>()
                .join(", "),
        })
        .collect();
    let tpl = DhcpClientTemplate {
        common,
        devices,
        enabled: c.enabled,
        rapid_commit: c.rapid_commit,
        slaacd: c.slaacd,
        resolvd: c.resolvd,
        v4_interfaces,
        delegations,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn dhcpclient_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let rapid_commit = form_checkbox(&form, "rapid_commit");
        let slaacd = form_checkbox(&form, "slaacd");
        let resolvd = form_checkbox(&form, "resolvd");
        state.mutate_config(
            actor.actor_name(),
            "dhcpclient.settings.update",
            "dhcpclient",
            None,
            |cfg| {
                cfg.dhcpclient.enabled = enabled;
                cfg.dhcpclient.rapid_commit = rapid_commit;
                cfg.dhcpclient.slaacd = slaacd;
                cfg.dhcpclient.resolvd = resolvd;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/dhcpclient",
            "success",
            "DHCP/SLAAC client settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn dhcpclient_v4_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let iface = DhcpV4ClientInterface {
            name: form_required(&form, "name", "Interface")?,
            ignore_dns: form_checkbox(&form, "ignore_dns"),
            ignore_routes: form_checkbox(&form, "ignore_routes"),
            prefer_ipv6: form_checkbox(&form, "prefer_ipv6"),
            send_hostname: optional(&form, "send_hostname"),
            no_hostname: form_checkbox(&form, "no_hostname"),
            client_id: optional(&form, "client_id"),
            vendor_class_id: optional(&form, "vendor_class_id"),
        };
        let name = iface.name.clone();
        state.mutate_config(
            actor.actor_name(),
            "dhcpclient.v4.create",
            &name,
            None,
            |cfg| {
                cfg.dhcpclient.v4_interfaces.push(iface);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/dhcpclient",
            "success",
            &format!("DHCPv4 client interface `{name}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn dhcpclient_v4_delete(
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
            "dhcpclient.v4.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.dhcpclient.v4_interfaces.len() {
                    return Err(ApiError::not_found("DHCPv4 client interface not found"));
                }
                cfg.dhcpclient.v4_interfaces.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/dhcpclient",
            "success",
            "DHCPv4 client interface deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn dhcpclient_pd_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let upstream_interface = form_required(&form, "upstream_interface", "Upstream interface")?;
        let mut downstream_interfaces = Vec::new();
        for line in form_list(&body, "downstream_interfaces") {
            let (iface, prefix_len) = match line.split_once('/') {
                Some((iface, raw)) => {
                    let len: u8 = raw.parse().map_err(|_| {
                        ApiError::bad_request(format!("invalid prefix length: {raw}"))
                    })?;
                    (iface.trim().to_string(), len)
                }
                None => (line.clone(), 64),
            };
            downstream_interfaces.push(Dhcp6Downstream {
                interface: iface,
                prefix_len,
            });
        }
        let pd = Dhcp6PrefixDelegation {
            upstream_interface: upstream_interface.clone(),
            downstream_interfaces,
        };
        state.mutate_config(
            actor.actor_name(),
            "dhcpclient.pd.create",
            &upstream_interface,
            None,
            |cfg| {
                cfg.dhcpclient.prefix_delegation.push(pd);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/dhcpclient",
            "success",
            "DHCPv6 prefix delegation rule added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn dhcpclient_pd_delete(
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
            "dhcpclient.pd.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.dhcpclient.prefix_delegation.len() {
                    return Err(ApiError::not_found("prefix delegation rule not found"));
                }
                cfg.dhcpclient.prefix_delegation.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/dhcpclient",
            "success",
            "DHCPv6 prefix delegation rule deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ dhcrelay

#[derive(Template)]
#[template(path = "services_dhcrelay.html")]
struct DhcpRelayTemplate {
    common: super::PageCommon,
    enabled: bool,
    v4_enabled: bool,
    v4_interface: String,
    v4_interface_options: Vec<super::InterfaceOption>,
    v4_servers: String,
    add_agent_info: bool,
    replace_agent_info: bool,
    circuit_id: String,
    v4_remote_id: String,
    v6_enabled: bool,
    v6_interface: String,
    v6_interface_options: Vec<super::InterfaceOption>,
    v6_destinations: String,
    lightweight: bool,
    interface_id: String,
    v6_remote_id: String,
}

async fn dhcrelay_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/services/dhcrelay",
        "DHCP Relay",
        flash.as_ref(),
    );
    let cfg = state.config();
    let c = cfg.dhcrelay.clone();
    let devices = super::configured_device_names(&cfg);
    let v4_interface_options = super::interface_options(
        &devices,
        &[c.ipv4
            .as_ref()
            .map(|v| v.listen_interface.clone())
            .unwrap_or_default()],
    );
    let v6_interface_options = super::interface_options(
        &devices,
        &[c.ipv6
            .as_ref()
            .map(|v| v.listen_interface.clone())
            .unwrap_or_default()],
    );
    let tpl = DhcpRelayTemplate {
        common,
        enabled: c.enabled,
        v4_enabled: c.ipv4.is_some(),
        v4_interface: c
            .ipv4
            .as_ref()
            .map(|v| v.listen_interface.clone())
            .unwrap_or_default(),
        v4_interface_options,
        v4_servers: c
            .ipv4
            .as_ref()
            .map(|v| {
                v.servers
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default(),
        add_agent_info: c.ipv4.as_ref().map(|v| v.add_agent_info).unwrap_or(false),
        replace_agent_info: c
            .ipv4
            .as_ref()
            .map(|v| v.replace_agent_info)
            .unwrap_or(false),
        circuit_id: c
            .ipv4
            .as_ref()
            .and_then(|v| v.circuit_id.clone())
            .unwrap_or_default(),
        v4_remote_id: c
            .ipv4
            .as_ref()
            .and_then(|v| v.remote_id.clone())
            .unwrap_or_default(),
        v6_enabled: c.ipv6.is_some(),
        v6_interface: c
            .ipv6
            .as_ref()
            .map(|v| v.listen_interface.clone())
            .unwrap_or_default(),
        v6_interface_options,
        v6_destinations: c
            .ipv6
            .as_ref()
            .map(|v| v.destinations.join("\n"))
            .unwrap_or_default(),
        lightweight: c.ipv6.as_ref().map(|v| v.lightweight).unwrap_or(false),
        interface_id: c
            .ipv6
            .as_ref()
            .and_then(|v| v.interface_id.clone())
            .unwrap_or_default(),
        v6_remote_id: c
            .ipv6
            .as_ref()
            .and_then(|v| v.remote_id.clone())
            .unwrap_or_default(),
    };
    render_template(StatusCode::OK, &tpl)
}

async fn dhcrelay_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let ipv4 = if form_checkbox(&form, "ipv4_enabled") {
            let servers = parse_lines(form_field(&form, "v4_servers"))
                .into_iter()
                .map(|s| parse_ip(&s, "DHCPv4 server"))
                .collect::<Result<Vec<_>, _>>()?;
            Some(DhcpRelayV4 {
                listen_interface: form_required(&form, "v4_interface", "DHCPv4 relay interface")?,
                servers,
                add_agent_info: form_checkbox(&form, "add_agent_info"),
                replace_agent_info: form_checkbox(&form, "replace_agent_info"),
                circuit_id: optional(&form, "circuit_id"),
                remote_id: optional(&form, "v4_remote_id"),
            })
        } else {
            None
        };
        let ipv6 = if form_checkbox(&form, "ipv6_enabled") {
            Some(DhcpRelayV6 {
                listen_interface: form_required(&form, "v6_interface", "DHCPv6 relay interface")?,
                destinations: parse_lines(form_field(&form, "v6_destinations")),
                lightweight: form_checkbox(&form, "lightweight"),
                interface_id: optional(&form, "interface_id"),
                remote_id: optional(&form, "v6_remote_id"),
            })
        } else {
            None
        };
        state.mutate_config(
            actor.actor_name(),
            "dhcrelay.settings.update",
            "dhcrelay",
            None,
            |cfg| {
                cfg.dhcrelay.enabled = enabled;
                cfg.dhcrelay.ipv4 = ipv4;
                cfg.dhcrelay.ipv6 = ipv6;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/dhcrelay",
            "success",
            "DHCP relay settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ httpd

#[derive(Template)]
#[template(path = "services_httpd.html")]
struct HttpdTemplate {
    common: super::PageCommon,
    enabled: bool,
    prefork: String,
    servers: Vec<HttpdServerRow>,
}

struct HttpdServerRow {
    index: usize,
    name: String,
    listen: String,
    root: String,
    index_generated: bool,
    locations: Vec<HttpdLocationRow>,
}

struct HttpdLocationRow {
    index: usize,
    path: String,
    action: String,
}

async fn httpd_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/services/httpd",
        "HTTP Server",
        flash.as_ref(),
    );
    let c = state.config().httpd.clone();
    let servers = c
        .servers
        .iter()
        .enumerate()
        .map(|(index, s)| HttpdServerRow {
            index,
            name: s.name.clone(),
            listen: format!("{}:{}", s.listen_address, s.listen_port),
            root: s.root.clone(),
            index_generated: !s.index_content.is_empty(),
            locations: s
                .locations
                .iter()
                .enumerate()
                .map(|(li, l)| HttpdLocationRow {
                    index: li,
                    path: l.path.clone(),
                    action: l
                        .redirect
                        .clone()
                        .or_else(|| l.root.as_ref().map(|r| format!("root {r}")))
                        .unwrap_or_default(),
                })
                .collect(),
        })
        .collect();
    let tpl = HttpdTemplate {
        common,
        enabled: c.enabled,
        prefork: c.prefork.map(|p| p.to_string()).unwrap_or_default(),
        servers,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn httpd_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let prefork = match optional(&form, "prefork") {
            Some(raw) => Some(
                raw.parse::<u8>()
                    .map_err(|_| ApiError::bad_request("Prefork must be between 1 and 32"))?,
            ),
            None => None,
        };
        state.mutate_config(
            actor.actor_name(),
            "httpd.settings.update",
            "httpd",
            None,
            |cfg| {
                cfg.httpd.enabled = enabled;
                cfg.httpd.prefork = prefork;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/httpd",
            "success",
            "HTTP server settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn httpd_server_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Server name")?;
        let server = HttpdServer {
            name: name.clone(),
            listen_address: form_required(&form, "listen_address", "Listen address")?,
            listen_port: form_opt_u16(&form, "listen_port", "Listen port")?
                .filter(|p| *p != 0)
                .ok_or_else(|| ApiError::bad_request("Listen port is required"))?,
            root: {
                let root = form_field(&form, "root");
                if root.is_empty() {
                    "/htdocs".into()
                } else {
                    root.to_string()
                }
            },
            index_content: form_field(&form, "index_content").to_string(),
            locations: Vec::new(),
        };
        state.mutate_config(
            actor.actor_name(),
            "httpd.server.create",
            &name,
            None,
            |cfg| {
                cfg.httpd.servers.push(server);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/httpd",
            "success",
            &format!("HTTP server `{name}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn httpd_server_delete(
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
            "httpd.server.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.httpd.servers.len() {
                    return Err(ApiError::not_found("HTTP server not found"));
                }
                cfg.httpd.servers.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/httpd",
            "success",
            "HTTP server deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn httpd_location_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(idx): Path<usize>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let loc = HttpdLocation {
            path: form_required(&form, "path", "Location path")?,
            root: optional(&form, "root"),
            redirect: optional(&form, "redirect"),
        };
        let target = loc.path.clone();
        state.mutate_config(
            actor.actor_name(),
            "httpd.location.create",
            &target,
            None,
            |cfg| {
                let server = cfg
                    .httpd
                    .servers
                    .get_mut(idx)
                    .ok_or_else(|| ApiError::not_found("HTTP server not found"))?;
                server.locations.push(loc);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/httpd",
            "success",
            "HTTP location added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn httpd_location_add_generic(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let idx: usize = form_field(&form, "server_index")
            .parse()
            .map_err(|_| ApiError::bad_request("Server index must be a non-negative integer"))?;
        let loc = HttpdLocation {
            path: form_required(&form, "path", "Location path")?,
            root: optional(&form, "root"),
            redirect: optional(&form, "redirect"),
        };
        let target = loc.path.clone();
        state.mutate_config(
            actor.actor_name(),
            "httpd.location.create",
            &target,
            None,
            |cfg| {
                let server = cfg
                    .httpd
                    .servers
                    .get_mut(idx)
                    .ok_or_else(|| ApiError::not_found("HTTP server not found"))?;
                server.locations.push(loc);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/httpd",
            "success",
            "HTTP location added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn httpd_location_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path((idx, lidx)): Path<(usize, usize)>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(
            actor.actor_name(),
            "httpd.location.delete",
            &format!("{idx}/{lidx}"),
            None,
            |cfg| {
                let server = cfg
                    .httpd
                    .servers
                    .get_mut(idx)
                    .ok_or_else(|| ApiError::not_found("HTTP server not found"))?;
                if lidx >= server.locations.len() {
                    return Err(ApiError::not_found("HTTP location not found"));
                }
                server.locations.remove(lidx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/httpd",
            "success",
            "HTTP location deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ unwind

#[derive(Template)]
#[template(path = "services_unwind.html")]
struct UnwindTemplate {
    common: super::PageCommon,
    enabled: bool,
    log_blocked: bool,
    blocklist: String,
    forwarders: Vec<UnwindForwarderRow>,
    forces: Vec<UnwindForceRow>,
}

struct UnwindForceRow {
    index: usize,
    resolver: String,
    mode: String,
    domains: String,
}

struct UnwindForwarderRow {
    index: usize,
    address: String,
    port: String,
    mode: String,
}

async fn unwind_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/services/unwind",
        "Unwind Resolver",
        flash.as_ref(),
    );
    let c = state.config().unwind.clone();
    let forwarders = c
        .forwarders
        .iter()
        .enumerate()
        .map(|(index, f)| UnwindForwarderRow {
            index,
            address: f.address.to_string(),
            port: f.port.map(|p| p.to_string()).unwrap_or_default(),
            mode: if f.tls {
                format!("DoT ({})", f.auth_name.clone().unwrap_or_default())
            } else {
                "plain UDP/TCP".into()
            },
        })
        .collect();
    let forces = c
        .force
        .iter()
        .enumerate()
        .map(|(index, f)| UnwindForceRow {
            index,
            resolver: f.resolver.as_str().to_string(),
            mode: if f.accept_bogus {
                "accept bogus".into()
            } else {
                "validated".into()
            },
            domains: f.domains.join(" "),
        })
        .collect();
    let tpl = UnwindTemplate {
        common,
        enabled: c.enabled,
        log_blocked: c.log_blocked,
        blocklist: c.blocklist.join("\n"),
        forwarders,
        forces,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn unwind_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let log_blocked = form_checkbox(&form, "log_blocked");
        let blocklist = parse_lines(form_field(&form, "blocklist"));
        state.mutate_config(
            actor.actor_name(),
            "unwind.settings.update",
            "unwind",
            None,
            |cfg| {
                cfg.unwind.enabled = enabled;
                cfg.unwind.log_blocked = log_blocked;
                cfg.unwind.blocklist = blocklist.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/unwind",
            "success",
            "Unwind settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn unwind_forwarder_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let address = parse_ip(form_field(&form, "address"), "forwarder address")?;
        let port = form_opt_u16(&form, "port", "Forwarder port")?;
        let tls = form_checkbox(&form, "tls");
        let auth_name = optional(&form, "auth_name");
        let target = address.to_string();
        state.mutate_config(
            actor.actor_name(),
            "unwind.forwarder.create",
            &target,
            None,
            |cfg| {
                cfg.unwind.forwarders.push(UnwindForwarder {
                    address,
                    port,
                    tls,
                    auth_name,
                });
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/unwind",
            "success",
            "Unwind forwarder added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn unwind_forwarder_delete(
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
            "unwind.forwarder.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.unwind.forwarders.len() {
                    return Err(ApiError::not_found("Unwind forwarder not found"));
                }
                cfg.unwind.forwarders.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/unwind",
            "success",
            "Unwind forwarder deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn unwind_force_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let resolver = UnwindResolverType::parse(form_field(&form, "resolver"))
            .ok_or_else(|| ApiError::bad_request("invalid resolver type"))?;
        let domains = parse_lines(form_field(&form, "domains"));
        let force = UnwindForce {
            resolver,
            domains,
            accept_bogus: form_checkbox(&form, "accept_bogus"),
        };
        state.mutate_config(
            actor.actor_name(),
            "unwind.force.create",
            "force",
            None,
            |cfg| {
                cfg.unwind.force.push(force);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/unwind",
            "success",
            "Unwind force rule added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn unwind_force_delete(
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
            "unwind.force.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.unwind.force.len() {
                    return Err(ApiError::not_found("Unwind force rule not found"));
                }
                cfg.unwind.force.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/unwind",
            "success",
            "Unwind force rule deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ snmpd

#[derive(Template)]
#[template(path = "services_snmpd.html")]
struct SnmpdTemplate {
    common: super::PageCommon,
    enabled: bool,
    listen_address: String,
    listen_port: String,
    community_set: bool,
    seclevel: String,
    system_contact: String,
    system_location: String,
    system_name: String,
    users: Vec<SnmpUserRow>,
    oids: Vec<SnmpOidRow>,
}

struct SnmpUserRow {
    index: usize,
    name: String,
    auth: String,
    enc: String,
}

struct SnmpOidRow {
    index: usize,
    oid: String,
    name: String,
    access: String,
    value_type: String,
    value: String,
}

async fn snmpd_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/services/snmpd",
        "SNMP Agent",
        flash.as_ref(),
    );
    let c = state.config().snmpd.clone();
    let users = c
        .users
        .iter()
        .enumerate()
        .map(|(index, u)| SnmpUserRow {
            index,
            name: u.name.clone(),
            auth: match &u.auth_key {
                Some(_) => format!("auth {} (key set)", u.auth_protocol.as_str()),
                None => "noAuthNoPriv".into(),
            },
            enc: match (&u.enc_key, &u.auth_key) {
                (Some(_), Some(_)) => format!("enc {} (key set)", u.enc_cipher.as_str()),
                _ => "no encryption".into(),
            },
        })
        .collect();
    let oids = c
        .oids
        .iter()
        .enumerate()
        .map(|(index, o)| SnmpOidRow {
            index,
            oid: o.oid.clone(),
            name: o.name.clone(),
            access: if o.read_write {
                "read-write"
            } else {
                "read-only"
            }
            .into(),
            value_type: match o.value_type {
                SnmpOidType::String => "string",
                SnmpOidType::Integer => "integer",
            }
            .into(),
            value: o.value.clone(),
        })
        .collect();
    let tpl = SnmpdTemplate {
        common,
        enabled: c.enabled,
        listen_address: c.listen_address.to_string(),
        listen_port: c.listen_port.to_string(),
        community_set: c.read_only_community.is_some(),
        seclevel: c.seclevel.as_str().into(),
        system_contact: c.system_contact.clone().unwrap_or_default(),
        system_location: c.system_location.clone().unwrap_or_default(),
        system_name: c.system_name.clone().unwrap_or_default(),
        users,
        oids,
    };
    render_template(StatusCode::OK, &tpl)
}

fn parse_seclevel(value: &str) -> Result<SnmpSecLevel, ApiError> {
    match value {
        "none" => Ok(SnmpSecLevel::None),
        "auth" => Ok(SnmpSecLevel::Auth),
        "enc" => Ok(SnmpSecLevel::Enc),
        other => Err(ApiError::bad_request(format!(
            "invalid SNMP seclevel: {other}"
        ))),
    }
}

fn parse_auth_protocol(value: &str) -> Result<SnmpAuthProtocol, ApiError> {
    match value {
        "hmac-md5" | "md5" => Ok(SnmpAuthProtocol::Md5),
        "hmac-sha1" | "sha1" | "sha" => Ok(SnmpAuthProtocol::Sha1),
        "hmac-sha224" | "sha224" => Ok(SnmpAuthProtocol::Sha224),
        "hmac-sha256" | "sha256" => Ok(SnmpAuthProtocol::Sha256),
        "hmac-sha384" | "sha384" => Ok(SnmpAuthProtocol::Sha384),
        "hmac-sha512" | "sha512" => Ok(SnmpAuthProtocol::Sha512),
        other => Err(ApiError::bad_request(format!(
            "invalid SNMP auth protocol: {other}"
        ))),
    }
}

fn parse_enc_cipher(value: &str) -> Result<SnmpEncCipher, ApiError> {
    match value {
        "aes" | "" => Ok(SnmpEncCipher::Aes),
        "des" => Ok(SnmpEncCipher::Des),
        other => Err(ApiError::bad_request(format!(
            "invalid SNMP encryption cipher: {other}"
        ))),
    }
}

async fn snmpd_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let listen_address = parse_ip(form_field(&form, "listen_address"), "listen address")?;
        let listen_port = form_opt_u16(&form, "listen_port", "Listen port")?
            .filter(|p| *p != 0)
            .ok_or_else(|| ApiError::bad_request("Listen port is required"))?;
        let seclevel = parse_seclevel(form_field(&form, "seclevel"))?;
        let system_contact = optional(&form, "system_contact");
        let system_location = optional(&form, "system_location");
        let system_name = optional(&form, "system_name");
        let clear_community = form_checkbox(&form, "clear_community");
        let community_input = form_field(&form, "community");
        let community_for_save = if clear_community {
            Some(None)
        } else if community_input.is_empty() || community_input == REDACTED {
            None
        } else {
            Some(Some(community_input.to_string()))
        };
        state.mutate_config(
            actor.actor_name(),
            "snmpd.settings.update",
            "snmpd",
            None,
            |cfg| {
                cfg.snmpd.enabled = enabled;
                cfg.snmpd.listen_address = listen_address;
                cfg.snmpd.listen_port = listen_port;
                cfg.snmpd.seclevel = seclevel;
                cfg.snmpd.system_contact = system_contact.clone();
                cfg.snmpd.system_location = system_location.clone();
                cfg.snmpd.system_name = system_name.clone();
                if let Some(new_community) = &community_for_save {
                    cfg.snmpd.read_only_community = new_community.clone();
                }
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/snmpd",
            "success",
            "SNMP agent settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn snmpd_user_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "User name")?;
        let auth_key = optional(&form, "auth_key");
        let enc_key = optional(&form, "enc_key");
        if auth_key.as_deref() == Some(REDACTED) || enc_key.as_deref() == Some(REDACTED) {
            return Err(ApiError::bad_request(
                "cannot use [redacted] as a new SNMPv3 authentication or encryption key",
            ));
        }
        let user = SnmpUser {
            name: name.clone(),
            auth_key,
            auth_protocol: parse_auth_protocol(form_field(&form, "auth_protocol"))?,
            enc_key,
            enc_cipher: parse_enc_cipher(form_field(&form, "enc_cipher"))?,
        };
        state.mutate_config(
            actor.actor_name(),
            "snmpd.user.create",
            &name,
            None,
            |cfg| {
                cfg.snmpd.users.push(user);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/snmpd",
            "success",
            &format!("SNMPv3 user `{name}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn snmpd_user_delete(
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
            "snmpd.user.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.snmpd.users.len() {
                    return Err(ApiError::not_found("SNMPv3 user not found"));
                }
                cfg.snmpd.users.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/snmpd",
            "success",
            "SNMPv3 user deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn snmpd_oid_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let oid = form_required(&form, "oid", "OID")?;
        let value_type = match form_field(&form, "value_type") {
            "integer" => SnmpOidType::Integer,
            "string" | "" => SnmpOidType::String,
            other => return Err(ApiError::bad_request(format!("invalid OID type: {other}"))),
        };
        let entry = SnmpOid {
            oid: oid.clone(),
            name: form_required(&form, "name", "OID name")?,
            read_write: form_checkbox(&form, "read_write"),
            value_type,
            value: form_required(&form, "value", "OID value")?,
        };
        state.mutate_config(actor.actor_name(), "snmpd.oid.create", &oid, None, |cfg| {
            cfg.snmpd.oids.push(entry);
            Ok(())
        })?;
        Ok(redirect_flash(
            "/services/snmpd",
            "success",
            "Custom OID added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn snmpd_oid_delete(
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
            "snmpd.oid.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.snmpd.oids.len() {
                    return Err(ApiError::not_found("custom OID not found"));
                }
                cfg.snmpd.oids.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/snmpd",
            "success",
            "Custom OID deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ lldpd

#[derive(Template)]
#[template(path = "services_lldpd.html")]
struct LldpdTemplate {
    common: super::PageCommon,
    enabled: bool,
}

async fn lldpd_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(&state, &actor, "/services/lldpd", "LLDP", flash.as_ref());
    let tpl = LldpdTemplate {
        common,
        enabled: state.config().lldpd.enabled,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn lldpd_settings(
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
            "lldpd.settings.update",
            "lldpd",
            None,
            |cfg| {
                cfg.lldpd.enabled = enabled;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/lldpd",
            "success",
            "LLDP settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ smtpd

#[derive(Template)]
#[template(path = "services_smtpd.html")]
struct SmtpdTemplate {
    common: super::PageCommon,
    enabled: bool,
    listen_address: String,
    listen_port: String,
    hostname: String,
    local_delivery: bool,
    relay_enabled: bool,
    relay_host: String,
    relay_port: String,
    relay_tls: bool,
}

async fn smtpd_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/services/smtpd",
        "SMTP Server",
        flash.as_ref(),
    );
    let c = state.config().smtpd.clone();
    let tpl = SmtpdTemplate {
        common,
        enabled: c.enabled,
        listen_address: c.listen_address.to_string(),
        listen_port: c.listen_port.to_string(),
        hostname: c.hostname.clone().unwrap_or_default(),
        local_delivery: c.local_delivery,
        relay_enabled: c.relay.is_some(),
        relay_host: c.relay.as_ref().map(|r| r.host.clone()).unwrap_or_default(),
        relay_port: c
            .relay
            .as_ref()
            .map(|r| r.port.to_string())
            .unwrap_or_else(|| "25".into()),
        relay_tls: c.relay.as_ref().map(|r| r.tls).unwrap_or(false),
    };
    render_template(StatusCode::OK, &tpl)
}

async fn smtpd_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let listen_address = parse_ip(form_field(&form, "listen_address"), "listen address")?;
        let listen_port = form_opt_u16(&form, "listen_port", "Listen port")?
            .filter(|p| *p != 0)
            .ok_or_else(|| ApiError::bad_request("Listen port is required"))?;
        let hostname = optional(&form, "hostname");
        let local_delivery = form_checkbox(&form, "local_delivery");
        let relay = if form_checkbox(&form, "relay_enabled") {
            Some(SmtpdRelay {
                host: form_required(&form, "relay_host", "Relay host")?,
                port: form_opt_u16(&form, "relay_port", "Relay port")?.unwrap_or(25),
                tls: form_checkbox(&form, "relay_tls"),
            })
        } else {
            None
        };
        state.mutate_config(
            actor.actor_name(),
            "smtpd.settings.update",
            "smtpd",
            None,
            |cfg| {
                cfg.smtpd.enabled = enabled;
                cfg.smtpd.listen_address = listen_address;
                cfg.smtpd.listen_port = listen_port;
                cfg.smtpd.hostname = hostname.clone();
                cfg.smtpd.local_delivery = local_delivery;
                cfg.smtpd.relay = relay.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/smtpd",
            "success",
            "SMTP server settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ proxies

#[derive(Template)]
#[template(path = "services_proxies.html")]
struct ProxiesTemplate {
    common: super::PageCommon,
    enabled: bool,
    ftp_enabled: bool,
    ftp_interface: String,
    ftp_interface_options: Vec<super::InterfaceOption>,
    ftp_listen_address: String,
    ftp_listen_port: String,
    ftp_source_address: String,
    ftp_ipv6: bool,
    ftp_anonymous_only: bool,
    ftp_max_sessions: String,
    ftp_timeout: String,
    ftp_tag: String,
    tftp_enabled: bool,
    tftp_interface: String,
    tftp_interface_options: Vec<super::InterfaceOption>,
    tftp_listen_address: String,
    tftp_listen_port: String,
    tftp_ipv6: bool,
    tftp_transwait: String,
    tftp_verbose: bool,
}

async fn proxies_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/services/proxies",
        "FTP/TFTP Proxies",
        flash.as_ref(),
    );
    let cfg = state.config();
    let c = cfg.proxies.clone();
    let devices = super::configured_device_names(&cfg);
    let ftp = c.ftp.clone().unwrap_or_default();
    let tftp = c.tftp.clone().unwrap_or_default();
    let ftp_interface_options =
        super::interface_options(&devices, std::slice::from_ref(&ftp.interface));
    let tftp_interface_options =
        super::interface_options(&devices, std::slice::from_ref(&tftp.interface));
    let tpl = ProxiesTemplate {
        common,
        enabled: c.enabled,
        ftp_enabled: c.ftp.is_some(),
        ftp_interface: ftp.interface,
        ftp_interface_options,
        ftp_listen_address: ftp.listen_address.to_string(),
        ftp_listen_port: ftp.listen_port.to_string(),
        ftp_source_address: ftp
            .source_address
            .map(|a| a.to_string())
            .unwrap_or_default(),
        ftp_ipv6: c.ftp.as_ref().map(|f| f.ipv6).unwrap_or(false),
        ftp_anonymous_only: c.ftp.as_ref().map(|f| f.anonymous_only).unwrap_or(false),
        ftp_max_sessions: c
            .ftp
            .as_ref()
            .and_then(|f| f.max_sessions)
            .map(|v| v.to_string())
            .unwrap_or_default(),
        ftp_timeout: c
            .ftp
            .as_ref()
            .and_then(|f| f.timeout)
            .map(|v| v.to_string())
            .unwrap_or_default(),
        ftp_tag: c
            .ftp
            .as_ref()
            .and_then(|f| f.tag.clone())
            .unwrap_or_default(),
        tftp_enabled: c.tftp.is_some(),
        tftp_interface: tftp.interface,
        tftp_interface_options,
        tftp_listen_address: tftp.listen_address.to_string(),
        tftp_listen_port: tftp.listen_port.to_string(),
        tftp_ipv6: c.tftp.as_ref().map(|t| t.ipv6).unwrap_or(false),
        tftp_transwait: c
            .tftp
            .as_ref()
            .map(|t| t.transwait.to_string())
            .unwrap_or_else(|| "2".into()),
        tftp_verbose: c.tftp.as_ref().map(|t| t.verbose).unwrap_or(false),
    };
    render_template(StatusCode::OK, &tpl)
}

async fn proxies_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let ftp = if form_checkbox(&form, "ftp_enabled") {
            Some(FtpProxyConfig {
                interface: form_required(&form, "ftp_interface", "FTP proxy interface")?,
                listen_address: parse_ip(
                    form_field(&form, "ftp_listen_address"),
                    "FTP listen address",
                )?,
                listen_port: form_opt_u16(&form, "ftp_listen_port", "FTP listen port")?
                    .unwrap_or(8021),
                source_address: parse_optional_ip(
                    &form,
                    "ftp_source_address",
                    "FTP source address",
                )?,
                ipv6: form_checkbox(&form, "ftp_ipv6"),
                anonymous_only: form_checkbox(&form, "ftp_anonymous_only"),
                max_sessions: parse_opt_u32_field(&form, "ftp_max_sessions", "Max sessions")?,
                timeout: parse_opt_u32_field(&form, "ftp_timeout", "Timeout")?,
                tag: optional(&form, "ftp_tag"),
            })
        } else {
            None
        };
        let tftp = if form_checkbox(&form, "tftp_enabled") {
            Some(TftpProxyConfig {
                interface: form_required(&form, "tftp_interface", "TFTP proxy interface")?,
                listen_address: parse_ip(
                    form_field(&form, "tftp_listen_address"),
                    "TFTP listen address",
                )?,
                listen_port: form_opt_u16(&form, "tftp_listen_port", "TFTP listen port")?
                    .unwrap_or(6969),
                ipv6: form_checkbox(&form, "tftp_ipv6"),
                transwait: form_opt_u32(&form, "tftp_transwait", "TFTP transwait")?.unwrap_or(2),
                verbose: form_checkbox(&form, "tftp_verbose"),
            })
        } else {
            None
        };
        state.mutate_config(
            actor.actor_name(),
            "proxies.settings.update",
            "proxies",
            None,
            |cfg| {
                cfg.proxies.enabled = enabled;
                cfg.proxies.ftp = ftp.clone();
                cfg.proxies.tftp = tftp.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/proxies",
            "success",
            "FTP/TFTP proxy settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}
