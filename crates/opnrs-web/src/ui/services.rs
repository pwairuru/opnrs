//! Services UI: DHCP, Unbound DNS, router advertisements, NTP, WireGuard, BGP, OSPF.

use super::{
    common_for, form_checkbox, form_field, form_required, form_u16, form_u32, form_u8, parse_form,
    parse_lines, redirect_flash, render_template, ui_result, verify_form, Flash,
};
use crate::auth::AuthActor;
use crate::error::ApiError;
use crate::state::AppState;
use crate::visibility::parse_ifconfig_blocks;
use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Router};
use opnrs_core::exec::CommandSpec;
use opnrs_core::Id;
use opnrs_services::dns::{DnsBlocklistSubscription, DnsFeedFormat};
use opnrs_services::{
    routing::OspfAddressFamily, BgpNeighbor, DhcpInterface, DhcpReservation, DnsBlocklist,
    DnsForwarder, DnsRecordType, DomainOverride, HostOverride, NtpConfig, OspfArea, OspfInterface,
    RadInterface, RadPrefix, WgInterface, WgPeer,
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/services/dhcp", get(dhcp_page))
        .route("/services/dhcp/settings", post(dhcp_settings))
        .route("/services/dhcp/pools", post(dhcp_pool_add))
        .route("/services/dhcp/pools/{idx}/delete", post(dhcp_pool_delete))
        .route(
            "/services/dhcp/pools/{idx}/reservations",
            post(dhcp_reservation_add),
        )
        .route(
            "/services/dhcp/pools/{idx}/reservations/{ridx}/delete",
            post(dhcp_reservation_delete),
        )
        .route("/services/dns", get(dns_page))
        .route("/services/dns/settings", post(dns_settings))
        .route("/services/dns/overrides/host", post(dns_host_add))
        .route(
            "/services/dns/overrides/host/{id}/delete",
            post(dns_host_delete),
        )
        .route("/services/dns/overrides/domain", post(dns_domain_add))
        .route(
            "/services/dns/overrides/domain/{id}/delete",
            post(dns_domain_delete),
        )
        .route("/services/dns/blocklists", post(dns_blocklist_add))
        .route(
            "/services/dns/blocklists/{id}/delete",
            post(dns_blocklist_delete),
        )
        .route("/services/dns/subscriptions", post(dns_subscription_add))
        .route(
            "/services/dns/subscriptions/sync",
            post(dns_subscription_sync_all),
        )
        .route(
            "/services/dns/subscriptions/{id}/delete",
            post(dns_subscription_delete),
        )
        .route(
            "/services/dns/subscriptions/{id}/sync",
            post(dns_subscription_sync),
        )
        .route("/services/rad", get(rad_page))
        .route("/services/rad/settings", post(rad_settings))
        .route("/services/rad/interfaces", post(rad_interface_add))
        .route(
            "/services/rad/interfaces/{idx}/delete",
            post(rad_interface_delete),
        )
        .route("/services/ntp", get(ntp_page).post(ntp_save))
        .route("/vpn/wireguard", get(wg_page))
        .route("/vpn/wireguard/settings", post(wg_settings))
        .route("/vpn/wireguard/interfaces", post(wg_interface_add))
        .route(
            "/vpn/wireguard/interfaces/{id}/delete",
            post(wg_interface_delete),
        )
        .route("/vpn/wireguard/peers", post(wg_peer_add))
        .route("/vpn/wireguard/peers/{id}/delete", post(wg_peer_delete))
        .route("/routing/bgp", get(bgp_page))
        .route("/routing/bgp/settings", post(bgp_settings))
        .route("/routing/bgp/neighbors", post(bgp_neighbor_add))
        .route(
            "/routing/bgp/neighbors/{idx}/delete",
            post(bgp_neighbor_delete),
        )
        .route("/routing/ospf", get(ospf_page))
        .route("/routing/ospf/settings", post(ospf_settings))
        .route("/routing/ospf/areas", post(ospf_area_add))
        .route("/routing/ospf/areas/{idx}/delete", post(ospf_area_delete))
        .route(
            "/routing/ospf/areas/{idx}/interfaces",
            post(ospf_interface_add),
        )
        .route(
            "/routing/ospf/areas/{idx}/interfaces/{iidx}/delete",
            post(ospf_interface_delete),
        )
}

fn devices(state: &AppState) -> Vec<String> {
    state.config_read(super::configured_device_names)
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

struct DhcpLeaseRow {
    ip: String,
    mac: String,
    hostname: String,
    state: String,
    ends: String,
}

fn read_dhcp_leases(state: &AppState) -> Vec<DhcpLeaseRow> {
    let path = state.paths.root.join("var/db/dhcpd.leases");
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(_) => return Vec::new(),
    };
    opnrs_services::parse_dhcpd_leases(&text)
        .into_iter()
        .map(|l| DhcpLeaseRow {
            ip: l.ip.to_string(),
            mac: l.mac.unwrap_or_default(),
            hostname: l.hostname.unwrap_or_default(),
            state: l.state,
            ends: l.ends.unwrap_or_default(),
        })
        .collect()
}

// ------------------------------------------------------------------ DHCP

#[derive(Template)]
#[template(path = "services_dhcp.html")]
struct DhcpTemplate {
    common: super::PageCommon,
    enabled: bool,
    authoritative: bool,
    default_lease: String,
    max_lease: String,
    pools: Vec<DhcpPoolView>,
    devices: Vec<String>,
    leases: Vec<DhcpLeaseRow>,
}

#[allow(dead_code)]
struct DhcpPoolView {
    index: usize,
    interface: String,
    subnet: String,
    subnet_bits: String,
    range_start: String,
    range_end: String,
    routers: String,
    dns_servers: String,
    domain: String,
    ntp_servers: String,
    domain_search: String,
    next_server: String,
    boot_file: String,
    tftp_server: String,
    description: String,
    reservations: Vec<DhcpResView>,
}

struct DhcpResView {
    index: usize,
    mac: String,
    ip: String,
    hostname: String,
    description: String,
}

async fn dhcp_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/services/dhcp",
        "DHCPv4 Server",
        flash.as_ref(),
    );
    let cfg = state.config();
    let pools = cfg
        .dhcp
        .interfaces
        .iter()
        .enumerate()
        .map(|(index, p)| DhcpPoolView {
            index,
            interface: p.interface.clone(),
            subnet: p.subnet.to_string(),
            subnet_bits: p.subnet_bits.to_string(),
            range_start: p.range_start.to_string(),
            range_end: p.range_end.to_string(),
            routers: p
                .routers
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join("\n"),
            dns_servers: p
                .dns_servers
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join("\n"),
            domain: p.domain.clone().unwrap_or_default(),
            ntp_servers: p
                .ntp_servers
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join("\n"),
            domain_search: p.domain_search.join("\n"),
            next_server: p.next_server.map(|i| i.to_string()).unwrap_or_default(),
            boot_file: p.boot_file.clone().unwrap_or_default(),
            tftp_server: p.tftp_server.clone().unwrap_or_default(),
            description: p.description.clone(),
            reservations: p
                .reservations
                .iter()
                .enumerate()
                .map(|(ri, r)| DhcpResView {
                    index: ri,
                    mac: r.mac.clone(),
                    ip: r.ip.to_string(),
                    hostname: r.hostname.clone().unwrap_or_default(),
                    description: r.description.clone(),
                })
                .collect(),
        })
        .collect();
    let tpl = DhcpTemplate {
        enabled: cfg.dhcp.enabled,
        authoritative: cfg.dhcp.authoritative,
        default_lease: cfg.dhcp.default_lease_time.to_string(),
        max_lease: cfg.dhcp.max_lease_time.to_string(),
        pools,
        devices: devices(&state),
        leases: read_dhcp_leases(&state),
        common,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn dhcp_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let authoritative = form_checkbox(&form, "authoritative");
        let default_lease_time = form_u32(&form, "default_lease_time", "Default lease time")?;
        let max_lease_time = form_u32(&form, "max_lease_time", "Maximum lease time")?;
        state.mutate_config(
            actor.actor_name(),
            "dhcp.settings.update",
            "dhcp",
            None,
            |cfg| {
                cfg.dhcp.enabled = enabled;
                cfg.dhcp.authoritative = authoritative;
                cfg.dhcp.default_lease_time = default_lease_time;
                cfg.dhcp.max_lease_time = max_lease_time;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/dhcp",
            "success",
            "DHCP settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn dhcp_pool_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let subnet: Ipv4Addr = form_required(&form, "subnet", "Subnet")?
            .parse()
            .map_err(|_| ApiError::bad_request("invalid subnet address"))?;
        let range_start: Ipv4Addr = form_required(&form, "range_start", "Range start")?
            .parse()
            .map_err(|_| ApiError::bad_request("invalid range start"))?;
        let range_end: Ipv4Addr = form_required(&form, "range_end", "Range end")?
            .parse()
            .map_err(|_| ApiError::bad_request("invalid range end"))?;
        let domain = form_field(&form, "domain");
        let domain_search = parse_lines(form_field(&form, "domain_search"));
        let next_server = {
            let raw = form_field(&form, "next_server");
            if raw.is_empty() {
                None
            } else {
                Some(
                    raw.parse::<Ipv4Addr>()
                        .map_err(|_| ApiError::bad_request("invalid next server address"))?,
                )
            }
        };
        let boot_file = {
            let raw = form_field(&form, "boot_file");
            if raw.is_empty() {
                None
            } else {
                Some(raw.to_string())
            }
        };
        let tftp_server = {
            let raw = form_field(&form, "tftp_server");
            if raw.is_empty() {
                None
            } else {
                Some(raw.to_string())
            }
        };
        let pool = DhcpInterface {
            interface: form_required(&form, "interface", "Interface")?,
            subnet,
            subnet_bits: form_u8(&form, "subnet_bits", "Subnet bits")?,
            range_start,
            range_end,
            routers: parse_ip_list(&parse_lines(form_field(&form, "routers")), "router address")?,
            dns_servers: parse_ip_list(
                &parse_lines(form_field(&form, "dns_servers")),
                "DNS server",
            )?,
            domain: if domain.is_empty() {
                None
            } else {
                Some(domain.to_string())
            },
            ntp_servers: parse_ip_list(
                &parse_lines(form_field(&form, "ntp_servers")),
                "NTP server",
            )?,
            domain_search,
            next_server,
            boot_file,
            tftp_server,
            reservations: Vec::new(),
            description: form_field(&form, "description").to_string(),
        };
        state.mutate_config(
            actor.actor_name(),
            "dhcp.pool.create",
            "dhcp",
            None,
            |cfg| {
                cfg.dhcp.interfaces.push(pool.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/dhcp",
            "success",
            "DHCP pool added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn dhcp_pool_delete(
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
            "dhcp.pool.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.dhcp.interfaces.len() {
                    return Err(ApiError::not_found("DHCP pool not found"));
                }
                cfg.dhcp.interfaces.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/dhcp",
            "success",
            "DHCP pool deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn dhcp_reservation_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(idx): Path<usize>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let ip: Ipv4Addr = form_required(&form, "ip", "IP address")?
            .parse()
            .map_err(|_| ApiError::bad_request("invalid reservation IP address"))?;
        let hostname = form_field(&form, "hostname");
        let raw_mac = form_required(&form, "mac", "MAC address")?;
        let mac = opnrs_services::normalize_mac(&raw_mac).ok_or_else(|| {
            ApiError::bad_request("invalid MAC address (expected aa:bb:cc:dd:ee:ff)")
        })?;
        let res = DhcpReservation {
            mac,
            ip,
            hostname: if hostname.is_empty() {
                None
            } else {
                Some(hostname.to_string())
            },
            description: form_field(&form, "description").to_string(),
        };
        state.mutate_config(
            actor.actor_name(),
            "dhcp.reservation.create",
            &idx.to_string(),
            None,
            |cfg| {
                let pool = cfg
                    .dhcp
                    .interfaces
                    .get_mut(idx)
                    .ok_or_else(|| ApiError::not_found("DHCP pool not found"))?;
                pool.reservations.push(res.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/dhcp",
            "success",
            "DHCP reservation added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn dhcp_reservation_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path((idx, ridx)): Path<(usize, usize)>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(
            actor.actor_name(),
            "dhcp.reservation.delete",
            &idx.to_string(),
            None,
            |cfg| {
                let pool = cfg
                    .dhcp
                    .interfaces
                    .get_mut(idx)
                    .ok_or_else(|| ApiError::not_found("DHCP pool not found"))?;
                if ridx >= pool.reservations.len() {
                    return Err(ApiError::not_found("DHCP reservation not found"));
                }
                pool.reservations.remove(ridx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/dhcp",
            "success",
            "DHCP reservation deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ DNS

#[derive(Template)]
#[template(path = "services_dns.html")]
struct DnsTemplate {
    common: super::PageCommon,
    enabled: bool,
    port: String,
    interfaces: String,
    access_control: String,
    dnssec: bool,
    harden: bool,
    hide_identity: bool,
    hide_version: bool,
    prefetch: bool,
    qname_minimisation: bool,
    tls_upstream: bool,
    register_dhcp_leases: bool,
    dns64_prefix: String,
    num_threads: String,
    msg_cache_size: String,
    rrset_cache_size: String,
    cache_min_ttl: String,
    cache_max_ttl: String,
    forwarders: String,
    host_overrides: Vec<HostOverrideRow>,
    domain_overrides: Vec<DomainOverrideRow>,
    blocklists: Vec<DnsBlocklistRow>,
    subscriptions: Vec<DnsSubscriptionRow>,
    leases: Vec<DhcpLeaseRow>,
}

struct DnsBlocklistRow {
    id: String,
    name: String,
    enabled: bool,
    domains: String,
}

struct DnsSubscriptionRow {
    id: String,
    name: String,
    url: String,
    format: String,
    enabled: bool,
    refresh_interval_secs: u32,
    status: String,
    last_count: usize,
    last_synced: String,
    description: String,
}

fn format_unix_timestamp(ts: u64) -> String {
    chrono::DateTime::from_timestamp(ts as i64, 0)
        .map(|d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| ts.to_string())
}

struct HostOverrideRow {
    id: String,
    hostname: String,
    domain: String,
    record_type: String,
    value: String,
    description: String,
}

struct DomainOverrideRow {
    id: String,
    domain: String,
    servers: String,
    description: String,
}

fn dns_record_type_str(t: DnsRecordType) -> &'static str {
    match t {
        DnsRecordType::A => "a",
        DnsRecordType::Aaaa => "aaaa",
    }
}

async fn dns_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(&state, &actor, "/services/dns", "General", flash.as_ref());
    let d = &state.config().dns;
    let forwarders = d
        .forwarders
        .iter()
        .map(|f| match f.port {
            Some(p) => format!("{}@{}", f.address, p),
            None => f.address.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n");
    let tpl = DnsTemplate {
        enabled: d.enabled,
        port: d.port.to_string(),
        interfaces: d
            .interfaces
            .iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join("\n"),
        access_control: d.access_control.join("\n"),
        dnssec: d.dnssec,
        harden: d.harden,
        hide_identity: d.hide_identity,
        hide_version: d.hide_version,
        prefetch: d.prefetch,
        qname_minimisation: d.qname_minimisation,
        tls_upstream: d.tls_upstream,
        register_dhcp_leases: d.register_dhcp_leases,
        dns64_prefix: d.dns64_prefix.map(|p| p.to_string()).unwrap_or_default(),
        num_threads: d.num_threads.to_string(),
        msg_cache_size: d.msg_cache_size.to_string(),
        rrset_cache_size: d.rrset_cache_size.to_string(),
        cache_min_ttl: d.cache_min_ttl.to_string(),
        cache_max_ttl: d.cache_max_ttl.to_string(),
        forwarders,
        host_overrides: d
            .host_overrides
            .iter()
            .map(|h| HostOverrideRow {
                id: h.id.to_string(),
                hostname: h.hostname.clone(),
                domain: h.domain.clone(),
                record_type: dns_record_type_str(h.record_type).into(),
                value: h.value.clone(),
                description: h.description.clone(),
            })
            .collect(),
        domain_overrides: d
            .domain_overrides
            .iter()
            .map(|o| DomainOverrideRow {
                id: o.id.to_string(),
                domain: o.domain.clone(),
                servers: o
                    .servers
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                description: o.description.clone(),
            })
            .collect(),
        blocklists: d
            .blocklists
            .iter()
            .map(|b| DnsBlocklistRow {
                id: b.id.to_string(),
                name: b.name.clone(),
                enabled: b.enabled,
                domains: b.domains.join("\n"),
            })
            .collect(),
        subscriptions: d
            .subscriptions
            .iter()
            .map(|s| DnsSubscriptionRow {
                id: s.id.to_string(),
                name: s.name.clone(),
                url: crate::redaction::redact_url_for_display(&s.url),
                format: s.format.as_str().to_string(),
                enabled: s.enabled,
                refresh_interval_secs: s.refresh_interval_secs,
                status: s
                    .last_status
                    .clone()
                    .unwrap_or_else(|| "never synced".to_string()),
                last_count: s.last_count,
                last_synced: s
                    .last_synced_at
                    .map(format_unix_timestamp)
                    .unwrap_or_else(|| "Never".to_string()),
                description: s.description.clone(),
            })
            .collect(),
        leases: if d.register_dhcp_leases {
            read_dhcp_leases(&state)
        } else {
            Vec::new()
        },
        common,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn dns_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let mut cfg_entry = state.config().dns;
        cfg_entry.enabled = form_checkbox(&form, "enabled");
        cfg_entry.port = form_u16(&form, "port", "Port")?;
        cfg_entry.interfaces = parse_ip_list(
            &parse_lines(form_field(&form, "interfaces")),
            "interface address",
        )?;
        cfg_entry.access_control = parse_lines(form_field(&form, "access_control"));
        cfg_entry.dnssec = form_checkbox(&form, "dnssec");
        cfg_entry.harden = form_checkbox(&form, "harden");
        cfg_entry.hide_identity = form_checkbox(&form, "hide_identity");
        cfg_entry.hide_version = form_checkbox(&form, "hide_version");
        cfg_entry.prefetch = form_checkbox(&form, "prefetch");
        cfg_entry.qname_minimisation = form_checkbox(&form, "qname_minimisation");
        cfg_entry.tls_upstream = form_checkbox(&form, "tls_upstream");
        cfg_entry.register_dhcp_leases = form_checkbox(&form, "register_dhcp_leases");
        let dns64_raw = form_field(&form, "dns64_prefix");
        cfg_entry.dns64_prefix = if dns64_raw.is_empty() {
            None
        } else {
            Some(dns64_raw.parse::<ipnet::Ipv6Net>().map_err(|_| {
                ApiError::bad_request(
                    "invalid DNS64 prefix (expected IPv6 CIDR, e.g. 64:ff9b::/96)",
                )
            })?)
        };
        cfg_entry.num_threads = form_u8(&form, "num_threads", "Threads")?;
        cfg_entry.msg_cache_size = form_field(&form, "msg_cache_size")
            .parse()
            .map_err(|_| ApiError::bad_request("invalid message cache size"))?;
        cfg_entry.rrset_cache_size = form_field(&form, "rrset_cache_size")
            .parse()
            .map_err(|_| ApiError::bad_request("invalid RRset cache size"))?;
        cfg_entry.cache_min_ttl = form_u32(&form, "cache_min_ttl", "Minimum TTL")?;
        cfg_entry.cache_max_ttl = form_u32(&form, "cache_max_ttl", "Maximum TTL")?;
        let mut forwarders = Vec::new();
        for line in parse_lines(form_field(&form, "forwarders")) {
            let (addr_part, port_part) = if let Some((a, p)) = line.split_once('@') {
                (a.trim(), Some(p.trim()))
            } else if let Some((a, p)) = line.split_once(char::is_whitespace) {
                (a.trim(), Some(p.trim()))
            } else {
                (line.trim(), None)
            };
            let address: IpAddr = addr_part.parse().map_err(|_| {
                ApiError::bad_request(format!("invalid forwarder address: {addr_part}"))
            })?;
            let port = match port_part {
                Some(p) => Some(
                    p.parse::<u16>()
                        .map_err(|_| ApiError::bad_request("invalid forwarder port"))?,
                ),
                None => None,
            };
            forwarders.push(DnsForwarder { address, port });
        }
        cfg_entry.forwarders = forwarders;
        state.mutate_config(
            actor.actor_name(),
            "dns.settings.update",
            "dns",
            None,
            |cfg| {
                cfg.dns = cfg_entry.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/dns",
            "success",
            "Unbound DNS settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn dns_host_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let record_type = match form_field(&form, "record_type") {
            "aaaa" => DnsRecordType::Aaaa,
            _ => DnsRecordType::A,
        };
        let entry = HostOverride {
            id: Id::new(),
            hostname: form_required(&form, "hostname", "Hostname")?,
            domain: form_required(&form, "domain", "Domain")?,
            record_type,
            value: form_required(&form, "value", "Value")?,
            description: form_field(&form, "description").to_string(),
        };
        state.mutate_config(
            actor.actor_name(),
            "dns.host_override.create",
            &entry.hostname,
            None,
            |cfg| {
                cfg.dns.host_overrides.push(entry.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/dns",
            "success",
            "Host override added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn dns_host_delete(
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
            "dns.host_override.delete",
            &id,
            None,
            |cfg| {
                let pos = cfg
                    .dns
                    .host_overrides
                    .iter()
                    .position(|h| h.id.as_str() == id)
                    .ok_or_else(|| ApiError::not_found("host override not found"))?;
                cfg.dns.host_overrides.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/dns",
            "success",
            "Host override deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn dns_domain_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let entry = DomainOverride {
            id: Id::new(),
            domain: form_required(&form, "domain", "Domain")?,
            servers: parse_ip_list(&parse_lines(form_field(&form, "servers")), "server address")?,
            description: form_field(&form, "description").to_string(),
        };
        state.mutate_config(
            actor.actor_name(),
            "dns.domain_override.create",
            &entry.domain,
            None,
            |cfg| {
                cfg.dns.domain_overrides.push(entry.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/dns",
            "success",
            "Domain override added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn dns_domain_delete(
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
            "dns.domain_override.delete",
            &id,
            None,
            |cfg| {
                let pos = cfg
                    .dns
                    .domain_overrides
                    .iter()
                    .position(|d| d.id.as_str() == id)
                    .ok_or_else(|| ApiError::not_found("domain override not found"))?;
                cfg.dns.domain_overrides.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/dns",
            "success",
            "Domain override deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn dns_blocklist_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Blocklist name")?;
        let entry = DnsBlocklist {
            id: Id::new(),
            name: name.clone(),
            enabled: form_checkbox(&form, "enabled"),
            domains: parse_lines(form_field(&form, "domains")),
        };
        state.mutate_config(
            actor.actor_name(),
            "dns.blocklist.create",
            &name,
            None,
            |cfg| {
                cfg.dns.blocklists.push(entry.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/dns",
            "success",
            "DNS blocklist added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn dns_blocklist_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(key): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(
            actor.actor_name(),
            "dns.blocklist.delete",
            &key,
            None,
            |cfg| {
                let pos = cfg
                    .dns
                    .blocklists
                    .iter()
                    .position(|b| b.id.as_str() == key)
                    .or_else(|| {
                        key.parse::<usize>()
                            .ok()
                            .filter(|idx| *idx < cfg.dns.blocklists.len())
                    })
                    .ok_or_else(|| ApiError::not_found("DNS blocklist not found"))?;
                cfg.dns.blocklists.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/dns",
            "success",
            "DNS blocklist deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

fn parse_dns_feed_format(raw: &str) -> Result<DnsFeedFormat, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "auto" => Ok(DnsFeedFormat::Auto),
        "hosts" => Ok(DnsFeedFormat::Hosts),
        "domains" => Ok(DnsFeedFormat::Domains),
        "adblock" => Ok(DnsFeedFormat::Adblock),
        other => Err(ApiError::bad_request(format!(
            "invalid DNS feed format: {other}"
        ))),
    }
}

async fn dns_subscription_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Subscription name")?;
        let url = form_required(&form, "url", "Subscription URL")?;
        let format = parse_dns_feed_format(form_field(&form, "format"))?;
        let refresh_raw = form_field(&form, "refresh_interval_secs");
        let refresh_interval_secs = if refresh_raw.is_empty() {
            86400
        } else {
            refresh_raw.parse::<u32>().map_err(|_| {
                ApiError::bad_request("Refresh interval must be a non-negative integer")
            })?
        };
        let entry = DnsBlocklistSubscription {
            id: Id::new(),
            name: name.clone(),
            url,
            format,
            enabled: form_checkbox(&form, "enabled"),
            refresh_interval_secs,
            domains: Vec::new(),
            last_synced_at: None,
            last_status: None,
            last_count: 0,
            description: form_field(&form, "description").to_string(),
        };
        state.mutate_config(
            actor.actor_name(),
            "dns.subscription.create",
            &name,
            None,
            |cfg| {
                cfg.dns.subscriptions.push(entry.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/dns",
            "success",
            "DNS blocklist subscription added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn dns_subscription_delete(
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
            "dns.subscription.delete",
            &id,
            None,
            |cfg| {
                let pos = cfg
                    .dns
                    .subscriptions
                    .iter()
                    .position(|s| s.id.as_str() == id)
                    .or_else(|| {
                        id.parse::<usize>()
                            .ok()
                            .filter(|idx| *idx < cfg.dns.subscriptions.len())
                    })
                    .ok_or_else(|| ApiError::not_found("DNS subscription not found"))?;
                cfg.dns.subscriptions.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/dns",
            "success",
            "DNS blocklist subscription deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn dns_subscription_sync(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    if let Err(e) = verify_form(&actor, &form) {
        return ui_result(&state, Some(&actor), Err(e));
    }
    if let Err(e) = actor.require_write() {
        return ui_result(&state, Some(&actor), Err(e));
    }
    match crate::dns_feed_runtime::sync_subscription(&state, &id).await {
        Ok(subscription) => redirect_flash(
            "/services/dns",
            "success",
            &format!(
                "DNS subscription {} synced ({} domains).",
                subscription.name,
                subscription.domains.len()
            ),
        ),
        Err(e) => redirect_flash(
            "/services/dns",
            "danger",
            &format!("DNS subscription sync failed: {e}"),
        ),
    }
}

async fn dns_subscription_sync_all(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    if let Err(e) = verify_form(&actor, &form) {
        return ui_result(&state, Some(&actor), Err(e));
    }
    if let Err(e) = actor.require_write() {
        return ui_result(&state, Some(&actor), Err(e));
    }
    let synced = crate::dns_feed_runtime::sync_due_subscriptions(&state).await;
    redirect_flash(
        "/services/dns",
        "success",
        &format!("Synced {synced} due DNS subscription(s)."),
    )
}

// ------------------------------------------------------------------ RAD

#[derive(Template)]
#[template(path = "services_rad.html")]
struct RadTemplate {
    common: super::PageCommon,
    enabled: bool,
    interfaces: Vec<RadIfaceRow>,
    devices: Vec<String>,
}

struct RadIfaceRow {
    index: usize,
    interface: String,
    prefixes: String,
    rdnss: String,
    dnssl: String,
    router_lifetime: String,
    managed: bool,
    other: bool,
    auto_prefix: bool,
}

async fn rad_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/services/rad",
        "Router Advertisements",
        flash.as_ref(),
    );
    let r = state.config().rad;
    let interfaces = r
        .interfaces
        .iter()
        .enumerate()
        .map(|(index, i)| RadIfaceRow {
            index,
            interface: i.interface.clone(),
            prefixes: i
                .prefixes
                .iter()
                .map(|p| p.prefix.to_string())
                .collect::<Vec<_>>()
                .join("\n"),
            rdnss: i
                .rdnss
                .iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join("\n"),
            dnssl: i.dnssl.join("\n"),
            router_lifetime: i.router_lifetime.to_string(),
            managed: i.managed,
            other: i.other,
            auto_prefix: i.auto_prefix,
        })
        .collect();
    let tpl = RadTemplate {
        enabled: r.enabled,
        interfaces,
        devices: devices(&state),
        common,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn rad_settings(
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
            "rad.settings.update",
            "rad",
            None,
            |cfg| {
                cfg.rad.enabled = enabled;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/rad",
            "success",
            "Router advertisement settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn rad_interface_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let mut prefixes = Vec::new();
        for line in parse_lines(form_field(&form, "prefixes")) {
            let net: ipnet::Ipv6Net = line
                .parse()
                .map_err(|_| ApiError::bad_request(format!("invalid IPv6 prefix: {line}")))?;
            prefixes.push(RadPrefix {
                prefix: net,
                autonomous: true,
                on_link: true,
                preferred_lifetime: 2700,
                valid_lifetime: 3600,
            });
        }
        let rdnss: Vec<Ipv6Addr> =
            parse_ip_list(&parse_lines(form_field(&form, "rdnss")), "RDNSS address")?;
        let iface = RadInterface {
            interface: form_required(&form, "interface", "Interface")?,
            prefixes,
            rdnss,
            dnssl: parse_lines(form_field(&form, "dnssl")),
            router_lifetime: form_u16(&form, "router_lifetime", "Router lifetime")?,
            managed: form_checkbox(&form, "managed"),
            other: form_checkbox(&form, "other"),
            auto_prefix: form_checkbox(&form, "auto_prefix"),
        };
        state.mutate_config(
            actor.actor_name(),
            "rad.interface.create",
            &iface.interface,
            None,
            |cfg| {
                cfg.rad.interfaces.push(iface.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/rad",
            "success",
            "RAD interface added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn rad_interface_delete(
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
            "rad.interface.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.rad.interfaces.len() {
                    return Err(ApiError::not_found("RAD interface not found"));
                }
                cfg.rad.interfaces.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/rad",
            "success",
            "RAD interface deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ NTP

#[derive(Template)]
#[template(path = "services_ntp.html")]
struct NtpTemplate {
    common: super::PageCommon,
    enabled: bool,
    servers: String,
    listen: String,
    constraints: String,
}

async fn ntp_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(&state, &actor, "/services/ntp", "NTP", flash.as_ref());
    let n = state.config().ntp;
    let tpl = NtpTemplate {
        enabled: n.enabled,
        servers: n.servers.join("\n"),
        listen: n.listen.join("\n"),
        constraints: n.constraints.join("\n"),
        common,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn ntp_save(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let cfg_new = NtpConfig {
            enabled: form_checkbox(&form, "enabled"),
            servers: parse_lines(form_field(&form, "servers")),
            listen: parse_lines(form_field(&form, "listen")),
            constraints: parse_lines(form_field(&form, "constraints")),
        };
        state.mutate_config(actor.actor_name(), "ntp.update", "ntp", None, |cfg| {
            cfg.ntp = cfg_new.clone();
            Ok(())
        })?;
        Ok(redirect_flash(
            "/services/ntp",
            "success",
            "NTP settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ WireGuard

#[derive(Template)]
#[template(path = "services_wireguard.html")]
struct WgTemplate {
    common: super::PageCommon,
    enabled: bool,
    interfaces: Vec<WgIfaceRow>,
    wg_status: Vec<WgStatusRow>,
}

struct WgStatusRow {
    name: String,
    configured: bool,
    peers: usize,
    output: String,
}

struct WgIfaceRow {
    id: String,
    name: String,
    description: String,
    enabled: bool,
    listen_port: String,
    rtable: String,
    addresses: String,
    peers: Vec<WgPeerRow>,
}

#[allow(dead_code)]
struct WgPeerRow {
    id: String,
    interface_id: String,
    description: String,
    public_key: String,
    endpoint: String,
    allowed_ips: String,
    keepalive: String,
    psk_configured: bool,
    enabled: bool,
}

async fn wg_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/vpn/wireguard",
        "WireGuard",
        flash.as_ref(),
    );
    let w = state.config().wireguard;
    let spec = CommandSpec::new("ifconfig").arg("-a");
    let st = state.clone();
    let ifconfig_out = tokio::task::spawn_blocking(move || st.executor.execute(&spec))
        .await
        .ok()
        .and_then(|r| r.ok())
        .filter(|o| o.success())
        .map(|o| o.stdout)
        .unwrap_or_default();
    let wg_status = parse_ifconfig_blocks(&ifconfig_out)
        .into_iter()
        .filter(|(name, _)| name.starts_with("wg"))
        .map(|(name, raw)| {
            let peers = raw
                .split_whitespace()
                .filter(|tok| *tok == "wgpeer")
                .count();
            WgStatusRow {
                configured: w.interfaces.iter().any(|i| i.name == name),
                name,
                peers,
                output: raw.trim().to_string(),
            }
        })
        .collect();
    let interfaces = w
        .interfaces
        .iter()
        .map(|i| WgIfaceRow {
            id: i.id.to_string(),
            name: i.name.clone(),
            description: i.description.clone(),
            enabled: i.enabled,
            listen_port: i.listen_port.map(|p| p.to_string()).unwrap_or_default(),
            rtable: i.rtable.map(|r| r.to_string()).unwrap_or_default(),
            addresses: i
                .addresses
                .iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join(", "),
            peers: i
                .peers
                .iter()
                .map(|p| WgPeerRow {
                    id: p.id.to_string(),
                    interface_id: i.id.to_string(),
                    description: p.description.clone(),
                    public_key: p.public_key.clone(),
                    endpoint: p.endpoint.clone().unwrap_or_default(),
                    allowed_ips: p
                        .allowed_ips
                        .iter()
                        .map(|a| a.to_string())
                        .collect::<Vec<_>>()
                        .join(", "),
                    keepalive: p
                        .persistent_keepalive
                        .map(|k| k.to_string())
                        .unwrap_or_default(),
                    psk_configured: p
                        .preshared_key
                        .as_ref()
                        .map(|k| !k.is_empty())
                        .unwrap_or(false),
                    enabled: p.enabled,
                })
                .collect(),
        })
        .collect();
    let tpl = WgTemplate {
        enabled: w.enabled,
        interfaces,
        wg_status,
        common,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn wg_settings(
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
            "wireguard.settings.update",
            "wireguard",
            None,
            |cfg| {
                cfg.wireguard.enabled = enabled;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/vpn/wireguard",
            "success",
            "WireGuard settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn wg_interface_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let addresses: Vec<ipnet::IpNet> = parse_lines(form_field(&form, "addresses"))
            .iter()
            .map(|s| {
                s.parse()
                    .map_err(|_| ApiError::bad_request(format!("invalid address: {s}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let rtable = {
            let v = form_field(&form, "rtable");
            if v.is_empty() {
                None
            } else {
                Some(
                    v.parse::<u8>()
                        .map_err(|_| ApiError::bad_request("rtable must be between 0 and 255"))?,
                )
            }
        };
        let iface = WgInterface {
            id: Id::new(),
            name: form_required(&form, "name", "Interface name")?,
            description: form_field(&form, "description").to_string(),
            private_key: form_required(&form, "private_key", "Private key")?,
            listen_port: {
                let v = form_field(&form, "listen_port");
                if v.is_empty() {
                    None
                } else {
                    Some(
                        v.parse::<u16>()
                            .map_err(|_| ApiError::bad_request("invalid listen port"))?,
                    )
                }
            },
            addresses,
            rtable,
            enabled: form_checkbox(&form, "enabled"),
            peers: Vec::new(),
        };
        let name = iface.name.clone();
        state.mutate_config(
            actor.actor_name(),
            "wireguard.interface.create",
            &name,
            None,
            |cfg| {
                cfg.wireguard.interfaces.push(iface.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/vpn/wireguard",
            "success",
            &format!("WireGuard interface `{name}` created."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn wg_interface_delete(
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
            "wireguard.interface.delete",
            &id,
            None,
            |cfg| {
                let pos = cfg
                    .wireguard
                    .interfaces
                    .iter()
                    .position(|i| i.id.as_str() == id)
                    .ok_or_else(|| ApiError::not_found("WireGuard interface not found"))?;
                cfg.wireguard.interfaces.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/vpn/wireguard",
            "success",
            "WireGuard interface deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn wg_peer_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let iface_id = form_required(&form, "interface_id", "Interface")?;
        let allowed_ips: Vec<ipnet::IpNet> = parse_lines(form_field(&form, "allowed_ips"))
            .iter()
            .map(|s| {
                s.parse()
                    .map_err(|_| ApiError::bad_request(format!("invalid allowed IP: {s}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let psk = form_field(&form, "preshared_key");
        let endpoint = form_field(&form, "endpoint");
        let keepalive = form_field(&form, "persistent_keepalive");
        let peer = WgPeer {
            id: Id::new(),
            description: form_field(&form, "description").to_string(),
            public_key: form_required(&form, "public_key", "Public key")?,
            preshared_key: if psk.is_empty() {
                None
            } else {
                Some(psk.to_string())
            },
            endpoint: if endpoint.is_empty() {
                None
            } else {
                Some(endpoint.to_string())
            },
            allowed_ips,
            persistent_keepalive: if keepalive.is_empty() {
                None
            } else {
                Some(
                    keepalive
                        .parse::<u16>()
                        .map_err(|_| ApiError::bad_request("invalid keepalive value"))?,
                )
            },
            enabled: form_checkbox(&form, "enabled"),
        };
        state.mutate_config(
            actor.actor_name(),
            "wireguard.peer.create",
            &iface_id,
            None,
            |cfg| {
                let iface = cfg
                    .wireguard
                    .interfaces
                    .iter_mut()
                    .find(|i| i.id.as_str() == iface_id)
                    .ok_or_else(|| ApiError::not_found("WireGuard interface not found"))?;
                iface.peers.push(peer.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/vpn/wireguard",
            "success",
            "WireGuard peer added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn wg_peer_delete(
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
            "wireguard.peer.delete",
            &id,
            None,
            |cfg| {
                let mut found = false;
                for iface in &mut cfg.wireguard.interfaces {
                    if let Some(pos) = iface.peers.iter().position(|p| p.id.as_str() == id) {
                        iface.peers.remove(pos);
                        found = true;
                        break;
                    }
                }
                if !found {
                    return Err(ApiError::not_found("WireGuard peer not found"));
                }
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/vpn/wireguard",
            "success",
            "WireGuard peer deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ BGP

#[derive(Template)]
#[template(path = "routing_bgp.html")]
struct BgpTemplate {
    common: super::PageCommon,
    enabled: bool,
    asn: String,
    router_id: String,
    networks: String,
    rtable: String,
    fib_update: bool,
    log_updates: bool,
    neighbors: Vec<BgpNeighborRow>,
}

struct BgpNeighborRow {
    index: usize,
    address: String,
    remote_as: String,
    description: String,
    enabled: bool,
    multihop: String,
    passive: bool,
    password_set: bool,
}

async fn bgp_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(&state, &actor, "/routing/bgp", "BGP", flash.as_ref());
    let b = state.config().bgp;
    let neighbors = b
        .neighbors
        .iter()
        .enumerate()
        .map(|(index, n)| BgpNeighborRow {
            index,
            address: n.address.to_string(),
            remote_as: n.remote_as.to_string(),
            description: n.description.clone(),
            enabled: n.enabled,
            multihop: n.multihop.map(|m| m.to_string()).unwrap_or_default(),
            passive: n.passive,
            password_set: n.password.as_ref().map(|p| !p.is_empty()).unwrap_or(false),
        })
        .collect();
    let tpl = BgpTemplate {
        enabled: b.enabled,
        asn: b.asn.to_string(),
        router_id: b.router_id.map(|r| r.to_string()).unwrap_or_default(),
        networks: b
            .networks
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join("\n"),
        rtable: b.rtable.map(|r| r.to_string()).unwrap_or_default(),
        fib_update: b.fib_update,
        log_updates: b.log_updates,
        neighbors,
        common,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn bgp_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let asn = form_field(&form, "asn").parse::<u32>().unwrap_or(0);
        let rid_s = form_field(&form, "router_id");
        let router_id = if rid_s.is_empty() {
            None
        } else {
            Some(
                rid_s
                    .parse::<Ipv4Addr>()
                    .map_err(|_| ApiError::bad_request("invalid router ID"))?,
            )
        };
        let networks: Vec<ipnet::IpNet> = parse_lines(form_field(&form, "networks"))
            .iter()
            .map(|s| {
                s.parse()
                    .map_err(|_| ApiError::bad_request(format!("invalid network: {s}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let enabled = form_checkbox(&form, "enabled");
        let log_updates = form_checkbox(&form, "log_updates");
        let fib_update = form_checkbox(&form, "fib_update");
        let rtable = {
            let v = form_field(&form, "rtable");
            if v.is_empty() {
                None
            } else {
                Some(
                    v.parse::<u8>()
                        .map_err(|_| ApiError::bad_request("rtable must be between 0 and 255"))?,
                )
            }
        };
        state.mutate_config(
            actor.actor_name(),
            "bgp.settings.update",
            "bgp",
            None,
            |cfg| {
                cfg.bgp.enabled = enabled;
                cfg.bgp.asn = asn;
                cfg.bgp.router_id = router_id;
                cfg.bgp.networks = networks.clone();
                cfg.bgp.log_updates = log_updates;
                cfg.bgp.rtable = rtable;
                cfg.bgp.fib_update = fib_update;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/bgp",
            "success",
            "BGP settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn bgp_neighbor_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let address: IpAddr = form_required(&form, "address", "Neighbor address")?
            .parse()
            .map_err(|_| ApiError::bad_request("invalid neighbor IP address"))?;
        let remote_as = form_u32(&form, "remote_as", "Remote AS")?;
        let multihop_s = form_field(&form, "multihop");
        let multihop = if multihop_s.is_empty() {
            None
        } else {
            Some(
                multihop_s
                    .parse::<u8>()
                    .map_err(|_| ApiError::bad_request("invalid multihop value"))?,
            )
        };
        let pw = form.get("password").cloned().unwrap_or_default();
        let neighbor = BgpNeighbor {
            address,
            remote_as,
            description: form_field(&form, "description").to_string(),
            enabled: form_checkbox(&form, "enabled"),
            multihop,
            passive: form_checkbox(&form, "passive"),
            password: if pw.is_empty() { None } else { Some(pw) },
        };
        state.mutate_config(
            actor.actor_name(),
            "bgp.neighbor.create",
            &address.to_string(),
            None,
            |cfg| {
                cfg.bgp.neighbors.push(neighbor.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/bgp",
            "success",
            "BGP neighbor added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn bgp_neighbor_delete(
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
            "bgp.neighbor.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.bgp.neighbors.len() {
                    return Err(ApiError::not_found("BGP neighbor not found"));
                }
                cfg.bgp.neighbors.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/bgp",
            "success",
            "BGP neighbor deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ OSPF

#[derive(Template)]
#[template(path = "routing_ospf.html")]
struct OspfTemplate {
    common: super::PageCommon,
    enabled: bool,
    router_id: String,
    fib_update: bool,
    rdomain: String,
    areas: Vec<OspfAreaRow>,
    devices: Vec<String>,
}

struct OspfAreaRow {
    index: usize,
    area_id: String,
    interfaces: Vec<OspfIfaceRow>,
}

struct OspfIfaceRow {
    index: usize,
    name: String,
    family: String,
    passive: bool,
    metric: String,
}

async fn ospf_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(&state, &actor, "/routing/ospf", "OSPF", flash.as_ref());
    let o = state.config().ospf;
    let areas = o
        .areas
        .iter()
        .enumerate()
        .map(|(index, area)| OspfAreaRow {
            index,
            area_id: area.area_id.to_string(),
            interfaces: area
                .interfaces
                .iter()
                .enumerate()
                .map(|(iindex, i)| OspfIfaceRow {
                    index: iindex,
                    name: i.name.clone(),
                    family: match i.family {
                        OspfAddressFamily::Inet => "inet".to_string(),
                        OspfAddressFamily::Inet6 => "inet6".to_string(),
                    },
                    passive: i.passive,
                    metric: i.metric.map(|m| m.to_string()).unwrap_or_default(),
                })
                .collect(),
        })
        .collect();
    let tpl = OspfTemplate {
        enabled: o.enabled,
        router_id: o.router_id.map(|r| r.to_string()).unwrap_or_default(),
        fib_update: o.fib_update,
        rdomain: o.rdomain.map(|r| r.to_string()).unwrap_or_default(),
        areas,
        devices: devices(&state),
        common,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn ospf_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let rid_s = form_field(&form, "router_id");
        let router_id = if rid_s.is_empty() {
            None
        } else {
            Some(
                rid_s
                    .parse::<Ipv4Addr>()
                    .map_err(|_| ApiError::bad_request("invalid router ID"))?,
            )
        };
        let enabled = form_checkbox(&form, "enabled");
        let fib_update = form_checkbox(&form, "fib_update");
        let rdomain = {
            let v = form_field(&form, "rdomain");
            if v.is_empty() {
                None
            } else {
                Some(
                    v.parse::<u8>()
                        .map_err(|_| ApiError::bad_request("rdomain must be between 0 and 255"))?,
                )
            }
        };
        state.mutate_config(
            actor.actor_name(),
            "ospf.settings.update",
            "ospf",
            None,
            |cfg| {
                cfg.ospf.enabled = enabled;
                cfg.ospf.router_id = router_id;
                cfg.ospf.fib_update = fib_update;
                cfg.ospf.rdomain = rdomain;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/ospf",
            "success",
            "OSPF settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ospf_area_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let area_id: Ipv4Addr = form_required(&form, "area_id", "Area ID")?
            .parse()
            .map_err(|_| {
                ApiError::bad_request("invalid area ID (must be an IPv4 address like 0.0.0.0)")
            })?;
        state.mutate_config(
            actor.actor_name(),
            "ospf.area.create",
            &area_id.to_string(),
            None,
            |cfg| {
                cfg.ospf.areas.push(OspfArea {
                    area_id,
                    interfaces: Vec::new(),
                });
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/ospf",
            "success",
            "OSPF area added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ospf_area_delete(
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
            "ospf.area.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.ospf.areas.len() {
                    return Err(ApiError::not_found("OSPF area not found"));
                }
                cfg.ospf.areas.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/ospf",
            "success",
            "OSPF area deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ospf_interface_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(idx): Path<usize>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let metric_s = form_field(&form, "metric");
        let metric = if metric_s.is_empty() {
            None
        } else {
            Some(
                metric_s
                    .parse::<u16>()
                    .map_err(|_| ApiError::bad_request("invalid metric value"))?,
            )
        };
        let family = match form_field(&form, "family") {
            "" | "inet" => OspfAddressFamily::Inet,
            "inet6" => OspfAddressFamily::Inet6,
            _ => {
                return Err(ApiError::bad_request(
                    "invalid OSPF address family (expected inet or inet6)",
                ))
            }
        };
        let iface = OspfInterface {
            name: form_required(&form, "name", "Interface")?,
            family,
            passive: form_checkbox(&form, "passive"),
            metric,
        };
        state.mutate_config(
            actor.actor_name(),
            "ospf.interface.create",
            &idx.to_string(),
            None,
            |cfg| {
                let area = cfg
                    .ospf
                    .areas
                    .get_mut(idx)
                    .ok_or_else(|| ApiError::not_found("OSPF area not found"))?;
                area.interfaces.push(iface.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/ospf",
            "success",
            "OSPF interface added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ospf_interface_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path((idx, iidx)): Path<(usize, usize)>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        state.mutate_config(
            actor.actor_name(),
            "ospf.interface.delete",
            &idx.to_string(),
            None,
            |cfg| {
                let area = cfg
                    .ospf
                    .areas
                    .get_mut(idx)
                    .ok_or_else(|| ApiError::not_found("OSPF area not found"))?;
                if iidx >= area.interfaces.len() {
                    return Err(ApiError::not_found("OSPF interface not found"));
                }
                area.interfaces.remove(iidx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/routing/ospf",
            "success",
            "OSPF interface deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}
