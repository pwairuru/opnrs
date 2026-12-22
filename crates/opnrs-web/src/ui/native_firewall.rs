//! Firewall pages for traffic shaping limiters and extended NAT settings
//! (outbound mode, 1:1 NAT and NPTv6).

use super::{
    common_for, form_checkbox, form_field, form_required, form_u32, form_u8, parse_form,
    parse_lines, redirect_flash, render_template, ui_result, verify_form, Flash,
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
use opnrs_pf::{
    AddressSpec, Nptv6Rule, OneToOneNat, OutboundNatMode, RateSpec, ShaperClass, ShapingPolicy,
    ShapingScope, SourceLimiter, StateLimiter, TrafficQueue,
};
use std::collections::HashMap;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/firewall/shaper", get(shaper_page))
        .route("/firewall/shaper/settings", post(shaper_settings_save))
        .route(
            "/firewall/shaper/state_limiters",
            post(state_limiter_create),
        )
        .route(
            "/firewall/shaper/state_limiters/{name}/delete",
            post(state_limiter_delete),
        )
        .route(
            "/firewall/shaper/source_limiters",
            post(source_limiter_create),
        )
        .route(
            "/firewall/shaper/source_limiters/{name}/delete",
            post(source_limiter_delete),
        )
        .route("/firewall/shaper/classes", post(shaper_class_create))
        .route(
            "/firewall/shaper/classes/{name}/delete",
            post(shaper_class_delete),
        )
        .route("/firewall/shaper/queues", post(shaping_queue_create))
        .route(
            "/firewall/shaper/queues/{name}/delete",
            post(shaping_queue_delete),
        )
        .route("/firewall/shaper/policies", post(shaping_policy_create))
        .route(
            "/firewall/shaper/policies/{name}/delete",
            post(shaping_policy_delete),
        )
        .route(
            "/firewall/nat/settings",
            get(nat_settings_page).post(nat_settings_save),
        )
        .route("/firewall/nat/one_to_one", post(one_to_one_create))
        .route(
            "/firewall/nat/one_to_one/{id}/delete",
            post(one_to_one_delete),
        )
        .route("/firewall/nat/nptv6", post(nptv6_create))
        .route("/firewall/nat/nptv6/{id}/delete", post(nptv6_delete))
}

// ------------------------------------------------------------------ parse helpers

fn opt_string(form: &HashMap<String, String>, key: &str) -> Option<String> {
    let value = form_field(form, key);
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

fn opt_u32_field(
    form: &HashMap<String, String>,
    key: &str,
    label: &str,
) -> Result<Option<u32>, ApiError> {
    let value = form_field(form, key);
    if value.is_empty() {
        return Ok(None);
    }
    value
        .parse::<u32>()
        .map(Some)
        .map_err(|_| ApiError::bad_request(format!("{label} must be a non-negative integer")))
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

fn parse_outbound_mode(input: &str) -> Result<OutboundNatMode, ApiError> {
    match input {
        "manual" | "" => Ok(OutboundNatMode::Manual),
        "automatic" => Ok(OutboundNatMode::Automatic),
        "hybrid" => Ok(OutboundNatMode::Hybrid),
        "disabled" => Ok(OutboundNatMode::Disabled),
        other => Err(ApiError::bad_request(format!(
            "invalid outbound NAT mode: {other}"
        ))),
    }
}

fn parse_address_parts(kind: &str, value: &str) -> Result<AddressSpec, ApiError> {
    let value = value.trim();
    match kind {
        "any" | "" => Ok(AddressSpec::Any),
        "host" => {
            if value.is_empty() {
                return Err(ApiError::bad_request("host address is required"));
            }
            Ok(AddressSpec::Host(value.to_string()))
        }
        "network" => {
            if value.is_empty() {
                return Err(ApiError::bad_request("network address is required"));
            }
            Ok(AddressSpec::Network(value.to_string()))
        }
        "alias" => {
            if value.is_empty() {
                return Err(ApiError::bad_request("alias name is required"));
            }
            Ok(AddressSpec::Alias(value.to_string()))
        }
        "interface" => {
            if value.is_empty() {
                return Err(ApiError::bad_request("interface name is required"));
            }
            Ok(AddressSpec::Interface(value.to_string()))
        }
        other => Err(ApiError::bad_request(format!(
            "invalid address type: {other}"
        ))),
    }
}

fn parse_address_spec(
    form: &HashMap<String, String>,
    prefix: &str,
) -> Result<AddressSpec, ApiError> {
    let kind = form_field(form, &format!("{prefix}_type"));
    let value = form_field(form, &format!("{prefix}_value"));
    parse_address_parts(kind, value)
}

fn address_display(spec: &AddressSpec) -> String {
    match spec {
        AddressSpec::Any => "any".into(),
        AddressSpec::Host(v) => v.clone(),
        AddressSpec::Network(v) => v.clone(),
        AddressSpec::Alias(v) => format!("<{v}>"),
        AddressSpec::Interface(v) => format!("({v})"),
    }
}

fn parse_rate(form: &HashMap<String, String>) -> Result<Option<RateSpec>, ApiError> {
    let count = form_field(form, "rate_count");
    let seconds = form_field(form, "rate_seconds");
    if count.is_empty() && seconds.is_empty() {
        return Ok(None);
    }
    if count.is_empty() || seconds.is_empty() {
        return Err(ApiError::bad_request(
            "both rate count and rate seconds are required when a rate is set",
        ));
    }
    let count: u32 = count
        .parse()
        .map_err(|_| ApiError::bad_request("rate count must be a non-negative integer"))?;
    let seconds: u32 = seconds
        .parse()
        .map_err(|_| ApiError::bad_request("rate seconds must be a non-negative integer"))?;
    Ok(Some(RateSpec { count, seconds }))
}

fn parse_state_limiter_form(form: &HashMap<String, String>) -> Result<StateLimiter, ApiError> {
    Ok(StateLimiter {
        name: form_required(form, "name", "Limiter name")?,
        id: form_u8(form, "id", "Limiter id")?,
        limit: form_u32(form, "limit", "State limit")?,
        rate: parse_rate(form)?,
        description: form_field(form, "description").to_string(),
    })
}

fn parse_source_limiter_form(form: &HashMap<String, String>) -> Result<SourceLimiter, ApiError> {
    Ok(SourceLimiter {
        name: form_required(form, "name", "Limiter name")?,
        id: form_u8(form, "id", "Limiter id")?,
        entries: form_u32(form, "entries", "Source entries")?,
        limit: form_u32(form, "limit", "States per entry")?,
        rate: parse_rate(form)?,
        inet_mask: opt_u8_field(form, "inet_mask", "IPv4 mask")?,
        inet6_mask: opt_u8_field(form, "inet6_mask", "IPv6 mask")?,
        description: form_field(form, "description").to_string(),
    })
}

fn parse_shaping_scope(raw: &str) -> Result<ShapingScope, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "overall" => Ok(ShapingScope::Overall),
        "group" => Ok(ShapingScope::Group),
        "user" => Ok(ShapingScope::User),
        "device" => Ok(ShapingScope::Device),
        other => Err(ApiError::bad_request(format!(
            "invalid shaping policy scope: {other}"
        ))),
    }
}

fn parse_shaping_queue_form(form: &HashMap<String, String>) -> Result<TrafficQueue, ApiError> {
    Ok(TrafficQueue {
        name: form_required(form, "name", "Queue name")?,
        interface: form_field(form, "interface").to_string(),
        parent: opt_string(form, "parent"),
        bandwidth_kbit: form_u32(form, "bandwidth_kbit", "Bandwidth")?,
        min_kbit: opt_u32_field(form, "min_kbit", "Minimum bandwidth")?,
        max_kbit: opt_u32_field(form, "max_kbit", "Maximum bandwidth")?,
        burst_kbit: opt_u32_field(form, "burst_kbit", "Burst bandwidth")?,
        burst_ms: opt_u32_field(form, "burst_ms", "Burst duration")?,
        flows: opt_u32_field(form, "flows", "Flow limit")?,
        qlimit: opt_u32_field(form, "qlimit", "Queue limit")?,
        default: form_checkbox(form, "default"),
        description: form_field(form, "description").to_string(),
    })
}

fn parse_shaping_policy_form(form: &HashMap<String, String>) -> Result<ShapingPolicy, ApiError> {
    Ok(ShapingPolicy {
        name: form_required(form, "name", "Policy name")?,
        enabled: form_checkbox(form, "enabled"),
        scope: parse_shaping_scope(form_field(form, "scope"))?,
        target: form_field(form, "target").to_string(),
        sources: parse_lines(form_field(form, "sources")),
        interface: form_field(form, "interface").to_string(),
        parent: opt_string(form, "parent"),
        bandwidth_kbit: form_u32(form, "bandwidth_kbit", "Bandwidth")?,
        min_kbit: opt_u32_field(form, "min_kbit", "Minimum bandwidth")?,
        max_kbit: opt_u32_field(form, "max_kbit", "Maximum bandwidth")?,
        burst_kbit: opt_u32_field(form, "burst_kbit", "Burst bandwidth")?,
        burst_ms: opt_u32_field(form, "burst_ms", "Burst duration")?,
        priority: opt_u8_field(form, "priority", "Priority")?,
        delay_ms: opt_u32_field(form, "delay_ms", "Delay")?,
        description: form_field(form, "description").to_string(),
    })
}

fn parse_one_to_one_form(form: &HashMap<String, String>, id: Id) -> Result<OneToOneNat, ApiError> {
    Ok(OneToOneNat {
        id,
        enabled: form_checkbox(form, "enabled"),
        interface: opt_string(form, "interface"),
        source: parse_address_spec(form, "source")?,
        target: parse_address_spec(form, "target")?,
        description: form_field(form, "description").to_string(),
    })
}

fn parse_nptv6_form(form: &HashMap<String, String>, id: Id) -> Result<Nptv6Rule, ApiError> {
    Ok(Nptv6Rule {
        id,
        enabled: form_checkbox(form, "enabled"),
        interface: opt_string(form, "interface"),
        internal: parse_address_spec(form, "internal")?,
        external: parse_address_spec(form, "external")?,
        description: form_field(form, "description").to_string(),
    })
}

fn interface_names(state: &AppState) -> Vec<String> {
    state.config_read(super::configured_device_names)
}

// ------------------------------------------------------------------ shaper

#[derive(Template)]
#[template(path = "firewall_shaper.html")]
struct ShaperTemplate {
    common: super::PageCommon,
    enabled: bool,
    state_rows: Vec<StateLimiterRow>,
    source_rows: Vec<SourceLimiterRow>,
    class_rows: Vec<ShaperClassRow>,
    queue_rows: Vec<ShaperQueueRow>,
    policy_rows: Vec<ShaperPolicyRow>,
}

struct ShaperQueueRow {
    name: String,
    interface: String,
    parent: String,
    bandwidth_kbit: u32,
    min_kbit: String,
    max_kbit: String,
    burst: String,
    flows: String,
    qlimit: String,
    default: bool,
    description: String,
}

struct ShaperPolicyRow {
    name: String,
    queue_name: String,
    enabled: bool,
    scope: String,
    target: String,
    sources: String,
    interface: String,
    parent: String,
    bandwidth_kbit: u32,
    min_kbit: String,
    max_kbit: String,
    burst: String,
    priority: String,
    delay_ms: String,
    description: String,
}

struct ShaperClassRow {
    name: String,
    priority: u8,
    delay_ms: String,
    description: String,
}

struct StateLimiterRow {
    name: String,
    id: u8,
    limit: u32,
    rate: String,
    description: String,
}

struct SourceLimiterRow {
    name: String,
    id: u8,
    entries: u32,
    limit: u32,
    rate: String,
    inet_mask: String,
    inet6_mask: String,
    description: String,
}

fn rate_display(rate: &Option<RateSpec>) -> String {
    match rate {
        Some(rate) => format!("{} / {}s", rate.count, rate.seconds),
        None => String::new(),
    }
}

async fn shaper_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/firewall/shaper",
        "Traffic Shaping",
        flash.as_ref(),
    );
    let shaping = state.config_read(|c| c.firewall.traffic_shaping.clone());
    let state_rows = shaping
        .state_limiters
        .iter()
        .map(|l| StateLimiterRow {
            name: l.name.clone(),
            id: l.id,
            limit: l.limit,
            rate: rate_display(&l.rate),
            description: l.description.clone(),
        })
        .collect();
    let source_rows = shaping
        .source_limiters
        .iter()
        .map(|l| SourceLimiterRow {
            name: l.name.clone(),
            id: l.id,
            entries: l.entries,
            limit: l.limit,
            rate: rate_display(&l.rate),
            inet_mask: l.inet_mask.map(|v| v.to_string()).unwrap_or_default(),
            inet6_mask: l.inet6_mask.map(|v| v.to_string()).unwrap_or_default(),
            description: l.description.clone(),
        })
        .collect();
    let class_rows = shaping
        .classes
        .iter()
        .map(|c| ShaperClassRow {
            name: c.name.clone(),
            priority: c.priority,
            delay_ms: c.delay_ms.map(|v| v.to_string()).unwrap_or_default(),
            description: c.description.clone(),
        })
        .collect();
    let burst_display = |kbit: Option<u32>, ms: Option<u32>| match (kbit, ms) {
        (Some(kbit), Some(ms)) => format!("{kbit} kbit/s / {ms} ms"),
        _ => String::new(),
    };
    let queue_rows = shaping
        .queues
        .iter()
        .map(|q| ShaperQueueRow {
            name: q.name.clone(),
            interface: q.interface.clone(),
            parent: q.parent.clone().unwrap_or_default(),
            bandwidth_kbit: q.bandwidth_kbit,
            min_kbit: q.min_kbit.map(|v| v.to_string()).unwrap_or_default(),
            max_kbit: q.max_kbit.map(|v| v.to_string()).unwrap_or_default(),
            burst: burst_display(q.burst_kbit, q.burst_ms),
            flows: q.flows.map(|v| v.to_string()).unwrap_or_default(),
            qlimit: q.qlimit.map(|v| v.to_string()).unwrap_or_default(),
            default: q.default,
            description: q.description.clone(),
        })
        .collect();
    let policy_rows = shaping
        .policies
        .iter()
        .map(|p| ShaperPolicyRow {
            name: p.name.clone(),
            queue_name: p.queue_name(),
            enabled: p.enabled,
            scope: p.scope.as_str().to_string(),
            target: p.target.clone(),
            sources: p.sources.join(", "),
            interface: p.interface.clone(),
            parent: p.parent.clone().unwrap_or_default(),
            bandwidth_kbit: p.bandwidth_kbit,
            min_kbit: p.min_kbit.map(|v| v.to_string()).unwrap_or_default(),
            max_kbit: p.max_kbit.map(|v| v.to_string()).unwrap_or_default(),
            burst: burst_display(p.burst_kbit, p.burst_ms),
            priority: p.priority.map(|v| v.to_string()).unwrap_or_default(),
            delay_ms: p.delay_ms.map(|v| v.to_string()).unwrap_or_default(),
            description: p.description.clone(),
        })
        .collect();
    render_template(
        StatusCode::OK,
        &ShaperTemplate {
            common,
            enabled: shaping.enabled,
            state_rows,
            source_rows,
            class_rows,
            queue_rows,
            policy_rows,
        },
    )
}

async fn shaper_settings_save(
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
            "shaper.settings.update",
            "shaper",
            None,
            |cfg| {
                cfg.firewall.traffic_shaping.enabled = enabled;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/shaper",
            "success",
            "Traffic shaping settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn state_limiter_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let limiter = parse_state_limiter_form(&form)?;
        let name = limiter.name.clone();
        state.mutate_config(
            actor.actor_name(),
            "shaper.state_limiter.create",
            &name,
            None,
            |cfg| {
                if cfg
                    .firewall
                    .traffic_shaping
                    .state_limiters
                    .iter()
                    .any(|l| l.name == limiter.name)
                {
                    return Err(ApiError::conflict(format!(
                        "state limiter `{}` already exists",
                        limiter.name
                    )));
                }
                cfg.firewall
                    .traffic_shaping
                    .state_limiters
                    .push(limiter.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/shaper",
            "success",
            &format!("State limiter `{name}` created."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn state_limiter_delete(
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
            "shaper.state_limiter.delete",
            &target,
            None,
            |cfg| {
                let pos = cfg
                    .firewall
                    .traffic_shaping
                    .state_limiters
                    .iter()
                    .position(|l| l.name == target)
                    .ok_or_else(|| {
                        ApiError::not_found(format!("state limiter `{target}` not found"))
                    })?;
                cfg.firewall.traffic_shaping.state_limiters.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/shaper",
            "success",
            &format!("State limiter `{name}` deleted."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn source_limiter_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let limiter = parse_source_limiter_form(&form)?;
        let name = limiter.name.clone();
        state.mutate_config(
            actor.actor_name(),
            "shaper.source_limiter.create",
            &name,
            None,
            |cfg| {
                if cfg
                    .firewall
                    .traffic_shaping
                    .source_limiters
                    .iter()
                    .any(|l| l.name == limiter.name)
                {
                    return Err(ApiError::conflict(format!(
                        "source limiter `{}` already exists",
                        limiter.name
                    )));
                }
                cfg.firewall
                    .traffic_shaping
                    .source_limiters
                    .push(limiter.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/shaper",
            "success",
            &format!("Source limiter `{name}` created."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn source_limiter_delete(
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
            "shaper.source_limiter.delete",
            &target,
            None,
            |cfg| {
                let pos = cfg
                    .firewall
                    .traffic_shaping
                    .source_limiters
                    .iter()
                    .position(|l| l.name == target)
                    .ok_or_else(|| {
                        ApiError::not_found(format!("source limiter `{target}` not found"))
                    })?;
                cfg.firewall.traffic_shaping.source_limiters.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/shaper",
            "success",
            &format!("Source limiter `{name}` deleted."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn shaper_class_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let class = ShaperClass {
            name: form_required(&form, "name", "Class name")?,
            priority: form_u8(&form, "priority", "Priority")?,
            delay_ms: match form_field(&form, "delay_ms") {
                "" => None,
                raw => Some(
                    raw.parse::<u32>()
                        .map_err(|_| ApiError::bad_request("Delay must be 0..65535 ms"))?,
                ),
            },
            description: form_field(&form, "description").to_string(),
        };
        let name = class.name.clone();
        state.mutate_config(
            actor.actor_name(),
            "shaper.class.create",
            &name,
            None,
            |cfg| {
                if cfg
                    .firewall
                    .traffic_shaping
                    .classes
                    .iter()
                    .any(|c| c.name.eq_ignore_ascii_case(&class.name))
                {
                    return Err(ApiError::conflict(format!(
                        "traffic shaping class `{}` already exists",
                        class.name
                    )));
                }
                cfg.firewall.traffic_shaping.classes.push(class.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/shaper",
            "success",
            &format!("Traffic shaping class `{name}` created."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn shaper_class_delete(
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
            "shaper.class.delete",
            &target,
            None,
            |cfg| {
                if cfg
                    .firewall
                    .rules
                    .iter()
                    .any(|r| r.enabled && r.shaper_class.as_deref() == Some(target.as_str()))
                {
                    return Err(ApiError::conflict(format!(
                        "traffic shaping class `{target}` is still referenced by a firewall rule"
                    )));
                }
                let pos = cfg
                    .firewall
                    .traffic_shaping
                    .classes
                    .iter()
                    .position(|c| c.name == target)
                    .ok_or_else(|| {
                        ApiError::not_found(format!("traffic shaping class `{target}` not found"))
                    })?;
                cfg.firewall.traffic_shaping.classes.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/shaper",
            "success",
            &format!("Traffic shaping class `{name}` deleted."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn shaping_queue_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let queue = parse_shaping_queue_form(&form)?;
        let name = queue.name.clone();
        state.mutate_config(
            actor.actor_name(),
            "shaper.queue.create",
            &name,
            None,
            |cfg| {
                let shaping = &mut cfg.firewall.traffic_shaping;
                if shaping
                    .queues
                    .iter()
                    .any(|q| q.name.eq_ignore_ascii_case(&queue.name))
                    || shaping
                        .policies
                        .iter()
                        .any(|p| p.queue_name().eq_ignore_ascii_case(&queue.name))
                {
                    return Err(ApiError::conflict(format!(
                        "bandwidth queue `{}` already exists",
                        queue.name
                    )));
                }
                shaping.queues.push(queue.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/shaper",
            "success",
            &format!("Bandwidth queue `{name}` created."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn shaping_queue_delete(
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
            "shaper.queue.delete",
            &target,
            None,
            |cfg| {
                if cfg
                    .firewall
                    .rules
                    .iter()
                    .any(|r| r.queue.as_deref() == Some(target.as_str()))
                {
                    return Err(ApiError::conflict(format!(
                        "bandwidth queue `{target}` is still referenced by a firewall rule"
                    )));
                }
                let pos = cfg
                    .firewall
                    .traffic_shaping
                    .queues
                    .iter()
                    .position(|q| q.name == target)
                    .ok_or_else(|| {
                        ApiError::not_found(format!("bandwidth queue `{target}` not found"))
                    })?;
                cfg.firewall.traffic_shaping.queues.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/shaper",
            "success",
            &format!("Bandwidth queue `{name}` deleted."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn shaping_policy_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let policy = parse_shaping_policy_form(&form)?;
        let name = policy.name.clone();
        state.mutate_config(
            actor.actor_name(),
            "shaper.policy.create",
            &name,
            None,
            |cfg| {
                let shaping = &mut cfg.firewall.traffic_shaping;
                if shaping
                    .policies
                    .iter()
                    .any(|p| p.name.eq_ignore_ascii_case(&policy.name))
                {
                    return Err(ApiError::conflict(format!(
                        "shaping policy `{}` already exists",
                        policy.name
                    )));
                }
                shaping.policies.push(policy.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/shaper",
            "success",
            &format!("Shaping policy `{name}` created."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn shaping_policy_delete(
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
            "shaper.policy.delete",
            &target,
            None,
            |cfg| {
                let generated = cfg
                    .firewall
                    .traffic_shaping
                    .policies
                    .iter()
                    .find(|p| p.name == target)
                    .map(|p| p.queue_name())
                    .ok_or_else(|| {
                        ApiError::not_found(format!("shaping policy `{target}` not found"))
                    })?;
                if cfg
                    .firewall
                    .rules
                    .iter()
                    .any(|r| r.queue.as_deref() == Some(generated.as_str()))
                {
                    return Err(ApiError::conflict(format!(
                        "shaping policy `{target}` generates queue `{generated}` which is still referenced by a firewall rule"
                    )));
                }
                let pos = cfg
                    .firewall
                    .traffic_shaping
                    .policies
                    .iter()
                    .position(|p| p.name == target)
                    .ok_or_else(|| {
                        ApiError::not_found(format!("shaping policy `{target}` not found"))
                    })?;
                cfg.firewall.traffic_shaping.policies.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/shaper",
            "success",
            &format!("Shaping policy `{name}` deleted."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ NAT settings

#[derive(Template)]
#[template(path = "firewall_nat_settings.html")]
struct NatSettingsTemplate {
    common: super::PageCommon,
    mode: String,
    one_rows: Vec<OneToOneRow>,
    npt_rows: Vec<Nptv6Row>,
    interface_options: Vec<super::InterfaceOption>,
}

struct OneToOneRow {
    id: String,
    enabled: bool,
    interface: String,
    source: String,
    target: String,
    description: String,
}

struct Nptv6Row {
    id: String,
    enabled: bool,
    interface: String,
    internal: String,
    external: String,
    description: String,
}

async fn nat_settings_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/firewall/nat/settings",
        "NAT Settings",
        flash.as_ref(),
    );
    let (mode, one_to_one, nptv6) =
        state.config_read(|c| (c.nat.mode, c.nat.one_to_one.clone(), c.nat.nptv6.clone()));
    let one_rows = one_to_one
        .iter()
        .map(|r| OneToOneRow {
            id: r.id.to_string(),
            enabled: r.enabled,
            interface: r.interface.clone().unwrap_or_default(),
            source: address_display(&r.source),
            target: address_display(&r.target),
            description: r.description.clone(),
        })
        .collect();
    let npt_rows = nptv6
        .iter()
        .map(|r| Nptv6Row {
            id: r.id.to_string(),
            enabled: r.enabled,
            interface: r.interface.clone().unwrap_or_default(),
            internal: address_display(&r.internal),
            external: address_display(&r.external),
            description: r.description.clone(),
        })
        .collect();
    let devices = interface_names(&state);
    let interface_options = super::interface_options(&devices, &[]);
    render_template(
        StatusCode::OK,
        &NatSettingsTemplate {
            common,
            mode: mode.as_str().to_string(),
            one_rows,
            npt_rows,
            interface_options,
        },
    )
}

async fn nat_settings_save(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let mode = parse_outbound_mode(form_field(&form, "mode"))?;
        state.mutate_config(
            actor.actor_name(),
            "nat.settings.update",
            "nat",
            None,
            |cfg| {
                cfg.nat.mode = mode;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/nat/settings",
            "success",
            "NAT settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn one_to_one_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let rule = parse_one_to_one_form(&form, Id::new())?;
        let id = rule.id.to_string();
        state.mutate_config(
            actor.actor_name(),
            "nat.one_to_one.create",
            &id,
            None,
            |cfg| {
                cfg.nat.one_to_one.push(rule.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/nat/settings",
            "success",
            "1:1 NAT rule created.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn one_to_one_delete(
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
            "nat.one_to_one.delete",
            &target,
            None,
            |cfg| {
                let pos = cfg
                    .nat
                    .one_to_one
                    .iter()
                    .position(|r| r.id.as_str() == target)
                    .ok_or_else(|| {
                        ApiError::not_found(format!("1:1 NAT rule `{target}` not found"))
                    })?;
                cfg.nat.one_to_one.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/nat/settings",
            "success",
            "1:1 NAT rule deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn nptv6_create(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let rule = parse_nptv6_form(&form, Id::new())?;
        let id = rule.id.to_string();
        state.mutate_config(actor.actor_name(), "nat.nptv6.create", &id, None, |cfg| {
            cfg.nat.nptv6.push(rule.clone());
            Ok(())
        })?;
        Ok(redirect_flash(
            "/firewall/nat/settings",
            "success",
            "NPTv6 rule created.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn nptv6_delete(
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
            "nat.nptv6.delete",
            &target,
            None,
            |cfg| {
                let pos = cfg
                    .nat
                    .nptv6
                    .iter()
                    .position(|r| r.id.as_str() == target)
                    .ok_or_else(|| {
                        ApiError::not_found(format!("NPTv6 rule `{target}` not found"))
                    })?;
                cfg.nat.nptv6.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/firewall/nat/settings",
            "success",
            "NPTv6 rule deleted.",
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
    fn address_spec_parser_matches_endpoint_form_convention() {
        assert_eq!(parse_address_parts("any", "").unwrap(), AddressSpec::Any);
        assert_eq!(
            parse_address_parts("host", " 192.0.2.10 ").unwrap(),
            AddressSpec::Host("192.0.2.10".into())
        );
        assert_eq!(
            parse_address_parts("network", "2001:db8::/64").unwrap(),
            AddressSpec::Network("2001:db8::/64".into())
        );
        assert_eq!(
            parse_address_parts("alias", "LAN_NET").unwrap(),
            AddressSpec::Alias("LAN_NET".into())
        );
        assert_eq!(
            parse_address_parts("interface", "em1").unwrap(),
            AddressSpec::Interface("em1".into())
        );
        assert!(parse_address_parts("host", "").is_err());
        assert!(parse_address_parts("network", " ").is_err());
        assert!(parse_address_parts("bogus", "x").is_err());
        assert_eq!(address_display(&AddressSpec::Alias("WEB".into())), "<WEB>");
        assert_eq!(
            address_display(&AddressSpec::Interface("em1".into())),
            "(em1)"
        );

        let f = form(&[("source_type", "host"), ("source_value", "10.0.0.5")]);
        assert_eq!(
            parse_address_spec(&f, "source").unwrap(),
            AddressSpec::Host("10.0.0.5".into())
        );
    }

    #[test]
    fn outbound_mode_parser_accepts_all_modes() {
        assert_eq!(
            parse_outbound_mode("manual").unwrap(),
            OutboundNatMode::Manual
        );
        assert_eq!(parse_outbound_mode("").unwrap(), OutboundNatMode::Manual);
        assert_eq!(
            parse_outbound_mode("automatic").unwrap(),
            OutboundNatMode::Automatic
        );
        assert_eq!(
            parse_outbound_mode("hybrid").unwrap(),
            OutboundNatMode::Hybrid
        );
        assert_eq!(
            parse_outbound_mode("disabled").unwrap(),
            OutboundNatMode::Disabled
        );
        assert!(parse_outbound_mode("bogus").is_err());
    }

    #[test]
    fn rate_parser_requires_both_parts_when_present() {
        assert_eq!(parse_rate(&form(&[])).unwrap(), None);
        assert_eq!(
            parse_rate(&form(&[("rate_count", "10"), ("rate_seconds", "2")])).unwrap(),
            Some(RateSpec {
                count: 10,
                seconds: 2
            })
        );
        assert!(parse_rate(&form(&[("rate_count", "10")])).is_err());
        assert!(parse_rate(&form(&[("rate_seconds", "2")])).is_err());
        assert!(parse_rate(&form(&[("rate_count", "x"), ("rate_seconds", "2")])).is_err());
    }

    #[test]
    fn limiter_form_builders_parse_optional_fields() {
        let state = parse_state_limiter_form(&form(&[
            ("name", "web_limit"),
            ("id", "3"),
            ("limit", "500"),
            ("rate_count", "25"),
            ("rate_seconds", "1"),
            ("description", "web"),
        ]))
        .unwrap();
        assert_eq!(
            state,
            StateLimiter {
                name: "web_limit".into(),
                id: 3,
                limit: 500,
                rate: Some(RateSpec {
                    count: 25,
                    seconds: 1
                }),
                description: "web".into(),
            }
        );
        assert!(parse_state_limiter_form(&form(&[("name", "x")])).is_err());

        let source = parse_source_limiter_form(&form(&[
            ("name", "per_host"),
            ("id", "4"),
            ("entries", "1000"),
            ("limit", "50"),
            ("inet_mask", "24"),
            ("inet6_mask", ""),
            ("description", ""),
        ]))
        .unwrap();
        assert_eq!(source.entries, 1000);
        assert_eq!(source.limit, 50);
        assert_eq!(source.inet_mask, Some(24));
        assert_eq!(source.inet6_mask, None);
        assert_eq!(source.rate, None);
        assert!(parse_source_limiter_form(&form(&[("name", "x"), ("id", "1")])).is_err());
    }

    #[test]
    fn nat_rule_form_builders_parse_specs_and_interface() {
        let id = Id::new();
        let one = parse_one_to_one_form(
            &form(&[
                ("source_type", "network"),
                ("source_value", "10.0.0.0/24"),
                ("target_type", "network"),
                ("target_value", "198.51.100.0/24"),
                ("interface", "em1"),
                ("description", "mail"),
                ("enabled", "1"),
            ]),
            id.clone(),
        )
        .unwrap();
        assert_eq!(one.id, id);
        assert_eq!(one.interface.as_deref(), Some("em1"));
        assert_eq!(one.source, AddressSpec::Network("10.0.0.0/24".into()));
        assert_eq!(one.target, AddressSpec::Network("198.51.100.0/24".into()));
        assert!(one.enabled);

        let npt = parse_nptv6_form(
            &form(&[
                ("internal_type", "network"),
                ("internal_value", "2001:db8:1::/48"),
                ("external_type", "network"),
                ("external_value", "2001:db8:2::/48"),
                ("interface", ""),
            ]),
            Id::new(),
        )
        .unwrap();
        assert_eq!(npt.interface, None);
        assert_eq!(npt.internal, AddressSpec::Network("2001:db8:1::/48".into()));
        assert_eq!(npt.external, AddressSpec::Network("2001:db8:2::/48".into()));
        assert!(!npt.enabled);
    }
}
