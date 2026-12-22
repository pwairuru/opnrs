//! Additional native service UIs: ACME, DDNS, captive portal, pflow, syslog
//! and monitoring/alerts.

use super::{
    common_for, form_checkbox, form_field, form_opt_u16, form_required, form_u16, form_u32,
    parse_csv_or_lines, parse_form, parse_lines, redirect_flash, render_template, ui_error,
    ui_result, verify_form, Flash, FormData,
};
use crate::auth::AuthActor;
use crate::error::ApiError;
use crate::redaction::redact_url_for_display;
use crate::state::{AppState, REDACTED};
use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Router};
use opnrs_auth::{LdapConfig, RadiusConfig};
use opnrs_core::exec::CommandSpec;
use opnrs_core::{AuditOutcome, Id};
use opnrs_runtime::MetricPoint;
use opnrs_services::acme::{AcmeAuthority, AcmeDomain};
use opnrs_services::captiveportal::{
    bypass_entry_active, BypassKind, PortalAuthMode, PortalBypassEntry, PortalLayout,
    PortalTemplateConfig, PortalVoucher,
};
use opnrs_services::ddns::{self, DdnsProvider, DdnsService, HttpMethod, TsigAlgorithm};
use opnrs_services::monitor::{AlertMetric, AlertRule, AlertSeverity, SmtpConfig, WebhookTarget};
use opnrs_services::pflow::{PflowConfig, PflowProtocol};
use opnrs_services::syslog::{SyslogProtocol, SyslogServer};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/system/acme", get(acme_page))
        .route("/system/acme/settings", post(acme_settings))
        .route("/system/acme/authorities", post(acme_authority_add))
        .route(
            "/system/acme/authorities/{id}/delete",
            post(acme_authority_delete),
        )
        .route("/system/acme/domains", post(acme_domain_add))
        .route("/system/acme/domains/{id}/delete", post(acme_domain_delete))
        .route("/system/acme/issue/{handle}", post(acme_issue))
        .route("/services/ddns", get(ddns_page))
        .route("/services/ddns/settings", post(ddns_settings))
        .route("/services/ddns/services", post(ddns_service_add))
        .route(
            "/services/ddns/services/{id}/delete",
            post(ddns_service_delete),
        )
        .route("/services/ddns/update", post(ddns_update_now))
        .route("/services/captiveportal", get(cp_page))
        .route("/services/captiveportal/settings", post(cp_settings))
        .route("/services/captiveportal/vouchers", post(cp_vouchers))
        .route(
            "/services/captiveportal/vouchers/{id}/delete",
            post(cp_voucher_delete),
        )
        .route("/services/captiveportal/bypass", post(cp_bypass_add))
        .route(
            "/services/captiveportal/bypass/{id}/delete",
            post(cp_bypass_delete),
        )
        .route(
            "/services/captiveportal/sessions/{id}/delete",
            post(cp_session_delete),
        )
        .route("/services/pflow", get(pflow_page))
        .route("/services/pflow/settings", post(pflow_settings))
        .route("/system/syslog", get(syslog_page))
        .route("/system/syslog/settings", post(syslog_settings))
        .route("/system/syslog/servers", post(syslog_server_add))
        .route(
            "/system/syslog/servers/{idx}/delete",
            post(syslog_server_delete),
        )
        .route("/status/monitoring", get(monitor_page))
        .route("/status/monitoring/settings", post(monitor_settings))
        .route("/status/monitoring/rules", post(monitor_rule_add))
        .route(
            "/status/monitoring/rules/{id}/delete",
            post(monitor_rule_delete),
        )
        .route("/status/monitoring/webhooks", post(monitor_webhook_add))
        .route(
            "/status/monitoring/webhooks/{id}/delete",
            post(monitor_webhook_delete),
        )
        .route("/status/monitoring/test-notify", post(monitor_test_notify))
}

// ------------------------------------------------------------------ helpers

fn format_unix(ts: u64) -> String {
    chrono::DateTime::from_timestamp(ts as i64, 0)
        .map(|d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| ts.to_string())
}

fn format_unix_with_raw(ts: u64) -> String {
    format!("{} ({ts})", format_unix(ts))
}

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

fn parse_opt_u64(form: &FormData, key: &str, label: &str) -> Result<Option<u64>, ApiError> {
    let value = form_field(form, key);
    if value.is_empty() {
        return Ok(None);
    }
    value
        .parse::<u64>()
        .map(Some)
        .map_err(|_| ApiError::bad_request(format!("{label} must be a non-negative integer")))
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

// ------------------------------------------------------------------ ACME

struct AcmeAuthorityRow {
    id: String,
    name: String,
    api_url: String,
    account_key_path: String,
    contact: String,
}

struct AcmeDomainRow {
    id: String,
    handle: String,
    domain: String,
    alternative_names: String,
    domain_key_path: String,
    certificate_path: String,
    full_chain_path: String,
    challenge_dir: String,
    profile: String,
    authority: String,
    enabled: bool,
    description: String,
    cert_path: String,
    cert_exists: bool,
}

struct AcmeIssueReport {
    command: String,
    handle: String,
    ok: bool,
    status: String,
    stdout: String,
    stderr: String,
}

#[derive(Template)]
#[template(path = "system_acme.html")]
struct AcmeTemplate {
    common: super::PageCommon,
    enabled: bool,
    challenge_dir: String,
    authorities: Vec<AcmeAuthorityRow>,
    domains: Vec<AcmeDomainRow>,
    report: Option<AcmeIssueReport>,
}

fn resolve_under_root(state: &AppState, path: &str) -> std::path::PathBuf {
    let trimmed = path.trim_start_matches('/');
    state.paths.root.join(trimmed)
}

fn cert_exists(state: &AppState, path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    std::fs::metadata(resolve_under_root(state, path)).is_ok() || std::fs::metadata(path).is_ok()
}

fn build_acme_template(
    state: &AppState,
    actor: &AuthActor,
    flash: Option<&Flash>,
    report: Option<AcmeIssueReport>,
) -> AcmeTemplate {
    let common = common_for(state, actor, "/system/acme", "ACME Certificates", flash);
    let acme = state.config().acme;
    let authorities = acme
        .authorities
        .iter()
        .map(|a| AcmeAuthorityRow {
            id: a.id.to_string(),
            name: a.name.clone(),
            api_url: a.api_url.clone(),
            account_key_path: a.account_key_path.clone(),
            contact: a.contact.join(", "),
        })
        .collect();
    let domains = acme
        .domains
        .iter()
        .map(|d| {
            let cert_path = if d.full_chain_path.is_empty() {
                d.certificate_path.clone()
            } else {
                d.full_chain_path.clone()
            };
            AcmeDomainRow {
                id: d.id.to_string(),
                handle: d.handle.clone(),
                domain: d.domain.clone().unwrap_or_else(|| d.handle.clone()),
                alternative_names: d.alternative_names.join(", "),
                domain_key_path: d.domain_key_path.clone(),
                certificate_path: d.certificate_path.clone(),
                full_chain_path: d.full_chain_path.clone(),
                challenge_dir: d.challenge_dir.clone().unwrap_or_default(),
                profile: d.profile.clone().unwrap_or_default(),
                authority: d.authority.clone().unwrap_or_default(),
                enabled: d.enabled,
                description: d.description.clone(),
                cert_exists: cert_exists(state, &cert_path),
                cert_path,
            }
        })
        .collect();
    AcmeTemplate {
        common,
        enabled: acme.enabled,
        challenge_dir: acme.challenge_dir.unwrap_or_default(),
        authorities,
        domains,
        report,
    }
}

async fn acme_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let tpl = build_acme_template(&state, &actor, flash.as_ref(), None);
    render_template(StatusCode::OK, &tpl)
}

async fn acme_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let enabled = form_checkbox(&form, "enabled");
        let challenge_dir = opt_trim(&form, "challenge_dir");
        state.mutate_config(
            actor.actor_name(),
            "acme.settings.update",
            "acme",
            None,
            |cfg| {
                cfg.acme.enabled = enabled;
                cfg.acme.challenge_dir = challenge_dir.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/system/acme",
            "success",
            "ACME settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn acme_authority_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let name = form_required(&form, "name", "Authority name")?;
        let entry = AcmeAuthority {
            id: Id::new(),
            name: name.clone(),
            api_url: form_required(&form, "api_url", "API URL")?,
            account_key_path: form_required(&form, "account_key_path", "Account key path")?,
            contact: parse_csv_or_lines(form_field(&form, "contact")),
        };
        state.mutate_config(
            actor.actor_name(),
            "acme.authority.create",
            &name,
            None,
            |cfg| {
                cfg.acme.authorities.push(entry.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/system/acme",
            "success",
            "ACME authority added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn acme_authority_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        state.mutate_config(
            actor.actor_name(),
            "acme.authority.delete",
            &id,
            None,
            |cfg| {
                let pos = cfg
                    .acme
                    .authorities
                    .iter()
                    .position(|a| a.id.as_str() == id)
                    .ok_or_else(|| ApiError::not_found("ACME authority not found"))?;
                cfg.acme.authorities.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/system/acme",
            "success",
            "ACME authority deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn acme_domain_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let handle = form_required(&form, "handle", "Domain handle")?;
        let entry = AcmeDomain {
            id: Id::new(),
            handle: handle.clone(),
            domain: opt_trim(&form, "domain"),
            alternative_names: parse_csv_or_lines(form_field(&form, "alternative_names")),
            domain_key_path: form_required(&form, "domain_key_path", "Domain key path")?,
            certificate_path: form_required(&form, "certificate_path", "Certificate path")?,
            full_chain_path: form_required(&form, "full_chain_path", "Full chain path")?,
            challenge_dir: opt_trim(&form, "challenge_dir"),
            profile: opt_trim(&form, "profile"),
            authority: opt_trim(&form, "authority"),
            enabled: form_checkbox(&form, "enabled"),
            description: form_field(&form, "description").to_string(),
        };
        state.mutate_config(
            actor.actor_name(),
            "acme.domain.create",
            &handle,
            None,
            |cfg| {
                cfg.acme.domains.push(entry.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/system/acme",
            "success",
            "ACME domain added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn acme_domain_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        state.mutate_config(actor.actor_name(), "acme.domain.delete", &id, None, |cfg| {
            let pos = cfg
                .acme
                .domains
                .iter()
                .position(|d| d.id.as_str() == id)
                .ok_or_else(|| ApiError::not_found("ACME domain not found"))?;
            cfg.acme.domains.remove(pos);
            Ok(())
        })?;
        Ok(redirect_flash(
            "/system/acme",
            "success",
            "ACME domain deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn acme_issue(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(handle): Path<String>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    if let Err(e) = verify_form(&actor, &form) {
        return ui_error(&state, Some(&actor), &e);
    }
    if let Err(e) = actor.require_admin() {
        return ui_error(&state, Some(&actor), &e);
    }
    let cfg = state.config().acme;
    if !cfg.enabled {
        return ui_error(
            &state,
            Some(&actor),
            &ApiError::bad_request("ACME is disabled"),
        );
    }
    let handle = handle.trim().to_string();
    if !cfg.domains.iter().any(|d| d.enabled && d.handle == handle) {
        return ui_error(
            &state,
            Some(&actor),
            &ApiError::not_found(format!("ACME domain handle `{handle}` not found")),
        );
    }
    let force = form_checkbox(&form, "force");
    let conf_path = state
        .paths
        .root
        .join("etc/opnrs/acme-client.conf")
        .to_string_lossy()
        .into_owned();
    let mut args: Vec<String> = Vec::new();
    if force {
        args.push("-F".into());
    }
    args.push("-f".into());
    args.push(conf_path);
    args.push(handle.clone());
    let spec = CommandSpec::new("acme-client").args(args);
    let command = spec.redacted();
    let st = state.clone();
    let exec_res = tokio::task::spawn_blocking(move || st.executor.execute(&spec)).await;
    let report = match exec_res {
        Err(e) => AcmeIssueReport {
            command,
            handle: handle.clone(),
            ok: false,
            status: "error".into(),
            stdout: String::new(),
            stderr: format!("acme-client task failed: {e}"),
        },
        Ok(Err(e)) => AcmeIssueReport {
            command,
            handle: handle.clone(),
            ok: false,
            status: "error".into(),
            stdout: String::new(),
            stderr: format!("acme-client failed: {e}"),
        },
        Ok(Ok(out)) => AcmeIssueReport {
            command,
            handle: handle.clone(),
            ok: out.success(),
            status: out.status.to_string(),
            stdout: out.stdout,
            stderr: out.stderr,
        },
    };
    state.audit_event(
        actor.actor_name(),
        "acme.issue",
        &handle,
        if report.ok {
            AuditOutcome::Success
        } else {
            AuditOutcome::Failure
        },
    );
    tracing::info!(
        actor = actor.actor_name(),
        handle = %handle,
        ok = report.ok,
        "ACME issue requested"
    );
    let tpl = build_acme_template(&state, &actor, None, Some(report));
    render_template(StatusCode::OK, &tpl)
}

// ------------------------------------------------------------------ DDNS

struct DdnsServiceRow {
    id: String,
    name: String,
    provider: String,
    details: String,
    secret_set: bool,
    enabled: bool,
    description: String,
}

struct DdnsStatusRow {
    name: String,
    ok: bool,
    address: String,
    message: String,
    updated_at: String,
}

#[derive(Template)]
#[template(path = "services_ddns.html")]
struct DdnsTemplate {
    common: super::PageCommon,
    enabled: bool,
    update_interval_secs: u32,
    services: Vec<DdnsServiceRow>,
    status: Vec<DdnsStatusRow>,
}

fn provider_name(provider: &DdnsProvider) -> &'static str {
    match provider {
        DdnsProvider::DynDns2 { .. } => "dyn_dns2",
        DdnsProvider::Http { .. } => "http",
        DdnsProvider::Rfc2136 { .. } => "rfc2136",
    }
}

fn service_details(provider: &DdnsProvider) -> (String, bool) {
    match provider {
        DdnsProvider::DynDns2 {
            server,
            hostname,
            username,
            password,
        } => (
            format!(
                "server={server}; hostname={hostname}; username={username}; password={}",
                if password.is_empty() {
                    "(none)".to_string()
                } else {
                    REDACTED.to_string()
                }
            ),
            !password.is_empty(),
        ),
        DdnsProvider::Http {
            update_url,
            method,
            username,
            password,
        } => {
            let set = password.as_deref().is_some_and(|p| !p.is_empty());
            (
                format!(
                    "url={}; method={}; username={}; password={}",
                    redact_url_for_display(update_url),
                    match method {
                        HttpMethod::Get => "get",
                        HttpMethod::Post => "post",
                    },
                    username.as_deref().unwrap_or("(none)"),
                    if set { REDACTED } else { "(none)" }
                ),
                set,
            )
        }
        DdnsProvider::Rfc2136 {
            server,
            port,
            zone,
            record,
            ttl,
            key_name,
            key_secret,
            key_algorithm,
        } => {
            let set = !key_secret.is_empty();
            (
                format!(
                    "server={server}:{port}; zone={zone}; record={record}; ttl={ttl}; key_name={key_name}; key_algorithm={}; key_secret={}",
                    key_algorithm.as_str(),
                    if set { REDACTED } else { "(none)" }
                ),
                set,
            )
        }
    }
}

fn parse_ddns_provider(raw: &str) -> Result<DdnsProviderKind, ApiError> {
    match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "dyn_dns2" | "dyndns2" | "dyn" => Ok(DdnsProviderKind::DynDns2),
        "http" => Ok(DdnsProviderKind::Http),
        "rfc2136" => Ok(DdnsProviderKind::Rfc2136),
        other => Err(ApiError::bad_request(format!(
            "invalid DDNS provider: {other}"
        ))),
    }
}

enum DdnsProviderKind {
    DynDns2,
    Http,
    Rfc2136,
}

fn parse_http_method(raw: &str) -> Result<HttpMethod, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "get" => Ok(HttpMethod::Get),
        "post" => Ok(HttpMethod::Post),
        other => Err(ApiError::bad_request(format!(
            "invalid HTTP method: {other}"
        ))),
    }
}

fn parse_tsig_algorithm(raw: &str) -> Result<TsigAlgorithm, ApiError> {
    match raw.trim().to_ascii_lowercase().replace('_', "-").as_str() {
        "" | "hmac-sha256" | "hmacsha256" | "sha256" => Ok(TsigAlgorithm::HmacSha256),
        "hmac-sha512" | "hmacsha512" | "sha512" => Ok(TsigAlgorithm::HmacSha512),
        other => Err(ApiError::bad_request(format!(
            "invalid TSIG algorithm: {other}"
        ))),
    }
}

fn build_ddns_template(state: &AppState, actor: &AuthActor, flash: Option<&Flash>) -> DdnsTemplate {
    let common = common_for(state, actor, "/services/ddns", "Dynamic DNS", flash);
    let cfg = state.config().ddns;
    let services = cfg
        .services
        .iter()
        .map(|s| {
            let (details, secret_set) = service_details(&s.provider);
            DdnsServiceRow {
                id: s.id.to_string(),
                name: s.name.clone(),
                provider: provider_name(&s.provider).to_string(),
                details,
                secret_set,
                enabled: s.enabled,
                description: s.description.clone(),
            }
        })
        .collect();
    let raw_status = state
        .ddns_status
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let status = raw_status
        .iter()
        .map(|v| DdnsStatusRow {
            name: v
                .get("name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            ok: v.get("ok").and_then(|x| x.as_bool()).unwrap_or(false),
            address: v
                .get("address")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            message: v
                .get("message")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            updated_at: match v.get("updated_at") {
                Some(serde_json::Value::Number(n)) => {
                    n.as_u64().map(format_unix).unwrap_or_default()
                }
                Some(serde_json::Value::String(s)) => s.clone(),
                _ => String::new(),
            },
        })
        .collect();
    DdnsTemplate {
        common,
        enabled: cfg.enabled,
        update_interval_secs: cfg.update_interval_secs,
        services,
        status,
    }
}

async fn ddns_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let tpl = build_ddns_template(&state, &actor, flash.as_ref());
    render_template(StatusCode::OK, &tpl)
}

async fn ddns_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let existing = state.config().ddns;
        let mut updated = existing.clone();
        updated.enabled = form_checkbox(&form, "enabled");
        updated.update_interval_secs = form_u32(&form, "update_interval_secs", "Update interval")?;
        ddns::preserve_ddns_secrets(&mut updated, &existing).map_err(ApiError::bad_request)?;
        let value = updated.clone();
        state.mutate_config(
            actor.actor_name(),
            "ddns.settings.update",
            "ddns",
            None,
            |cfg| {
                cfg.ddns = value.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/ddns",
            "success",
            "Dynamic DNS settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ddns_service_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Service name")?;
        let provider_raw = {
            let p = form_field(&form, "provider");
            if p.is_empty() {
                form_field(&form, "type")
            } else {
                p
            }
        };
        let provider = match parse_ddns_provider(provider_raw)? {
            DdnsProviderKind::DynDns2 => DdnsProvider::DynDns2 {
                server: form_required(&form, "server", "Server")?,
                hostname: form_required(&form, "hostname", "Hostname")?,
                username: form_required(&form, "username", "Username")?,
                password: {
                    let pw = raw_field(&form, "password").to_string();
                    if pw.is_empty() {
                        return Err(ApiError::bad_request("Password is required"));
                    }
                    pw
                },
            },
            DdnsProviderKind::Http => {
                let username = opt_trim(&form, "username");
                let password = {
                    let pw = raw_field(&form, "password");
                    if pw.is_empty() {
                        None
                    } else {
                        Some(pw.to_string())
                    }
                };
                DdnsProvider::Http {
                    update_url: form_required(&form, "update_url", "Update URL")?,
                    method: parse_http_method(form_field(&form, "method"))?,
                    username,
                    password,
                }
            }
            DdnsProviderKind::Rfc2136 => {
                let server: IpAddr = form_required(&form, "server", "Server")?
                    .parse()
                    .map_err(|_| ApiError::bad_request("invalid RFC 2136 server IP address"))?;
                let port = parse_default_u16(&form, "port", 53, "Port")?;
                let ttl = parse_default_u32(&form, "ttl", 300, "TTL")?;
                let key_secret = {
                    let secret = raw_field(&form, "key_secret").to_string();
                    if secret.is_empty() {
                        return Err(ApiError::bad_request("TSIG key secret is required"));
                    }
                    secret
                };
                DdnsProvider::Rfc2136 {
                    server,
                    port,
                    zone: form_required(&form, "zone", "Zone")?,
                    record: form_required(&form, "record", "Record")?,
                    ttl,
                    key_name: form_required(&form, "key_name", "Key name")?,
                    key_secret,
                    key_algorithm: parse_tsig_algorithm(form_field(&form, "key_algorithm"))?,
                }
            }
        };
        let service = DdnsService {
            id: Id::new(),
            name: name.clone(),
            enabled: form_checkbox(&form, "enabled"),
            description: form_field(&form, "description").to_string(),
            provider,
        };
        let existing = state.config().ddns;
        let mut updated = existing.clone();
        updated.services.push(service.clone());
        ddns::preserve_ddns_secrets(&mut updated, &existing).map_err(ApiError::bad_request)?;
        let target = name.clone();
        state.mutate_config(
            actor.actor_name(),
            "ddns.service.create",
            &target,
            None,
            |cfg| {
                cfg.ddns = updated.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/ddns",
            "success",
            &format!("Dynamic DNS service `{name}` added."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ddns_service_delete(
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
            "ddns.service.delete",
            &key,
            None,
            |cfg| {
                let pos = cfg
                    .ddns
                    .services
                    .iter()
                    .position(|s| s.id.as_str() == key)
                    .or_else(|| {
                        key.parse::<usize>()
                            .ok()
                            .filter(|idx| *idx < cfg.ddns.services.len())
                    })
                    .ok_or_else(|| ApiError::not_found("DDNS service not found"))?;
                cfg.ddns.services.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/ddns",
            "success",
            "Dynamic DNS service deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn ddns_update_now(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    if let Err(e) = verify_form(&actor, &form) {
        return ui_error(&state, Some(&actor), &e);
    }
    if let Err(e) = actor.require_write() {
        return ui_error(&state, Some(&actor), &e);
    }
    if !state.config_read(|cfg| cfg.ddns.enabled) {
        return ui_error(
            &state,
            Some(&actor),
            &ApiError::bad_request("dynamic DNS is disabled"),
        );
    }
    let results = crate::ddns_runtime::update_all(&state, None).await;
    let total = results.len();
    let succeeded = results
        .iter()
        .filter(|r| r.get("ok").and_then(|v| v.as_bool()) == Some(true))
        .count();
    tracing::info!(
        actor = actor.actor_name(),
        total,
        succeeded,
        "dynamic DNS update requested from UI"
    );
    let (kind, message) = if total == 0 {
        (
            "warning",
            "No enabled dynamic DNS services were updated.".to_string(),
        )
    } else if succeeded == total {
        (
            "success",
            format!("Dynamic DNS update completed: {succeeded}/{total} service(s) succeeded."),
        )
    } else {
        (
            "danger",
            format!("Dynamic DNS update finished: {succeeded}/{total} service(s) succeeded."),
        )
    };
    redirect_flash("/services/ddns", kind, &message)
}

// ------------------------------------------------------------------ Captive portal

struct CpVoucherRow {
    id: String,
    description: String,
    max_clients: u8,
    session_timeout_secs: String,
    expires_at: String,
    expires_at_raw: String,
    enabled: bool,
}

struct CpBypassRow {
    id: String,
    kind: String,
    value: String,
    description: String,
    enabled: bool,
    expires_at: String,
    bandwidth_kbit: String,
    active: bool,
}

struct CpSessionRow {
    id: String,
    ip: String,
    identity: String,
    voucher_present: bool,
    started: String,
    last_seen: String,
    expires: String,
}

#[derive(Template)]
#[template(path = "services_captiveportal.html")]
struct CpTemplate {
    common: super::PageCommon,
    enabled: bool,
    interface_options: Vec<super::InterfaceOption>,
    portal_port: u16,
    redirect_url: String,
    auth_mode: String,
    method_click_through: bool,
    method_password: bool,
    method_voucher: bool,
    method_local_users: bool,
    method_ldap: bool,
    method_active_directory: bool,
    method_radius: bool,
    password_set: bool,
    title: String,
    welcome_text: String,
    session_timeout_secs: u32,
    idle_timeout_secs: u32,
    allowed_hosts: String,
    bypass_rows: Vec<CpBypassRow>,
    vouchers: Vec<CpVoucherRow>,
    sessions: Vec<CpSessionRow>,
    ldap_url: String,
    ldap_bind_dn: String,
    ldap_bind_password_set: bool,
    ldap_base_dn: String,
    ldap_user_filter: String,
    ldap_group_attribute: String,
    ldap_timeout_secs: u32,
    ldap_tls_ca_path: String,
    ldap_verify_tls: bool,
    ldap_description: String,
    ad_url: String,
    ad_bind_dn: String,
    ad_bind_password_set: bool,
    ad_base_dn: String,
    ad_user_filter: String,
    ad_group_attribute: String,
    ad_timeout_secs: u32,
    ad_tls_ca_path: String,
    ad_verify_tls: bool,
    ad_description: String,
    radius_server: String,
    radius_port: u16,
    radius_secret_set: bool,
    radius_nas_identifier: String,
    radius_timeout_secs: u32,
    radius_retries: u8,
    radius_group_attribute: String,
    radius_accounting_enabled: bool,
    radius_accounting_port: u16,
    radius_description: String,
    layout: String,
    accent_color: String,
    background_color: String,
    logo_url: String,
    header_html: String,
    footer_html: String,
    custom_css: String,
    terms_text: String,
    success_text: String,
    logged_out_text: String,
}

fn parse_auth_mode(raw: &str) -> Result<PortalAuthMode, ApiError> {
    if raw.trim().is_empty() {
        return Ok(PortalAuthMode::ClickThrough);
    }
    PortalAuthMode::parse(raw).ok_or_else(|| {
        ApiError::bad_request(format!(
            "invalid captive portal authentication mode: {}",
            raw.trim().to_ascii_lowercase().replace('-', "_")
        ))
    })
}

fn parse_layout(raw: &str) -> Result<PortalLayout, ApiError> {
    PortalLayout::parse(raw)
        .ok_or_else(|| ApiError::bad_request(format!("invalid portal layout: {raw}")))
}

fn parse_multi_values(body: &str, key: &str) -> Vec<String> {
    form_urlencoded::parse(body.as_bytes())
        .filter(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
        .collect()
}

fn parse_u32_field(
    form: &FormData,
    key: &str,
    fallback: u32,
    label: &str,
) -> Result<u32, ApiError> {
    let value = form_field(form, key);
    if value.is_empty() {
        Ok(fallback)
    } else {
        value
            .parse::<u32>()
            .map_err(|_| ApiError::bad_request(format!("{label} must be a non-negative integer")))
    }
}

fn parse_u16_field(
    form: &FormData,
    key: &str,
    fallback: u16,
    label: &str,
) -> Result<u16, ApiError> {
    let value = form_field(form, key);
    if value.is_empty() {
        Ok(fallback)
    } else {
        value.parse::<u16>().map_err(|_| {
            ApiError::bad_request(format!("{label} must be a number between 0 and 65535"))
        })
    }
}

fn parse_u8_field(form: &FormData, key: &str, fallback: u8, label: &str) -> Result<u8, ApiError> {
    let value = form_field(form, key);
    if value.is_empty() {
        Ok(fallback)
    } else {
        value.parse::<u8>().map_err(|_| {
            ApiError::bad_request(format!("{label} must be a number between 0 and 255"))
        })
    }
}

fn build_ldap_config(
    form: &FormData,
    existing: Option<&LdapConfig>,
    prefix: &str,
    selected: bool,
    is_ad: bool,
) -> Result<Option<LdapConfig>, ApiError> {
    let has_fields = form.keys().any(|key| key.starts_with(prefix));
    if !has_fields && !selected {
        return Ok(existing.cloned());
    }
    let base = existing.cloned().unwrap_or_else(|| {
        let mut cfg = LdapConfig::default();
        if is_ad {
            cfg.user_filter = "(sAMAccountName={username})".into();
        }
        cfg
    });
    let field = |suffix: &str| format!("{prefix}{suffix}");
    let label = if is_ad { "Active Directory" } else { "LDAP" };
    let url = form_field(form, &field("url")).to_string();
    let bind_dn = opt_trim(form, &field("bind_dn"));
    let base_dn = form_field(form, &field("base_dn")).to_string();
    let user_filter = {
        let value = form_field(form, &field("user_filter"));
        if value.is_empty() {
            base.user_filter.clone()
        } else {
            value.to_string()
        }
    };
    let group_attribute = {
        let value = form_field(form, &field("group_attribute"));
        if value.is_empty() {
            base.group_attribute.clone()
        } else {
            value.to_string()
        }
    };
    let timeout_secs = parse_u32_field(
        form,
        &field("timeout_secs"),
        base.timeout_secs,
        &format!("{label} timeout"),
    )?;
    let tls_ca_path = opt_trim(form, &field("tls_ca_path"));
    let verify_tls = form_checkbox(form, &field("verify_tls"));
    let description = form_field(form, &field("description")).to_string();
    let clear_key = if is_ad {
        "clear_ad_bind_password"
    } else {
        "clear_ldap_bind_password"
    };
    let clear_secret = form_checkbox(form, clear_key);
    let raw_secret = form
        .get(&field("bind_password"))
        .map(String::as_str)
        .unwrap_or("");
    let bind_password = if clear_secret {
        None
    } else if raw_secret.is_empty() || raw_secret == REDACTED {
        if bind_dn.is_none() {
            None
        } else {
            base.bind_password.clone()
        }
    } else {
        Some(raw_secret.to_string())
    };
    let has_content = !url.is_empty()
        || bind_dn.is_some()
        || bind_password.is_some()
        || !base_dn.is_empty()
        || tls_ca_path.is_some()
        || !description.is_empty();
    if !selected && !has_content {
        return Ok(None);
    }
    Ok(Some(LdapConfig {
        enabled: selected,
        url,
        bind_dn,
        bind_password,
        base_dn,
        user_filter,
        group_attribute,
        timeout_secs,
        tls_ca_path,
        verify_tls,
        description,
    }))
}

fn build_radius_config(
    form: &FormData,
    existing: Option<&RadiusConfig>,
    selected: bool,
) -> Result<Option<RadiusConfig>, ApiError> {
    let has_fields = form.keys().any(|key| key.starts_with("radius_"));
    if !has_fields && !selected {
        return Ok(existing.cloned());
    }
    let base = existing.cloned().unwrap_or_default();
    let server = form_field(form, "radius_server").to_string();
    let port = parse_u16_field(form, "radius_port", base.port, "RADIUS port")?;
    let clear_secret = form_checkbox(form, "clear_radius_secret");
    let raw_secret = form.get("radius_secret").map(String::as_str).unwrap_or("");
    let secret = if clear_secret {
        String::new()
    } else if raw_secret.is_empty() || raw_secret == REDACTED {
        base.secret.clone()
    } else {
        raw_secret.to_string()
    };
    let nas_identifier = opt_trim(form, "radius_nas_identifier");
    let timeout_secs = parse_u32_field(
        form,
        "radius_timeout_secs",
        base.timeout_secs,
        "RADIUS timeout",
    )?;
    let retries = parse_u8_field(form, "radius_retries", base.retries, "RADIUS retries")?;
    let group_attribute = if form.contains_key("radius_group_attribute") {
        let value = form_field(form, "radius_group_attribute");
        if value.is_empty() {
            None
        } else {
            Some(value.parse::<u8>().map_err(|_| {
                ApiError::bad_request("RADIUS group attribute must be a number between 1 and 255")
            })?)
        }
    } else {
        base.group_attribute
    };
    let accounting_enabled = form_checkbox(form, "radius_accounting_enabled");
    let accounting_port = parse_u16_field(
        form,
        "radius_accounting_port",
        base.accounting_port,
        "RADIUS accounting port",
    )?;
    let description = form_field(form, "radius_description").to_string();
    let has_content = !server.is_empty()
        || !secret.is_empty()
        || nas_identifier.is_some()
        || !description.is_empty();
    if !selected && !has_content {
        return Ok(None);
    }
    Ok(Some(RadiusConfig {
        enabled: selected,
        server,
        port,
        secret,
        nas_identifier,
        timeout_secs,
        retries,
        group_attribute,
        accounting_enabled,
        accounting_port,
        description,
    }))
}

fn build_portal_template(
    form: &FormData,
    existing: &PortalTemplateConfig,
) -> Result<PortalTemplateConfig, ApiError> {
    let mut tpl = existing.clone();
    if let Some(value) = form.get("layout") {
        tpl.layout = parse_layout(value)?;
    }
    if let Some(value) = form.get("accent_color") {
        tpl.accent_color = value.trim().to_string();
    }
    if let Some(value) = form.get("background_color") {
        tpl.background_color = value.trim().to_string();
    }
    if let Some(value) = form.get("logo_url") {
        let trimmed = value.trim();
        tpl.logo_url = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if let Some(value) = form.get("header_html") {
        tpl.header_html = value.clone();
    }
    if let Some(value) = form.get("footer_html") {
        tpl.footer_html = value.clone();
    }
    if let Some(value) = form.get("custom_css") {
        tpl.custom_css = value.clone();
    }
    if let Some(value) = form.get("terms_text") {
        tpl.terms_text = value.clone();
    }
    if let Some(value) = form.get("success_text") {
        tpl.success_text = value.trim().to_string();
    }
    if let Some(value) = form.get("logged_out_text") {
        tpl.logged_out_text = value.trim().to_string();
    }
    Ok(tpl)
}

fn build_cp_template(state: &AppState, actor: &AuthActor, flash: Option<&Flash>) -> CpTemplate {
    let common = common_for(
        state,
        actor,
        "/services/captiveportal",
        "Captive Portal",
        flash,
    );
    let cfg_all = state.config();
    let cp = cfg_all.captiveportal.clone();
    let methods = cp.effective_auth_methods();
    let devices: Vec<String> = super::configured_device_names(&cfg_all)
        .into_iter()
        .filter(|name| {
            cfg_all
                .network
                .interfaces
                .iter()
                .any(|iface| &iface.name == name)
        })
        .collect();
    let interface_options = super::interface_options(&devices, &cp.interfaces);
    let now = opnrs_auth::Clock::now_unix(state.clock.as_ref());
    let bypass_rows = cp
        .bypass_entries
        .iter()
        .map(|entry| CpBypassRow {
            id: entry.id.to_string(),
            kind: entry.kind.as_str().to_string(),
            value: entry.value.clone(),
            description: entry.description.clone(),
            enabled: entry.enabled,
            expires_at: entry
                .expires_at
                .map(format_unix_with_raw)
                .unwrap_or_default(),
            bandwidth_kbit: entry
                .bandwidth_kbit
                .map(|v| v.to_string())
                .unwrap_or_default(),
            active: bypass_entry_active(entry, now),
        })
        .collect();
    let vouchers = cp
        .vouchers
        .iter()
        .map(|v| CpVoucherRow {
            id: v.id.to_string(),
            description: v.description.clone(),
            max_clients: v.max_clients,
            session_timeout_secs: v
                .session_timeout_secs
                .map(|s| s.to_string())
                .unwrap_or_default(),
            expires_at: v.expires_at.map(format_unix_with_raw).unwrap_or_default(),
            expires_at_raw: v.expires_at.map(|e| e.to_string()).unwrap_or_default(),
            enabled: v.enabled,
        })
        .collect();
    let sessions = state
        .portal
        .list()
        .into_iter()
        .map(|s| CpSessionRow {
            id: s.id.clone(),
            ip: s.ip.to_string(),
            identity: s.identity.clone(),
            voucher_present: s.voucher.is_some(),
            started: format_unix(s.started_at),
            last_seen: format_unix(s.last_seen),
            expires: format_unix(s.expires_at),
        })
        .collect();
    let ldap = cp.ldap.clone().unwrap_or_default();
    let ad = cp.active_directory.clone().unwrap_or_else(|| LdapConfig {
        user_filter: "(sAMAccountName={username})".into(),
        ..LdapConfig::default()
    });
    let radius = cp.radius.clone().unwrap_or_default();
    let tpl = cp.template.clone();
    CpTemplate {
        common,
        enabled: cp.enabled,
        interface_options,
        portal_port: cp.portal_port,
        redirect_url: cp.redirect_url.unwrap_or_default(),
        auth_mode: cp.auth_mode.as_str().to_string(),
        method_click_through: methods.contains(&PortalAuthMode::ClickThrough),
        method_password: methods.contains(&PortalAuthMode::Password),
        method_voucher: methods.contains(&PortalAuthMode::Voucher),
        method_local_users: methods.contains(&PortalAuthMode::LocalUsers),
        method_ldap: methods.contains(&PortalAuthMode::Ldap),
        method_active_directory: methods.contains(&PortalAuthMode::ActiveDirectory),
        method_radius: methods.contains(&PortalAuthMode::Radius),
        password_set: cp.password_hash.as_deref().is_some_and(|h| !h.is_empty()),
        title: cp.title,
        welcome_text: cp.welcome_text,
        session_timeout_secs: cp.session_timeout_secs,
        idle_timeout_secs: cp.idle_timeout_secs,
        allowed_hosts: cp.allowed_hosts.join("\n"),
        bypass_rows,
        vouchers,
        sessions,
        ldap_url: ldap.url,
        ldap_bind_dn: ldap.bind_dn.unwrap_or_default(),
        ldap_bind_password_set: ldap
            .bind_password
            .as_deref()
            .is_some_and(|secret| !secret.is_empty()),
        ldap_base_dn: ldap.base_dn,
        ldap_user_filter: ldap.user_filter,
        ldap_group_attribute: ldap.group_attribute,
        ldap_timeout_secs: ldap.timeout_secs,
        ldap_tls_ca_path: ldap.tls_ca_path.unwrap_or_default(),
        ldap_verify_tls: ldap.verify_tls,
        ldap_description: ldap.description,
        ad_url: ad.url,
        ad_bind_dn: ad.bind_dn.unwrap_or_default(),
        ad_bind_password_set: ad
            .bind_password
            .as_deref()
            .is_some_and(|secret| !secret.is_empty()),
        ad_base_dn: ad.base_dn,
        ad_user_filter: ad.user_filter,
        ad_group_attribute: ad.group_attribute,
        ad_timeout_secs: ad.timeout_secs,
        ad_tls_ca_path: ad.tls_ca_path.unwrap_or_default(),
        ad_verify_tls: ad.verify_tls,
        ad_description: ad.description,
        radius_server: radius.server,
        radius_port: radius.port,
        radius_secret_set: !radius.secret.is_empty(),
        radius_nas_identifier: radius.nas_identifier.unwrap_or_default(),
        radius_timeout_secs: radius.timeout_secs,
        radius_retries: radius.retries,
        radius_group_attribute: radius
            .group_attribute
            .map(|v| v.to_string())
            .unwrap_or_default(),
        radius_accounting_enabled: radius.accounting_enabled,
        radius_accounting_port: radius.accounting_port,
        radius_description: radius.description,
        layout: tpl.layout.as_str().to_string(),
        accent_color: tpl.accent_color,
        background_color: tpl.background_color,
        logo_url: tpl.logo_url.unwrap_or_default(),
        header_html: tpl.header_html,
        footer_html: tpl.footer_html,
        custom_css: tpl.custom_css,
        terms_text: tpl.terms_text,
        success_text: tpl.success_text,
        logged_out_text: tpl.logged_out_text,
    }
}

async fn cp_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let tpl = build_cp_template(&state, &actor, flash.as_ref());
    render_template(StatusCode::OK, &tpl)
}

async fn cp_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = async {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let existing = state.config().captiveportal;
        let mut updated = existing.clone();
        updated.enabled = form_checkbox(&form, "enabled");
        updated.interfaces = super::form_list(&body, "interfaces");
        updated.portal_port = form_u16(&form, "portal_port", "Portal port")?;
        updated.redirect_url = opt_trim(&form, "redirect_url");
        let mut methods: Vec<PortalAuthMode> = Vec::new();
        for raw in parse_multi_values(&body, "auth_methods") {
            let mode = parse_auth_mode(&raw)?;
            if !methods.contains(&mode) {
                methods.push(mode);
            }
        }
        let select_mode = parse_auth_mode(form_field(&form, "auth_mode"))?;
        if methods.is_empty() {
            methods.push(select_mode);
        } else if methods.len() == 1
            && methods[0] == PortalAuthMode::ClickThrough
            && select_mode != PortalAuthMode::ClickThrough
        {
            methods = vec![select_mode];
        }
        updated.auth_methods = methods.clone();
        updated.auth_mode = methods[0];
        let password = {
            let raw = raw_field(&form, "password");
            if raw.is_empty() {
                raw_field(&form, "password_hash")
            } else {
                raw
            }
        };
        if !password.is_empty() && password != REDACTED {
            updated.password_hash = Some(state.hash_password_async(password.to_string()).await?);
        }
        updated.title = form_required(&form, "title", "Title")?;
        updated.welcome_text = raw_field(&form, "welcome_text").to_string();
        updated.session_timeout_secs = form_u32(&form, "session_timeout_secs", "Session timeout")?;
        updated.idle_timeout_secs = form_u32(&form, "idle_timeout_secs", "Idle timeout")?;
        updated.allowed_hosts = parse_lines(form_field(&form, "allowed_hosts"));
        updated.ldap = build_ldap_config(
            &form,
            existing.ldap.as_ref(),
            "ldap_",
            methods.contains(&PortalAuthMode::Ldap),
            false,
        )?;
        updated.active_directory = build_ldap_config(
            &form,
            existing.active_directory.as_ref(),
            "ad_",
            methods.contains(&PortalAuthMode::ActiveDirectory),
            true,
        )?;
        updated.radius = build_radius_config(
            &form,
            existing.radius.as_ref(),
            methods.contains(&PortalAuthMode::Radius),
        )?;
        updated.template = build_portal_template(&form, &existing.template)?;
        let value = updated.clone();
        state.mutate_config(
            actor.actor_name(),
            "captiveportal.settings.update",
            "captiveportal",
            None,
            |cfg| {
                cfg.captiveportal = value.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/captiveportal",
            "success",
            "Captive portal settings saved.",
        ))
    }
    .await;
    ui_result(&state, Some(&actor), result)
}

async fn cp_vouchers(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let existing = state.config().captiveportal;
        let description = form_field(&form, "description").to_string();
        let max_clients: u8 = {
            let raw = form_field(&form, "max_clients");
            if raw.is_empty() {
                1
            } else {
                raw.parse::<u8>()
                    .map_err(|_| ApiError::bad_request("max_clients must be between 1 and 255"))?
            }
        };
        let session_timeout_secs = parse_opt_u32(&form, "session_timeout_secs", "Session timeout")?;
        let expires_at = parse_opt_u64(&form, "expires_at", "Expiry")?;
        let enabled = form_checkbox(&form, "enabled");
        let edit_id = form_field(&form, "id").to_string();
        let code_in = form_field(&form, "code").to_string();
        if !edit_id.is_empty() {
            let mut updated = existing.clone();
            let voucher = updated
                .vouchers
                .iter_mut()
                .find(|v| v.id.as_str() == edit_id)
                .ok_or_else(|| ApiError::not_found("voucher not found"))?;
            if !code_in.is_empty() && code_in != REDACTED {
                voucher.code = code_in;
            }
            voucher.description = description;
            voucher.max_clients = max_clients;
            voucher.session_timeout_secs = session_timeout_secs;
            voucher.expires_at = expires_at;
            voucher.enabled = enabled;
            let target = edit_id.clone();
            state.mutate_config(
                actor.actor_name(),
                "captiveportal.voucher.update",
                &target,
                None,
                |cfg| {
                    cfg.captiveportal = updated.clone();
                    Ok(())
                },
            )?;
            return Ok(redirect_flash(
                "/services/captiveportal",
                "success",
                "Voucher updated.",
            ));
        }
        let code = form_required(&form, "code", "Voucher code")?;
        let voucher = PortalVoucher {
            id: Id::new(),
            code,
            description,
            max_clients,
            session_timeout_secs,
            expires_at,
            enabled,
        };
        let target = voucher.id.to_string();
        state.mutate_config(
            actor.actor_name(),
            "captiveportal.voucher.create",
            &target,
            None,
            |cfg| {
                cfg.captiveportal.vouchers.push(voucher.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/captiveportal",
            "success",
            "Voucher added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn cp_voucher_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(key): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        state.mutate_config(
            actor.actor_name(),
            "captiveportal.voucher.delete",
            &key,
            None,
            |cfg| {
                let pos = cfg
                    .captiveportal
                    .vouchers
                    .iter()
                    .position(|v| v.id.as_str() == key)
                    .or_else(|| {
                        key.parse::<usize>()
                            .ok()
                            .filter(|idx| *idx < cfg.captiveportal.vouchers.len())
                    })
                    .ok_or_else(|| ApiError::not_found("voucher not found"))?;
                cfg.captiveportal.vouchers.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/captiveportal",
            "success",
            "Voucher deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn cp_bypass_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let kind = BypassKind::parse(form_field(&form, "kind")).ok_or_else(|| {
            ApiError::bad_request(format!(
                "invalid bypass kind: {}",
                form_field(&form, "kind")
            ))
        })?;
        let entry = PortalBypassEntry {
            id: Id::new(),
            kind,
            value: form_required(&form, "value", "Bypass value")?,
            description: form_field(&form, "description").to_string(),
            enabled: form_checkbox(&form, "enabled"),
            expires_at: parse_opt_u64(&form, "expires_at", "Expiry")?,
            bandwidth_kbit: parse_opt_u32(&form, "bandwidth_kbit", "Bandwidth")?,
        };
        let target = entry.value.clone();
        state.mutate_config(
            actor.actor_name(),
            "captiveportal.bypass.create",
            &target,
            None,
            |cfg| {
                cfg.captiveportal.bypass_entries.push(entry.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/captiveportal",
            "success",
            "Bypass entry added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn cp_bypass_delete(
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
            "captiveportal.bypass.delete",
            &key,
            None,
            |cfg| {
                let pos = cfg
                    .captiveportal
                    .bypass_entries
                    .iter()
                    .position(|entry| entry.id.as_str() == key)
                    .ok_or_else(|| ApiError::not_found("bypass entry not found"))?;
                cfg.captiveportal.bypass_entries.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/captiveportal",
            "success",
            "Bypass entry deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn cp_session_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    if let Err(e) = verify_form(&actor, &form) {
        return ui_error(&state, Some(&actor), &e);
    }
    if let Err(e) = actor.require_admin() {
        return ui_error(&state, Some(&actor), &e);
    }
    let Some(removed) = state.portal.remove(&id) else {
        return ui_error(
            &state,
            Some(&actor),
            &ApiError::not_found("portal session not found"),
        );
    };
    let ip = removed.ip.to_string();
    let removed_ok = crate::ui::portal::remove_pf_table_entry(&state, removed.ip).await;
    state.audit_event(
        actor.actor_name(),
        "captiveportal.kick",
        &ip,
        if removed_ok {
            AuditOutcome::Success
        } else {
            AuditOutcome::Failure
        },
    );
    if !removed_ok {
        return ui_error(
            &state,
            Some(&actor),
            &ApiError::apply(
                "portal session removed from memory but the pf table entry could not be deleted; retry will follow",
            ),
        );
    }
    redirect_flash(
        "/services/captiveportal",
        "success",
        "Portal session removed.",
    )
}

// ------------------------------------------------------------------ pflow

#[derive(Template)]
#[template(path = "services_pflow.html")]
struct PflowTemplate {
    common: super::PageCommon,
    enabled: bool,
    device: String,
    source: String,
    destination: String,
    protocol: String,
    mtu: String,
    status_present: bool,
    status_output: String,
    status_error: String,
}

async fn pflow_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/services/pflow",
        "Flow Export (pflow)",
        flash.as_ref(),
    );
    let cfg = state.config().pflow;
    let spec = CommandSpec::new("ifconfig").arg(&cfg.device);
    let st = state.clone();
    let exec = tokio::task::spawn_blocking(move || st.executor.execute(&spec)).await;
    let (status_present, status_output, status_error) = match exec {
        Ok(Ok(out)) => {
            let output = out.stdout.trim().to_string();
            let error = out.stderr.trim().to_string();
            (
                out.success(),
                output,
                if out.success() {
                    error
                } else if error.is_empty() {
                    "interface not present".into()
                } else {
                    error
                },
            )
        }
        Ok(Err(_)) => (false, String::new(), "interface not present".into()),
        Err(e) => (false, String::new(), format!("ifconfig task failed: {e}")),
    };
    let tpl = PflowTemplate {
        common,
        enabled: cfg.enabled,
        device: cfg.device,
        source: cfg.source.map(|s| s.to_string()).unwrap_or_default(),
        destination: cfg.destination.map(|d| d.to_string()).unwrap_or_default(),
        protocol: match cfg.protocol {
            PflowProtocol::V5 => "v5".to_string(),
            PflowProtocol::Ipfix => "ipfix".to_string(),
        },
        mtu: cfg.mtu.map(|m| m.to_string()).unwrap_or_default(),
        status_present,
        status_output,
        status_error,
    };
    render_template(StatusCode::OK, &tpl)
}

fn parse_pflow_protocol(raw: &str) -> Result<PflowProtocol, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "v5" | "5" => Ok(PflowProtocol::V5),
        "ipfix" | "10" => Ok(PflowProtocol::Ipfix),
        other => Err(ApiError::bad_request(format!(
            "invalid pflow protocol: {other}"
        ))),
    }
}

async fn pflow_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let device = {
            let value = form_field(&form, "device");
            if value.is_empty() {
                "pflow0".to_string()
            } else {
                value.to_string()
            }
        };
        let source = {
            let raw = form_field(&form, "source");
            if raw.is_empty() {
                None
            } else {
                Some(
                    raw.parse::<IpAddr>()
                        .map_err(|_| ApiError::bad_request("invalid pflow source address"))?,
                )
            }
        };
        let destination = {
            let raw = form_field(&form, "destination");
            if raw.is_empty() {
                None
            } else {
                Some(raw.parse::<SocketAddr>().map_err(|_| {
                    ApiError::bad_request("invalid pflow destination (expected ip:port)")
                })?)
            }
        };
        let protocol = parse_pflow_protocol(form_field(&form, "protocol"))?;
        let mtu = form_opt_u16(&form, "mtu", "MTU")?;
        let value = PflowConfig {
            enabled,
            device,
            source,
            destination,
            protocol,
            mtu,
        };
        state.mutate_config(
            actor.actor_name(),
            "pflow.settings.update",
            "pflow",
            None,
            |cfg| {
                cfg.pflow = value.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/pflow",
            "success",
            "pflow settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ syslog

struct SyslogServerRow {
    index: usize,
    host: String,
    port: String,
    protocol: String,
    facility: String,
    filter: String,
}

#[derive(Template)]
#[template(path = "system_syslog.html")]
struct SyslogTemplate {
    common: super::PageCommon,
    enabled: bool,
    include_default: bool,
    servers: Vec<SyslogServerRow>,
}

async fn syslog_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/system/syslog",
        "System Logging",
        flash.as_ref(),
    );
    let cfg = state.config().syslog;
    let servers = cfg
        .remote_servers
        .iter()
        .enumerate()
        .map(|(index, s)| SyslogServerRow {
            index,
            host: s.host.clone(),
            port: s.port.map(|p| p.to_string()).unwrap_or_default(),
            protocol: match s.protocol {
                SyslogProtocol::Udp => "udp".to_string(),
                SyslogProtocol::Tcp => "tcp".to_string(),
            },
            facility: s.facility.clone().unwrap_or_default(),
            filter: s.filter.clone(),
        })
        .collect();
    let tpl = SyslogTemplate {
        common,
        enabled: cfg.enabled,
        include_default: cfg.include_default,
        servers,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn syslog_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let enabled = form_checkbox(&form, "enabled");
        let include_default = form_checkbox(&form, "include_default");
        state.mutate_config(
            actor.actor_name(),
            "syslog.settings.update",
            "syslog",
            None,
            |cfg| {
                cfg.syslog.enabled = enabled;
                cfg.syslog.include_default = include_default;
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/system/syslog",
            "success",
            "System logging settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

fn parse_syslog_protocol(raw: &str) -> Result<SyslogProtocol, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "udp" => Ok(SyslogProtocol::Udp),
        "tcp" => Ok(SyslogProtocol::Tcp),
        other => Err(ApiError::bad_request(format!(
            "invalid syslog protocol: {other}"
        ))),
    }
}

async fn syslog_server_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let host = form_required(&form, "host", "Remote syslog host")?;
        let port = form_opt_u16(&form, "port", "Port")?;
        let protocol = parse_syslog_protocol(form_field(&form, "protocol"))?;
        let facility = opt_trim(&form, "facility");
        let filter = {
            let raw = form_field(&form, "filter");
            if raw.is_empty() {
                "*.*".to_string()
            } else {
                raw.to_string()
            }
        };
        let server = SyslogServer {
            host: host.clone(),
            port,
            protocol,
            facility,
            filter,
        };
        state.mutate_config(
            actor.actor_name(),
            "syslog.server.create",
            &host,
            None,
            |cfg| {
                cfg.syslog.remote_servers.push(server.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/system/syslog",
            "success",
            "Remote syslog server added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn syslog_server_delete(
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
            "syslog.server.delete",
            &idx.to_string(),
            None,
            |cfg| {
                if idx >= cfg.syslog.remote_servers.len() {
                    return Err(ApiError::not_found("remote syslog server not found"));
                }
                cfg.syslog.remote_servers.remove(idx);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/system/syslog",
            "success",
            "Remote syslog server deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ Monitoring

#[derive(Debug, Clone, Default)]
struct MetricChartView {
    has_data: bool,
    points: String,
    max_label: String,
    latest_label: String,
    sample_label: String,
}

struct AlertRuleRow {
    id: String,
    name: String,
    metric: String,
    threshold: String,
    duration_secs: u32,
    severity: String,
    webhooks: String,
    emails: String,
    enabled: bool,
    description: String,
}

struct WebhookRow {
    id: String,
    name: String,
    url: String,
    enabled: bool,
}

struct AlertEventRow {
    rule_name: String,
    metric: String,
    target: String,
    severity: String,
    value: String,
    threshold: String,
    started: String,
    resolved: String,
    resolution_open: bool,
    message: String,
}

#[derive(Template)]
#[template(path = "status_monitoring.html")]
struct MonitorTemplate {
    common: super::PageCommon,
    enabled: bool,
    sample_interval_secs: u32,
    retention_days: u32,
    prometheus_enabled: bool,
    prometheus_public: bool,
    prometheus_token_set: bool,
    smtp_host: String,
    smtp_port: u16,
    smtp_username: String,
    smtp_password_set: bool,
    smtp_from: String,
    smtp_to: String,
    alert_rules: Vec<AlertRuleRow>,
    webhooks: Vec<WebhookRow>,
    events: Vec<AlertEventRow>,
    active_alerts: usize,
    pf_chart: MetricChartView,
    load_chart: MetricChartView,
}

const CHART_W: f64 = 600.0;
const CHART_H: f64 = 160.0;
const CHART_PAD: f64 = 10.0;

fn format_metric_value(value: f64) -> String {
    if !value.is_finite() {
        return "0".into();
    }
    if (value - value.round()).abs() < 1e-9 {
        format!("{value:.0}")
    } else {
        format!("{value:.2}")
    }
}

fn map_metric_points(values: &[f64], max: f64) -> String {
    let n = values.len();
    let usable_h = CHART_H - 2.0 * CHART_PAD;
    let y_of = |v: f64| -> f64 {
        let frac = if max > 0.0 {
            (v / max).clamp(0.0, 1.0)
        } else {
            0.0
        };
        CHART_H - CHART_PAD - frac * usable_h
    };
    if n == 1 {
        let y = y_of(values[0]);
        return format!("0.0,{y:.1} {CHART_W:.1},{y:.1}");
    }
    values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let x = i as f64 * CHART_W / (n - 1) as f64;
            format!("{x:.1},{:.1}", y_of(*v))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn build_metric_chart(points: &[MetricPoint]) -> MetricChartView {
    if points.is_empty() {
        return MetricChartView::default();
    }
    let values: Vec<f64> = points.iter().map(|p| p.value).collect();
    let max = values
        .iter()
        .cloned()
        .filter(|v| v.is_finite())
        .fold(0.0_f64, f64::max);
    let chart_max = if max > 0.0 { max } else { 1.0 };
    let latest = values.last().copied().unwrap_or(0.0);
    MetricChartView {
        has_data: true,
        points: map_metric_points(&values, chart_max),
        max_label: format_metric_value(max),
        latest_label: format_metric_value(latest),
        sample_label: format!(
            "{} sample{} over 1h",
            values.len(),
            if values.len() == 1 { "" } else { "s" }
        ),
    }
}

fn parse_alert_metric(raw: &str) -> Result<AlertMetric, ApiError> {
    match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "pf_states_high" | "pfstateshigh" | "pf_states" => Ok(AlertMetric::PfStatesHigh),
        "load1_high" | "load1high" | "load1" | "load_1_high" => Ok(AlertMetric::Load1High),
        "disk_usage_percent_high" | "diskusagepercenthigh" | "disk_usage" => {
            Ok(AlertMetric::DiskUsagePercentHigh)
        }
        "interface_down" | "interfacedown" => Ok(AlertMetric::InterfaceDown),
        "service_down" | "servicedown" => Ok(AlertMetric::ServiceDown),
        "config_dirty" | "configdirty" => Ok(AlertMetric::ConfigDirty),
        other => Err(ApiError::bad_request(format!(
            "invalid alert metric: {other}"
        ))),
    }
}

fn parse_alert_severity(raw: &str) -> Result<AlertSeverity, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "info" => Ok(AlertSeverity::Info),
        "warning" | "warn" => Ok(AlertSeverity::Warning),
        "critical" | "crit" => Ok(AlertSeverity::Critical),
        other => Err(ApiError::bad_request(format!(
            "invalid alert severity: {other}"
        ))),
    }
}

fn build_monitor_template(
    state: &AppState,
    actor: &AuthActor,
    flash: Option<&Flash>,
) -> MonitorTemplate {
    let common = common_for(state, actor, "/status/monitoring", "Monitoring", flash);
    let cfg = state.config().monitoring;
    let now = opnrs_auth::Clock::now_unix(state.clock.as_ref());
    let from = now.saturating_sub(3600);
    let pf_points = crate::monitor_runtime::query_series(
        state,
        crate::metrics_parse::names::PF_STATES,
        from,
        now.saturating_add(1),
        300,
        None,
    )
    .unwrap_or_default();
    let load_points = crate::monitor_runtime::query_series(
        state,
        crate::metrics_parse::names::LOAD1,
        from,
        now.saturating_add(1),
        300,
        None,
    )
    .unwrap_or_default();
    let pf_chart = build_metric_chart(&pf_points);
    let load_chart = build_metric_chart(&load_points);
    let alert_rules = cfg
        .alert_rules
        .iter()
        .map(|r| AlertRuleRow {
            id: r.id.to_string(),
            name: r.name.clone(),
            metric: r.metric.as_str().to_string(),
            threshold: format_metric_value(r.threshold),
            duration_secs: r.duration_secs,
            severity: r.severity.as_str().to_string(),
            webhooks: r.webhooks.join(", "),
            emails: r.emails.join(", "),
            enabled: r.enabled,
            description: r.description.clone(),
        })
        .collect();
    let webhooks = cfg
        .webhooks
        .iter()
        .map(|w| WebhookRow {
            id: w.id.to_string(),
            name: w.name.clone(),
            url: redact_url_for_display(&w.url),
            enabled: w.enabled,
        })
        .collect();
    let events = state
        .alerts
        .events(50)
        .into_iter()
        .map(|e| AlertEventRow {
            rule_name: e.rule_name,
            metric: e.metric,
            target: e.target,
            severity: e.severity,
            value: format_metric_value(e.value),
            threshold: format_metric_value(e.threshold),
            started: format_unix(e.started_at),
            resolved: e
                .resolved_at
                .map(format_unix)
                .unwrap_or_else(|| "active".into()),
            resolution_open: e.resolved_at.is_none(),
            message: e.message,
        })
        .collect();
    let smtp = cfg.smtp.clone().unwrap_or_default();
    MonitorTemplate {
        common,
        enabled: cfg.enabled,
        sample_interval_secs: cfg.sample_interval_secs,
        retention_days: cfg.retention_days,
        prometheus_enabled: cfg.prometheus_enabled,
        prometheus_public: cfg.prometheus_public,
        prometheus_token_set: cfg
            .prometheus_token
            .as_deref()
            .is_some_and(|t| !t.is_empty()),
        smtp_host: smtp.host.clone(),
        smtp_port: smtp.port,
        smtp_username: smtp.username.unwrap_or_default(),
        smtp_password_set: smtp.password.as_deref().is_some_and(|p| !p.is_empty()),
        smtp_from: smtp.from,
        smtp_to: smtp.to.join("\n"),
        alert_rules,
        webhooks,
        events,
        active_alerts: state.alerts.active_count(),
        pf_chart,
        load_chart,
    }
}

async fn monitor_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let tpl = build_monitor_template(&state, &actor, flash.as_ref());
    render_template(StatusCode::OK, &tpl)
}

async fn monitor_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let existing = state.config().monitoring;
        let mut updated = existing.clone();
        updated.enabled = form_checkbox(&form, "enabled");
        updated.sample_interval_secs = form_u32(&form, "sample_interval_secs", "Sample interval")?;
        updated.retention_days = form_u32(&form, "retention_days", "Retention days")?;
        updated.prometheus_enabled = form_checkbox(&form, "prometheus_enabled");
        updated.prometheus_public = form_checkbox(&form, "prometheus_public");
        let token_in = raw_field(&form, "prometheus_token");
        if !token_in.is_empty() && token_in != REDACTED {
            updated.prometheus_token = Some(token_in.to_string());
        } else if token_in == REDACTED && existing.prometheus_token.is_none() {
            return Err(ApiError::bad_request(
                "cannot use [redacted] as a new Prometheus token",
            ));
        }
        if form_checkbox(&form, "clear_prometheus_token") {
            updated.prometheus_token = None;
        }
        let smtp_keys = [
            "smtp_host",
            "smtp_port",
            "smtp_username",
            "smtp_password",
            "smtp_from",
            "smtp_to",
        ];
        let smtp_present = smtp_keys.iter().any(|key| form.contains_key(*key));
        if smtp_present {
            let host = form_field(&form, "smtp_host").trim().to_string();
            let from = form_field(&form, "smtp_from").trim().to_string();
            let to = parse_csv_or_lines(form_field(&form, "smtp_to"));
            let username_raw = form_field(&form, "smtp_username").trim().to_string();
            let password_raw = raw_field(&form, "smtp_password").to_string();
            let any_smtp = !host.is_empty()
                || !from.is_empty()
                || !to.is_empty()
                || !username_raw.is_empty()
                || !password_raw.is_empty();
            if !any_smtp {
                updated.smtp = None;
            } else {
                let port = parse_default_u16(&form, "smtp_port", 25, "SMTP port")?;
                let username = if username_raw.is_empty() {
                    None
                } else {
                    Some(username_raw)
                };
                let old_password = existing.smtp.as_ref().and_then(|s| s.password.clone());
                let password = if password_raw.is_empty() {
                    old_password
                } else if password_raw == REDACTED {
                    match old_password {
                        Some(p) => Some(p),
                        None => {
                            return Err(ApiError::bad_request(
                                "cannot use [redacted] as a new SMTP password",
                            ))
                        }
                    }
                } else {
                    Some(password_raw)
                };
                updated.smtp = Some(SmtpConfig {
                    host,
                    port,
                    username,
                    password,
                    from,
                    to,
                });
            }
        }
        let value = updated.clone();
        state.mutate_config(
            actor.actor_name(),
            "monitoring.settings.update",
            "monitoring",
            None,
            |cfg| {
                cfg.monitoring = value.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/status/monitoring",
            "success",
            "Monitoring settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn monitor_rule_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let name = form_required(&form, "name", "Rule name")?;
        let metric = parse_alert_metric(form_field(&form, "metric"))?;
        let threshold: f64 = form_required(&form, "threshold", "Threshold")?
            .parse()
            .map_err(|_| ApiError::bad_request("Threshold must be a number"))?;
        let duration_secs = parse_default_u32(&form, "duration_secs", 60, "Duration")?;
        let severity = parse_alert_severity(form_field(&form, "severity"))?;
        let webhooks_raw = {
            let raw = form_field(&form, "webhooks");
            if raw.is_empty() {
                form_field(&form, "webhook_ids")
            } else {
                raw
            }
        };
        let webhooks = parse_csv_or_lines(webhooks_raw);
        let emails = parse_csv_or_lines(form_field(&form, "emails"));
        let enabled = form_checkbox(&form, "enabled");
        let rule = AlertRule {
            id: Id::new(),
            name: name.clone(),
            metric,
            threshold,
            duration_secs,
            severity,
            webhooks,
            emails,
            enabled,
            description: form_field(&form, "description").to_string(),
        };
        state.mutate_config(
            actor.actor_name(),
            "monitoring.rule.create",
            &name,
            None,
            |cfg| {
                cfg.monitoring.alert_rules.push(rule.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/status/monitoring",
            "success",
            "Alert rule added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn monitor_rule_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(key): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        state.mutate_config(
            actor.actor_name(),
            "monitoring.rule.delete",
            &key,
            None,
            |cfg| {
                let pos = cfg
                    .monitoring
                    .alert_rules
                    .iter()
                    .position(|r| r.id.as_str() == key)
                    .or_else(|| {
                        key.parse::<usize>()
                            .ok()
                            .filter(|idx| *idx < cfg.monitoring.alert_rules.len())
                    })
                    .ok_or_else(|| ApiError::not_found("alert rule not found"))?;
                cfg.monitoring.alert_rules.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/status/monitoring",
            "success",
            "Alert rule deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn monitor_webhook_add(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        let name = form_required(&form, "name", "Webhook name")?;
        let url = form_required(&form, "url", "Webhook URL")?;
        let enabled = form_checkbox(&form, "enabled");
        let webhook = WebhookTarget {
            id: Id::new(),
            name: name.clone(),
            url,
            enabled,
        };
        state.mutate_config(
            actor.actor_name(),
            "monitoring.webhook.create",
            &name,
            None,
            |cfg| {
                cfg.monitoring.webhooks.push(webhook.clone());
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/status/monitoring",
            "success",
            "Webhook added.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn monitor_webhook_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(key): Path<String>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_admin()?;
        state.mutate_config(
            actor.actor_name(),
            "monitoring.webhook.delete",
            &key,
            None,
            |cfg| {
                let pos = cfg
                    .monitoring
                    .webhooks
                    .iter()
                    .position(|w| w.id.as_str() == key)
                    .or_else(|| {
                        key.parse::<usize>()
                            .ok()
                            .filter(|idx| *idx < cfg.monitoring.webhooks.len())
                    })
                    .ok_or_else(|| ApiError::not_found("webhook not found"))?;
                cfg.monitoring.webhooks.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/status/monitoring",
            "success",
            "Webhook deleted.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn monitor_test_notify(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    if let Err(e) = verify_form(&actor, &form) {
        return ui_error(&state, Some(&actor), &e);
    }
    if let Err(e) = actor.require_admin() {
        return ui_error(&state, Some(&actor), &e);
    }
    let webhook_id = form_field(&form, "webhook_id").trim().to_string();
    let email = form_field(&form, "email").trim().to_string();
    let webhook_id = if webhook_id.is_empty() {
        None
    } else {
        Some(webhook_id)
    };
    let email = if email.is_empty() { None } else { Some(email) };
    if webhook_id.is_none() && email.is_none() {
        return ui_error(
            &state,
            Some(&actor),
            &ApiError::bad_request("provide webhook_id or email to send a test notification"),
        );
    }
    let cfg = state.config().monitoring;
    let payload = serde_json::json!({
        "event": "test",
        "message": "OPNrs monitoring test notification",
        "hostname": state.config_read(|c| c.system.hostname.clone()),
    });
    let mut sent_webhook = false;
    if let Some(id) = &webhook_id {
        let target = match cfg
            .webhooks
            .iter()
            .find(|w| w.enabled && (&w.id.to_string() == id || &w.name == id))
        {
            Some(t) => t,
            None => {
                return ui_error(
                    &state,
                    Some(&actor),
                    &ApiError::not_found("webhook not found"),
                )
            }
        };
        let url = target.url.clone();
        let p = payload.clone();
        let res =
            tokio::task::spawn_blocking(move || opnrs_runtime::send_webhook(&url, &p, 10)).await;
        match res {
            Ok(Ok(r)) if (200..300).contains(&r.status) => sent_webhook = true,
            Ok(Ok(r)) => {
                return ui_error(
                    &state,
                    Some(&actor),
                    &ApiError::apply(format!("webhook returned HTTP {}", r.status)),
                )
            }
            Ok(Err(e)) => {
                return ui_error(
                    &state,
                    Some(&actor),
                    &ApiError::apply(format!("webhook failed: {e}")),
                )
            }
            Err(e) => {
                return ui_error(
                    &state,
                    Some(&actor),
                    &ApiError::apply(format!("webhook task failed: {e}")),
                )
            }
        }
    }
    let mut sent_email = false;
    if let Some(email) = &email {
        let smtp = match cfg.smtp.clone() {
            Some(smtp) => smtp,
            None => {
                return ui_error(
                    &state,
                    Some(&actor),
                    &ApiError::bad_request("SMTP is not configured"),
                )
            }
        };
        let smtp_cfg = opnrs_runtime::SmtpConfig {
            host: smtp.host,
            port: smtp.port,
            username: smtp.username,
            password: smtp.password,
            from: smtp.from,
            to: vec![email.clone()],
        };
        let res = tokio::task::spawn_blocking(move || {
            opnrs_runtime::send_email(
                &smtp_cfg,
                "OPNrs test alert",
                "OPNrs monitoring test notification",
                10,
            )
        })
        .await;
        match res {
            Ok(Ok(())) => sent_email = true,
            Ok(Err(e)) => {
                return ui_error(
                    &state,
                    Some(&actor),
                    &ApiError::apply(format!("email failed: {e}")),
                )
            }
            Err(e) => {
                return ui_error(
                    &state,
                    Some(&actor),
                    &ApiError::apply(format!("email task failed: {e}")),
                )
            }
        }
    }
    if !sent_webhook && !sent_email {
        return ui_error(
            &state,
            Some(&actor),
            &ApiError::bad_request("provide webhook_id or email to send a test notification"),
        );
    }
    state.audit_event(
        actor.actor_name(),
        "monitoring.test_notify",
        "monitoring",
        AuditOutcome::Success,
    );
    if sent_webhook && sent_email {
        redirect_flash(
            "/status/monitoring",
            "success",
            "Test notification sent via webhook and email.",
        )
    } else if sent_webhook {
        redirect_flash(
            "/status/monitoring",
            "success",
            "Test notification sent via webhook.",
        )
    } else {
        redirect_flash(
            "/status/monitoring",
            "success",
            "Test notification sent via email.",
        )
    }
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn point(ts: u64, name: &str, value: f64) -> MetricPoint {
        MetricPoint {
            timestamp: ts,
            name: name.to_string(),
            labels: BTreeMap::new(),
            value,
        }
    }

    #[test]
    fn metric_chart_handles_empty_single_and_multiple_points() {
        let empty = build_metric_chart(&[]);
        assert!(!empty.has_data);
        assert!(empty.points.is_empty());

        let single = build_metric_chart(&[point(10, "opnrs_pf_states", 25.0)]);
        assert!(single.has_data);
        assert_eq!(single.max_label, "25");
        assert_eq!(single.latest_label, "25");
        assert_eq!(single.points.split(' ').count(), 2);

        let multi = build_metric_chart(&[
            point(10, "opnrs_pf_states", 10.0),
            point(20, "opnrs_pf_states", 40.0),
            point(30, "opnrs_pf_states", 20.0),
        ]);
        assert!(multi.has_data);
        assert_eq!(multi.max_label, "40");
        assert_eq!(multi.latest_label, "20");
        assert_eq!(multi.points.split(' ').count(), 3);
        for pair in multi.points.split(' ') {
            let (x, y) = pair.split_once(',').expect("x,y");
            let x: f64 = x.parse().unwrap();
            let y: f64 = y.parse().unwrap();
            assert!((0.0..=CHART_W).contains(&x));
            assert!((0.0..=CHART_H).contains(&y));
        }
    }

    #[test]
    fn alert_metric_and_severity_parsing_accepts_ui_values() {
        assert_eq!(
            parse_alert_metric("pf_states_high").unwrap(),
            AlertMetric::PfStatesHigh
        );
        assert_eq!(
            parse_alert_metric("PfStatesHigh").unwrap(),
            AlertMetric::PfStatesHigh
        );
        assert_eq!(
            parse_alert_metric("load1_high").unwrap(),
            AlertMetric::Load1High
        );
        assert_eq!(
            parse_alert_metric("disk_usage_percent_high").unwrap(),
            AlertMetric::DiskUsagePercentHigh
        );
        assert_eq!(
            parse_alert_metric("interface_down").unwrap(),
            AlertMetric::InterfaceDown
        );
        assert_eq!(
            parse_alert_metric("service_down").unwrap(),
            AlertMetric::ServiceDown
        );
        assert_eq!(
            parse_alert_metric("config_dirty").unwrap(),
            AlertMetric::ConfigDirty
        );
        assert!(parse_alert_metric("bogus").is_err());

        assert_eq!(parse_alert_severity("info").unwrap(), AlertSeverity::Info);
        assert_eq!(
            parse_alert_severity("warning").unwrap(),
            AlertSeverity::Warning
        );
        assert_eq!(
            parse_alert_severity("critical").unwrap(),
            AlertSeverity::Critical
        );
        assert_eq!(parse_alert_severity("").unwrap(), AlertSeverity::Info);
        assert!(parse_alert_severity("bogus").is_err());
    }

    #[test]
    fn provider_protocol_and_auth_mode_parsers() {
        assert!(matches!(
            parse_ddns_provider("dyn_dns2").unwrap(),
            DdnsProviderKind::DynDns2
        ));
        assert!(matches!(
            parse_ddns_provider("http").unwrap(),
            DdnsProviderKind::Http
        ));
        assert!(matches!(
            parse_ddns_provider("rfc2136").unwrap(),
            DdnsProviderKind::Rfc2136
        ));
        assert!(parse_ddns_provider("other").is_err());

        assert_eq!(parse_http_method("").unwrap(), HttpMethod::Get);
        assert_eq!(parse_http_method("post").unwrap(), HttpMethod::Post);
        assert!(parse_http_method("put").is_err());

        assert_eq!(parse_tsig_algorithm("").unwrap(), TsigAlgorithm::HmacSha256);
        assert_eq!(
            parse_tsig_algorithm("hmac-sha512").unwrap(),
            TsigAlgorithm::HmacSha512
        );
        assert!(parse_tsig_algorithm("md5").is_err());

        assert_eq!(parse_pflow_protocol("v5").unwrap(), PflowProtocol::V5);
        assert_eq!(parse_pflow_protocol("ipfix").unwrap(), PflowProtocol::Ipfix);
        assert!(parse_pflow_protocol("sflow").is_err());

        assert_eq!(parse_syslog_protocol("udp").unwrap(), SyslogProtocol::Udp);
        assert_eq!(parse_syslog_protocol("tcp").unwrap(), SyslogProtocol::Tcp);
        assert!(parse_syslog_protocol("tls").is_err());

        assert_eq!(
            parse_auth_mode("click-through").unwrap(),
            PortalAuthMode::ClickThrough
        );
        assert_eq!(
            parse_auth_mode("password").unwrap(),
            PortalAuthMode::Password
        );
        assert_eq!(parse_auth_mode("voucher").unwrap(), PortalAuthMode::Voucher);
        assert!(parse_auth_mode("sso").is_err());
    }

    #[test]
    fn optional_form_helpers_handle_blank_and_invalid_values() {
        let mut form = HashMap::new();
        form.insert("empty".to_string(), "  ".to_string());
        form.insert("number".to_string(), "42".to_string());
        form.insert("bad".to_string(), "nope".to_string());
        assert_eq!(opt_trim(&form, "empty"), None);
        assert_eq!(opt_trim(&form, "number"), Some("42".to_string()));
        assert_eq!(parse_opt_u64(&form, "empty", "x").unwrap(), None);
        assert_eq!(parse_opt_u64(&form, "number", "x").unwrap(), Some(42));
        assert!(parse_opt_u64(&form, "bad", "x").is_err());
        assert_eq!(parse_default_u16(&form, "empty", 25, "x").unwrap(), 25);
        assert!(parse_default_u16(&form, "bad", 25, "x").is_err());
    }
}
