//! Web filter and optional antivirus service UIs.

use super::{
    common_for, form_checkbox, form_field, form_required, form_u16, form_u32, form_u8,
    parse_csv_or_lines, parse_form, parse_lines, redirect_flash, render_template, ui_result,
    verify_form, Flash, FormData,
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
use opnrs_services::webfilter::{
    evaluate_webfilter, BlockPage, CategorySource, CategorySourceFormat, FilterAction,
    FilterRequest, PolicySubject, WebCategory, WebFilterCategories, WebFilterPolicy,
};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/services/webfilter", get(webfilter_page))
        .route("/services/webfilter/test", post(webfilter_test))
        .route("/services/webfilter/settings", post(webfilter_settings))
        .route("/services/webfilter/sync", post(webfilter_sync_all))
        .route("/services/webfilter/policies", post(webfilter_policy_save))
        .route(
            "/services/webfilter/policies/{name}/delete",
            post(webfilter_policy_delete),
        )
        .route(
            "/services/webfilter/categories",
            post(webfilter_category_save),
        )
        .route(
            "/services/webfilter/categories/{name}/delete",
            post(webfilter_category_delete),
        )
        .route("/services/webfilter/sources", post(webfilter_source_save))
        .route(
            "/services/webfilter/sources/{name}/delete",
            post(webfilter_source_delete),
        )
        .route(
            "/services/webfilter/sources/{name}/sync",
            post(webfilter_source_sync),
        )
        .route(
            "/services/webfilter/block-pages",
            post(webfilter_block_page_save),
        )
        .route(
            "/services/webfilter/block-pages/{name}/delete",
            post(webfilter_block_page_delete),
        )
        .route("/services/antivirus", get(antivirus_page))
        .route("/services/antivirus/settings", post(antivirus_settings))
}

// ------------------------------------------------------------------ helpers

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

fn format_unix(ts: u64) -> String {
    chrono::DateTime::from_timestamp(ts as i64, 0)
        .map(|d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| ts.to_string())
}

fn parse_action(raw: &str) -> Result<FilterAction, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "allow" => Ok(FilterAction::Allow),
        "deny" => Ok(FilterAction::Deny),
        _ => Err(ApiError::bad_request("action must be allow or deny")),
    }
}

fn parse_source_format(raw: &str) -> Result<CategorySourceFormat, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "domain_list" => Ok(CategorySourceFormat::DomainList),
        "hosts_file" => Ok(CategorySourceFormat::HostsFile),
        _ => Err(ApiError::bad_request(
            "category source format must be domain_list or hosts_file",
        )),
    }
}

fn source_format_str(format: CategorySourceFormat) -> &'static str {
    match format {
        CategorySourceFormat::DomainList => "domain_list",
        CategorySourceFormat::HostsFile => "hosts_file",
    }
}

fn parse_subject(form: &FormData) -> Result<PolicySubject, ApiError> {
    match form_field(form, "subject_type")
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "any" => Ok(PolicySubject::Any),
        "user" => Ok(PolicySubject::User(form_required(
            form,
            "subject_value",
            "Subject value",
        )?)),
        "group" => Ok(PolicySubject::Group(form_required(
            form,
            "subject_value",
            "Subject value",
        )?)),
        "network" => Ok(PolicySubject::Network(form_required(
            form,
            "subject_value",
            "Subject value",
        )?)),
        "device" => Ok(PolicySubject::Device(form_required(
            form,
            "subject_value",
            "Subject value",
        )?)),
        _ => Err(ApiError::bad_request(
            "subject type must be any, user, group, network or device",
        )),
    }
}

fn subject_display(subject: &PolicySubject) -> String {
    match subject {
        PolicySubject::Any => "any".to_string(),
        PolicySubject::User(value) => format!("user: {value}"),
        PolicySubject::Group(value) => format!("group: {value}"),
        PolicySubject::Network(value) => format!("network: {value}"),
        PolicySubject::Device(value) => format!("device: {value}"),
    }
}

// ------------------------------------------------------------------ Web filter rows

struct PolicyRow {
    name: String,
    enabled: bool,
    priority: u32,
    subject: String,
    action: String,
    categories: String,
    domains: String,
    paths: String,
    keywords: String,
    schedule: String,
    block_page: String,
    scan_antivirus: bool,
    log: bool,
    description: String,
}

struct CategoryRow {
    name: String,
    count: usize,
    description: String,
}

struct SourceRow {
    name: String,
    enabled: bool,
    category: String,
    url: String,
    format: String,
    update_interval_secs: u32,
    last_updated: String,
    last_status: String,
    last_count: u32,
    description: String,
}

struct BlockPageRow {
    name: String,
    title: String,
    redirect_url: String,
    description: String,
}

#[derive(Default)]
struct TesterValues {
    user: String,
    groups: String,
    ip: String,
    device: String,
    url: String,
}

struct TestResultView {
    action: String,
    allowed: bool,
    matched_policy: String,
    reason: String,
    block_page: String,
    scan_antivirus: bool,
    specificity: u32,
}

#[derive(Template)]
#[template(path = "services_webfilter.html")]
struct WebFilterTemplate {
    common: super::PageCommon,
    enabled: bool,
    default_action: String,
    require_authentication: bool,
    log_matches: bool,
    description: String,
    policies: Vec<PolicyRow>,
    categories: Vec<CategoryRow>,
    sources: Vec<SourceRow>,
    block_pages: Vec<BlockPageRow>,
    schedules: Vec<String>,
    block_page_names: Vec<String>,
    test_user: String,
    test_groups: String,
    test_ip: String,
    test_device: String,
    test_url: String,
    test_result: Option<TestResultView>,
}

fn build_webfilter_template(
    state: &AppState,
    actor: &AuthActor,
    flash: Option<&Flash>,
    tester: TesterValues,
    test_result: Option<TestResultView>,
) -> WebFilterTemplate {
    let common = common_for(state, actor, "/services/webfilter", "Web Filter", flash);
    let cfg = state.config();
    let wf = &cfg.webfilter;
    let policies = wf
        .policies
        .iter()
        .map(|p| PolicyRow {
            name: p.name.clone(),
            enabled: p.enabled,
            priority: p.priority,
            subject: subject_display(&p.subject),
            action: p.action.as_str().to_string(),
            categories: p.categories.join(", "),
            domains: p.domains.join(", "),
            paths: p.paths.join(", "),
            keywords: p.keywords.join(", "),
            schedule: p.schedule.clone().unwrap_or_default(),
            block_page: p.block_page.clone().unwrap_or_default(),
            scan_antivirus: p.scan_antivirus,
            log: p.log,
            description: p.description.clone(),
        })
        .collect();
    let categories = wf
        .categories
        .iter()
        .map(|c| CategoryRow {
            name: c.name.clone(),
            count: c.domains.len(),
            description: c.description.clone(),
        })
        .collect();
    let sources = wf
        .sources
        .iter()
        .map(|s| SourceRow {
            name: s.name.clone(),
            enabled: s.enabled,
            category: s.category.clone(),
            url: crate::redaction::redact_url_for_display(&s.url),
            format: source_format_str(s.format).to_string(),
            update_interval_secs: s.update_interval_secs,
            last_updated: s
                .last_updated_at
                .map(format_unix)
                .unwrap_or_else(|| "Never".to_string()),
            last_status: s
                .last_status
                .clone()
                .unwrap_or_else(|| "never synced".to_string()),
            last_count: s.last_count,
            description: s.description.clone(),
        })
        .collect();
    let block_pages = wf
        .block_pages
        .iter()
        .map(|p| BlockPageRow {
            name: p.name.clone(),
            title: p.title.clone(),
            redirect_url: p.redirect_url.clone().unwrap_or_default(),
            description: p.description.clone(),
        })
        .collect();
    let schedules = cfg
        .firewall
        .schedules
        .iter()
        .map(|s| s.name.clone())
        .collect();
    let block_page_names = wf.block_pages.iter().map(|p| p.name.clone()).collect();
    WebFilterTemplate {
        common,
        enabled: wf.enabled,
        default_action: wf.default_action.as_str().to_string(),
        require_authentication: wf.require_authentication,
        log_matches: wf.log_matches,
        description: wf.description.clone(),
        policies,
        categories,
        sources,
        block_pages,
        schedules,
        block_page_names,
        test_user: tester.user,
        test_groups: tester.groups,
        test_ip: tester.ip,
        test_device: tester.device,
        test_url: tester.url,
        test_result,
    }
}

// ------------------------------------------------------------------ Web filter handlers

async fn webfilter_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let tpl = build_webfilter_template(
        &state,
        &actor,
        flash.as_ref(),
        TesterValues::default(),
        None,
    );
    render_template(StatusCode::OK, &tpl)
}

async fn webfilter_test(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let values = TesterValues {
            user: form_field(&form, "user").to_string(),
            groups: form_field(&form, "groups").to_string(),
            ip: form_field(&form, "ip").to_string(),
            device: form_field(&form, "device").to_string(),
            url: form_field(&form, "url").to_string(),
        };
        let groups = parse_csv_or_lines(&values.groups);
        let ip = if values.ip.is_empty() {
            None
        } else {
            Some(
                values
                    .ip
                    .parse::<IpAddr>()
                    .map_err(|_| ApiError::bad_request("client IP must be an IP address"))?,
            )
        };
        let user = if values.user.is_empty() {
            None
        } else {
            Some(values.user.as_str())
        };
        let device = if values.device.is_empty() {
            None
        } else {
            Some(values.device.as_str())
        };
        let cfg = state.config().webfilter;
        let request = FilterRequest::from_url(user, &groups, ip, device, &values.url);
        let categories = WebFilterCategories::from_config(&cfg);
        let (day, minute) = crate::scheduler::current_schedule_time();
        let active: HashSet<String> = state.config_read(|config| {
            config
                .firewall
                .schedules
                .iter()
                .filter(|schedule| schedule.is_active(day, minute))
                .map(|schedule| schedule.name.clone())
                .collect()
        });
        let decision = evaluate_webfilter(&cfg, &request, &categories, Some(&active));
        let view = TestResultView {
            action: decision.action.as_str().to_string(),
            allowed: decision.action == FilterAction::Allow,
            matched_policy: decision.matched_policy.unwrap_or_default(),
            reason: decision.reason,
            block_page: decision.block_page.unwrap_or_default(),
            scan_antivirus: decision.scan_antivirus,
            specificity: decision.specificity,
        };
        let tpl = build_webfilter_template(&state, &actor, None, values, Some(view));
        Ok(render_template(StatusCode::OK, &tpl))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn webfilter_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let mut updated = state.config().webfilter;
        updated.enabled = form_checkbox(&form, "enabled");
        updated.default_action = parse_action(form_field(&form, "default_action"))?;
        updated.require_authentication = form_checkbox(&form, "require_authentication");
        updated.log_matches = form_checkbox(&form, "log_matches");
        updated.description = form_field(&form, "description").to_string();
        state.mutate_config(
            actor.actor_name(),
            "webfilter.settings.update",
            "webfilter",
            None,
            move |cfg| {
                cfg.webfilter = updated.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/webfilter",
            "success",
            "Web filter settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn webfilter_policy_save(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Policy name")?;
        let enabled = form_checkbox(&form, "enabled");
        let priority = parse_default_u32(&form, "priority", 0, "Priority")?;
        let subject = parse_subject(&form)?;
        let action = parse_action(form_field(&form, "action"))?;
        let categories = parse_lines(form_field(&form, "categories"));
        let domains = parse_lines(form_field(&form, "domains"));
        let paths = parse_lines(form_field(&form, "paths"));
        let keywords = parse_lines(form_field(&form, "keywords"));
        let schedule = opt_trim(&form, "schedule");
        let scan_antivirus = form_checkbox(&form, "scan_antivirus");
        let block_page = opt_trim(&form, "block_page");
        let log = form_checkbox(&form, "log");
        let description = form_field(&form, "description").to_string();
        let policy = WebFilterPolicy {
            name: name.clone(),
            enabled,
            priority,
            subject,
            categories,
            domains,
            paths,
            keywords,
            action,
            schedule,
            scan_antivirus,
            block_page,
            log,
            description,
        };
        let exists = state
            .config()
            .webfilter
            .policies
            .iter()
            .any(|p| p.name == name);
        let label = if exists {
            "webfilter.policy.update"
        } else {
            "webfilter.policy.create"
        };
        let target = name.clone();
        state.mutate_config(actor.actor_name(), label, &name, None, move |cfg| {
            if let Some(pos) = cfg.webfilter.policies.iter().position(|p| p.name == target) {
                cfg.webfilter.policies[pos] = policy.clone();
            } else {
                cfg.webfilter.policies.push(policy.clone());
            }
            Ok(())
        })?;
        Ok(redirect_flash(
            "/services/webfilter",
            "success",
            &format!("Web filter policy `{name}` saved."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn webfilter_policy_delete(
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
            "webfilter.policy.delete",
            &name,
            None,
            move |cfg| {
                let pos = cfg
                    .webfilter
                    .policies
                    .iter()
                    .position(|p| p.name == target)
                    .ok_or_else(|| ApiError::not_found("web filter policy not found"))?;
                cfg.webfilter.policies.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/webfilter",
            "success",
            &format!("Web filter policy `{name}` deleted."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn webfilter_category_save(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Category name")?;
        let domains = parse_lines(form_field(&form, "domains"));
        let description = form_field(&form, "description").to_string();
        let category = WebCategory {
            name: name.clone(),
            domains,
            description,
        };
        let exists = state
            .config()
            .webfilter
            .categories
            .iter()
            .any(|c| c.name == name);
        let label = if exists {
            "webfilter.category.update"
        } else {
            "webfilter.category.create"
        };
        let target = name.clone();
        state.mutate_config(actor.actor_name(), label, &name, None, move |cfg| {
            if let Some(pos) = cfg
                .webfilter
                .categories
                .iter()
                .position(|c| c.name == target)
            {
                cfg.webfilter.categories[pos] = category.clone();
            } else {
                cfg.webfilter.categories.push(category.clone());
            }
            Ok(())
        })?;
        Ok(redirect_flash(
            "/services/webfilter",
            "success",
            &format!("Web filter category `{name}` saved."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn webfilter_category_delete(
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
            "webfilter.category.delete",
            &name,
            None,
            move |cfg| {
                let pos = cfg
                    .webfilter
                    .categories
                    .iter()
                    .position(|c| c.name == target)
                    .ok_or_else(|| ApiError::not_found("web filter category not found"))?;
                cfg.webfilter.categories.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/webfilter",
            "success",
            &format!("Web filter category `{name}` deleted."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn webfilter_source_save(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Source name")?;
        let category = form_required(&form, "category", "Source category")?;
        let url = form_required(&form, "url", "Source URL")?;
        let format = parse_source_format(form_field(&form, "format"))?;
        let update_interval_secs =
            parse_default_u32(&form, "update_interval_secs", 86400, "Update interval")?;
        let sha256 = opt_trim(&form, "sha256");
        let description = form_field(&form, "description").to_string();
        let enabled = form_checkbox(&form, "enabled");
        let existing = state
            .config()
            .webfilter
            .sources
            .iter()
            .find(|s| s.name == name)
            .cloned();
        let (label, source) = match existing {
            Some(old) => (
                "webfilter.source.update",
                CategorySource {
                    name: name.clone(),
                    enabled,
                    category,
                    url,
                    format,
                    update_interval_secs,
                    sha256,
                    domains: old.domains,
                    last_updated_at: old.last_updated_at,
                    last_status: old.last_status,
                    last_count: old.last_count,
                    description,
                },
            ),
            None => (
                "webfilter.source.create",
                CategorySource {
                    name: name.clone(),
                    enabled,
                    category,
                    url,
                    format,
                    update_interval_secs,
                    sha256,
                    domains: Vec::new(),
                    last_updated_at: None,
                    last_status: None,
                    last_count: 0,
                    description,
                },
            ),
        };
        let target = name.clone();
        state.mutate_config(actor.actor_name(), label, &name, None, move |cfg| {
            if let Some(pos) = cfg.webfilter.sources.iter().position(|s| s.name == target) {
                cfg.webfilter.sources[pos] = source.clone();
            } else {
                cfg.webfilter.sources.push(source.clone());
            }
            Ok(())
        })?;
        Ok(redirect_flash(
            "/services/webfilter",
            "success",
            &format!("Category source `{name}` saved."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn webfilter_source_delete(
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
            "webfilter.source.delete",
            &name,
            None,
            move |cfg| {
                let pos = cfg
                    .webfilter
                    .sources
                    .iter()
                    .position(|s| s.name == target)
                    .ok_or_else(|| ApiError::not_found("category source not found"))?;
                cfg.webfilter.sources.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/webfilter",
            "success",
            &format!("Category source `{name}` deleted."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn webfilter_source_sync(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(name): Path<String>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    if let Err(e) = verify_form(&actor, &form) {
        return ui_result(&state, Some(&actor), Err(e));
    }
    if let Err(e) = actor.require_write() {
        return ui_result(&state, Some(&actor), Err(e));
    }
    match crate::webfilter_runtime::sync_source(&state, &name).await {
        Ok(config) => {
            let count = config
                .sources
                .iter()
                .find(|s| s.name == name)
                .map(|s| s.last_count)
                .unwrap_or(0);
            redirect_flash(
                "/services/webfilter",
                "success",
                &format!("Category source `{name}` synced ({count} domains)."),
            )
        }
        Err(e) => redirect_flash(
            "/services/webfilter",
            "danger",
            &format!("Category source sync failed: {e}"),
        ),
    }
}

async fn webfilter_sync_all(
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
    let synced = crate::webfilter_runtime::sync_due_sources(&state).await;
    redirect_flash(
        "/services/webfilter",
        "success",
        &format!("Synced {synced} category source(s)."),
    )
}

async fn webfilter_block_page_save(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let name = form_required(&form, "name", "Block page name")?;
        let title = {
            let raw = form_field(&form, "title");
            if raw.is_empty() {
                "Web Filter Blocked".to_string()
            } else {
                raw.to_string()
            }
        };
        let body_html = raw_field(&form, "body_html").to_string();
        let redirect_url = opt_trim(&form, "redirect_url");
        let description = form_field(&form, "description").to_string();
        let page = BlockPage {
            name: name.clone(),
            title,
            body_html,
            redirect_url,
            description,
        };
        let exists = state
            .config()
            .webfilter
            .block_pages
            .iter()
            .any(|p| p.name == name);
        let label = if exists {
            "webfilter.block_page.update"
        } else {
            "webfilter.block_page.create"
        };
        let target = name.clone();
        state.mutate_config(actor.actor_name(), label, &name, None, move |cfg| {
            if let Some(pos) = cfg
                .webfilter
                .block_pages
                .iter()
                .position(|p| p.name == target)
            {
                cfg.webfilter.block_pages[pos] = page.clone();
            } else {
                cfg.webfilter.block_pages.push(page.clone());
            }
            Ok(())
        })?;
        Ok(redirect_flash(
            "/services/webfilter",
            "success",
            &format!("Block page `{name}` saved."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

async fn webfilter_block_page_delete(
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
            "webfilter.block_page.delete",
            &name,
            None,
            move |cfg| {
                let pos = cfg
                    .webfilter
                    .block_pages
                    .iter()
                    .position(|p| p.name == target)
                    .ok_or_else(|| ApiError::not_found("block page not found"))?;
                cfg.webfilter.block_pages.remove(pos);
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/webfilter",
            "success",
            &format!("Block page `{name}` deleted."),
        ))
    })();
    ui_result(&state, Some(&actor), result)
}

// ------------------------------------------------------------------ Antivirus

#[derive(Template)]
#[template(path = "services_antivirus.html")]
struct AntivirusTemplate {
    common: super::PageCommon,
    ready: bool,
    clamd_installed: bool,
    c_icap_installed: bool,
    memory_mb: Option<u64>,
    memory_required_mb: u32,
    memory_ok: bool,
    enabled: bool,
    fail_open: bool,
    scan_executables: bool,
    scan_documents: bool,
    scan_archives: bool,
    block_encrypted_archives: bool,
    max_file_size_mb: u32,
    max_archive_depth: u8,
    scan_timeout_secs: u32,
    signature_update_interval_secs: u32,
    clamd_socket: String,
    icap_host: String,
    icap_port: u16,
    icap_service: String,
    min_memory_mb: u32,
    description: String,
}

async fn antivirus_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/services/antivirus",
        "Antivirus",
        flash.as_ref(),
    );
    let status = crate::webfilter_runtime::antivirus_status(&state).await;
    let cfg = state.config().antivirus;
    let tpl = AntivirusTemplate {
        common,
        ready: status["ready"].as_bool().unwrap_or(false),
        clamd_installed: status["clamd_installed"].as_bool().unwrap_or(false),
        c_icap_installed: status["c_icap_installed"].as_bool().unwrap_or(false),
        memory_mb: status["memory_mb"].as_u64(),
        memory_required_mb: cfg.min_memory_mb,
        memory_ok: status["memory_ok"].as_bool().unwrap_or(false),
        enabled: cfg.enabled,
        fail_open: cfg.fail_open,
        scan_executables: cfg.scan_executables,
        scan_documents: cfg.scan_documents,
        scan_archives: cfg.scan_archives,
        block_encrypted_archives: cfg.block_encrypted_archives,
        max_file_size_mb: cfg.max_file_size_mb,
        max_archive_depth: cfg.max_archive_depth,
        scan_timeout_secs: cfg.scan_timeout_secs,
        signature_update_interval_secs: cfg.signature_update_interval_secs,
        clamd_socket: cfg.clamd_socket,
        icap_host: cfg.icap_host.to_string(),
        icap_port: cfg.icap_port,
        icap_service: cfg.icap_service,
        min_memory_mb: cfg.min_memory_mb,
        description: cfg.description,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn antivirus_settings(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    body: String,
) -> Response {
    let result = (|| -> Result<Response, ApiError> {
        let form = parse_form(&body);
        verify_form(&actor, &form)?;
        actor.require_write()?;
        let mut updated = state.config().antivirus;
        updated.enabled = form_checkbox(&form, "enabled");
        updated.fail_open = form_checkbox(&form, "fail_open");
        updated.scan_executables = form_checkbox(&form, "scan_executables");
        updated.scan_documents = form_checkbox(&form, "scan_documents");
        updated.scan_archives = form_checkbox(&form, "scan_archives");
        updated.block_encrypted_archives = form_checkbox(&form, "block_encrypted_archives");
        updated.max_file_size_mb = form_u32(&form, "max_file_size_mb", "Maximum scan file size")?;
        updated.max_archive_depth = form_u8(&form, "max_archive_depth", "Maximum archive depth")?;
        updated.scan_timeout_secs = form_u32(&form, "scan_timeout_secs", "Scan timeout")?;
        updated.signature_update_interval_secs = form_u32(
            &form,
            "signature_update_interval_secs",
            "Signature update interval",
        )?;
        updated.clamd_socket = form_field(&form, "clamd_socket").to_string();
        updated.icap_host = form_field(&form, "icap_host")
            .parse::<IpAddr>()
            .map_err(|_| ApiError::bad_request("ICAP host must be an IP address"))?;
        updated.icap_port = form_u16(&form, "icap_port", "ICAP port")?;
        updated.icap_service = form_field(&form, "icap_service").to_string();
        updated.min_memory_mb = form_u32(&form, "min_memory_mb", "Minimum memory")?;
        updated.description = form_field(&form, "description").to_string();
        state.mutate_config(
            actor.actor_name(),
            "antivirus.settings.update",
            "antivirus",
            None,
            move |cfg| {
                cfg.antivirus = updated.clone();
                Ok(())
            },
        )?;
        Ok(redirect_flash(
            "/services/antivirus",
            "success",
            "Antivirus settings saved.",
        ))
    })();
    ui_result(&state, Some(&actor), result)
}
