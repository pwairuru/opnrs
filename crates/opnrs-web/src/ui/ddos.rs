//! Firewall DDoS protection page: global settings summary, live pf counters,
//! overload table management and protected rule overview.

use super::visibility::exec;
use super::{
    common_for, form_field, parse_form, redirect_flash, render_template, ui_error, verify_form,
    Flash,
};
use crate::auth::AuthActor;
use crate::error::ApiError;
use crate::state::AppState;
use crate::status::{parse_pf_info, PfInfo};
use crate::visibility::{
    parse_table_entries, pf_table_flush_spec, pf_table_modify_spec, pf_table_show_spec,
};
use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Router};
use opnrs_core::exec::CommandSpec;
use opnrs_core::AuditOutcome;
use opnrs_pf::{FilterRule, OverloadFlush, SourceTrack, StateMode, Syncookies};
use std::collections::HashMap;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/firewall/ddos", get(ddos_page))
        .route("/firewall/ddos/tables/{name}/flush", post(ddos_table_flush))
        .route(
            "/firewall/ddos/tables/{name}/entries/delete",
            post(ddos_table_entry_delete),
        )
}

struct LimitRow {
    label: String,
    value: String,
}

struct OverloadTableRow {
    name: String,
    entries: Vec<String>,
}

struct ProtectedRuleRow {
    id: String,
    position: usize,
    enabled: bool,
    label: String,
    interface: String,
    protection: String,
}

#[derive(Template)]
#[template(path = "firewall_ddos.html")]
struct DdosTemplate {
    common: super::PageCommon,
    can_write: bool,
    syncookies: String,
    state_defaults: String,
    reassembly: String,
    limits: Vec<LimitRow>,
    errors: Vec<String>,
    pf_available: bool,
    pf_current_entries: String,
    pf_state_limit: String,
    pf_src_limit: String,
    pf_synproxy: String,
    overload_tables: Vec<OverloadTableRow>,
    protected_rules: Vec<ProtectedRuleRow>,
}

fn limit_row(label: &str, value: Option<u32>) -> LimitRow {
    LimitRow {
        label: label.to_string(),
        value: value
            .map(|v| v.to_string())
            .unwrap_or_else(|| "pf default".to_string()),
    }
}

fn has_ddos_options(rule: &FilterRule) -> bool {
    rule.max_src_states.is_some()
        || rule.max_src_nodes.is_some()
        || rule.max_src_conn.is_some()
        || rule.max_src_conn_rate.is_some()
        || rule.source_track.is_some()
        || rule
            .overload_table
            .as_deref()
            .map(str::trim)
            .is_some_and(|t| !t.is_empty())
        || !matches!(rule.overload_flush, OverloadFlush::None)
        || rule.no_sync
        || rule.state == StateMode::Synproxy
}

fn rule_display_label(rule: &FilterRule) -> String {
    if !rule.label.trim().is_empty() {
        rule.label.clone()
    } else if !rule.description.trim().is_empty() {
        rule.description.clone()
    } else {
        rule.id.to_string()
    }
}

fn rule_protection_summary(rule: &FilterRule) -> String {
    let mut parts = Vec::new();
    if rule.state == StateMode::Synproxy {
        parts.push("synproxy state".to_string());
    }
    if let Some(n) = rule.max_src_states {
        parts.push(format!("max-src-states {n}"));
    }
    if let Some(n) = rule.max_src_nodes {
        parts.push(format!("max-src-nodes {n}"));
    }
    if let Some(n) = rule.max_src_conn {
        parts.push(format!("max-src-conn {n}"));
    }
    if let Some(rate) = rule.max_src_conn_rate.as_ref() {
        parts.push(format!("max-src-conn-rate {}/{}", rate.count, rate.seconds));
    }
    if let Some(track) = rule.source_track.as_ref() {
        let track = match track {
            SourceTrack::Rule => "rule",
            SourceTrack::Global => "global",
        };
        parts.push(format!("source-track {track}"));
    }
    if let Some(table) = rule
        .overload_table
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        match &rule.overload_flush {
            OverloadFlush::None => parts.push(format!("overload {table}")),
            OverloadFlush::Flush => parts.push(format!("overload {table} flush")),
            OverloadFlush::Global => parts.push(format!("overload {table} flush global")),
        }
    }
    if rule.no_sync {
        parts.push("no-sync".to_string());
    }
    parts.join(", ")
}

fn count_text(value: Option<u64>) -> String {
    value
        .map(|v| v.to_string())
        .unwrap_or_else(|| "-".to_string())
}

async fn ddos_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(
        &state,
        &actor,
        "/firewall/ddos",
        "DDoS Protection",
        flash.as_ref(),
    );
    let (syncookies, state_defaults, reassembly, limits, overload_names, protected_rules) = {
        let cfg = state.config();
        let settings = &cfg.firewall.settings;
        let syncookies = match &settings.syncookies {
            Syncookies::Never => "never",
            Syncookies::Adaptive => "adaptive",
            Syncookies::Always => "always",
        }
        .to_string();
        let mut defaults = Vec::new();
        if settings.state_defaults.pflow {
            defaults.push("pflow");
        }
        if settings.state_defaults.no_sync {
            defaults.push("no-sync");
        }
        let state_defaults = if defaults.is_empty() {
            "None (pf defaults)".to_string()
        } else {
            defaults.join(", ")
        };
        let reassembly = match &settings.reassemble {
            None => "pf default".to_string(),
            Some(r) => {
                let base = if r.enabled { "yes" } else { "no" };
                if r.no_df {
                    format!("{base} no-df")
                } else {
                    base.to_string()
                }
            }
        };
        let limits = vec![
            limit_row("Limit states", settings.limit_states),
            limit_row("Limit source nodes", settings.limit_src_nodes),
            limit_row("Limit fragments", settings.limit_frags),
            limit_row("Limit tables", settings.limit_tables),
            limit_row("Limit table entries", settings.limit_table_entries),
            limit_row("Limit anchors", settings.limit_anchors),
            limit_row("Limit packet delay packets", settings.limit_pktdelay_pkts),
        ];
        let mut overload_names: Vec<String> = Vec::new();
        let mut protected_rules = Vec::new();
        for (index, rule) in cfg.firewall.rules.iter().enumerate() {
            if let Some(table) = rule
                .overload_table
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
            {
                if rule.enabled && !overload_names.iter().any(|n| n == table) {
                    overload_names.push(table.to_string());
                }
            }
            if has_ddos_options(rule) {
                protected_rules.push(ProtectedRuleRow {
                    id: rule.id.to_string(),
                    position: index + 1,
                    enabled: rule.enabled,
                    label: rule_display_label(rule),
                    interface: if let Some(rdomain) = rule.rdomain {
                        format!("rdomain {rdomain}")
                    } else {
                        rule.interface.clone()
                    },
                    protection: rule_protection_summary(rule),
                });
            }
        }
        (
            syncookies,
            state_defaults,
            reassembly,
            limits,
            overload_names,
            protected_rules,
        )
    };

    let mut errors = Vec::new();
    let (pf_available, pf_info) =
        match exec(&state, CommandSpec::new("pfctl").args(["-s", "info"])).await {
            Ok(stdout) => (true, parse_pf_info(&stdout)),
            Err(e) => {
                errors.push(format!("pfctl -s info failed: {e}"));
                (false, PfInfo::default())
            }
        };

    let mut overload_tables = Vec::new();
    for name in overload_names {
        let entries = match pf_table_show_spec(&name) {
            Ok(spec) => match exec(&state, spec).await {
                Ok(stdout) => parse_table_entries(&stdout),
                Err(e) => {
                    errors.push(format!("pfctl table `{name}` failed: {e}"));
                    Vec::new()
                }
            },
            Err(e) => {
                errors.push(format!("table `{name}`: {e}"));
                Vec::new()
            }
        };
        overload_tables.push(OverloadTableRow { name, entries });
    }

    render_template(
        StatusCode::OK,
        &DdosTemplate {
            common,
            can_write: actor.role.can_write(),
            syncookies,
            state_defaults,
            reassembly,
            limits,
            errors,
            pf_available,
            pf_current_entries: count_text(pf_info.current_entries),
            pf_state_limit: count_text(pf_info.state_limit),
            pf_src_limit: count_text(pf_info.src_limit),
            pf_synproxy: count_text(pf_info.synproxy),
            overload_tables,
            protected_rules,
        },
    )
}

async fn ddos_table_flush(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(name): Path<String>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    if let Err(e) = verify_form(&actor, &form) {
        return ui_error(&state, Some(&actor), &e);
    }
    if let Err(e) = actor.require_write() {
        return ui_error(&state, Some(&actor), &e);
    }
    let spec = match pf_table_flush_spec(&name) {
        Ok(spec) => spec,
        Err(e) => return ui_error(&state, Some(&actor), &ApiError::bad_request(e)),
    };
    match exec(&state, spec).await {
        Ok(_) => {
            state.audit_event(
                actor.actor_name(),
                "firewall.table.flush",
                &name,
                AuditOutcome::Success,
            );
            redirect_flash(
                "/firewall/ddos",
                "success",
                &format!("Table `{name}` flushed."),
            )
        }
        Err(e) => {
            state.audit_event(
                actor.actor_name(),
                "firewall.table.flush",
                &name,
                AuditOutcome::Failure,
            );
            ui_error(
                &state,
                Some(&actor),
                &ApiError::apply(format!("table flush failed: {e}")),
            )
        }
    }
}

async fn ddos_table_entry_delete(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Path(name): Path<String>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    if let Err(e) = verify_form(&actor, &form) {
        return ui_error(&state, Some(&actor), &e);
    }
    if let Err(e) = actor.require_write() {
        return ui_error(&state, Some(&actor), &e);
    }
    let entry = form_field(&form, "entry").to_string();
    if entry.is_empty() {
        return ui_error(
            &state,
            Some(&actor),
            &ApiError::bad_request("entry is required"),
        );
    }
    let spec = match pf_table_modify_spec("delete", &name, &entry) {
        Ok(spec) => spec,
        Err(e) => return ui_error(&state, Some(&actor), &ApiError::bad_request(e)),
    };
    let target = format!("{name}:{entry}");
    match exec(&state, spec).await {
        Ok(_) => {
            state.audit_event(
                actor.actor_name(),
                "firewall.table.delete",
                &target,
                AuditOutcome::Success,
            );
            redirect_flash(
                "/firewall/ddos",
                "success",
                &format!("Table `{name}` entry deleted."),
            )
        }
        Err(e) => {
            state.audit_event(
                actor.actor_name(),
                "firewall.table.delete",
                &target,
                AuditOutcome::Failure,
            );
            ui_error(
                &state,
                Some(&actor),
                &ApiError::apply(format!("table delete failed: {e}")),
            )
        }
    }
}
