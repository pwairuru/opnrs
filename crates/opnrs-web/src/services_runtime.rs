//! Runtime rc.d service listing and start/stop/restart actions shared by the
//! REST API and the web UI. All commands are shell-free `rcctl` CommandSpecs.

use crate::auth::AuthActor;
use crate::error::ApiError;
use crate::state::AppState;
use opnrs_apply::{
    list_enabled_services_command, managed_services, parse_service_list, service_command,
    ServiceAction,
};
use opnrs_core::exec::CommandOutput;
use opnrs_core::AuditOutcome;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub name: String,
    pub managed: bool,
    pub plugins: Vec<String>,
    pub flags: Vec<String>,
    pub enabled: bool,
    pub running: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceSnapshot {
    pub services: Vec<ServiceStatus>,
    pub enabled: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceActionResult {
    pub service: String,
    pub action: String,
    pub command: String,
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

fn run(
    state: &AppState,
    spec: opnrs_core::CommandSpec,
    errors: &mut Vec<String>,
) -> Option<CommandOutput> {
    let command = spec.redacted();
    match state.executor.execute(&spec) {
        Ok(out) => Some(out),
        Err(e) => {
            tracing::debug!(
                command = %command,
                error = %e,
                "service command could not run"
            );
            errors.push(format!("`{}` failed: {e}", command));
            None
        }
    }
}

/// Collect managed services (active plugins + pf) and enabled rc.d services,
/// with running state from `rcctl check <name>`. Failures are captured in
/// `errors` rather than failing the request; command execution failures are
/// logged at debug level with redacted commands.
pub fn gather_services(state: &AppState) -> ServiceSnapshot {
    gather_services_with_enabled(state, None)
}

/// Like [`gather_services`] but skips the slow `rcctl ls on` probe when the
/// caller already has an enabled-services list from a cached status snapshot.
pub fn gather_services_with_enabled(
    state: &AppState,
    cached_enabled: Option<Vec<String>>,
) -> ServiceSnapshot {
    let mut errors = Vec::new();
    let managed = match managed_services(&state.registry, &state.config()) {
        Ok(list) => list,
        Err(e) => {
            tracing::debug!(error = %e, "managed services unavailable");
            errors.push(format!("managed services unavailable: {e}"));
            Vec::new()
        }
    };

    let enabled = match cached_enabled {
        Some(list) => list,
        None => run(state, list_enabled_services_command(), &mut errors)
            .map(|out| {
                if out.success() {
                    parse_service_list(&out.stdout)
                } else {
                    tracing::debug!(
                        command = "rcctl ls on",
                        status = out.status,
                        "service listing command failed"
                    );
                    errors.push(format!(
                        "`rcctl ls on` exited with status {}: {}",
                        out.status,
                        out.stderr.trim()
                    ));
                    Vec::new()
                }
            })
            .unwrap_or_default(),
    };

    let enabled_set: HashSet<String> = enabled.iter().cloned().collect();
    let mut order: Vec<String> = Vec::new();
    let mut rows: Vec<ServiceStatus> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for svc in &managed {
        if seen.insert(svc.name.clone()) {
            order.push(svc.name.clone());
            rows.push(ServiceStatus {
                name: svc.name.clone(),
                managed: true,
                plugins: svc.plugins.clone(),
                flags: svc.flags.clone(),
                enabled: enabled_set.contains(&svc.name),
                running: None,
            });
        }
    }
    for name in &enabled {
        if seen.insert(name.clone()) {
            order.push(name.clone());
            rows.push(ServiceStatus {
                name: name.clone(),
                managed: false,
                plugins: Vec::new(),
                flags: Vec::new(),
                enabled: true,
                running: None,
            });
        }
    }

    for row in &mut rows {
        match service_command(ServiceAction::Check, &row.name) {
            Ok(spec) => {
                if let Some(out) = run(state, spec, &mut errors) {
                    row.running = Some(out.success());
                }
            }
            Err(e) => errors.push(e.to_string()),
        }
    }
    let _ = order;

    tracing::debug!(
        services = rows.len(),
        enabled = enabled.len(),
        errors = errors.len(),
        "service snapshot collected"
    );

    ServiceSnapshot {
        services: rows,
        enabled,
        errors,
    }
}

/// Execute start/stop/restart for a validated service name, enforce write
/// permissions, and record an audit event.
///
/// The actor, service name, action, redacted command, exit status and outcome
/// are logged. Rejected requests are logged at warn level without raw
/// unvalidated path segments, and command failures include the status or
/// executor error but never command output contents.
pub fn execute_service_action(
    state: &AppState,
    actor: &AuthActor,
    name: &str,
    action_str: &str,
) -> Result<ServiceActionResult, ApiError> {
    actor.require_write()?;
    let action = ServiceAction::parse(action_str).map_err(|e| {
        tracing::warn!(
            actor = %actor.actor_name(),
            outcome = "failure",
            reason = "invalid service action",
            "service action rejected"
        );
        ApiError::bad_request(e.to_string())
    })?;
    if !action.is_mutating() {
        tracing::warn!(
            actor = %actor.actor_name(),
            outcome = "failure",
            reason = "non-mutating service action",
            "service action rejected"
        );
        return Err(ApiError::bad_request(
            "only start, stop and restart actions are allowed",
        ));
    }
    let spec = service_command(action, name).map_err(|e| {
        tracing::warn!(
            actor = %actor.actor_name(),
            outcome = "failure",
            reason = "invalid service name",
            "service action rejected"
        );
        ApiError::bad_request(e.to_string())
    })?;
    let managed = managed_services(&state.registry, &state.config()).map_err(|e| {
        tracing::warn!(
            actor = %actor.actor_name(),
            outcome = "failure",
            reason = "managed service lookup failed",
            "service action rejected"
        );
        ApiError::internal(format!("cannot resolve managed services: {e}"))
    })?;
    if !managed.iter().any(|svc| svc.name == name) {
        tracing::warn!(
            actor = %actor.actor_name(),
            service = %crate::auth::sanitize_log_field(name),
            outcome = "failure",
            reason = "service is not managed by an active plugin",
            "service action rejected"
        );
        return Err(ApiError::forbidden(
            "service is not managed by an active plugin",
        ));
    }
    // pf is a special rc.conf variable without an rc.d(8) script, so rcctl
    // cannot start, stop or restart it. The firewall rules are applied through
    // the configuration apply path instead.
    if name == "pf" {
        tracing::warn!(
            actor = %actor.actor_name(),
            service = name,
            action = action.as_str(),
            outcome = "failure",
            reason = "pf is controlled by the firewall configuration",
            "service action rejected"
        );
        return Err(ApiError::bad_request(
            "pf is controlled by the firewall configuration; use Apply changes instead",
        ));
    }
    let action_label = format!("service.{}", action.as_str());
    let command = spec.redacted();
    match state.executor.execute(&spec) {
        Ok(out) if out.success() => {
            state.audit_event(
                actor.actor_name(),
                &action_label,
                name,
                AuditOutcome::Success,
            );
            tracing::info!(
                actor = %actor.actor_name(),
                service = name,
                action = action.as_str(),
                outcome = "success",
                status = out.status,
                command = %command,
                "service action completed"
            );
            Ok(ServiceActionResult {
                service: name.to_string(),
                action: action.as_str().to_string(),
                command,
                status: out.status,
                stdout: out.stdout,
                stderr: out.stderr,
            })
        }
        Ok(out) => {
            state.audit_event(
                actor.actor_name(),
                &action_label,
                name,
                AuditOutcome::Failure,
            );
            tracing::warn!(
                actor = %actor.actor_name(),
                service = name,
                action = action.as_str(),
                outcome = "failure",
                status = out.status,
                command = %command,
                "service action failed"
            );
            Err(ApiError::new(
                axum::http::StatusCode::BAD_GATEWAY,
                "service_action_failed",
                format!(
                    "{} failed with status {}: {}",
                    command,
                    out.status,
                    out.stderr.trim()
                ),
            ))
        }
        Err(e) => {
            state.audit_event(
                actor.actor_name(),
                &action_label,
                name,
                AuditOutcome::Failure,
            );
            tracing::warn!(
                actor = %actor.actor_name(),
                service = name,
                action = action.as_str(),
                outcome = "failure",
                command = %command,
                error = %e,
                "service action could not run"
            );
            Err(ApiError::apply(format!(
                "service action `{}` could not run: {e}",
                command
            )))
        }
    }
}
