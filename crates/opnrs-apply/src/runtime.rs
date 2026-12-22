//! Runtime service actions (start/stop/restart/check) for native rc.d daemons.
//!
//! All operations are shell-free `rcctl(8)` command specifications. Service
//! names and actions are validated before a command is built so untrusted web
//! or API input can never be interpreted as flags or arbitrary commands.

use opnrs_config::Config;
use opnrs_core::error::{Error, Result};
use opnrs_core::exec::CommandSpec;
use opnrs_plugins::PluginRegistry;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// A supported service action. `Check` is read-only status probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
    Check,
}

impl ServiceAction {
    pub fn as_str(self) -> &'static str {
        match self {
            ServiceAction::Start => "start",
            ServiceAction::Stop => "stop",
            ServiceAction::Restart => "restart",
            ServiceAction::Check => "check",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "start" => Ok(ServiceAction::Start),
            "stop" => Ok(ServiceAction::Stop),
            "restart" => Ok(ServiceAction::Restart),
            "check" => Ok(ServiceAction::Check),
            other => Err(Error::InvalidInput(format!(
                "unsupported service action: {other:?} (expected start, stop, restart or check)"
            ))),
        }
    }

    pub fn is_mutating(self) -> bool {
        !matches!(self, ServiceAction::Check)
    }
}

/// Validate an rc.d service name: lowercase letter followed by lowercase
/// letters, digits or underscore, max 32 chars. Rejects flags, paths, quotes,
/// whitespace and control characters.
pub fn valid_service_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() => {}
        _ => return false,
    }
    name.len() <= 32 && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Build a validated `rcctl <action> <service>` command.
pub fn service_command(action: ServiceAction, service: &str) -> Result<CommandSpec> {
    if !valid_service_name(service) {
        return Err(Error::InvalidInput(format!(
            "invalid service name: {service:?}"
        )));
    }
    Ok(CommandSpec::new("rcctl").args([action.as_str(), service]))
}

/// `rcctl ls all` command (all rc.d services installed on the host).
pub fn list_all_services_command() -> CommandSpec {
    CommandSpec::new("rcctl").args(["ls", "all"])
}

/// `rcctl ls on` command (services enabled in rc.conf.local).
pub fn list_enabled_services_command() -> CommandSpec {
    CommandSpec::new("rcctl").args(["ls", "on"])
}

/// Parse newline-separated `rcctl ls` output into unique, validated service names.
pub fn parse_service_list(output: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in output.lines() {
        let name = line.trim();
        if valid_service_name(name) && seen.insert(name.to_string()) {
            out.push(name.to_string());
        }
    }
    out
}

/// A service managed by an active OPNrs plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedService {
    pub name: String,
    pub flags: Vec<String>,
    pub plugins: Vec<String>,
}

/// Derive the rc.d services contributed by the active plugin set and current
/// configuration. Includes `pf` when the firewall plugin is active (it is
/// enabled through `pf=YES` in `rc.conf.local` instead of a `ServiceSpec`).
pub fn managed_services(registry: &PluginRegistry, config: &Config) -> Result<Vec<ManagedService>> {
    let active = registry.resolve_config(config)?;
    let mut order: Vec<String> = Vec::new();
    let mut by_name: std::collections::HashMap<String, ManagedService> =
        std::collections::HashMap::new();

    if registry.is_active("firewall", config)? {
        order.push("pf".to_string());
        by_name.insert(
            "pf".to_string(),
            ManagedService {
                name: "pf".to_string(),
                flags: Vec::new(),
                plugins: vec!["firewall".to_string()],
            },
        );
    }

    for plugin in active {
        let info = plugin.info();
        for svc in plugin.services(config) {
            if !valid_service_name(&svc.name) {
                return Err(Error::InvalidInput(format!(
                    "plugin {} requested invalid service name: {:?}",
                    info.id, svc.name
                )));
            }
            if let Some(existing) = by_name.get_mut(&svc.name) {
                for f in svc.flags {
                    if !existing.flags.contains(&f) {
                        existing.flags.push(f);
                    }
                }
                if !existing.plugins.contains(&info.id) {
                    existing.plugins.push(info.id.clone());
                }
            } else {
                order.push(svc.name.clone());
                by_name.insert(
                    svc.name.clone(),
                    ManagedService {
                        name: svc.name,
                        flags: svc.flags,
                        plugins: vec![info.id.clone()],
                    },
                );
            }
        }
    }

    Ok(order
        .into_iter()
        .filter_map(|name| by_name.remove(&name))
        .collect())
}
