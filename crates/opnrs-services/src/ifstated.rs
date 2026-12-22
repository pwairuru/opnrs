//! Interface state daemon (`ifstated(8)`) configuration model, validation and
//! rendering.

use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::Write as _;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IfstatedTransition {
    pub expression: String,
    #[serde(default)]
    pub commands: Vec<String>,
    #[serde(default)]
    pub set_state: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IfstatedState {
    pub name: String,
    #[serde(default)]
    pub init_commands: Vec<String>,
    #[serde(default)]
    pub transitions: Vec<IfstatedTransition>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct IfstatedConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub init_state: Option<String>,
    #[serde(default)]
    pub states: Vec<IfstatedState>,
}

fn valid_state_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn valid_expression(expression: &str) -> bool {
    if expression.trim().is_empty() {
        return false;
    }
    !expression
        .chars()
        .any(|c| c.is_control() || matches!(c, '{' | '}' | '`'))
}

fn valid_command(command: &str) -> bool {
    if command.trim().is_empty() {
        return false;
    }
    !command
        .chars()
        .any(|c| c.is_control() || matches!(c, '"' | '\\' | '{' | '}'))
}

impl IfstatedConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if self.enabled && self.states.is_empty() {
            report.error(
                "states",
                "states_required",
                "at least one state is required when ifstated is enabled",
            );
        }

        let mut seen_names: HashSet<&str> = HashSet::new();
        let mut state_names: HashSet<&str> = HashSet::new();
        for (i, state) in self.states.iter().enumerate() {
            let base = format!("states[{i}]");
            if !valid_state_name(&state.name) {
                report.error(
                    format!("{base}.name"),
                    "invalid_state_name",
                    format!("invalid ifstated state name: {:?}", state.name),
                );
            }
            if !seen_names.insert(state.name.as_str()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_state",
                    format!("duplicate ifstated state: {:?}", state.name),
                );
            }
            state_names.insert(state.name.as_str());
        }

        if let Some(init_state) = &self.init_state {
            if !state_names.contains(init_state.as_str()) {
                report.error(
                    "init_state",
                    "unknown_state",
                    format!("init_state references unknown state: {init_state:?}"),
                );
            }
        }

        for (i, state) in self.states.iter().enumerate() {
            let base = format!("states[{i}]");
            if state.init_commands.is_empty() && state.transitions.is_empty() {
                report.error(
                    base.clone(),
                    "empty_state",
                    "state must contain at least one init command or transition",
                );
            }
            for (j, command) in state.init_commands.iter().enumerate() {
                if !valid_command(command) {
                    report.error(
                        format!("{base}.init_commands[{j}]"),
                        "invalid_command",
                        "state init command must be non-empty and must not contain quotes, backslashes, braces or control characters",
                    );
                }
            }
            for (t, transition) in state.transitions.iter().enumerate() {
                let tbase = format!("{base}.transitions[{t}]");
                if transition.commands.is_empty() && transition.set_state.is_none() {
                    report.error(
                        tbase.clone(),
                        "empty_transition",
                        "transition must contain at least one command or set_state",
                    );
                }
                if !valid_expression(&transition.expression) {
                    report.error(
                        format!("{tbase}.expression"),
                        "invalid_expression",
                        "transition expression must be non-empty and must not contain braces, backticks or control characters",
                    );
                }
                for (j, command) in transition.commands.iter().enumerate() {
                    if !valid_command(command) {
                        report.error(
                            format!("{tbase}.commands[{j}]"),
                            "invalid_command",
                            "transition command must be non-empty and must not contain quotes, backslashes, braces or control characters",
                        );
                    }
                }
                if let Some(target) = &transition.set_state {
                    if !state_names.contains(target.as_str()) {
                        report.error(
                            format!("{tbase}.set_state"),
                            "unknown_state",
                            format!("set_state references unknown state: {target:?}"),
                        );
                    }
                }
            }
        }

        crate::util::log_validation("ifstated", &report);
        report
    }

    pub fn render_ifstated_conf(&self) -> String {
        render_ifstated_conf(self)
    }
}

/// Render an OpenBSD `ifstated.conf(5)` file. Logs state and transition
/// counts plus output size at `debug`; command contents are never logged.
pub fn render_ifstated_conf(config: &IfstatedConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    if let Some(init_state) = &config.init_state {
        let _ = writeln!(out, "init-state \"{init_state}\"");
    }
    for (i, state) in config.states.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let _ = writeln!(out, "state \"{}\" {{", state.name);
        if !state.init_commands.is_empty() {
            out.push_str("  init {\n");
            for command in &state.init_commands {
                let _ = writeln!(out, "    run \"{command}\"");
            }
            out.push_str("  }\n");
        }
        for transition in &state.transitions {
            let _ = writeln!(out, "  if {} {{", transition.expression);
            for command in &transition.commands {
                let _ = writeln!(out, "    run \"{command}\"");
            }
            if let Some(target) = &transition.set_state {
                let _ = writeln!(out, "    set-state \"{target}\"");
            }
            out.push_str("  }\n");
        }
        out.push_str("}\n");
    }
    let transitions: usize = config
        .states
        .iter()
        .map(|state| state.transitions.len())
        .sum();
    tracing::debug!(
        artifact = "ifstated.conf",
        states = config.states.len(),
        transitions = transitions,
        bytes = out.len(),
        "rendered ifstated configuration"
    );
    out
}
