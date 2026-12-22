//! RADIUS server (`radiusd(8)`) configuration model, renderer and secret
//! helpers for `radiusd.conf(5)`.
//!
//! # Secrets
//!
//! Client shared secrets (`RadiusdClient::secret`) and module option values
//! whose key contains `secret` or `password` (case-insensitive) are secret
//! material. They stay ordinary serializable model fields so the renderer can
//! emit the configuration, while [`Debug`] output redacts them as
//! `<redacted>`. API and UI callers use [`redact_radiusd`] with the workspace
//! `[redacted]` placeholder and restore stored values through
//! [`preserve_radiusd_secrets`]. Rendered files must be installed with private
//! permissions (0600).

use crate::util::{cidr_network, escape_quoted, valid_abs_path, valid_secret_token};
use ipnet::IpNet;
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fmt::Write as _;
use std::net::IpAddr;

/// Placeholder used in redacted API and UI responses.
pub const REDACTED: &str = "[redacted]";

const DEBUG_REDACTED: &str = "<redacted>";

const AUTH_PORT: u16 = 1812;
const ACCOUNTING_PORT: u16 = 1813;

const PREDEFINED_MODULES: [&str; 6] = [
    "bsdauth",
    "eap2mschap",
    "file",
    "ipcp",
    "radius",
    "standard",
];

fn default_true() -> bool {
    true
}

fn is_predefined_module(name: &str) -> bool {
    PREDEFINED_MODULES.contains(&name)
}

/// True when a module option key names secret material. Matching is
/// case-insensitive and substring based so `secret`, `client_secret` and
/// `password` are all masked.
fn is_secret_option_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("secret") || lower.contains("password")
}

fn valid_listen_address(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => !(v4.is_multicast() || v4.is_broadcast()),
        IpAddr::V6(v6) => !v6.is_multicast(),
    }
}

/// A client network must be a non-default unicast network: prefix length
/// greater than zero and the network address must not be unspecified,
/// multicast or (for IPv4) broadcast.
fn valid_client_network(net: &IpNet) -> bool {
    if net.prefix_len() == 0 {
        return false;
    }
    match net.trunc() {
        IpNet::V4(v4) => {
            let addr = v4.network();
            !(addr.is_unspecified() || addr.is_multicast() || addr.is_broadcast())
        }
        IpNet::V6(v6) => {
            let addr = v6.network();
            !(addr.is_unspecified() || addr.is_multicast())
        }
    }
}

fn valid_module_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-' | b'.'))
}

fn valid_option_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-' | b'.'))
}

fn valid_option_value(value: &str) -> bool {
    let len = value.chars().count();
    (1..=512).contains(&len) && !value.chars().any(|c| c.is_control())
}

fn valid_pattern(pattern: &str) -> bool {
    let len = pattern.chars().count();
    (1..=128).contains(&len)
        && pattern.bytes().all(|b| {
            (0x21..=0x7e).contains(&b)
                && !matches!(b, b'"' | b'\'' | b'\\' | b'#' | b';' | b'{' | b'}')
        })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadiusdListener {
    pub address: IpAddr,
    #[serde(default)]
    pub accounting: bool,
    #[serde(default)]
    pub port: Option<u16>,
}

impl RadiusdListener {
    /// Effective listen port, applying the OpenBSD defaults of 1812 for
    /// authentication and 1813 for accounting when no port is configured.
    pub fn effective_port(&self) -> u16 {
        self.port.unwrap_or(if self.accounting {
            ACCOUNTING_PORT
        } else {
            AUTH_PORT
        })
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadiusdClient {
    pub network: IpNet,
    pub secret: String,
    #[serde(default = "default_true")]
    pub msgauth_required: bool,
}

impl fmt::Debug for RadiusdClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RadiusdClient")
            .field("network", &self.network)
            .field("secret", &DEBUG_REDACTED)
            .field("msgauth_required", &self.msgauth_required)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadiusdModuleOption {
    pub key: String,
    pub value: String,
}

impl fmt::Debug for RadiusdModuleOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = if is_secret_option_key(&self.key) {
            DEBUG_REDACTED
        } else {
            self.value.as_str()
        };
        f.debug_struct("RadiusdModuleOption")
            .field("key", &self.key)
            .field("value", &value)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadiusdModule {
    pub name: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub options: Vec<RadiusdModuleOption>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadiusdAuthRule {
    pub patterns: Vec<String>,
    pub module: String,
    #[serde(default)]
    pub decorate_by: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadiusdAccountRule {
    #[serde(default)]
    pub quick: bool,
    pub patterns: Vec<String>,
    pub module: String,
    #[serde(default)]
    pub decorate_by: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RadiusdConfig {
    pub enabled: bool,
    pub listeners: Vec<RadiusdListener>,
    pub clients: Vec<RadiusdClient>,
    pub modules: Vec<RadiusdModule>,
    pub authenticate: Vec<RadiusdAuthRule>,
    pub authentication_filters: Vec<RadiusdAuthRule>,
    pub accounting: Vec<RadiusdAccountRule>,
}

fn validate_patterns(report: &mut ValidationReport, base: &str, patterns: &[String]) {
    if patterns.is_empty() {
        report.error(
            format!("{base}.patterns"),
            "patterns_required",
            "at least one username pattern is required",
        );
    }
    for (j, pattern) in patterns.iter().enumerate() {
        if !valid_pattern(pattern) {
            report.error(
                format!("{base}.patterns[{j}]"),
                "invalid_pattern",
                format!(
                    "username pattern must be 1..=128 printable non-whitespace ASCII characters without quotes, backslash, braces, comment or semicolon markers: {pattern:?}"
                ),
            );
        }
    }
}

fn validate_auth_rule(
    report: &mut ValidationReport,
    base: &str,
    rule: &RadiusdAuthRule,
    module_names: &HashSet<&str>,
) {
    validate_patterns(report, base, &rule.patterns);
    if !module_names.contains(rule.module.as_str()) {
        report.error(
            format!("{base}.module"),
            "unknown_module",
            format!("module {:?} is not defined in modules", rule.module),
        );
    }
    for (j, deco) in rule.decorate_by.iter().enumerate() {
        if !module_names.contains(deco.as_str()) {
            report.error(
                format!("{base}.decorate_by[{j}]"),
                "unknown_module",
                format!("decorate-by module {:?} is not defined in modules", deco),
            );
        }
    }
}

impl RadiusdConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if self.enabled {
            if self.listeners.is_empty() {
                report.error(
                    "listeners",
                    "listeners_required",
                    "at least one listen directive is required when radiusd is enabled",
                );
            }
            if self.clients.is_empty() {
                report.error(
                    "clients",
                    "clients_required",
                    "at least one RADIUS client is required when radiusd is enabled",
                );
            }
            if self.authenticate.is_empty()
                && self.authentication_filters.is_empty()
                && self.accounting.is_empty()
            {
                report.error(
                    "authenticate",
                    "auth_rule_required",
                    "at least one authenticate, authentication-filter or account rule is required when radiusd is enabled",
                );
            }
        }

        let mut seen_listeners: HashSet<(IpAddr, u16)> = HashSet::new();
        for (i, listener) in self.listeners.iter().enumerate() {
            let base = format!("listeners[{i}]");
            if !valid_listen_address(listener.address) {
                report.error(
                    format!("{base}.address"),
                    "invalid_listen_address",
                    format!("{} is not a usable RADIUS listen address", listener.address),
                );
            }
            if listener.port == Some(0) {
                report.error(
                    format!("{base}.port"),
                    "invalid_port",
                    "RADIUS listen port must not be 0",
                );
            }
            if !seen_listeners.insert((listener.address, listener.effective_port())) {
                report.error(
                    format!("{base}.address"),
                    "duplicate_listener",
                    format!(
                        "duplicate RADIUS listener on {} port {}",
                        listener.address,
                        listener.effective_port()
                    ),
                );
            }
        }

        let mut seen_clients: HashSet<IpNet> = HashSet::new();
        for (i, client) in self.clients.iter().enumerate() {
            let base = format!("clients[{i}]");
            if !valid_client_network(&client.network) {
                report.error(
                    format!("{base}.network"),
                    "invalid_client_network",
                    format!(
                        "{} is not a usable non-default unicast RADIUS client network",
                        client.network
                    ),
                );
            }
            if !seen_clients.insert(client.network.trunc()) {
                report.error(
                    format!("{base}.network"),
                    "duplicate_client_network",
                    format!(
                        "duplicate RADIUS client network: {}",
                        cidr_network(&client.network)
                    ),
                );
            }
            if !valid_secret_token(&client.secret) {
                report.error(
                    format!("{base}.secret"),
                    "invalid_secret",
                    "client secret must be 1..=128 visible ASCII characters without whitespace, control characters, quotes, backslash, comment markers or semicolons",
                );
            }
        }

        let mut module_names: HashSet<&str> = HashSet::new();
        for (i, module) in self.modules.iter().enumerate() {
            let base = format!("modules[{i}]");
            if !valid_module_name(&module.name) {
                report.error(
                    format!("{base}.name"),
                    "invalid_module_name",
                    format!(
                        "module name must start with a letter and contain only letters, digits, '_', '-' or '.' (max 64 chars): {:?}",
                        module.name
                    ),
                );
            }
            if !module_names.insert(module.name.as_str()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_module",
                    format!("duplicate module name: {:?}", module.name),
                );
            }

            let predefined = is_predefined_module(&module.name);
            match &module.path {
                Some(path) => {
                    if predefined {
                        report.error(
                            format!("{base}.path"),
                            "path_not_allowed",
                            format!(
                                "predefined module {:?} must not specify a path",
                                module.name
                            ),
                        );
                    }
                    if !valid_abs_path(path) {
                        report.error(
                            format!("{base}.path"),
                            "invalid_module_path",
                            "module path must be a safe absolute path without whitespace, quotes or dot-dot components",
                        );
                    }
                }
                None => {
                    if valid_module_name(&module.name) && !predefined {
                        report.error(
                            format!("{base}.path"),
                            "module_path_required",
                            format!(
                                "custom module {:?} requires an absolute module path",
                                module.name
                            ),
                        );
                    }
                }
            }

            let mut seen_keys: HashSet<&str> = HashSet::new();
            for (j, option) in module.options.iter().enumerate() {
                let obase = format!("{base}.options[{j}]");
                if !valid_option_key(&option.key) {
                    report.error(
                        format!("{obase}.key"),
                        "invalid_option_key",
                        format!(
                            "module option key must start with an alphanumeric character and contain only alphanumerics, '_', '-' or '.' (max 64 chars): {:?}",
                            option.key
                        ),
                    );
                }
                if !seen_keys.insert(option.key.as_str()) {
                    report.error(
                        format!("{obase}.key"),
                        "duplicate_option_key",
                        format!("duplicate module option key: {:?}", option.key),
                    );
                }
                if !valid_option_value(&option.value) {
                    report.error(
                        format!("{obase}.value"),
                        "invalid_option_value",
                        "module option value must be 1..=512 characters without control characters",
                    );
                }
            }
        }

        for (i, rule) in self.authenticate.iter().enumerate() {
            validate_auth_rule(
                &mut report,
                &format!("authenticate[{i}]"),
                rule,
                &module_names,
            );
        }
        for (i, rule) in self.authentication_filters.iter().enumerate() {
            validate_auth_rule(
                &mut report,
                &format!("authentication_filters[{i}]"),
                rule,
                &module_names,
            );
        }
        for (i, rule) in self.accounting.iter().enumerate() {
            let base = format!("accounting[{i}]");
            validate_patterns(&mut report, &base, &rule.patterns);
            if !module_names.contains(rule.module.as_str()) {
                report.error(
                    format!("{base}.module"),
                    "unknown_module",
                    format!("module {:?} is not defined in modules", rule.module),
                );
            }
            for (j, deco) in rule.decorate_by.iter().enumerate() {
                if !module_names.contains(deco.as_str()) {
                    report.error(
                        format!("{base}.decorate_by[{j}]"),
                        "unknown_module",
                        format!("decorate-by module {:?} is not defined in modules", deco),
                    );
                }
            }
        }

        crate::util::log_validation("radiusd", &report);
        report
    }

    pub fn render(&self) -> String {
        render_radiusd_conf(self)
    }

    /// Alias for [`RadiusdConfig::render`] mirroring the free function name.
    pub fn render_radiusd_conf(&self) -> String {
        render_radiusd_conf(self)
    }

    pub fn redact_secrets(&mut self) {
        redact_radiusd(self);
    }

    pub fn preserve_secrets(&mut self, existing: &Self) -> Result<(), String> {
        preserve_radiusd_secrets(self, existing)
    }
}

fn write_auth_rule(out: &mut String, keyword: &str, rule: &RadiusdAuthRule) {
    let _ = write!(out, "{keyword} {}", rule.patterns.join(" "));
    let _ = write!(out, " by {}", rule.module);
    if !rule.decorate_by.is_empty() {
        let _ = write!(out, " decorate-by {}", rule.decorate_by.join(" "));
    }
    out.push('\n');
}

fn write_account_rule(out: &mut String, rule: &RadiusdAccountRule) {
    out.push_str("account");
    if rule.quick {
        out.push_str(" quick");
    }
    if !rule.patterns.is_empty() {
        let _ = write!(out, " {}", rule.patterns.join(" "));
    }
    let _ = write!(out, " to {}", rule.module);
    if !rule.decorate_by.is_empty() {
        let _ = write!(out, " decorate-by {}", rule.decorate_by.join(" "));
    }
    out.push('\n');
}

/// Render an OpenBSD `radiusd.conf(5)` file. Logs entry counts and output size
/// at `debug` without logging client secrets or module option values.
pub fn render_radiusd_conf(config: &RadiusdConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");

    for listener in &config.listeners {
        let _ = write!(out, "listen on {}", listener.address);
        if listener.accounting {
            out.push_str(" accounting");
        }
        if let Some(port) = listener.port {
            let _ = write!(out, " port {port}");
        }
        out.push('\n');
    }

    for client in &config.clients {
        let _ = writeln!(out, "client {} {{", cidr_network(&client.network));
        let _ = writeln!(out, "    secret \"{}\"", escape_quoted(&client.secret));
        let _ = writeln!(
            out,
            "    msgauth-required {}",
            if client.msgauth_required { "yes" } else { "no" }
        );
        out.push_str("}\n");
    }

    for module in &config.modules {
        let _ = write!(out, "module {}", module.name);
        if let Some(path) = &module.path {
            let _ = write!(out, " \"{}\"", escape_quoted(path));
        }
        if module.options.is_empty() {
            out.push('\n');
            continue;
        }
        out.push_str(" {\n");
        for option in &module.options {
            let _ = writeln!(
                out,
                "    set {} \"{}\"",
                option.key,
                escape_quoted(&option.value)
            );
        }
        out.push_str("}\n");
    }

    for rule in &config.authenticate {
        write_auth_rule(&mut out, "authenticate", rule);
    }
    for rule in &config.authentication_filters {
        write_auth_rule(&mut out, "authentication-filter", rule);
    }
    for rule in &config.accounting {
        write_account_rule(&mut out, rule);
    }

    tracing::debug!(
        artifact = "radiusd.conf",
        listeners = config.listeners.len(),
        clients = config.clients.len(),
        modules = config.modules.len(),
        authenticate = config.authenticate.len(),
        authentication_filters = config.authentication_filters.len(),
        accounting = config.accounting.len(),
        bytes = out.len(),
        "rendered radiusd configuration"
    );
    out
}

/// Replace secret client and module option values with [`REDACTED`] in place.
/// Empty secrets are left empty. Never logs secret values.
pub fn redact_radiusd(config: &mut RadiusdConfig) {
    for client in &mut config.clients {
        if !client.secret.is_empty() && client.secret != REDACTED {
            client.secret = REDACTED.to_string();
        }
    }
    for module in &mut config.modules {
        for option in &mut module.options {
            if is_secret_option_key(&option.key)
                && !option.value.is_empty()
                && option.value != REDACTED
            {
                option.value = REDACTED.to_string();
            }
        }
    }
}

/// Restore stored client and module option secrets when `incoming` contains
/// [`REDACTED`] placeholders. Clients are matched by network and module
/// options by module name and option key. Returns an error when a placeholder
/// has no stored secret so the literal placeholder can never become an active
/// credential. Never logs secret values.
pub fn preserve_radiusd_secrets(
    incoming: &mut RadiusdConfig,
    existing: &RadiusdConfig,
) -> Result<(), String> {
    for client in &mut incoming.clients {
        if client.secret == REDACTED {
            let old = existing
                .clients
                .iter()
                .find(|item| item.network.trunc() == client.network.trunc());
            match old {
                Some(item) if !item.secret.is_empty() && item.secret != REDACTED => {
                    client.secret = item.secret.clone();
                }
                _ => {
                    return Err(format!(
                        "cannot use {} placeholder for new RADIUS client {}; supply a secret",
                        REDACTED,
                        cidr_network(&client.network)
                    ));
                }
            }
        }
    }
    for module in &mut incoming.modules {
        for option in &mut module.options {
            if is_secret_option_key(&option.key) && option.value == REDACTED {
                let old = existing
                    .modules
                    .iter()
                    .find(|item| item.name == module.name)
                    .and_then(|item| item.options.iter().find(|old| old.key == option.key));
                match old {
                    Some(old) if !old.value.is_empty() && old.value != REDACTED => {
                        option.value = old.value.clone();
                    }
                    _ => {
                        return Err(format!(
                            "cannot use {} placeholder for RADIUS module {} option {}; supply a value",
                            REDACTED, module.name, option.key
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_rules() {
        assert!(is_secret_option_key("secret"));
        assert!(is_secret_option_key("Client_Secret"));
        assert!(is_secret_option_key("PASSWORD"));
        assert!(!is_secret_option_key("server"));
        assert!(valid_module_name("strip-realm"));
        assert!(valid_module_name("eap2mschap"));
        assert!(!valid_module_name(""));
        assert!(!valid_module_name("1module"));
        assert!(!valid_module_name("bad module"));
        assert!(valid_option_key("restrict-group"));
        assert!(valid_option_key("strip.atmark"));
        assert!(!valid_option_key(""));
        assert!(!valid_option_key("-bad"));
        assert!(valid_option_value("hello world"));
        assert!(!valid_option_value(""));
        assert!(!valid_option_value("bad\nvalue"));
        assert!(valid_pattern("*@local"));
        assert!(valid_pattern("user-[0-9]?"));
        assert!(!valid_pattern("bad pattern"));
        assert!(!valid_pattern("bad\"quote"));
    }

    #[test]
    fn defaults_and_effective_ports() {
        let cfg = RadiusdConfig::default();
        assert!(!cfg.enabled);
        assert!(cfg.validate().is_valid());

        let auth = RadiusdListener {
            address: "0.0.0.0".parse().unwrap(),
            accounting: false,
            port: None,
        };
        assert_eq!(auth.effective_port(), 1812);
        let account = RadiusdListener {
            address: "0.0.0.0".parse().unwrap(),
            accounting: true,
            port: None,
        };
        assert_eq!(account.effective_port(), 1813);
        let custom = RadiusdListener {
            address: "0.0.0.0".parse().unwrap(),
            accounting: true,
            port: Some(1646),
        };
        assert_eq!(custom.effective_port(), 1646);
    }

    #[test]
    fn debug_redacts_secrets() {
        let mut cfg = RadiusdConfig {
            enabled: true,
            listeners: vec![RadiusdListener {
                address: "0.0.0.0".parse().unwrap(),
                accounting: false,
                port: None,
            }],
            clients: vec![RadiusdClient {
                network: "127.0.0.1/32".parse().unwrap(),
                secret: "ClientSecret2026".to_string(),
                msgauth_required: true,
            }],
            modules: vec![RadiusdModule {
                name: "radius".to_string(),
                path: None,
                options: vec![
                    RadiusdModuleOption {
                        key: "secret".to_string(),
                        value: "ModuleSecret2026".to_string(),
                    },
                    RadiusdModuleOption {
                        key: "server".to_string(),
                        value: "127.0.0.1".to_string(),
                    },
                ],
            }],
            authenticate: vec![RadiusdAuthRule {
                patterns: vec!["*".to_string()],
                module: "radius".to_string(),
                decorate_by: vec![],
            }],
            authentication_filters: vec![],
            accounting: vec![],
        };
        assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("ClientSecret2026"));
        assert!(!rendered.contains("ModuleSecret2026"));
        assert!(rendered.contains("<redacted>"));
        assert!(rendered.contains("127.0.0.1"));
        cfg.clients[0].secret = String::new();
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("ClientSecret2026"));
    }
}
