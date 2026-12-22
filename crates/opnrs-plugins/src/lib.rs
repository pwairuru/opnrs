//! Plugin architecture.
//!
//! Every feature that touches the system is a [`Plugin`]: it declares
//! metadata, dependencies, navigation entries, validation, rendered files and
//! reload commands and the rc.d services it needs. The [`PluginRegistry`]
//! resolves dependencies, aggregates menus, renders the complete apply plan
//! and assembles the pf(4) stack with per-plugin anchors.
//!
//! Logging covers registration, dependency resolution failures, validation
//! summaries and render outcomes through the `tracing` facade. Logs include
//! plugin ids, counts, issue paths and error strings, but never configuration
//! values, artifact contents or unredacted command arguments.

pub mod builtin;
pub mod extra;
pub mod gateway_extra;
pub mod legacy;
pub mod native;
pub mod net_extra;
pub mod parity;
pub mod webfilter;

use opnrs_config::Config;
use opnrs_core::artifact::{MenuEntry, RenderOutput};
use opnrs_core::error::{Error, Result};
use opnrs_core::validation::ValidationReport;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManPageSource {
    Internal,
    External,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ManPageRef {
    pub name: String,
    pub section: u8,
    pub source: ManPageSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

impl ManPageRef {
    pub fn internal(name: impl Into<String>, section: u8) -> Self {
        ManPageRef {
            name: name.into(),
            section,
            source: ManPageSource::Internal,
            url: None,
        }
    }

    pub fn external(name: impl Into<String>, section: u8) -> Self {
        ManPageRef {
            name: name.into(),
            section,
            source: ManPageSource::External,
            url: None,
        }
    }

    pub fn external_link(label: impl Into<String>, url: impl Into<String>) -> Self {
        ManPageRef {
            name: label.into(),
            section: 0,
            source: ManPageSource::External,
            url: Some(url.into()),
        }
    }

    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = Some(url.into());
        self
    }

    pub fn label(&self) -> String {
        if self.section > 0 {
            format!("{}({})", self.name, self.section)
        } else {
            self.name.clone()
        }
    }

    pub fn is_internal(&self) -> bool {
        matches!(self.source, ManPageSource::Internal)
    }

    pub fn online_url(&self) -> Option<String> {
        if let Some(url) = &self.url {
            Some(url.clone())
        } else if self.section > 0 {
            Some(format!(
                "https://man.openbsd.org/{}.{}",
                self.name, self.section
            ))
        } else {
            None
        }
    }
}

/// Static description of a plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub author: String,
    pub builtin: bool,
    pub dependencies: Vec<String>,
    pub menu: Vec<MenuEntry>,
    /// OpenBSD package stems required by this plugin (for example `squid`).
    pub packages: Vec<String>,
    /// Manual pages and external documentation references for this plugin.
    pub manpages: Vec<ManPageRef>,
}

impl PluginInfo {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        version: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        PluginInfo {
            id: id.into(),
            name: name.into(),
            version: version.into(),
            description: description.into(),
            author: "OPNrs".into(),
            builtin: true,
            dependencies: Vec::new(),
            menu: Vec::new(),
            packages: Vec::new(),
            manpages: Vec::new(),
        }
    }

    pub fn author(mut self, author: impl Into<String>) -> Self {
        self.author = author.into();
        self
    }

    pub fn builtin(mut self, builtin: bool) -> Self {
        self.builtin = builtin;
        self
    }

    pub fn depends_on(mut self, id: impl Into<String>) -> Self {
        self.dependencies.push(id.into());
        self
    }

    pub fn menu(mut self, section: &str, label: &str, path: &str, icon: &str, order: u32) -> Self {
        self.menu.push(MenuEntry {
            section: section.into(),
            label: label.into(),
            path: path.into(),
            icon: icon.into(),
            order,
        });
        self
    }

    /// Declare an OpenBSD package required by this plugin.
    pub fn requires_package(mut self, name: impl Into<String>) -> Self {
        self.packages.push(name.into());
        self
    }

    /// Declare a manual page or documentation reference for this plugin.
    pub fn manpage(mut self, page: ManPageRef) -> Self {
        self.manpages.push(page);
        self
    }
}

/// rc.d service requested by a plugin.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ServiceSpec {
    pub name: String,
    pub flags: Vec<String>,
    /// Additional rc.conf.local variable assignments (for example
    /// `spamd_black=YES`) required by this service's rc.d script.
    #[serde(default)]
    pub vars: Vec<(String, String)>,
}

impl ServiceSpec {
    pub fn new(name: impl Into<String>, flags: &[&str]) -> Self {
        ServiceSpec {
            name: name.into(),
            flags: flags.iter().map(|s| s.to_string()).collect(),
            vars: Vec::new(),
        }
    }

    /// Attach an additional rc.conf.local shell variable for the service.
    pub fn with_var(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.vars.push((key.into(), value.into()));
        self
    }
}

/// A plugin contributes one or more of: validation, rendered files/commands,
/// a pf(4) anchor with plugin-specific rules, and rc.d services.
pub trait Plugin: Send + Sync {
    fn info(&self) -> PluginInfo;

    /// Plugin-specific validation (typed core sections are already validated
    /// by `Config::validate`).
    fn validate(&self, _config: &Config) -> ValidationReport {
        ValidationReport::new()
    }

    /// Render artifacts, validators, reload commands and warnings.
    fn render(&self, _config: &Config) -> Result<RenderOutput> {
        Ok(RenderOutput::default())
    }

    /// Optional pf(4) anchor with plugin-specific rules. The name must match
    /// `^[a-z][a-z0-9-]{0,40}$` (use `opnrs_pf::anchor_name(id)`).
    fn pf_anchor(&self, _config: &Config) -> Result<Option<(String, String)>> {
        Ok(None)
    }

    /// rc.d services that should be enabled with the given flags.
    fn services(&self, _config: &Config) -> Vec<ServiceSpec> {
        Vec::new()
    }
}

fn validate_manpage(page: &ManPageRef) -> std::result::Result<(), String> {
    if page.name.is_empty() {
        return Err("man page name must not be empty".into());
    }
    if page.name.chars().any(char::is_control) {
        return Err("man page name must not contain control characters".into());
    }
    match page.source {
        ManPageSource::Internal => {
            if !(1..=9).contains(&page.section) {
                return Err("internal man page section must be between 1 and 9".into());
            }
            if page.name.chars().count() > 64 {
                return Err("internal man page name must be at most 64 characters".into());
            }
            let mut chars = page.name.chars();
            let first = chars.next().expect("name is non-empty");
            if !first.is_ascii_alphanumeric() {
                return Err(
                    "internal man page name must start with an ASCII alphanumeric character".into(),
                );
            }
            if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-')) {
                return Err("internal man page name contains invalid characters".into());
            }
            if page.url.is_some() {
                return Err("internal man page must not set a URL".into());
            }
        }
        ManPageSource::External => {
            if page.name.chars().count() > 120 {
                return Err("external man page name must be at most 120 characters".into());
            }
            if page.section > 9 {
                return Err("external man page section must be at most 9".into());
            }
            if page.section == 0 && page.url.is_none() {
                return Err("external link without a section must set a URL".into());
            }
            if let Some(url) = &page.url {
                if !url.starts_with("https://") {
                    return Err("external man page URL must start with https://".into());
                }
                if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    return Err(
                        "external man page URL must not contain whitespace or control characters"
                            .into(),
                    );
                }
            }
        }
    }
    Ok(())
}

fn valid_plugin_id(id: &str) -> bool {
    let mut chars = id.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() => {}
        _ => return false,
    }
    id.len() <= 32
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

/// Log a compact summary of a plugin validation report.
///
/// Clean reports emit nothing. When errors or warnings are present this emits
/// one `warn` event with error and warning counts plus up to eight dotted
/// issue paths paired with their codes. Issue messages are omitted because
/// they can contain configuration values, and the configuration itself is
/// never logged.
fn log_validation_summary(report: &ValidationReport) {
    let errors = report.error_count();
    let warnings = report.warning_count();
    if errors == 0 && warnings == 0 {
        return;
    }

    const MAX_ISSUES: usize = 8;
    let mut summary = String::new();
    for (index, issue) in report.issues().iter().take(MAX_ISSUES).enumerate() {
        if index > 0 {
            summary.push_str(", ");
        }
        summary.push_str(&format!("{} [{}]", issue.path, issue.code));
    }
    let remaining = report.issues().len().saturating_sub(MAX_ISSUES);
    if remaining > 0 {
        summary.push_str(&format!(", +{remaining} more"));
    }

    if errors > 0 {
        tracing::warn!(
            errors = errors,
            warnings = warnings,
            issues = %summary,
            "plugin configuration validation failed"
        );
    } else {
        tracing::warn!(
            warnings = warnings,
            issues = %summary,
            "plugin configuration validation produced warnings"
        );
    }
}

/// Holds all compiled/installed plugins.
#[derive(Clone, Default)]
pub struct PluginRegistry {
    plugins: BTreeMap<String, Arc<dyn Plugin>>,
    order: Vec<String>,
}

impl std::fmt::Debug for PluginRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginRegistry")
            .field("plugins", &self.order)
            .finish()
    }
}

impl PluginRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registry pre-populated with all built-in OPNrs plugins.
    pub fn with_builtins() -> Self {
        let mut reg = PluginRegistry::new();
        builtin::register_all(&mut reg).expect("built-in plugins are valid");
        reg
    }

    /// Register a plugin. Fails on duplicate or syntactically invalid ids.
    /// Rejections log a `warn` event with a reason code and, when the id is
    /// syntactically valid, the plugin id. Successful registration logs a
    /// `debug` event with the plugin id, version and built-in flag.
    pub fn register(&mut self, plugin: Arc<dyn Plugin>) -> Result<()> {
        let info = plugin.info();
        if !valid_plugin_id(&info.id) {
            tracing::warn!(
                reason = "invalid_id",
                plugin_len = info.id.len(),
                "plugin registration rejected"
            );
            return Err(Error::InvalidInput(format!(
                "invalid plugin id: {:?}",
                info.id
            )));
        }
        if info.version.trim().is_empty() || info.name.trim().is_empty() {
            tracing::warn!(
                plugin = %info.id,
                reason = "missing_name_or_version",
                "plugin registration rejected"
            );
            return Err(Error::InvalidInput(format!(
                "plugin {} must have a name and version",
                info.id
            )));
        }
        if self.plugins.contains_key(&info.id) {
            tracing::warn!(
                plugin = %info.id,
                reason = "duplicate",
                "plugin registration rejected"
            );
            return Err(Error::Conflict(format!(
                "plugin {:?} is already registered",
                info.id
            )));
        }
        for page in &info.manpages {
            if let Err(reason) = validate_manpage(page) {
                tracing::warn!(
                    plugin = %info.id,
                    reason = "invalid_manpage",
                    "plugin registration rejected"
                );
                return Err(Error::InvalidInput(format!(
                    "plugin {} has invalid man page metadata: {reason}",
                    info.id
                )));
            }
        }
        let id = info.id.clone();
        self.order.push(id.clone());
        self.plugins.insert(id, plugin);
        tracing::debug!(
            plugin = %info.id,
            version = %info.version,
            builtin = info.builtin,
            "plugin registered"
        );
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&Arc<dyn Plugin>> {
        self.plugins.get(id)
    }

    pub fn len(&self) -> usize {
        self.plugins.len()
    }

    pub fn is_empty(&self) -> bool {
        self.plugins.is_empty()
    }

    /// Plugin descriptors in registration order.
    pub fn descriptors(&self) -> Vec<PluginInfo> {
        self.order
            .iter()
            .filter_map(|id| self.plugins.get(id).map(|p| p.info()))
            .collect()
    }

    /// Plugins that declare `package` as a requirement.
    pub fn dependents_for_package(&self, package: &str) -> Vec<String> {
        self.order
            .iter()
            .filter(|id| {
                self.plugins
                    .get(*id)
                    .is_some_and(|p| p.info().packages.iter().any(|pkg| pkg == package))
            })
            .filter_map(|id| self.plugins.get_key_value(id).map(|(k, _)| k.clone()))
            .collect()
    }

    /// Resolve an enabled-id list in dependency order (dependencies first).
    /// Unknown plugins, disabled dependencies and dependency cycles are errors.
    /// Each failure is logged at `warn` with the plugin ids and, for cycles,
    /// the dependency path. A successful resolution logs the plugin count at
    /// `debug`.
    pub fn resolve(&self, enabled: &[String]) -> Result<Vec<Arc<dyn Plugin>>> {
        let enabled_set: HashSet<&str> = enabled.iter().map(String::as_str).collect();
        for id in enabled {
            if !self.plugins.contains_key(id) {
                tracing::warn!(plugin = ?id, "plugin resolution failed: unknown plugin");
                return Err(Error::InvalidInput(format!("unknown plugin: {id}")));
            }
        }
        let mut state: HashMap<&str, u8> = HashMap::new(); // 0=unvisited 1=visiting 2=done
        let mut resolved: Vec<Arc<dyn Plugin>> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();

        fn visit<'a>(
            registry: &'a PluginRegistry,
            id: &'a str,
            enabled: &HashSet<&str>,
            state: &mut HashMap<&'a str, u8>,
            resolved: &mut Vec<Arc<dyn Plugin>>,
            seen: &mut HashSet<String>,
            stack: &mut Vec<&'a str>,
        ) -> Result<()> {
            match state.get(id).copied().unwrap_or(0) {
                2 => return Ok(()),
                1 => {
                    let mut cycle = stack.clone();
                    cycle.push(id);
                    let path = cycle.join(" -> ");
                    tracing::warn!(
                        cycle = %path,
                        "plugin resolution failed: dependency cycle"
                    );
                    return Err(Error::InvalidInput(format!(
                        "plugin dependency cycle: {path}"
                    )));
                }
                _ => {}
            }
            let plugin = registry.plugins.get(id).ok_or_else(|| {
                tracing::warn!(plugin = %id, "plugin resolution failed: unknown plugin");
                Error::InvalidInput(format!("unknown plugin: {id}"))
            })?;
            state.insert(id, 1);
            stack.push(id);
            // Dependencies may be references shorter-lived than `id`; intern via registry keys.
            for dep in &plugin.info().dependencies {
                let dep_key = match registry.plugins.get_key_value(dep.as_str()) {
                    Some((key, _)) => key.as_str(),
                    None => {
                        tracing::warn!(
                            plugin = %id,
                            dependency = ?dep,
                            "plugin resolution failed: unknown dependency"
                        );
                        return Err(Error::InvalidInput(format!(
                            "plugin {id} depends on unknown plugin {dep}"
                        )));
                    }
                };
                if !enabled.contains(dep_key) {
                    tracing::warn!(
                        plugin = %id,
                        dependency = %dep_key,
                        "plugin resolution failed: dependency is disabled"
                    );
                    return Err(Error::InvalidInput(format!(
                        "plugin {id} requires plugin {dep}, which is disabled"
                    )));
                }
                visit(registry, dep_key, enabled, state, resolved, seen, stack)?;
            }
            stack.pop();
            state.insert(id, 2);
            if seen.insert(id.to_string()) {
                resolved.push(plugin.clone());
            }
            Ok(())
        }

        for id in enabled {
            let key = self
                .plugins
                .get_key_value(id.as_str())
                .map(|(k, _)| k.as_str())
                .expect("checked above");
            let mut stack = Vec::new();
            visit(
                self,
                key,
                &enabled_set,
                &mut state,
                &mut resolved,
                &mut seen,
                &mut stack,
            )?;
        }
        tracing::debug!(
            plugins = resolved.len(),
            "resolved enabled plugins in dependency order"
        );
        Ok(resolved)
    }

    pub fn resolve_config(&self, config: &Config) -> Result<Vec<Arc<dyn Plugin>>> {
        self.resolve(&config.plugins.enabled)
    }

    /// Full validation: typed configuration plus plugin registry concerns and
    /// plugin-specific validators. Safe to call on unsaved candidate configs.
    /// Errors and warnings are summarized in one `warn` event with issue
    /// counts and up to eight path/code pairs; configuration values and full
    /// issue messages are not logged.
    pub fn validate_config(&self, config: &Config) -> ValidationReport {
        let mut report = config.validate();
        let enabled: HashSet<&str> = config.plugins.enabled.iter().map(String::as_str).collect();
        for (i, id) in config.plugins.enabled.iter().enumerate() {
            if !self.plugins.contains_key(id.as_str()) {
                report.error(
                    format!("plugins.enabled[{i}]"),
                    "unknown_plugin",
                    format!("plugin `{id}` is not installed"),
                );
                continue;
            }
            let plugin = &self.plugins[id.as_str()];
            let info = plugin.info();
            for dep in &info.dependencies {
                if !self.plugins.contains_key(dep.as_str()) {
                    report.error(
                        format!("plugins.enabled[{i}]"),
                        "missing_dependency",
                        format!("plugin `{id}` depends on unknown plugin `{dep}`"),
                    );
                } else if !enabled.contains(dep.as_str()) {
                    report.error(
                        format!("plugins.enabled[{i}]"),
                        "disabled_dependency",
                        format!("plugin `{id}` requires plugin `{dep}`, which is disabled"),
                    );
                }
            }
            report.extend_prefixed(&format!("plugins.{}", info.id), plugin.validate(config));
        }
        if let Err(e) = self.resolve(&config.plugins.enabled) {
            // Cycles and dependency problems not already reported above.
            let msg = e.to_string();
            if msg.contains("cycle") {
                report.error("plugins.enabled", "dependency_cycle", msg);
            }
        }
        log_validation_summary(&report);
        report
    }

    /// Render everything for the enabled plugins plus the assembled pf(4) stack.
    ///
    /// Per-plugin completion is logged at `debug` with artifact, validator,
    /// reload and warning counts. Plugin render, anchor and output validation
    /// failures are logged at `error` with the plugin id. The final summary
    /// logs plugin and output counts plus total artifact bytes at `debug`;
    /// artifact bodies and raw command arguments are never logged.
    pub fn render_all(&self, config: &Config) -> Result<RenderOutput> {
        self.render_all_with_routes(config, None)
    }

    /// Render everything, optionally overriding the pf multi-WAN route map
    /// (for example with live gateway health from the daemon state).
    pub fn render_all_with_routes(
        &self,
        config: &Config,
        pf_routes: Option<&BTreeMap<String, String>>,
    ) -> Result<RenderOutput> {
        self.render_all_with_routes_at(config, pf_routes, None)
    }

    /// Render everything with an explicit anchor load directory. Staged
    /// deployment roots pass `<root>/etc/opnrs/pf`; `None` keeps `/etc/opnrs/pf`.
    pub fn render_all_with_routes_at(
        &self,
        config: &Config,
        pf_routes: Option<&BTreeMap<String, String>>,
        anchor_load_dir: Option<&str>,
    ) -> Result<RenderOutput> {
        let active = self.resolve_config(config)?;
        let active_ids: HashSet<String> = active.iter().map(|p| p.info().id).collect();

        let mut output = RenderOutput::new();
        let mut extra_anchors: Vec<(String, String)> = Vec::new();
        for plugin in &active {
            let plugin_id = plugin.info().id;
            let rendered = match plugin.render(config) {
                Ok(rendered) => rendered,
                Err(error) => {
                    tracing::error!(
                        plugin = %plugin_id,
                        error = %error,
                        "plugin render failed"
                    );
                    return Err(error);
                }
            };
            if let Err(error) = rendered.validate() {
                tracing::error!(
                    plugin = %plugin_id,
                    error = %error,
                    "plugin render output failed validation"
                );
                return Err(error);
            }
            tracing::debug!(
                plugin = %plugin_id,
                artifacts = rendered.artifacts.len(),
                validators = rendered.validators.len(),
                reloads = rendered.reloads.len(),
                warnings = rendered.warnings.len(),
                "plugin render completed"
            );
            output.extend(rendered);
            match plugin.pf_anchor(config) {
                Ok(Some(anchor)) => {
                    tracing::debug!(
                        plugin = %plugin_id,
                        anchor = %anchor.0,
                        "plugin contributed pf anchor"
                    );
                    extra_anchors.push(anchor);
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::error!(
                        plugin = %plugin_id,
                        error = %error,
                        "plugin pf anchor render failed"
                    );
                    return Err(error);
                }
            }
        }

        if active_ids.contains("firewall") {
            let nat = if active_ids.contains("nat") {
                &config.nat
            } else {
                // NAT plugin disabled: load an empty NAT anchor.
                static EMPTY_NAT: std::sync::OnceLock<opnrs_pf::NatConfig> =
                    std::sync::OnceLock::new();
                EMPTY_NAT.get_or_init(opnrs_pf::NatConfig::default)
            };
            let mut effective_firewall = config.firewall.clone();
            if !active_ids.contains("shaper") {
                effective_firewall.traffic_shaping.enabled = false;
            }
            let routes = if active_ids.contains("multiwan") {
                pf_routes
                    .cloned()
                    .unwrap_or_else(|| build_multiwan_routes(config))
            } else {
                BTreeMap::new()
            };
            let auto_outbound = if active_ids.contains("nat") {
                build_auto_outbound_nat(config)
            } else {
                Vec::new()
            };
            let mut extra_tables: Vec<String> = Vec::new();
            if active_ids.contains("captiveportal")
                && config.captiveportal.enabled
                && !config.captiveportal.interfaces.is_empty()
            {
                extra_tables.push(opnrs_services::captiveportal::CAPTIVE_TABLE.to_string());
                if config.captiveportal.bypass_entries.iter().any(|entry| {
                    entry.kind == opnrs_services::captiveportal::BypassKind::Mac && entry.enabled
                }) {
                    extra_tables
                        .push(opnrs_services::captiveportal::CAPTIVE_BYPASS_TABLE.to_string());
                }
            }
            let ctx = opnrs_pf::RenderContext {
                routes: &routes,
                auto_outbound: &auto_outbound,
                extra_tables: &extra_tables,
            };
            let rendered = opnrs_pf::render_pf_with_context_at(
                &effective_firewall,
                nat,
                &extra_anchors,
                &ctx,
                anchor_load_dir.unwrap_or("/etc/opnrs/pf"),
            )?;
            let local_now = chrono::Local::now();
            use chrono::{Datelike, Timelike};
            let day = match local_now.weekday() {
                chrono::Weekday::Mon => opnrs_pf::Weekday::Mon,
                chrono::Weekday::Tue => opnrs_pf::Weekday::Tue,
                chrono::Weekday::Wed => opnrs_pf::Weekday::Wed,
                chrono::Weekday::Thu => opnrs_pf::Weekday::Thu,
                chrono::Weekday::Fri => opnrs_pf::Weekday::Fri,
                chrono::Weekday::Sat => opnrs_pf::Weekday::Sat,
                chrono::Weekday::Sun => opnrs_pf::Weekday::Sun,
            };
            let minute = local_now.hour() * 60 + local_now.minute();
            let filter_body = opnrs_pf::render_filter_anchor_at_with_context(
                &effective_firewall,
                &ctx,
                day,
                minute,
            );

            output.artifacts.push(opnrs_core::Artifact::text(
                opnrs_pf::PF_CONF_PATH,
                rendered.pf_conf,
                0o644,
                "pf(4) main ruleset",
            ));
            let filter_path = format!(
                "{}/{}.anchor",
                opnrs_pf::PF_ANCHOR_DIR,
                opnrs_pf::FILTER_ANCHOR_NAME
            );
            output.artifacts.push(opnrs_core::Artifact::text(
                filter_path,
                filter_body,
                0o644,
                "pf(4) filter anchor",
            ));
            let nat_path = format!(
                "{}/{}.anchor",
                opnrs_pf::PF_ANCHOR_DIR,
                opnrs_pf::NAT_ANCHOR_NAME
            );
            output.artifacts.push(opnrs_core::Artifact::text(
                nat_path,
                rendered.nat_anchor,
                0o644,
                "pf(4) NAT anchor",
            ));
            for (name, body) in rendered.plugin_anchors {
                let path = format!("{}/{name}.anchor", opnrs_pf::PF_ANCHOR_DIR);
                output.artifacts.push(opnrs_core::Artifact::text(
                    path,
                    body,
                    0o644,
                    format!("pf(4) anchor for plugin {name}"),
                ));
            }

            if config.firewall.settings.enabled {
                output.validators.push(
                    opnrs_core::CommandSpec::new("pfctl").args(["-nf", "@ROOT@/etc/pf.conf"]),
                );
                output
                    .reloads
                    .push(opnrs_core::CommandSpec::new("pfctl").args(["-f", "@ROOT@/etc/pf.conf"]));
                output.reloads.push(
                    opnrs_core::CommandSpec::new("pfctl")
                        .arg("-e")
                        .allow_failure(),
                );
                if !config.firewall.rules.iter().any(|r| r.enabled) {
                    output
                        .warnings
                        .push("firewall has no enabled filter rules; the default-deny rule blocks all traffic".into());
                }
            } else {
                output.reloads.push(
                    opnrs_core::CommandSpec::new("pfctl")
                        .arg("-d")
                        .allow_failure(),
                );
            }
        }

        if let Err(error) = output.validate() {
            tracing::error!(
                error = %error,
                artifacts = output.artifacts.len(),
                "assembled render output failed validation"
            );
            return Err(error);
        }
        let artifact_bytes: usize = output.artifacts.iter().map(|a| a.content.len()).sum();
        tracing::debug!(
            plugins = active.len(),
            artifacts = output.artifacts.len(),
            artifact_bytes = artifact_bytes,
            validators = output.validators.len(),
            reloads = output.reloads.len(),
            warnings = output.warnings.len(),
            "rendered plugin configuration"
        );
        Ok(output)
    }

    /// Services requested by active plugins for rc.conf.local generation.
    /// Logs active plugin and assembled service counts at `debug`.
    pub fn enabled_services(&self, config: &Config) -> Result<Vec<ServiceSpec>> {
        let active = self.resolve_config(config)?;
        let mut services = Vec::new();
        let mut seen = HashSet::new();
        for plugin in &active {
            for svc in plugin.services(config) {
                if seen.insert(svc.name.clone()) {
                    services.push(svc);
                }
            }
        }
        tracing::debug!(
            plugins = active.len(),
            services = services.len(),
            names = %services
                .iter()
                .map(|service| service.name.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            "assembled enabled services"
        );
        Ok(services)
    }

    /// rc.d services contributed by active plugins that declared an OpenBSD
    /// package dependency (for example Squid, Suricata and generated OpenVPN
    /// instances). These are the service names that belong in `pkg_scripts`.
    pub fn enabled_package_services(&self, config: &Config) -> Result<Vec<String>> {
        let active = self.resolve_config(config)?;
        let mut services = Vec::new();
        let mut seen = HashSet::new();
        for plugin in &active {
            if plugin.info().packages.is_empty() {
                continue;
            }
            for svc in plugin.services(config) {
                if seen.insert(svc.name.clone()) {
                    services.push(svc.name);
                }
            }
        }
        Ok(services)
    }

    pub fn is_active(&self, id: &str, config: &Config) -> Result<bool> {
        let active = self.resolve_config(config)?;
        Ok(active.iter().any(|p| p.info().id == id))
    }

    /// Menu entries from active plugins, sorted by section then order then label.
    /// Logs active plugin and menu entry counts at `debug`.
    pub fn menu(&self, config: &Config) -> Vec<MenuEntry> {
        let active = self.resolve_config(config).unwrap_or_default();
        let mut entries: Vec<MenuEntry> = active.iter().flat_map(|p| p.info().menu).collect();
        entries.sort_by(|a, b| {
            a.section
                .cmp(&b.section)
                .then(a.order.cmp(&b.order))
                .then(a.label.cmp(&b.label))
        });
        tracing::debug!(
            plugins = active.len(),
            entries = entries.len(),
            "assembled plugin menu"
        );
        entries
    }
}

/// Build the route target map used by pf route-to/reply-to clauses.
fn build_multiwan_routes(config: &Config) -> BTreeMap<String, String> {
    let mut routes = BTreeMap::new();
    for gw in config.network.gateways.iter().filter(|g| g.enabled) {
        routes.insert(gw.name.clone(), gw.address.to_string());
        routes.insert(gw.id.to_string(), gw.address.to_string());
    }
    for group in config.network.gateway_groups.iter().filter(|g| g.enabled) {
        if let Some(target) = config.network.route_target_for(&group.name, None) {
            routes.insert(group.name.clone(), target.clone());
            routes.insert(group.id.to_string(), target);
        }
    }
    routes
}

/// Generate automatic outbound NAT rules for interfaces with a default
/// gateway (WAN) from all other statically addressed internal subnets.
fn build_auto_outbound_nat(config: &Config) -> Vec<opnrs_pf::OutboundRule> {
    use opnrs_pf::{
        AddressFamily, AddressSpec, Endpoint, OutboundNatMode, OutboundRule, OutboundTarget,
        PortSpec, Protocol,
    };
    if matches!(
        config.nat.mode,
        OutboundNatMode::Manual | OutboundNatMode::Disabled
    ) {
        return Vec::new();
    }
    let wans: Vec<String> = {
        let mut set = std::collections::BTreeSet::new();
        for gw in config
            .network
            .gateways
            .iter()
            .filter(|g| g.enabled && g.default_gateway)
        {
            set.insert(gw.interface.clone());
        }
        set.into_iter().collect()
    };
    if wans.is_empty() {
        return Vec::new();
    }
    let mut sources: Vec<(String, AddressFamily)> = Vec::new();
    let mut add_addr = |ipv4: &opnrs_net::Ipv4Config, ipv6: &opnrs_net::Ipv6Config| {
        if ipv4.mode == opnrs_net::Ipv4Mode::Static {
            if let (Some(addr), Some(bits)) = (ipv4.address, ipv4.subnet_bits) {
                sources.push((format!("{addr}/{bits}"), AddressFamily::Inet));
            }
        }
        if ipv6.mode == opnrs_net::Ipv6Mode::Static {
            if let (Some(addr), Some(len)) = (ipv6.address, ipv6.prefix_len) {
                sources.push((format!("{addr}/{len}"), AddressFamily::Inet6));
            }
        }
    };
    for iface in config.network.interfaces.iter().filter(|i| i.enabled) {
        if !wans.contains(&iface.name) {
            add_addr(&iface.ipv4, &iface.ipv6);
        }
    }
    for vlan in config.network.vlans.iter().filter(|v| v.enabled) {
        if !wans.contains(&vlan.device) {
            add_addr(&vlan.ipv4, &vlan.ipv6);
        }
    }
    for bridge in config.network.bridges.iter().filter(|b| b.enabled) {
        if !wans.contains(&bridge.device) {
            add_addr(&bridge.ipv4, &bridge.ipv6);
        }
    }
    for trunk in config.network.trunks.iter().filter(|t| t.enabled) {
        if !wans.contains(&trunk.device) {
            add_addr(&trunk.ipv4, &trunk.ipv6);
        }
    }
    let mut rules = Vec::new();
    for wan in &wans {
        for (cidr, family) in &sources {
            rules.push(OutboundRule {
                id: opnrs_core::Id::new(),
                enabled: true,
                interface: wan.clone(),
                family: *family,
                protocol: Protocol::Any,
                source: Endpoint {
                    negate: false,
                    address: AddressSpec::Network(cidr.clone()),
                    port: PortSpec::Any,
                },
                destination: Endpoint::any(),
                target: OutboundTarget::InterfaceAddress(wan.clone()),
                static_port: false,
                description: format!("automatic outbound NAT for {cidr}"),
            });
        }
    }
    rules
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal plugin used to test dependency resolution, validation hooks and anchors.
    struct MockPlugin {
        info: PluginInfo,
        fail_validation: bool,
        anchor: Option<(String, String)>,
        artifact_path: Option<String>,
        services: Vec<ServiceSpec>,
    }

    impl MockPlugin {
        fn new(id: &str) -> Self {
            MockPlugin {
                info: PluginInfo::new(id, id, "0.1.0", "mock").builtin(false),
                fail_validation: false,
                anchor: None,
                artifact_path: None,
                services: Vec::new(),
            }
        }
    }

    impl Plugin for MockPlugin {
        fn info(&self) -> PluginInfo {
            self.info.clone()
        }

        fn validate(&self, _config: &Config) -> ValidationReport {
            let mut r = ValidationReport::new();
            if self.fail_validation {
                r.error("setting", "bad_setting", "mock validation failure");
            }
            r
        }

        fn render(&self, _config: &Config) -> Result<RenderOutput> {
            let mut out = RenderOutput::new();
            if let Some(path) = &self.artifact_path {
                out.artifacts.push(opnrs_core::Artifact::text(
                    path.clone(),
                    "mock content\n",
                    0o644,
                    "mock file",
                ));
            }
            Ok(out)
        }

        fn pf_anchor(&self, _config: &Config) -> Result<Option<(String, String)>> {
            Ok(self.anchor.clone())
        }

        fn services(&self, _config: &Config) -> Vec<ServiceSpec> {
            self.services.clone()
        }
    }

    #[test]
    fn valid_plugin_ids() {
        assert!(valid_plugin_id("firewall"));
        assert!(valid_plugin_id("my-plugin_2"));
        for bad in [
            "",
            "Upper",
            "1abc",
            "with space",
            "a/b",
            &"a".repeat(33),
            "über",
        ] {
            assert!(!valid_plugin_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn registry_rejects_invalid_and_duplicate_plugins() {
        let mut reg = PluginRegistry::new();
        assert!(reg.register(Arc::new(MockPlugin::new("Bad"))).is_err());
        reg.register(Arc::new(MockPlugin::new("good"))).unwrap();
        let err = reg.register(Arc::new(MockPlugin::new("good"))).unwrap_err();
        assert!(matches!(err, Error::Conflict(_)));
        assert_eq!(reg.len(), 1);
        assert!(!reg.is_empty());
        assert!(reg.get("good").is_some());
        assert!(reg.get("missing").is_none());
    }

    #[test]
    fn plugin_info_builder() {
        let info = PluginInfo::new("x", "X", "1.0", "desc")
            .author("me")
            .builtin(false)
            .depends_on("network")
            .menu("Section", "Label", "/path", "icon", 5);
        assert_eq!(info.author, "me");
        assert!(!info.builtin);
        assert_eq!(info.dependencies, vec!["network"]);
        assert_eq!(info.menu.len(), 1);
        assert_eq!(info.menu[0].path, "/path");
    }

    #[test]
    fn resolution_orders_dependencies_first() {
        let mut reg = PluginRegistry::new();
        for (id, deps) in [("a", vec![]), ("b", vec!["a"]), ("c", vec!["b", "a"])] {
            let mut p = MockPlugin::new(id);
            p.info.dependencies = deps.into_iter().map(String::from).collect();
            reg.register(Arc::new(p)).unwrap();
        }
        let ids: Vec<String> = reg
            .resolve(&["c".into(), "b".into(), "a".into()])
            .unwrap()
            .iter()
            .map(|p| p.info().id)
            .collect();
        assert_eq!(ids, vec!["a", "b", "c"]);
    }

    #[test]
    fn resolution_rejects_unknown_plugins_and_missing_or_disabled_dependencies() {
        let mut reg = PluginRegistry::new();
        reg.register(Arc::new(MockPlugin::new("base"))).unwrap();
        let mut dep = MockPlugin::new("app");
        dep.info.dependencies = vec!["base".into()];
        reg.register(Arc::new(dep)).unwrap();

        assert!(reg.resolve(&["nope".into()]).is_err());
        let err = reg
            .resolve(&["app".into()])
            .err()
            .expect("error expected")
            .to_string();
        assert!(err.contains("requires plugin base"), "{err}");
        let ok = reg.resolve(&["base".into(), "app".into()]).unwrap();
        assert_eq!(ok.len(), 2);

        let mut missing = MockPlugin::new("broken");
        missing.info.dependencies = vec!["ghost".into()];
        reg.register(Arc::new(missing)).unwrap();
        let err = reg
            .resolve(&["broken".into()])
            .err()
            .expect("error expected")
            .to_string();
        assert!(err.contains("unknown plugin ghost"), "{err}");
    }

    #[test]
    fn resolution_detects_dependency_cycles() {
        let mut reg = PluginRegistry::new();
        let mut a = MockPlugin::new("a");
        a.info.dependencies = vec!["b".into()];
        let mut b = MockPlugin::new("b");
        b.info.dependencies = vec!["a".into()];
        reg.register(Arc::new(a)).unwrap();
        reg.register(Arc::new(b)).unwrap();
        let err = reg
            .resolve(&["a".into(), "b".into()])
            .err()
            .expect("error expected")
            .to_string();
        assert!(err.contains("cycle"), "{err}");
    }

    #[test]
    fn self_dependency_is_a_cycle() {
        let mut reg = PluginRegistry::new();
        let mut a = MockPlugin::new("a");
        a.info.dependencies = vec!["a".into()];
        reg.register(Arc::new(a)).unwrap();
        let err = reg
            .resolve(&["a".into()])
            .err()
            .expect("error expected")
            .to_string();
        assert!(err.contains("cycle"), "{err}");
    }
}
