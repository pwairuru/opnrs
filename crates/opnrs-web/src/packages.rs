//! Package installation, firmware update and plugin package requirement flow.
//!
//! The appliance ISO carries Squid, Suricata and OpenVPN package archives in
//! `/usr/local/share/opnrs/packages` with a `manifest.txt`. When that bundle
//! is present, `pkg_add` is given the local dependency archives. On a vanilla
//! OpenBSD installation without the bundle, the normal online `pkg_add`
//! lookup is used. Package and firmware commands run through the same
//! shell-free [`CommandExecutor`] used for apply operations.

use crate::error::ApiError;
use crate::state::AppState;
use opnrs_core::exec::CommandSpec;
use opnrs_services::packages::{parse_bundle_manifest, BundleEntry};
use std::path::{Path, PathBuf};

pub const BUNDLE_DIR: &str = "usr/local/share/opnrs/packages";

fn valid_package_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'.'))
}

pub fn bundle_dir(root: &Path) -> PathBuf {
    root.join(BUNDLE_DIR)
}

/// Read the offline bundle manifest from below `root`, if present.
pub fn bundle_entries(root: &Path) -> Vec<BundleEntry> {
    let path = bundle_dir(root).join("manifest.txt");
    std::fs::read_to_string(path)
        .map(|text| parse_bundle_manifest(&text))
        .unwrap_or_default()
}

/// Build the `pkg_add` command for `name`, preferring local bundled files.
pub fn install_package_spec(root: &Path, name: &str) -> Result<CommandSpec, String> {
    if !valid_package_name(name) {
        return Err(format!("invalid package name `{name}`"));
    }
    let entries = bundle_entries(root);
    let dir = bundle_dir(root);
    fn visit(
        entries: &[BundleEntry],
        name: &str,
        seen: &mut Vec<String>,
        files: &mut Vec<PathBuf>,
        dir: &Path,
    ) -> bool {
        let key = entries
            .iter()
            .find(|e| e.name == name || e.file == name || e.file.strip_suffix(".tgz") == Some(name))
            .map(|e| e.name.clone());
        let seen_key = key.clone().unwrap_or_else(|| name.to_string());
        if seen.iter().any(|s| s == &seen_key) {
            return false;
        }
        seen.push(seen_key);
        let Some(entry) = entries.iter().find(|e| {
            e.name == name || e.file == name || e.file.strip_suffix(".tgz") == Some(name)
        }) else {
            return false;
        };
        for dep in &entry.dependencies {
            visit(entries, dep, seen, files, dir);
        }
        files.push(dir.join(&entry.file));
        true
    }
    let mut seen = Vec::new();
    let mut files = Vec::new();
    let found = visit(&entries, name, &mut seen, &mut files, &dir);
    let mut cmd = CommandSpec::new("pkg_add").arg("-I");
    if found && !files.is_empty() {
        for file in files {
            cmd = cmd.arg(file.to_string_lossy().into_owned());
        }
    } else {
        cmd = cmd.arg(name);
    }
    Ok(cmd)
}

pub fn remove_package_spec(name: &str) -> Result<CommandSpec, String> {
    if !valid_package_name(name) {
        return Err(format!("invalid package name `{name}`"));
    }
    Ok(CommandSpec::new("pkg_delete").arg(name))
}

/// Run a command through the state executor, blocking the current thread.
pub async fn run_command(
    state: &AppState,
    spec: CommandSpec,
) -> Result<opnrs_core::exec::CommandOutput, ApiError> {
    let executor = state.executor.clone();
    tokio::task::spawn_blocking(move || executor.execute(&spec))
        .await
        .map_err(|e| ApiError::internal(format!("package command task failed: {e}")))?
        .map_err(|e| ApiError::apply(format!("package command failed: {e}")))
}

pub async fn install_package(state: &AppState, name: &str) -> Result<String, ApiError> {
    let spec = install_package_spec(&state.paths.root, name).map_err(ApiError::bad_request)?;
    let command = spec.redacted();
    let out = run_command(state, spec).await?;
    if !out.success() {
        return Err(ApiError::apply(format!(
            "package installation failed for {name}: {}",
            out.stderr.trim()
        )));
    }
    tracing::info!(package = name, command = %command, "package installed");
    Ok(out.stdout)
}

pub async fn remove_package(state: &AppState, name: &str) -> Result<String, ApiError> {
    let spec = remove_package_spec(name).map_err(ApiError::bad_request)?;
    let command = spec.redacted();
    let out = run_command(state, spec).await?;
    if !out.success() {
        return Err(ApiError::apply(format!(
            "package removal failed for {name}: {}",
            out.stderr.trim()
        )));
    }
    tracing::info!(package = name, command = %command, "package removed");
    Ok(out.stdout)
}

/// True when `pkg_info -e` matches an installed package for the catalog stem.
///
/// OpenBSD `pkg_info -e` requires a versioned package spec or a glob pattern;
/// a bare stem such as `squid` is rejected as an invalid spec, so match the
/// installed `name-version` entry with `name-*`.
pub async fn package_installed(state: &AppState, name: &str) -> bool {
    if !valid_package_name(name) {
        return false;
    }
    let pattern = format!("{name}-*");
    let spec = CommandSpec::new("pkg_info").args(["-e", &pattern]);
    match run_command(state, spec).await {
        Ok(out) => out.success(),
        Err(_) => false,
    }
}

/// Check whether a package is present in the offline ISO bundle.
pub fn package_bundled(root: &Path, name: &str) -> bool {
    bundle_entries(root).iter().any(|e| e.name == name)
}

/// Enable a plugin after validating the candidate configuration and installing
/// any declared packages. Returns the list of installed package names.
pub async fn enable_plugin(
    state: &AppState,
    actor: &str,
    id: &str,
) -> Result<Vec<String>, ApiError> {
    let plugin = state
        .registry
        .get(id)
        .ok_or_else(|| ApiError::not_found(format!("plugin `{id}` not found")))?;
    let packages = plugin.info().packages;
    if state.config().plugins.enabled.iter().any(|p| p == id) {
        return Ok(Vec::new());
    }
    // Validate first so a dependency error does not install packages for a
    // configuration that cannot be saved.
    let mut candidate = state.config();
    if !candidate.plugins.enabled.iter().any(|p| p == id) {
        candidate.plugins.enabled.push(id.to_string());
    }
    let report = state.validate_candidate(&candidate);
    if !report.is_valid() {
        return Err(ApiError::validation(&report));
    }
    let mut installed = Vec::new();
    for package in &packages {
        install_package(state, package).await?;
        installed.push(package.clone());
    }
    let pid = id.to_string();
    state.mutate_config(actor, "plugin.enable", id, None, |cfg| {
        if !cfg.plugins.enabled.contains(&pid) {
            cfg.plugins.enabled.push(pid.clone());
        }
        Ok(())
    })?;
    Ok(installed)
}

/// Disable a plugin and remove packages that no other enabled plugin needs.
/// Package removal failures are logged and do not undo the config change.
pub async fn disable_plugin(
    state: &AppState,
    actor: &str,
    id: &str,
) -> Result<Vec<String>, ApiError> {
    let plugin = state
        .registry
        .get(id)
        .ok_or_else(|| ApiError::not_found(format!("plugin `{id}` not found")))?;
    let packages = plugin.info().packages;
    if !state.config().plugins.enabled.iter().any(|p| p == id) {
        return Ok(Vec::new());
    }
    let pid = id.to_string();
    state.mutate_config(actor, "plugin.disable", id, None, |cfg| {
        cfg.plugins.enabled.retain(|p| p != &pid);
        Ok(())
    })?;
    let still_enabled = state.config().plugins.enabled;
    let mut removed = Vec::new();
    for package in packages {
        let shared = state
            .registry
            .dependents_for_package(&package)
            .into_iter()
            .any(|other| other != id && still_enabled.contains(&other));
        if shared {
            continue;
        }
        match remove_package(state, &package).await {
            Ok(_) => removed.push(package),
            Err(e) => tracing::warn!(
                plugin = id,
                package = %package,
                error = %e.message,
                "plugin disabled but package removal failed"
            ),
        }
    }
    Ok(removed)
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct PackageStatus {
    pub name: String,
    pub description: String,
    pub binary: String,
    pub service: String,
    pub installed: bool,
    pub bundled: bool,
    pub required_by: Vec<String>,
}

pub async fn catalog_status(state: &AppState) -> Vec<PackageStatus> {
    let root = state.paths.root.clone();
    let enabled = state.config().plugins.enabled;
    let bundled = bundle_entries(&root);
    let mut out = Vec::new();
    for spec in opnrs_services::packages::catalog() {
        let installed = package_installed(state, &spec.name).await;
        let required_by = state
            .registry
            .dependents_for_package(&spec.name)
            .into_iter()
            .filter(|p| enabled.contains(p))
            .collect();
        out.push(PackageStatus {
            name: spec.name.clone(),
            description: spec.description.clone(),
            binary: spec.binary.clone(),
            service: spec.service.clone(),
            installed,
            bundled: bundled.iter().any(|e| e.name == spec.name),
            required_by,
        });
    }
    out
}

/// Execute `fw_update` with the given mode: `check` runs `-n`, `update` runs
/// `-a`. Returns status plus stdout/stderr for the UI.
pub async fn firmware_action(
    state: &AppState,
    update: bool,
) -> Result<(i32, String, String), ApiError> {
    let spec = if update {
        CommandSpec::new("fw_update").arg("-a")
    } else {
        CommandSpec::new("fw_update").arg("-n")
    };
    let out = run_command(state, spec).await?;
    Ok((out.status, out.stdout, out.stderr))
}
