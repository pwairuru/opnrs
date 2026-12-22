//! Transactional apply engine.

use crate::system::system_output;
use opnrs_config::Config;
use opnrs_core::artifact::{Artifact, ManagedBlock, RenderOutput};
use opnrs_core::crypto::random_token;
use opnrs_core::error::{Error, Result};
use opnrs_core::exec::{CommandExecutor, CommandSpec};
use opnrs_core::fs::atomic_write;
use opnrs_plugins::PluginRegistry;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Options controlling where and how a plan is applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyOptions {
    /// Deployment root (`/` on a real firewall, a temp dir in tests).
    pub root: PathBuf,
    /// Where pre-change file snapshots are stored.
    pub backup_dir: PathBuf,
    /// When true, compute and validate the plan but touch nothing and run nothing.
    pub dry_run: bool,
    /// Optional live multi-WAN route-to map (gateway/group name or id to target).
    pub pf_routes: Option<BTreeMap<String, String>>,
}

impl ApplyOptions {
    pub fn for_root(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let backup_dir = root.join("var/db/opnrs/backups");
        ApplyOptions {
            root,
            backup_dir,
            dry_run: false,
            pf_routes: None,
        }
    }

    /// Use a live gateway-health-aware route map for the pf filter anchor.
    pub fn with_pf_routes(mut self, routes: BTreeMap<String, String>) -> Self {
        self.pf_routes = Some(routes);
        self
    }

    pub fn dry_run(mut self) -> Self {
        self.dry_run = true;
        self
    }

    pub fn with_backup_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.backup_dir = dir.into();
        self
    }
}

/// Result of a successful (or simulated) apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyReport {
    pub applied: bool,
    pub dry_run: bool,
    pub artifacts_written: usize,
    pub validators_run: usize,
    pub reloads_run: usize,
    pub warnings: Vec<String>,
    pub backup_dir: Option<PathBuf>,
    pub rollback_performed: bool,
    pub log: Vec<String>,
}

/// Return command stderr suitable for reports, warnings and error messages.
///
/// Sensitive commands never expose their stderr; callers see `<redacted>`
/// instead. Other commands keep trimmed stderr text.
fn command_stderr(spec: &CommandSpec, stderr: &str) -> String {
    if spec.sensitive {
        "<redacted>".to_string()
    } else {
        stderr.trim().to_string()
    }
}

/// Return an execution error detail that is safe for logs and reports.
///
/// Errors from sensitive commands are reduced to their machine-readable code
/// so stderr that a custom executor attached to the error cannot leak.
fn execution_error_detail(spec: &CommandSpec, error: &Error) -> String {
    if spec.sensitive {
        format!("command failed ({})", error.code())
    } else {
        error.to_string()
    }
}

/// Compose the full plan: validate config + plugin graph, render plugins, add
/// system files and sysctl command, validate artifact constraints and
/// duplicate paths.
///
/// The built plan is logged at debug level with artifact, validator and reload
/// counts. Plan contents and rendered file bodies are never logged.
pub fn build_output(registry: &PluginRegistry, config: &Config) -> Result<RenderOutput> {
    build_output_with_routes(registry, config, None)
}

/// Compose the plan with an optional live pf route override.
pub fn build_output_with_routes(
    registry: &PluginRegistry,
    config: &Config,
    pf_routes: Option<&BTreeMap<String, String>>,
) -> Result<RenderOutput> {
    build_output_at_root(registry, config, pf_routes, Path::new("/"))
}

/// Compose the plan for a deployment root. PF anchor load paths embedded in
/// `pf.conf` point at `<root>/etc/opnrs/pf` so staged validation and apply load
/// the anchors written below the same root.
pub fn build_output_at_root(
    registry: &PluginRegistry,
    config: &Config,
    pf_routes: Option<&BTreeMap<String, String>>,
    root: &Path,
) -> Result<RenderOutput> {
    registry.validate_config(config).into_result()?;
    let anchor_load_dir = {
        let root = root.to_string_lossy();
        let root = root.trim_end_matches('/');
        if root.is_empty() {
            "/etc/opnrs/pf".to_string()
        } else {
            format!("{root}/etc/opnrs/pf")
        }
    };
    let plugin_output =
        registry.render_all_with_routes_at(config, pf_routes, Some(&anchor_load_dir))?;
    let sys = system_output(registry, config)?;
    let mut output = sys;
    output.extend(plugin_output);
    output.validate()?;
    tracing::debug!(
        artifacts = output.artifacts.len(),
        validators = output.validators.len(),
        reloads = output.reloads.len(),
        warnings = output.warnings.len(),
        "render plan built"
    );
    Ok(output)
}

#[derive(Debug, Clone)]
struct FileBackup {
    relative: String,
    target: PathBuf,
    existed: bool,
    content: Vec<u8>,
    mode: u32,
}

const APPLY_JOURNAL_FILE: &str = "apply.journal.json";
const APPLY_JOURNAL_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalFile {
    relative: String,
    existed: bool,
    mode: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ApplyJournal {
    version: u32,
    snapshot_dir: Option<PathBuf>,
    files: Vec<JournalFile>,
    /// Set after every reload succeeds; recovery discards committed journals
    /// without rolling back the already live configuration.
    #[serde(default)]
    committed: bool,
}

/// Result of recovering files from an interrupted apply crash journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyRecoveryReport {
    pub restored_files: usize,
    pub journal_path: PathBuf,
}

fn journal_path(backup_dir: &Path) -> PathBuf {
    backup_dir.join(APPLY_JOURNAL_FILE)
}

fn valid_journal_relative(relative: &str) -> bool {
    if relative.is_empty() || relative.starts_with('/') {
        return false;
    }
    relative
        .split('/')
        .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// Restore files recorded in a stale apply journal left by a crash between
/// file installation, validation and reload.
///
/// Returns `Ok(None)` when no journal exists. If the journal exists and
/// recovery succeeds the journal is removed so it cannot be replayed again.
pub fn recover_interrupted_apply(
    root: &Path,
    backup_dir: &Path,
) -> Result<Option<ApplyRecoveryReport>> {
    let jpath = journal_path(backup_dir);
    match fs::symlink_metadata(&jpath) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(Error::Apply(format!(
                "cannot inspect apply journal {}: {e}",
                jpath.display()
            )))
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(Error::Apply(format!(
                "refusing to recover from non-regular apply journal {}",
                jpath.display()
            )))
        }
        Ok(_) => {}
    }
    let bytes = fs::read(&jpath).map_err(|e| {
        Error::Apply(format!(
            "cannot read apply journal {}: {e}",
            jpath.display()
        ))
    })?;
    let journal: ApplyJournal = serde_json::from_slice(&bytes).map_err(|e| {
        Error::Apply(format!(
            "cannot parse apply journal {}: {e}",
            jpath.display()
        ))
    })?;
    if journal.version != APPLY_JOURNAL_VERSION {
        return Err(Error::Apply(format!(
            "unsupported apply journal version {} in {}",
            journal.version,
            jpath.display()
        )));
    }
    if journal.committed {
        match fs::remove_file(&jpath) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(Error::Apply(format!(
                    "failed to remove committed apply journal {}: {e}",
                    jpath.display()
                )))
            }
        }
        tracing::info!(
            journal = %jpath.display(),
            "discarded committed apply journal from completed apply"
        );
        return Ok(Some(ApplyRecoveryReport {
            restored_files: 0,
            journal_path: jpath,
        }));
    }
    let mut restored_files = 0usize;
    for entry in &journal.files {
        if !valid_journal_relative(&entry.relative) {
            return Err(Error::Apply(format!(
                "apply journal contains unsafe path {:?}",
                entry.relative
            )));
        }
        ensure_no_symlink_path(root, &entry.relative)?;
        let target = root.join(&entry.relative);
        if entry.existed {
            let snapshot = journal.snapshot_dir.as_ref().ok_or_else(|| {
                Error::Apply(format!(
                    "apply journal is missing snapshot directory for {}",
                    entry.relative
                ))
            })?;
            let backup_file = snapshot.join(&entry.relative);
            let meta = fs::symlink_metadata(&backup_file).map_err(|e| {
                Error::Apply(format!(
                    "cannot inspect journal backup {}: {e}",
                    backup_file.display()
                ))
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(Error::Apply(format!(
                    "refusing non-regular journal backup {}",
                    backup_file.display()
                )));
            }
            let content = fs::read(&backup_file).map_err(|e| {
                Error::Apply(format!(
                    "cannot read journal backup {}: {e}",
                    backup_file.display()
                ))
            })?;
            atomic_write(&target, &content, entry.mode).map_err(|e| {
                Error::Apply(format!(
                    "failed to restore {} from apply journal: {e}",
                    entry.relative
                ))
            })?;
        } else {
            match fs::remove_file(&target) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(Error::Apply(format!(
                        "failed to remove {} during apply recovery: {e}",
                        entry.relative
                    )))
                }
            }
        }
        restored_files += 1;
        tracing::warn!(
            path = %entry.relative,
            existed = entry.existed,
            "restored file from interrupted apply journal"
        );
    }
    fs::remove_file(&jpath).map_err(|e| {
        Error::Apply(format!(
            "failed to remove recovered apply journal {}: {e}",
            jpath.display()
        ))
    })?;
    tracing::warn!(
        journal = %jpath.display(),
        restored_files,
        "recovered interrupted apply from crash journal"
    );
    Ok(Some(ApplyRecoveryReport {
        restored_files,
        journal_path: jpath,
    }))
}

/// Apply the configuration transactionally using `executor` for validators
/// and reload commands.
///
/// The apply lifecycle is logged with structured tracing fields: plan counts,
/// dry-run summary, backup snapshot path, each artifact write at debug level,
/// validator and reload start and outcome, allowed failures, rollback trigger
/// and restored file count, and the final summary. Commands are always logged
/// through [`CommandSpec::redacted`], and file contents, configuration values
/// and secrets are never logged.
pub fn apply(
    registry: &PluginRegistry,
    config: &Config,
    executor: &dyn CommandExecutor,
    opts: &ApplyOptions,
) -> Result<ApplyReport> {
    let mut log = Vec::new();
    check_backup_dir(&opts.root, &opts.backup_dir)?;
    // Recover a stale uncommitted journal even when this call is a dry run or
    // the candidate plan turns out to be invalid, so restored files cannot be
    // left behind by an earlier interrupted apply.
    if let Some(recovery) = recover_interrupted_apply(&opts.root, &opts.backup_dir)? {
        log.push(format!(
            "recovered interrupted apply ({} files)",
            recovery.restored_files
        ));
    }
    let plan = build_output_at_root(registry, config, opts.pf_routes.as_ref(), &opts.root)?;
    tracing::info!(
        artifacts = plan.artifacts.len(),
        validators = plan.validators.len(),
        reloads = plan.reloads.len(),
        warnings = plan.warnings.len(),
        dry_run = opts.dry_run,
        "apply plan built"
    );
    let mut warnings = plan.warnings.clone();

    if opts.dry_run {
        log.push(format!(
            "dry run: {} artifacts, {} validators, {} reloads",
            plan.artifacts.len(),
            plan.validators.len(),
            plan.reloads.len()
        ));
        tracing::info!(
            artifacts = plan.artifacts.len(),
            validators = plan.validators.len(),
            reloads = plan.reloads.len(),
            warnings = warnings.len(),
            "apply dry-run summary"
        );
        return Ok(ApplyReport {
            applied: false,
            dry_run: true,
            artifacts_written: 0,
            validators_run: 0,
            reloads_run: 0,
            warnings,
            backup_dir: None,
            rollback_performed: false,
            log,
        });
    }

    // 1. Snapshot existing files and create the backup snapshot directory.
    let snapshot_id = format!(
        "{}-{}",
        chrono::Utc::now().format("%Y%m%dT%H%M%S%.3fZ"),
        random_token(4)
    )
    .replace('.', "");
    let journal_path = journal_path(&opts.backup_dir);
    let snapshot_dir = opts.backup_dir.join(&snapshot_id);
    let mut backups = Vec::with_capacity(plan.artifacts.len());
    let mut had_existing = false;
    for artifact in &plan.artifacts {
        ensure_no_symlink_path(&opts.root, &artifact.path)?;
        let target = opts.root.join(&artifact.path);
        let backup = match fs::read(&target) {
            Ok(content) => {
                had_existing = true;
                let mode = fs::metadata(&target)
                    .map(|m| normalize_backup_mode(m.permissions().mode()))
                    .unwrap_or(0o600);
                FileBackup {
                    relative: artifact.path.clone(),
                    target,
                    existed: true,
                    content,
                    mode,
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => FileBackup {
                relative: artifact.path.clone(),
                target,
                existed: false,
                content: Vec::new(),
                mode: 0o644,
            },
            Err(e) => {
                return Err(Error::Apply(format!(
                    "cannot read {}: {e}",
                    target.display()
                )))
            }
        };
        backups.push(backup);
    }

    // Stale hostname files from removed interfaces/pseudo-devices are pruned
    // through the ownership manifest so they cannot reconfigure a removed
    // device at the next boot. They are snapshotted like other targets so a
    // failed apply restores them.
    let manifest_path = hostname_manifest_path(&opts.root);
    let current_hostnames: Vec<String> = plan
        .artifacts
        .iter()
        .map(|a| a.path.clone())
        .filter(|path| is_managed_hostname_path(path))
        .collect();
    let stale_hostnames: Vec<String> = read_hostname_manifest(&manifest_path)?
        .into_iter()
        .filter(|path| !current_hostnames.contains(path))
        .collect();
    let mut stale_to_delete = Vec::new();
    for relative in stale_hostnames {
        ensure_no_symlink_path(&opts.root, &relative)?;
        let target = opts.root.join(&relative);
        match fs::symlink_metadata(&target) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(Error::Apply(format!(
                    "refusing to prune symlinked managed hostname file {}",
                    target.display()
                )))
            }
            Ok(meta) if meta.file_type().is_file() => {
                let content = fs::read(&target)
                    .map_err(|e| Error::Apply(format!("cannot read {}: {e}", target.display())))?;
                let mode = normalize_backup_mode(meta.permissions().mode());
                had_existing = true;
                backups.push(FileBackup {
                    relative: relative.clone(),
                    target,
                    existed: true,
                    content,
                    mode,
                });
                stale_to_delete.push(relative);
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(Error::Apply(format!(
                    "cannot inspect stale hostname file {}: {e}",
                    target.display()
                )))
            }
        }
    }

    let backup_dir = if had_existing {
        let dir = snapshot_dir.clone();
        if let Err(e) = prepare_backup_dir(&dir) {
            return Err(Error::Apply(format!("cannot create backup directory: {e}")));
        }
        for backup in backups.iter().filter(|b| b.existed) {
            let dest = dir.join(&backup.relative);
            if let Err(e) = write_backup(&dest, &backup.content, backup.mode) {
                return Err(Error::Apply(format!(
                    "cannot back up {}: {e}",
                    backup.relative
                )));
            }
        }
        log.push(format!("backup snapshot {}", dir.display()));
        tracing::info!(
            path = %dir.display(),
            files = backups.iter().filter(|b| b.existed).count(),
            "backup snapshot created"
        );
        Some(dir)
    } else {
        None
    };

    // Persist a crash journal before changing any target file. If the daemon
    // crashes before reloads complete, the next apply or daemon startup can
    // restore every target from the snapshot and remove newly created files.
    prepare_private_dir(&opts.backup_dir).map_err(|e| {
        Error::Apply(format!(
            "cannot prepare apply journal directory {}: {e}",
            opts.backup_dir.display()
        ))
    })?;
    let journal = ApplyJournal {
        version: APPLY_JOURNAL_VERSION,
        snapshot_dir: backup_dir.clone(),
        files: backups
            .iter()
            .map(|b| JournalFile {
                relative: b.relative.clone(),
                existed: b.existed,
                mode: b.mode,
            })
            .collect(),
        committed: false,
    };
    let journal_bytes = serde_json::to_vec_pretty(&journal)
        .map_err(|e| Error::Apply(format!("cannot encode apply journal: {e}")))?;
    atomic_write(&journal_path, &journal_bytes, 0o600).map_err(|e| {
        Error::Apply(format!(
            "cannot write apply journal {}: {e}",
            journal_path.display()
        ))
    })?;

    // 2. Install artifacts atomically.
    let mut written = 0usize;
    for (artifact, backup) in plan.artifacts.iter().zip(backups.iter()) {
        let mode = format!("{:o}", artifact.mode);
        let merged = match &artifact.managed_block {
            Some(block) => {
                match merge_managed_block(&backup.content, &artifact.content, block, &artifact.path)
                {
                    Ok(content) => content,
                    Err(e) => {
                        let rb = finalize_failed_apply(
                            &journal_path,
                            rollback_files(
                                &backups,
                                &mut log,
                                &format!("artifact merge failed: {}", artifact.path),
                            ),
                        );
                        return Err(Error::Apply(format!(
                            "failed to write {}: {e}{}",
                            artifact.path,
                            rollback_suffix(rb)
                        )));
                    }
                }
            }
            None => artifact.content.clone(),
        };
        if let Err(e) = atomic_write(&backup.target, &merged, artifact.mode) {
            tracing::error!(
                path = %artifact.path,
                mode = %mode,
                error = %e,
                "artifact write failed"
            );
            let rb = finalize_failed_apply(
                &journal_path,
                rollback_files(
                    &backups,
                    &mut log,
                    &format!("artifact write failed: {}", artifact.path),
                ),
            );
            return Err(Error::Apply(format!(
                "failed to write {}: {e}{}",
                artifact.path,
                rollback_suffix(rb)
            )));
        }
        written += 1;
        if let Some(dir_mode) = artifact.dir_mode {
            if let Some(parent) = backup.target.parent() {
                match fs::set_permissions(parent, fs::Permissions::from_mode(dir_mode)) {
                    Ok(()) => tracing::debug!(
                        path = %parent.display(),
                        mode = %format!("{dir_mode:o}"),
                        "artifact parent directory mode set"
                    ),
                    Err(e) => tracing::warn!(
                        path = %parent.display(),
                        mode = %format!("{dir_mode:o}"),
                        error = %e,
                        "cannot set artifact parent directory mode"
                    ),
                }
            }
        }
        tracing::debug!(path = %artifact.path, mode = %mode, "artifact written");
        log.push(format!("write {} ({:o})", artifact.path, artifact.mode));
    }
    tracing::info!(artifacts_written = written, "artifacts installed");

    // 3. Validate with native daemons before activating anything.
    let mut validators_run = 0usize;
    for validator in &plan.validators {
        let resolved = validator.resolve_root(&opts.root);
        let command = resolved.redacted();
        validators_run += 1;
        tracing::debug!(command = %command, "validator starting");
        match executor.execute(&resolved) {
            Ok(output) if output.success() => {
                log.push(format!("validate `{}`", validator.redacted()));
                tracing::info!(
                    command = %command,
                    status = output.status,
                    "validator passed"
                );
            }
            Ok(output) if validator.allow_failure => {
                log.push(format!("validate `{}`", validator.redacted()));
                tracing::warn!(
                    command = %command,
                    status = output.status,
                    allow_failure = true,
                    "validator failed but failure is allowed"
                );
            }
            Ok(output) => {
                tracing::warn!(
                    command = %command,
                    status = output.status,
                    "validator failed"
                );
                let rb = finalize_failed_apply(
                    &journal_path,
                    rollback_files(
                        &backups,
                        &mut log,
                        &format!("validator failed: {}", validator.redacted()),
                    ),
                );
                return Err(Error::Apply(format!(
                    "validator `{}` failed with status {}: {}{}",
                    validator.redacted(),
                    output.status,
                    command_stderr(validator, &output.stderr),
                    rollback_suffix(rb)
                )));
            }
            Err(e) => {
                let detail = execution_error_detail(validator, &e);
                tracing::warn!(
                    command = %command,
                    error = %detail,
                    "validator could not run"
                );
                let rb = finalize_failed_apply(
                    &journal_path,
                    rollback_files(
                        &backups,
                        &mut log,
                        &format!("validator could not run: {}", validator.redacted()),
                    ),
                );
                return Err(Error::Apply(format!(
                    "validator `{}` could not run: {detail}{}",
                    validator.redacted(),
                    rollback_suffix(rb)
                )));
            }
        }
    }

    // 4. Run reload commands.
    let mut reloads_run = 0usize;
    for (idx, reload) in plan.reloads.iter().enumerate() {
        let resolved = reload.resolve_root(&opts.root);
        let command = resolved.redacted();
        reloads_run += 1;
        tracing::debug!(command = %command, "reload starting");
        match executor.execute(&resolved) {
            Ok(output) if output.success() => {
                log.push(format!("reload `{}`", reload.redacted()));
                tracing::info!(
                    command = %command,
                    status = output.status,
                    "reload completed"
                );
            }
            Ok(output) if reload.allow_failure => {
                warnings.push(format!(
                    "command `{}` exited with status {}: {}",
                    reload.redacted(),
                    output.status,
                    command_stderr(reload, &output.stderr)
                ));
                log.push(format!("reload `{}` (ignored failure)", reload.redacted()));
                tracing::warn!(
                    command = %command,
                    status = output.status,
                    allow_failure = true,
                    "reload failed but failure is allowed"
                );
            }
            Ok(output) => {
                tracing::warn!(
                    command = %command,
                    status = output.status,
                    "reload failed"
                );
                let rb = finalize_failed_apply(
                    &journal_path,
                    rollback_files(
                        &backups,
                        &mut log,
                        &format!("reload failed: {}", reload.redacted()),
                    ),
                );
                replay_file_based_reloads(&plan, opts, executor, idx, &mut log);
                return Err(Error::Apply(format!(
                    "reload `{}` failed with status {}: {}{}",
                    reload.redacted(),
                    output.status,
                    command_stderr(reload, &output.stderr),
                    rollback_suffix(rb)
                )));
            }
            Err(e) => {
                let detail = execution_error_detail(reload, &e);
                tracing::warn!(
                    command = %command,
                    error = %detail,
                    "reload could not run"
                );
                let rb = finalize_failed_apply(
                    &journal_path,
                    rollback_files(
                        &backups,
                        &mut log,
                        &format!("reload could not run: {}", reload.redacted()),
                    ),
                );
                replay_file_based_reloads(&plan, opts, executor, idx, &mut log);
                return Err(Error::Apply(format!(
                    "reload `{}` could not run: {detail}{}",
                    reload.redacted(),
                    rollback_suffix(rb)
                )));
            }
        }
    }

    // Mark the journal committed before removing it. If removal fails, the
    // configuration is already live and a later startup must not roll it back.
    let committed = ApplyJournal {
        committed: true,
        ..journal
    };
    match serde_json::to_vec_pretty(&committed) {
        Ok(bytes) => {
            if let Err(e) = atomic_write(&journal_path, &bytes, 0o600) {
                tracing::warn!(
                    path = %journal_path.display(),
                    error = %e,
                    "could not mark apply journal committed"
                );
            }
        }
        Err(e) => tracing::warn!(
            path = %journal_path.display(),
            error = %e,
            "could not encode committed apply journal"
        ),
    }
    if let Err(e) = fs::remove_file(&journal_path) {
        if e.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(
                path = %journal_path.display(),
                error = %e,
                "apply completed but failed to remove committed journal"
            );
            warnings.push(format!(
                "apply completed but could not remove journal {}: {e}",
                journal_path.display()
            ));
        }
    }
    // Prune stale managed hostname files only after every reload succeeded.
    for relative in &stale_to_delete {
        let target = opts.root.join(relative);
        match fs::remove_file(&target) {
            Ok(()) => {
                log.push(format!("prune {relative}"));
                tracing::info!(path = %relative, "removed stale managed hostname file");
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                warnings.push(format!(
                    "could not remove stale hostname file {relative}: {e}"
                ));
                tracing::warn!(path = %relative, error = %e, "could not remove stale managed hostname file");
            }
        }
    }
    match serde_json::to_vec_pretty(&current_hostnames) {
        Ok(bytes) => {
            if let Err(e) = atomic_write(&manifest_path, &bytes, 0o600) {
                warnings.push(format!("could not record managed hostname manifest: {e}"));
                tracing::warn!(
                    path = %manifest_path.display(),
                    error = %e,
                    "could not record managed hostname manifest"
                );
            }
        }
        Err(e) => {
            warnings.push(format!("could not encode managed hostname manifest: {e}"));
        }
    }
    tracing::info!(
        artifacts_written = written,
        validators_run,
        reloads_run,
        warnings = warnings.len(),
        backup_snapshot = backup_dir.is_some(),
        "apply completed"
    );
    Ok(ApplyReport {
        applied: true,
        dry_run: false,
        artifacts_written: written,
        validators_run,
        reloads_run,
        warnings,
        backup_dir,
        rollback_performed: false,
        log,
    })
}

fn rollback_suffix(rb: bool) -> &'static str {
    if rb {
        "; configuration rolled back"
    } else {
        ""
    }
}

/// True for reload commands that read the restored configuration files from
/// disk and therefore remain valid after a rollback. Commands that embed
/// configuration values in argv (`ifconfig`, `route`, `sysctl`, WireGuard
/// commands) are never replayed from the forward plan.
fn is_file_based_reload(spec: &CommandSpec) -> bool {
    match spec.program.as_str() {
        "rcctl" => matches!(
            spec.args.first().map(String::as_str),
            Some("restart" | "start" | "stop")
        ),
        "pfctl" => spec
            .args
            .windows(2)
            .any(|pair| pair[0] == "-f" && pair[1].starts_with("@ROOT@/")),
        _ => false,
    }
}

fn replay_file_based_reloads(
    plan: &RenderOutput,
    opts: &ApplyOptions,
    executor: &dyn CommandExecutor,
    failed_idx: usize,
    log: &mut Vec<String>,
) {
    // Best effort: reload file-based commands that ran before the failure
    // using the restored configuration files. The failed command itself is
    // never retried.
    for cmd in plan
        .reloads
        .iter()
        .take(failed_idx)
        .filter(|cmd| is_file_based_reload(cmd))
    {
        let resolved = cmd.resolve_root(&opts.root);
        let rollback_command = resolved.redacted();
        match executor.execute(&resolved) {
            Ok(out) => {
                if out.success() {
                    tracing::debug!(
                        command = %rollback_command,
                        "rollback reload completed"
                    );
                } else {
                    tracing::warn!(
                        command = %rollback_command,
                        status = out.status,
                        "rollback reload failed"
                    );
                }
                log.push(format!("rollback reload `{}`", cmd.redacted()));
            }
            Err(e) => {
                let detail = execution_error_detail(cmd, &e);
                tracing::warn!(
                    command = %rollback_command,
                    error = %detail,
                    "rollback reload failed"
                );
                log.push(format!(
                    "rollback reload `{}` failed: {detail}",
                    cmd.redacted()
                ));
            }
        }
    }
}

/// Normalize a previous target mode into a safe mode that `atomic_write` can
/// restore. World-writable bits are removed and owner-read is ensured so a
/// pre-existing hostile mode cannot wedge rollback or the crash journal.
fn normalize_backup_mode(mode: u32) -> u32 {
    let mut mode = mode & 0o777;
    mode &= !0o002;
    if mode & 0o400 == 0 {
        mode |= 0o400;
    }
    mode
}

fn check_backup_dir(root: &Path, backup_dir: &Path) -> Result<()> {
    if let Ok(relative) = backup_dir.strip_prefix(root) {
        if let Some(relative) = relative.to_str() {
            if !relative.is_empty() {
                ensure_no_symlink_path(root, relative)?;
            }
        }
    } else if let Ok(meta) = fs::symlink_metadata(backup_dir) {
        if meta.file_type().is_symlink() {
            return Err(Error::Apply(format!(
                "refusing to create backup snapshot under symlinked path {}",
                backup_dir.display()
            )));
        }
    }
    Ok(())
}

const HOSTNAME_MANIFEST: &str = "var/db/opnrs/managed-hostname-files.json";

fn hostname_manifest_path(root: &Path) -> PathBuf {
    root.join(HOSTNAME_MANIFEST)
}

fn is_managed_hostname_path(path: &str) -> bool {
    let Some(name) = path.strip_prefix("etc/hostname.") else {
        return false;
    };
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}

fn read_hostname_manifest(path: &Path) -> Result<Vec<String>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(Error::Apply(format!(
            "cannot inspect managed hostname manifest {}: {e}",
            path.display()
        ))),
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            Err(Error::Apply(format!(
                "refusing non-regular managed hostname manifest {}",
                path.display()
            )))
        }
        Ok(_) => {
            let bytes = fs::read(path).map_err(|e| {
                Error::Apply(format!(
                    "cannot read managed hostname manifest {}: {e}",
                    path.display()
                ))
            })?;
            let list: Vec<String> = serde_json::from_slice(&bytes).map_err(|e| {
                Error::Apply(format!(
                    "cannot parse managed hostname manifest {}: {e}",
                    path.display()
                ))
            })?;
            Ok(list
                .into_iter()
                .filter(|path| is_managed_hostname_path(path))
                .collect())
        }
    }
}

/// Reject apply targets whose path below `root` traverses or names a symlink.
///
/// Symlinked parent components could redirect writes outside the deployment
/// root (for example a symlinked `etc` directory). Existing ancestors are
/// inspected with `symlink_metadata`, so dangling symlinks are rejected too.
fn ensure_no_symlink_path(root: &Path, relative: &str) -> Result<()> {
    let mut current = root.to_path_buf();
    for component in relative.split('/') {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(Error::Apply(format!(
                    "refusing to apply {relative}: symlinked path component {}",
                    current.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => {
                return Err(Error::Apply(format!(
                    "cannot inspect apply target path {}: {e}",
                    current.display()
                )));
            }
        }
    }
    Ok(())
}

fn finalize_failed_apply(journal_path: &Path, rollback_ok: bool) -> bool {
    if !rollback_ok {
        return false;
    }
    match fs::remove_file(journal_path) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => {
            tracing::warn!(
                path = %journal_path.display(),
                error = %e,
                "rollback succeeded but failed to remove apply journal; keeping it for safe recovery"
            );
            false
        }
    }
}

fn prepare_private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn prepare_backup_dir(dir: &Path) -> std::io::Result<()> {
    prepare_private_dir(dir)
}

fn write_backup(dest: &Path, content: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true).mode(mode);
    let mut file = options.open(dest)?;
    file.write_all(content)?;
    file.sync_all()?;
    drop(file);
    fs::set_permissions(dest, fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Restore all files to their pre-apply state. Returns true if every restore
/// succeeded. The trigger reason, file count, restored file count and any
/// per-file failure are logged at warn level; successful per-file restores are
/// logged at debug level.
fn rollback_files(backups: &[FileBackup], log: &mut Vec<String>, reason: &str) -> bool {
    let mut ok = true;
    let mut restored = 0usize;
    tracing::warn!(reason, files = backups.len(), "rollback triggered");
    for backup in backups {
        let result = if backup.existed {
            atomic_write(&backup.target, &backup.content, backup.mode)
        } else {
            match fs::remove_file(&backup.target) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e.into()),
            }
        };
        match result {
            Ok(()) => {
                restored += 1;
                tracing::debug!(
                    path = %backup.relative,
                    existed = backup.existed,
                    "rollback file restored"
                );
                log.push(format!(
                    "rollback {}",
                    if backup.existed { "restore" } else { "delete" }
                ));
            }
            Err(e) => {
                ok = false;
                tracing::warn!(
                    path = %backup.relative,
                    error = %e,
                    "rollback failed to restore file"
                );
                log.push(format!("rollback failed: {e}"));
            }
        }
    }
    if ok {
        log.push("rollback complete".into());
    }
    tracing::warn!(reason, restored, complete = ok, "rollback finished");
    ok
}

/// Merge a managed block artifact into the existing target file bytes.
///
/// When both marker lines exist, the region from the begin marker line through
/// the end marker line (inclusive) is replaced by `content`, which normally
/// includes the marker lines. The prefix and suffix are preserved byte-for-byte.
/// When neither marker exists, `content` is appended, separated by a newline if
/// the existing file is non-empty and does not already end with one.
fn merge_managed_block(
    existing: &[u8],
    content: &[u8],
    block: &ManagedBlock,
    path: &str,
) -> Result<Vec<u8>> {
    let begin = block.begin_marker.as_bytes();
    let end = block.end_marker.as_bytes();
    let mut begin_range: Option<(usize, usize)> = None;
    let mut end_range: Option<(usize, usize)> = None;
    let mut offset = 0usize;
    for line in existing.split_inclusive(|&b| b == b'\n') {
        let line_start = offset;
        let line_end = offset + line.len();
        offset = line_end;
        let mut text_end = line_end;
        if text_end > line_start && existing[text_end - 1] == b'\n' {
            text_end -= 1;
        }
        if text_end > line_start && existing[text_end - 1] == b'\r' {
            text_end -= 1;
        }
        let text = &existing[line_start..text_end];
        if end_range.is_none() {
            if begin_range.is_none() && text == begin {
                begin_range = Some((line_start, line_end));
            } else if text == end {
                end_range = Some((line_start, line_end));
            }
        }
    }

    match (begin_range, end_range) {
        (Some((begin_start, _)), Some((_, end_end))) if begin_start < end_end => {
            let mut merged =
                Vec::with_capacity(begin_start + content.len() + existing.len() - end_end);
            merged.extend_from_slice(&existing[..begin_start]);
            merged.extend_from_slice(content);
            merged.extend_from_slice(&existing[end_end..]);
            Ok(merged)
        }
        (Some(_), Some(_)) => Err(Error::Apply(format!(
            "managed block in {path} has its end marker before its begin marker"
        ))),
        (None, None) => {
            let mut merged = existing.to_vec();
            if !merged.is_empty() && !merged.ends_with(b"\n") {
                merged.push(b'\n');
            }
            merged.extend_from_slice(content);
            Ok(merged)
        }
        (Some(_), None) => Err(Error::Apply(format!(
            "managed block in {path} has a begin marker without a matching end marker"
        ))),
        (None, Some(_)) => Err(Error::Apply(format!(
            "managed block in {path} has an end marker without a matching begin marker"
        ))),
    }
}

/// Helper for tests and previews: list artifacts that would be installed.
pub fn artifact_paths(output: &RenderOutput) -> Vec<&str> {
    output.artifacts.iter().map(|a| a.path.as_str()).collect()
}

/// Helper for previews: total artifact bytes.
pub fn artifact_bytes(output: &RenderOutput) -> usize {
    output.artifacts.iter().map(|a| a.content.len()).sum()
}

/// Convenience to inspect an artifact by path.
pub fn find_artifact<'a>(output: &'a RenderOutput, path: &str) -> Option<&'a Artifact> {
    output.artifacts.iter().find(|a| a.path == path)
}

/// Convert a [`CommandSpec`] into its display form for plan previews.
pub fn describe_command(cmd: &CommandSpec) -> String {
    cmd.redacted()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crash_journal_recovery_restores_existing_and_deletes_new_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let backup_dir = root.join("var/db/opnrs/backups");
        let snapshot = backup_dir.join("snap-1");
        fs::create_dir_all(snapshot.join("etc")).unwrap();
        fs::write(snapshot.join("etc/pf.conf"), b"old pf").unwrap();
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("etc/pf.conf"), b"new pf").unwrap();
        fs::write(root.join("etc/new.conf"), b"added").unwrap();
        fs::set_permissions(root.join("etc/pf.conf"), fs::Permissions::from_mode(0o600)).unwrap();

        let journal = ApplyJournal {
            version: APPLY_JOURNAL_VERSION,
            snapshot_dir: Some(snapshot),
            files: vec![
                JournalFile {
                    relative: "etc/pf.conf".into(),
                    existed: true,
                    mode: 0o640,
                },
                JournalFile {
                    relative: "etc/new.conf".into(),
                    existed: false,
                    mode: 0o644,
                },
            ],
            committed: false,
        };
        let jpath = journal_path(&backup_dir);
        fs::create_dir_all(&backup_dir).unwrap();
        fs::write(&jpath, serde_json::to_vec(&journal).unwrap()).unwrap();

        let report = recover_interrupted_apply(&root, &backup_dir)
            .unwrap()
            .expect("journal recovered");
        assert_eq!(report.restored_files, 2);
        assert_eq!(fs::read(root.join("etc/pf.conf")).unwrap(), b"old pf");
        assert_eq!(
            fs::metadata(root.join("etc/pf.conf"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
        assert!(!root.join("etc/new.conf").exists());
        assert!(!jpath.exists());
        assert!(recover_interrupted_apply(&root, &backup_dir)
            .unwrap()
            .is_none());
    }

    #[test]
    fn committed_apply_journal_is_discarded_without_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let backup_dir = root.join("var/db/opnrs/backups");
        let snapshot = backup_dir.join("snap-1");
        fs::create_dir_all(snapshot.join("etc")).unwrap();
        fs::write(snapshot.join("etc/pf.conf"), b"old pf").unwrap();
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("etc/pf.conf"), b"new pf").unwrap();
        let jpath = journal_path(&backup_dir);
        let journal = ApplyJournal {
            version: APPLY_JOURNAL_VERSION,
            snapshot_dir: Some(snapshot),
            files: vec![JournalFile {
                relative: "etc/pf.conf".into(),
                existed: true,
                mode: 0o644,
            }],
            committed: true,
        };
        fs::write(&jpath, serde_json::to_vec(&journal).unwrap()).unwrap();
        let report = recover_interrupted_apply(&root, &backup_dir)
            .unwrap()
            .expect("committed journal handled");
        assert_eq!(report.restored_files, 0);
        assert_eq!(fs::read(root.join("etc/pf.conf")).unwrap(), b"new pf");
        assert!(!jpath.exists());
    }

    #[test]
    fn crash_journal_recovery_rejects_unsafe_paths_and_non_regular_journal() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let backup_dir = root.join("var/db/opnrs/backups");
        fs::create_dir_all(&backup_dir).unwrap();
        let jpath = journal_path(&backup_dir);
        let journal = ApplyJournal {
            version: APPLY_JOURNAL_VERSION,
            snapshot_dir: None,
            files: vec![JournalFile {
                relative: "../outside".into(),
                existed: false,
                mode: 0o644,
            }],
            committed: false,
        };
        fs::write(&jpath, serde_json::to_vec(&journal).unwrap()).unwrap();
        assert!(recover_interrupted_apply(&root, &backup_dir).is_err());
        fs::remove_file(&jpath).unwrap();
        let target = dir.path().join("real-journal");
        fs::write(&target, b"{}").unwrap();
        std::os::unix::fs::symlink(&target, &jpath).unwrap();
        assert!(recover_interrupted_apply(&root, &backup_dir).is_err());
    }

    fn rarpd_block() -> ManagedBlock {
        ManagedBlock {
            begin_marker: "# BEGIN OPNRS RARPD".into(),
            end_marker: "# END OPNRS RARPD".into(),
        }
    }

    #[test]
    fn managed_block_replaces_existing_region_and_preserves_rest() {
        let existing = "127.0.0.1 localhost\n# before\n# BEGIN OPNRS RARPD\nold\n# END OPNRS RARPD\nafter=1\n192.0.2.1 tail\n";
        let content = "# BEGIN OPNRS RARPD\n# Managed by opnrs - do not edit\n192.168.100.140\thost1\n# END OPNRS RARPD\n";
        let merged = merge_managed_block(
            existing.as_bytes(),
            content.as_bytes(),
            &rarpd_block(),
            "etc/hosts",
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(merged).unwrap(),
            "127.0.0.1 localhost\n# before\n# BEGIN OPNRS RARPD\n# Managed by opnrs - do not edit\n192.168.100.140\thost1\n# END OPNRS RARPD\nafter=1\n192.0.2.1 tail\n"
        );
    }

    #[test]
    fn managed_block_appends_when_markers_absent() {
        let block = rarpd_block();
        let content = "# BEGIN OPNRS RARPD\n# Managed by opnrs - do not edit\n# END OPNRS RARPD\n";
        // Empty/missing target starts with the block without a leading newline.
        assert_eq!(
            String::from_utf8(
                merge_managed_block(b"", content.as_bytes(), &block, "etc/hosts").unwrap()
            )
            .unwrap(),
            content
        );
        // Existing newline-terminated file keeps its bytes and gains the block.
        let existing = "127.0.0.1 localhost\n";
        assert_eq!(
            String::from_utf8(
                merge_managed_block(existing.as_bytes(), content.as_bytes(), &block, "etc/hosts")
                    .unwrap()
            )
            .unwrap(),
            format!("{existing}{content}")
        );
        // A missing trailing newline is separated with exactly one newline.
        let existing = "127.0.0.1 localhost";
        assert_eq!(
            String::from_utf8(
                merge_managed_block(existing.as_bytes(), content.as_bytes(), &block, "etc/hosts")
                    .unwrap()
            )
            .unwrap(),
            format!("{existing}\n{content}")
        );
    }

    #[test]
    fn managed_block_is_idempotent_and_handles_crlf() {
        let block = rarpd_block();
        let content = "# BEGIN OPNRS RARPD\n# Managed by opnrs - do not edit\n192.168.100.140\thost1\n# END OPNRS RARPD\n";
        let existing =
            "127.0.0.1 localhost\r\n# BEGIN OPNRS RARPD\r\nold\r\n# END OPNRS RARPD\r\ntail\n";
        let once =
            merge_managed_block(existing.as_bytes(), content.as_bytes(), &block, "etc/hosts")
                .unwrap();
        let twice = merge_managed_block(&once, content.as_bytes(), &block, "etc/hosts").unwrap();
        assert_eq!(once, twice);
        assert_eq!(
            String::from_utf8(once).unwrap(),
            "127.0.0.1 localhost\r\n# BEGIN OPNRS RARPD\n# Managed by opnrs - do not edit\n192.168.100.140\thost1\n# END OPNRS RARPD\ntail\n"
        );
    }

    #[test]
    fn managed_block_rejects_unmatched_markers() {
        let block = rarpd_block();
        let content = "# END OPNRS RARPD\n".as_bytes();
        assert!(
            merge_managed_block(b"# BEGIN OPNRS RARPD\n", content, &block, "etc/hosts").is_err()
        );
        assert!(merge_managed_block(b"# END OPNRS RARPD\n", content, &block, "etc/hosts").is_err());
    }
}
