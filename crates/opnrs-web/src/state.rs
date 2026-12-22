//! Shared application state, configuration persistence and status collection.

use crate::error::ApiError;
use opnrs_apply::{apply, ApplyOptions, ApplyReport};
use opnrs_auth::{
    Clock, LoginLimiter, LoginLimiterConfig, PasswordHasher, PasswordPolicy, SessionConfig,
    SessionStore, SystemClock,
};
use opnrs_config::{Config, ConfigStore, Revision};
use opnrs_core::error::Result;
use opnrs_core::exec::CommandExecutor;
use opnrs_core::validation::ValidationReport;
use opnrs_core::{AuditEvent, AuditOutcome, AuditSink, Id, JsonlAuditLog};
use opnrs_plugins::PluginRegistry;
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

/// One point in the in-memory metrics history used for dashboard charts.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MetricSample {
    pub at: u64,
    pub pf_entries: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub dirty: bool,
}

/// Maximum number of metric samples retained (about 5 minutes at the 5 s sampler interval).
pub const MAX_METRIC_SAMPLES: usize = 60;

#[derive(Debug, Clone)]
struct ServicesCache {
    fetched_at: u64,
    services: Vec<String>,
}

/// Filesystem locations used by the daemon. All paths are below `root`
/// (`/` on a real firewall, a temporary directory in tests).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AppPaths {
    pub root: PathBuf,
    pub config_path: PathBuf,
    pub history_dir: PathBuf,
    pub audit_log: PathBuf,
    pub backup_dir: PathBuf,
}

impl AppPaths {
    pub fn under(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        AppPaths {
            config_path: root.join("etc/opnrs/config.toml"),
            history_dir: root.join("var/db/opnrs/revisions"),
            audit_log: root.join("var/log/opnrs/audit.jsonl"),
            backup_dir: root.join("var/db/opnrs/backups"),
            root,
        }
    }
}

/// Application state shared by all handlers.
pub struct AppState {
    pub paths: AppPaths,
    pub store: ConfigStore,
    config: RwLock<Config>,
    /// Last successfully applied configuration. Background runtime tasks use
    /// this snapshot instead of the live editable configuration so saved but
    /// unapplied edits cannot reach the firewall.
    applied_config: RwLock<Config>,
    validation: RwLock<ValidationReport>,
    save_lock: Mutex<()>,
    pub registry: Arc<PluginRegistry>,
    pub executor: Arc<dyn CommandExecutor>,
    pub audit: Arc<JsonlAuditLog>,
    pub sessions: SessionStore,
    pub limiter: LoginLimiter,
    /// Per-peer login failure limiter (supplements per-account lockout).
    pub login_peer_limiter: LoginLimiter,
    /// Global login failure limiter to bound distributed guessing.
    pub login_global_limiter: LoginLimiter,
    /// Last successfully consumed TOTP step counter per local user.
    totp_used_steps: Mutex<std::collections::HashMap<Id, u64>>,
    pub hasher: PasswordHasher,
    pub policy: PasswordPolicy,
    pub clock: Arc<dyn Clock>,
    dirty: AtomicBool,
    simulated: AtomicBool,
    pub started_at: u64,
    dummy_hash: String,
    history: Mutex<VecDeque<MetricSample>>,
    last_status_errors: Mutex<Vec<String>>,
    status_snapshot: RwLock<Option<crate::status::SystemStatus>>,
    services_cache: Mutex<Option<ServicesCache>>,
    /// Serializes slow `rcctl ls on` refreshes so concurrent callers reuse one result.
    pub(crate) services_refresh_lock: Mutex<()>,
    /// Active captive portal authorizations.
    pub portal: crate::portal::PortalState,
    /// Multi-WAN gateway health state.
    pub multiwan: crate::multiwan::MultiWanState,
    /// Serializes schedule, multi-WAN and apply filter-anchor writes/reloads.
    pub anchor_reload_lock: Mutex<()>,
    /// Recent alert evaluation state and history.
    pub alerts: crate::alert_state::AlertState,
    /// Last dynamic DNS update results.
    pub ddns_status: Mutex<Vec<serde_json::Value>>,
    /// Last configuration sync result.
    pub ha_sync_status: Mutex<Option<serde_json::Value>>,
    /// Previous interface counters for persistent rate metrics.
    pub(crate) last_traffic: Mutex<std::collections::HashMap<String, (u64, u64, u64)>>,
    /// Testing-only opt-in for loopback/private HTTP targets (local mock servers).
    allow_private_http: AtomicBool,
    /// Bounds concurrent expensive authentication work (Argon2, AAA network
    /// calls) so request bursts cannot occupy every blocking worker.
    pub auth_work: Arc<tokio::sync::Semaphore>,
    /// Per-second budget for unauthenticated/error request log lines.
    pub(crate) request_log_window: Mutex<(u64, u32)>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("paths", &self.paths)
            .field("dirty", &self.dirty.load(Ordering::SeqCst))
            .field("simulated", &self.simulated.load(Ordering::SeqCst))
            .finish()
    }
}

impl AppState {
    /// Build state from an in-memory configuration. Validates config + plugin
    /// graph, persists the config if the store has none yet and opens the audit log.
    pub fn new(
        config: Config,
        paths: AppPaths,
        registry: Arc<PluginRegistry>,
        executor: Arc<dyn CommandExecutor>,
        hasher: PasswordHasher,
        clock: Arc<dyn Clock>,
    ) -> Result<Arc<Self>> {
        let validation = registry.validate_config(&config);
        if !validation.is_valid() {
            validation.clone().into_result()?;
        }
        let store = ConfigStore::new(&paths.config_path, &paths.history_dir);
        if !store.exists() {
            store.save(&config, "initial configuration")?;
        }
        // Recover the applied snapshot across restarts. A saved configuration
        // that differs from the last successfully applied version must stay
        // dirty so background tasks never activate unapplied edits.
        let saved_config = std::fs::read_to_string(&paths.config_path)
            .ok()
            .and_then(|text| Config::from_toml(&text).ok())
            .unwrap_or_else(|| config.clone());
        let snapshot_path = paths.root.join("var/db/opnrs/applied.toml");
        let existing_snapshot = std::fs::read_to_string(&snapshot_path)
            .ok()
            .and_then(|text| Config::from_toml(&text).ok());
        let (applied_config, initial_dirty) = match existing_snapshot {
            Some(snapshot) => {
                let dirty = snapshot != saved_config;
                (snapshot, dirty)
            }
            None => {
                if let Ok(snapshot_toml) = saved_config.to_toml() {
                    if let Err(e) = opnrs_core::fs::atomic_write(
                        &snapshot_path,
                        snapshot_toml.as_bytes(),
                        0o600,
                    ) {
                        tracing::warn!(
                            path = %snapshot_path.display(),
                            error = %e,
                            "could not persist initial applied configuration snapshot"
                        );
                    }
                }
                (saved_config, false)
            }
        };
        let audit = Arc::new(JsonlAuditLog::new(&paths.audit_log).map_err(|e| {
            tracing::error!(
                path = %paths.audit_log.display(),
                error = %e,
                "failed to open audit log"
            );
            e
        })?);
        let session_config = SessionConfig {
            idle_timeout_secs: config.web.session_idle_timeout_secs,
            absolute_timeout_secs: config.web.session_absolute_timeout_secs,
            max_sessions_per_user: 16,
        };
        let sessions = SessionStore::with_clock(session_config, clock.clone());
        let limiter_config = LoginLimiterConfig {
            max_attempts: config.web.login_max_attempts,
            lockout_secs: config.web.login_lockout_secs,
            ..LoginLimiterConfig::default()
        };
        let limiter = LoginLimiter::new(limiter_config, clock.clone());
        let peer_limiter = LoginLimiter::new(
            LoginLimiterConfig {
                max_attempts: 20,
                window_secs: 300,
                lockout_secs: 300,
                max_keys: 16384,
            },
            clock.clone(),
        );
        let global_limiter = LoginLimiter::new(
            LoginLimiterConfig {
                max_attempts: 200,
                window_secs: 300,
                lockout_secs: 60,
                max_keys: 8,
            },
            clock.clone(),
        );
        let dummy_hash = hasher.hash("opnrs-timing-equalization-dummy")?;
        let started_at = clock.now_unix();
        Ok(Arc::new(AppState {
            paths,
            store,
            config: RwLock::new(config),
            applied_config: RwLock::new(applied_config),
            validation: RwLock::new(validation),
            save_lock: Mutex::new(()),
            registry,
            executor,
            audit,
            sessions,
            limiter,
            login_peer_limiter: peer_limiter,
            login_global_limiter: global_limiter,
            totp_used_steps: Mutex::new(std::collections::HashMap::new()),
            hasher,
            policy: PasswordPolicy::default(),
            clock,
            dirty: AtomicBool::new(initial_dirty),
            simulated: AtomicBool::new(false),
            started_at,
            dummy_hash,
            history: Mutex::new(VecDeque::with_capacity(MAX_METRIC_SAMPLES)),
            last_status_errors: Mutex::new(Vec::new()),
            status_snapshot: RwLock::new(None),
            services_cache: Mutex::new(None),
            services_refresh_lock: Mutex::new(()),
            portal: crate::portal::PortalState::new(),
            multiwan: crate::multiwan::MultiWanState::new(),
            anchor_reload_lock: Mutex::new(()),
            alerts: crate::alert_state::AlertState::new(),
            ddns_status: Mutex::new(Vec::new()),
            ha_sync_status: Mutex::new(None),
            last_traffic: Mutex::new(std::collections::HashMap::new()),
            allow_private_http: AtomicBool::new(false),
            auth_work: Arc::new(tokio::sync::Semaphore::new(4)),
            request_log_window: Mutex::new((0, 0)),
        }))
    }

    /// Convenience constructor with production Argon2 parameters and system clock.
    pub fn bootstrap(
        config: Config,
        paths: AppPaths,
        registry: Arc<PluginRegistry>,
        executor: Arc<dyn CommandExecutor>,
    ) -> Result<Arc<Self>> {
        Self::new(
            config,
            paths,
            registry,
            executor,
            PasswordHasher::production(),
            Arc::new(SystemClock),
        )
    }

    /// Load the current configuration from `paths.config_path`.
    pub fn load(
        paths: AppPaths,
        registry: Arc<PluginRegistry>,
        executor: Arc<dyn CommandExecutor>,
        hasher: PasswordHasher,
        clock: Arc<dyn Clock>,
    ) -> Result<Arc<Self>> {
        let store = ConfigStore::new(&paths.config_path, &paths.history_dir);
        let (cfg, _recovery) = store.load_or_recover()?;
        Self::new(cfg, paths, registry, executor, hasher, clock)
    }

    pub fn config(&self) -> Config {
        self.config.read().expect("config lock").clone()
    }

    /// Configuration snapshot that is currently applied to the system.
    pub fn applied_config(&self) -> Config {
        self.applied_config
            .read()
            .expect("applied config lock")
            .clone()
    }

    pub fn applied_config_read<R>(&self, f: impl FnOnce(&Config) -> R) -> R {
        let guard = self.applied_config.read().expect("applied config lock");
        f(&guard)
    }

    pub fn config_read<R>(&self, f: impl FnOnce(&Config) -> R) -> R {
        let guard = self.config.read().expect("config lock");
        f(&guard)
    }

    /// Return the validation report for the current configuration.
    ///
    /// The report is computed once when the state is created and refreshed
    /// after each accepted mutation. Status collection and dashboard rendering
    /// read this cached report instead of re-running validation on every poll,
    /// which keeps validator warnings out of the periodic sampler.
    pub fn validation_report(&self) -> ValidationReport {
        self.validation.read().expect("validation lock").clone()
    }

    /// Mark a TOTP time step as consumed for `user_id`. Returns `false` when
    /// that step (or a later one) was already used, preventing code replay.
    pub fn consume_totp_step(&self, user_id: &Id, step: u64) -> bool {
        let mut guard = self
            .totp_used_steps
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match guard.get(user_id) {
            Some(&last) if step <= last => false,
            _ => {
                guard.insert(user_id.clone(), step);
                true
            }
        }
    }

    pub fn reset_totp_steps(&self, user_id: &Id) {
        if let Ok(mut guard) = self.totp_used_steps.lock() {
            guard.remove(user_id);
        }
    }

    /// Apply session timeout and login-limiter settings from a saved web
    /// configuration to the live in-memory stores.
    pub fn refresh_runtime_web_settings(&self, cfg: &Config) {
        self.sessions.update_config(SessionConfig {
            idle_timeout_secs: cfg.web.session_idle_timeout_secs,
            absolute_timeout_secs: cfg.web.session_absolute_timeout_secs,
            max_sessions_per_user: 16,
        });
        self.limiter
            .update_policy(cfg.web.login_max_attempts, cfg.web.login_lockout_secs);
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty.load(Ordering::SeqCst)
    }

    pub fn clear_dirty(&self) {
        self.dirty.store(false, Ordering::SeqCst);
    }

    /// Mark the configuration dirty, for example after startup recovery found
    /// files restored from an interrupted apply whose reloads could not be
    /// replayed safely.
    pub fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::SeqCst);
    }

    /// Mark whether the executor emulates OpenBSD commands (`--simulate`).
    pub fn set_simulated(&self, simulated: bool) {
        self.simulated.store(simulated, Ordering::SeqCst);
    }

    /// True when the daemon runs with the simulated command executor.
    pub fn is_simulated(&self) -> bool {
        self.simulated.load(Ordering::SeqCst)
    }

    pub fn audit_sink(&self) -> Arc<dyn AuditSink> {
        self.audit.clone()
    }

    /// Record a security-relevant audit event. Audit events go only to the
    /// audit sink; write failures are logged by the sink itself.
    pub fn audit_event(&self, actor: &str, action: &str, target: &str, outcome: AuditOutcome) {
        self.record_audit(actor, action, target, outcome, None, None);
    }

    /// Replace the applied configuration snapshot. Used by unit tests that
    /// simulate an apply completing while another task is waiting on the
    /// anchor reload lock.
    #[doc(hidden)]
    pub fn set_applied_config_for_test(&self, config: Config) {
        if let Ok(mut applied) = self.applied_config.write() {
            *applied = config;
        }
    }

    /// Update only DNS subscription sync metadata in the applied snapshot.
    /// Background feed sync records its cache/retry timestamps in the saved
    /// configuration; the applied snapshot must track those runtime fields so
    /// the next due check does not treat the subscription as never synced while
    /// still keeping unapplied edits to URLs/enabled flags out of the runtime.
    pub fn update_applied_dns_subscription_runtime(
        &self,
        id: &str,
        domains: Option<&[String]>,
        last_count: usize,
        last_synced_at: u64,
        last_status: &str,
    ) {
        if let Ok(mut applied) = self.applied_config.write() {
            if let Some(sub) = applied
                .dns
                .subscriptions
                .iter_mut()
                .find(|s| s.id.as_str() == id)
            {
                if let Some(domains) = domains {
                    sub.domains = domains.to_vec();
                }
                sub.last_synced_at = Some(last_synced_at);
                sub.last_status = Some(last_status.to_string());
                sub.last_count = last_count;
            }
        }
    }

    /// Update only web filter category source sync metadata in the applied
    /// snapshot, mirroring DNS subscription runtime updates so due checks see
    /// the cached domains and last sync timestamp without activating unapplied
    /// edits.
    pub fn update_applied_webfilter_source_runtime(
        &self,
        name: &str,
        domains: Option<&[String]>,
        last_count: u32,
        last_updated_at: u64,
        last_status: &str,
    ) {
        if let Ok(mut applied) = self.applied_config.write() {
            if let Some(source) = applied
                .webfilter
                .sources
                .iter_mut()
                .find(|s| s.name == name)
            {
                if let Some(domains) = domains {
                    source.domains = domains.to_vec();
                }
                source.last_updated_at = Some(last_updated_at);
                source.last_status = Some(last_status.to_string());
                source.last_count = last_count;
            }
        }
    }

    /// Run expensive authentication work (password hashing, external AAA) on
    /// the blocking pool, bounded by the shared auth semaphore and a timeout.
    pub async fn run_auth_task<T, F>(
        &self,
        timeout: std::time::Duration,
        work: F,
    ) -> std::result::Result<T, ApiError>
    where
        T: Send + 'static,
        F: FnOnce(opnrs_auth::PasswordHasher) -> T + Send + 'static,
    {
        let permit = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.auth_work.clone().acquire_owned(),
        )
        .await
        .map_err(|_| {
            ApiError::new(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "busy",
                "authentication work is busy; try again shortly",
            )
        })?
        .map_err(|_| ApiError::internal("authentication worker pool closed"))?;
        let hasher = self.hasher.clone();
        let task = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work(hasher)
        });
        tokio::time::timeout(timeout, task)
            .await
            .map_err(|_| {
                ApiError::new(
                    axum::http::StatusCode::GATEWAY_TIMEOUT,
                    "auth_timeout",
                    "authentication work timed out",
                )
            })?
            .map_err(|e| ApiError::internal(format!("authentication task failed: {e}")))
    }

    /// Verify a password hash off the async runtime.
    pub async fn verify_password_async(
        &self,
        password: String,
        hash: String,
    ) -> std::result::Result<bool, ApiError> {
        self.run_auth_task(std::time::Duration::from_secs(15), move |hasher| {
            hasher.verify(&password, &hash).unwrap_or(false)
        })
        .await
    }

    /// Compute an Argon2id hash off the async runtime.
    pub async fn hash_password_async(
        &self,
        password: String,
    ) -> std::result::Result<String, ApiError> {
        let result = self
            .run_auth_task(std::time::Duration::from_secs(15), move |hasher| {
                hasher.hash(&password)
            })
            .await?;
        result.map_err(|e| ApiError::bad_request(format!("cannot hash password: {e}")))
    }

    /// Whether one more unauthenticated/error request log line fits in the
    /// per-second budget. Normal authenticated request logs bypass this.
    pub(crate) fn allow_request_log(&self) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut window = self
            .request_log_window
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if window.0 != now {
            *window = (now, 0);
        }
        if window.1 >= 100 {
            return false;
        }
        window.1 += 1;
        true
    }

    /// Validate a candidate configuration through config + plugin registry.
    pub fn validate_candidate(&self, candidate: &Config) -> ValidationReport {
        self.registry.validate_config(candidate)
    }

    /// Apply a mutation to a copy of the config, validate it, persist it with a
    /// revision entry, swap it in and audit the change. The filesystem is not
    /// touched (no daemon reload) until `apply_config` is called.
    ///
    /// Every accepted or rejected mutation is logged with the actor, action,
    /// target, outcome, dirty flag and revision id on success. Validation,
    /// persistence and handler errors are logged with the failure reason and
    /// API error code. Error messages and configuration values are never
    /// included, because handler messages can echo request input.
    pub fn mutate_config<F>(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        remote: Option<&str>,
        f: F,
    ) -> std::result::Result<(Config, Revision), ApiError>
    where
        F: FnOnce(&mut Config) -> std::result::Result<(), ApiError>,
    {
        let _guard = self.save_lock.lock().map_err(|_| {
            tracing::error!(
                actor = %crate::auth::sanitize_log_field(actor),
                action,
                target = %crate::auth::sanitize_log_field(target),
                "config save lock poisoned"
            );
            ApiError::internal("lock poisoned")
        })?;
        self.mutate_config_locked(actor, action, target, remote, f)
    }

    /// Persist a configuration mutation and optionally apply it while holding
    /// the same save lock, so restore-then-apply cannot interleave with another
    /// mutation.
    pub fn mutate_config_and_apply<F>(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        remote: Option<&str>,
        f: F,
        apply: bool,
    ) -> std::result::Result<(Config, Revision, Option<ApplyReport>), ApiError>
    where
        F: FnOnce(&mut Config) -> std::result::Result<(), ApiError>,
    {
        let _guard = self.save_lock.lock().map_err(|_| {
            tracing::error!(
                actor = %crate::auth::sanitize_log_field(actor),
                action,
                target = %crate::auth::sanitize_log_field(target),
                "config save lock poisoned"
            );
            ApiError::internal("lock poisoned")
        })?;
        let (config, revision) = self.mutate_config_locked(actor, action, target, remote, f)?;
        let report = if apply {
            Some(self.apply_config_locked(actor, false, remote)?)
        } else {
            None
        };
        Ok((config, revision, report))
    }

    fn mutate_config_locked<F>(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        remote: Option<&str>,
        f: F,
    ) -> std::result::Result<(Config, Revision), ApiError>
    where
        F: FnOnce(&mut Config) -> std::result::Result<(), ApiError>,
    {
        let actor_log = crate::auth::sanitize_log_field(actor);
        let target_log = crate::auth::sanitize_log_field(target);
        let previous_aaa = self.config_read(|c| c.aaa.clone());
        let previous_plugins = self.config_read(|c| c.plugins.enabled.clone());
        let mut candidate = self.config();
        let mutation = f(&mut candidate);
        if let Err(e) = mutation {
            self.record_audit(
                actor,
                action,
                target,
                AuditOutcome::Failure,
                Some(&e.message),
                remote,
            );
            tracing::warn!(
                actor = %actor_log,
                action,
                target = %target_log,
                outcome = "failure",
                reason = "rejected",
                code = %e.code,
                dirty = self.is_dirty(),
                "config mutation failed"
            );
            return Err(e);
        }
        let report = self.registry.validate_config(&candidate);
        if !report.is_valid() {
            let err = ApiError::validation(&report);
            self.record_audit(
                actor,
                action,
                target,
                AuditOutcome::Failure,
                Some("validation failed"),
                remote,
            );
            tracing::warn!(
                actor = %actor_log,
                action,
                target = %target_log,
                outcome = "failure",
                reason = "validation",
                code = %err.code,
                errors = report.error_count(),
                warnings = report.warning_count(),
                dirty = self.is_dirty(),
                "config mutation failed"
            );
            return Err(err);
        }
        let note = format!("{action} {target} by {actor}");
        let revision = match self.store.save(&candidate, &note) {
            Ok(r) => r,
            Err(e) => {
                let err = ApiError::from(e);
                self.record_audit(
                    actor,
                    action,
                    target,
                    AuditOutcome::Failure,
                    Some(&err.message),
                    remote,
                );
                tracing::warn!(
                    actor = %actor_log,
                    action,
                    target = %target_log,
                    outcome = "failure",
                    reason = "persist",
                    code = %err.code,
                    dirty = self.is_dirty(),
                    "config mutation failed"
                );
                return Err(err);
            }
        };
        {
            let mut guard = self.config.write().map_err(|_| {
                tracing::error!(
                    actor = %actor_log,
                    action,
                    target = %target_log,
                    "config lock poisoned during mutation"
                );
                ApiError::internal("lock poisoned")
            })?;
            let mut validation_guard = self.validation.write().map_err(|_| {
                tracing::error!(
                    actor = %actor_log,
                    action,
                    target = %target_log,
                    "validation lock poisoned during mutation"
                );
                ApiError::internal("lock poisoned")
            })?;
            *guard = candidate.clone();
            *validation_guard = report;
        }
        if candidate.aaa != previous_aaa || candidate.plugins.enabled != previous_plugins {
            self.sessions.revoke_external();
        }
        self.refresh_runtime_web_settings(&candidate);
        self.dirty.store(true, Ordering::SeqCst);
        self.record_audit(actor, action, target, AuditOutcome::Success, None, remote);
        tracing::info!(
            actor = %actor_log,
            action,
            target = %target_log,
            outcome = "success",
            revision = %revision.id,
            dirty = self.is_dirty(),
            "config mutation applied"
        );
        Ok((candidate, revision))
    }

    fn record_audit(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        outcome: AuditOutcome,
        detail: Option<&str>,
        remote: Option<&str>,
    ) {
        let mut event = AuditEvent::new(actor, action, target, outcome);
        if let Some(d) = detail {
            event = event.detail(d);
        }
        // Fall back to the connection peer captured by the request logging
        // middleware so mutations, logins and logouts all record remote_addr
        // without every handler threading it manually.
        let remote = remote
            .map(str::to_string)
            .or_else(crate::auth::current_request_peer);
        if let Some(r) = remote {
            event = event.remote(r);
        }
        self.audit.record(event);
    }

    /// Validate and apply the current configuration transactionally.
    ///
    /// The request start, outcome, dry-run state, write and command counts,
    /// warning count, dirty flag, error code and rollback indicator are
    /// logged. Rollback details are logged by the apply engine. Secrets and
    /// configuration contents are never included in these events.
    pub fn apply_config(
        &self,
        actor: &str,
        dry_run: bool,
        remote: Option<&str>,
    ) -> std::result::Result<ApplyReport, ApiError> {
        let _guard = self
            .save_lock
            .lock()
            .map_err(|_| ApiError::internal("lock poisoned"))?;
        self.apply_config_locked(actor, dry_run, remote)
    }

    /// Replace the whole configuration and optionally apply it atomically with
    /// respect to other mutations, running on a blocking worker thread.
    pub async fn replace_config_and_apply(
        self: &Arc<Self>,
        actor: &str,
        action: &str,
        target: &str,
        candidate: Config,
        apply: bool,
        remote: Option<&str>,
    ) -> std::result::Result<Option<ApplyReport>, ApiError> {
        let st = self.clone();
        let actor = actor.to_string();
        let action = action.to_string();
        let target = target.to_string();
        let remote = remote.map(str::to_string);
        tokio::task::spawn_blocking(move || {
            let (_, _, report) = st.mutate_config_and_apply(
                &actor,
                &action,
                &target,
                remote.as_deref(),
                |cfg| {
                    *cfg = candidate;
                    Ok(())
                },
                apply,
            )?;
            Ok(report)
        })
        .await
        .map_err(|e| ApiError::internal(format!("config replace task failed: {e}")))?
    }

    /// Run a blocking apply on a dedicated worker thread.
    pub async fn apply_config_async(
        self: &Arc<Self>,
        actor: &str,
        dry_run: bool,
        remote: Option<&str>,
    ) -> std::result::Result<ApplyReport, ApiError> {
        let st = self.clone();
        let actor = actor.to_string();
        let remote = remote.map(str::to_string);
        tokio::task::spawn_blocking(move || st.apply_config(&actor, dry_run, remote.as_deref()))
            .await
            .map_err(|e| ApiError::internal(format!("apply task failed: {e}")))?
    }

    /// Build the live pf route-to map for a configuration, if multi-WAN is active.
    pub fn live_pf_routes(&self, cfg: &Config) -> Option<BTreeMap<String, String>> {
        cfg.plugins
            .enabled
            .iter()
            .any(|p| p == "multiwan")
            .then(|| crate::multiwan_runtime::routes_with_health(cfg, self))
    }

    /// Testing-only opt-in allowing HTTP clients to reach loopback/private
    /// mock servers. Never called by production request paths.
    #[doc(hidden)]
    pub fn allow_private_http_for_tests(&self, allow: bool) {
        self.allow_private_http.store(allow, Ordering::SeqCst);
    }

    pub fn allow_private_http(&self) -> bool {
        self.allow_private_http.load(Ordering::SeqCst)
    }

    pub(crate) fn private_http_allowed(&self) -> bool {
        self.allow_private_http.load(Ordering::SeqCst)
    }

    fn applied_snapshot_path(&self) -> PathBuf {
        self.paths.root.join("var/db/opnrs/applied.toml")
    }

    fn apply_config_locked(
        &self,
        actor: &str,
        dry_run: bool,
        remote: Option<&str>,
    ) -> std::result::Result<ApplyReport, ApiError> {
        let _anchor_guard = self
            .anchor_reload_lock
            .lock()
            .map_err(|_| ApiError::internal("lock poisoned"))?;
        let cfg = self.config();
        let actor_log = crate::auth::sanitize_log_field(actor);
        let remote_log = crate::auth::sanitize_log_field(remote.unwrap_or("-"));
        let mut opts =
            ApplyOptions::for_root(&self.paths.root).with_backup_dir(&self.paths.backup_dir);
        if let Some(routes) = self.live_pf_routes(&cfg) {
            opts = opts.with_pf_routes(routes);
        }
        if dry_run {
            opts = opts.dry_run();
        }
        tracing::info!(
            actor = %actor_log,
            dry_run,
            remote = %remote_log,
            "apply request started"
        );
        let result = apply(&self.registry, &cfg, self.executor.as_ref(), &opts);
        match result {
            Ok(report) => {
                if !dry_run {
                    if let Ok(mut applied) = self.applied_config.write() {
                        *applied = cfg.clone();
                    }
                    let snapshot_config = std::fs::read_to_string(&self.paths.config_path)
                        .ok()
                        .and_then(|text| Config::from_toml(&text).ok())
                        .unwrap_or_else(|| cfg.clone());
                    if let Ok(snapshot_toml) = snapshot_config.to_toml() {
                        if let Err(e) = opnrs_core::fs::atomic_write(
                            &self.applied_snapshot_path(),
                            snapshot_toml.as_bytes(),
                            0o600,
                        ) {
                            tracing::warn!(
                                path = %self.applied_snapshot_path().display(),
                                error = %e,
                                "could not update applied configuration snapshot"
                            );
                        }
                    }
                    self.clear_dirty();
                    self.invalidate_services_cache();
                }
                self.record_audit(
                    actor,
                    if dry_run { "apply.dry_run" } else { "apply" },
                    "system",
                    AuditOutcome::Success,
                    Some(&format!("{} artifacts", report.artifacts_written)),
                    remote,
                );
                tracing::info!(
                    actor = %actor_log,
                    dry_run,
                    outcome = "success",
                    artifacts_written = report.artifacts_written,
                    validators_run = report.validators_run,
                    reloads_run = report.reloads_run,
                    warnings = report.warnings.len(),
                    rollback_performed = report.rollback_performed,
                    dirty = self.is_dirty(),
                    "apply request finished"
                );
                Ok(report)
            }
            Err(e) => {
                let err = ApiError::from(e);
                self.record_audit(
                    actor,
                    "apply",
                    "system",
                    AuditOutcome::Failure,
                    Some(&err.message),
                    remote,
                );
                tracing::warn!(
                    actor = %actor_log,
                    dry_run,
                    outcome = "failure",
                    code = %err.code,
                    rolled_back = err.message.contains("rolled back"),
                    dirty = self.is_dirty(),
                    "apply request failed"
                );
                Err(err)
            }
        }
    }

    /// Redacted copy of the configuration safe to return from read APIs and
    /// render in the UI (no password hashes, token hashes or private keys).
    pub fn redacted_config(&self) -> Config {
        let mut cfg = self.config();
        redact_config(&mut cfg);
        cfg
    }

    /// Dummy hash used to equalize timing for unknown usernames.
    pub fn dummy_hash(&self) -> &str {
        &self.dummy_hash
    }

    /// Record a dashboard metric sample derived from collected status. Samples
    /// collected at the same clock tick replace the previous point.
    pub fn record_metrics(&self, status: &crate::status::SystemStatus) {
        let rx_bytes: u64 = status.traffic.iter().map(|t| t.in_bytes).sum();
        let tx_bytes: u64 = status.traffic.iter().map(|t| t.out_bytes).sum();
        let sample = MetricSample {
            at: self.clock.now_unix(),
            pf_entries: status.pf.current_entries,
            rx_bytes,
            tx_bytes,
            dirty: status.config_dirty,
        };
        self.push_history_sample(sample);
    }

    /// Add a metric sample directly (used by the background sampler/tests).
    pub fn push_history_sample(&self, sample: MetricSample) {
        if let Ok(mut history) = self.history.lock() {
            if let Some(last) = history.back_mut() {
                if last.at == sample.at {
                    *last = sample;
                    return;
                }
                if sample.at < last.at {
                    // Out-of-order sample: ignore to keep the chart monotonic.
                    return;
                }
            }
            history.push_back(sample);
            while history.len() > MAX_METRIC_SAMPLES {
                history.pop_front();
            }
        }
    }

    /// Chronological copy of the retained metric samples.
    pub fn history(&self) -> Vec<MetricSample> {
        self.history
            .lock()
            .map(|h| h.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Last complete status snapshot collected by the background sampler or a
    /// request fallback. Page and API handlers read this instead of re-running
    /// the status commands on every request.
    pub fn status_snapshot(&self) -> Option<crate::status::SystemStatus> {
        self.status_snapshot
            .read()
            .ok()
            .and_then(|guard| guard.clone())
    }

    /// Store a freshly collected complete status snapshot.
    pub fn store_status_snapshot(&self, status: crate::status::SystemStatus) {
        if let Ok(mut guard) = self.status_snapshot.write() {
            *guard = Some(status);
        }
    }

    /// Force the next request or sampler tick to rebuild the status snapshot.
    pub fn invalidate_status_snapshot(&self) {
        if let Ok(mut guard) = self.status_snapshot.write() {
            *guard = None;
        }
    }

    /// Cached `rcctl ls on` result, if one has been collected successfully.
    pub fn services_cache(&self) -> Option<Vec<String>> {
        self.services_cache
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|entry| entry.services.clone()))
    }

    /// Store a fresh `rcctl ls on` result.
    pub fn set_services_cache(&self, services: Vec<String>) {
        if let Ok(mut guard) = self.services_cache.lock() {
            *guard = Some(ServicesCache {
                fetched_at: self.clock.now_unix(),
                services,
            });
        }
    }

    /// True when the enabled-services cache is missing or older than `ttl_secs`.
    pub fn services_cache_stale(&self, ttl_secs: u64) -> bool {
        match self.services_cache.lock() {
            Ok(guard) => match guard.as_ref() {
                Some(entry) => self.clock.now_unix().saturating_sub(entry.fetched_at) >= ttl_secs,
                None => true,
            },
            Err(_) => true,
        }
    }

    /// Drop the cached enabled-services list after an apply or service change.
    pub fn invalidate_services_cache(&self) {
        if let Ok(mut guard) = self.services_cache.lock() {
            *guard = None;
        }
    }

    /// Replace the last observed status command error list and return true
    /// when it differs from the previous collection. The status collector uses
    /// this to warn once when command failures appear or change instead of
    /// repeating the same warning every sampler tick.
    pub(crate) fn update_status_errors(&self, errors: &[String]) -> bool {
        let mut last = match self.last_status_errors.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if *last == errors {
            false
        } else {
            *last = errors.to_vec();
            true
        }
    }
}

pub const REDACTED: &str = "[redacted]";

/// Remove secret material from a configuration copy.
pub fn redact_config(cfg: &mut Config) {
    for user in &mut cfg.users {
        if !user.password_hash.is_empty() {
            user.password_hash = REDACTED.into();
        }
        if let Some(secret) = &mut user.totp_secret {
            if !secret.is_empty() {
                *secret = REDACTED.into();
            }
        }
    }
    for token in &mut cfg.api_tokens {
        token.token_hash = REDACTED.into();
    }
    for wg in &mut cfg.wireguard.interfaces {
        if !wg.private_key.is_empty() {
            wg.private_key = REDACTED.into();
        }
        for peer in &mut wg.peers {
            if let Some(psk) = &mut peer.preshared_key {
                if !psk.is_empty() {
                    *psk = REDACTED.into();
                }
            }
        }
    }
    for neighbor in &mut cfg.bgp.neighbors {
        if let Some(pw) = &mut neighbor.password {
            if !pw.is_empty() {
                *pw = REDACTED.into();
            }
        }
    }
    crate::redaction::redact_ipsec(&mut cfg.ipsec);
    crate::redaction::redact_npppd(&mut cfg.npppd);
    crate::redaction::redact_snmpd(&mut cfg.snmpd);
    cfg.spamd.redact_secrets();
    opnrs_services::radiusd::redact_radiusd(&mut cfg.radiusd);
    opnrs_services::ldp::redact_ldp(&mut cfg.ldp);
    for pppoe in &mut cfg.network.pppoe_interfaces {
        pppoe.redact_auth_key();
    }
    for carp in &mut cfg.ha.carp {
        if let Some(pass) = &mut carp.pass {
            if !pass.is_empty() {
                *pass = REDACTED.into();
            }
        }
    }
    if let Some(token) = &mut cfg.ha.config_sync.peer_token {
        if !token.is_empty() {
            *token = REDACTED.into();
        }
    }
    opnrs_services::ddns::redact_ddns(&mut cfg.ddns);
    opnrs_services::captiveportal::redact_portal(&mut cfg.captiveportal);
    opnrs_services::openvpn::redact_openvpn(&mut cfg.openvpn);
    for radio in &mut cfg.wireless.radios {
        if radio.psk.as_deref().is_some_and(|p| !p.is_empty()) {
            radio.psk = Some(REDACTED.into());
        }
    }
    if let Some(token) = &mut cfg.monitoring.prometheus_token {
        if !token.is_empty() {
            *token = REDACTED.into();
        }
    }
    if let Some(smtp) = &mut cfg.monitoring.smtp {
        if let Some(password) = &mut smtp.password {
            if !password.is_empty() {
                *password = REDACTED.into();
            }
        }
    }
    opnrs_auth::redact_auth(&mut cfg.aaa);
    if let Some(passphrase) = &mut cfg.backup.passphrase {
        if !passphrase.is_empty() {
            *passphrase = REDACTED.into();
        }
    }
    if let Some(token) = &mut cfg.backup.remote_token {
        if !token.is_empty() {
            *token = REDACTED.into();
        }
    }
    for service in &mut cfg.ddns.services {
        if let opnrs_services::ddns::DdnsProvider::Http { update_url, .. } = &mut service.provider {
            *update_url = crate::redaction::redact_url_for_display(update_url);
        }
    }
    for webhook in &mut cfg.monitoring.webhooks {
        webhook.url = crate::redaction::redact_url_for_display(&webhook.url);
    }
    for subscription in &mut cfg.dns.subscriptions {
        subscription.url = crate::redaction::redact_url_for_display(&subscription.url);
    }
    if let Some(url) = &mut cfg.backup.remote_url {
        *url = crate::redaction::redact_url_for_display(url);
    }
    cfg.ha.config_sync.peer_url =
        crate::redaction::redact_url_for_display(&cfg.ha.config_sync.peer_url);
}

/// Build a fresh `Arc<AppState>` for tests with fast password hashing.
#[allow(dead_code)]
#[cfg(test)]
pub fn test_admin_config(hasher: &opnrs_auth::PasswordHasher) -> Config {
    let mut cfg = Config::default();
    cfg.users.push(opnrs_auth::User {
        id: opnrs_core::Id::parse("admin-id").unwrap(),
        username: "admin".into(),
        password_hash: hasher.hash("Admin-Password-2026").unwrap(),
        role: opnrs_auth::Role::Admin,
        description: String::new(),
        disabled: false,
        totp_secret: None,
        totp_enabled: false,
        permissions: Vec::new(),
    });
    cfg
}

pub fn test_state(
    root: &std::path::Path,
    config: Config,
    registry: Arc<PluginRegistry>,
    executor: Arc<dyn CommandExecutor>,
) -> Arc<AppState> {
    AppState::new(
        config,
        AppPaths::under(root),
        registry,
        executor,
        PasswordHasher::testing(),
        Arc::new(SystemClock),
    )
    .expect("test state")
}
