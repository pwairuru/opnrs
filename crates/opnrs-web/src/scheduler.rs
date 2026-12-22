//! Time-schedule enforcement for pf filter rules.
//!
//! The daemon calls [`run_schedule_tick`] periodically. When the active rule
//! set for the current local weekday/minute differs from the anchor file on
//! disk, the filter anchor is rewritten and reloaded with
//! `pfctl -a opnrs-filter -f <file>` without touching the main ruleset.

use crate::state::AppState;
use chrono::{Datelike, Local, Timelike};
use opnrs_config::Config;
use opnrs_core::exec::CommandSpec;
use opnrs_pf::{RenderContext, Weekday};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Map a chrono weekday to the pf schedule weekday (Monday = 0).
pub fn weekday_of(day: chrono::Weekday) -> Weekday {
    match day {
        chrono::Weekday::Mon => Weekday::Mon,
        chrono::Weekday::Tue => Weekday::Tue,
        chrono::Weekday::Wed => Weekday::Wed,
        chrono::Weekday::Thu => Weekday::Thu,
        chrono::Weekday::Fri => Weekday::Fri,
        chrono::Weekday::Sat => Weekday::Sat,
        chrono::Weekday::Sun => Weekday::Sun,
    }
}

/// Current local schedule coordinates.
pub fn current_schedule_time() -> (Weekday, u32) {
    let now = Local::now();
    let day = weekday_of(now.weekday());
    let minute = now.hour() * 60 + now.minute();
    (day, minute)
}

fn routes_for(config: &Config) -> BTreeMap<String, String> {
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

/// Render the filter anchor that should be active at `(day, minute)` with
/// static multi-WAN route resolution applied.
pub fn render_expected_anchor(config: &Config, day: Weekday, minute_of_day: u32) -> String {
    let routes = if config.plugins.enabled.iter().any(|p| p == "multiwan") {
        routes_for(config)
    } else {
        BTreeMap::new()
    };
    let ctx = RenderContext {
        routes: &routes,
        auto_outbound: &[],
        extra_tables: &[],
    };
    let mut firewall = config.firewall.clone();
    if !config.plugins.enabled.iter().any(|p| p == "shaper") {
        firewall.traffic_shaping.enabled = false;
    }
    opnrs_pf::render_filter_anchor_at_with_context(&firewall, &ctx, day, minute_of_day)
}

/// Render the anchor for an applied configuration using live gateway health.
pub fn render_expected_anchor_for_state(
    state: &AppState,
    config: &Config,
    day: Weekday,
    minute: u32,
) -> String {
    let routes = if config.plugins.enabled.iter().any(|p| p == "multiwan") {
        crate::multiwan_runtime::routes_with_health(config, state)
    } else {
        BTreeMap::new()
    };
    let ctx = RenderContext {
        routes: &routes,
        auto_outbound: &[],
        extra_tables: &[],
    };
    let mut firewall = config.firewall.clone();
    if !config.plugins.enabled.iter().any(|p| p == "shaper") {
        firewall.traffic_shaping.enabled = false;
    }
    opnrs_pf::render_filter_anchor_at_with_context(&firewall, &ctx, day, minute)
}

fn firewall_runtime_active(config: &Config) -> bool {
    config.plugins.enabled.iter().any(|p| p == "firewall") && config.firewall.settings.enabled
}

/// Synchronous serialized filter-anchor rewrite and reload. The caller must
/// run this on a blocking worker when invoked from async code. On a failed
/// `pfctl` reload the previous anchor file is restored so the next tick retries.
pub fn reload_filter_anchor_sync(
    state: &AppState,
    day: Weekday,
    minute: u32,
) -> Result<bool, String> {
    let _guard = state
        .anchor_reload_lock
        .lock()
        .map_err(|_| "filter anchor lock poisoned".to_string())?;
    // Read the applied snapshot only after taking the anchor lock. Apply holds
    // the same lock while writing the new anchor and updating applied_config;
    // snapshotting before the lock could let a stale tick overwrite the newly
    // applied ruleset after apply releases it.
    let config = state.applied_config();
    if !firewall_runtime_active(&config) {
        return Ok(false);
    }
    let expected = render_expected_anchor_for_state(state, &config, day, minute);
    let path = state.paths.root.join("etc/opnrs/pf/opnrs-filter.anchor");
    let existing = match std::fs::read_to_string(&path) {
        Ok(content) => Some(content),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("cannot read filter anchor: {e}")),
    };
    if existing.as_deref() == Some(expected.as_str()) {
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create anchor directory: {e}"))?;
    }
    opnrs_core::fs::atomic_write(&path, expected.as_bytes(), 0o644)
        .map_err(|e| format!("cannot write filter anchor: {e}"))?;
    let spec =
        CommandSpec::new("pfctl").args(["-a", "opnrs-filter", "-f", &path.to_string_lossy()]);
    let failure = match state.executor.execute(&spec) {
        Ok(out) if out.success() => None,
        Ok(out) => Some(format!("pfctl anchor reload failed: {}", out.stderr.trim())),
        Err(e) => Some(format!("pfctl failed: {e}")),
    };
    if let Some(error) = failure {
        let restore = match &existing {
            Some(content) => opnrs_core::fs::atomic_write(&path, content.as_bytes(), 0o644)
                .map_err(|e| e.to_string()),
            None => match std::fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e.to_string()),
            },
        };
        if let Err(e) = restore {
            return Err(format!(
                "{error}; additionally failed to restore previous filter anchor: {e}"
            ));
        }
        return Err(error);
    }
    Ok(true)
}

/// Single serialized owner for rewriting and reloading the filter anchor.
/// Both the schedule tick, multi-WAN health runtime and apply call this with
/// the applied configuration snapshot so saved edits cannot go live and
/// concurrent actor reloads cannot clobber each other's schedule/route decisions.
pub async fn reload_filter_anchor(
    state: &Arc<AppState>,
    day: Weekday,
    minute: u32,
) -> Result<bool, String> {
    let state = state.clone();
    tokio::task::spawn_blocking(move || reload_filter_anchor_sync(&state, day, minute))
        .await
        .map_err(|e| format!("filter anchor task failed: {e}"))?
}

/// Names of enabled schedules active at the given time.
pub fn active_schedule_names(config: &Config, day: Weekday, minute: u32) -> Vec<String> {
    config
        .firewall
        .schedules
        .iter()
        .filter(|s| s.is_active(day, minute))
        .map(|s| s.name.clone())
        .collect()
}

/// Compare the expected anchor with the file on disk and reload if needed.
/// Returns `Ok(true)` when a reload was performed.
pub async fn run_schedule_tick(
    state: &Arc<AppState>,
    day: Weekday,
    minute: u32,
) -> Result<bool, String> {
    let reloaded = reload_filter_anchor(state, day, minute).await?;
    if reloaded {
        state.audit_event(
            "system",
            "firewall.schedule.reload",
            "opnrs-filter",
            opnrs_core::AuditOutcome::Success,
        );
        tracing::info!(day = ?day, minute, "reloaded filter anchor for active schedule");
    }
    Ok(reloaded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn config_with_schedule() -> Config {
        let mut cfg = Config::default();
        cfg.network.interfaces.push(opnrs_net::Interface {
            name: "em0".into(),
            description: String::new(),
            enabled: true,
            ipv4: opnrs_net::Ipv4Config::none(),
            ipv6: opnrs_net::Ipv6Config::none(),
            mtu: None,
            rdomain: None,
            mpls: false,
        });
        cfg.firewall.schedules.push(opnrs_pf::Schedule {
            id: opnrs_core::Id::parse("work").unwrap(),
            name: "work".into(),
            days: vec![
                Weekday::Mon,
                Weekday::Tue,
                Weekday::Wed,
                Weekday::Thu,
                Weekday::Fri,
            ],
            start_time: "08:00".into(),
            end_time: "17:00".into(),
            description: "work hours".into(),
        });
        cfg.firewall.rules.push(opnrs_pf::FilterRule {
            id: opnrs_core::Id::parse("rule-open").unwrap(),
            action: opnrs_pf::Action::Pass,
            interface: "em0".into(),
            schedule: Some("work".into()),
            label: "open".into(),
            ..Default::default()
        });
        cfg
    }

    #[test]
    fn maps_chrono_weekdays_and_times() {
        assert_eq!(weekday_of(chrono::Weekday::Mon), Weekday::Mon);
        assert_eq!(weekday_of(chrono::Weekday::Sun), Weekday::Sun);
        let dt = Local.with_ymd_and_hms(2026, 12, 17, 9, 30, 0).unwrap();
        assert_eq!(weekday_of(dt.weekday()), Weekday::Thu);
        assert_eq!(dt.hour() * 60 + dt.minute(), 570);
    }

    #[test]
    fn renders_only_active_scheduled_rules_with_default_deny() {
        let cfg = config_with_schedule();
        let active = render_expected_anchor(&cfg, Weekday::Thu, 9 * 60);
        assert!(active.contains("label \"open\""), "{active}");
        assert!(active.contains("opnrs-default-deny"));
        let inactive = render_expected_anchor(&cfg, Weekday::Thu, 18 * 60);
        assert!(!inactive.contains("label \"open\""), "{inactive}");
        assert!(inactive.contains("opnrs-default-deny"));
        let weekend = render_expected_anchor(&cfg, Weekday::Sat, 9 * 60);
        assert!(!weekend.contains("label \"open\""));
        assert_eq!(
            active_schedule_names(&cfg, Weekday::Thu, 9 * 60),
            vec!["work"]
        );
        assert!(active_schedule_names(&cfg, Weekday::Thu, 18 * 60).is_empty());
    }

    #[tokio::test]
    async fn tick_skips_when_anchor_file_matches_and_writes_when_changed() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config_with_schedule();
        let root = dir.path().to_path_buf();
        let paths = crate::AppPaths::under(&root);
        // Minimal mock executor that succeeds.
        let executor = Arc::new(opnrs_core::testing::MockExecutor::new());
        executor.push_stdout("");
        let registry = Arc::new(opnrs_plugins::PluginRegistry::with_builtins());
        let hasher = opnrs_auth::PasswordHasher::testing();
        let state = AppState::new(
            cfg,
            paths,
            registry,
            executor.clone(),
            hasher,
            Arc::new(opnrs_auth::ManualClock::new(1_700_000_000)),
        )
        .unwrap();
        assert!(run_schedule_tick(&state, Weekday::Thu, 9 * 60)
            .await
            .unwrap());
        let due = state.clone();
        assert!(!run_schedule_tick(&due, Weekday::Thu, 9 * 60).await.unwrap());
        assert!(run_schedule_tick(&state, Weekday::Thu, 18 * 60)
            .await
            .unwrap());
        let calls = executor.calls();
        let pf_calls: Vec<_> = calls.iter().filter(|c| c.program == "pfctl").collect();
        assert_eq!(pf_calls.len(), 2);
        assert_eq!(pf_calls[0].args[0], "-a");
        assert_eq!(pf_calls[0].args[1], "opnrs-filter");
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn stale_tick_cannot_overwrite_anchor_after_apply_finishes() {
        let dir = tempfile::tempdir().unwrap();
        let config_a = config_with_schedule();
        let mut config_b = config_a.clone();
        config_b.firewall.rules[0].label = "newer".into();
        let paths = crate::AppPaths::under(dir.path());
        let executor = Arc::new(opnrs_core::testing::MockExecutor::new());
        let registry = Arc::new(opnrs_plugins::PluginRegistry::with_builtins());
        let state = AppState::new(
            config_a.clone(),
            paths,
            registry,
            executor.clone(),
            opnrs_auth::PasswordHasher::testing(),
            Arc::new(opnrs_auth::ManualClock::new(1_700_000_000)),
        )
        .unwrap();
        let anchor_path = dir.path().join("etc/opnrs/pf/opnrs-filter.anchor");
        if let Some(parent) = anchor_path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(
            &anchor_path,
            render_expected_anchor(&config_a, Weekday::Thu, 540),
        )
        .unwrap();

        // Hold the anchor lock as if apply were in progress. The tick blocks
        // on the lock; before releasing it, simulate apply completing with a
        // newer applied snapshot and anchor.
        let guard = state.anchor_reload_lock.lock().unwrap();
        let tick_state = state.clone();
        let handle =
            tokio::spawn(async move { run_schedule_tick(&tick_state, Weekday::Thu, 9 * 60).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        state.set_applied_config_for_test(config_b.clone());
        std::fs::write(
            &anchor_path,
            render_expected_anchor(&config_b, Weekday::Thu, 540),
        )
        .unwrap();
        drop(guard);
        let reloaded = handle.await.unwrap().unwrap();
        assert!(!reloaded, "tick must observe the newer applied snapshot");
        let anchor = std::fs::read_to_string(&anchor_path).unwrap();
        assert!(
            anchor.contains("label \"newer\""),
            "anchor overwritten by stale tick: {anchor}"
        );
        assert!(
            !anchor.contains("label \"open\""),
            "anchor reverted to stale rules: {anchor}"
        );
    }

    #[tokio::test]
    async fn failed_anchor_reload_is_retried_on_next_tick() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config_with_schedule();
        let paths = crate::AppPaths::under(dir.path());
        let executor = Arc::new(opnrs_core::testing::MockExecutor::new());
        executor.push_output(1, "", "pfctl: syntax error");
        executor.push_stdout("");
        let registry = Arc::new(opnrs_plugins::PluginRegistry::with_builtins());
        let state = AppState::new(
            cfg,
            paths,
            registry,
            executor.clone(),
            opnrs_auth::PasswordHasher::testing(),
            Arc::new(opnrs_auth::ManualClock::new(1_700_000_000)),
        )
        .unwrap();
        assert!(run_schedule_tick(&state, Weekday::Thu, 9 * 60)
            .await
            .is_err());
        let anchor = dir.path().join("etc/opnrs/pf/opnrs-filter.anchor");
        assert!(!anchor.exists(), "failed reload must restore prior absence");
        assert!(run_schedule_tick(&state, Weekday::Thu, 9 * 60)
            .await
            .unwrap());
        assert!(anchor.exists());
        let pf_calls = executor
            .calls()
            .into_iter()
            .filter(|c| c.program == "pfctl")
            .count();
        assert_eq!(pf_calls, 2);
    }
}
