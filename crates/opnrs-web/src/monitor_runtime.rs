//! Persistent metrics sampling, Prometheus export and alert evaluation.

use crate::alert_state::{condition_true, AlertTransition};
use crate::metrics_parse::{names, parse_df_usage, parse_load1, parse_vmstat_memory_mb};
use crate::state::AppState;
use crate::status::SystemStatus;
use opnrs_core::exec::CommandSpec;
use opnrs_runtime::{MetricPoint, MetricsStore};
use opnrs_services::monitor::{AlertMetric, AlertRule};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Metrics store below the deployment root.
pub fn store(state: &AppState) -> MetricsStore {
    MetricsStore::new(state.paths.root.join("var/db/opnrs/metrics"))
}

/// Map an alert metric to its stored metric name and direction.
pub fn metric_for(metric: AlertMetric) -> (&'static str, bool) {
    match metric {
        AlertMetric::PfStatesHigh => (names::PF_STATES, true),
        AlertMetric::Load1High => (names::LOAD1, true),
        AlertMetric::DiskUsagePercentHigh => (names::DISK_USED_PERCENT, true),
        AlertMetric::InterfaceDown => (names::IFACE_UP, false),
        AlertMetric::ServiceDown => (names::SERVICE_UP, false),
        AlertMetric::ConfigDirty => (names::CONFIG_DIRTY, true),
    }
}

fn point(ts: u64, name: &str, labels: &[(&str, &str)], value: f64) -> MetricPoint {
    let mut map = BTreeMap::new();
    for (k, v) in labels {
        map.insert((*k).to_string(), (*v).to_string());
    }
    MetricPoint {
        timestamp: ts,
        name: name.to_string(),
        labels: map,
        value,
    }
}

/// Append status-derived metrics (pf states, interface up/down, traffic rates,
/// config dirty flag). Returns the number of points appended.
pub fn record_status_metrics(state: &AppState, status: &SystemStatus, now: u64) -> usize {
    let store = store(state);
    let mut points = Vec::new();
    if let Some(entries) = status.pf.current_entries {
        points.push(point(now, names::PF_STATES, &[], entries as f64));
    }
    points.push(point(
        now,
        names::CONFIG_DIRTY,
        &[],
        if status.config_dirty { 1.0 } else { 0.0 },
    ));
    for iface in &status.interfaces {
        let up = matches!(iface.status.as_deref(), Some("active") | Some("up"));
        points.push(point(
            now,
            names::IFACE_UP,
            &[("interface", &iface.name)],
            if up { 1.0 } else { 0.0 },
        ));
    }
    let mut last = state
        .last_traffic
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for t in &status.traffic {
        if let Some((prev_ts, prev_in, prev_out)) = last.get(&t.name).copied() {
            if now > prev_ts {
                let dt = (now - prev_ts) as f64;
                let rx = (t.in_bytes.saturating_sub(prev_in)) as f64 / dt;
                let tx = (t.out_bytes.saturating_sub(prev_out)) as f64 / dt;
                points.push(point(
                    now,
                    names::IFACE_RX_BPS,
                    &[("interface", &t.name)],
                    rx,
                ));
                points.push(point(
                    now,
                    names::IFACE_TX_BPS,
                    &[("interface", &t.name)],
                    tx,
                ));
            }
        }
        last.insert(t.name.clone(), (now, t.in_bytes, t.out_bytes));
    }
    drop(last);
    let mut count = 0;
    for p in &points {
        if store.append(p).is_ok() {
            count += 1;
        }
    }
    count
}

async fn exec_stdout(state: &Arc<AppState>, spec: CommandSpec) -> Option<String> {
    let st = state.clone();
    let out = tokio::task::spawn_blocking(move || st.executor.execute(&spec))
        .await
        .ok()?
        .ok()?;
    if out.success() {
        Some(out.stdout)
    } else {
        None
    }
}

/// Collect load average, memory and disk usage from native commands and append
/// them to the persistent store. Returns number of appended points.
pub async fn record_system_metrics(state: &Arc<AppState>, now: u64) -> usize {
    let store = store(state);
    let mut count = 0usize;
    if let Some(uptime) = exec_stdout(state, CommandSpec::new("uptime")).await {
        if let Some(load1) = parse_load1(&uptime) {
            if store.append(&point(now, names::LOAD1, &[], load1)).is_ok() {
                count += 1;
            }
        }
    }
    if let Some(vmstat) = exec_stdout(state, CommandSpec::new("vmstat")).await {
        if let Some((_avm, free)) = parse_vmstat_memory_mb(&vmstat) {
            if store
                .append(&point(now, names::MEM_AVAILABLE_MB, &[], free))
                .is_ok()
            {
                count += 1;
            }
        }
    }
    if let Some(df) = exec_stdout(state, CommandSpec::new("df").args(["-h"])).await {
        for (mount, pct) in parse_df_usage(&df) {
            if store
                .append(&point(
                    now,
                    names::DISK_USED_PERCENT,
                    &[("mount", &mount)],
                    pct,
                ))
                .is_ok()
            {
                count += 1;
            }
        }
    }
    count
}

/// Check enabled services with `rcctl check` when any rule monitors service
/// availability.
pub async fn record_service_metrics(state: &Arc<AppState>, now: u64) -> usize {
    let cfg = state.applied_config();
    let needs = cfg.monitoring.enabled
        && cfg.plugins.enabled.iter().any(|p| p == "monitoring")
        && cfg
            .monitoring
            .alert_rules
            .iter()
            .any(|r| r.enabled && r.metric == AlertMetric::ServiceDown);
    if !needs {
        return 0;
    }
    let services: Vec<String> = state.services_cache().unwrap_or_else(|| {
        // Fall back to services managed by active plugins when the cache is empty.
        state
            .registry
            .enabled_services(&cfg)
            .map(|list| list.into_iter().map(|s| s.name).collect())
            .unwrap_or_default()
    });
    let store = store(state);
    let mut count = 0;
    for svc in services.into_iter().filter(|s| {
        s.chars().next().is_some_and(|c| c.is_ascii_lowercase())
            && s.len() <= 32
            && s.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    }) {
        let spec = CommandSpec::new("rcctl").args(["check", &svc]);
        let up = exec_stdout(state, spec).await.is_some();
        if store
            .append(&point(
                now,
                names::SERVICE_UP,
                &[("service", &svc)],
                if up { 1.0 } else { 0.0 },
            ))
            .is_ok()
        {
            count += 1;
        }
    }
    count
}

fn ensure_alert_dir(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "alert directory is not a real directory",
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                ensure_alert_dir(parent)?;
            }
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            let meta = std::fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "alert directory is not a real directory",
                ));
            }
            // Tighten only components created by this call.
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Create the alert directory and its missing parents with private modes.
/// Existing ancestors are validated but never chmod'd, so an existing
/// `/var/db` or deployment root keeps its own permissions.
fn prepare_alert_dir(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    ensure_alert_dir(path)?;
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "alert directory is not a real directory",
        ));
    }
    if meta.permissions().mode() & 0o777 != 0o700 {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Persist alert events to `/var/db/opnrs/alerts.jsonl` (mode 0600).
pub async fn persist_alert_event(state: &AppState, event: &crate::alert_state::AlertEvent) {
    let dir = state.paths.root.join("var/db/opnrs");
    let event = event.clone();
    let _ = tokio::task::spawn_blocking(move || {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if prepare_alert_dir(&dir).is_err() {
            return;
        }
        let path = dir.join("alerts.jsonl");
        let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&path)
        else {
            return;
        };
        let Ok(meta) = file.metadata() else {
            return;
        };
        if !meta.file_type().is_file() {
            return;
        }
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        if let Ok(mut line) = serde_json::to_vec(&event) {
            line.push(b'\n');
            let _ = file.write_all(&line);
        }
    })
    .await;
}

async fn notify_transition(
    state: &Arc<AppState>,
    rule: &AlertRule,
    event: &crate::alert_state::AlertEvent,
) {
    let cfg = state.applied_config();
    let payload = serde_json::json!({
        "event": "alert",
        "id": event.id,
        "rule_id": event.rule_id,
        "rule": event.rule_name,
        "metric": event.metric,
        "target": event.target,
        "value": event.value,
        "threshold": event.threshold,
        "severity": event.severity,
        "started_at": event.started_at,
        "resolved_at": event.resolved_at,
        "message": event.message,
        "hostname": cfg.system.hostname,
    });
    let urls: Vec<String> = rule
        .webhooks
        .iter()
        .filter_map(|id| {
            cfg.monitoring
                .webhooks
                .iter()
                .find(|w| w.enabled && &w.id.to_string() == id || w.enabled && &w.name == id)
                .map(|w| w.url.clone())
        })
        .collect();
    for url in urls {
        let payload = payload.clone();
        let res =
            tokio::task::spawn_blocking(move || opnrs_runtime::send_webhook(&url, &payload, 10))
                .await;
        match res {
            Ok(Ok(resp)) if (200..300).contains(&resp.status) => {
                tracing::info!(rule = %event.rule_id, status = resp.status, "alert webhook delivered");
            }
            Ok(Ok(resp)) => {
                tracing::warn!(rule = %event.rule_id, status = resp.status, "alert webhook returned error status")
            }
            _ => tracing::warn!(rule = %event.rule_id, "alert webhook delivery failed"),
        }
    }
    if !rule.emails.is_empty() {
        if let Some(smtp) = &cfg.monitoring.smtp {
            let smtp_cfg = opnrs_runtime::SmtpConfig {
                host: smtp.host.clone(),
                port: smtp.port,
                username: smtp.username.clone(),
                password: smtp.password.clone(),
                from: smtp.from.clone(),
                to: rule.emails.clone(),
            };
            let subject = format!("[OPNrs {}] {}", event.severity, event.rule_name);
            let body = format!(
                "{}\n\nHost: {}\nMetric: {}\nTarget: {}\nValue: {}\nThreshold: {}",
                event.message,
                cfg.system.hostname,
                event.metric,
                event.target,
                event.value,
                event.threshold
            );
            let res = tokio::task::spawn_blocking(move || {
                opnrs_runtime::send_email(&smtp_cfg, &subject, &body, 10)
            })
            .await;
            if !matches!(res, Ok(Ok(()))) {
                tracing::warn!(rule = %event.rule_id, "alert email delivery failed");
            }
        }
    }
}

/// Evaluate all enabled alert rules against latest metric values. Returns
/// number of transitions fired or resolved.
pub async fn evaluate_alerts(state: &Arc<AppState>, now: u64) -> usize {
    let cfg = state.applied_config();
    if !cfg.monitoring.enabled || !cfg.plugins.enabled.iter().any(|p| p == "monitoring") {
        return 0;
    }
    let store = store(state);
    let active_ids: Vec<String> = cfg
        .monitoring
        .alert_rules
        .iter()
        .filter(|r| r.enabled)
        .map(|r| r.id.to_string())
        .collect();
    state.alerts.retain_rules(&active_ids);
    let window_start = now.saturating_sub(600);
    let mut transitions = 0usize;
    for rule in cfg.monitoring.alert_rules.iter().filter(|r| r.enabled) {
        let (metric, high_is_bad) = metric_for(rule.metric);
        let Ok(points) = store.query(metric, window_start, now + 5, None, 500) else {
            continue;
        };
        // Group the latest timestamp per target label.
        let mut latest: BTreeMap<String, MetricPoint> = BTreeMap::new();
        for p in points {
            let target = if p.name == names::DISK_USED_PERCENT {
                p.labels.get("mount").cloned().unwrap_or_default()
            } else {
                p.labels
                    .get("interface")
                    .or_else(|| p.labels.get("service"))
                    .cloned()
                    .unwrap_or_default()
            };
            match latest.get(&target) {
                Some(prev) if prev.timestamp > p.timestamp => {}
                _ => {
                    latest.insert(target, p);
                }
            }
        }
        for (target, p) in latest {
            let cond = condition_true(high_is_bad, p.value, rule.threshold);
            let event = state.alerts.evaluate(
                rule.id.as_str(),
                &rule.name,
                metric,
                &target,
                p.value,
                rule.threshold,
                &format!("{:?}", rule.severity).to_lowercase(),
                cond,
                rule.duration_secs as u64,
                now,
                format!(
                    "{}: {} {} threshold {}",
                    rule.name, metric, p.value, rule.threshold
                ),
            );
            match event {
                AlertTransition::Fired(ev) => {
                    transitions += 1;
                    persist_alert_event(state, &ev).await;
                    state.audit_event(
                        "system",
                        "alert.fired",
                        &rule.name,
                        opnrs_core::AuditOutcome::Success,
                    );
                    tracing::warn!(
                        rule = %rule.name,
                        metric = %metric,
                        target = %target,
                        value = p.value,
                        threshold = rule.threshold,
                        "alert fired"
                    );
                    notify_transition(state, rule, &ev).await;
                }
                AlertTransition::Resolved(ev) => {
                    transitions += 1;
                    persist_alert_event(state, &ev).await;
                    state.audit_event(
                        "system",
                        "alert.resolved",
                        &rule.name,
                        opnrs_core::AuditOutcome::Success,
                    );
                    tracing::info!(rule = %rule.name, "alert resolved");
                }
                AlertTransition::None => {}
            }
        }
    }
    transitions
}

/// Run one monitoring sample cycle (status metrics are recorded by the status
/// sampler; this adds system/service metrics, purges old days and evaluates
/// alerts). Called periodically by `opnrsd`.
pub async fn monitoring_tick(state: &Arc<AppState>, now: u64) -> usize {
    let cfg = state.applied_config();
    if !cfg.monitoring.enabled || !cfg.plugins.enabled.iter().any(|p| p == "monitoring") {
        return 0;
    }
    let store = store(state);
    let cutoff = now.saturating_sub(cfg.monitoring.retention_days as u64 * 86_400);
    let _ = store.purge_before(cutoff);
    let mut count = record_system_metrics(state, now).await;
    count += record_service_metrics(state, now).await;
    let transitions = evaluate_alerts(state, now).await;
    count + transitions
}

/// Query a metric series for the UI/API.
pub fn query_series(
    state: &AppState,
    name: &str,
    from: u64,
    to: u64,
    max_points: usize,
    label_filter: Option<&BTreeMap<String, String>>,
) -> Result<Vec<MetricPoint>, String> {
    store(state)
        .query(name, from, to, label_filter, max_points.clamp(1, 5000))
        .map_err(|e| e.to_string())
}

/// Prometheus exposition text for the recent window.
pub fn prometheus_text(state: &AppState, now: u64) -> Result<String, String> {
    store(state)
        .render_prometheus(now.saturating_sub(300), now.saturating_add(5))
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics_parse::names;

    #[test]
    fn metric_mapping_is_stable() {
        assert_eq!(metric_for(AlertMetric::PfStatesHigh).0, names::PF_STATES);
        assert!(!metric_for(AlertMetric::InterfaceDown).1);
        assert!(metric_for(AlertMetric::Load1High).1);
        assert_eq!(metric_for(AlertMetric::ServiceDown).0, names::SERVICE_UP);
        assert_eq!(metric_for(AlertMetric::ConfigDirty).0, names::CONFIG_DIRTY);
    }

    #[tokio::test]
    async fn persist_alert_event_rejects_symlinked_directory() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("var/db")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("var/db/opnrs")).unwrap();
        let state = crate::state::test_state(
            root.path(),
            opnrs_config::Config::default(),
            Arc::new(opnrs_plugins::PluginRegistry::with_builtins()),
            Arc::new(opnrs_core::testing::MockExecutor::new()),
        );
        let event = crate::alert_state::AlertEvent {
            id: 1,
            rule_id: "r1".into(),
            rule_name: "test".into(),
            metric: "load1".into(),
            target: "".into(),
            value: 2.0,
            threshold: 1.0,
            severity: "warning".into(),
            started_at: 1,
            resolved_at: None,
            message: "test".into(),
        };
        persist_alert_event(&state, &event).await;
        assert!(!outside.path().join("alerts.jsonl").exists());
    }
    #[tokio::test]
    async fn persist_alert_event_does_not_chmod_existing_ancestor_directories() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let var_db = root.path().join("var/db");
        std::fs::create_dir_all(&var_db).unwrap();
        std::fs::set_permissions(
            root.path().join("var"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::set_permissions(&var_db, std::fs::Permissions::from_mode(0o755)).unwrap();
        let state = crate::state::test_state(
            root.path(),
            opnrs_config::Config::default(),
            Arc::new(opnrs_plugins::PluginRegistry::with_builtins()),
            Arc::new(opnrs_core::testing::MockExecutor::new()),
        );
        let event = crate::alert_state::AlertEvent {
            id: 1,
            rule_id: "r1".into(),
            rule_name: "test".into(),
            metric: "load1".into(),
            target: "".into(),
            value: 2.0,
            threshold: 1.0,
            severity: "warning".into(),
            started_at: 1,
            resolved_at: None,
            message: "test".into(),
        };
        persist_alert_event(&state, &event).await;
        assert_eq!(
            std::fs::metadata(&var_db).unwrap().permissions().mode() & 0o777,
            0o755,
            "existing /var/db must keep its mode"
        );
        assert_eq!(
            std::fs::metadata(root.path().join("var/db/opnrs"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(root.path().join("var/db/opnrs/alerts.jsonl"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}
