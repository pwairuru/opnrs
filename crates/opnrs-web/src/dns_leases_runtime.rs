//! Regenerate Unbound local-data from OpenBSD `dhcpd.leases` and reload.

use crate::state::AppState;
use opnrs_core::exec::CommandSpec;
use opnrs_core::AuditOutcome;
use std::path::PathBuf;
use std::sync::Arc;

async fn restore_previous_leases(target: PathBuf, previous: Option<String>) {
    let result = tokio::task::spawn_blocking(move || match previous {
        Some(content) => opnrs_core::fs::atomic_write(&target, content.as_bytes(), 0o644),
        None => match std::fs::remove_file(&target) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        },
    })
    .await;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "failed to restore previous unbound lease include")
        }
        Err(e) => tracing::warn!(error = %e, "restore lease task failed"),
    }
}

/// Read `<root>/var/db/dhcpd.leases`, render Unbound records and reload
/// Unbound when the generated include changed. Returns true when reloaded.
pub async fn run_lease_dns_tick(state: &Arc<AppState>) -> Result<bool, String> {
    let cfg = state.applied_config();
    if !cfg.plugins.enabled.iter().any(|p| p == "dns")
        || !cfg.dns.enabled
        || !cfg.dns.register_dhcp_leases
    {
        return Ok(false);
    }
    let leases_path = state.paths.root.join("var/db/dhcpd.leases");
    let text = tokio::fs::read_to_string(&leases_path)
        .await
        .unwrap_or_default();
    let leases = opnrs_services::parse_dhcpd_leases(&text);
    let rendered = cfg.dns.render_unbound_leases(&leases);
    let target = state.paths.root.join("etc/opnrs/unbound-leases.conf");
    let previous = match std::fs::read_to_string(&target) {
        Ok(existing) => Some(existing),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("cannot read unbound lease include: {e}")),
    };
    if previous.as_deref() == Some(rendered.as_str()) {
        return Ok(false);
    }
    if let Some(parent) = target.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| format!("cannot create directory: {e}"))?;
    }
    let p = target.clone();
    let content = rendered;
    tokio::task::spawn_blocking(move || {
        opnrs_core::fs::atomic_write(&p, content.as_bytes(), 0o644)
    })
    .await
    .map_err(|e| format!("lease file task failed: {e}"))?
    .map_err(|e| format!("cannot write unbound leases: {e}"))?;
    let config_path = state.paths.root.join("etc/opnrs/unbound.conf");
    let check_spec = CommandSpec::new("unbound-checkconf").arg(config_path.to_string_lossy());
    let st = state.clone();
    let check_result = tokio::task::spawn_blocking(move || st.executor.execute(&check_spec)).await;
    let check_error = match check_result {
        Ok(Ok(out)) if out.success() => None,
        Ok(Ok(out)) => Some(format!(
            "unbound-checkconf rejected generated configuration: {}",
            out.stderr.trim()
        )),
        Ok(Err(e)) => Some(format!("unbound-checkconf failed: {e}")),
        Err(e) => Some(format!("unbound-checkconf task failed: {e}")),
    };
    if let Some(error) = check_error {
        restore_previous_leases(target, previous).await;
        return Err(error);
    }
    let spec = CommandSpec::new("rcctl").args(["restart", "unbound"]);
    let st = state.clone();
    let reload_result = tokio::task::spawn_blocking(move || st.executor.execute(&spec)).await;
    let reload_error = match reload_result {
        Ok(Ok(out)) if out.success() => None,
        Ok(Ok(out)) => Some(format!("unbound reload failed: {}", out.stderr.trim())),
        Ok(Err(e)) => Some(format!("unbound reload failed: {e}")),
        Err(e) => Some(format!("reload task failed: {e}")),
    };
    if let Some(error) = reload_error {
        restore_previous_leases(target, previous).await;
        return Err(error);
    }
    state.audit_event(
        "system",
        "dns.lease_sync",
        "unbound-leases.conf",
        AuditOutcome::Success,
    );
    tracing::info!(
        leases = leases.len(),
        "updated unbound DHCP lease records and reloaded unbound"
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use opnrs_auth::{ManualClock, PasswordHasher};
    use opnrs_config::Config;
    use opnrs_core::testing::MockExecutor;
    use opnrs_plugins::PluginRegistry;

    #[tokio::test]
    async fn lease_sync_uses_local_domain_and_retries_after_failure() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.dns.enabled = true;
        cfg.dns.register_dhcp_leases = true;
        cfg.dns.local_domain = Some("home.arpa".into());
        let leases = dir.path().join("var/db/dhcpd.leases");
        std::fs::create_dir_all(leases.parent().unwrap()).unwrap();
        std::fs::write(
            &leases,
            "lease 192.168.1.50 {\n  starts 0 2026/01/01 00:00:00;\n  ends 0 2026/01/01 01:00:00;\n  binding state active;\n  client-hostname \"laptop\";\n}\n",
        )
        .unwrap();
        let exec = Arc::new(MockExecutor::new());
        exec.push_output(1, "", "unbound-checkconf: bad include");
        exec.push_stdout("");
        exec.push_stdout("");
        let state = crate::state::AppState::new(
            cfg,
            crate::state::AppPaths::under(dir.path()),
            Arc::new(PluginRegistry::with_builtins()),
            exec.clone(),
            PasswordHasher::testing(),
            Arc::new(ManualClock::new(1_700_000_000)),
        )
        .unwrap();
        assert!(run_lease_dns_tick(&state).await.is_err());
        let target = dir.path().join("etc/opnrs/unbound-leases.conf");
        assert!(!target.exists(), "failed check must restore prior absence");
        assert!(run_lease_dns_tick(&state).await.unwrap());
        let rendered = std::fs::read_to_string(&target).unwrap();
        assert!(rendered.contains("laptop.home.arpa."), "{rendered}");
        assert!(!rendered.contains("laptop.lan."), "{rendered}");
        assert!(!run_lease_dns_tick(&state).await.unwrap());
    }
    #[tokio::test]
    async fn saved_unapplied_lease_sync_settings_do_not_reload_unbound() {
        let dir = tempfile::tempdir().unwrap();
        let hasher = PasswordHasher::testing();
        let mut cfg = crate::state::test_admin_config(&hasher);
        cfg.dns.enabled = false;
        cfg.dns.register_dhcp_leases = false;
        let state = crate::state::AppState::new(
            cfg,
            crate::state::AppPaths::under(dir.path()),
            Arc::new(PluginRegistry::with_builtins()),
            Arc::new(MockExecutor::new()),
            hasher,
            Arc::new(ManualClock::new(1_700_000_000)),
        )
        .unwrap();
        let lease_dir = dir.path().join("var/db");
        std::fs::create_dir_all(&lease_dir).unwrap();
        std::fs::write(
            lease_dir.join("dhcpd.leases"),
            "lease 192.168.1.50 {\n  starts 0 2026/01/01 00:00:00;\n  ends 0 2026/01/01 01:00:00;\n  binding state active;\n  client-hostname \"laptop\";\n}\n",
        )
        .unwrap();
        state
            .mutate_config("admin", "test.dns.lease", "dns", None, |cfg| {
                cfg.dns.enabled = true;
                cfg.dns.register_dhcp_leases = true;
                Ok(())
            })
            .unwrap();
        assert!(!run_lease_dns_tick(&state).await.unwrap());
        assert!(!dir.path().join("etc/opnrs/unbound-leases.conf").exists());
    }
}
