mod common;

use common::TestClient;
use opnrs_auth::{Clock, ManualClock, PasswordHasher};
use opnrs_core::testing::MockExecutor;
use opnrs_plugins::PluginRegistry;
use opnrs_web::{AppPaths, AppState};
use std::sync::Arc;

#[tokio::test]
async fn saved_unapplied_edits_remain_dirty_after_restart() {
    let t = TestClient::new();
    let original_hostname = t.state.applied_config().system.hostname;
    t.state
        .mutate_config("admin", "system.update", "system", None, |cfg| {
            cfg.system.hostname = "unapplied-edit".into();
            Ok(())
        })
        .unwrap();
    assert!(t.state.is_dirty());

    // Simulate a daemon restart loading the saved (but unapplied) config from disk.
    let restart = AppState::new(
        t.state.config(),
        AppPaths::under(t.deploy_root()),
        Arc::new(PluginRegistry::with_builtins()),
        Arc::new(MockExecutor::new()),
        PasswordHasher::testing(),
        Arc::new(ManualClock::new(1_700_000_000)),
    )
    .unwrap();
    assert_eq!(restart.config().system.hostname, "unapplied-edit");
    assert!(
        restart.is_dirty(),
        "restart must not treat saved edits as applied"
    );
    assert_eq!(
        restart.applied_config().system.hostname,
        original_hostname,
        "background tasks must keep using the last applied snapshot"
    );
}

#[tokio::test]
async fn config_import_refreshes_runtime_session_timeouts() {
    let t = TestClient::with_clock();
    let user = t.state.config().users[0].clone();
    let created = t.state.sessions.create(&user).unwrap();
    assert!(t.state.sessions.validate(&created.token).is_some());

    let mut candidate = t.state.config();
    candidate.web.session_idle_timeout_secs = 5;
    candidate.web.session_absolute_timeout_secs = 100;
    t.state
        .replace_config_and_apply("admin", "config.import", "config", candidate, false, None)
        .await
        .unwrap();

    t.clock.advance(10);
    let _ = Clock::now_unix(t.clock.as_ref());
    assert!(
        t.state.sessions.validate(&created.token).is_none(),
        "imported idle timeout must apply to live sessions"
    );
}
