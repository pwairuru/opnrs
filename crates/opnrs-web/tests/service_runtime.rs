mod common;

use axum::http::{Method, StatusCode};
use common::{base_config, TestClient};
use serde_json::json;

fn queue_status(mock: &opnrs_core::testing::MockExecutor) {
    mock.push_output(0, "OpenBSD 8.0\n", "");
    mock.push_output(0, "", "");
    mock.push_output(0, "", "");
    mock.push_output(0, "", "");
    mock.push_output(0, "pf\nsshd\n", "");
    mock.push_output(
        0,
        "Status: Enabled for 0 days 00:00:01\n\nState Table Total Rate\n  current entries 3\n",
        "",
    );
    mock.push_output(0, "", "");
}

#[tokio::test]
async fn api_lists_managed_and_enabled_services_with_running_state() {
    let t = TestClient::new();
    let (cookie, _) = t.admin_session().await;
    t.mock.push_output(0, "sshd\nntpd\n", "");
    // checks: pf (managed), then sshd, ntpd (enabled)
    t.mock.push_output(0, "", "");
    t.mock.push_output(0, "", "");
    t.mock.push_output(1, "", "ntpd: stopped");
    let resp = t.get("/api/v1/services", &[("cookie", &cookie)]).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let j = resp.json();
    let services = j["data"].as_array().unwrap();
    let pf = services.iter().find(|s| s["name"] == "pf").unwrap();
    assert_eq!(pf["managed"], true);
    assert_eq!(pf["plugins"], json!(["firewall"]));
    let sshd = services.iter().find(|s| s["name"] == "sshd").unwrap();
    assert_eq!(sshd["managed"], false);
    assert_eq!(sshd["enabled"], true);
    let ntpd = services.iter().find(|s| s["name"] == "ntpd").unwrap();
    assert_eq!(ntpd["running"], false);
    assert_eq!(j["meta"]["enabled"], json!(["sshd", "ntpd"]));
    assert_eq!(j["meta"]["errors"], json!([]));
}

#[tokio::test]
async fn api_service_actions_enforce_rbac_validation_and_audit() {
    let hasher = opnrs_auth::PasswordHasher::testing();
    let mut cfg = base_config(&hasher);
    cfg.dns.enabled = true;
    let t = TestClient::from_config(cfg, hasher);
    let op = t.create_token("operator").await;
    let auth = format!("Bearer {op}");

    t.mock.push_stdout("unbound restarted\n");
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/services/unbound/restart",
            None,
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["data"]["service"], "unbound");
    assert_eq!(r.json()["data"]["action"], "restart");
    let calls = t.mock.calls();
    let last = calls.last().unwrap();
    assert_eq!(last.program, "rcctl");
    assert_eq!(last.args, vec!["restart", "unbound"]);

    // Viewer cannot mutate.
    let viewer = t.create_token("viewer").await;
    let vauth = format!("Bearer {viewer}");
    let before = t.mock.call_count();
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/services/unbound/stop",
            None,
            &[("authorization", &vauth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(t.mock.call_count(), before);

    // Invalid action and service names are rejected before command execution.
    for path in [
        "/api/v1/services/unbound/delete",
        "/api/v1/services/unbound/check",
        "/api/v1/services/--all/restart",
        "/api/v1/services/un%20bound/start",
    ] {
        let r = t
            .json_req(Method::POST, path, None, &[("authorization", &auth)])
            .await;
        assert!(
            r.status == StatusCode::BAD_REQUEST || r.status == StatusCode::NOT_FOUND,
            "{path}: {} {}",
            r.status,
            r.body
        );
    }
    assert_eq!(
        t.mock.call_count(),
        before,
        "rejected actions must not execute rcctl"
    );

    // Non-zero rcctl exit maps to 502 and records audit failure.
    t.mock.push_output(1, "", "rcctl: service not found");
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/services/unbound/start",
            None,
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY);
    assert_eq!(r.json()["error"]["code"], "service_action_failed");

    // Services not owned by an active OPNrs plugin cannot be controlled.
    let before = t.mock.call_count();
    for name in ["sshd", "nope"] {
        let r = t
            .json_req(
                Method::POST,
                &format!("/api/v1/services/{name}/restart"),
                None,
                &[("authorization", &auth)],
            )
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    }
    assert_eq!(t.mock.call_count(), before);
}

#[tokio::test]
async fn ui_status_services_renders_controls_and_requires_csrf() {
    let t = TestClient::new();
    let cookie = t.ui_login("admin", common::ADMIN_PASSWORD).await;
    let csrf = t.ui_csrf(&cookie).await;
    queue_status(&t.mock);
    t.mock.push_output(0, "pf\n", "");
    t.mock.push_output(0, "", ""); // rcctl check pf
    let page = t.get_cookie("/status/services", &cookie).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(
        page.body.contains("action=\"/status/services/pf/restart\""),
        "{}",
        page.body
    );
    assert!(page.body.contains("pf(4) Status"));
    assert!(t
        .mock
        .calls()
        .iter()
        .any(|c| c.program == "rcctl" && c.args == vec!["check", "pf"]));

    // Missing CSRF token rejected without running rcctl.
    let before = t.mock.call_count();
    let r = t
        .post_form("/status/services/pf/restart", Some(&cookie), &[])
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(t.mock.call_count(), before);

    // Valid form is rejected: pf is a special rc.conf variable controlled by
    // the firewall configuration, not an rc.d service.
    let r = t
        .post_form(
            "/status/services/pf/restart",
            Some(&cookie),
            &[("_csrf", &csrf)],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(
        r.body.contains("controlled by the firewall configuration"),
        "{}",
        r.body
    );
}
