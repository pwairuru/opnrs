mod common;

use axum::http::{Method, StatusCode};
use common::{base_config, make_user, TestClient, ADMIN_PASSWORD};
use opnrs_auth::{PasswordHasher, Role};
use serde_json::json;

#[tokio::test]
async fn health_endpoint_is_public() {
    let t = TestClient::new();
    let resp = t.get("/api/v1/health", &[]).await;
    assert_eq!(resp.status, StatusCode::OK);
    let j = resp.json();
    assert_eq!(j["data"]["status"], "ok");
    assert_eq!(j["data"]["product"], "opnrs");
    assert_eq!(j["data"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(j["data"]["dirty"], false);
    assert_eq!(j["data"]["simulated"], false);
}

#[tokio::test]
async fn protected_endpoints_require_authentication() {
    let t = TestClient::new();
    for path in [
        "/api/v1/config",
        "/api/v1/interfaces",
        "/api/v1/auth/me",
        "/api/v1/system",
    ] {
        let resp = t.get(path, &[]).await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(resp.json()["error"]["code"], "unauthorized");
        assert_eq!(resp.header("www-authenticate").as_deref(), Some("Bearer"));
    }
}

#[tokio::test]
async fn unknown_api_route_returns_json_404() {
    let t = TestClient::new();
    let resp = t.get("/api/v1/does-not-exist", &[]).await;
    assert_eq!(resp.status, StatusCode::NOT_FOUND);
    assert_eq!(resp.json()["error"]["code"], "not_found");
}

#[tokio::test]
async fn api_login_returns_session_cookie_and_csrf_token() {
    let t = TestClient::new();
    let resp = t.api_login("admin", ADMIN_PASSWORD).await;
    assert_eq!(resp.status, StatusCode::OK);
    let j = resp.json();
    assert_eq!(j["data"]["username"], "admin");
    assert_eq!(j["data"]["role"], "admin");
    assert_eq!(j["data"]["via"], "session");
    let csrf = j["data"]["csrf_token"].as_str().unwrap();
    assert!(csrf.len() >= 24);
    let cookie = resp.set_cookies().join("\n");
    assert!(cookie.contains("opnrs_session="));
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("SameSite=Strict"));
    assert!(cookie.contains("Path=/"));
    assert!(
        !cookie.contains("Secure"),
        "no TLS configured so cookie must not be Secure-only"
    );
    let raw_token = resp.cookie_value("opnrs_session").unwrap();
    assert_ne!(raw_token, csrf);
    assert_eq!(t.state.sessions.count(), 1);
    let events = t.state.audit.read_events().unwrap();
    assert!(events.iter().any(|e| e.action == "login"
        && e.actor == "admin"
        && e.outcome == opnrs_core::AuditOutcome::Success));
}

#[tokio::test]
async fn api_login_wrong_password_and_unknown_user_share_generic_error() {
    let t = TestClient::new();
    let wrong = t.api_login("admin", "Wrong-Password-123").await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.json()["error"]["code"], "unauthorized");
    assert_eq!(
        wrong.json()["error"]["message"],
        "invalid username or password"
    );
    assert!(wrong.cookie_value("opnrs_session").is_none());

    let unknown = t.api_login("nobody", "Whatever-Password-1").await;
    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        unknown.json()["error"]["message"],
        "invalid username or password"
    );
    assert_eq!(t.state.sessions.count(), 0);

    let events = t.state.audit.read_events().unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.action == "login" && e.outcome == opnrs_core::AuditOutcome::Failure)
            .count(),
        2
    );
}

#[tokio::test]
async fn disabled_user_cannot_login() {
    let hasher = PasswordHasher::testing();
    let mut cfg = base_config(&hasher);
    let mut u = make_user(&hasher, "disabled", "Some-Password-2026", Role::Operator);
    u.disabled = true;
    cfg.users.push(u);
    let t = TestClient::from_config(cfg, hasher);
    let resp = t.api_login("disabled", "Some-Password-2026").await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.json()["error"]["message"],
        "invalid username or password"
    );
    assert_eq!(t.state.sessions.count(), 0);
}

#[tokio::test]
async fn login_rate_limit_locks_account_until_lockout_expires() {
    let t = TestClient::with_clock();
    for i in 0..5 {
        let resp = t.api_login("admin", "Wrong-Password-000").await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "attempt {i}");
    }
    let locked = t.api_login("admin", ADMIN_PASSWORD).await;
    assert_eq!(locked.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(locked.json()["error"]["code"], "too_many_attempts");
    let retry: u64 = locked
        .header("retry-after")
        .expect("Retry-After header")
        .parse()
        .unwrap();
    assert!(retry > 0 && retry <= 900, "retry-after was {retry}");
    let events = t.state.audit.read_events().unwrap();
    assert!(events
        .iter()
        .any(|e| e.outcome == opnrs_core::AuditOutcome::Denied));

    // Still locked just before expiry.
    t.clock.advance(899);
    assert_eq!(
        t.api_login("admin", ADMIN_PASSWORD).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // After lockout expires, the correct password works again.
    t.clock.advance(2);
    let ok = t.api_login("admin", ADMIN_PASSWORD).await;
    assert_eq!(ok.status, StatusCode::OK);
}

#[tokio::test]
async fn global_login_limiter_does_not_lock_known_accounts() {
    let t = TestClient::with_clock();
    // Saturate the global limiter with unknown usernames.
    for _ in 0..200 {
        t.state.login_global_limiter.record_failure("global:login");
    }
    assert_eq!(
        t.api_login("random-ghost", "Wrong-Password-000")
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // A known local administrator can still authenticate despite the global
    // unknown-username limiter being saturated.
    let ok = t.api_login("admin", ADMIN_PASSWORD).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
}

#[tokio::test]
async fn successful_login_resets_failure_counter() {
    let t = TestClient::new();
    for _ in 0..3 {
        assert_eq!(
            t.api_login("admin", "Wrong-Password-000").await.status,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        t.api_login("admin", ADMIN_PASSWORD).await.status,
        StatusCode::OK
    );
    for _ in 0..4 {
        assert_eq!(
            t.api_login("admin", "Wrong-Password-000").await.status,
            StatusCode::UNAUTHORIZED
        );
    }
    // The earlier 3 failures were cleared, so 4 new failures must not lock yet.
    assert_eq!(
        t.api_login("admin", ADMIN_PASSWORD).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn me_endpoint_reports_session_and_token_actors() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let me = t.get("/api/v1/auth/me", &[("cookie", &cookie)]).await;
    assert_eq!(me.status, StatusCode::OK);
    let j = me.json();
    assert_eq!(j["data"]["username"], "admin");
    assert_eq!(j["data"]["role"], "admin");
    assert_eq!(j["data"]["via"], "session");
    assert_eq!(j["data"]["csrf_token"], csrf.as_str());
    assert_eq!(j["data"]["user_id"], "admin-id");

    let token = t.create_token("viewer").await;
    let auth = format!("Bearer {token}");
    let me = t.get("/api/v1/auth/me", &[("authorization", &auth)]).await;
    assert_eq!(me.status, StatusCode::OK);
    let j = me.json();
    assert_eq!(j["data"]["via"], "token");
    assert_eq!(j["data"]["role"], "viewer");
    assert!(j["data"]["username"]
        .as_str()
        .unwrap()
        .starts_with("token:"));
    assert_eq!(j["data"]["csrf_token"], serde_json::Value::Null);
}

#[tokio::test]
async fn api_token_roles_are_enforced() {
    let t = TestClient::new();
    let viewer = t.create_token("viewer").await;
    let operator = t.create_token("operator").await;
    let admin = t.create_token("admin").await;
    let bearer = |tok: &str| format!("Bearer {tok}");

    // viewer can read, cannot write
    assert_eq!(
        t.get("/api/v1/config", &[("authorization", &bearer(&viewer))])
            .await
            .status,
        StatusCode::OK
    );
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/interfaces",
            Some(json!({ "name": "em0", "description": "LAN", "ipv4": { "mode": "dhcp" } })),
            &[("authorization", &bearer(&viewer))],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    assert_eq!(resp.json()["error"]["code"], "forbidden");

    // operator can write config but not users/tokens/plugins
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/interfaces",
            Some(json!({ "name": "em0", "description": "LAN", "ipv4": { "mode": "dhcp" } })),
            &[("authorization", &bearer(&operator))],
        )
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    let resp = t
        .get("/api/v1/users", &[("authorization", &bearer(&operator))])
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    let resp = t
        .get("/api/v1/audit", &[("authorization", &bearer(&operator))])
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);

    // admin token has admin rights
    assert_eq!(
        t.get("/api/v1/users", &[("authorization", &bearer(&admin))])
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        t.get("/api/v1/audit", &[("authorization", &bearer(&admin))])
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn session_writes_require_csrf_header() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let body = json!({ "name": "em0", "description": "LAN", "ipv4": { "mode": "dhcp" } });

    let no_csrf = t
        .json_req(
            Method::POST,
            "/api/v1/interfaces",
            Some(body.clone()),
            &[("cookie", &cookie)],
        )
        .await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(no_csrf.json()["error"]["code"], "csrf_failed");

    let bad_csrf = t
        .json_req(
            Method::POST,
            "/api/v1/interfaces",
            Some(body.clone()),
            &[("cookie", &cookie), ("x-csrf-token", "not-the-token")],
        )
        .await;
    assert_eq!(bad_csrf.status, StatusCode::FORBIDDEN);

    // Reads do not require CSRF.
    assert_eq!(
        t.get("/api/v1/interfaces", &[("cookie", &cookie)])
            .await
            .status,
        StatusCode::OK
    );

    let ok = t
        .json_req(
            Method::POST,
            "/api/v1/interfaces",
            Some(body),
            &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        )
        .await;
    assert_eq!(ok.status, StatusCode::CREATED, "{}", ok.body);

    // PUT also requires CSRF.
    let no_csrf = t
        .json_req(
            Method::PUT,
            "/api/v1/system",
            Some(json!({ "hostname": "edge", "domain": "lan", "timezone": "UTC", "dns_servers": [] })),
            &[("cookie", &cookie)],
        )
        .await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);
    let ok = t
        .json_req(
            Method::PUT,
            "/api/v1/system",
            Some(json!({ "hostname": "edge", "domain": "lan", "timezone": "UTC", "dns_servers": [] })),
            &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        )
        .await;
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(ok.json()["data"]["hostname"], "edge");
}

#[tokio::test]
async fn api_token_writes_do_not_need_csrf() {
    let t = TestClient::new();
    let token = t.create_token("operator").await;
    let auth = format!("Bearer {token}");
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/aliases",
            Some(json!({ "id": "a1", "name": "LAN_NET", "kind": "network", "content": ["192.168.1.0/24"] })),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
}

#[tokio::test]
async fn invalid_bearer_token_does_not_fall_back_to_cookie_session() {
    let t = TestClient::new();
    let (cookie, _) = t.admin_session().await;
    let resp = t
        .get(
            "/api/v1/config",
            &[("cookie", &cookie), ("authorization", "Bearer opnrs_bogus")],
        )
        .await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    let resp = t
        .get(
            "/api/v1/config",
            &[
                ("cookie", &cookie),
                ("authorization", "Basic YWRtaW46cGFzcw=="),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn logout_revokes_session_and_audits() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/auth/logout",
            None,
            &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.json()["data"]["logged_out"], true);
    let set_cookie = resp.set_cookies().join("\n");
    assert!(set_cookie.contains("Max-Age=0"));
    assert_eq!(
        t.get("/api/v1/auth/me", &[("cookie", &cookie)])
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(t.state.sessions.count(), 0);
    let events = t.state.audit.read_events().unwrap();
    assert!(events
        .iter()
        .any(|e| e.action == "logout" && e.actor == "admin"));
}

#[tokio::test]
async fn logout_requires_csrf_for_sessions() {
    let t = TestClient::new();
    let (cookie, _) = t.admin_session().await;
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/auth/logout",
            None,
            &[("cookie", &cookie)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    // Session still valid.
    assert_eq!(
        t.get("/api/v1/auth/me", &[("cookie", &cookie)])
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn session_expires_after_idle_timeout_and_after_absolute_timeout() {
    let t = TestClient::with_clock();
    let (cookie, _) = t.admin_session().await;
    assert_eq!(
        t.get("/api/v1/auth/me", &[("cookie", &cookie)])
            .await
            .status,
        StatusCode::OK
    );
    t.clock.advance(1800);
    // Exactly at idle timeout is still valid? validate uses `now - last_seen > idle`; at 1800 valid.
    assert_eq!(
        t.get("/api/v1/auth/me", &[("cookie", &cookie)])
            .await
            .status,
        StatusCode::OK
    );
    t.clock.advance(1801);
    assert_eq!(
        t.get("/api/v1/auth/me", &[("cookie", &cookie)])
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );

    let (cookie, _) = t.admin_session().await;
    // Keep the session alive below the idle timeout until the absolute timeout passes.
    for _ in 0..25 {
        t.clock.advance(1700);
        assert_eq!(
            t.get("/api/v1/auth/me", &[("cookie", &cookie)])
                .await
                .status,
            StatusCode::OK
        );
    }
    t.clock.advance(1700);
    assert_eq!(
        t.get("/api/v1/auth/me", &[("cookie", &cookie)])
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn cookies_are_secure_when_tls_is_enabled() {
    let hasher = PasswordHasher::testing();
    let mut cfg = base_config(&hasher);
    cfg.web = common::tls_web();
    let t = TestClient::from_config(cfg, hasher);
    let resp = t.api_login("admin", ADMIN_PASSWORD).await;
    assert_eq!(resp.status, StatusCode::OK);
    let set_cookie = resp.set_cookies().join("\n");
    assert!(set_cookie.contains("Secure"), "{set_cookie}");
    assert!(resp.header("strict-transport-security").is_some());
}

#[tokio::test]
async fn change_password_revokes_sessions_and_updates_credentials() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let headers = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    let wrong = t
        .json_req(
            Method::POST,
            "/api/v1/auth/password",
            Some(json!({ "current_password": "nope", "new_password": "Another-Strong-Passw0rd!" })),
            &headers,
        )
        .await;
    assert_eq!(wrong.status, StatusCode::FORBIDDEN);

    let weak = t
        .json_req(
            Method::POST,
            "/api/v1/auth/password",
            Some(json!({ "current_password": ADMIN_PASSWORD, "new_password": "short" })),
            &headers,
        )
        .await;
    assert_eq!(weak.status, StatusCode::UNPROCESSABLE_ENTITY);

    let ok = t
        .json_req(
            Method::POST,
            "/api/v1/auth/password",
            Some(json!({ "current_password": ADMIN_PASSWORD, "new_password": "Fresh-Strong-Passw0rd#9" })),
            &headers,
        )
        .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    assert_eq!(ok.json()["data"]["changed"], true);
    // All sessions (including the current one) are revoked.
    assert_eq!(
        t.get("/api/v1/auth/me", &[("cookie", &cookie)])
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        t.api_login("admin", ADMIN_PASSWORD).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        t.api_login("admin", "Fresh-Strong-Passw0rd#9").await.status,
        StatusCode::OK
    );
    let events = t.state.audit.read_events().unwrap();
    assert!(events
        .iter()
        .any(|e| e.action == "password.change" && e.outcome == opnrs_core::AuditOutcome::Success));
}

#[tokio::test]
async fn change_password_is_forbidden_for_api_tokens() {
    let t = TestClient::new();
    let token = t.create_token("admin").await;
    let auth = format!("Bearer {token}");
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/auth/password",
            Some(json!({ "current_password": "x", "new_password": "Fresh-Strong-Passw0rd#9" })),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn security_headers_and_no_server_header_on_api_responses() {
    let t = TestClient::new();
    let resp = t.get("/api/v1/health", &[]).await;
    assert_eq!(
        resp.header("x-content-type-options").as_deref(),
        Some("nosniff")
    );
    assert_eq!(resp.header("x-frame-options").as_deref(), Some("DENY"));
    assert_eq!(
        resp.header("referrer-policy").as_deref(),
        Some("no-referrer")
    );
    let csp = resp.header("content-security-policy").unwrap();
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(!csp.contains("unsafe-inline"));
    assert!(resp.header("permissions-policy").is_some());
    assert!(resp.header("cross-origin-opener-policy").is_some());
    assert!(resp.header("server").is_none());
    assert!(resp.header("x-powered-by").is_none());
}

#[tokio::test]
async fn oversized_request_body_is_rejected() {
    let t = TestClient::new();
    let huge = "a".repeat(2 * 1024 * 1024);
    let body = format!("{{\"username\":\"{huge}\",\"password\":\"x\"}}");
    let resp = t
        .request(
            Method::POST,
            "/api/v1/auth/login",
            Some(body),
            Some("application/json"),
            &[],
        )
        .await;
    assert!(
        resp.status == StatusCode::PAYLOAD_TOO_LARGE || resp.status == StatusCode::BAD_REQUEST,
        "{}",
        resp.status
    );
}

#[tokio::test]
async fn logout_with_api_token_succeeds_without_csrf() {
    let t = TestClient::new();
    let token = t.create_token("viewer").await;
    let auth = format!("Bearer {token}");
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/auth/logout",
            None,
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK);
}

#[tokio::test]
async fn audit_events_capture_connection_peer_and_success_keeps_peer_failures() {
    let t = TestClient::with_clock();
    let bad = t
        .request_with_peer(
            axum::http::Method::POST,
            "/api/v1/auth/login",
            Some(
                serde_json::json!({"username":"admin","password":"Wrong-Password-000"}).to_string(),
            ),
            Some("application/json"),
            &[],
            "203.0.113.9:45000",
        )
        .await;
    assert_eq!(bad.status, axum::http::StatusCode::UNAUTHORIZED);
    let peer_key = "peer:203.0.113.9";
    let remaining_after_failure = t.state.login_peer_limiter.remaining_attempts(peer_key);
    assert_eq!(remaining_after_failure, 19);

    let ok = t
        .request_with_peer(
            axum::http::Method::POST,
            "/api/v1/auth/login",
            Some(serde_json::json!({"username":"admin","password":ADMIN_PASSWORD}).to_string()),
            Some("application/json"),
            &[],
            "203.0.113.9:45000",
        )
        .await;
    assert_eq!(ok.status, axum::http::StatusCode::OK, "{}", ok.body);
    assert_eq!(
        t.state.login_peer_limiter.remaining_attempts(peer_key),
        remaining_after_failure,
        "a successful login must not reset the shared peer failure record"
    );
    let events = t.state.audit.read_events().unwrap();
    let login = events
        .iter()
        .rev()
        .find(|e| e.action == "login" && e.outcome == opnrs_core::AuditOutcome::Success)
        .expect("login audit event");
    assert_eq!(login.remote_addr.as_deref(), Some("203.0.113.9:45000"));
}

#[tokio::test]
async fn password_change_attempts_are_throttled() {
    let t = TestClient::with_clock();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    for i in 0..5 {
        let r = t
            .json_req(
                Method::POST,
                "/api/v1/auth/password",
                Some(json!({
                    "current_password": "Wrong-Password-000",
                    "new_password": "New-Password-2026#9"
                })),
                &hdr,
            )
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "attempt {i}: {}", r.body);
    }
    let locked = t
        .json_req(
            Method::POST,
            "/api/v1/auth/password",
            Some(json!({
                "current_password": ADMIN_PASSWORD,
                "new_password": "New-Password-2026#9"
            })),
            &hdr,
        )
        .await;
    assert_eq!(
        locked.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        locked.body
    );
}
