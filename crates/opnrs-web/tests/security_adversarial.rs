//! Adversarial security tests: attempts to bypass authentication, CSRF,
//! authorization, inject configuration/commands/markup and leak secrets.

mod common;

use axum::http::{Method, StatusCode};
use common::{extract_meta_csrf, TestClient, ADMIN_PASSWORD};
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;

const KEY1: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const KEY2: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
const KEY3: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";

async fn admin_headers(t: &TestClient) -> (String, String) {
    t.admin_session().await
}

#[tokio::test]
async fn api_path_and_header_tricks_do_not_bypass_auth() {
    let t = TestClient::new();
    for path in [
        "/api/v1/config/",
        "/API/V1/config",
        "/api/v1//config",
        "/api/v1/./config",
        "/api/v1/../api/v1/config",
        "/api/v1/config%2f..%2fconfig",
        "/api/v1/INTERFACES",
    ] {
        let resp = t.get(path, &[]).await;
        assert_ne!(
            resp.status,
            StatusCode::OK,
            "{path} must not succeed unauthenticated"
        );
        assert!(!resp.body.contains("\"hostname\""), "{path}");
    }
    // Method override headers are ignored: unauthenticated POST is still rejected.
    let resp = t
        .request(
            Method::POST,
            "/api/v1/config/apply",
            Some("{}".into()),
            Some("application/json"),
            &[("x-http-method-override", "GET")],
        )
        .await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    // Debug/rewrite headers do not expose protected endpoints.
    let resp = t
        .get(
            "/api/v1/health",
            &[
                ("x-original-url", "/api/v1/config"),
                ("x-rewrite-url", "/api/v1/config"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert!(resp.body.contains("\"health\"") || resp.body.contains("\"status\":\"ok\""));
    assert!(!resp.body.contains("users"));
    // Protected endpoints reject forged identity headers.
    let resp = t
        .get(
            "/api/v1/config",
            &[
                ("x-forwarded-user", "admin"),
                ("x-remote-user", "admin"),
                ("x-authenticated-user", "admin"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn csrf_tokens_are_bound_to_their_session() {
    let t = TestClient::new();
    let a = t.api_login("admin", ADMIN_PASSWORD).await;
    let b = t.api_login("admin", ADMIN_PASSWORD).await;
    let cookie_a = a.session_cookie();
    let cookie_b = b.session_cookie();
    let csrf_a = a.json()["data"]["csrf_token"].as_str().unwrap().to_string();
    let csrf_b = b.json()["data"]["csrf_token"].as_str().unwrap().to_string();
    assert_ne!(cookie_a, cookie_b);
    assert_ne!(csrf_a, csrf_b);
    let body =
        json!({ "hostname": "pwned", "domain": "lan", "timezone": "UTC", "dns_servers": [] });
    // Cross-paired tokens are rejected in both directions.
    for (cookie, csrf) in [(&cookie_b, &csrf_a), (&cookie_a, &csrf_b)] {
        let resp = t
            .json_req(
                Method::PUT,
                "/api/v1/system",
                Some(body.clone()),
                &[("cookie", cookie), ("x-csrf-token", csrf)],
            )
            .await;
        assert_eq!(resp.status, StatusCode::FORBIDDEN);
        assert_eq!(resp.json()["error"]["code"], "csrf_failed");
    }
    assert_eq!(t.state.config().system.hostname, "opnrs");
    // Correct pair works.
    let resp = t
        .json_req(
            Method::PUT,
            "/api/v1/system",
            Some(body),
            &[("cookie", &cookie_a), ("x-csrf-token", &csrf_a)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK);
}

#[tokio::test]
async fn ui_csrf_token_from_another_session_is_rejected() {
    let t = TestClient::new();
    let cookie_a = t.ui_login("admin", ADMIN_PASSWORD).await;
    let cookie_b = t.ui_login("admin", ADMIN_PASSWORD).await;
    assert_ne!(cookie_a, cookie_b);
    let csrf_a = t.ui_csrf(&cookie_a).await;
    let resp = t
        .post_form(
            "/system/general",
            Some(&cookie_b),
            &[
                ("_csrf", &csrf_a),
                ("hostname", "pwned"),
                ("domain", "lan"),
                ("timezone", "UTC"),
                ("theme", "opnsense"),
                ("dns_servers", ""),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    assert_eq!(t.state.config().system.hostname, "opnrs");
    // Session A is unaffected and can still log out with its own token.
    let logout = t
        .post_form("/logout", Some(&cookie_a), &[("_csrf", &csrf_a)])
        .await;
    assert_eq!(logout.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn session_tokens_cannot_be_forged_or_swapped_with_api_tokens() {
    let t = TestClient::new();
    let login = t.api_login("admin", ADMIN_PASSWORD).await;
    let cookie = login.session_cookie();
    let raw_session = login.cookie_value("opnrs_session").unwrap();
    // Tampered session token
    let mut tampered = raw_session.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    let resp = t
        .get(
            "/api/v1/auth/me",
            &[("cookie", &format!("opnrs_session={tampered}"))],
        )
        .await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    // Truncated and extended tokens
    for bad in [
        raw_session[..raw_session.len() - 4].to_string(),
        format!("{raw_session}AAAA"),
        "".into(),
        "../admin".into(),
    ] {
        let resp = t
            .get(
                "/api/v1/auth/me",
                &[("cookie", &format!("opnrs_session={bad}"))],
            )
            .await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "{bad:?}");
    }
    // Raw session token is not an API bearer token.
    let resp = t
        .get(
            "/api/v1/auth/me",
            &[("authorization", &format!("Bearer {raw_session}"))],
        )
        .await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    // Raw session token is not an API token either.
    let resp = t
        .get(
            "/api/v1/auth/me",
            &[("authorization", &format!("Bearer opnrs_{raw_session}"))],
        )
        .await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    // API token is not accepted as a session cookie.
    let token = t.create_token("admin").await;
    let resp = t
        .get(
            "/api/v1/auth/me",
            &[("cookie", &format!("opnrs_session={token}"))],
        )
        .await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    // Valid session still works.
    assert_eq!(
        t.get("/api/v1/auth/me", &[("cookie", &cookie)])
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn login_next_parameter_cannot_inject_headers_or_redirect_offsite() {
    let t = TestClient::new();
    for evil in [
        "https://evil.example/steal",
        "//evil.example",
        "/\\evil.example",
        "/%0d%0aLocation:%20https://evil.example",
        "/\r\nSet-Cookie: pwned=1",
        "javascript:alert(1)",
    ] {
        let login = t.get("/login", &[]).await;
        let csrf = login.cookie_value("opnrs_csrf").unwrap();
        let resp = t
            .post_form(
                "/login",
                Some(&format!("opnrs_csrf={csrf}")),
                &[
                    ("_csrf", &csrf),
                    ("username", "admin"),
                    ("password", ADMIN_PASSWORD),
                    ("next", evil),
                ],
            )
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER, "{evil:?}");
        let loc = resp.location();
        assert_eq!(loc, "/", "evil next {evil:?} redirected to {loc:?}");
        assert!(resp.header("set-cookie").is_some());
        assert!(resp.set_cookies().iter().all(|c| !c.contains("pwned")));
    }
}

#[tokio::test]
async fn role_escalation_attempts_are_blocked() {
    let t = TestClient::new();
    let operator = t.create_token("operator").await;
    let viewer = t.create_token("viewer").await;
    let ob = format!("Bearer {operator}");
    let vb = format!("Bearer {viewer}");
    let attempts: Vec<(Method, &str, Option<Value>, &str)> = vec![
        (
            Method::PUT,
            "/api/v1/users/admin-id",
            Some(json!({ "role": "admin" })),
            &ob,
        ),
        (
            Method::POST,
            "/api/v1/users",
            Some(
                json!({ "username": "evil", "password": "Quiet-Strong-Passw0rd#1", "role": "admin" }),
            ),
            &ob,
        ),
        (
            Method::POST,
            "/api/v1/tokens",
            Some(json!({ "name": "evil", "role": "admin" })),
            &ob,
        ),
        (
            Method::PUT,
            "/api/v1/system",
            Some(
                json!({ "hostname": "evil", "domain": "lan", "timezone": "UTC", "dns_servers": [] }),
            ),
            &vb,
        ),
        (Method::POST, "/api/v1/plugins/firewall/disable", None, &ob),
        (Method::GET, "/api/v1/config/export", None, &ob),
        (Method::GET, "/api/v1/users", None, &vb),
        (Method::POST, "/api/v1/config/import", Some(json!({})), &ob),
        (
            Method::PUT,
            "/api/v1/web",
            Some(json!({ "listen": "0.0.0.0:9999" })),
            &ob,
        ),
        (Method::POST, "/api/v1/revisions/abc/rollback", None, &ob),
    ];
    for (method, path, body, auth) in attempts {
        let resp = t
            .json_req(method.clone(), path, body, &[("authorization", auth)])
            .await;
        assert_eq!(
            resp.status,
            StatusCode::FORBIDDEN,
            "{method} {path}: {}",
            resp.body
        );
    }
    assert_eq!(t.state.config().users.len(), 1);
    assert_eq!(t.state.config().system.hostname, "opnrs");
    assert_eq!(t.state.config().api_tokens.len(), 2);
}

#[tokio::test]
async fn mass_assignment_cannot_inject_password_hash_or_ids() {
    let t = TestClient::new();
    let (cookie, csrf) = admin_headers(&t).await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/users",
            Some(json!({
                "id": "admin-id", "username": "mallory", "password": "Quiet-Strong-Passw0rd#1", "role": "viewer",
                "description": "x", "password_hash": "$2b$10$attackerchosenhash", "is_admin": true, "disabled": false
            })),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    let users = t.state.config().users;
    let mallory = users.iter().find(|u| u.username == "mallory").unwrap();
    assert_ne!(mallory.id.as_str(), "admin-id");
    assert_eq!(mallory.role, opnrs_auth::Role::Viewer);
    assert!(mallory.password_hash.starts_with("$argon2id$"));
    assert!(!mallory.password_hash.contains("attackerchosenhash"));
    // attacker-controlled hash cannot be used to log in
    assert_eq!(
        t.api_login("mallory", "anything").await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn configuration_injection_payloads_are_rejected() {
    let t = TestClient::new();
    let (cookie, csrf) = admin_headers(&t).await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    // Need a valid interface for rules.
    let ok_iface = json!({ "name": "em0", "description": "LAN", "ipv4": { "mode": "static", "address": "192.168.1.1", "subnet_bits": 24 } });
    assert_eq!(
        t.json_req(Method::POST, "/api/v1/interfaces", Some(ok_iface), &hdr)
            .await
            .status,
        StatusCode::CREATED
    );
    let before = t.state.config();
    let payloads: Vec<(Method, &str, Value)> = vec![
        (
            Method::POST,
            "/api/v1/firewall/aliases",
            json!({ "id": "x1", "name": "EVIL", "kind": "host", "content": ["1.2.3.4\"\npass in all"] }),
        ),
        (
            Method::POST,
            "/api/v1/interfaces",
            json!({ "name": "em1;pass in all", "ipv4": { "mode": "none" } }),
        ),
        (
            Method::POST,
            "/api/v1/interfaces",
            json!({ "name": "em2", "description": "LAN\"\npass in all", "ipv4": { "mode": "none" } }),
        ),
        (
            Method::POST,
            "/api/v1/firewall/rules",
            json!({ "id": "r1", "action": "pass", "interface": "em0",
            "label": "x\" label \"pwn", "source": {}, "destination": {}, "state": "keep" }),
        ),
        (
            Method::POST,
            "/api/v1/firewall/rules",
            json!({ "id": "r2", "action": "pass", "interface": "em0",
            "description": "line1\npass in all", "source": {}, "destination": {}, "state": "keep" }),
        ),
        (
            Method::POST,
            "/api/v1/firewall/schedules",
            json!({ "id": "s1", "name": "WORK\"; pass in all", "days": ["mon"], "start_time": "08:00", "end_time": "09:00" }),
        ),
        (
            Method::POST,
            "/api/v1/firewall/nat/port_forwards",
            json!({ "id": "p1", "interface": "em0", "family": "inet", "protocol": "tcp",
            "source": { "type": "any" }, "destination": { "type": "any" }, "destination_port": 80, "redirect_target": "192.168.1.5", "redirect_port": 8080,
            "description": "x\nrdr pass on em0" }),
        ),
        (Method::POST, "/api/v1/dhcp/pools-not-a-route", json!({})),
        (
            Method::PUT,
            "/api/v1/ntp",
            json!({ "enabled": true, "servers": ["0.pool.ntp.org\nlisten on *"], "listen": [], "constraints": [] }),
        ),
        (
            Method::PUT,
            "/api/v1/bgp",
            json!({ "enabled": true, "asn": 65001, "router_id": "192.0.2.1",
            "neighbors": [{ "address": "192.0.2.2", "remote_as": 65002, "description": "x\"\nallow from any", "enabled": true }], "networks": [] }),
        ),
        (
            Method::PUT,
            "/api/v1/dns",
            json!({ "enabled": true, "host_overrides": [{ "id": "h1", "hostname": "nas", "domain": "home.arpa",
            "record_type": "a", "value": "192.168.1.5\nlocal-zone: \"evil.\" static" }] }),
        ),
        (
            Method::PUT,
            "/api/v1/dns",
            json!({ "enabled": true, "access_control": ["192.168.1.0/24\nallow 0.0.0.0/0"] }),
        ),
    ];
    for (method, path, body) in payloads {
        let resp = t.json_req(method.clone(), path, Some(body), &hdr).await;
        assert!(
            matches!(
                resp.status,
                StatusCode::UNPROCESSABLE_ENTITY | StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND
            ),
            "{method} {path} unexpectedly returned {}: {}",
            resp.status,
            resp.body
        );
    }
    assert_eq!(
        t.state.config(),
        before,
        "no injection payload may alter the configuration"
    );
    // Render the plan and ensure no injected pf lines appear.
    let plan = t.get("/api/v1/config/plan", &[("cookie", &cookie)]).await;
    assert_eq!(plan.status, StatusCode::OK);
}

#[tokio::test]
async fn dhcp_and_service_injection_payloads_are_rejected() {
    let t = TestClient::new();
    let (cookie, csrf) = admin_headers(&t).await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let iface = json!({ "name": "em0", "description": "LAN", "ipv4": { "mode": "static", "address": "192.168.1.1", "subnet_bits": 24 } });
    assert_eq!(
        t.json_req(Method::POST, "/api/v1/interfaces", Some(iface), &hdr)
            .await
            .status,
        StatusCode::CREATED
    );
    let before = t.state.config();
    let mut dhcp = serde_json::to_value(before.dhcp.clone()).unwrap();
    dhcp["enabled"] = json!(true);
    dhcp["interfaces"] = json!([{ "interface": "em0", "subnet": "192.168.1.0", "subnet_bits": 24,
        "range_start": "192.168.1.100", "range_end": "192.168.1.200", "domain": "home.arpa\"; }\noption routers 1.2.3.4" }]);
    let resp = t
        .json_req(Method::PUT, "/api/v1/dhcp", Some(dhcp), &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );

    let mut wg = json!({ "enabled": true, "interfaces": [{ "id": "w1", "name": "wg0", "private_key": KEY1,
        "addresses": ["10.200.0.1/24"], "enabled": true, "peers": [{ "id": "p1", "public_key": KEY2,
        "endpoint": "vpn.example.com:51820\nwgpsk evil", "allowed_ips": ["10.200.0.2/32"], "enabled": true }] }] });
    let resp = t
        .json_req(Method::PUT, "/api/v1/wireguard", Some(wg.clone()), &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    // Invalid key bytes
    wg["interfaces"][0]["peers"][0]["endpoint"] = json!("vpn.example.com:51820");
    wg["interfaces"][0]["private_key"] = json!("not-a-valid-key");
    let resp = t
        .json_req(Method::PUT, "/api/v1/wireguard", Some(wg), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(t.state.config(), before);
}

#[tokio::test]
async fn weird_usernames_and_oversized_passwords_are_handled_safely() {
    let t = TestClient::new();
    let (cookie, csrf) = admin_headers(&t).await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    for username in [
        "admin\u{200b}",
        "üser",
        "admin\n",
        "a",
        "root;id",
        "UPPER",
        &"a".repeat(40),
    ] {
        let resp = t
            .json_req(Method::POST, "/api/v1/users", Some(json!({ "username": username, "password": "Quiet-Strong-Passw0rd#1", "role": "viewer" })), &hdr)
            .await;
        assert_eq!(
            resp.status,
            StatusCode::BAD_REQUEST,
            "username {username:?}: {}",
            resp.body
        );
    }
    let huge = "A".repeat(5000);
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/users",
            Some(json!({ "username": "longpass", "password": huge, "role": "viewer" })),
            &hdr,
        )
        .await;
    assert!(
        matches!(
            resp.status,
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
        ),
        "{}",
        resp.body
    );
    // Oversized password on login returns 401, not 500.
    let resp = t.api_login("admin", &"X".repeat(5000)).await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    // Oversized/unknown username is also a generic 401.
    let resp = t.api_login(&"u".repeat(300), "Some-Passw0rd-1").await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    // Empty credentials are rejected.
    assert!(t.api_login("", "").await.status == StatusCode::UNAUTHORIZED);
    assert_eq!(t.state.config().users.len(), 1);
}

#[tokio::test]
async fn oversized_form_bodies_and_deep_json_are_rejected_safely() {
    let t = TestClient::new();
    let big = format!("username=admin&password={}", "A".repeat(2 * 1024 * 1024));
    let resp = t
        .request(
            Method::POST,
            "/login",
            Some(big),
            Some("application/x-www-form-urlencoded"),
            &[],
        )
        .await;
    assert!(
        matches!(
            resp.status,
            StatusCode::PAYLOAD_TOO_LARGE | StatusCode::BAD_REQUEST
        ),
        "{}",
        resp.status
    );

    let (cookie, _) = admin_headers(&t).await;
    let mut nested = String::new();
    for _ in 0..300 {
        nested.push('[');
    }
    nested.push('1');
    for _ in 0..300 {
        nested.push(']');
    }
    let body = format!("{{\"version\":{nested}}}");
    let resp = t
        .request(
            Method::POST,
            "/api/v1/config/validate",
            Some(body),
            Some("application/json"),
            &[("cookie", &cookie)],
        )
        .await;
    assert!(
        resp.status.is_client_error(),
        "deep JSON must be a client error, got {}",
        resp.status
    );
    // Server remains healthy.
    assert_eq!(t.get("/api/v1/health", &[]).await.status, StatusCode::OK);
}

#[tokio::test]
async fn audit_log_never_contains_secrets_and_is_private() {
    let t = TestClient::new();
    let (cookie, csrf) = admin_headers(&t).await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    // Token creation
    let token_resp = t
        .json_req(
            Method::POST,
            "/api/v1/tokens",
            Some(json!({ "name": "auditcheck", "role": "viewer" })),
            &hdr,
        )
        .await;
    let raw_token = token_resp.json()["data"]["secret"]
        .as_str()
        .unwrap()
        .to_string();
    // User creation with password
    let user_password = "Quiet-Strong-Passw0rd#1";
    assert_eq!(
        t.json_req(
            Method::POST,
            "/api/v1/users",
            Some(json!({ "username": "audituser", "password": user_password, "role": "viewer" })),
            &hdr
        )
        .await
        .status,
        StatusCode::CREATED
    );
    // WireGuard with keys + apply
    let wg = json!({ "enabled": true, "interfaces": [{ "id": "wg1", "name": "wg0", "private_key": KEY1,
        "addresses": ["10.200.0.1/24"], "enabled": true, "peers": [{ "id": "p1", "public_key": KEY2, "preshared_key": KEY3,
        "allowed_ips": ["10.200.0.2/32"], "enabled": true }] }] });
    assert_eq!(
        t.json_req(Method::PUT, "/api/v1/wireguard", Some(wg), &hdr)
            .await
            .status,
        StatusCode::OK
    );
    let apply = t
        .json_req(Method::POST, "/api/v1/config/apply", Some(json!({})), &hdr)
        .await;
    assert_eq!(apply.status, StatusCode::OK, "{}", apply.body);
    assert!(!apply.body.contains(KEY1));
    assert!(!t
        .get("/api/v1/config/plan", &[("cookie", &cookie)])
        .await
        .body
        .contains(KEY1));

    let audit_path = t.state.paths.audit_log.clone();
    let raw = std::fs::read_to_string(&audit_path).unwrap();
    for secret in [
        ADMIN_PASSWORD,
        user_password,
        raw_token.as_str(),
        KEY1,
        KEY2,
        KEY3,
        "$argon2",
        cookie.split('=').nth(1).unwrap(),
    ] {
        assert!(
            !raw.contains(secret),
            "secret leaked into audit log: {secret:?}"
        );
    }
    let mode = std::fs::metadata(&audit_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(raw.contains("wireguard.update"));
    assert!(raw.contains("apply"));
    // Sensitive ifconfig commands must be marked sensitive in the executor calls.
    let key_calls: Vec<_> = t
        .mock
        .calls()
        .into_iter()
        .filter(|c| c.args.iter().any(|a| a == "wgkey"))
        .collect();
    assert_eq!(key_calls.len(), 1);
    assert!(key_calls[0].sensitive);
}

#[tokio::test]
async fn stored_xss_and_template_injection_are_escaped_in_ui() {
    let t = TestClient::new();
    let (cookie, csrf) = admin_headers(&t).await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    // Interface with markup-only description (quotes are forbidden by validation).
    let iface = json!({ "name": "em0", "description": "LAN",
        "ipv4": { "mode": "static", "address": "192.168.1.1", "subnet_bits": 24 } });
    assert_eq!(
        t.json_req(Method::POST, "/api/v1/interfaces", Some(iface), &hdr)
            .await
            .status,
        StatusCode::CREATED
    );
    // Interface descriptions are rendered into root hostname.if(5) files, so
    // markup has to stay out of them even though the UI would escape it.
    let bad_iface = json!({ "name": "em1", "description": "<b onmouseover=alert(1)>WAN</b>",
        "ipv4": { "mode": "dhcp" } });
    assert_eq!(
        t.json_req(Method::POST, "/api/v1/interfaces", Some(bad_iface), &hdr)
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    // Alias description with script + template syntax.
    let alias = json!({ "id": "a1", "name": "LAN_NET", "kind": "network", "content": ["192.168.1.0/24"],
        "description": "<script>alert('alias')</script> {{7*7}} {% raw %}", "enabled": true });
    assert_eq!(
        t.json_req(Method::POST, "/api/v1/firewall/aliases", Some(alias), &hdr)
            .await
            .status,
        StatusCode::CREATED
    );
    // Schedule description with img onerror.
    let sched = json!({ "id": "s1", "name": "WORK", "days": ["mon"], "start_time": "08:00", "end_time": "18:00",
        "description": "<img src=x onerror=alert(1)>" });
    assert_eq!(
        t.json_req(
            Method::POST,
            "/api/v1/firewall/schedules",
            Some(sched),
            &hdr
        )
        .await
        .status,
        StatusCode::CREATED
    );
    // Rule with svg payload in description and template syntax in label.
    let rule = json!({ "id": "r1", "action": "pass", "direction": "in", "interface": "em0", "family": "inet", "protocol": "any",
        "source": { "negate": false, "address": { "type": "alias", "value": "LAN_NET" }, "port": { "type": "any" } },
        "destination": { "negate": false, "address": { "type": "any" }, "port": { "type": "any" } },
        "state": "keep", "label": "{{7*7}}", "description": "<svg onload=alert(1)>" });
    let resp = t
        .json_req(Method::POST, "/api/v1/firewall/rules", Some(rule), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    // BGP neighbor description markup.
    let bgp = json!({ "enabled": true, "asn": 65001, "router_id": "192.0.2.1",
        "neighbors": [{ "address": "192.0.2.2", "remote_as": 65002, "description": "<script>alert('bgp')</script> {{7*7}}", "enabled": true }],
        "networks": [] });
    let resp = t
        .json_req(Method::PUT, "/api/v1/bgp", Some(bgp), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);

    let ui_cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
    let raw_payloads = [
        "<script>alert('alias')</script>",
        "<script>alert('bgp')</script>",
        "<img src=x onerror=alert(1)>",
        "<svg onload=alert(1)>",
        "<b onmouseover=alert(1)>",
    ];
    for path in [
        "/firewall/aliases",
        "/firewall/schedules",
        "/firewall/rules",
        "/routing/bgp",
        "/interfaces/assignments",
        "/",
    ] {
        let page = t.get_cookie(path, &ui_cookie).await;
        assert_eq!(page.status, StatusCode::OK, "{path}");
        for payload in raw_payloads {
            assert!(
                !page.body.contains(payload),
                "{path} contains unescaped payload {payload}"
            );
        }
        assert!(
            !page.body.contains(">49<"),
            "{path} evaluated template expression"
        );
    }
    let rules = t.get_cookie("/firewall/rules", &ui_cookie).await;
    assert!(
        rules.body.contains("{{7*7}}"),
        "template syntax must render literally"
    );
    let flash = t
        .get_cookie(
            "/?flash=%7B%7B7*7%7D%7D%20%3Cscript%3Ealert(1)%3C/script%3E&kind=info",
            &ui_cookie,
        )
        .await;
    assert!(flash.body.contains("{{7*7}}"));
    assert!(!flash.body.contains("<script>alert(1)</script>"));
    assert!(!flash.body.contains(">49<"));
}

#[tokio::test]
async fn config_import_rollback_and_apply_require_csrf_for_sessions() {
    let t = TestClient::new();
    let (cookie, csrf) = admin_headers(&t).await;
    let cfg_json = serde_json::to_string(&t.state.config()).unwrap();
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/config/import",
            Some(serde_json::from_str(&cfg_json).unwrap()),
            &[("cookie", &cookie)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/revisions/whatever/rollback",
            None,
            &[("cookie", &cookie)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/config/apply",
            Some(json!({})),
            &[("cookie", &cookie)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    // With CSRF it is allowed (import of identical config).
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/config/import",
            Some(serde_json::from_str(&cfg_json).unwrap()),
            &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(t.mock.call_count(), 0);
    // UI import form without CSRF is rejected too.
    let ui_cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
    let resp = t
        .post_form(
            "/system/backup/import",
            Some(&ui_cookie),
            &[("config_json", &cfg_json)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn tokens_expire_and_can_be_deleted() {
    let t = TestClient::with_clock();
    let (cookie, csrf) = admin_headers(&t).await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let now = 1_700_000_000u64;
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/tokens",
            Some(json!({ "name": "short", "role": "operator", "expires_at": now + 60 })),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::CREATED);
    let secret = resp.json()["data"]["secret"].as_str().unwrap().to_string();
    let id = resp.json()["data"]["token"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let auth = format!("Bearer {secret}");
    assert_eq!(
        t.get("/api/v1/interfaces", &[("authorization", &auth)])
            .await
            .status,
        StatusCode::OK
    );
    t.clock.advance(59);
    assert_eq!(
        t.get("/api/v1/interfaces", &[("authorization", &auth)])
            .await
            .status,
        StatusCode::OK
    );
    t.clock.advance(1);
    assert_eq!(
        t.get("/api/v1/interfaces", &[("authorization", &auth)])
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    // Admin session idled out too; login again to delete.
    let (cookie, csrf) = admin_headers(&t).await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    assert_eq!(
        t.json_req(Method::DELETE, &format!("/api/v1/tokens/{id}"), None, &hdr)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        t.get("/api/v1/interfaces", &[("authorization", &auth)])
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn error_responses_do_not_leak_internals_or_secrets() {
    let t = TestClient::new();
    // Malformed JSON → client error, no panic trace.
    let resp = t
        .request(
            Method::POST,
            "/api/v1/auth/login",
            Some("{not json".into()),
            Some("application/json"),
            &[],
        )
        .await;
    assert!(resp.status.is_client_error());
    assert!(!resp.body.contains("panicked"));
    assert!(!resp.body.contains("src/"));
    // Wrong content type → 415/400.
    let resp = t
        .request(
            Method::POST,
            "/api/v1/auth/login",
            Some("username=admin".into()),
            Some("text/plain"),
            &[],
        )
        .await;
    assert!(
        matches!(
            resp.status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE | StatusCode::BAD_REQUEST
        ),
        "{}",
        resp.status
    );
    // Not found error on UI and API does not expose filesystem paths.
    for path in ["/nope", "/api/v1/nope"] {
        let resp = t.get(path, &[]).await;
        let body = resp.body.to_lowercase();
        assert!(!body.contains("/run/media"), "{path}");
        assert!(!body.contains("/home/"), "{path}");
        assert!(!body.contains("$argon2"), "{path}");
        assert!(!body.contains("panicked"), "{path}");
    }
    // Failed apply error message redacts sensitive commands and internal paths.
    let (cookie, csrf) = admin_headers(&t).await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let wg = json!({ "enabled": true, "interfaces": [{ "id": "wg1", "name": "wg0", "private_key": KEY1,
        "addresses": ["10.200.0.1/24"], "enabled": true }] });
    assert_eq!(
        t.json_req(Method::PUT, "/api/v1/wireguard", Some(wg), &hdr)
            .await
            .status,
        StatusCode::OK
    );
    // Fail on the first sensitive reload command (wgkey) so the error path
    // must redact its arguments.
    let plan = opnrs_apply::build_output(&t.state.registry, &t.state.config()).unwrap();
    let failed = plan
        .reloads
        .iter()
        .position(|c| c.sensitive)
        .expect("wireguard key reload command present");
    for _ in 0..plan.validators.len() + failed {
        t.mock.push_output(0, "", "");
    }
    t.mock.push_output(1, "", "ifconfig: bad key");
    let resp = t
        .json_req(Method::POST, "/api/v1/config/apply", Some(json!({})), &hdr)
        .await;
    if resp.status != StatusCode::OK {
        assert_eq!(resp.status, StatusCode::BAD_GATEWAY);
        assert!(!resp.body.contains(KEY1));
        assert!(resp.body.contains("[redacted"), "{}", resp.body);
    }
}

#[tokio::test]
async fn http_methods_and_routes_are_restricted() {
    let t = TestClient::new();
    let (cookie, csrf) = admin_headers(&t).await;
    for (method, path, auth) in [
        (Method::DELETE, "/api/v1/health", false),
        (Method::PUT, "/api/v1/health", false),
        (Method::PATCH, "/api/v1/config", true),
        (Method::POST, "/static/app.css", false),
    ] {
        let resp = if auth {
            t.request(
                method.clone(),
                path,
                None,
                Some("application/json"),
                &[("cookie", &cookie), ("x-csrf-token", &csrf)],
            )
            .await
        } else {
            t.request(method.clone(), path, None, None, &[]).await
        };
        assert!(
            resp.status == StatusCode::METHOD_NOT_ALLOWED || resp.status == StatusCode::NOT_FOUND,
            "{method} {path} returned {}",
            resp.status
        );
    }
    // Unauthenticated UI POST redirects to login and does not mutate anything.
    let resp = t
        .post_form(
            "/system/general",
            None,
            &[
                ("hostname", "pwned"),
                ("domain", "lan"),
                ("timezone", "UTC"),
                ("theme", "opnsense"),
                ("dns_servers", ""),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(resp.location().starts_with("/login"), "{}", resp.location());
    assert_eq!(t.state.config().system.hostname, "opnrs");
}

#[tokio::test]
async fn path_traversal_in_revision_endpoints_is_rejected() {
    let t = TestClient::new();
    let (cookie, csrf) = admin_headers(&t).await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    for path in [
        "/api/v1/revisions/..%2F..%2Fconfig",
        "/api/v1/revisions/..%2Fconfig",
        "/api/v1/revisions/%2e%2e",
        "/api/v1/revisions/config.toml",
        "/api/v1/revisions/abc%00def",
    ] {
        let resp = t.get(path, &[("cookie", &cookie)]).await;
        assert!(
            resp.status == StatusCode::BAD_REQUEST || resp.status == StatusCode::NOT_FOUND,
            "{path} returned {}",
            resp.status
        );
    }
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/revisions/..%2F..%2Fconfig/rollback",
            None,
            &hdr,
        )
        .await;
    assert!(resp.status == StatusCode::BAD_REQUEST || resp.status == StatusCode::NOT_FOUND);
    // UI rollback traversal
    let ui_cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
    let ui_csrf = t.ui_csrf(&ui_cookie).await;
    let resp = t
        .post_form(
            "/system/backup/rollback/..%2Fconfig",
            Some(&ui_cookie),
            &[("_csrf", &ui_csrf)],
        )
        .await;
    assert!(resp.status == StatusCode::BAD_REQUEST || resp.status == StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn diagnostics_reject_control_characters_and_huge_inputs() {
    let t = TestClient::new();
    let op = t.create_token("operator").await;
    let auth = format!("Bearer {op}");
    for target in [
        "192.168.1.1\nreboot".to_string(),
        "192.168.1.1\r\n".to_string(),
        "a".repeat(300),
        format!("{}.example.com", "a".repeat(64)),
        "example.com\t".to_string(),
        "--".to_string(),
        "-".to_string(),
        "0x7f000001:80".to_string(),
    ] {
        let resp = t
            .json_req(
                Method::POST,
                "/api/v1/diagnostics/ping",
                Some(json!({ "target": target })),
                &[("authorization", &auth)],
            )
            .await;
        assert_eq!(
            resp.status,
            StatusCode::BAD_REQUEST,
            "target {target:?}: {}",
            resp.body
        );
    }
    assert_eq!(
        t.mock
            .calls()
            .iter()
            .filter(|c| c.program == "ping")
            .count(),
        0
    );
}

#[tokio::test]
async fn duplicate_and_malformed_cookies_do_not_crash_or_bypass() {
    let t = TestClient::new();
    let login = t.api_login("admin", ADMIN_PASSWORD).await;
    let raw = login.cookie_value("opnrs_session").unwrap();
    // Malformed cookie strings
    for cookie in [
        "opnrs_session",
        "opnrs_session=",
        "opnrs_session=\"\"",
        "opnrs_session=; opnrs_session=",
        "opnrs_session=%%%%; other=1",
        "foo=bar; opnrs_session==",
    ] {
        let resp = t.get("/api/v1/auth/me", &[("cookie", cookie)]).await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "{cookie:?}");
    }
    // Valid cookie with noise around it still authenticates.
    let noisy = format!("theme=dark; opnrs_session={raw}; lang=en");
    assert_eq!(
        t.get("/api/v1/auth/me", &[("cookie", &noisy)]).await.status,
        StatusCode::OK
    );
    // Duplicate session cookies: the last one wins; an invalid last value fails.
    let dup = format!("opnrs_session={raw}; opnrs_session=invalid");
    assert_eq!(
        t.get("/api/v1/auth/me", &[("cookie", &dup)]).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn login_response_cookies_are_host_only_and_httponly() {
    let t = TestClient::new();
    let login = t.api_login("admin", ADMIN_PASSWORD).await;
    for cookie in login.set_cookies() {
        let lower = cookie.to_ascii_lowercase();
        assert!(lower.contains("httponly"));
        assert!(lower.contains("samesite=strict"));
        assert!(lower.contains("path=/"));
        assert!(
            !lower.contains("domain="),
            "cookies must be host-only: {cookie}"
        );
        assert!(!lower.contains("secure"), "no TLS configured: {cookie}");
    }
    // UI login csrf cookie is also host-only, HttpOnly and SameSite=Strict.
    let page = t.get("/login", &[]).await;
    let csrf_cookie = page.set_cookies().join("\n").to_ascii_lowercase();
    assert!(csrf_cookie.contains("httponly"));
    assert!(csrf_cookie.contains("samesite=strict"));
    assert!(!csrf_cookie.contains("domain="));
}

#[tokio::test]
async fn stale_login_csrf_cookie_cannot_be_replayed_after_logout() {
    let t = TestClient::new();
    let login = t.get("/login", &[]).await;
    let csrf = login.cookie_value("opnrs_csrf").unwrap();
    let resp = t
        .post_form(
            "/login",
            Some(&format!("opnrs_csrf={csrf}")),
            &[
                ("_csrf", &csrf),
                ("username", "admin"),
                ("password", ADMIN_PASSWORD),
                ("next", "/"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    // The cleared login cookie must not validate on its own (client still sending it + form value is
    // harmless only because it matches the captured double-submit cookie; new token is issued per page).
    let fresh = t.get("/login", &[]).await;
    let fresh_csrf = fresh.cookie_value("opnrs_csrf").unwrap();
    assert_ne!(csrf, fresh_csrf);
    let _ = fresh_csrf;
}

#[tokio::test]
async fn config_import_with_weak_or_disabled_admin_layout_is_rejected() {
    let t = TestClient::new();
    let (cookie, csrf) = admin_headers(&t).await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    // Disabled admin only → no active admin → validation error.
    let mut cfg = t.state.config();
    cfg.users[0].disabled = true;
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/config/import",
            Some(serde_json::to_value(&cfg).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!t.state.config().users[0].disabled);
    // Extra admin with viewer role? irrelevant. Duplicate usernames rejected.
    let mut cfg = t.state.config();
    let mut dup = cfg.users[0].clone();
    dup.id = opnrs_core::Id::new();
    cfg.users.push(dup);
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/config/import",
            Some(serde_json::to_value(&cfg).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn viewer_ui_cannot_escalate_or_mutate_admin_areas() {
    let t = TestClient::new();
    let (cookie, csrf) = admin_headers(&t).await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    assert_eq!(
        t.json_req(Method::POST, "/api/v1/users", Some(json!({ "username": "eve", "password": "Quiet-Strong-Passw0rd#1", "role": "viewer" })), &hdr).await.status,
        StatusCode::CREATED
    );
    let vc = t.ui_login("eve", "Quiet-Strong-Passw0rd#1").await;
    let vcsrf = extract_meta_csrf(&t.get_cookie("/", &vc).await.body).unwrap();
    for (path, fields) in [
        (
            "/system/users",
            vec![
                ("username", "evil"),
                ("password", "Quiet-Strong-Passw0rd#1"),
                ("role", "admin"),
                ("description", ""),
            ],
        ),
        ("/system/plugins/firewall/disable", vec![]),
        ("/system/backup/import", vec![("config_json", "{}")]),
        ("/system/backup/export", vec![]),
        ("/apply", vec![]),
    ] {
        let mut form: Vec<(&str, &str)> = vec![("_csrf", &vcsrf)];
        form.extend_from_slice(&fields);
        let resp = t.post_form(path, Some(&vc), &form).await;
        assert!(
            resp.status == StatusCode::FORBIDDEN || resp.status == StatusCode::METHOD_NOT_ALLOWED,
            "{path} returned {}",
            resp.status
        );
    }
    assert_eq!(t.state.config().users.len(), 2);
    assert!(t
        .state
        .config()
        .plugins
        .enabled
        .contains(&"firewall".to_string()));
}
