mod common;

use axum::http::{Method, StatusCode};
use common::{TestClient, ADMIN_PASSWORD};
use opnrs_auth::Role;
use serde_json::json;

#[tokio::test]
async fn totp_login_flow_api_and_ui() {
    let t = TestClient::new();
    let admin = t.create_token("admin").await;
    let admin_auth = format!("Bearer {admin}");
    let created = t
        .json_req(
            Method::POST,
            "/api/v1/users",
            Some(json!({
                "username": "otpuser",
                "password": "Otp-User-Password-2026!",
                "role": "operator",
                "description": "totp test"
            })),
            &[("authorization", &admin_auth)],
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let uid = created.json()["data"]["id"].as_str().unwrap().to_string();

    let enabled = t
        .json_req(
            Method::POST,
            &format!("/api/v1/users/{uid}/totp/enable"),
            None,
            &[("authorization", &admin_auth)],
        )
        .await;
    assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.body);
    let j = enabled.json();
    let secret = j["data"]["secret"].as_str().unwrap().to_string();
    assert!(j["data"]["otpauth_uri"]
        .as_str()
        .unwrap()
        .starts_with("otpauth://totp/"));
    assert_eq!(j["data"]["confirmation_required"], true);
    assert_eq!(j["data"]["totp_enabled"], false);
    // User view exposes only the enabled flag, not the secret.
    let listed = t
        .get("/api/v1/users", &[("authorization", &admin_auth)])
        .await;
    let otp_view = listed.json()["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "otpuser")
        .cloned()
        .expect("otpuser in user list");
    assert_eq!(otp_view["totp_enabled"], false);
    assert!(!listed.body.contains(&secret));
    let now = opnrs_auth::Clock::now_unix(t.clock.as_ref());
    let confirm_code =
        opnrs_auth::totp_code(&secret, now, 30, 6, opnrs_auth::TotpAlgorithm::Sha1).unwrap();
    let confirmed = t
        .json_req(
            Method::POST,
            &format!("/api/v1/users/{uid}/totp/confirm"),
            Some(json!({ "code": confirm_code })),
            &[("authorization", &admin_auth)],
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{}", confirmed.body);
    assert_eq!(confirmed.json()["data"]["totp_enabled"], true);
    let listed = t
        .get("/api/v1/users", &[("authorization", &admin_auth)])
        .await;
    assert!(!listed.body.contains(&secret));
    let otp_view = listed.json()["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "otpuser")
        .cloned()
        .expect("otpuser in user list");
    assert_eq!(otp_view["totp_enabled"], true);
    // Full config responses redact TOTP seeds.
    let cfg = t
        .get("/api/v1/config", &[("authorization", &admin_auth)])
        .await;
    assert!(
        !cfg.body.contains(&secret),
        "TOTP secret leaked in config: {}",
        cfg.body
    );

    // Password alone -> otp_required.
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/auth/login",
            Some(json!({"username": "otpuser", "password": "Otp-User-Password-2026!"})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.json()["error"]["code"], "otp_required");

    // Wrong code rejected.
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/auth/login",
            Some(json!({"username": "otpuser", "password": "Otp-User-Password-2026!", "otp": "000000"})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.json()["error"]["code"], "unauthorized");

    t.clock.advance(30);
    let now = opnrs_auth::Clock::now_unix(t.clock.as_ref());
    let code = opnrs_auth::totp_code(&secret, now, 30, 6, opnrs_auth::TotpAlgorithm::Sha1).unwrap();
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/auth/login",
            Some(
                json!({"username": "otpuser", "password": "Otp-User-Password-2026!", "otp": code}),
            ),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let cookie = r.session_cookie();
    let me = t.get("/api/v1/auth/me", &[("cookie", &cookie)]).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.json()["data"]["role"], "operator");

    // UI login with TOTP: first without code shows prompt, then with code succeeds.
    let login = t.get("/login", &[]).await;
    let csrf = login.cookie_value("opnrs_csrf").unwrap();
    let cookie_hdr = format!("opnrs_csrf={csrf}");
    let r = t
        .post_form(
            "/login",
            Some(&cookie_hdr),
            &[
                ("_csrf", &csrf),
                ("username", "otpuser"),
                ("password", "Otp-User-Password-2026!"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.body.contains("Enter your authenticator code."));
    t.clock.advance(30);
    let ui_now = opnrs_auth::Clock::now_unix(t.clock.as_ref());
    let ui_code =
        opnrs_auth::totp_code(&secret, ui_now, 30, 6, opnrs_auth::TotpAlgorithm::Sha1).unwrap();
    let r = t
        .post_form(
            "/login",
            Some(&cookie_hdr),
            &[
                ("_csrf", &csrf),
                ("username", "otpuser"),
                ("password", "Otp-User-Password-2026!"),
                ("otp", &ui_code),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(r
        .set_cookies()
        .iter()
        .any(|c| c.starts_with("opnrs_session=")));

    // Disable TOTP -> password-only login works again.
    let disabled = t
        .json_req(
            Method::POST,
            &format!("/api/v1/users/{uid}/totp/disable"),
            None,
            &[("authorization", &admin_auth)],
        )
        .await;
    assert_eq!(disabled.status, StatusCode::OK);
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/auth/login",
            Some(json!({"username": "otpuser", "password": "Otp-User-Password-2026!"})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn external_session_authenticates_without_local_user() {
    let t = TestClient::new();
    t.state
        .mutate_config("admin", "aaa.test", "aaa", None, |cfg| {
            cfg.aaa.enabled = true;
            cfg.aaa.ldap = Some(opnrs_auth::LdapConfig {
                enabled: true,
                url: "ldaps://ldap.example.test:636".into(),
                base_dn: "dc=example,dc=test".into(),
                verify_tls: true,
                ..opnrs_auth::LdapConfig::default()
            });
            Ok(())
        })
        .unwrap();
    let session = t
        .state
        .sessions
        .create_external("directory-admin@example.test", Role::Operator)
        .unwrap();
    let cookie = format!("opnrs_session={}", session.token);
    let me = t.get("/api/v1/auth/me", &[("cookie", &cookie)]).await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.body);
    let j = me.json();
    assert_eq!(j["data"]["username"], "directory-admin@example.test");
    assert_eq!(j["data"]["role"], "operator");
    // Write access works for operator external session and does not need a local user.
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/system",
            Some(json!({
                "hostname": "external-test",
                "domain": "home.arpa",
                "timezone": "UTC",
                "dns_servers": []
            })),
            &[
                ("cookie", &cookie),
                ("x-csrf-token", &session.session.csrf_token),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // Viewer-like external user cannot write.
    let viewer = t
        .state
        .sessions
        .create_external("viewer@example.test", Role::Viewer)
        .unwrap();
    let vc = format!("opnrs_session={}", viewer.token);
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/system",
            Some(json!({"hostname":"x","domain":"home.arpa","timezone":"UTC","dns_servers":[]})),
            &[
                ("cookie", &vc),
                ("x-csrf-token", &viewer.session.csrf_token),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn aaa_config_api_redacts_secrets_and_validates_backend() {
    let t = TestClient::new();
    let admin = t.create_token("admin").await;
    let auth = format!("Bearer {admin}");
    let r = t.get("/api/v1/auth/aaa", &[("authorization", &auth)]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["data"]["enabled"], false);

    // Configure LDAP and RADIUS with secrets.
    let payload = json!({
        "enabled": true,
        "ldap": {
            "enabled": true,
            "url": "ldaps://127.0.0.1:13890",
            "bind_dn": "cn=admin,dc=example,dc=test",
            "bind_password": "Ldap-Secret-Password",
            "base_dn": "dc=example,dc=test",
            "user_filter": "(uid={username})"
        },
        "radius": {
            "enabled": true,
            "server": "127.0.0.1",
            "port": 11812,
            "secret": "Radius-Shared-Secret"
        },
        "fallback_to_local": true,
        "default_external_role": "viewer",
        "group_role_mappings": [{"attribute_value": "ops-admins", "role": "admin"}]
    });
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/auth/aaa",
            Some(payload.clone()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(!r.body.contains("Ldap-Secret-Password"));
    assert!(!r.body.contains("Radius-Shared-Secret"));
    assert_eq!(r.json()["data"]["ldap"]["bind_password"], "[redacted]");

    // GET redacts secrets too.
    let r = t.get("/api/v1/auth/aaa", &[("authorization", &auth)]).await;
    assert!(!r.body.contains("Ldap-Secret-Password"));
    let stored = t.state.config().aaa;
    assert_eq!(
        stored.ldap.unwrap().bind_password.as_deref(),
        Some("Ldap-Secret-Password")
    );
    assert_eq!(stored.radius.unwrap().secret, "Radius-Shared-Secret");

    // Put with placeholders keeps existing secrets.
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/auth/aaa",
            Some(payload.clone()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        t.state.config().aaa.radius.unwrap().secret,
        "Radius-Shared-Secret"
    );

    // Invalid config rejected with validation details.
    let mut invalid = payload.clone();
    invalid["ldap"]["user_filter"] = json!("no-placeholder");
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/auth/aaa",
            Some(invalid),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!r.body.contains("Ldap-Secret-Password"));

    // Non-admin cannot modify AAA.
    let op = t.create_token("operator").await;
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/auth/aaa",
            Some(payload.clone()),
            &[("authorization", &format!("Bearer {op}"))],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // Local fallback still works while external backends are unreachable.
    let r = t.api_login("admin", ADMIN_PASSWORD).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn global_limiter_applies_to_external_aaa_attempts() {
    let t = TestClient::with_clock();
    t.state
        .mutate_config("test", "test.aaa", "aaa", None, |cfg| {
            cfg.aaa.enabled = true;
            cfg.aaa.fallback_to_local = false;
            Ok(())
        })
        .unwrap();
    for _ in 0..200 {
        t.state.login_global_limiter.record_failure("global:login");
    }
    let r = t.api_login("external-ghost", "Wrong-Password-000").await;
    assert_eq!(
        r.status,
        StatusCode::TOO_MANY_REQUESTS,
        "AAA attempts must be throttled by the global limiter: {}",
        r.body
    );
}
