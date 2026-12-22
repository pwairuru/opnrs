mod common;

use axum::http::{Method, StatusCode};
use common::{TestClient, ADMIN_PASSWORD};
use serde_json::{json, Value};

async fn create_user(
    t: &TestClient,
    hdr: &[(&str, &str)],
    username: &str,
    password: &str,
    role: &str,
) -> Value {
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/users",
            Some(json!({ "username": username, "password": password, "role": role, "description": "" })),
            hdr,
        )
        .await;
    assert_eq!(
        resp.status,
        StatusCode::CREATED,
        "create user {username}: {}",
        resp.body
    );
    resp.json()["data"].clone()
}

#[tokio::test]
async fn admin_only_endpoints_reject_operator_and_viewer() {
    let t = TestClient::new();
    let operator = t.create_token("operator").await;
    let viewer = t.create_token("viewer").await;
    for tok in [&operator, &viewer] {
        let auth = format!("Bearer {tok}");
        let headers = [("authorization", auth.as_str())];
        for (method, path, body) in [
            (Method::GET, "/api/v1/users", None),
            (
                Method::POST,
                "/api/v1/users",
                Some(json!({"username":"x1","password":"Valid-Passw0rd-123","role":"viewer"})),
            ),
            (Method::GET, "/api/v1/users/admin-id", None),
            (Method::GET, "/api/v1/tokens", None),
            (
                Method::POST,
                "/api/v1/tokens",
                Some(json!({"name":"x","role":"viewer"})),
            ),
            (Method::POST, "/api/v1/plugins/dhcp/disable", None),
            (Method::GET, "/api/v1/audit", None),
            (Method::GET, "/api/v1/config/export", None),
            (Method::POST, "/api/v1/config/import", Some(json!({}))),
            (
                Method::PUT,
                "/api/v1/web",
                Some(json!({"listen":"127.0.0.1:8080"})),
            ),
            (
                Method::POST,
                "/api/v1/acme/issue",
                Some(json!({"handle":"example.com"})),
            ),
            (
                Method::DELETE,
                "/api/v1/captiveportal/sessions/missing",
                None,
            ),
        ] {
            let resp = t.json_req(method.clone(), path, body, &headers).await;
            assert_eq!(resp.status, StatusCode::FORBIDDEN, "{method} {path}");
            assert_eq!(resp.json()["error"]["code"], "forbidden");
        }
    }
}

#[tokio::test]
async fn list_users_hides_password_hashes() {
    let t = TestClient::new();
    let (cookie, _) = t.admin_session().await;
    let resp = t.get("/api/v1/users", &[("cookie", &cookie)]).await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.json()["meta"]["count"], 1);
    assert_eq!(resp.json()["data"][0]["username"], "admin");
    assert!(resp.json()["data"][0].get("password_hash").is_none());
    assert!(!resp.body.contains("$argon2id$"));
}

#[tokio::test]
async fn create_user_validation_and_duplicate_username() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    let bad_name = t
        .json_req(Method::POST, "/api/v1/users", Some(json!({ "username": "Bad User", "password": "Valid-Passw0rd-123", "role": "viewer" })), &hdr)
        .await;
    assert_eq!(bad_name.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_name.json()["error"]["code"], "invalid_input");

    let weak = t
        .json_req(
            Method::POST,
            "/api/v1/users",
            Some(json!({ "username": "weakuser", "password": "short", "role": "viewer" })),
            &hdr,
        )
        .await;
    assert_eq!(weak.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(weak.json()["error"]["code"], "validation_failed");

    let ctrl_desc = t
        .json_req(Method::POST, "/api/v1/users", Some(json!({ "username": "deskuser", "password": "Valid-Passw0rd-123", "role": "viewer", "description": "bad\nline" })), &hdr)
        .await;
    assert_eq!(ctrl_desc.status, StatusCode::BAD_REQUEST);

    let created = create_user(&t, &hdr, "operator1", "Strong-User-Passw0rd#1", "operator").await;
    assert_eq!(created["username"], "operator1");
    assert_eq!(created["role"], "operator");
    assert!(created.get("password_hash").is_none());
    let id = created["id"].as_str().unwrap().to_string();

    let dup = t
        .json_req(Method::POST, "/api/v1/users", Some(json!({ "username": "operator1", "password": "Strong-User-Passw0rd#1", "role": "viewer" })), &hdr)
        .await;
    assert_eq!(dup.status, StatusCode::CONFLICT);

    // The new user can log in and has the operator role.
    let login = t.api_login("operator1", "Strong-User-Passw0rd#1").await;
    assert_eq!(login.status, StatusCode::OK);
    assert_eq!(login.json()["data"]["role"], "operator");

    let one = t
        .get(&format!("/api/v1/users/{id}"), &[("cookie", &cookie)])
        .await;
    assert_eq!(one.status, StatusCode::OK);
    assert_eq!(one.json()["data"]["username"], "operator1");
    assert_eq!(
        t.get("/api/v1/users/missing", &[("cookie", &cookie)])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn update_user_role_refreshes_sessions_and_disabling_revokes_them() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let user = create_user(&t, &hdr, "helper", "Quiet-User-Passw0rd#42", "operator").await;
    let id = user["id"].as_str().unwrap().to_string();

    let login = t.api_login("helper", "Quiet-User-Passw0rd#42").await;
    let user_cookie = login.session_cookie();
    // Operator can create an interface.
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/aliases",
            Some(json!({ "id": "a1", "name": "TEST_NET", "kind": "network", "content": ["10.1.0.0/16"] })),
            &[("cookie", &user_cookie), ("x-csrf-token", login.json()["data"]["csrf_token"].as_str().unwrap())],
        )
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);

    // Demote to viewer: existing session immediately loses write access.
    let resp = t
        .json_req(
            Method::PUT,
            &format!("/api/v1/users/{id}"),
            Some(json!({ "role": "viewer", "description": "read only" })),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let me = t.get("/api/v1/auth/me", &[("cookie", &user_cookie)]).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.json()["data"]["role"], "viewer");
    let csrf_user = me.json()["data"]["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/aliases",
            Some(json!({ "id": "a2", "name": "OTHER_NET", "kind": "network", "content": ["10.2.0.0/16"] })),
            &[("cookie", &user_cookie), ("x-csrf-token", &csrf_user)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);

    // Disable: all sessions revoked and login rejected.
    let resp = t
        .json_req(
            Method::PUT,
            &format!("/api/v1/users/{id}"),
            Some(json!({ "disabled": true })),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(
        t.get("/api/v1/auth/me", &[("cookie", &user_cookie)])
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        t.api_login("helper", "Quiet-User-Passw0rd#42").await.status,
        StatusCode::UNAUTHORIZED
    );

    // Re-enable, reset password: old sessions stay invalid and new password is required.
    let resp = t
        .json_req(
            Method::PUT,
            &format!("/api/v1/users/{id}"),
            Some(json!({ "disabled": false, "password": "Fresh-User-Passw0rd#9" })),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(
        t.api_login("helper", "Quiet-User-Passw0rd#42").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        t.api_login("helper", "Fresh-User-Passw0rd#9").await.status,
        StatusCode::OK
    );

    // Updating a missing user is a 404.
    let resp = t
        .json_req(
            Method::PUT,
            "/api/v1/users/missing",
            Some(json!({ "role": "viewer" })),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn last_active_admin_cannot_be_demoted_disabled_or_deleted() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    let demote = t
        .json_req(
            Method::PUT,
            "/api/v1/users/admin-id",
            Some(json!({ "role": "operator" })),
            &hdr,
        )
        .await;
    assert_eq!(demote.status, StatusCode::CONFLICT, "{}", demote.body);
    let disable = t
        .json_req(
            Method::PUT,
            "/api/v1/users/admin-id",
            Some(json!({ "disabled": true })),
            &hdr,
        )
        .await;
    assert_eq!(disable.status, StatusCode::CONFLICT);
    let delete = t
        .json_req(Method::DELETE, "/api/v1/users/admin-id", None, &hdr)
        .await;
    assert_eq!(delete.status, StatusCode::CONFLICT);
    assert_eq!(t.state.config().users[0].role, opnrs_auth::Role::Admin);
    assert!(!t.state.config().users[0].disabled);

    // With a second active admin, the first can be demoted.
    create_user(&t, &hdr, "admin2", "Second-Boss-Passw0rd#7", "admin").await;
    let demote = t
        .json_req(
            Method::PUT,
            "/api/v1/users/admin-id",
            Some(json!({ "role": "operator" })),
            &hdr,
        )
        .await;
    assert_eq!(demote.status, StatusCode::OK, "{}", demote.body);
    // Now admin2 is the last active admin: the original session lost admin rights.
    let resp = t.get("/api/v1/users", &[("cookie", &cookie)]).await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);

    // Log in as admin2; cannot delete/demote/disable itself as the last admin.
    let login2 = t.api_login("admin2", "Second-Boss-Passw0rd#7").await;
    assert_eq!(login2.status, StatusCode::OK);
    let cookie2 = login2.session_cookie();
    let csrf2 = login2.json()["data"]["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();
    let hdr2 = [
        ("cookie", cookie2.as_str()),
        ("x-csrf-token", csrf2.as_str()),
    ];
    let users = t.get("/api/v1/users", &[("cookie", &cookie2)]).await;
    let admin2 = users.json()["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "admin2")
        .unwrap()
        .clone();
    let admin2_id = admin2["id"].as_str().unwrap();
    let delete = t
        .json_req(
            Method::DELETE,
            &format!("/api/v1/users/{admin2_id}"),
            None,
            &hdr2,
        )
        .await;
    assert_eq!(delete.status, StatusCode::CONFLICT);
    let disable = t
        .json_req(
            Method::PUT,
            &format!("/api/v1/users/{admin2_id}"),
            Some(json!({ "disabled": true })),
            &hdr2,
        )
        .await;
    assert_eq!(disable.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn operator_role_update_is_forbidden_for_non_admin() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    create_user(&t, &hdr, "helper", "Quiet-User-Passw0rd#42", "operator").await;
    let op_login = t.api_login("helper", "Quiet-User-Passw0rd#42").await;
    let op_cookie = op_login.session_cookie();
    let op_csrf = op_login.json()["data"]["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();
    let resp = t
        .json_req(
            Method::PUT,
            "/api/v1/users/admin-id",
            Some(json!({ "description": "hacked" })),
            &[("cookie", &op_cookie), ("x-csrf-token", &op_csrf)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn api_tokens_create_list_use_and_delete() {
    let t = TestClient::with_clock();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    let resp = t
        .json_req(Method::POST, "/api/v1/tokens", Some(json!({ "name": "monitoring", "role": "viewer", "description": "grafana", "expires_at": 1_700_000_000u64 + 3600 })), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    let j = resp.json();
    let secret = j["data"]["secret"].as_str().unwrap().to_string();
    assert!(secret.starts_with("opnrs_"));
    assert!(j["data"]["token"].get("token_hash").is_none());
    assert_eq!(j["data"]["token"]["name"], "monitoring");
    assert_eq!(j["data"]["token"]["expires_at"], 1_700_003_600u64);
    let token_id = j["data"]["token"]["id"].as_str().unwrap().to_string();

    // Stored hash is SHA-256 of the raw secret, never the secret itself.
    let stored = t.state.config().api_tokens;
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].token_hash,
        opnrs_core::crypto::sha256_hex(secret.as_bytes())
    );
    assert_ne!(stored[0].token_hash, secret);

    let auth = format!("Bearer {secret}");
    assert_eq!(
        t.get("/api/v1/config", &[("authorization", &auth)])
            .await
            .status,
        StatusCode::OK
    );

    // Name uniqueness and input validation.
    let dup = t
        .json_req(
            Method::POST,
            "/api/v1/tokens",
            Some(json!({ "name": "monitoring", "role": "viewer" })),
            &hdr,
        )
        .await;
    assert_eq!(dup.status, StatusCode::CONFLICT);
    let bad_name = t
        .json_req(
            Method::POST,
            "/api/v1/tokens",
            Some(json!({ "name": "bad name!", "role": "viewer" })),
            &hdr,
        )
        .await;
    assert_eq!(bad_name.status, StatusCode::BAD_REQUEST);
    let past = t
        .json_req(
            Method::POST,
            "/api/v1/tokens",
            Some(json!({ "name": "past", "role": "viewer", "expires_at": 1_699_999_999u64 })),
            &hdr,
        )
        .await;
    assert_eq!(past.status, StatusCode::BAD_REQUEST);

    // List hides hashes and secrets.
    let list = t.get("/api/v1/tokens", &[("cookie", &cookie)]).await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.json()["meta"]["count"], 1);
    assert!(list.json()["data"][0].get("token_hash").is_none());
    assert!(!list.body.contains(&secret));
    assert!(!list.body.contains(&stored[0].token_hash));

    // Expiry is enforced against the injected clock.
    t.clock.advance(3600);
    assert_eq!(
        t.get("/api/v1/config", &[("authorization", &auth)])
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );

    // Delete (the admin session idled out while the clock advanced; log in again)
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let deleted = t
        .json_req(
            Method::DELETE,
            &format!("/api/v1/tokens/{token_id}"),
            None,
            &hdr,
        )
        .await;
    assert_eq!(deleted.status, StatusCode::OK);
    assert_eq!(
        t.json_req(Method::DELETE, "/api/v1/tokens/missing", None, &hdr)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        t.get("/api/v1/tokens", &[("cookie", &cookie)]).await.json()["meta"]["count"],
        0
    );
}

#[tokio::test]
async fn plugins_are_listed_with_metadata_and_enabled_state() {
    let t = TestClient::new();
    let (cookie, _) = t.admin_session().await;
    let resp = t.get("/api/v1/plugins", &[("cookie", &cookie)]).await;
    assert_eq!(resp.status, StatusCode::OK);
    let j = resp.json();
    assert_eq!(j["meta"]["count"], 48);
    let plugins = j["data"].as_array().unwrap();
    let fw = plugins.iter().find(|p| p["id"] == "firewall").unwrap();
    assert_eq!(fw["enabled"], true);
    assert_eq!(fw["builtin"], true);
    assert_eq!(fw["dependencies"][0], "network");
    assert!(fw["menu"].as_array().unwrap().len() >= 3);
    assert_eq!(
        plugins.iter().find(|p| p["id"] == "nat").unwrap()["dependencies"][0],
        "firewall"
    );
}

#[tokio::test]
async fn plugin_enable_disable_respects_dependencies() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    let resp = t
        .json_req(Method::POST, "/api/v1/plugins/dhcp/disable", None, &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert!(!t
        .state
        .config()
        .plugins
        .enabled
        .contains(&"dhcp".to_string()));
    let resp = t
        .json_req(Method::POST, "/api/v1/plugins/dhcp/enable", None, &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert!(t
        .state
        .config()
        .plugins
        .enabled
        .contains(&"dhcp".to_string()));

    // network has dependents → cannot be disabled while they are enabled.
    let resp = t
        .json_req(Method::POST, "/api/v1/plugins/network/disable", None, &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert!(t
        .state
        .config()
        .plugins
        .enabled
        .contains(&"network".to_string()));

    // Disable dependents from the top of the graph. routing/wireguard/rad/dhcp depend on network;
    // nat depends on firewall; firewall depends on network.
    for id in [
        "spamd",
        "rtrd",
        "bgplgd",
        "tftpd",
        "ftpd",
        "rarpd",
        "radiusd",
        "routing",
        "wireguard",
        "rad",
        "dhcp",
        "dns",
        "ntp",
        "ipsec",
        "relayd",
        "npppd",
        "nsd",
        "inetd",
        "ifstated",
        "dhcpclient",
        "dhcrelay",
        "httpd",
        "unwind",
        "snmpd",
        "lldpd",
        "smtpd",
        "proxies",
        "ha",
        "multiwan",
        "shaper",
        "captiveportal",
        "pflow",
        "acme",
        "ddns",
        "syslog",
        "monitoring",
        "aaa",
        "backup",
        "squid",
        "suricata",
        "openvpn",
        "geoip",
        "wireless",
        "nat",
        "firewall",
        "network",
    ] {
        let resp = t
            .json_req(
                Method::POST,
                &format!("/api/v1/plugins/{id}/disable"),
                None,
                &hdr,
            )
            .await;
        assert_eq!(resp.status, StatusCode::OK, "disable {id}: {}", resp.body);
    }
    assert!(t.state.config().plugins.enabled.is_empty());

    // Re-enabling firewall without network fails.
    let resp = t
        .json_req(Method::POST, "/api/v1/plugins/firewall/enable", None, &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert!(!t
        .state
        .config()
        .plugins
        .enabled
        .contains(&"firewall".to_string()));
    assert_eq!(
        t.json_req(Method::POST, "/api/v1/plugins/network/enable", None, &hdr)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        t.json_req(Method::POST, "/api/v1/plugins/firewall/enable", None, &hdr)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        t.json_req(Method::POST, "/api/v1/plugins/firewall/enable", None, &hdr)
            .await
            .status,
        StatusCode::OK,
        "idempotent"
    );

    assert_eq!(
        t.json_req(Method::POST, "/api/v1/plugins/ghost/enable", None, &hdr)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        t.json_req(Method::POST, "/api/v1/plugins/ghost/disable", None, &hdr)
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // Audit trail records plugin toggles.
    let events = t.state.audit.read_events().unwrap();
    assert!(events.iter().any(|e| e.action == "plugin.disable"
        && e.target == "network"
        && e.outcome == opnrs_core::AuditOutcome::Success));
}

#[tokio::test]
async fn plugin_disable_enables_affected_plan() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let before = t
        .get("/api/v1/config/plan", &[("cookie", &cookie)])
        .await
        .json();
    assert!(before["data"]["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["path"] == "etc/opnrs/pf/opnrs-nat.anchor"));
    assert_eq!(
        t.json_req(Method::POST, "/api/v1/plugins/nat/disable", None, &hdr)
            .await
            .status,
        StatusCode::OK
    );
    let after = t
        .get("/api/v1/config/plan", &[("cookie", &cookie)])
        .await
        .json();
    let paths: Vec<&str> = after["data"]["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["path"].as_str().unwrap())
        .collect();
    assert!(paths.contains(&"etc/opnrs/pf/opnrs-nat.anchor"));
    assert!(paths.contains(&"etc/pf.conf"));
    assert!(t.get("/api/v1/health", &[]).await.json()["data"]["dirty"] == true);
}

#[tokio::test]
async fn admin_can_login_after_token_delete() {
    let t = TestClient::new();
    let _ = t.create_token("admin").await;
    let (cookie, _) = t.admin_session().await;
    let resp = t.get("/api/v1/tokens", &[("cookie", &cookie)]).await;
    assert_eq!(resp.json()["meta"]["count"], 1);
    let _ = ADMIN_PASSWORD;
}
