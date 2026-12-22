mod common;

use axum::http::{Method, StatusCode};
use common::{base_config, Resp, TestClient, ADMIN_PASSWORD};
use opnrs_config::Config;
use opnrs_services::squid::{hash_proxy_password, ProxyUser};
use opnrs_web::state::REDACTED;
use serde_json::json;

fn squid_client(extra: impl FnOnce(&mut Config)) -> TestClient {
    let hasher = opnrs_auth::PasswordHasher::testing();
    let mut cfg = base_config(&hasher);
    if !cfg.plugins.enabled.iter().any(|p| p == "squid") {
        cfg.plugins.enabled.push("squid".into());
    }
    cfg.squid.enabled = true;
    extra(&mut cfg);
    TestClient::from_config(cfg, hasher)
}

struct Ui {
    t: TestClient,
    cookie: String,
    csrf: String,
}

impl Ui {
    async fn admin_with(t: TestClient) -> Self {
        let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
        let csrf = t.ui_csrf(&cookie).await;
        Ui { t, cookie, csrf }
    }

    async fn post(&self, path: &str, fields: &[(&str, &str)]) -> Resp {
        let mut form: Vec<(&str, &str)> = vec![("_csrf", &self.csrf)];
        form.extend_from_slice(fields);
        self.t.post_form(path, Some(&self.cookie), &form).await
    }

    async fn get(&self, path: &str) -> Resp {
        self.t.get_cookie(path, &self.cookie).await
    }
}

fn proxy_user(username: &str, password: &str, groups: &[&str]) -> ProxyUser {
    ProxyUser {
        username: username.to_string(),
        password_hash: hash_proxy_password(password),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        description: String::new(),
    }
}

#[tokio::test]
async fn squid_api_redacts_and_preserves_proxy_password_hashes() {
    let alice = proxy_user("alice", "Initial-Pass-1", &["staff"]);
    let initial_hash = alice.password_hash.clone();
    let t = squid_client(move |cfg| {
        cfg.squid.proxy_users.push(alice);
    });
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let auth = [("cookie", cookie.as_str())];

    let get = t.get("/api/v1/squid", &auth).await;
    assert_eq!(get.status, StatusCode::OK, "{}", get.body);
    let data = get.json()["data"].clone();
    assert_eq!(data["proxy_users"][0]["username"], "alice");
    assert_eq!(data["proxy_users"][0]["password_hash"], REDACTED);
    assert!(!get.body.contains(&initial_hash));
    assert!(!get.body.contains("Initial-Pass-1"));

    // Round trip with the redacted placeholder restores the stored hash.
    let roundtrip = t
        .json_req(Method::PUT, "/api/v1/squid", Some(data.clone()), &hdr)
        .await;
    assert_eq!(roundtrip.status, StatusCode::OK, "{}", roundtrip.body);
    assert!(!roundtrip.body.contains(&initial_hash));
    assert_eq!(
        roundtrip.json()["data"]["proxy_users"][0]["password_hash"],
        REDACTED
    );
    assert_eq!(
        t.state.config().squid.proxy_users[0].password_hash,
        initial_hash
    );

    // A redacted placeholder for a new user is cleared and rejected.
    let mut bad = data.clone();
    bad["proxy_users"].as_array_mut().unwrap().push(json!({
        "username": "bob",
        "password_hash": REDACTED,
        "groups": [],
        "description": ""
    }));
    let rejected = t
        .json_req(Method::PUT, "/api/v1/squid", Some(bad), &hdr)
        .await;
    assert_eq!(
        rejected.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        rejected.body
    );
    assert_eq!(t.state.config().squid.proxy_users.len(), 1);

    // A real hash for a new user is accepted.
    let bob_hash = hash_proxy_password("Bob-Pass-2");
    let mut good = data.clone();
    good["proxy_users"].as_array_mut().unwrap().push(json!({
        "username": "bob",
        "password_hash": bob_hash,
        "groups": ["guests"],
        "description": "Bob"
    }));
    let accepted = t
        .json_req(Method::PUT, "/api/v1/squid", Some(good), &hdr)
        .await;
    assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.body);
    assert!(!accepted.body.contains(&bob_hash));
    assert!(!accepted.body.contains(&initial_hash));
    assert_eq!(
        accepted.json()["data"]["proxy_users"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        accepted.json()["data"]["proxy_users"][1]["password_hash"],
        REDACTED
    );
    let stored = t.state.config().squid.proxy_users;
    assert_eq!(stored[0].password_hash, initial_hash);
    assert_eq!(stored[1].password_hash, bob_hash);

    // Rendering emits auth_param lines and the squid_users helper database.
    let rendered = t
        .state
        .registry
        .render_all(&t.state.config())
        .expect("render squid config");
    let squid_conf = rendered
        .artifacts
        .iter()
        .find(|a| a.path == "etc/opnrs/squid.conf")
        .expect("squid.conf artifact");
    let conf_text = String::from_utf8_lossy(&squid_conf.content);
    assert!(conf_text.contains("auth_param basic program"));
    assert!(conf_text.contains("auth_param basic realm"));
    let users = rendered
        .artifacts
        .iter()
        .find(|a| a.path == "etc/opnrs/squid_users")
        .expect("squid_users artifact");
    let users_text = String::from_utf8_lossy(&users.content);
    assert!(users_text.contains(&format!("alice:{initial_hash}")));
    assert!(users_text.contains(&format!("bob:{bob_hash}")));
}

#[tokio::test]
async fn squid_ui_proxy_users_delay_pools_and_ssl_bump_settings() {
    let ui = Ui::admin_with(squid_client(|_| {})).await;

    let page = ui.get("/services/squid").await;
    assert_eq!(page.status, StatusCode::OK);
    for needle in [
        "action=\"/services/squid/proxy-users\"",
        "action=\"/services/squid/delay-pools\"",
        "name=\"auth_realm\"",
        "name=\"auth_children\"",
        "name=\"ssl_bump_enabled\"",
        "name=\"ssl_bump_ca_cert_path\"",
        "name=\"ssl_bump_ca_key_path\"",
        "name=\"ssl_bump_port\"",
        "name=\"ssl_bump_no_bump_domains\"",
        "name=\"transparent_https_interfaces\"",
        "SSL Bump",
        "Delay Pools",
    ] {
        assert!(page.body.contains(needle), "missing {needle}");
    }

    // Create a proxy user; only the APR1-MD5 crypt hash is stored and the page
    // never displays the password or hash.
    let resp = ui
        .post(
            "/services/squid/proxy-users",
            &[
                ("username", "carol"),
                ("password", "Carol-Password-1"),
                ("groups", "staff, guests"),
                ("description", "Carol user"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert!(
        resp.location().contains("kind=success"),
        "{}",
        resp.location()
    );
    let users = ui.t.state.config().squid.proxy_users;
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].username, "carol");
    assert!(users[0].password_hash.starts_with("$apr1$"));
    assert_ne!(users[0].password_hash, "Carol-Password-1");
    assert!(!users[0].password_hash.contains("Carol-Password-1"));
    assert_eq!(users[0].groups, vec!["staff", "guests"]);
    let carol_hash = users[0].password_hash.clone();

    let page = ui.get("/services/squid").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("carol"));
    assert!(page.body.contains("staff, guests"));
    assert!(page.body.contains(">set<"));
    assert!(!page.body.contains("Carol-Password-1"));
    assert!(!page.body.contains(&carol_hash));

    // Updating an existing user with a blank password keeps the old hash.
    let resp = ui
        .post(
            "/services/squid/proxy-users",
            &[
                ("username", "carol"),
                ("password", ""),
                ("groups", "staff"),
                ("description", "Updated"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let users = ui.t.state.config().squid.proxy_users;
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].password_hash, carol_hash);
    assert_eq!(users[0].groups, vec!["staff"]);
    assert_eq!(users[0].description, "Updated");

    // A new user without a password is rejected.
    let resp = ui
        .post(
            "/services/squid/proxy-users",
            &[
                ("username", "dave"),
                ("password", ""),
                ("groups", ""),
                ("description", ""),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST);
    assert_eq!(ui.t.state.config().squid.proxy_users.len(), 1);

    // Delay pool create, update, validation rejection and delete.
    let resp = ui
        .post(
            "/services/squid/delay-pools",
            &[
                ("name", "slow"),
                ("scope", "all"),
                ("max_kbit", "2000"),
                ("restore_kbit", "500"),
                ("enabled", "1"),
                ("description", "slow lane"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let pools = ui.t.state.config().squid.delay_pools;
    assert_eq!(pools.len(), 1);
    assert_eq!(pools[0].name, "slow");
    assert_eq!(pools[0].max_kbit, 2000);
    assert_eq!(pools[0].restore_kbit, 500);
    assert!(!pools[0].per_user);
    assert_eq!(pools[0].scope, opnrs_services::squid::DelayPoolScope::All);

    let resp = ui
        .post(
            "/services/squid/delay-pools",
            &[
                ("name", "slow"),
                ("scope", "authenticated"),
                ("per_user", "1"),
                ("max_kbit", "3000"),
                ("restore_kbit", "1000"),
                ("enabled", "1"),
                ("description", "per user"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let pools = ui.t.state.config().squid.delay_pools;
    assert_eq!(pools.len(), 1);
    assert_eq!(pools[0].max_kbit, 3000);
    assert_eq!(pools[0].restore_kbit, 1000);
    assert!(pools[0].per_user);
    assert_eq!(
        pools[0].scope,
        opnrs_services::squid::DelayPoolScope::Authenticated
    );

    let bad = ui
        .post(
            "/services/squid/delay-pools",
            &[
                ("name", "bad"),
                ("scope", "all"),
                ("max_kbit", "1000"),
                ("restore_kbit", "5000"),
                ("enabled", "1"),
                ("description", ""),
            ],
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(ui.t.state.config().squid.delay_pools.len(), 1);

    // SSL bump, authentication and transparent HTTPS settings are saved while
    // existing proxy users and delay pools are preserved.
    let resp = ui
        .post(
            "/services/squid/settings",
            &[
                ("enabled", "1"),
                ("listen_port", "3128"),
                ("listen_address", "127.0.0.1"),
                ("allowed_networks", "192.168.0.0/16"),
                ("blocked_domains", ""),
                ("cache_enabled", "1"),
                ("cache_mem_mb", "64"),
                ("cache_dir_mb", "256"),
                ("max_object_mb", "32"),
                ("transparent_interfaces", ""),
                ("dns_nameservers", ""),
                ("description", "proxy"),
                ("auth_realm", "Corp Proxy"),
                ("auth_children", "8"),
                ("ssl_bump_enabled", "1"),
                ("ssl_bump_ca_cert_path", "/etc/ssl/opnrs/bump-ca.crt"),
                ("ssl_bump_ca_key_path", "/etc/ssl/opnrs/bump-ca.key"),
                ("ssl_bump_no_bump_domains", "bank.example\nhealth.example"),
                ("ssl_bump_port", "3130"),
                ("transparent_https_interfaces", "em0"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let squid = ui.t.state.config().squid;
    assert_eq!(squid.auth_realm, "Corp Proxy");
    assert_eq!(squid.auth_children, 8);
    assert!(squid.ssl_bump.enabled);
    assert_eq!(
        squid.ssl_bump.ca_cert_path.as_deref(),
        Some("/etc/ssl/opnrs/bump-ca.crt")
    );
    assert_eq!(
        squid.ssl_bump.ca_key_path.as_deref(),
        Some("/etc/ssl/opnrs/bump-ca.key")
    );
    assert_eq!(
        squid.ssl_bump.no_bump_domains,
        vec!["bank.example", "health.example"]
    );
    assert_eq!(squid.ssl_bump_port, 3130);
    assert_eq!(squid.transparent_https_interfaces, vec!["em0"]);
    assert_eq!(squid.proxy_users.len(), 1);
    assert_eq!(squid.proxy_users[0].password_hash, carol_hash);
    assert_eq!(squid.delay_pools.len(), 1);

    let page = ui.get("/services/squid").await;
    assert!(page.body.contains("Corp Proxy"));
    assert!(page.body.contains("3130"));
    assert!(page.body.contains("bank.example"));
    assert!(page.body.contains("value=\"em0\" selected"));

    // Legacy settings submissions without the new fields preserve them.
    let legacy = ui
        .post(
            "/services/squid/settings",
            &[
                ("enabled", "1"),
                ("listen_port", "3129"),
                ("allowed_networks", "192.168.1.0/24"),
                ("blocked_domains", ""),
                ("cache_enabled", "1"),
                ("cache_mem_mb", "64"),
                ("cache_dir_mb", "256"),
                ("max_object_mb", "32"),
                ("transparent_interfaces", ""),
                ("dns_nameservers", ""),
                ("description", ""),
            ],
        )
        .await;
    assert_eq!(legacy.status, StatusCode::SEE_OTHER, "{}", legacy.body);
    let squid = ui.t.state.config().squid;
    assert_eq!(squid.listen_port, 3129);
    assert_eq!(squid.auth_realm, "Corp Proxy");
    assert!(squid.ssl_bump.enabled);
    assert_eq!(squid.transparent_https_interfaces, vec!["em0"]);

    // Delete delay pool and proxy user.
    let resp = ui
        .post("/services/squid/delay-pools/slow/delete", &[])
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert!(ui.t.state.config().squid.delay_pools.is_empty());
    let resp = ui
        .post("/services/squid/proxy-users/carol/delete", &[])
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert!(ui.t.state.config().squid.proxy_users.is_empty());

    let events = ui.t.state.audit.read_events().unwrap();
    assert!(events.iter().any(|e| e.action == "squid.proxy_user.create"));
    assert!(events.iter().any(|e| e.action == "squid.proxy_user.delete"));
    assert!(events.iter().any(|e| e.action == "squid.delay_pool.create"));
    assert!(events.iter().any(|e| e.action == "squid.delay_pool.delete"));
    assert!(events.iter().any(|e| e.action == "squid.settings.update"));
}
