mod common;

use axum::http::{Method, StatusCode};
use common::{base_config, TestClient, ADMIN_PASSWORD};
use serde_json::json;

fn dns_enabled_client() -> TestClient {
    let hasher = opnrs_auth::PasswordHasher::testing();
    let mut cfg = base_config(&hasher);
    cfg.dns.enabled = true;
    TestClient::from_config(cfg, hasher)
}

#[tokio::test]
async fn api_dns_subscription_crud_validation_and_ssrf_boundaries() {
    let t = dns_enabled_client();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let auth = [("cookie", cookie.as_str())];

    let list = t.get("/api/v1/dns/subscriptions", &auth).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.body);
    assert_eq!(list.json()["meta"]["count"], 0);
    assert_eq!(list.json()["data"].as_array().unwrap().len(), 0);

    // Invalid URL scheme, non-public targets and invalid refresh interval are
    // rejected by DnsConfig validation before any subscription is stored.
    for bad_url in [
        "ftp://feeds.example.test/list.txt",
        "http://127.0.0.1/feed.txt",
        "http://localhost/feed.txt",
        "http://10.0.0.5/feed.txt",
        "http://169.254.169.254/latest/meta-data",
        "http://[::1]/feed.txt",
    ] {
        let bad = t
            .json_req(
                Method::POST,
                "/api/v1/dns/subscriptions",
                Some(json!({"name": "Bad", "url": bad_url})),
                &hdr,
            )
            .await;
        assert_eq!(
            bad.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{bad_url}: {}",
            bad.body
        );
    }
    let bad = t
        .json_req(
            Method::POST,
            "/api/v1/dns/subscriptions",
            Some(json!({"name": "Bad", "url": "https://feeds.example.test/list.txt", "refresh_interval_secs": 60})),
            &hdr,
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", bad.body);

    // Create a subscription; defaults for format/interval/description apply.
    let create_body = json!({
        "name": "Threat Feed",
        "url": "https://feeds.example.test/placeholder-hosts.txt?token=feed-secret-token",
        "enabled": true,
        "description": "test feed"
    });
    let created = t
        .json_req(
            Method::POST,
            "/api/v1/dns/subscriptions",
            Some(create_body),
            &hdr,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let json = created.json();
    assert_eq!(json["data"]["name"], "Threat Feed");
    assert_eq!(json["data"]["format"], "auto");
    assert_eq!(json["data"]["refresh_interval_secs"], 86400);
    assert_eq!(json["data"]["url"], "https://feeds.example.test/[redacted]");
    assert_eq!(json["data"]["domains"].as_array().unwrap().len(), 0);
    assert!(!created.body.contains("feed-secret-token"));
    assert!(!created.body.contains("placeholder-hosts"));
    let id = json["data"]["id"].as_str().unwrap().to_string();

    // Duplicate name is rejected.
    let dup = t
        .json_req(
            Method::POST,
            "/api/v1/dns/subscriptions",
            Some(json!({"name": "threat feed", "url": "https://feeds.example.test/other.txt"})),
            &hdr,
        )
        .await;
    assert_eq!(dup.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", dup.body);
    let listed = t.get("/api/v1/dns/subscriptions", &auth).await;
    assert_eq!(listed.json()["meta"]["count"], 1);
    assert!(!listed.body.contains("feed-secret-token"));
    assert!(!listed.body.contains("placeholder-hosts"));
    assert!(listed.body.contains("[redacted]"));
    // The generic /dns singleton endpoint also redacts subscription URLs and
    // preserves them when the redacted payload is sent back.
    let dns = t.get("/api/v1/dns", &auth).await;
    assert_eq!(dns.status, StatusCode::OK);
    assert!(!dns.body.contains("feed-secret-token"));
    assert_eq!(
        dns.json()["data"]["subscriptions"][0]["url"],
        "https://feeds.example.test/[redacted]"
    );
    let roundtrip = t
        .json_req(
            Method::PUT,
            "/api/v1/dns",
            Some(dns.json()["data"].clone()),
            &hdr,
        )
        .await;
    assert_eq!(roundtrip.status, StatusCode::OK, "{}", roundtrip.body);
    assert_eq!(
        t.state.config().dns.subscriptions[0].url,
        "https://feeds.example.test/placeholder-hosts.txt?token=feed-secret-token"
    );

    // Disabled subscriptions cannot be synced manually.
    let disabled = t
        .json_req(
            Method::POST,
            "/api/v1/dns/subscriptions",
            Some(json!({
                "name": "Disabled Feed",
                "url": "https://feeds.example.test/disabled.txt",
                "enabled": false
            })),
            &hdr,
        )
        .await;
    assert_eq!(disabled.status, StatusCode::CREATED, "{}", disabled.body);
    let disabled_id = disabled.json()["data"]["id"].as_str().unwrap().to_string();
    // Background/manual feed sync runs from the applied snapshot, so apply
    // the saved subscriptions before exercising sync gates.
    let applied = t
        .json_req(Method::POST, "/api/v1/config/apply", Some(json!({})), &hdr)
        .await;
    assert_eq!(applied.status, StatusCode::OK, "{}", applied.body);
    let before = t.state.config().dns.subscriptions[0].clone();
    let resp = t
        .json_req(
            Method::POST,
            &format!("/api/v1/dns/subscriptions/{disabled_id}/sync"),
            None,
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{}", resp.body);
    assert!(
        resp.body.contains("DNS subscription is disabled"),
        "{}",
        resp.body
    );
    assert_eq!(t.state.config().dns.subscriptions[0], before);

    // Missing subscription sync returns 404.
    let missing = t
        .json_req(
            Method::POST,
            "/api/v1/dns/subscriptions/missing/sync",
            None,
            &hdr,
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    // Manual and bulk sync are gated on dns.enabled without touching the network.
    t.state
        .mutate_config("test", "test.dns.disable", "dns", None, |cfg| {
            cfg.dns.enabled = false;
            Ok(())
        })
        .unwrap();
    let applied = t
        .json_req(Method::POST, "/api/v1/config/apply", Some(json!({})), &hdr)
        .await;
    assert_eq!(applied.status, StatusCode::OK, "{}", applied.body);
    let resp = t
        .json_req(
            Method::POST,
            &format!("/api/v1/dns/subscriptions/{id}/sync"),
            None,
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{}", resp.body);
    assert!(
        resp.body.contains("DNS service is disabled"),
        "{}",
        resp.body
    );
    let synced = t
        .json_req(Method::POST, "/api/v1/dns/subscriptions/sync", None, &hdr)
        .await;
    assert_eq!(synced.status, StatusCode::OK, "{}", synced.body);
    assert_eq!(synced.json()["data"]["synced"], 0);
    t.state
        .mutate_config("test", "test.dns.enable", "dns", None, |cfg| {
            cfg.dns.enabled = true;
            Ok(())
        })
        .unwrap();

    // Delete both subscriptions and verify the audit trail.
    let deleted = t
        .json_req(
            Method::DELETE,
            &format!("/api/v1/dns/subscriptions/{id}"),
            None,
            &hdr,
        )
        .await;
    assert_eq!(deleted.status, StatusCode::OK, "{}", deleted.body);
    assert_eq!(deleted.json()["data"]["deleted"], true);
    let deleted = t
        .json_req(
            Method::DELETE,
            &format!("/api/v1/dns/subscriptions/{disabled_id}"),
            None,
            &hdr,
        )
        .await;
    assert_eq!(deleted.status, StatusCode::OK, "{}", deleted.body);
    assert!(t.state.config().dns.subscriptions.is_empty());
    let missing_delete = t
        .json_req(
            Method::DELETE,
            &format!("/api/v1/dns/subscriptions/{id}"),
            None,
            &hdr,
        )
        .await;
    assert_eq!(missing_delete.status, StatusCode::NOT_FOUND);
    let events = t.state.audit.read_events().unwrap();
    assert!(events.iter().any(|e| e.action == "dns.subscription.create"));
    assert!(events.iter().any(|e| e.action == "dns.subscription.delete"));
}

struct Ui {
    t: TestClient,
    cookie: String,
    csrf: String,
}

impl Ui {
    async fn admin() -> Self {
        let t = TestClient::with_clock();
        let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
        let csrf = t.ui_csrf(&cookie).await;
        Ui { t, cookie, csrf }
    }

    async fn post(&self, path: &str, fields: &[(&str, &str)]) -> common::Resp {
        let mut form: Vec<(&str, &str)> = vec![("_csrf", &self.csrf)];
        form.extend_from_slice(fields);
        self.t.post_form(path, Some(&self.cookie), &form).await
    }

    async fn get(&self, path: &str) -> common::Resp {
        self.t.get_cookie(path, &self.cookie).await
    }
}

#[tokio::test]
async fn ui_dns_subscription_add_validation_redaction_sync_gate_and_delete() {
    let ui = Ui::admin().await;
    let page = ui.get("/services/dns").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("DNS Security"));
    assert!(page.body.contains("DNS Security Subscriptions"));
    assert!(page.body.contains("/services/dns/subscriptions"));

    let resp = ui
        .post(
            "/services/dns/subscriptions",
            &[
                ("name", "UI Feed"),
                (
                    "url",
                    "https://feeds.example.test/ui-feed.txt?token=ui-secret",
                ),
                ("format", "hosts"),
                ("refresh_interval_secs", "300"),
                ("description", "UI test feed"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    assert!(
        resp.location().contains("kind=success"),
        "{}",
        resp.location()
    );
    let cfg = ui.t.state.config();
    assert_eq!(cfg.dns.subscriptions.len(), 1);
    assert_eq!(cfg.dns.subscriptions[0].name, "UI Feed");
    assert_eq!(cfg.dns.subscriptions[0].format.as_str(), "hosts");
    assert!(cfg.dns.subscriptions[0].enabled);
    assert_eq!(
        cfg.dns.subscriptions[0].url,
        "https://feeds.example.test/ui-feed.txt?token=ui-secret"
    );
    let id = cfg.dns.subscriptions[0].id.to_string();

    for (name, url) in [
        ("Bad Scheme", "ftp://bad.example.test/list.txt"),
        ("Local Target", "http://127.0.0.1:8080/feed.txt"),
    ] {
        let bad = ui
            .post(
                "/services/dns/subscriptions",
                &[
                    ("name", name),
                    ("url", url),
                    ("format", "auto"),
                    ("refresh_interval_secs", "300"),
                    ("enabled", "1"),
                ],
            )
            .await;
        assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY, "{url}");
        assert_eq!(ui.t.state.config().dns.subscriptions.len(), 1);
    }

    let page = ui.get("/services/dns").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("UI Feed"));
    assert!(page.body.contains("https://feeds.example.test/[redacted]"));
    assert!(
        !page.body.contains("ui-secret"),
        "feed URL token leaked into HTML"
    );
    assert!(
        !page.body.contains("ui-feed.txt"),
        "feed URL path leaked into HTML"
    );
    assert!(page.body.contains("Sync now"));
    assert!(page.body.contains("never synced"));

    // With the resolver disabled, the per-subscription sync reports the gate
    // error without attempting a remote fetch.
    ui.t.state
        .mutate_config("test", "test.dns.disable", "dns", None, |cfg| {
            cfg.dns.enabled = false;
            Ok(())
        })
        .unwrap();
    let sync = ui
        .post(&format!("/services/dns/subscriptions/{id}/sync"), &[])
        .await;
    assert_eq!(
        sync.status,
        StatusCode::SEE_OTHER,
        "{}",
        &sync.body[..sync.body.len().min(400)]
    );
    assert!(
        sync.location().contains("kind=danger"),
        "{}",
        sync.location()
    );
    let sync_all = ui.post("/services/dns/subscriptions/sync", &[]).await;
    assert_eq!(sync_all.status, StatusCode::SEE_OTHER);
    assert!(sync_all.location().contains("kind=success"));

    let del = ui
        .post(&format!("/services/dns/subscriptions/{id}/delete"), &[])
        .await;
    assert_eq!(del.status, StatusCode::SEE_OTHER);
    assert!(ui.t.state.config().dns.subscriptions.is_empty());
}
