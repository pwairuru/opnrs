mod common;

use axum::http::{Method, StatusCode};
use common::{base_config, Resp, TestClient, ADMIN_PASSWORD};
use opnrs_config::Config;
use opnrs_core::Id;
use opnrs_pf::{Schedule, Weekday};
use opnrs_services::squid::ProxyUser;
use opnrs_services::webfilter::{CategorySource, CategorySourceFormat, WebFilterConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

fn enable_plugins(cfg: &mut Config, ids: &[&str]) {
    for id in ids {
        if !cfg.plugins.enabled.iter().any(|p| p == id) {
            cfg.plugins.enabled.push((*id).to_string());
        }
    }
}

fn wf_client_with_config(wf: WebFilterConfig, extra: impl FnOnce(&mut Config)) -> TestClient {
    let hasher = opnrs_auth::PasswordHasher::testing();
    let mut cfg = base_config(&hasher);
    enable_plugins(&mut cfg, &["squid", "webfilter"]);
    cfg.squid.enabled = true;
    cfg.squid.proxy_users.push(ProxyUser {
        username: "alice".into(),
        password_hash: opnrs_services::squid::hash_proxy_password("Alice-Pass-1"),
        groups: vec!["staff".into()],
        description: String::new(),
    });
    cfg.webfilter = wf;
    extra(&mut cfg);
    TestClient::from_config(cfg, hasher)
}

fn wf_client(extra: impl FnOnce(&mut Config)) -> TestClient {
    wf_client_with_config(WebFilterConfig::default(), extra)
}

fn local_weekday() -> Weekday {
    let (day, _) = opnrs_web::scheduler::current_schedule_time();
    day
}

fn other_weekday(day: Weekday) -> Weekday {
    match day {
        Weekday::Mon => Weekday::Tue,
        Weekday::Tue => Weekday::Wed,
        Weekday::Wed => Weekday::Thu,
        Weekday::Thu => Weekday::Fri,
        Weekday::Fri => Weekday::Sat,
        Weekday::Sat => Weekday::Sun,
        Weekday::Sun => Weekday::Mon,
    }
}

fn schedule(name: &str, days: Vec<Weekday>, start: &str, end: &str) -> Schedule {
    Schedule {
        id: Id::new(),
        name: name.into(),
        days,
        start_time: start.into(),
        end_time: end.into(),
        description: String::new(),
    }
}

fn base_policy(name: &str, action: &str, subject: Value) -> Value {
    json!({
        "name": name,
        "enabled": true,
        "priority": 0,
        "subject": subject,
        "categories": [],
        "domains": [],
        "paths": [],
        "keywords": [],
        "action": action,
        "schedule": null,
        "scan_antivirus": false,
        "block_page": null,
        "log": true,
        "description": ""
    })
}

fn webfilter_payload() -> Value {
    let mut deny_cat = base_policy("deny-cat", "deny", json!({"type": "any"}));
    deny_cat["priority"] = json!(10);
    deny_cat["categories"] = json!(["blocked"]);
    deny_cat["block_page"] = json!("deny-page");
    deny_cat["description"] = json!("category deny");

    let mut allow_exact = base_policy("allow-exact", "allow", json!({"type": "any"}));
    allow_exact["priority"] = json!(5);
    allow_exact["domains"] = json!(["good.blocked.example"]);

    let mut deny_same = base_policy("deny-same", "deny", json!({"type": "any"}));
    deny_same["domains"] = json!(["same.example"]);

    let mut allow_same = base_policy("allow-same", "allow", json!({"type": "any"}));
    allow_same["priority"] = json!(100);
    allow_same["domains"] = json!(["same.example"]);

    let mut user_alice = base_policy(
        "user-alice",
        "deny",
        json!({"type": "user", "value": "alice"}),
    );
    user_alice["domains"] = json!(["private.example"]);

    let mut group_staff = base_policy(
        "group-staff",
        "deny",
        json!({"type": "group", "value": "staff"}),
    );
    group_staff["domains"] = json!(["group.example"]);

    let mut sched_on = base_policy("sched-on", "deny", json!({"type": "any"}));
    sched_on["domains"] = json!(["scheduled.example"]);
    sched_on["schedule"] = json!("allhours");

    let mut sched_off = base_policy("sched-off", "deny", json!({"type": "any"}));
    sched_off["domains"] = json!(["offday.example"]);
    sched_off["schedule"] = json!("offday");

    json!({
        "enabled": true,
        "default_action": "allow",
        "require_authentication": false,
        "log_matches": true,
        "description": "api web filter",
        "categories": [
            {"name": "blocked", "domains": ["blocked.example"], "description": "Blocked"}
        ],
        "block_pages": [
            {
                "name": "deny-page",
                "title": "Blocked",
                "body_html": "<h1>Blocked</h1>",
                "redirect_url": null,
                "description": "custom"
            }
        ],
        "sources": [],
        "policies": [
            deny_cat,
            allow_exact,
            deny_same,
            allow_same,
            user_alice,
            group_staff,
            sched_on,
            sched_off
        ]
    })
}

async fn api_post(t: &TestClient, path: &str, cookie: &str, csrf: &str, body: Value) -> Resp {
    t.json_req(
        Method::POST,
        path,
        Some(body),
        &[("cookie", cookie), ("x-csrf-token", csrf)],
    )
    .await
}

async fn check_test(t: &TestClient, cookie: &str, csrf: &str, body: Value) -> Value {
    let resp = api_post(t, "/api/v1/webfilter/test", cookie, csrf, body).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    resp.json()["data"].clone()
}

#[tokio::test]
async fn api_webfilter_config_validation_evaluation_and_status() {
    let t = wf_client(|cfg| {
        cfg.firewall.schedules.push(schedule(
            "allhours",
            Weekday::ALL.to_vec(),
            "00:00",
            "23:59",
        ));
        let off = other_weekday(local_weekday());
        cfg.firewall
            .schedules
            .push(schedule("offday", vec![off], "00:00", "23:59"));
    });
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let auth = [("cookie", cookie.as_str())];

    let initial = t.get("/api/v1/webfilter", &auth).await;
    assert_eq!(initial.status, StatusCode::OK, "{}", initial.body);
    assert_eq!(initial.json()["data"]["enabled"], false);

    let payload = webfilter_payload();
    let put = t
        .json_req(
            Method::PUT,
            "/api/v1/webfilter",
            Some(payload.clone()),
            &hdr,
        )
        .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.body);
    assert_eq!(put.json()["data"]["enabled"], true);
    assert_eq!(put.json()["data"]["policies"].as_array().unwrap().len(), 8);
    assert_eq!(put.json()["data"]["description"], "api web filter");

    let get = t.get("/api/v1/webfilter", &auth).await;
    assert_eq!(get.status, StatusCode::OK);
    assert_eq!(get.json()["data"], put.json()["data"]);
    assert_eq!(t.state.config().webfilter.policies.len(), 8);

    // Unknown categories, schedules and proxy user/group subjects are rejected
    // with configuration validation details and leave the config unchanged.
    let mut bad_category = payload.clone();
    bad_category["policies"][0]["categories"] = json!(["missing-category"]);
    let resp = t
        .json_req(Method::PUT, "/api/v1/webfilter", Some(bad_category), &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert!(resp.body.contains("unknown_category"), "{}", resp.body);

    let mut bad_schedule = payload.clone();
    bad_schedule["policies"][6]["schedule"] = json!("missing-schedule");
    let resp = t
        .json_req(Method::PUT, "/api/v1/webfilter", Some(bad_schedule), &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert!(resp.body.contains("unknown_schedule"), "{}", resp.body);

    let mut bad_user = payload.clone();
    bad_user["policies"][4]["subject"] = json!({"type": "user", "value": "bob"});
    let resp = t
        .json_req(Method::PUT, "/api/v1/webfilter", Some(bad_user), &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert!(resp.body.contains("unknown_proxy_user"), "{}", resp.body);

    // Authentication-required filtering without any Squid proxy user is
    // rejected by configuration cross-validation.
    let hasher = opnrs_auth::PasswordHasher::testing();
    let mut no_user_cfg = base_config(&hasher);
    enable_plugins(&mut no_user_cfg, &["squid", "webfilter"]);
    no_user_cfg.squid.enabled = true;
    let no_users = TestClient::from_config(no_user_cfg, hasher);
    let (ncookie, ncsrf) = no_users.admin_session().await;
    let nhdr = [
        ("cookie", ncookie.as_str()),
        ("x-csrf-token", ncsrf.as_str()),
    ];
    let mut auth_req = payload.clone();
    auth_req["require_authentication"] = json!(true);
    auth_req["policies"] = json!([]);
    let resp = no_users
        .json_req(Method::PUT, "/api/v1/webfilter", Some(auth_req), &nhdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert!(resp.body.contains("proxy_users_required"), "{}", resp.body);
    assert_eq!(t.state.config().webfilter.policies.len(), 8);

    let status = t.get("/api/v1/webfilter/status", &auth).await;
    assert_eq!(status.status, StatusCode::OK, "{}", status.body);
    let data = status.json()["data"].clone();
    assert_eq!(data["enabled"], true);
    assert_eq!(data["default_action"], "allow");
    assert_eq!(data["policy_count"], 8);
    assert_eq!(data["enabled_policies"], 8);
    assert_eq!(data["category_count"], 1);
    assert_eq!(data["category_domains"][0]["name"], "blocked");
    assert_eq!(data["category_domains"][0]["domain_count"], 1);
    assert_eq!(data["block_page_count"], 1);
    assert_eq!(data["source_count"], 0);

    // Policy evaluation: category deny, exact-domain allow beating category,
    // equal specificity allow beating deny, user/group subjects and schedules.
    let d = check_test(
        &t,
        &cookie,
        &csrf,
        json!({"url": "https://blocked.example/page"}),
    )
    .await;
    assert_eq!(d["action"], "deny");
    assert_eq!(d["allowed"], false);
    assert_eq!(d["matched_policy"], "deny-cat");
    assert_eq!(d["reason"], "matched policy deny-cat");
    assert_eq!(d["block_page"], "deny-page");
    assert_eq!(d["scan_antivirus"], false);
    assert!(d["specificity"].as_u64().unwrap() > 0);

    let d = check_test(
        &t,
        &cookie,
        &csrf,
        json!({"url": "https://good.blocked.example/anything"}),
    )
    .await;
    assert_eq!(d["action"], "allow");
    assert_eq!(d["allowed"], true);
    assert_eq!(d["matched_policy"], "allow-exact");

    let d = check_test(&t, &cookie, &csrf, json!({"url": "https://same.example/"})).await;
    assert_eq!(d["action"], "allow");
    assert_eq!(d["allowed"], true);
    assert_eq!(d["matched_policy"], "allow-same");

    let d = check_test(
        &t,
        &cookie,
        &csrf,
        json!({"url": "https://private.example/"}),
    )
    .await;
    assert_eq!(d["action"], "allow");
    assert!(d["matched_policy"].is_null());

    let d = check_test(
        &t,
        &cookie,
        &csrf,
        json!({"user": "alice", "groups": ["staff"], "url": "https://private.example/"}),
    )
    .await;
    assert_eq!(d["action"], "deny");
    assert_eq!(d["matched_policy"], "user-alice");

    let d = check_test(
        &t,
        &cookie,
        &csrf,
        json!({"groups": ["staff"], "url": "https://group.example/"}),
    )
    .await;
    assert_eq!(d["action"], "deny");
    assert_eq!(d["matched_policy"], "group-staff");

    let d = check_test(
        &t,
        &cookie,
        &csrf,
        json!({"groups": ["guests"], "url": "https://group.example/"}),
    )
    .await;
    assert_eq!(d["action"], "allow");
    assert!(d["matched_policy"].is_null());

    let d = check_test(
        &t,
        &cookie,
        &csrf,
        json!({"url": "https://scheduled.example/"}),
    )
    .await;
    assert_eq!(d["action"], "deny");
    assert_eq!(d["matched_policy"], "sched-on");

    let d = check_test(
        &t,
        &cookie,
        &csrf,
        json!({"url": "https://offday.example/"}),
    )
    .await;
    assert_eq!(d["action"], "allow");
    assert!(d["matched_policy"].is_null());

    let d = check_test(
        &t,
        &cookie,
        &csrf,
        json!({"ip": "192.0.2.10", "device": "02:00:00:00:00:01", "url": "https://unmatched.example/"}),
    )
    .await;
    assert_eq!(d["action"], "allow");
    assert_eq!(d["reason"], "default action");
}

// ------------------------------------------------------------------ runtime sync

fn source(name: &str, url: &str, category: &str, interval: u32) -> CategorySource {
    CategorySource {
        name: name.into(),
        enabled: true,
        category: category.into(),
        url: url.into(),
        format: CategorySourceFormat::DomainList,
        update_interval_secs: interval,
        sha256: None,
        domains: Vec::new(),
        last_updated_at: None,
        last_status: None,
        last_count: 0,
        description: String::new(),
    }
}

fn serve_responses(responses: Vec<String>) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
    let addr = listener.local_addr().expect("server addr");
    let handle = thread::spawn(move || {
        for response in responses {
            let (mut stream, _) = listener.accept().expect("accept request");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });
    (
        format!("http://{addr}/categories.txt?token=top-secret"),
        handle,
    )
}

fn http_response(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[tokio::test]
async fn runtime_sync_persists_domains_metadata_and_gating() {
    let body = "ads.example\ntracker.example\n";
    let (url, handle) = serve_responses(vec![http_response("200 OK", body)]);
    let mut main = source("main", &url, "ads", 3600);
    main.sha256 = Some(opnrs_core::crypto::sha256_hex(body.as_bytes()));
    let mut off = source("off", "http://127.0.0.1:9/off.txt", "ads", 3600);
    off.enabled = false;
    let t = wf_client_with_config(
        WebFilterConfig {
            enabled: true,
            sources: vec![main, off],
            ..WebFilterConfig::default()
        },
        |_| {},
    );
    t.state.allow_private_http_for_tests(true);

    let updated = opnrs_web::webfilter_runtime::sync_source(&t.state, "main")
        .await
        .expect("sync succeeds");
    handle.join().expect("server thread");
    let stored = updated.sources.iter().find(|s| s.name == "main").unwrap();
    assert_eq!(stored.domains, vec!["ads.example", "tracker.example"]);
    assert_eq!(stored.last_count, 2);
    assert_eq!(stored.last_status.as_deref(), Some("ok: 2 domains"));
    assert_eq!(stored.last_updated_at, Some(1_700_000_000));

    let saved = t.state.config().webfilter.sources[0].clone();
    assert_eq!(saved.domains, vec!["ads.example", "tracker.example"]);
    let applied = t.state.applied_config().webfilter.sources[0].clone();
    assert_eq!(applied.domains, vec!["ads.example", "tracker.example"]);
    assert_eq!(applied.last_count, 2);
    assert_eq!(applied.last_status.as_deref(), Some("ok: 2 domains"));
    assert_eq!(applied.last_updated_at, Some(1_700_000_000));

    let files = opnrs_services::webfilter::render_category_files(&t.state.config().webfilter);
    let (path, content) = files
        .iter()
        .find(|(path, _)| path == "etc/opnrs/webfilter/categories/ads.txt")
        .expect("category artifact");
    assert_eq!(path, "etc/opnrs/webfilter/categories/ads.txt");
    assert!(content.contains(".ads.example"), "{content}");
    assert!(content.contains(".tracker.example"), "{content}");

    let events = t.state.audit.read_events().unwrap();
    assert!(events
        .iter()
        .any(|e| e.action == "webfilter.source.sync" && e.target == "main"));

    assert_eq!(
        opnrs_web::webfilter_runtime::sync_source(&t.state, "missing")
            .await
            .unwrap_err(),
        "category source not found"
    );
    assert_eq!(
        opnrs_web::webfilter_runtime::sync_source(&t.state, "off")
            .await
            .unwrap_err(),
        "category source is disabled"
    );

    t.state
        .mutate_config("test", "test.disable", "webfilter", None, |cfg| {
            cfg.webfilter.enabled = false;
            Ok(())
        })
        .unwrap();
    t.state.set_applied_config_for_test(t.state.config());
    assert_eq!(
        opnrs_web::webfilter_runtime::sync_source(&t.state, "main")
            .await
            .unwrap_err(),
        "web filter is disabled"
    );
    assert_eq!(
        opnrs_web::webfilter_runtime::sync_due_sources(&t.state).await,
        0
    );

    // Disabled plugin is also gated even if the config section is enabled.
    t.state
        .mutate_config("test", "test.disable.webfilter", "webfilter", None, |cfg| {
            cfg.webfilter.enabled = true;
            cfg.plugins.enabled.retain(|p| p != "webfilter");
            Ok(())
        })
        .unwrap();
    t.state.set_applied_config_for_test(t.state.config());
    assert_eq!(
        opnrs_web::webfilter_runtime::sync_source(&t.state, "main")
            .await
            .unwrap_err(),
        "web filter is disabled"
    );
    assert_eq!(
        opnrs_web::webfilter_runtime::sync_due_sources(&t.state).await,
        0
    );
}

#[tokio::test]
async fn runtime_sync_checksum_mismatch_keeps_previous_domains() {
    let (url, handle) = serve_responses(vec![http_response("200 OK", "new.example\n")]);
    let mut main = source("main", &url, "ads", 3600);
    main.sha256 = Some("0".repeat(64));
    main.domains = vec!["previous.example".into()];
    main.last_count = 1;
    main.last_updated_at = Some(1_600_000_000);
    main.last_status = Some("ok: 1 domains".into());
    let t = wf_client_with_config(
        WebFilterConfig {
            enabled: true,
            sources: vec![main],
            ..WebFilterConfig::default()
        },
        |_| {},
    );
    t.state.allow_private_http_for_tests(true);

    let err = opnrs_web::webfilter_runtime::sync_source(&t.state, "main")
        .await
        .unwrap_err();
    handle.join().expect("server thread");
    assert_eq!(err, "category source checksum mismatch");
    assert!(!err.contains("top-secret"));

    let stored = t.state.config().webfilter.sources[0].clone();
    assert_eq!(stored.domains, vec!["previous.example"]);
    assert_eq!(stored.last_count, 1);
    assert_eq!(stored.last_updated_at, Some(1_700_000_000));
    assert_eq!(
        stored.last_status.as_deref(),
        Some("error: category source checksum mismatch")
    );
    let applied = t.state.applied_config().webfilter.sources[0].clone();
    assert_eq!(applied.domains, vec!["previous.example"]);
    assert_eq!(
        applied.last_status.as_deref(),
        Some("error: category source checksum mismatch")
    );
}

#[tokio::test]
async fn runtime_sync_http_error_records_status_without_leaking_secrets() {
    let (url, handle) = serve_responses(vec![http_response(
        "500 Internal Server Error",
        "sensitive-body-content\n",
    )]);
    let t = wf_client_with_config(
        WebFilterConfig {
            enabled: true,
            sources: vec![source("main", &url, "ads", 3600)],
            ..WebFilterConfig::default()
        },
        |_| {},
    );
    t.state.allow_private_http_for_tests(true);

    let err = opnrs_web::webfilter_runtime::sync_source(&t.state, "main")
        .await
        .unwrap_err();
    handle.join().expect("server thread");
    assert_eq!(err, "category source returned HTTP 500");
    assert!(!err.contains("top-secret"));
    assert!(!err.contains("sensitive-body-content"));
    assert!(!err.contains("categories.txt"));

    let stored = t.state.config().webfilter.sources[0].clone();
    assert!(stored.domains.is_empty());
    assert_eq!(stored.last_count, 0);
    assert_eq!(stored.last_updated_at, Some(1_700_000_000));
    assert_eq!(
        stored.last_status.as_deref(),
        Some("error: category source returned HTTP 500")
    );
    let applied = t.state.applied_config().webfilter.sources[0].clone();
    assert_eq!(
        applied.last_status.as_deref(),
        Some("error: category source returned HTTP 500")
    );
    assert_eq!(applied.last_updated_at, Some(1_700_000_000));
}

#[tokio::test]
async fn runtime_sync_sanity_failure_keeps_previous_domains() {
    let (url, handle) = serve_responses(vec![http_response("200 OK", "only.example\n")]);
    let previous: Vec<String> = (0..12).map(|i| format!("d{i}.example")).collect();
    let mut main = source("main", &url, "ads", 3600);
    main.domains = previous.clone();
    main.last_count = previous.len() as u32;
    main.last_updated_at = Some(1_600_000_000);
    main.last_status = Some("ok: 12 domains".into());
    let t = wf_client_with_config(
        WebFilterConfig {
            enabled: true,
            sources: vec![main],
            ..WebFilterConfig::default()
        },
        |_| {},
    );
    t.state.allow_private_http_for_tests(true);

    let err = opnrs_web::webfilter_runtime::sync_source(&t.state, "main")
        .await
        .unwrap_err();
    handle.join().expect("server thread");
    assert_eq!(err, "category source sanity check failed");

    let stored = t.state.config().webfilter.sources[0].clone();
    assert_eq!(stored.domains, previous);
    assert_eq!(stored.last_count, previous.len() as u32);
    assert_eq!(stored.last_updated_at, Some(1_700_000_000));
    assert_eq!(
        stored.last_status.as_deref(),
        Some("error: category source sanity check failed")
    );
    let applied = t.state.applied_config().webfilter.sources[0].clone();
    assert_eq!(applied.domains, previous);
    assert_eq!(applied.last_count, previous.len() as u32);
    assert_eq!(
        applied.last_status.as_deref(),
        Some("error: category source sanity check failed")
    );
}

#[tokio::test]
async fn runtime_sync_due_only_syncs_due_sources() {
    let (url, handle) = serve_responses(vec![
        http_response("200 OK", "due.example\n"),
        http_response("200 OK", "fresh.example\n"),
    ]);
    let due = source("due", &url, "ads", 86400);
    let mut fresh = source("fresh", &url, "ads", 3600);
    fresh.last_updated_at = Some(1_700_000_000);
    let t = wf_client_with_config(
        WebFilterConfig {
            enabled: true,
            sources: vec![due, fresh],
            ..WebFilterConfig::default()
        },
        |_| {},
    );
    t.state.allow_private_http_for_tests(true);

    assert_eq!(
        opnrs_web::webfilter_runtime::sync_due_sources(&t.state).await,
        1
    );
    let sources = t.state.config().webfilter.sources;
    assert_eq!(sources[0].domains, vec!["due.example"]);
    assert_eq!(sources[0].last_updated_at, Some(1_700_000_000));
    assert!(sources[1].domains.is_empty());
    assert_eq!(
        opnrs_web::webfilter_runtime::sync_due_sources(&t.state).await,
        0
    );

    t.clock.advance(3600);
    assert_eq!(
        opnrs_web::webfilter_runtime::sync_due_sources(&t.state).await,
        1
    );
    handle.join().expect("server thread");
    let sources = t.state.config().webfilter.sources;
    assert_eq!(sources[0].domains, vec!["due.example"]);
    assert_eq!(sources[1].domains, vec!["fresh.example"]);
    assert_eq!(sources[1].last_updated_at, Some(1_700_003_600));
    let applied = t.state.applied_config().webfilter.sources;
    assert_eq!(applied[0].domains, vec!["due.example"]);
    assert_eq!(applied[1].domains, vec!["fresh.example"]);
}

// ------------------------------------------------------------------ UI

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

#[tokio::test]
async fn ui_webfilter_pages_forms_tester_sync_and_deletes() {
    let ui = Ui::admin_with(wf_client(|_| {})).await;

    let page = ui.get("/services/webfilter").await;
    assert_eq!(page.status, StatusCode::OK);
    for needle in [
        "Web Filter",
        "action=\"/services/webfilter/settings\"",
        "action=\"/services/webfilter/test\"",
        "action=\"/services/webfilter/policies\"",
        "action=\"/services/webfilter/categories\"",
        "action=\"/services/webfilter/sources\"",
        "action=\"/services/webfilter/block-pages\"",
        "action=\"/services/webfilter/sync\"",
        "Policy Tester",
        "Category Sources",
        "Block Pages",
        "Sync all due",
        "SSL bump",
    ] {
        assert!(page.body.contains(needle), "missing {needle}");
    }

    // CSRF is enforced on mutations.
    let no_csrf =
        ui.t.post_form(
            "/services/webfilter/settings",
            Some(&ui.cookie),
            &[("enabled", "1")],
        )
        .await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);

    let resp = ui
        .post(
            "/services/webfilter/settings",
            &[
                ("enabled", "1"),
                ("default_action", "allow"),
                ("log_matches", "1"),
                ("description", "UI web filter"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert!(resp.location().contains("kind=success"));
    let cfg = ui.t.state.config().webfilter;
    assert!(cfg.enabled);
    assert_eq!(
        cfg.default_action,
        opnrs_services::webfilter::FilterAction::Allow
    );
    assert!(cfg.log_matches);
    assert_eq!(cfg.description, "UI web filter");

    let resp = ui
        .post(
            "/services/webfilter/categories",
            &[
                ("name", "ads"),
                ("domains", "ads.example\ntracker.example"),
                ("description", "Ads category"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let cfg = ui.t.state.config().webfilter;
    assert_eq!(cfg.categories.len(), 1);
    assert_eq!(cfg.categories[0].name, "ads");
    assert_eq!(cfg.categories[0].domains.len(), 2);

    let resp = ui
        .post(
            "/services/webfilter/categories",
            &[
                ("name", "ads"),
                ("domains", "ads.example"),
                ("description", "Updated ads"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let cfg = ui.t.state.config().webfilter;
    assert_eq!(cfg.categories.len(), 1);
    assert_eq!(cfg.categories[0].domains, vec!["ads.example"]);
    assert_eq!(cfg.categories[0].description, "Updated ads");

    let resp = ui
        .post(
            "/services/webfilter/block-pages",
            &[
                ("name", "deny-page"),
                ("title", "Blocked"),
                ("body_html", "<h1>Blocked</h1>"),
                ("redirect_url", ""),
                ("description", "custom page"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let cfg = ui.t.state.config().webfilter;
    assert_eq!(cfg.block_pages.len(), 1);
    assert_eq!(cfg.block_pages[0].name, "deny-page");
    assert_eq!(cfg.block_pages[0].title, "Blocked");
    assert!(cfg.block_pages[0].redirect_url.is_none());

    let resp = ui
        .post(
            "/services/webfilter/sources",
            &[
                ("name", "feed"),
                ("enabled", "1"),
                ("category", "ads"),
                ("url", "https://feeds.example.test/list.txt?token=ui-secret"),
                ("format", "domain_list"),
                ("update_interval_secs", "3600"),
                ("sha256", ""),
                ("description", "feed source"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let cfg = ui.t.state.config().webfilter;
    assert_eq!(cfg.sources.len(), 1);
    assert_eq!(cfg.sources[0].name, "feed");
    assert_eq!(cfg.sources[0].format, CategorySourceFormat::DomainList);
    assert_eq!(cfg.sources[0].update_interval_secs, 3600);
    assert_eq!(
        cfg.sources[0].url,
        "https://feeds.example.test/list.txt?token=ui-secret"
    );

    let resp = ui
        .post(
            "/services/webfilter/policies",
            &[
                ("name", "block-ads"),
                ("enabled", "1"),
                ("priority", "10"),
                ("subject_type", "any"),
                ("subject_value", ""),
                ("action", "deny"),
                ("categories", "ads"),
                ("domains", ""),
                ("paths", ""),
                ("keywords", ""),
                ("schedule", ""),
                ("scan_antivirus", ""),
                ("block_page", "deny-page"),
                ("log", "1"),
                ("description", "Block ads"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let cfg = ui.t.state.config().webfilter;
    assert_eq!(cfg.policies.len(), 1);
    assert_eq!(cfg.policies[0].name, "block-ads");
    assert_eq!(cfg.policies[0].priority, 10);
    assert_eq!(cfg.policies[0].categories, vec!["ads"]);
    assert_eq!(
        cfg.policies[0].action,
        opnrs_services::webfilter::FilterAction::Deny
    );
    assert_eq!(cfg.policies[0].block_page.as_deref(), Some("deny-page"));

    // Updating an existing policy name replaces it in place.
    let resp = ui
        .post(
            "/services/webfilter/policies",
            &[
                ("name", "block-ads"),
                ("enabled", "1"),
                ("priority", "5"),
                ("subject_type", "any"),
                ("action", "deny"),
                ("categories", "ads"),
                ("block_page", "deny-page"),
                ("log", "1"),
                ("description", "Block ads updated"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let cfg = ui.t.state.config().webfilter;
    assert_eq!(cfg.policies.len(), 1);
    assert_eq!(cfg.policies[0].priority, 5);
    assert_eq!(cfg.policies[0].description, "Block ads updated");

    // Validation failures render the error page without changing config.
    let bad_source = ui
        .post(
            "/services/webfilter/sources",
            &[
                ("name", "bad"),
                ("enabled", "1"),
                ("category", "ads"),
                ("url", "ftp://bad.example.test/list.txt"),
                ("format", "domain_list"),
                ("update_interval_secs", "3600"),
            ],
        )
        .await;
    assert_eq!(bad_source.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(ui.t.state.config().webfilter.sources.len(), 1);

    let page = ui.get("/services/webfilter").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("block-ads"));
    assert!(page.body.contains("deny-page"));
    assert!(page.body.contains("feed"));
    assert!(page.body.contains("feeds.example.test"));
    assert!(!page.body.contains("ui-secret"));
    assert!(!page.body.contains("list.txt"));
    assert!(page.body.contains("never synced"));

    // Policy tester renders results inline.
    let resp = ui
        .post(
            "/services/webfilter/test",
            &[
                ("user", ""),
                ("groups", ""),
                ("ip", "192.0.2.10"),
                ("device", ""),
                ("url", "http://ads.example/banner"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert!(resp.body.contains("Test Result"));
    assert!(resp.body.contains("matched policy block-ads"));
    assert!(resp.body.contains("block-ads"));
    assert!(resp.body.contains("deny"));

    let resp = ui
        .post(
            "/services/webfilter/test",
            &[
                ("user", ""),
                ("groups", ""),
                ("ip", ""),
                ("device", ""),
                ("url", "http://example.org/"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert!(resp.body.contains("default action"));
    assert!(resp.body.contains("allow"));

    let bad_ip = ui
        .post(
            "/services/webfilter/test",
            &[("ip", "not-an-ip"), ("url", "http://ads.example/")],
        )
        .await;
    assert_eq!(bad_ip.status, StatusCode::BAD_REQUEST);

    // Sync routes: saved source is not in the applied snapshot yet, and sync
    // all sees web filtering disabled in the applied snapshot, so neither
    // performs an outbound fetch.
    let sync = ui.post("/services/webfilter/sources/feed/sync", &[]).await;
    assert_eq!(sync.status, StatusCode::SEE_OTHER, "{}", sync.body);
    assert!(
        sync.location().contains("kind=danger"),
        "{}",
        sync.location()
    );
    let sync_all = ui.post("/services/webfilter/sync", &[]).await;
    assert_eq!(sync_all.status, StatusCode::SEE_OTHER, "{}", sync_all.body);
    assert!(sync_all.location().contains("kind=success"));

    // Deletes.
    let resp = ui
        .post("/services/webfilter/policies/block-ads/delete", &[])
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert!(ui.t.state.config().webfilter.policies.is_empty());
    let resp = ui
        .post("/services/webfilter/block-pages/deny-page/delete", &[])
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert!(ui.t.state.config().webfilter.block_pages.is_empty());
    let resp = ui
        .post("/services/webfilter/sources/feed/delete", &[])
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert!(ui.t.state.config().webfilter.sources.is_empty());
    let resp = ui
        .post("/services/webfilter/categories/ads/delete", &[])
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert!(ui.t.state.config().webfilter.categories.is_empty());

    let missing = ui
        .post("/services/webfilter/policies/block-ads/delete", &[])
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    let events = ui.t.state.audit.read_events().unwrap();
    for action in [
        "webfilter.settings.update",
        "webfilter.policy.create",
        "webfilter.policy.update",
        "webfilter.policy.delete",
        "webfilter.category.create",
        "webfilter.category.delete",
        "webfilter.source.create",
        "webfilter.source.delete",
        "webfilter.block_page.create",
        "webfilter.block_page.delete",
    ] {
        assert!(
            events.iter().any(|e| e.action == action),
            "missing audit action {action}"
        );
    }
}

#[tokio::test]
async fn ui_webfilter_source_sync_success_and_failure_flash() {
    let (url, handle) = serve_responses(vec![
        http_response("200 OK", "one.example\ntwo.example\n"),
        http_response("500 Internal Server Error", "boom\n"),
    ]);
    let ui = Ui::admin_with(wf_client_with_config(
        WebFilterConfig {
            enabled: true,
            sources: vec![source("main", &url, "ads", 3600)],
            ..WebFilterConfig::default()
        },
        |_| {},
    ))
    .await;
    ui.t.state.allow_private_http_for_tests(true);

    let resp = ui.post("/services/webfilter/sources/main/sync", &[]).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert!(
        resp.location().contains("kind=success"),
        "{}",
        resp.location()
    );
    let stored = ui.t.state.config().webfilter.sources[0].clone();
    assert_eq!(stored.domains, vec!["one.example", "two.example"]);
    assert_eq!(stored.last_status.as_deref(), Some("ok: 2 domains"));

    let page = ui.get("/services/webfilter").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("ok: 2 domains"));

    let resp = ui.post("/services/webfilter/sources/main/sync", &[]).await;
    handle.join().expect("server thread");
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert!(
        resp.location().contains("kind=danger"),
        "{}",
        resp.location()
    );
    let stored = ui.t.state.config().webfilter.sources[0].clone();
    assert_eq!(stored.domains, vec!["one.example", "two.example"]);
    assert_eq!(
        stored.last_status.as_deref(),
        Some("error: category source returned HTTP 500")
    );
    assert!(!stored
        .last_status
        .as_deref()
        .unwrap()
        .contains("top-secret"));
}

// ------------------------------------------------------------------ antivirus

async fn ui_post(
    t: &TestClient,
    cookie: &str,
    csrf: &str,
    path: &str,
    fields: &[(&str, &str)],
) -> Resp {
    let mut form: Vec<(&str, &str)> = vec![("_csrf", csrf)];
    form.extend_from_slice(fields);
    t.post_form(path, Some(cookie), &form).await
}

fn av_client(extra: impl FnOnce(&mut Config)) -> TestClient {
    let hasher = opnrs_auth::PasswordHasher::testing();
    let mut cfg = base_config(&hasher);
    enable_plugins(&mut cfg, &["squid", "antivirus"]);
    cfg.squid.enabled = true;
    extra(&mut cfg);
    TestClient::from_config(cfg, hasher)
}

#[tokio::test]
async fn api_and_ui_antivirus_settings_status_and_validation() {
    let t = av_client(|_| {});
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let auth = [("cookie", cookie.as_str())];

    let get = t.get("/api/v1/antivirus", &auth).await;
    assert_eq!(get.status, StatusCode::OK, "{}", get.body);
    let initial = get.json()["data"].clone();
    assert_eq!(initial["enabled"], false);
    assert_eq!(initial["min_memory_mb"], 1536);

    let mut av = initial.clone();
    av["enabled"] = json!(true);
    av["fail_open"] = json!(true);
    av["max_file_size_mb"] = json!(30);
    av["min_memory_mb"] = json!(1536);
    let put = t
        .json_req(Method::PUT, "/api/v1/antivirus", Some(av.clone()), &hdr)
        .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.body);
    assert_eq!(put.json()["data"]["enabled"], true);
    assert_eq!(put.json()["data"]["fail_open"], true);
    assert_eq!(put.json()["data"]["max_file_size_mb"], 30);

    let mut bad = av.clone();
    bad["min_memory_mb"] = json!(100);
    let rejected = t
        .json_req(Method::PUT, "/api/v1/antivirus", Some(bad), &hdr)
        .await;
    assert_eq!(
        rejected.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        rejected.body
    );
    assert_eq!(t.state.config().antivirus.min_memory_mb, 1536);

    // Capability status with successful package checks and enough memory.
    t.mock.clear();
    t.mock.push_stdout("");
    t.mock.push_stdout("");
    t.mock.push_stdout("2147483648\n");
    let status = t.get("/api/v1/antivirus/status", &auth).await;
    assert_eq!(status.status, StatusCode::OK, "{}", status.body);
    let data = status.json()["data"].clone();
    assert_eq!(data["enabled"], true);
    assert_eq!(data["clamd_installed"], true);
    assert_eq!(data["c_icap_installed"], true);
    assert_eq!(data["memory_mb"], 2048);
    assert_eq!(data["memory_ok"], true);
    assert_eq!(data["ready"], true);
    assert_eq!(data["icap_host"], "127.0.0.1");
    assert_eq!(data["icap_port"], 1344);
    assert_eq!(data["clamd_socket"], "/var/run/clamd/clamd.sock");
    assert!(t.mock.was_called("pkg_info", &["-e", "clamav-*"]));
    assert!(t.mock.was_called("pkg_info", &["-e", "c-icap-*"]));
    assert!(t.mock.was_called("sysctl", &["-n", "hw.physmem"]));

    // Missing clamd and low memory keep the stack not ready.
    t.mock.push_output(1, "", "not installed");
    t.mock.push_output(0, "", "");
    t.mock.push_output(0, "104857600", "");
    let status = t.get("/api/v1/antivirus/status", &auth).await;
    assert_eq!(status.status, StatusCode::OK, "{}", status.body);
    let data = status.json()["data"].clone();
    assert_eq!(data["clamd_installed"], false);
    assert_eq!(data["c_icap_installed"], true);
    assert_eq!(data["memory_mb"], 100);
    assert_eq!(data["memory_ok"], false);
    assert_eq!(data["ready"], false);

    // UI page and settings form.
    let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
    let csrf = t.ui_csrf(&cookie).await;
    t.mock.push_stdout("");
    t.mock.push_stdout("");
    t.mock.push_stdout("2147483648\n");
    let page = t.get_cookie("/services/antivirus", &cookie).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    for needle in [
        "Antivirus",
        "Capability Status",
        "ClamAV",
        "c-icap",
        "2048 MB",
        "action=\"/services/antivirus/settings\"",
        "name=\"fail_open\"",
        "name=\"scan_executables\"",
        "name=\"scan_documents\"",
        "name=\"scan_archives\"",
        "name=\"block_encrypted_archives\"",
        "name=\"max_file_size_mb\"",
        "name=\"max_archive_depth\"",
        "name=\"scan_timeout_secs\"",
        "name=\"signature_update_interval_secs\"",
        "name=\"clamd_socket\"",
        "name=\"icap_host\"",
        "name=\"icap_port\"",
        "name=\"icap_service\"",
        "name=\"min_memory_mb\"",
        "name=\"description\"",
    ] {
        assert!(page.body.contains(needle), "missing {needle}");
    }

    let resp = ui_post(
        &t,
        &cookie,
        &csrf,
        "/services/antivirus/settings",
        &[
            ("enabled", "1"),
            ("fail_open", "1"),
            ("scan_executables", "1"),
            ("scan_archives", "1"),
            ("block_encrypted_archives", "1"),
            ("max_file_size_mb", "25"),
            ("max_archive_depth", "3"),
            ("scan_timeout_secs", "15"),
            ("signature_update_interval_secs", "7200"),
            ("clamd_socket", "/var/run/clamd/clamd.sock"),
            ("icap_host", "127.0.0.1"),
            ("icap_port", "1345"),
            ("icap_service", "squidclamav"),
            ("min_memory_mb", "2048"),
            ("description", "UI AV"),
        ],
    )
    .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert!(resp.location().contains("kind=success"));
    let av_cfg = t.state.config().antivirus;
    assert!(av_cfg.enabled);
    assert!(av_cfg.fail_open);
    assert!(av_cfg.scan_executables);
    assert!(!av_cfg.scan_documents);
    assert!(av_cfg.scan_archives);
    assert!(av_cfg.block_encrypted_archives);
    assert_eq!(av_cfg.max_file_size_mb, 25);
    assert_eq!(av_cfg.max_archive_depth, 3);
    assert_eq!(av_cfg.scan_timeout_secs, 15);
    assert_eq!(av_cfg.signature_update_interval_secs, 7200);
    assert_eq!(av_cfg.icap_port, 1345);
    assert_eq!(av_cfg.min_memory_mb, 2048);
    assert_eq!(av_cfg.description, "UI AV");

    let resp = ui_post(
        &t,
        &cookie,
        &csrf,
        "/services/antivirus/settings",
        &[
            ("enabled", "1"),
            ("scan_executables", "1"),
            ("scan_documents", "1"),
            ("scan_archives", "1"),
            ("max_file_size_mb", "25"),
            ("max_archive_depth", "3"),
            ("scan_timeout_secs", "15"),
            ("signature_update_interval_secs", "7200"),
            ("clamd_socket", "/var/run/clamd/clamd.sock"),
            ("icap_host", "127.0.0.1"),
            ("icap_port", "1344"),
            ("icap_service", "squidclamav"),
            ("min_memory_mb", "100"),
            ("description", "too low"),
        ],
    )
    .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(t.state.config().antivirus.min_memory_mb, 2048);

    let resp = ui_post(
        &t,
        &cookie,
        &csrf,
        "/services/antivirus/settings",
        &[
            ("max_file_size_mb", "20"),
            ("max_archive_depth", "2"),
            ("scan_timeout_secs", "10"),
            ("signature_update_interval_secs", "3600"),
            ("clamd_socket", "/var/run/clamd/clamd.sock"),
            ("icap_host", "not-an-ip"),
            ("icap_port", "1344"),
            ("icap_service", "squidclamav"),
            ("min_memory_mb", "1536"),
        ],
    )
    .await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST);

    let events = t.state.audit.read_events().unwrap();
    assert!(events
        .iter()
        .any(|e| e.action == "antivirus.settings.update"));
}
