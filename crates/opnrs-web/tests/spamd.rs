mod common;

use axum::http::{Method, StatusCode};
use common::{TestClient, ADMIN_PASSWORD};
use serde_json::{json, Value};

struct Ui {
    t: TestClient,
    cookie: String,
    csrf: String,
}

impl Ui {
    async fn admin() -> Self {
        let t = TestClient::new();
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

fn spamd_payload(sync_key: Option<&str>) -> Value {
    json!({
        "enabled": true,
        "mode": "greylist",
        "error_code": "450",
        "max_connections": 800,
        "max_black": null,
        "bind_address": "127.0.0.1",
        "port": 8025,
        "banner_hostname": "mail.example.test",
        "banner_version": "OPNrs-Spamd",
        "tls_cert": null,
        "tls_key": null,
        "passtime_minutes": 25,
        "greyexp_hours": 4,
        "whiteexp_hours": 864,
        "grey_stutter_seconds": 10,
        "char_delay_seconds": 1,
        "receive_window": null,
        "debug": false,
        "verbose": true,
        "low_priority_mx": null,
        "sync_listen": null,
        "sync_targets": [],
        "sync_key": sync_key,
        "allowed_domains": ["example.test"],
        "lists": [{
            "name": "blacklist1",
            "capability": "black",
            "message": "554 5.7.1 Spam rejected",
            "message_file": null,
            "method": "file",
            "source": "/etc/mail/spamd.blacklist"
        }],
        "all_order": ["blacklist1"],
        "pf_interfaces": ["em0"],
        "pf_smtp_port": 25,
        "spamlogd_enabled": false,
        "spamlogd_debug": false,
        "spamlogd_inbound_only": false,
        "spamlogd_interface": null,
        "spamlogd_pflog_interface": "pflog0",
        "spamlogd_whiteexp": null,
        "spamlogd_sync_targets": []
    })
}

fn settings_form<'a>(secret: &'a str, port: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("enabled", "1"),
        ("mode", "greylist"),
        ("error_code", "450"),
        ("max_connections", "800"),
        ("max_black", ""),
        ("bind_address", "127.0.0.1"),
        ("port", port),
        ("banner_hostname", "mail.example.test"),
        ("banner_version", "OPNrs-Spamd"),
        ("tls_cert", ""),
        ("tls_key", ""),
        ("passtime_minutes", "25"),
        ("greyexp_hours", "4"),
        ("whiteexp_hours", "864"),
        ("grey_stutter_seconds", "10"),
        ("char_delay_seconds", "1"),
        ("receive_window", ""),
        ("verbose", "1"),
        ("debug", ""),
        ("low_priority_mx", ""),
        ("sync_listen", "em1"),
        ("sync_targets", "192.0.2.20"),
        ("sync_key", secret),
        ("allowed_domains", "example.test\n@example.org"),
        ("all_order", ""),
        ("pf_interfaces", "em0"),
        ("pf_smtp_port", "25"),
        ("spamlogd_enabled", ""),
        ("spamlogd_debug", ""),
        ("spamlogd_inbound_only", ""),
        ("spamlogd_interface", ""),
        ("spamlogd_pflog_interface", "pflog0"),
        ("spamlogd_whiteexp", ""),
        ("spamlogd_sync_targets", ""),
    ]
}

#[tokio::test]
async fn spamd_api_requires_admin_redacts_and_preserves_sync_key() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    let default = t.get("/api/v1/spamd", &[("cookie", &cookie)]).await;
    assert_eq!(default.status, StatusCode::OK, "{}", default.body);
    let data = default.json()["data"].clone();
    assert_eq!(data["enabled"], false);
    assert_eq!(data["mode"], "greylist");
    assert_eq!(data["error_code"], "450");
    assert_eq!(data["bind_address"], "127.0.0.1");
    assert_eq!(data["port"], 8025);
    assert_eq!(data["pf_smtp_port"], 25);
    assert_eq!(data["spamlogd_enabled"], true);
    assert_eq!(data["sync_key"], Value::Null);

    let secret = "SpamdSyncSecret-2026";
    let put = t
        .json_req(
            Method::PUT,
            "/api/v1/spamd",
            Some(spamd_payload(Some(secret))),
            &hdr,
        )
        .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.body);
    assert_eq!(put.json()["data"]["sync_key"], "[redacted]");
    assert!(!put.body.contains(secret), "secret leaked in PUT response");
    let stored = t.state.config().spamd;
    assert!(stored.enabled);
    assert_eq!(stored.port, 8025);
    assert_eq!(stored.banner_hostname.as_deref(), Some("mail.example.test"));
    assert_eq!(stored.banner_version.as_deref(), Some("OPNrs-Spamd"));
    assert_eq!(stored.sync_key.as_deref(), Some(secret));
    assert_eq!(stored.allowed_domains, vec!["example.test"]);
    assert_eq!(stored.pf_interfaces, vec!["em0"]);
    assert_eq!(stored.lists.len(), 1);
    assert_eq!(stored.lists[0].name, "blacklist1");
    assert_eq!(stored.lists[0].method.as_str(), "file");
    assert_eq!(stored.all_order, vec!["blacklist1"]);

    let get = t.get("/api/v1/spamd", &[("cookie", &cookie)]).await;
    assert_eq!(get.status, StatusCode::OK);
    assert_eq!(get.json()["data"]["sync_key"], "[redacted]");
    assert!(!get.body.contains(secret), "secret leaked in GET");

    // Returning the placeholder preserves the stored key while editing other fields.
    let mut roundtrip = spamd_payload(Some("[redacted]"));
    roundtrip["port"] = json!(18026);
    let put = t
        .json_req(Method::PUT, "/api/v1/spamd", Some(roundtrip), &hdr)
        .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.body);
    assert_eq!(put.json()["data"]["sync_key"], "[redacted]");
    let stored = t.state.config().spamd;
    assert_eq!(stored.port, 18026);
    assert_eq!(stored.sync_key.as_deref(), Some(secret));

    // A new key replaces the stored value.
    let next_secret = "NewSpamdSyncSecret-2026";
    let put = t
        .json_req(
            Method::PUT,
            "/api/v1/spamd",
            Some(spamd_payload(Some(next_secret))),
            &hdr,
        )
        .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.body);
    assert_eq!(put.json()["data"]["sync_key"], "[redacted]");
    assert!(!put.body.contains(next_secret));
    assert_eq!(
        t.state.config().spamd.sync_key.as_deref(),
        Some(next_secret)
    );

    // Full configuration reads redact the key as well.
    let full = t.get("/api/v1/config", &[("cookie", &cookie)]).await;
    assert_eq!(full.status, StatusCode::OK);
    assert!(!full.body.contains(next_secret), "secret leaked in /config");
    assert_eq!(full.json()["data"]["spamd"]["sync_key"], "[redacted]");

    // Viewer and operator tokens may read but only admins may mutate.
    for role in ["viewer", "operator"] {
        let token = t.create_token(role).await;
        let auth = format!("Bearer {token}");
        let get = t.get("/api/v1/spamd", &[("authorization", &auth)]).await;
        assert_eq!(get.status, StatusCode::OK, "{role} GET: {}", get.body);
        assert!(!get.body.contains(next_secret));
        let mut attempted = spamd_payload(Some("AttemptedSecret"));
        attempted["port"] = json!(18027);
        let put = t
            .json_req(
                Method::PUT,
                "/api/v1/spamd",
                Some(attempted),
                &[("authorization", &auth)],
            )
            .await;
        assert_eq!(
            put.status,
            StatusCode::FORBIDDEN,
            "{role} PUT: {}",
            put.body
        );
    }
    let stored = t.state.config().spamd;
    assert_eq!(stored.port, 8025);
    assert_eq!(stored.sync_key.as_deref(), Some(next_secret));

    // Clearing the key with null succeeds; a later placeholder must not become a key.
    let put = t
        .json_req(
            Method::PUT,
            "/api/v1/spamd",
            Some(spamd_payload(None)),
            &hdr,
        )
        .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.body);
    assert_eq!(put.json()["data"]["sync_key"], Value::Null);
    assert_eq!(t.state.config().spamd.sync_key, None);

    let put = t
        .json_req(
            Method::PUT,
            "/api/v1/spamd",
            Some(spamd_payload(Some("[redacted]"))),
            &hdr,
        )
        .await;
    assert_eq!(put.status, StatusCode::BAD_REQUEST, "{}", put.body);
    assert_eq!(put.json()["error"]["code"], "invalid_input");
    assert!(put.body.contains("supply a key"));
    assert_eq!(t.state.config().spamd.sync_key, None);
}

#[tokio::test]
async fn spamd_api_validation_failures_return_422() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    let mut missing_message = spamd_payload(None);
    missing_message["lists"] = json!([{
        "name": "nomsg",
        "capability": "black",
        "message": null,
        "message_file": null,
        "method": "file",
        "source": "/etc/mail/spamd.list"
    }]);
    missing_message["all_order"] = json!(["nomsg"]);
    let resp = t
        .json_req(Method::PUT, "/api/v1/spamd", Some(missing_message), &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert_eq!(resp.json()["error"]["code"], "validation_failed");
    assert!(resp.body.contains("lists[0].message"));
    assert!(resp.body.contains("message_required"));
    assert!(!t.state.config().spamd.enabled);
    assert!(t.state.config().spamd.lists.is_empty());

    let mut bad_port = spamd_payload(None);
    bad_port["port"] = json!(0);
    let resp = t
        .json_req(Method::PUT, "/api/v1/spamd", Some(bad_port), &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert_eq!(resp.json()["error"]["code"], "validation_failed");
    assert!(resp.body.contains("invalid_port"));
    assert_eq!(t.state.config().spamd.port, 8025);
}

#[tokio::test]
async fn ui_spamd_settings_save_and_never_display_sync_key() {
    let ui = Ui::admin().await;
    let secret = "UiSpamdSyncSecret-2026";
    let resp = ui
        .post("/services/spamd/settings", &settings_form(secret, "18025"))
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert!(resp.location().contains("/services/spamd"));
    assert!(resp.location().contains("kind=success"));

    let cfg = ui.t.state.config().spamd;
    assert!(cfg.enabled);
    assert_eq!(cfg.mode, opnrs_services::spamd::SpamdMode::Greylist);
    assert_eq!(cfg.error_code.as_u16(), 450);
    assert_eq!(cfg.port, 18025);
    assert_eq!(cfg.banner_hostname.as_deref(), Some("mail.example.test"));
    assert!(cfg.verbose);
    assert_eq!(cfg.sync_listen.as_deref(), Some("em1"));
    assert_eq!(cfg.sync_targets, vec!["192.0.2.20"]);
    assert_eq!(cfg.sync_key.as_deref(), Some(secret));
    assert_eq!(cfg.allowed_domains, vec!["example.test", "@example.org"]);
    assert_eq!(cfg.pf_interfaces, vec!["em0"]);
    assert!(!cfg.spamlogd_enabled);

    let page = ui.get("/services/spamd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("<title>Spamd | OPNrs</title>"));
    assert!(page.body.contains("action=\"/services/spamd/settings\""));
    assert!(page.body.contains("action=\"/services/spamd/lists\""));
    assert!(page.body.contains("opnrs-plugin-spamd"));
    assert!(page.body.contains("/etc/mail/spamd.key"));
    assert!(page.body.contains("/help/man/spamd/spamd/8"));
    assert!(!page.body.contains(secret), "sync key rendered in HTML");
    assert!(page.body.contains("stored, leave blank to keep"));
    assert!(page.body.contains("value=\"18025\""));

    // Blank key field keeps the stored key while allowing other edits.
    let resp = ui
        .post("/services/spamd/settings", &settings_form("", "18027"))
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let cfg = ui.t.state.config().spamd;
    assert_eq!(cfg.port, 18027);
    assert_eq!(cfg.sync_key.as_deref(), Some(secret));
    let page = ui.get("/services/spamd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.body.contains(secret));

    // The [redacted] placeholder is also treated as keep-existing in the UI.
    let resp = ui
        .post(
            "/services/spamd/settings",
            &settings_form("[redacted]", "18028"),
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let cfg = ui.t.state.config().spamd;
    assert_eq!(cfg.port, 18028);
    assert_eq!(cfg.sync_key.as_deref(), Some(secret));

    // Port 0 fails model validation and renders the 422 page.
    let bad = ui
        .post("/services/spamd/settings", &settings_form("", "0"))
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(bad.body.contains("Error 422"));
    assert_eq!(ui.t.state.config().spamd.port, 18028);
}

#[tokio::test]
async fn ui_spamd_lists_add_delete_and_update_all_order() {
    let ui = Ui::admin().await;

    let page = ui.get("/services/spamd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("No lists configured yet"));
    assert!(page.body.contains("not configured"));

    let add_black = ui
        .post(
            "/services/spamd/lists",
            &[
                ("name", "blacklist1"),
                ("capability", "black"),
                ("method", "file"),
                ("source", "/etc/mail/spamd.blacklist"),
                ("message", "554 5.7.1 Spam rejected"),
                ("message_file", ""),
            ],
        )
        .await;
    assert_eq!(
        add_black.status,
        StatusCode::SEE_OTHER,
        "{}",
        add_black.body
    );
    assert!(add_black.location().contains("kind=success"));
    {
        let cfg = ui.t.state.config().spamd;
        assert_eq!(cfg.lists.len(), 1);
        assert_eq!(cfg.lists[0].name, "blacklist1");
        assert_eq!(cfg.lists[0].capability.as_str(), "black");
        assert_eq!(cfg.lists[0].method.as_str(), "file");
        assert_eq!(
            cfg.lists[0].message.as_deref(),
            Some("554 5.7.1 Spam rejected")
        );
        assert_eq!(cfg.lists[0].message_file, None);
        assert_eq!(cfg.all_order, vec!["blacklist1"]);
    }

    let add_white = ui
        .post(
            "/services/spamd/lists",
            &[
                ("name", "allowlist1"),
                ("capability", "white"),
                ("method", "https"),
                ("source", "lists.example.test/allowlist.txt"),
                ("message", ""),
                ("message_file", ""),
            ],
        )
        .await;
    assert_eq!(
        add_white.status,
        StatusCode::SEE_OTHER,
        "{}",
        add_white.body
    );
    {
        let cfg = ui.t.state.config().spamd;
        assert_eq!(cfg.lists.len(), 2);
        assert_eq!(cfg.lists[1].name, "allowlist1");
        assert_eq!(cfg.lists[1].capability.as_str(), "white");
        assert_eq!(cfg.lists[1].method.as_str(), "https");
        assert_eq!(cfg.lists[1].source, "lists.example.test/allowlist.txt");
        assert_eq!(cfg.all_order, vec!["blacklist1", "allowlist1"]);
    }

    // Blacklists without a message or message file fail validation.
    let bad = ui
        .post(
            "/services/spamd/lists",
            &[
                ("name", "badblack"),
                ("capability", "black"),
                ("method", "file"),
                ("source", "/etc/mail/spamd.bad"),
                ("message", ""),
                ("message_file", ""),
            ],
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", bad.body);
    assert!(bad.body.contains("Error 422"));
    assert_eq!(ui.t.state.config().spamd.lists.len(), 2);

    // Duplicate list names fail validation.
    let dup = ui
        .post(
            "/services/spamd/lists",
            &[
                ("name", "blacklist1"),
                ("capability", "black"),
                ("method", "file"),
                ("source", "/etc/mail/spamd.other"),
                ("message", "554 duplicate"),
                ("message_file", ""),
            ],
        )
        .await;
    assert_eq!(dup.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", dup.body);
    assert_eq!(ui.t.state.config().spamd.lists.len(), 2);

    // all_order accepts comma separated names on the settings form.
    let reorder = ui
        .post(
            "/services/spamd/settings",
            &[("all_order", "allowlist1, blacklist1")],
        )
        .await;
    assert_eq!(reorder.status, StatusCode::SEE_OTHER, "{}", reorder.body);
    assert_eq!(
        ui.t.state.config().spamd.all_order,
        vec!["allowlist1", "blacklist1"]
    );

    let page = ui.get("/services/spamd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("blacklist1"));
    assert!(page.body.contains("allowlist1"));
    assert!(page.body.contains("list(s)"));
    assert!(page.body.contains("554 5.7.1 Spam rejected"));
    assert!(page.body.contains("/services/spamd/lists/0/delete"));
    assert!(page.body.contains("/services/spamd/lists/1/delete"));
    assert!(page.body.contains("allowlist1 : blacklist1"));

    let del = ui.post("/services/spamd/lists/0/delete", &[]).await;
    assert_eq!(del.status, StatusCode::SEE_OTHER, "{}", del.body);
    let cfg = ui.t.state.config().spamd;
    assert_eq!(cfg.lists.len(), 1);
    assert_eq!(cfg.lists[0].name, "allowlist1");
    assert_eq!(cfg.all_order, vec!["allowlist1"]);

    let del = ui.post("/services/spamd/lists/9/delete", &[]).await;
    assert_eq!(del.status, StatusCode::NOT_FOUND, "{}", del.body);
    assert_eq!(ui.t.state.config().spamd.lists.len(), 1);

    let del = ui.post("/services/spamd/lists/0/delete", &[]).await;
    assert_eq!(del.status, StatusCode::SEE_OTHER, "{}", del.body);
    let cfg = ui.t.state.config().spamd;
    assert!(cfg.lists.is_empty());
    assert!(cfg.all_order.is_empty());
    let page = ui.get("/services/spamd").await;
    assert!(page.body.contains("No lists configured yet"));
}

#[tokio::test]
async fn ui_spamd_non_admin_mutations_are_forbidden() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let created = t
        .json_req(
            Method::POST,
            "/api/v1/users",
            Some(json!({
                "username": "viewer1",
                "password": "Quiet-Passw0rd#77",
                "role": "viewer"
            })),
            &hdr,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let vc = t.ui_login("viewer1", "Quiet-Passw0rd#77").await;
    let vcsrf = t.ui_csrf(&vc).await;
    let page = t.get_cookie("/services/spamd", &vc).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("action=\"/services/spamd/settings\""));

    let form = [
        ("_csrf", vcsrf.as_str()),
        ("enabled", "1"),
        ("bind_address", "127.0.0.1"),
        ("port", "18025"),
    ];
    let resp = t
        .post_form("/services/spamd/settings", Some(&vc), &form)
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN, "{}", resp.body);
    assert!(resp.body.contains("administrator privileges required"));
    assert!(!t.state.config().spamd.enabled);

    let resp = t
        .post_form(
            "/services/spamd/lists",
            Some(&vc),
            &[
                ("_csrf", vcsrf.as_str()),
                ("name", "viewerlist"),
                ("capability", "black"),
                ("method", "file"),
                ("source", "/etc/mail/spamd.list"),
                ("message", "554 denied"),
                ("message_file", ""),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN, "{}", resp.body);
    assert!(t.state.config().spamd.lists.is_empty());

    let resp = t
        .post_form(
            "/services/spamd/lists/0/delete",
            Some(&vc),
            &[("_csrf", vcsrf.as_str())],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN, "{}", resp.body);
}
