mod common;

use axum::http::{Method, StatusCode};
use common::{extract_meta_csrf, Resp, TestClient, ADMIN_PASSWORD};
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

    async fn post(&self, path: &str, fields: &[(&str, &str)]) -> Resp {
        let mut form: Vec<(&str, &str)> = vec![("_csrf", &self.csrf)];
        form.extend_from_slice(fields);
        self.t.post_form(path, Some(&self.cookie), &form).await
    }

    async fn get(&self, path: &str) -> Resp {
        self.t.get_cookie(path, &self.cookie).await
    }
}

fn assert_created(resp: &Resp) {
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "unexpected response: {}",
        &resp.body[..resp.body.len().min(600)]
    );
}

fn radiusd_payload() -> Value {
    json!({
        "enabled": true,
        "listeners": [
            {"address": "127.0.0.1", "accounting": false, "port": 18120},
            {"address": "127.0.0.1", "accounting": true, "port": 18121}
        ],
        "clients": [
            {"network": "127.0.0.1/32", "secret": "ClientSecret2026", "msgauth_required": true},
            {"network": "192.0.2.0/24", "secret": "SecondClientSecret2026", "msgauth_required": false}
        ],
        "modules": [
            {
                "name": "radius",
                "path": null,
                "options": [
                    {"key": "secret", "value": "ModuleSecret2026"},
                    {"key": "server", "value": "127.0.0.1"}
                ]
            },
            {"name": "standard", "path": null, "options": []}
        ],
        "authenticate": [
            {"patterns": ["*"], "module": "radius", "decorate_by": ["standard"]}
        ],
        "authentication_filters": [],
        "accounting": [
            {"quick": false, "patterns": ["*"], "module": "standard", "decorate_by": []}
        ]
    })
}

#[tokio::test]
async fn api_radiusd_redaction_preserve_and_admin_only() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    let create = t
        .json_req(
            Method::PUT,
            "/api/v1/radiusd",
            Some(radiusd_payload()),
            &hdr,
        )
        .await;
    assert_eq!(create.status, StatusCode::OK, "{}", create.body);
    for secret in [
        "ClientSecret2026",
        "SecondClientSecret2026",
        "ModuleSecret2026",
    ] {
        assert!(
            !create.body.contains(secret),
            "PUT response leaked {secret}: {}",
            create.body
        );
    }
    let created = create.json();
    assert_eq!(created["data"]["enabled"], true);
    assert_eq!(created["data"]["clients"][0]["secret"], "[redacted]");
    assert_eq!(created["data"]["clients"][1]["secret"], "[redacted]");
    assert_eq!(
        created["data"]["modules"][0]["options"][0]["value"],
        "[redacted]"
    );
    assert_eq!(
        created["data"]["modules"][0]["options"][1]["value"],
        "127.0.0.1"
    );
    let stored = t.state.config().radiusd;
    assert_eq!(stored.clients[0].secret, "ClientSecret2026");
    assert_eq!(stored.clients[1].secret, "SecondClientSecret2026");
    assert_eq!(stored.modules[0].options[0].value, "ModuleSecret2026");
    assert_eq!(stored.modules[0].options[1].value, "127.0.0.1");

    let get = t
        .get("/api/v1/radiusd", &[("cookie", cookie.as_str())])
        .await;
    assert_eq!(get.status, StatusCode::OK);
    assert!(!get.body.contains("ClientSecret2026"));
    assert!(!get.body.contains("SecondClientSecret2026"));
    assert!(!get.body.contains("ModuleSecret2026"));
    assert_eq!(get.json()["data"]["clients"][0]["secret"], "[redacted]");
    assert_eq!(
        get.json()["data"]["modules"][0]["options"][0]["value"],
        "[redacted]"
    );

    // Re-submitting redacted placeholders preserves stored secrets while
    // applying other edits.
    let mut update = radiusd_payload();
    update["clients"][0]["secret"] = json!("[redacted]");
    update["clients"][1]["secret"] = json!("[redacted]");
    update["modules"][0]["options"][0]["value"] = json!("[redacted]");
    update["modules"][0]["options"][1]["value"] = json!("127.0.0.2");
    update["listeners"][0]["port"] = json!(18130);
    let updated = t
        .json_req(Method::PUT, "/api/v1/radiusd", Some(update), &hdr)
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.body);
    assert!(!updated.body.contains("ClientSecret2026"));
    assert!(!updated.body.contains("ModuleSecret2026"));
    let stored = t.state.config().radiusd;
    assert_eq!(stored.clients[0].secret, "ClientSecret2026");
    assert_eq!(stored.clients[1].secret, "SecondClientSecret2026");
    assert_eq!(stored.modules[0].options[0].value, "ModuleSecret2026");
    assert_eq!(stored.modules[0].options[1].value, "127.0.0.2");
    assert_eq!(stored.listeners[0].port, Some(18130));

    // A placeholder for a brand-new client must never become a credential.
    let mut fresh = radiusd_payload();
    fresh["clients"][0]["network"] = json!("203.0.113.0/24");
    fresh["clients"][0]["secret"] = json!("[redacted]");
    fresh["clients"][1]["secret"] = json!("[redacted]");
    fresh["modules"][0]["options"][0]["value"] = json!("[redacted]");
    let r = t
        .json_req(Method::PUT, "/api/v1/radiusd", Some(fresh), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_eq!(t.state.config().radiusd.clients.len(), 2);

    // A placeholder for a brand-new module secret option is also rejected.
    let mut fresh_mod = radiusd_payload();
    fresh_mod["clients"][0]["secret"] = json!("[redacted]");
    fresh_mod["clients"][1]["secret"] = json!("[redacted]");
    fresh_mod["modules"][0]["options"][0]["value"] = json!("[redacted]");
    fresh_mod["modules"][0]["name"] = json!("file");
    let r = t
        .json_req(Method::PUT, "/api/v1/radiusd", Some(fresh_mod), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);

    // Invalid RADIUS configuration returns 422 and does not persist.
    let mut invalid = radiusd_payload();
    invalid["listeners"] = json!([]);
    let r = t
        .json_req(Method::PUT, "/api/v1/radiusd", Some(invalid), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.body);

    let operator = t.create_token("operator").await;
    let viewer = t.create_token("viewer").await;
    let op_auth = format!("Bearer {operator}");
    let viewer_auth = format!("Bearer {viewer}");
    for (label, auth) in [("operator", &op_auth), ("viewer", &viewer_auth)] {
        let r = t
            .json_req(
                Method::PUT,
                "/api/v1/radiusd",
                Some(radiusd_payload()),
                &[("authorization", auth)],
            )
            .await;
        assert_eq!(
            r.status,
            StatusCode::FORBIDDEN,
            "{label} PUT radiusd: {}",
            r.body
        );
        let get = t.get("/api/v1/radiusd", &[("authorization", auth)]).await;
        assert_eq!(get.status, StatusCode::OK, "{label} GET radiusd");
        assert!(!get.body.contains("ClientSecret2026"));
    }
}

#[tokio::test]
async fn api_tftpd_rtrd_bgplgd_roundtrip_rbac_and_validation() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let operator = t.create_token("operator").await;
    let viewer = t.create_token("viewer").await;
    let op_auth = format!("Bearer {operator}");
    let viewer_auth = format!("Bearer {viewer}");

    // TFTP server
    let tftp = json!({
        "enabled": true,
        "directory": "/tftpboot",
        "listen_address": "127.0.0.1",
        "port": 16969,
        "ipv4_only": true,
        "ipv6_only": false,
        "create_files": true,
        "write": true,
        "ip_subdirs": true,
        "rewrite_socket": null,
        "verbose": true,
        "foreground": false
    });
    let r = t
        .json_req(Method::PUT, "/api/v1/tftpd", Some(tftp.clone()), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["data"]["directory"], "/tftpboot");
    assert_eq!(r.json()["data"]["port"], 16969);
    assert_eq!(r.json()["data"]["create_files"], true);
    let get = t.get("/api/v1/tftpd", &[("cookie", cookie.as_str())]).await;
    assert_eq!(get.status, StatusCode::OK);
    assert_eq!(get.json()["data"]["listen_address"], "127.0.0.1");
    assert_eq!(get.json()["data"]["verbose"], true);

    let mut invalid_tftp = tftp.clone();
    invalid_tftp["ipv6_only"] = json!(true);
    let r = t
        .json_req(Method::PUT, "/api/v1/tftpd", Some(invalid_tftp), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.body);

    let mut op_tftp = tftp.clone();
    op_tftp["port"] = json!(16970);
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/tftpd",
            Some(op_tftp),
            &[("authorization", &op_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "operator tftpd: {}", r.body);
    assert_eq!(t.state.config().tftpd.port, Some(16970));
    let mut viewer_tftp = tftp.clone();
    viewer_tftp["port"] = json!(16971);
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/tftpd",
            Some(viewer_tftp),
            &[("authorization", &viewer_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "viewer tftpd: {}", r.body);
    assert_eq!(t.state.config().tftpd.port, Some(16970));

    // RPKI-to-Router
    let rtrd = json!({
        "enabled": true,
        "bind_address": "127.0.0.1",
        "max_version": 1,
        "port": 18323,
        "socket": "/tmp/opnrs-rtrd.sock",
        "verbose": true,
        "foreground": false
    });
    let r = t
        .json_req(Method::PUT, "/api/v1/rtrd", Some(rtrd.clone()), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["data"]["max_version"], 1);
    assert_eq!(r.json()["data"]["socket"], "/tmp/opnrs-rtrd.sock");
    let get = t.get("/api/v1/rtrd", &[("cookie", cookie.as_str())]).await;
    assert_eq!(get.status, StatusCode::OK);
    assert_eq!(get.json()["data"]["bind_address"], "127.0.0.1");
    assert_eq!(get.json()["data"]["port"], 18323);
    assert_eq!(get.json()["data"]["verbose"], true);

    let mut invalid_rtrd = rtrd.clone();
    invalid_rtrd["max_version"] = json!(3);
    let r = t
        .json_req(Method::PUT, "/api/v1/rtrd", Some(invalid_rtrd), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.body);

    let mut op_rtrd = rtrd.clone();
    op_rtrd["port"] = json!(18324);
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/rtrd",
            Some(op_rtrd),
            &[("authorization", &op_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "operator rtrd: {}", r.body);
    assert_eq!(t.state.config().rtrd.port, 18324);
    let mut viewer_rtrd = rtrd.clone();
    viewer_rtrd["port"] = json!(18325);
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/rtrd",
            Some(viewer_rtrd),
            &[("authorization", &viewer_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "viewer rtrd: {}", r.body);
    assert_eq!(t.state.config().rtrd.port, 18324);

    // BGP looking glass
    let bgplgd = json!({
        "enabled": true,
        "socket": "/tmp/opnrs-bgplgd.sock",
        "bgpd_socket": "/var/run/bgpd.rsock",
        "bgpctl_path": "/usr/sbin/bgpctl",
        "user": "www",
        "foreground": true
    });
    let r = t
        .json_req(Method::PUT, "/api/v1/bgplgd", Some(bgplgd.clone()), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["data"]["user"], "www");
    assert_eq!(r.json()["data"]["foreground"], true);
    let get = t
        .get("/api/v1/bgplgd", &[("cookie", cookie.as_str())])
        .await;
    assert_eq!(get.status, StatusCode::OK);
    assert_eq!(get.json()["data"]["socket"], "/tmp/opnrs-bgplgd.sock");
    assert_eq!(get.json()["data"]["bgpd_socket"], "/var/run/bgpd.rsock");
    assert_eq!(get.json()["data"]["bgpctl_path"], "/usr/sbin/bgpctl");

    let mut invalid_bgplgd = bgplgd.clone();
    invalid_bgplgd["user"] = json!("BAD");
    let r = t
        .json_req(Method::PUT, "/api/v1/bgplgd", Some(invalid_bgplgd), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.body);

    let mut op_bgplgd = bgplgd.clone();
    op_bgplgd["user"] = json!("_bgplgd");
    op_bgplgd["foreground"] = json!(false);
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/bgplgd",
            Some(op_bgplgd),
            &[("authorization", &op_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "operator bgplgd: {}", r.body);
    assert_eq!(t.state.config().bgplgd.user.as_deref(), Some("_bgplgd"));
    let mut viewer_bgplgd = bgplgd.clone();
    viewer_bgplgd["user"] = json!("www");
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/bgplgd",
            Some(viewer_bgplgd),
            &[("authorization", &viewer_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "viewer bgplgd: {}", r.body);
    assert_eq!(t.state.config().bgplgd.user.as_deref(), Some("_bgplgd"));
}

#[tokio::test]
async fn ui_gateway_extra_pages_render_forms_and_chrome() {
    let ui = Ui::admin().await;

    for (path, title, markers) in [
        (
            "/services/radiusd",
            "RADIUS Server",
            vec![
                "action=\"/services/radiusd/settings\"",
                "action=\"/services/radiusd/clients\"",
                "action=\"/services/radiusd/modules\"",
                "name=\"listeners\"",
                "name=\"authenticate\"",
                "name=\"authentication_filters\"",
                "name=\"accounting\"",
                "name=\"network\"",
                "name=\"secret\"",
                "name=\"msgauth_required\"",
                "name=\"options\"",
                "radiusd.conf",
            ],
        ),
        (
            "/services/tftpd",
            "TFTP Server",
            vec![
                "action=\"/services/tftpd/settings\"",
                "name=\"directory\"",
                "name=\"listen_address\"",
                "name=\"port\"",
                "name=\"ipv4_only\"",
                "name=\"ipv6_only\"",
                "name=\"create_files\"",
                "name=\"write\"",
                "name=\"ip_subdirs\"",
                "name=\"rewrite_socket\"",
                "name=\"verbose\"",
                "name=\"foreground\"",
                "Rendered flags preview",
            ],
        ),
        (
            "/routing/rtrd",
            "RPKI-to-Router (rtrd)",
            vec![
                "action=\"/routing/rtrd/settings\"",
                "name=\"bind_address\"",
                "name=\"max_version\"",
                "name=\"port\"",
                "name=\"socket\"",
                "name=\"verbose\"",
                "name=\"foreground\"",
                "rtrctl",
            ],
        ),
        (
            "/services/bgplgd",
            "BGP Looking Glass (bgplgd)",
            vec![
                "action=\"/services/bgplgd/settings\"",
                "name=\"socket\"",
                "name=\"bgpd_socket\"",
                "name=\"bgpctl_path\"",
                "name=\"user\"",
                "name=\"foreground\"",
                "FastCGI",
            ],
        ),
    ] {
        let page = ui.get(path).await;
        assert_eq!(page.status, StatusCode::OK, "{path}");
        assert!(
            page.body
                .contains(&format!("<title>{title} | OPNrs</title>")),
            "{path} missing title {title}"
        );
        assert!(
            page.body.contains(&format!("<h1>{title}</h1>")),
            "{path} missing heading {title}"
        );
        assert!(
            page.body.contains(&format!("href=\"{path}\"")),
            "{path} missing menu link"
        );
        assert!(page.body.contains("name=\"_csrf\""), "{path} missing csrf");
        for marker in markers {
            assert!(page.body.contains(marker), "{path} missing marker {marker}");
        }
    }

    let rtrd = ui.get("/routing/rtrd").await;
    for value in ["0", "1", "2"] {
        assert!(
            rtrd.body.contains(&format!("<option value=\"{value}\"")),
            "rtrd missing max_version option {value}"
        );
    }
}

#[tokio::test]
async fn ui_radiusd_flow_and_secret_boundaries() {
    let ui = Ui::admin().await;

    let resp = ui
        .post(
            "/services/radiusd/clients",
            &[
                ("network", "127.0.0.1/32"),
                ("secret", "UiClientSecret2026"),
                ("msgauth_required", "1"),
            ],
        )
        .await;
    assert_created(&resp);
    {
        let cfg = ui.t.state.config();
        assert_eq!(cfg.radiusd.clients.len(), 1);
        assert_eq!(cfg.radiusd.clients[0].secret, "UiClientSecret2026");
        assert!(cfg.radiusd.clients[0].msgauth_required);
    }

    // Default msgauth-required is true when the field is omitted; explicit 0
    // disables it.
    let resp = ui
        .post(
            "/services/radiusd/clients",
            &[
                ("network", "10.10.0.0/16"),
                ("secret", "SecondUiSecret2026"),
            ],
        )
        .await;
    assert_created(&resp);
    let resp = ui
        .post(
            "/services/radiusd/clients",
            &[
                ("network", "10.11.0.0/16"),
                ("secret", "ThirdUiSecret2026"),
                ("msgauth_required", "0"),
            ],
        )
        .await;
    assert_created(&resp);
    {
        let cfg = ui.t.state.config();
        assert!(cfg.radiusd.clients[1].msgauth_required);
        assert!(!cfg.radiusd.clients[2].msgauth_required);
    }

    // Duplicate network is rejected by config validation (422).
    let dup = ui
        .post(
            "/services/radiusd/clients",
            &[("network", "127.0.0.1/32"), ("secret", "AnotherSecret2026")],
        )
        .await;
    assert_eq!(dup.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", dup.body);
    assert!(dup.body.contains("Error 422"));
    // Syntax errors are rejected with 400.
    assert_eq!(
        ui.post(
            "/services/radiusd/clients",
            &[("network", "not-a-network"), ("secret", "SomeSecret2026")]
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        ui.post(
            "/services/radiusd/clients",
            &[("network", "203.0.113.0/24"), ("secret", "")]
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(ui.t.state.config().radiusd.clients.len(), 3);

    // Modules: predefined with secret option, plain predefined, custom path.
    let resp = ui
        .post(
            "/services/radiusd/modules",
            &[
                ("name", "radius"),
                ("path", ""),
                ("options", "secret=UiModuleSecret2026\nserver=127.0.0.1"),
            ],
        )
        .await;
    assert_created(&resp);
    let resp = ui
        .post(
            "/services/radiusd/modules",
            &[("name", "standard"), ("path", ""), ("options", "")],
        )
        .await;
    assert_created(&resp);
    let resp = ui
        .post(
            "/services/radiusd/modules",
            &[
                ("name", "strip-realm"),
                ("path", "/usr/libexec/radiusd/radiusd_standard"),
                ("options", "strip-atmark-realm=true"),
            ],
        )
        .await;
    assert_created(&resp);
    {
        let cfg = ui.t.state.config();
        assert_eq!(cfg.radiusd.modules.len(), 3);
        assert_eq!(cfg.radiusd.modules[0].name, "radius");
        assert_eq!(cfg.radiusd.modules[0].path, None);
        assert_eq!(cfg.radiusd.modules[0].options.len(), 2);
        assert_eq!(
            cfg.radiusd.modules[0].options[0].value,
            "UiModuleSecret2026"
        );
        assert_eq!(cfg.radiusd.modules[1].name, "standard");
        assert_eq!(cfg.radiusd.modules[2].name, "strip-realm");
        assert_eq!(
            cfg.radiusd.modules[2].path.as_deref(),
            Some("/usr/libexec/radiusd/radiusd_standard")
        );
    }
    let bad_module = ui
        .post(
            "/services/radiusd/modules",
            &[("name", "bad"), ("path", ""), ("options", "no-equals-sign")],
        )
        .await;
    assert_eq!(bad_module.status, StatusCode::BAD_REQUEST);
    assert_eq!(ui.t.state.config().radiusd.modules.len(), 3);

    // Settings save listeners/rules and preserve clients/modules untouched.
    let resp = ui
        .post(
            "/services/radiusd/settings",
            &[
                ("enabled", "1"),
                (
                    "listeners",
                    "127.0.0.1 accounting port 18121\n127.0.0.1 port 18120",
                ),
                ("authenticate", "* by radius decorate-by standard"),
                ("authentication_filters", "*@corp by standard"),
                ("accounting", "quick * to standard decorate-by radius"),
            ],
        )
        .await;
    assert_created(&resp);
    {
        let cfg = ui.t.state.config();
        let r = cfg.radiusd;
        assert!(r.enabled);
        assert_eq!(r.listeners.len(), 2);
        assert!(r.listeners[0].accounting);
        assert_eq!(r.listeners[0].port, Some(18121));
        assert!(!r.listeners[1].accounting);
        assert_eq!(r.listeners[1].port, Some(18120));
        assert_eq!(r.authenticate.len(), 1);
        assert_eq!(r.authenticate[0].patterns, vec!["*"]);
        assert_eq!(r.authenticate[0].module, "radius");
        assert_eq!(r.authenticate[0].decorate_by, vec!["standard"]);
        assert_eq!(r.authentication_filters.len(), 1);
        assert_eq!(r.authentication_filters[0].module, "standard");
        assert_eq!(r.accounting.len(), 1);
        assert!(r.accounting[0].quick);
        assert_eq!(r.accounting[0].patterns, vec!["*"]);
        assert_eq!(r.accounting[0].module, "standard");
        assert_eq!(r.accounting[0].decorate_by, vec!["radius"]);
        assert_eq!(r.clients.len(), 3);
        assert_eq!(r.clients[0].secret, "UiClientSecret2026");
        assert_eq!(r.modules.len(), 3);
        assert_eq!(r.modules[0].options[0].value, "UiModuleSecret2026");
    }

    let page = ui.get("/services/radiusd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("127.0.0.1/32"));
    assert!(page.body.contains("configured"));
    assert!(page.body.contains("[redacted]"));
    assert!(page.body.contains("radius"));
    assert!(page.body.contains("standard"));
    assert!(page.body.contains("strip-realm"));
    assert!(page.body.contains("server=127.0.0.1"));
    assert!(page.body.contains("badge badge-warning\">secret</span>"));
    assert!(page.body.contains("127.0.0.1 accounting port 18121"));
    assert!(page.body.contains("* by radius decorate-by standard"));
    assert!(page.body.contains("quick * to standard decorate-by radius"));
    assert!(page.body.contains("/services/radiusd/clients/0/delete"));
    assert!(page.body.contains("/services/radiusd/modules/0/delete"));
    for secret in [
        "UiClientSecret2026",
        "SecondUiSecret2026",
        "ThirdUiSecret2026",
        "UiModuleSecret2026",
    ] {
        assert!(!page.body.contains(secret), "page leaked {secret}");
    }
    let api =
        ui.t.get("/api/v1/radiusd", &[("cookie", ui.cookie.as_str())])
            .await;
    assert_eq!(api.status, StatusCode::OK);
    for secret in [
        "UiClientSecret2026",
        "SecondUiSecret2026",
        "ThirdUiSecret2026",
        "UiModuleSecret2026",
    ] {
        assert!(!api.body.contains(secret), "API leaked {secret}");
    }
    assert_eq!(api.json()["data"]["clients"][0]["secret"], "[redacted]");
    assert_eq!(
        api.json()["data"]["modules"][0]["options"][0]["value"],
        "[redacted]"
    );

    // Syntax failures return 400; model validation failures return 422.
    for fields in [
        vec![
            ("enabled", "1"),
            ("listeners", "127.0.0.1 bogus"),
            ("authenticate", "* by radius"),
            ("accounting", ""),
        ],
        vec![
            ("enabled", "1"),
            ("listeners", "127.0.0.1 port nope"),
            ("authenticate", "* by radius"),
            ("accounting", ""),
        ],
        vec![
            ("enabled", "1"),
            ("listeners", "127.0.0.1 port 18120"),
            ("authenticate", "* radius"),
            ("accounting", ""),
        ],
        vec![
            ("enabled", "1"),
            ("listeners", "127.0.0.1 port 18120"),
            ("authenticate", ""),
            ("accounting", "* standard"),
        ],
    ] {
        let resp = ui.post("/services/radiusd/settings", &fields).await;
        assert_eq!(
            resp.status,
            StatusCode::BAD_REQUEST,
            "fields {fields:?}: {}",
            resp.body
        );
    }
    let unknown = ui
        .post(
            "/services/radiusd/settings",
            &[
                ("enabled", "1"),
                ("listeners", "127.0.0.1 port 18120"),
                ("authenticate", "* by missing-module"),
                ("accounting", ""),
            ],
        )
        .await;
    assert_eq!(
        unknown.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        unknown.body
    );
    assert!(ui.t.state.config().radiusd.enabled);

    // Custom module not referenced by rules can be deleted; referenced module
    // deletion is rejected by validation until rules are cleared.
    assert_created(&ui.post("/services/radiusd/modules/2/delete", &[]).await);
    assert_eq!(ui.t.state.config().radiusd.modules.len(), 2);
    let referenced = ui.post("/services/radiusd/modules/0/delete", &[]).await;
    assert_eq!(
        referenced.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        referenced.body
    );
    assert_eq!(ui.t.state.config().radiusd.modules.len(), 2);
    assert_eq!(
        ui.post("/services/radiusd/modules/99/delete", &[])
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // Disable and clear rules, then remove clients and modules.
    assert_created(
        &ui.post(
            "/services/radiusd/settings",
            &[
                ("enabled", ""),
                ("listeners", "127.0.0.1 port 18120"),
                ("authenticate", ""),
                ("authentication_filters", ""),
                ("accounting", ""),
            ],
        )
        .await,
    );
    {
        let r = ui.t.state.config().radiusd;
        assert_eq!(r.modules[0].options[0].value, "UiModuleSecret2026");
    }
    assert_created(&ui.post("/services/radiusd/clients/0/delete", &[]).await);
    assert_created(&ui.post("/services/radiusd/clients/0/delete", &[]).await);
    assert_created(&ui.post("/services/radiusd/clients/0/delete", &[]).await);
    assert_eq!(ui.t.state.config().radiusd.clients.len(), 0);
    assert_eq!(
        ui.post("/services/radiusd/clients/0/delete", &[])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_created(&ui.post("/services/radiusd/modules/0/delete", &[]).await);
    assert_created(&ui.post("/services/radiusd/modules/0/delete", &[]).await);
    assert!(ui.t.state.config().radiusd.modules.is_empty());
    assert_eq!(
        ui.post("/services/radiusd/modules/0/delete", &[])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn ui_tftpd_rtrd_bgplgd_settings_flows() {
    let ui = Ui::admin().await;

    // TFTP server settings
    let tftp_fields = [
        ("enabled", "1"),
        ("directory", "/tftpboot"),
        ("listen_address", "127.0.0.1"),
        ("port", "16969"),
        ("ipv4_only", "1"),
        ("ipv6_only", ""),
        ("create_files", "1"),
        ("write", "1"),
        ("ip_subdirs", "1"),
        ("rewrite_socket", ""),
        ("verbose", "1"),
        ("foreground", ""),
    ];
    assert_created(&ui.post("/services/tftpd/settings", &tftp_fields).await);
    {
        let cfg = ui.t.state.config();
        let t = &cfg.tftpd;
        assert!(t.enabled);
        assert_eq!(t.directory, "/tftpboot");
        assert_eq!(t.listen_address, Some("127.0.0.1".parse().unwrap()));
        assert_eq!(t.port, Some(16969));
        assert!(t.ipv4_only);
        assert!(!t.ipv6_only);
        assert!(t.create_files);
        assert!(t.write);
        assert!(t.ip_subdirs);
        assert_eq!(t.rewrite_socket, None);
        assert!(t.verbose);
        assert!(!t.foreground);
    }
    let page = ui.get("/services/tftpd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page
        .body
        .contains("tftpd -4 -c -i -l 127.0.0.1 -p 16969 -v /tftpboot"));
    assert!(page.body.contains("value=\"/tftpboot\""));
    assert!(page.body.contains("value=\"127.0.0.1\""));

    let conflict = [
        ("enabled", "1"),
        ("directory", "/tftpboot"),
        ("listen_address", "127.0.0.1"),
        ("port", "16969"),
        ("ipv4_only", "1"),
        ("ipv6_only", "1"),
    ];
    let resp = ui.post("/services/tftpd/settings", &conflict).await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    let bad_ip = [
        ("enabled", ""),
        ("directory", "/tftpboot"),
        ("listen_address", "not-an-ip"),
        ("port", ""),
    ];
    assert_eq!(
        ui.post("/services/tftpd/settings", &bad_ip).await.status,
        StatusCode::BAD_REQUEST
    );
    let bad_port = [
        ("enabled", ""),
        ("directory", "/tftpboot"),
        ("listen_address", ""),
        ("port", "abc"),
    ];
    assert_eq!(
        ui.post("/services/tftpd/settings", &bad_port).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(ui.t.state.config().tftpd.port, Some(16969));

    // RPKI-to-Router settings
    let rtrd_fields = [
        ("enabled", "1"),
        ("bind_address", "127.0.0.1"),
        ("max_version", "1"),
        ("port", "18323"),
        ("socket", "/tmp/opnrs-rtrd.sock"),
        ("verbose", "1"),
        ("foreground", "1"),
    ];
    assert_created(&ui.post("/routing/rtrd/settings", &rtrd_fields).await);
    {
        let cfg = ui.t.state.config();
        let r = &cfg.rtrd;
        assert!(r.enabled);
        assert_eq!(
            r.bind_address,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(r.max_version, 1);
        assert_eq!(r.port, 18323);
        assert_eq!(r.socket.as_deref(), Some("/tmp/opnrs-rtrd.sock"));
        assert!(r.verbose);
        assert!(r.foreground);
    }
    let page = ui.get("/routing/rtrd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page
        .body
        .contains("rtrd -b 127.0.0.1 -m 1 -p 18323 -s /tmp/opnrs-rtrd.sock -v -f"));
    assert!(page.body.contains("value=\"/tmp/opnrs-rtrd.sock\""));

    let invalid_version = [
        ("enabled", ""),
        ("bind_address", "127.0.0.1"),
        ("max_version", "3"),
        ("port", "323"),
        ("socket", ""),
    ];
    assert_eq!(
        ui.post("/routing/rtrd/settings", &invalid_version)
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let bad_bind = [
        ("enabled", ""),
        ("bind_address", "nope"),
        ("max_version", "2"),
        ("port", "323"),
        ("socket", ""),
    ];
    assert_eq!(
        ui.post("/routing/rtrd/settings", &bad_bind).await.status,
        StatusCode::BAD_REQUEST
    );
    let bad_version = [
        ("enabled", ""),
        ("bind_address", "127.0.0.1"),
        ("max_version", "x"),
        ("port", "323"),
        ("socket", ""),
    ];
    assert_eq!(
        ui.post("/routing/rtrd/settings", &bad_version).await.status,
        StatusCode::BAD_REQUEST
    );
    let bad_port = [
        ("enabled", ""),
        ("bind_address", "127.0.0.1"),
        ("max_version", "2"),
        ("port", "abc"),
        ("socket", ""),
    ];
    assert_eq!(
        ui.post("/routing/rtrd/settings", &bad_port).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(ui.t.state.config().rtrd.port, 18323);

    // Clearing optional socket stores None.
    assert_created(
        &ui.post(
            "/routing/rtrd/settings",
            &[
                ("enabled", "1"),
                ("bind_address", "127.0.0.1"),
                ("max_version", "2"),
                ("port", "18323"),
                ("socket", ""),
            ],
        )
        .await,
    );
    assert_eq!(ui.t.state.config().rtrd.socket, None);

    // BGP looking glass settings
    let bgplgd_fields = [
        ("enabled", "1"),
        ("socket", "/tmp/opnrs-bgplgd.sock"),
        ("bgpd_socket", "/var/run/bgpd.rsock"),
        ("bgpctl_path", "/usr/sbin/bgpctl"),
        ("user", "www"),
        ("foreground", "1"),
    ];
    assert_created(&ui.post("/services/bgplgd/settings", &bgplgd_fields).await);
    {
        let cfg = ui.t.state.config();
        let b = &cfg.bgplgd;
        assert!(b.enabled);
        assert_eq!(b.socket.as_deref(), Some("/tmp/opnrs-bgplgd.sock"));
        assert_eq!(b.bgpd_socket.as_deref(), Some("/var/run/bgpd.rsock"));
        assert_eq!(b.bgpctl_path.as_deref(), Some("/usr/sbin/bgpctl"));
        assert_eq!(b.user.as_deref(), Some("www"));
        assert!(b.foreground);
    }
    let page = ui.get("/services/bgplgd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("value=\"/tmp/opnrs-bgplgd.sock\""));
    assert!(page.body.contains("value=\"/var/run/bgpd.rsock\""));
    assert!(page.body.contains("value=\"/usr/sbin/bgpctl\""));
    assert!(page.body.contains("value=\"www\""));

    let bad_user = [
        ("enabled", ""),
        ("socket", "/tmp/opnrs-bgplgd.sock"),
        ("user", "BAD"),
    ];
    assert_eq!(
        ui.post("/services/bgplgd/settings", &bad_user).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let bad_socket = [
        ("enabled", ""),
        ("socket", "relative.sock"),
        ("bgpd_socket", "/var/run/bgpd.rsock"),
        ("bgpctl_path", "/usr/sbin/bgpctl"),
        ("user", "www"),
    ];
    assert_eq!(
        ui.post("/services/bgplgd/settings", &bad_socket)
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        ui.t.state.config().bgplgd.socket.as_deref(),
        Some("/tmp/opnrs-bgplgd.sock")
    );
}

#[tokio::test]
async fn ui_gateway_extra_csrf_and_role_boundaries() {
    let ui = Ui::admin().await;
    let before = ui.t.state.config();
    for (path, fields) in [
        ("/services/radiusd/settings", vec![("enabled", "1")]),
        (
            "/services/radiusd/clients",
            vec![("network", "127.0.0.1/32"), ("secret", "Secret2026")],
        ),
        (
            "/services/radiusd/modules",
            vec![("name", "standard"), ("path", ""), ("options", "")],
        ),
        ("/services/tftpd/settings", vec![("enabled", "1")]),
        ("/routing/rtrd/settings", vec![("enabled", "1")]),
        ("/services/bgplgd/settings", vec![("enabled", "1")]),
    ] {
        let resp = ui.t.post_form(path, Some(&ui.cookie), &fields).await;
        assert_eq!(resp.status, StatusCode::FORBIDDEN, "{path}");
        assert!(
            resp.body.contains("missing or invalid CSRF token"),
            "{path}"
        );
    }
    for path in [
        "/services/radiusd/clients/0/delete",
        "/services/radiusd/modules/0/delete",
    ] {
        let resp = ui.t.post_form(path, Some(&ui.cookie), &[]).await;
        assert_eq!(resp.status, StatusCode::FORBIDDEN, "{path}");
    }
    assert_eq!(ui.t.state.config(), before);
    assert!(!ui.t.state.is_dirty());

    let password = "Quiet-Strong-Passw0rd#5";
    for (username, role) in [("operator1", "operator"), ("viewer1", "viewer")] {
        let resp = ui
            .post(
                "/system/users",
                &[
                    ("username", username),
                    ("password", password),
                    ("role", role),
                    ("description", ""),
                ],
            )
            .await;
        assert_created(&resp);
    }

    // Operator can mutate tftpd/rtrd/bgplgd but not radiusd.
    let op_cookie = ui.t.ui_login("operator1", password).await;
    let op_csrf = extract_meta_csrf(&ui.t.get_cookie("/", &op_cookie).await.body).unwrap();
    let op_get = ui.t.get_cookie("/services/radiusd", &op_cookie).await;
    assert_eq!(op_get.status, StatusCode::OK);
    let resp =
        ui.t.post_form(
            "/services/radiusd/settings",
            Some(&op_cookie),
            &[
                ("_csrf", &op_csrf),
                ("enabled", "1"),
                ("listeners", "127.0.0.1 port 18120"),
                ("authenticate", "* by standard"),
                ("accounting", ""),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN, "{}", resp.body);
    assert!(resp.body.contains("administrator privileges required"));
    let resp =
        ui.t.post_form(
            "/services/radiusd/clients",
            Some(&op_cookie),
            &[
                ("_csrf", &op_csrf),
                ("network", "127.0.0.1/32"),
                ("secret", "Secret2026"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    let resp =
        ui.t.post_form(
            "/services/radiusd/modules",
            Some(&op_cookie),
            &[
                ("_csrf", &op_csrf),
                ("name", "standard"),
                ("path", ""),
                ("options", ""),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    let resp =
        ui.t.post_form(
            "/services/radiusd/clients/0/delete",
            Some(&op_cookie),
            &[("_csrf", &op_csrf)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    assert!(ui.t.state.config().radiusd.clients.is_empty());

    let resp =
        ui.t.post_form(
            "/services/tftpd/settings",
            Some(&op_cookie),
            &[
                ("_csrf", &op_csrf),
                ("enabled", "1"),
                ("directory", "/srv/tftp"),
                ("verbose", "1"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert_eq!(ui.t.state.config().tftpd.directory, "/srv/tftp");
    assert!(ui.t.state.config().tftpd.verbose);

    let resp =
        ui.t.post_form(
            "/routing/rtrd/settings",
            Some(&op_cookie),
            &[
                ("_csrf", &op_csrf),
                ("enabled", "1"),
                ("bind_address", "127.0.0.1"),
                ("max_version", "2"),
                ("port", "1323"),
                ("socket", ""),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert_eq!(ui.t.state.config().rtrd.port, 1323);
    assert_eq!(ui.t.state.config().rtrd.socket, None);

    let resp =
        ui.t.post_form(
            "/services/bgplgd/settings",
            Some(&op_cookie),
            &[
                ("_csrf", &op_csrf),
                ("enabled", "1"),
                ("socket", "/tmp/op-bgplgd.sock"),
                ("user", "www"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert_eq!(
        ui.t.state.config().bgplgd.socket.as_deref(),
        Some("/tmp/op-bgplgd.sock")
    );

    // Viewer can read all pages but cannot mutate any of them.
    let viewer_cookie = ui.t.ui_login("viewer1", password).await;
    let viewer_csrf = extract_meta_csrf(&ui.t.get_cookie("/", &viewer_cookie).await.body).unwrap();
    for path in [
        "/services/radiusd",
        "/services/tftpd",
        "/routing/rtrd",
        "/services/bgplgd",
    ] {
        let page = ui.t.get_cookie(path, &viewer_cookie).await;
        assert_eq!(page.status, StatusCode::OK, "{path}");
    }
    let before_mutations = ui.t.state.config();
    for (path, fields) in [
        ("/services/radiusd/settings", vec![("enabled", "1")]),
        (
            "/services/radiusd/clients",
            vec![("network", "127.0.0.1/32"), ("secret", "Secret2026")],
        ),
        (
            "/services/radiusd/modules",
            vec![("name", "standard"), ("path", ""), ("options", "")],
        ),
        ("/services/tftpd/settings", vec![("directory", "/tftpboot")]),
        (
            "/routing/rtrd/settings",
            vec![
                ("bind_address", "127.0.0.1"),
                ("max_version", "2"),
                ("port", "323"),
            ],
        ),
        (
            "/services/bgplgd/settings",
            vec![("enabled", "1"), ("socket", "/tmp/viewer.sock")],
        ),
    ] {
        let mut form = vec![("_csrf", viewer_csrf.as_str())];
        form.extend(fields);
        let resp = ui.t.post_form(path, Some(&viewer_cookie), &form).await;
        assert_eq!(resp.status, StatusCode::FORBIDDEN, "{path}: {}", resp.body);
        if path.starts_with("/services/radiusd") {
            assert!(
                resp.body.contains("administrator privileges required"),
                "{path}"
            );
        } else {
            assert!(resp.body.contains("insufficient privileges"), "{path}");
        }
    }
    assert_eq!(ui.t.state.config(), before_mutations);
}
