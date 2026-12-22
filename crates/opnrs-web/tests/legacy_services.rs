mod common;

use axum::http::{Method, StatusCode};
use common::{Resp, TestClient, ADMIN_PASSWORD};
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

fn ftpd_payload() -> Value {
    json!({
        "enabled": true,
        "standalone": true,
        "ipv4_only": true,
        "ipv6_only": false,
        "anonymous_only": false,
        "no_anonymous": true,
        "confirm_anonymous": false,
        "debug": true,
        "log_sessions": 2,
        "multihomed": false,
        "min_uid": 1000,
        "permit_port": false,
        "log_anonymous_downloads": true,
        "max_timeout_secs": 3600,
        "idle_timeout_secs": 300,
        "log_utmp": true,
        "no_wtmp": false,
        "umask": 18,
        "anonymous_root": "/var/ftp",
        "passive_port_first": 40000,
        "passive_port_last": 40100,
        "allowed_networks": ["192.168.100.0/24"],
        "description": "lab ftp"
    })
}

fn rarpd_payload() -> Value {
    json!({
        "enabled": true,
        "all_interfaces": true,
        "interfaces": [],
        "log_requests": true,
        "check_tftp": false,
        "debug": false,
        "foreground": false,
        "entries": [
            {
                "mac": "aa:bb:cc:dd:ee:ff",
                "hostname": "diskless1",
                "ip": "192.168.100.140",
                "description": "lab boot"
            }
        ],
        "description": "lab rarp"
    })
}

fn assert_bad_request_or_validation(resp: &Resp, context: &str) {
    assert!(
        matches!(
            resp.status,
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
        ),
        "{context}: unexpected status {}: {}",
        resp.status,
        resp.body
    );
    assert!(
        resp.body.contains("Error 400") || resp.body.contains("Error 422"),
        "{context}: missing error page: {}",
        &resp.body[..resp.body.len().min(500)]
    );
}

#[tokio::test]
async fn api_ftpd_roundtrip_validation_and_rbac() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let operator = t.create_token("operator").await;
    let viewer = t.create_token("viewer").await;
    let op_auth = format!("Bearer {operator}");
    let viewer_auth = format!("Bearer {viewer}");

    let payload = ftpd_payload();
    let put = t
        .json_req(Method::PUT, "/api/v1/ftpd", Some(payload.clone()), &hdr)
        .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.body);
    let saved = put.json();
    assert_eq!(saved["data"]["enabled"], true);
    assert_eq!(saved["data"]["standalone"], true);
    assert_eq!(saved["data"]["ipv4_only"], true);
    assert_eq!(saved["data"]["ipv6_only"], false);
    assert_eq!(saved["data"]["no_anonymous"], true);
    assert_eq!(saved["data"]["log_sessions"], 2);
    assert_eq!(saved["data"]["umask"], 18);
    assert_eq!(saved["data"]["passive_port_first"], 40000);
    assert_eq!(saved["data"]["passive_port_last"], 40100);
    assert_eq!(saved["data"]["allowed_networks"][0], "192.168.100.0/24");
    assert_eq!(saved["data"]["description"], "lab ftp");
    {
        let stored = t.state.config().ftpd.clone();
        assert!(stored.enabled);
        assert!(stored.no_anonymous);
        assert_eq!(stored.passive_port_first, Some(40000));
        assert_eq!(stored.passive_port_last, Some(40100));
        assert_eq!(stored.umask, Some(0o022));
    }

    let get = t.get("/api/v1/ftpd", &[("cookie", cookie.as_str())]).await;
    assert_eq!(get.status, StatusCode::OK, "{}", get.body);
    assert_eq!(get.json()["data"], saved["data"]);

    let before = t.state.config().ftpd.clone();
    let mut conflict = payload.clone();
    conflict["ipv6_only"] = json!(true);
    let resp = t
        .json_req(Method::PUT, "/api/v1/ftpd", Some(conflict), &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert_eq!(t.state.config().ftpd, before);

    let before = t.state.config().ftpd.clone();
    let mut bad_range = payload.clone();
    bad_range["passive_port_first"] = json!(40100);
    bad_range["passive_port_last"] = json!(40000);
    let resp = t
        .json_req(Method::PUT, "/api/v1/ftpd", Some(bad_range), &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert_eq!(t.state.config().ftpd, before);

    let before = t.state.config().ftpd.clone();
    let mut unconfirmed = payload.clone();
    unconfirmed["no_anonymous"] = json!(false);
    unconfirmed["confirm_anonymous"] = json!(false);
    let resp = t
        .json_req(Method::PUT, "/api/v1/ftpd", Some(unconfirmed), &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert_eq!(t.state.config().ftpd, before);

    let mut op_payload = payload.clone();
    op_payload["description"] = json!("operator ftp");
    let resp = t
        .json_req(
            Method::PUT,
            "/api/v1/ftpd",
            Some(op_payload),
            &[("authorization", &op_auth)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(t.state.config().ftpd.description, "operator ftp");

    let before = t.state.config().ftpd.clone();
    let mut viewer_payload = payload.clone();
    viewer_payload["description"] = json!("viewer ftp");
    let resp = t
        .json_req(
            Method::PUT,
            "/api/v1/ftpd",
            Some(viewer_payload),
            &[("authorization", &viewer_auth)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN, "{}", resp.body);
    assert_eq!(t.state.config().ftpd, before);

    for (label, auth) in [("operator", &op_auth), ("viewer", &viewer_auth)] {
        let get = t
            .get("/api/v1/ftpd", &[("authorization", auth.as_str())])
            .await;
        assert_eq!(get.status, StatusCode::OK, "{label} GET ftpd: {}", get.body);
        assert_eq!(get.json()["data"]["description"], "operator ftp");
    }
}

#[tokio::test]
async fn api_rarpd_roundtrip_validation_and_rbac() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let operator = t.create_token("operator").await;
    let viewer = t.create_token("viewer").await;
    let op_auth = format!("Bearer {operator}");
    let viewer_auth = format!("Bearer {viewer}");

    let payload = rarpd_payload();
    let put = t
        .json_req(Method::PUT, "/api/v1/rarpd", Some(payload.clone()), &hdr)
        .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.body);
    let saved = put.json();
    assert_eq!(saved["data"]["enabled"], true);
    assert_eq!(saved["data"]["all_interfaces"], true);
    assert_eq!(saved["data"]["log_requests"], true);
    assert_eq!(saved["data"]["entries"][0]["mac"], "aa:bb:cc:dd:ee:ff");
    assert_eq!(saved["data"]["entries"][0]["hostname"], "diskless1");
    assert_eq!(saved["data"]["entries"][0]["ip"], "192.168.100.140");
    assert_eq!(saved["data"]["description"], "lab rarp");

    let get = t.get("/api/v1/rarpd", &[("cookie", cookie.as_str())]).await;
    assert_eq!(get.status, StatusCode::OK, "{}", get.body);
    assert_eq!(get.json()["data"], saved["data"]);

    let before = t.state.config().rarpd.clone();
    let mut dup_mac = payload.clone();
    dup_mac["entries"] = json!([
        {
            "mac": "aa:bb:cc:dd:ee:ff",
            "hostname": "diskless1",
            "ip": "192.168.100.140",
            "description": ""
        },
        {
            "mac": "AA:BB:CC:DD:EE:FF",
            "hostname": "diskless2",
            "ip": "192.168.100.141",
            "description": ""
        }
    ]);
    let resp = t
        .json_req(Method::PUT, "/api/v1/rarpd", Some(dup_mac), &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert_eq!(t.state.config().rarpd, before);

    let before = t.state.config().rarpd.clone();
    let mut dup_ip = payload.clone();
    dup_ip["entries"] = json!([
        {
            "mac": "aa:bb:cc:dd:ee:ff",
            "hostname": "diskless1",
            "ip": "192.168.100.140",
            "description": ""
        },
        {
            "mac": "00:11:22:33:44:55",
            "hostname": "diskless2",
            "ip": "192.168.100.140",
            "description": ""
        }
    ]);
    let resp = t
        .json_req(Method::PUT, "/api/v1/rarpd", Some(dup_ip), &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert_eq!(t.state.config().rarpd, before);

    let before = t.state.config().rarpd.clone();
    let mut bad_ip = payload.clone();
    bad_ip["entries"][0]["ip"] = json!("999.1.1.1");
    let resp = t
        .json_req(Method::PUT, "/api/v1/rarpd", Some(bad_ip), &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert_eq!(t.state.config().rarpd, before);

    let mut op_payload = payload.clone();
    op_payload["description"] = json!("operator rarp");
    let resp = t
        .json_req(
            Method::PUT,
            "/api/v1/rarpd",
            Some(op_payload),
            &[("authorization", &op_auth)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(t.state.config().rarpd.description, "operator rarp");

    let before = t.state.config().rarpd.clone();
    let mut viewer_payload = payload.clone();
    viewer_payload["description"] = json!("viewer rarp");
    let resp = t
        .json_req(
            Method::PUT,
            "/api/v1/rarpd",
            Some(viewer_payload),
            &[("authorization", &viewer_auth)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN, "{}", resp.body);
    assert_eq!(t.state.config().rarpd, before);

    for (label, auth) in [("operator", &op_auth), ("viewer", &viewer_auth)] {
        let get = t
            .get("/api/v1/rarpd", &[("authorization", auth.as_str())])
            .await;
        assert_eq!(
            get.status,
            StatusCode::OK,
            "{label} GET rarpd: {}",
            get.body
        );
        assert_eq!(get.json()["data"]["description"], "operator rarp");
    }
}

async fn login_as_new_user(ui: &Ui, username: &str, role: &str) -> (String, String) {
    let password = "Quiet-Strong-Passw0rd#5";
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
    let cookie = ui.t.ui_login(username, password).await;
    let csrf = ui.t.ui_csrf(&cookie).await;
    (cookie, csrf)
}

#[tokio::test]
async fn ui_ftpd_page_settings_validation_and_rbac() {
    let ui = Ui::admin().await;

    let page = ui.get("/services/ftpd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("<title>FTP Server | OPNrs</title>"));
    for marker in [
        "action=\"/services/ftpd/settings\"",
        "name=\"_csrf\"",
        "name=\"enabled\"",
        "name=\"standalone\"",
        "name=\"confirm_anonymous\"",
        "name=\"no_anonymous\"",
        "name=\"log_sessions\"",
        "name=\"min_uid\"",
        "name=\"max_timeout_secs\"",
        "name=\"idle_timeout_secs\"",
        "name=\"umask\"",
        "name=\"anonymous_root\"",
        "name=\"passive_port_first\"",
        "name=\"passive_port_last\"",
        "name=\"allowed_networks\"",
        "name=\"description\"",
        "Rendered flags preview",
        "ftpd -D",
        "Security warning",
        "cleartext",
        "FTPS",
        "sysctl",
        "PF anchor",
    ] {
        assert!(page.body.contains(marker), "ftpd page missing {marker}");
    }

    let valid_fields = [
        ("enabled", "1"),
        ("standalone", "1"),
        ("ipv4_only", "1"),
        ("ipv6_only", ""),
        ("anonymous_only", ""),
        ("no_anonymous", ""),
        ("confirm_anonymous", "1"),
        ("debug", "1"),
        ("log_sessions", "2"),
        ("multihomed", ""),
        ("min_uid", "1000"),
        ("permit_port", ""),
        ("log_anonymous_downloads", "1"),
        ("max_timeout_secs", "3600"),
        ("idle_timeout_secs", "300"),
        ("log_utmp", "1"),
        ("no_wtmp", ""),
        ("umask", "022"),
        ("anonymous_root", "/var/ftp"),
        ("passive_port_first", "40000"),
        ("passive_port_last", "40100"),
        ("allowed_networks", "192.168.100.0/24\n10.0.0.0/8"),
        ("description", "UI FTP server"),
    ];
    assert_created(&ui.post("/services/ftpd/settings", &valid_fields).await);
    {
        let cfg = ui.t.state.config();
        let ftp = &cfg.ftpd;
        assert!(ftp.enabled);
        assert!(ftp.standalone);
        assert!(ftp.ipv4_only);
        assert!(!ftp.ipv6_only);
        assert!(!ftp.anonymous_only);
        assert!(!ftp.no_anonymous);
        assert!(ftp.confirm_anonymous);
        assert!(ftp.debug);
        assert_eq!(ftp.log_sessions, 2);
        assert!(!ftp.multihomed);
        assert_eq!(ftp.min_uid, 1000);
        assert!(!ftp.permit_port);
        assert!(ftp.log_anonymous_downloads);
        assert_eq!(ftp.max_timeout_secs, 3600);
        assert_eq!(ftp.idle_timeout_secs, 300);
        assert!(ftp.log_utmp);
        assert!(!ftp.no_wtmp);
        assert_eq!(ftp.umask, Some(0o022));
        assert_eq!(ftp.anonymous_root, "/var/ftp");
        assert_eq!(ftp.passive_port_first, Some(40000));
        assert_eq!(ftp.passive_port_last, Some(40100));
        assert_eq!(
            ftp.allowed_networks,
            vec!["192.168.100.0/24".to_string(), "10.0.0.0/8".to_string()]
        );
        assert_eq!(ftp.description, "UI FTP server");
    }
    let page = ui.get("/services/ftpd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page
        .body
        .contains("ftpd -4 -D -d -l -l -S -T 3600 -t 300 -U -u 22"));
    assert!(page.body.contains("value=\"022\""));
    assert!(page.body.contains("value=\"40000\""));
    assert!(page.body.contains("value=\"40100\""));
    assert!(page.body.contains("192.168.100.0/24"));

    let before = ui.t.state.config().ftpd.clone();
    let conflicting = [
        ("enabled", "1"),
        ("standalone", "1"),
        ("ipv4_only", "1"),
        ("ipv6_only", "1"),
        ("confirm_anonymous", "1"),
        ("description", "conflict should not stick"),
    ];
    let resp = ui.post("/services/ftpd/settings", &conflicting).await;
    assert_bad_request_or_validation(&resp, "ftpd ipv4+ipv6 conflict");
    assert_eq!(ui.t.state.config().ftpd, before);

    for (label, fields) in [
        ("bad umask", vec![("umask", "089")]),
        ("bad passive port", vec![("passive_port_first", "abc")]),
        ("bad log sessions", vec![("log_sessions", "x")]),
        ("bad max timeout", vec![("max_timeout_secs", "nope")]),
    ] {
        let mut form = vec![("enabled", "1"), ("no_anonymous", "1")];
        form.extend(fields);
        let resp = ui.post("/services/ftpd/settings", &form).await;
        assert_eq!(
            resp.status,
            StatusCode::BAD_REQUEST,
            "{label}: {}",
            resp.body
        );
        assert_eq!(ui.t.state.config().ftpd, before, "{label}");
    }

    // Empty optional fields fall back to model defaults.
    assert_created(
        &ui.post(
            "/services/ftpd/settings",
            &[("enabled", "1"), ("standalone", "1"), ("no_anonymous", "1")],
        )
        .await,
    );
    {
        let ftp = ui.t.state.config().ftpd.clone();
        assert!(ftp.enabled);
        assert!(ftp.standalone);
        assert!(ftp.no_anonymous);
        assert_eq!(ftp.log_sessions, 0);
        assert_eq!(ftp.min_uid, 1000);
        assert_eq!(ftp.max_timeout_secs, 7200);
        assert_eq!(ftp.idle_timeout_secs, 900);
        assert_eq!(ftp.umask, None);
        assert_eq!(ftp.anonymous_root, "/var/ftp");
        assert_eq!(ftp.passive_port_first, None);
        assert_eq!(ftp.passive_port_last, None);
        assert!(ftp.allowed_networks.is_empty());
    }

    let before_ftpd = ui.t.state.config().ftpd.clone();
    let missing_csrf =
        ui.t.post_form(
            "/services/ftpd/settings",
            Some(&ui.cookie),
            &[("enabled", "1")],
        )
        .await;
    assert_eq!(missing_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(ui.t.state.config().ftpd, before_ftpd);

    let (viewer_cookie, viewer_csrf) = login_as_new_user(&ui, "ftpviewer", "viewer").await;
    let viewer_page = ui.t.get_cookie("/services/ftpd", &viewer_cookie).await;
    assert_eq!(viewer_page.status, StatusCode::OK);
    let before = ui.t.state.config();
    let resp =
        ui.t.post_form(
            "/services/ftpd/settings",
            Some(&viewer_cookie),
            &[("_csrf", &viewer_csrf), ("enabled", "1")],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN, "{}", resp.body);
    assert!(resp.body.contains("insufficient privileges"));
    assert_eq!(ui.t.state.config(), before);
}

#[tokio::test]
async fn ui_rarpd_entries_settings_validation_and_rbac() {
    let ui = Ui::admin().await;

    let page = ui.get("/services/rarpd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page
        .body
        .contains("<title>Reverse ARP (rarpd) | OPNrs</title>"));
    for marker in [
        "action=\"/services/rarpd/settings\"",
        "action=\"/services/rarpd/entries\"",
        "name=\"all_interfaces\"",
        "name=\"interfaces\"",
        "name=\"log_requests\"",
        "name=\"check_tftp\"",
        "name=\"debug\"",
        "name=\"foreground\"",
        "name=\"description\"",
        "name=\"mac\"",
        "name=\"hostname\"",
        "name=\"ip\"",
        "RARP is a legacy",
        "/etc/ethers",
        "# BEGIN OPNRS RARPD",
        "rarpd none",
    ] {
        assert!(page.body.contains(marker), "rarpd page missing {marker}");
    }

    assert_created(
        &ui.post(
            "/services/rarpd/entries",
            &[
                ("mac", "aa:bb:cc:dd:ee:ff"),
                ("hostname", "diskless1"),
                ("ip", "192.168.100.140"),
                ("description", "lab boot"),
            ],
        )
        .await,
    );
    assert_created(
        &ui.post(
            "/services/rarpd/entries",
            &[
                ("mac", "00-11-22-33-44-55"),
                ("hostname", "diskless2"),
                ("ip", "192.168.100.141"),
                ("description", ""),
            ],
        )
        .await,
    );
    {
        let rarpd = ui.t.state.config().rarpd.clone();
        assert_eq!(rarpd.entries.len(), 2);
        assert_eq!(rarpd.entries[0].mac, "aa:bb:cc:dd:ee:ff");
        assert_eq!(rarpd.entries[0].hostname, "diskless1");
        assert_eq!(
            rarpd.entries[0].ip,
            "192.168.100.140".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert_eq!(rarpd.entries[0].description, "lab boot");
        assert_eq!(rarpd.entries[1].hostname, "diskless2");
    }

    // Settings save preserves existing entries.
    assert_created(
        &ui.post(
            "/services/rarpd/settings",
            &[
                ("enabled", "1"),
                ("interfaces", "em0"),
                ("interfaces", "em1"),
                ("log_requests", "1"),
                ("check_tftp", ""),
                ("debug", "1"),
                ("foreground", "1"),
                ("description", "RARP lab"),
            ],
        )
        .await,
    );
    {
        let rarpd = ui.t.state.config().rarpd.clone();
        assert!(rarpd.enabled);
        assert!(!rarpd.all_interfaces);
        assert_eq!(rarpd.interfaces, vec!["em0".to_string(), "em1".to_string()]);
        assert!(rarpd.log_requests);
        assert!(!rarpd.check_tftp);
        assert!(rarpd.debug);
        assert!(rarpd.foreground);
        assert_eq!(rarpd.description, "RARP lab");
        assert_eq!(rarpd.entries.len(), 2);
        assert_eq!(rarpd.entries[0].hostname, "diskless1");
        assert_eq!(rarpd.entries[1].hostname, "diskless2");
    }

    let page = ui.get("/services/rarpd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("rarpd -d -f -l em0 em1"));
    assert!(page.body.contains("value=\"em0\" selected"));
    assert!(page.body.contains("value=\"em1\" selected"));
    assert!(page.body.contains("aa:bb:cc:dd:ee:ff"));
    assert!(page.body.contains("diskless1"));
    assert!(page.body.contains("192.168.100.140"));
    assert!(page.body.contains("/services/rarpd/entries/0/delete"));
    assert!(page.body.contains("/services/rarpd/entries/1/delete"));

    let before = ui.t.state.config().rarpd.clone();
    let bad_ip = ui
        .post(
            "/services/rarpd/entries",
            &[
                ("mac", "02:00:00:00:00:01"),
                ("hostname", "badip"),
                ("ip", "999.1.1.1"),
                ("description", ""),
            ],
        )
        .await;
    assert_eq!(bad_ip.status, StatusCode::BAD_REQUEST, "{}", bad_ip.body);
    assert_eq!(ui.t.state.config().rarpd, before);

    let duplicate_mac = ui
        .post(
            "/services/rarpd/entries",
            &[
                ("mac", "AA:BB:CC:DD:EE:FF"),
                ("hostname", "dupmac"),
                ("ip", "192.168.100.142"),
                ("description", ""),
            ],
        )
        .await;
    assert_eq!(
        duplicate_mac.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        duplicate_mac.body
    );
    assert_eq!(ui.t.state.config().rarpd, before);

    let duplicate_ip = ui
        .post(
            "/services/rarpd/entries",
            &[
                ("mac", "02:00:00:00:00:02"),
                ("hostname", "dupip"),
                ("ip", "192.168.100.140"),
                ("description", ""),
            ],
        )
        .await;
    assert_eq!(
        duplicate_ip.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        duplicate_ip.body
    );
    assert_eq!(ui.t.state.config().rarpd, before);

    let check_tftp_without_tftpd = ui
        .post(
            "/services/rarpd/settings",
            &[
                ("enabled", "1"),
                ("interfaces", "em0"),
                ("interfaces", "em1"),
                ("check_tftp", "1"),
            ],
        )
        .await;
    assert_eq!(
        check_tftp_without_tftpd.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        check_tftp_without_tftpd.body
    );
    assert_eq!(ui.t.state.config().rarpd, before);

    let before_all = ui.t.state.config();
    let missing_csrf =
        ui.t.post_form("/services/rarpd/entries/0/delete", Some(&ui.cookie), &[])
            .await;
    assert_eq!(missing_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(ui.t.state.config(), before_all);

    let (viewer_cookie, viewer_csrf) = login_as_new_user(&ui, "rarpviewer", "viewer").await;
    let viewer_page = ui.t.get_cookie("/services/rarpd", &viewer_cookie).await;
    assert_eq!(viewer_page.status, StatusCode::OK);
    let before_viewer = ui.t.state.config();
    for (path, fields) in [
        ("/services/rarpd/settings", vec![("enabled", "1")]),
        (
            "/services/rarpd/entries",
            vec![
                ("mac", "02:00:00:00:00:03"),
                ("hostname", "viewer"),
                ("ip", "192.168.100.143"),
            ],
        ),
    ] {
        let mut form = vec![("_csrf", viewer_csrf.as_str())];
        form.extend(fields);
        let resp = ui.t.post_form(path, Some(&viewer_cookie), &form).await;
        assert_eq!(resp.status, StatusCode::FORBIDDEN, "{path}: {}", resp.body);
        assert!(resp.body.contains("insufficient privileges"));
    }
    let viewer_delete =
        ui.t.post_form(
            "/services/rarpd/entries/0/delete",
            Some(&viewer_cookie),
            &[("_csrf", &viewer_csrf)],
        )
        .await;
    assert_eq!(
        viewer_delete.status,
        StatusCode::FORBIDDEN,
        "{}",
        viewer_delete.body
    );
    assert_eq!(ui.t.state.config(), before_viewer);

    assert_created(&ui.post("/services/rarpd/entries/0/delete", &[]).await);
    {
        let rarpd = ui.t.state.config().rarpd.clone();
        assert_eq!(rarpd.entries.len(), 1);
        assert_eq!(rarpd.entries[0].hostname, "diskless2");
    }
    let missing = ui.post("/services/rarpd/entries/99/delete", &[]).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND, "{}", missing.body);
}
