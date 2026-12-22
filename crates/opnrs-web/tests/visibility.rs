mod common;

use axum::http::{Method, StatusCode};
use common::{extract_meta_csrf, TestClient, ADMIN_PASSWORD};
use serde_json::json;

#[tokio::test]
async fn firewall_log_states_and_tables_read_native_output() {
    let t = TestClient::new();
    let (cookie, _) = t.admin_session().await;
    let auth = [("cookie", cookie.as_str())];

    t.mock.push_stdout(
        "1797418848.208069 rule 1.opnrs-filter.0/(match) pass in on em0: 192.168.1.10.52344 > 93.184.216.34.443: S\n",
    );
    let r = t.get("/api/v1/firewall/log?limit=50", &auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let j = r.json();
    let entry = &j["data"][0];
    assert_eq!(entry["action"], "pass");
    assert_eq!(entry["interface"], "em0");
    assert_eq!(entry["raw"].as_str().unwrap(), "1797418848.208069 rule 1.opnrs-filter.0/(match) pass in on em0: 192.168.1.10.52344 > 93.184.216.34.443: S");
    let call = t
        .mock
        .calls()
        .into_iter()
        .find(|c| c.program == "tcpdump")
        .unwrap();
    assert_eq!(call.args[0], "-n");
    assert!(call.args.contains(&"-r".to_string()));
    assert!(call.args.contains(&"50".to_string()));

    t.mock
        .push_stdout("all tcp 192.168.1.10:52344 -> 93.184.216.34:443 ESTABLISHED:ESTABLISHED\n");
    let r = t.get("/api/v1/firewall/states", &auth).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        r.json()["data"][0],
        "all tcp 192.168.1.10:52344 -> 93.184.216.34:443 ESTABLISHED:ESTABLISHED"
    );
    assert_eq!(r.json()["meta"]["count"], 1);

    t.mock.push_stdout("LAN_NET\nWAN_IP\n");
    let r = t.get("/api/v1/firewall/tables", &auth).await;
    assert_eq!(r.json()["data"], json!(["LAN_NET", "WAN_IP"]));

    t.mock.push_stdout("192.168.1.0/24\n192.168.1.10\n");
    let r = t.get("/api/v1/firewall/tables/LAN_NET", &auth).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["data"], json!(["192.168.1.0/24", "192.168.1.10"]));
    let call = t
        .mock
        .calls()
        .into_iter()
        .find(|c| c.program == "pfctl" && c.args.contains(&"LAN_NET".to_string()))
        .unwrap();
    assert_eq!(call.args, vec!["-t", "LAN_NET", "-T", "show"]);
}

#[tokio::test]
async fn state_kill_and_table_mutations_require_write_and_audit() {
    let t = TestClient::new();
    let viewer = t.create_token("viewer").await;
    let viewer_auth = format!("Bearer {viewer}");
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/states/kill",
            Some(json!({"id":"4823e84500000018","confirm":true})),
            &[("authorization", &viewer_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(t.mock.calls().len(), 0);

    let op = t.create_token("operator").await;
    let op_auth = format!("Bearer {op}");
    t.mock.push_stdout("");
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/states/kill",
            Some(json!({"id":"4823e84500000018","confirm":true})),
            &[("authorization", &op_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["data"]["killed"], true);
    let call = t
        .mock
        .calls()
        .into_iter()
        .find(|c| c.program == "pfctl")
        .unwrap();
    assert_eq!(call.args, vec!["-k", "id", "-k", "4823e84500000018"]);

    // Missing confirm is rejected before any command.
    let calls_before = t.mock.call_count();
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/states/kill",
            Some(json!({"address":"192.168.1.50"})),
            &[("authorization", &op_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(t.mock.call_count(), calls_before);

    t.mock.push_stdout("");
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/tables/LAN_NET/add",
            Some(json!({"entry":"192.168.1.55"})),
            &[("authorization", &op_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/tables/LAN_NET/delete",
            Some(json!({"entry":"not-an-ip;id"})),
            &[("authorization", &op_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    let events = t.state.audit.read_events().unwrap();
    assert!(events
        .iter()
        .any(|e| e.action == "firewall.states.kill"
            && e.outcome == opnrs_core::AuditOutcome::Success));
    assert!(events
        .iter()
        .any(|e| e.action == "firewall.table.add" && e.target == "LAN_NET:192.168.1.55"));
}

#[tokio::test]
async fn diagnostics_table_flush_form_requires_write_and_audits() {
    let t = TestClient::new();
    let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
    let csrf = t.ui_csrf(&cookie).await;

    t.mock.push_stdout("LAN_NET\n");
    t.mock.push_stdout("192.168.1.10\n");
    let page = t.get_cookie("/diagnostics/tables", &cookie).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page
        .body
        .contains("action=\"/diagnostics/tables/LAN_NET/flush\""));
    assert!(page.body.contains("js-confirm"));
    assert!(page
        .body
        .contains("data-confirm=\"Flush all entries from table LAN_NET?\""));

    t.mock.push_stdout("");
    let flush = t
        .post_form(
            "/diagnostics/tables/LAN_NET/flush",
            Some(&cookie),
            &[("_csrf", &csrf)],
        )
        .await;
    assert_eq!(flush.status, StatusCode::SEE_OTHER);
    assert!(flush.location().starts_with("/diagnostics/tables?"));
    assert!(flush.location().contains("kind=success"));
    assert!(flush.location().contains("flushed"));
    let call = t.mock.calls().into_iter().last().unwrap();
    assert_eq!(call.program, "pfctl");
    assert_eq!(call.args, vec!["-t", "LAN_NET", "-T", "flush"]);
    let events = t.state.audit.read_events().unwrap();
    assert!(events.iter().any(|e| e.action == "firewall.table.flush"
        && e.target == "LAN_NET"
        && e.outcome == opnrs_core::AuditOutcome::Success));

    t.mock.push_output(1, "", "pfctl: table does not exist");
    let failed = t
        .post_form(
            "/diagnostics/tables/LAN_NET/flush",
            Some(&cookie),
            &[("_csrf", &csrf)],
        )
        .await;
    assert_eq!(failed.status, StatusCode::BAD_GATEWAY);
    let events = t.state.audit.read_events().unwrap();
    assert!(events.iter().any(|e| e.action == "firewall.table.flush"
        && e.target == "LAN_NET"
        && e.outcome == opnrs_core::AuditOutcome::Failure));

    // Viewer sessions see no action forms and cannot flush a table.
    let (admin_cookie, admin_csrf) = t.admin_session().await;
    let admin_hdr = [
        ("cookie", admin_cookie.as_str()),
        ("x-csrf-token", admin_csrf.as_str()),
    ];
    let created = t
        .json_req(
            Method::POST,
            "/api/v1/users",
            Some(json!({
                "username": "viewer_tables",
                "password": "Quiet-Passw0rd#77",
                "role": "viewer"
            })),
            &admin_hdr,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let vc = t.ui_login("viewer_tables", "Quiet-Passw0rd#77").await;
    let vcsrf = extract_meta_csrf(&t.get_cookie("/", &vc).await.body).unwrap();
    t.mock.push_stdout("LAN_NET\n");
    t.mock.push_stdout("192.168.1.10\n");
    let viewer_page = t.get_cookie("/diagnostics/tables", &vc).await;
    assert_eq!(viewer_page.status, StatusCode::OK);
    assert!(!viewer_page
        .body
        .contains("action=\"/diagnostics/tables/LAN_NET/flush\""));
    let calls_before = t.mock.call_count();
    let forbidden = t
        .post_form(
            "/diagnostics/tables/LAN_NET/flush",
            Some(&vc),
            &[("_csrf", &vcsrf)],
        )
        .await;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
    assert_eq!(t.mock.call_count(), calls_before);
}

#[tokio::test]
async fn firewall_table_flush_api_requires_write_validates_and_audits() {
    let t = TestClient::new();
    let viewer = t.create_token("viewer").await;
    let viewer_auth = format!("Bearer {viewer}");
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/tables/LAN_NET/flush",
            None,
            &[("authorization", &viewer_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(t.mock.calls().len(), 0);

    let operator = t.create_token("operator").await;
    let op_auth = format!("Bearer {operator}");
    t.mock.push_stdout("");
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/tables/LAN_NET/flush",
            None,
            &[("authorization", &op_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["data"]["table"], "LAN_NET");
    assert_eq!(r.json()["data"]["flushed"], true);
    let call = t.mock.calls().into_iter().last().unwrap();
    assert_eq!(call.program, "pfctl");
    assert_eq!(call.args, vec!["-t", "LAN_NET", "-T", "flush"]);
    let events = t.state.audit.read_events().unwrap();
    assert!(events.iter().any(|e| e.action == "firewall.table.flush"
        && e.target == "LAN_NET"
        && e.outcome == opnrs_core::AuditOutcome::Success));

    // Invalid table names are rejected before any command runs.
    let calls_before = t.mock.call_count();
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/tables/bad-name/flush",
            None,
            &[("authorization", &op_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(t.mock.call_count(), calls_before);

    t.mock.push_output(1, "", "pfctl: table does not exist");
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/tables/LAN_NET/flush",
            None,
            &[("authorization", &op_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY);
    assert_eq!(r.json()["error"]["code"], "apply_failed");
    let events = t.state.audit.read_events().unwrap();
    assert!(events.iter().any(|e| e.action == "firewall.table.flush"
        && e.target == "LAN_NET"
        && e.outcome == opnrs_core::AuditOutcome::Failure));
}

#[tokio::test]
async fn capture_neighbors_activity_and_logs() {
    let t = TestClient::new();
    let op = t.create_token("operator").await;
    let op_auth = format!("Bearer {op}");
    t.mock
        .push_stdout("12:00:00 IP 192.168.1.10.52344 > 93.184.216.34.443: Flags [S]\n");
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/diagnostics/capture",
            Some(json!({"interface":"em0","count":3,"snaplen":128,"filter":"tcp port 443"})),
            &[("authorization", &op_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["data"]["status"], 0);
    let call = t
        .mock
        .calls()
        .into_iter()
        .find(|c| c.program == "tcpdump")
        .unwrap();
    assert_eq!(
        call.args,
        vec!["-n", "-i", "em0", "-c", "3", "-s", "128", "tcp", "port", "443"]
    );

    let before = t.mock.call_count();
    for body in [
        json!({"interface":"-i","count":3}),
        json!({"interface":"em0","count":0}),
        json!({"interface":"em0","count":2,"filter":"-w /tmp/x"}),
        json!({"interface":"em0","count":2,"filter":"tcp;id"}),
        json!({"interface":"em0","count":2,"snaplen":20}),
    ] {
        let r = t
            .json_req(
                Method::POST,
                "/api/v1/diagnostics/capture",
                Some(body),
                &[("authorization", &op_auth)],
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(t.mock.call_count(), before);

    t.mock.push_stdout(
        "Host Ethernet Address Netif Expire Flags\n192.168.1.1 aa:bb:cc:dd:ee:ff em0 5m\n",
    );
    t.mock.push_stdout("Neighbor Linklayer Address Netif Expire S Flags\nfe80::1%em0 aa:bb:cc:dd:ee:01 em0 permanent R\n");
    let r = t
        .get("/api/v1/firewall/neighbors", &[("authorization", &op_auth)])
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["data"].as_array().unwrap().len(), 2);

    for out in ["uptime line\n", "vmstat line\n", "ps line\n", "df line\n"] {
        t.mock.push_stdout(out);
    }
    let r = t
        .get(
            "/api/v1/diagnostics/activity",
            &[("authorization", &op_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["data"]["uptime"], "uptime line");
    assert_eq!(r.json()["data"]["df"], "df line");

    // System logs are admin-only and read below the deployment root.
    let r = t
        .get(
            "/api/v1/system/logs?source=messages",
            &[("authorization", &op_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let admin = t.create_token("admin").await;
    let admin_auth = format!("Bearer {admin}");
    let r = t
        .get(
            "/api/v1/system/logs?source=authlog&lines=5",
            &[("authorization", &admin_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["data"]["source"], "authlog");
    assert_eq!(r.json()["data"]["exists"], false);
    let r = t
        .get(
            "/api/v1/system/logs?source=../../etc/passwd",
            &[("authorization", &admin_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn visibility_ui_pages_render_and_forms_run() {
    let t = TestClient::new();
    let login = t.get("/login", &[]).await;
    let login_csrf = login.cookie_value("opnrs_csrf").unwrap();
    let resp = t
        .post_form(
            "/login",
            Some(&format!("opnrs_csrf={login_csrf}")),
            &[
                ("_csrf", &login_csrf),
                ("username", "admin"),
                ("password", ADMIN_PASSWORD),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    let cookie = resp.session_cookie();
    let page = t.get_cookie("/diagnostics/firewall-log", &cookie).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Firewall Log"));
    let csrf = extract_meta_csrf(&page.body).unwrap();

    // Simulated-like mock outputs for states page and kill form.
    t.mock
        .push_stdout("all tcp 192.168.1.10:1 -> 93.184.216.34:443 ESTABLISHED\n");
    let states = t.get_cookie("/diagnostics/states", &cookie).await;
    assert!(states.status == StatusCode::OK);
    assert!(states.body.contains("192.168.1.10:1"));
    t.mock.push_stdout("");
    let kill = t
        .post_form(
            "/diagnostics/states/kill",
            Some(&cookie),
            &[
                ("_csrf", &csrf),
                ("kind", "address"),
                ("value", "192.168.1.10"),
            ],
        )
        .await;
    assert_eq!(kill.status, StatusCode::SEE_OTHER);

    // Tables page: list, entries, add/delete forms.
    t.mock.push_stdout("LAN_NET\n");
    t.mock.push_stdout("192.168.1.10\n");
    let tables = t.get_cookie("/diagnostics/tables", &cookie).await;
    assert_eq!(tables.status, StatusCode::OK);
    assert!(tables.body.contains("LAN_NET"));
    assert!(tables.body.contains("192.168.1.10"));
    t.mock.push_stdout("");
    let add = t
        .post_form(
            "/diagnostics/tables/LAN_NET/add",
            Some(&cookie),
            &[("_csrf", &csrf), ("entry", "192.168.1.99")],
        )
        .await;
    assert_eq!(add.status, StatusCode::SEE_OTHER);

    for path in [
        "/diagnostics/capture",
        "/diagnostics/states",
        "/diagnostics/neighbors",
        "/diagnostics/activity",
        "/diagnostics/logs",
    ] {
        let r = t.get_cookie(path, &cookie).await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.body);
    }
}
