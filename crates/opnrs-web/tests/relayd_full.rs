#![recursion_limit = "256"]

mod common;

use axum::http::{Method, StatusCode};
use common::{TestClient, ADMIN_PASSWORD};
use opnrs_services::relayd::{
    HttpExpect, RelaydCheck, RelaydLogLevel, RelaydMode, RelaydProtocol, RelaydProxyProtocol,
    RelaydRedirectProto,
};
use serde_json::json;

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

async fn ensure_rdomains(t: &TestClient, cookie: &str, csrf: &str, ids: &[u8]) {
    let hdr = [("cookie", cookie), ("x-csrf-token", csrf)];
    for &id in ids {
        if t.state.config().network.rdomains.iter().any(|r| r.id == id) {
            continue;
        }
        let resp = t
            .json_req(
                Method::POST,
                "/api/v1/rdomains",
                Some(json!({
                    "id": id,
                    "name": format!("rd{id}"),
                    "description": format!("routing domain {id}"),
                    "enabled": true
                })),
                &hdr,
            )
            .await;
        assert_eq!(
            resp.status,
            StatusCode::CREATED,
            "rdomain {id}: {}",
            resp.body
        );
    }
}

#[tokio::test]
async fn api_relayd_modes_checks_redirects_and_routers_render() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    ensure_rdomains(&t, &cookie, &csrf, &[7]).await;

    let payload = json!({
        "enabled": true,
        "timeout_ms": 500,
        "interval_secs": 10,
        "prefork": 4,
        "log_level": "verbose",
        "log_state_changes": true,
        "log_host_checks": true,
        "log_connection": true,
        "log_connection_errors": true,
        "socket_path": "/var/run/relayd.sock",
        "agentx": { "context": "opnrs", "path": "/var/agentx/master" },
        "relays": [
            {
                "name": "legacy",
                "listen_address": "127.0.0.1",
                "listen_port": 18082,
                "protocol": "http",
                "check_path": "/legacy",
                "backends": [
                    { "address": "127.0.0.1", "port": 18083 },
                    { "address": "127.0.0.1", "port": 18084 }
                ]
            },
            {
                "name": "hashed",
                "listen_address": "127.0.0.1",
                "listen_port": 18085,
                "protocol": "tcp",
                "mode": "hash",
                "mode_key": "0x000102030405060708090a0b0c0d0e0f",
                "check": { "type": "tcp" },
                "backends": [{ "address": "127.0.0.1", "port": 18086 }]
            },
            {
                "name": "balanced",
                "listen_address": "127.0.0.1",
                "listen_port": 18443,
                "protocol": "http",
                "mode": "loadbalance",
                "mode_key": "sessid",
                "check": {
                    "type": "http",
                    "path": "/health",
                    "host": "www.example.test",
                    "expect": { "code": 204 }
                },
                "listen_tls": true,
                "forward_tls": true,
                "transparent": true,
                "retry": 2,
                "proxy_protocol": "v2",
                "session_timeout_secs": 900,
                "table_disabled": true,
                "table_retry": 3,
                "table_timeout_ms": 300,
                "table_interval_secs": 20,
                "demote_group": "uplinks",
                "http_websockets": true,
                "http_headerlen": 16384,
                "tcp_nodelay": false,
                "tcp_sack": true,
                "tcp_splice": false,
                "tls_ciphers": "HIGH:!aNULL",
                "backends": [
                    { "address": "192.0.2.10", "port": 8080 },
                    { "address": "192.0.2.11", "port": 8080 }
                ]
            },
            {
                "name": "rand",
                "listen_address": "127.0.0.1",
                "listen_port": 18087,
                "protocol": "tcp",
                "mode": "random",
                "check": { "type": "icmp" },
                "backends": [{ "address": "127.0.0.1", "port": 18088 }]
            },
            {
                "name": "source",
                "listen_address": "127.0.0.1",
                "listen_port": 18089,
                "protocol": "tcp",
                "mode": "source-hash",
                "mode_key": "client-key",
                "check": { "type": "tls" },
                "backends": [{ "address": "127.0.0.1", "port": 18090 }]
            },
            {
                "name": "httpscheck",
                "listen_address": "127.0.0.1",
                "listen_port": 18091,
                "protocol": "http",
                "check": {
                    "type": "https",
                    "path": "/status",
                    "expect": { "digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
                },
                "backends": [{ "address": "127.0.0.1", "port": 18092 }]
            },
            {
                "name": "scriptcheck",
                "listen_address": "127.0.0.1",
                "listen_port": 18093,
                "protocol": "tcp",
                "check": { "type": "script", "path": "/usr/local/bin/check" },
                "backends": [{ "address": "127.0.0.1", "port": 18094 }]
            },
            {
                "name": "sendcheck",
                "listen_address": "127.0.0.1",
                "listen_port": 18095,
                "protocol": "tcp",
                "check": {
                    "type": "send",
                    "data": "HELO",
                    "expect": "220 *",
                    "tls": true
                },
                "backends": [{ "address": "127.0.0.1", "port": 18096 }]
            },
            {
                "name": "bincheck",
                "listen_address": "127.0.0.1",
                "listen_port": 18097,
                "protocol": "tcp",
                "check": {
                    "type": "binary",
                    "send": "deadbeef",
                    "expect": "cafebabe",
                    "tls": false
                },
                "backends": [{ "address": "127.0.0.1", "port": 18098 }]
            }
        ],
        "redirects": [{
            "name": "rdrweb",
            "listen_address": "127.0.0.1",
            "listen_port": 8080,
            "proto": "tcp",
            "backends": [
                { "address": "192.0.2.10", "port": 8080 },
                { "address": "192.0.2.11", "port": 8080 }
            ],
            "pftag": "REDIRECTED",
            "session_timeout_secs": 600,
            "sticky_address": true,
            "check": { "type": "tcp" },
            "mode": "least-states",
            "disabled": true
        }],
        "routers": [{
            "name": "uplinks",
            "routes": ["0.0.0.0/0", "192.0.2.0/24"],
            "gateways": [
                { "address": "192.0.2.1", "port": 80 },
                { "address": "192.0.2.2", "port": 80 }
            ],
            "rtable": 7,
            "rtlabel": "wan",
            "check": { "type": "icmp" },
            "mode": "roundrobin"
        }]
    });

    let r = t
        .json_req(Method::PUT, "/api/v1/relayd", Some(payload), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let data = r.json();
    assert_eq!(data["data"]["relays"].as_array().unwrap().len(), 9);
    assert_eq!(data["data"]["redirects"][0]["mode"], "least-states");
    assert_eq!(data["data"]["routers"][0]["rtable"], 7);

    let get = t.get("/api/v1/relayd", &[("cookie", &cookie)]).await;
    assert_eq!(get.status, StatusCode::OK);
    let cfg = t.state.config();
    assert_eq!(cfg.relayd.relays[0].mode, RelaydMode::RoundRobin);
    assert_eq!(cfg.relayd.relays[1].mode, RelaydMode::Hash);
    assert_eq!(cfg.relayd.relays[2].mode, RelaydMode::LoadBalance);
    assert!(cfg.relayd.relays[2].listen_tls);
    assert!(cfg.relayd.relays[2].forward_tls);
    assert_eq!(
        cfg.relayd.relays[2].proxy_protocol,
        Some(RelaydProxyProtocol::V2)
    );
    assert!(cfg.relayd.relays[2].tcp_sack);
    assert!(!cfg.relayd.relays[2].tcp_splice);
    assert!(!cfg.relayd.relays[2].tcp_nodelay);
    assert_eq!(
        cfg.relayd.relays[2].check,
        RelaydCheck::Http {
            path: "/health".into(),
            host: Some("www.example.test".into()),
            expect: HttpExpect::Code(204),
        }
    );
    assert_eq!(cfg.relayd.relays[3].mode, RelaydMode::Random);
    assert_eq!(cfg.relayd.relays[4].mode, RelaydMode::SourceHash);
    assert_eq!(cfg.relayd.relays[2].protocol, RelaydProtocol::Http);
    assert_eq!(cfg.relayd.redirects[0].mode, RelaydMode::LeastStates);
    assert_eq!(cfg.relayd.redirects[0].proto, RelaydRedirectProto::Tcp);
    assert_eq!(cfg.relayd.routers[0].rtable, Some(7));
    assert_eq!(cfg.relayd.routers[0].rtlabel.as_deref(), Some("wan"));
    assert_eq!(cfg.relayd.routers[0].routes.len(), 2);
    assert_eq!(cfg.relayd.log_level, Some(RelaydLogLevel::Verbose));

    let rendered = cfg.relayd.render();
    assert!(
        rendered.contains("table <opnrs_legacy_18083> { 127.0.0.1 }"),
        "{rendered}"
    );
    assert!(
        rendered.contains("table <opnrs_legacy_18084> { 127.0.0.1 }"),
        "{rendered}"
    );
    assert!(
        rendered.contains(
            "table <opnrs_balanced_8080> disable { 192.0.2.10 retry 3, 192.0.2.11 retry 3 }"
        ),
        "{rendered}"
    );
    assert!(rendered.contains("mode roundrobin"), "{rendered}");
    assert!(
        rendered.contains("mode hash 0x000102030405060708090a0b0c0d0e0f"),
        "{rendered}"
    );
    assert!(
        rendered.contains("mode loadbalance \"sessid\""),
        "{rendered}"
    );
    assert!(rendered.contains("mode random"), "{rendered}");
    assert!(
        rendered.contains("mode source-hash \"client-key\""),
        "{rendered}"
    );
    assert!(rendered.contains("check tcp"), "{rendered}");
    assert!(rendered.contains("check icmp"), "{rendered}");
    assert!(rendered.contains("check tls"), "{rendered}");
    assert!(
        rendered.contains("check http \"/health\" host \"www.example.test\" code 204"),
        "{rendered}"
    );
    assert!(
        rendered.contains(
            "check https \"/status\" digest \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""
        ),
        "{rendered}"
    );
    assert!(
        rendered.contains("check script \"/usr/local/bin/check\""),
        "{rendered}"
    );
    assert!(
        rendered.contains("check send \"HELO\" expect \"220 *\" tls"),
        "{rendered}"
    );
    assert!(
        rendered.contains("check binary send \"deadbeef\" expect \"cafebabe\""),
        "{rendered}"
    );
    assert!(
        rendered.contains("listen on 127.0.0.1 port 18443 tls"),
        "{rendered}"
    );
    assert!(
        rendered.contains("transparent forward with tls to <opnrs_balanced_8080>"),
        "{rendered}"
    );
    assert!(rendered.contains("proxy-protocol v2"), "{rendered}");
    assert!(rendered.contains("http headerlen 16384"), "{rendered}");
    assert!(rendered.contains("http websockets"), "{rendered}");
    assert!(rendered.contains("tcp sack"), "{rendered}");
    assert!(rendered.contains("tcp no splice"), "{rendered}");
    assert!(
        rendered.contains("tls ciphers \"HIGH:!aNULL\""),
        "{rendered}"
    );
    assert!(
        rendered.contains("table <opnrs_rdr_rdrweb_8080> { 192.0.2.10, 192.0.2.11 }"),
        "{rendered}"
    );
    assert!(
        rendered.contains("mode least-states check tcp"),
        "{rendered}"
    );
    assert!(rendered.contains("pftag \"REDIRECTED\""), "{rendered}");
    assert!(rendered.contains("sticky-address"), "{rendered}");
    assert!(
        rendered.contains("table <opnrs_rt_uplinks_80> { 192.0.2.1, 192.0.2.2 }"),
        "{rendered}"
    );
    assert!(rendered.contains("route 0.0.0.0/0"), "{rendered}");
    assert!(rendered.contains("route 192.0.2.0/24"), "{rendered}");
    assert!(rendered.contains("rtable 7"), "{rendered}");
    assert!(rendered.contains("rtlabel \"wan\""), "{rendered}");
    assert!(rendered.contains("router \"uplinks\""), "{rendered}");
    assert!(rendered.contains("interval 10"), "{rendered}");
    assert!(rendered.contains("timeout 500"), "{rendered}");
    assert!(rendered.contains("prefork 4"), "{rendered}");
    assert!(rendered.contains("log level verbose"), "{rendered}");
    assert!(
        rendered.contains("agentx context \"opnrs\" path \"/var/agentx/master\""),
        "{rendered}"
    );
}

#[tokio::test]
async fn api_relayd_validation_rejects_invalid_combinations() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    ensure_rdomains(&t, &cookie, &csrf, &[7, 255]).await;

    let base_relay = |mode: &str, key: Option<&str>| {
        let mut relay = json!({
            "name": "web",
            "listen_address": "127.0.0.1",
            "listen_port": 8080,
            "protocol": "tcp",
            "mode": mode,
            "backends": [{ "address": "127.0.0.1", "port": 8081 }]
        });
        if let Some(key) = key {
            relay["mode_key"] = json!(key);
        }
        relay
    };

    // least-states is redirection-only.
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/relayd",
            Some(json!({ "enabled": true, "relays": [base_relay("least-states", None)] })),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.body);

    // Invalid mode key and unsupported key combination.
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/relayd",
            Some(json!({ "enabled": true, "relays": [base_relay("hash", Some("0x1234"))] })),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.body);
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/relayd",
            Some(json!({ "enabled": true, "relays": [base_relay("random", Some("key"))] })),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.body);

    // Redirects require a check and reject hash/loadbalance modes.
    let redirect_payload = |mode: &str, check: serde_json::Value| {
        json!({
            "enabled": true,
            "redirects": [{
                "name": "rdr",
                "listen_address": "127.0.0.1",
                "listen_port": 8080,
                "proto": "tcp",
                "backends": [{ "address": "192.0.2.10", "port": 8080 }],
                "check": check,
                "mode": mode
            }]
        })
    };
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/relayd",
            Some(redirect_payload("least-states", json!({ "type": "none" }))),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.body);
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/relayd",
            Some(redirect_payload("hash", json!({ "type": "tcp" }))),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.body);

    // Router validation: family mismatch and duplicate gateways.
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/relayd",
            Some(json!({
                "enabled": true,
                "routers": [{
                    "name": "uplinks",
                    "routes": ["0.0.0.0/0", "2001:db8::/64"],
                    "gateways": [{ "address": "192.0.2.1", "port": 80 }],
                    "rtable": 7,
                    "check": { "type": "icmp" }
                }]
            })),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.body);

    // rtable is a single byte: 256 is rejected by deserialization.
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/relayd",
            Some(json!({
                "enabled": true,
                "routers": [{
                    "name": "uplinks",
                    "routes": ["0.0.0.0/0"],
                    "gateways": [{ "address": "192.0.2.1", "port": 80 }],
                    "rtable": 256
                }]
            })),
            &hdr,
        )
        .await;
    assert!(
        r.status.is_client_error(),
        "status {}: {}",
        r.status,
        r.body
    );

    // Valid router with rtable 255 (max) succeeds.
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/relayd",
            Some(json!({
                "enabled": true,
                "routers": [{
                    "name": "uplinks",
                    "routes": ["0.0.0.0/0"],
                    "gateways": [{ "address": "192.0.2.1", "port": 80 }],
                    "rtable": 255,
                    "rtlabel": "wan2",
                    "check": { "type": "icmp" }
                }]
            })),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let cfg_valid = t.state.config();
    let rendered = cfg_valid.relayd.render();
    assert!(rendered.contains("rtable 255"), "{rendered}");
    assert!(rendered.contains("rtlabel \"wan2\""), "{rendered}");
}

#[tokio::test]
async fn ui_relayd_full_form_flow() {
    let ui = Ui::admin().await;
    ensure_rdomains(&ui.t, &ui.cookie, &ui.csrf, &[7]).await;

    let global_settings = [
        ("timeout_ms", "1000"),
        ("interval_secs", "10"),
        ("prefork", "4"),
        ("log_level", "verbose"),
        ("log_state_changes", "1"),
        ("log_host_checks", "1"),
        ("log_connection", "1"),
        ("log_connection_errors", "1"),
        ("socket_path", "/var/run/relayd.sock"),
        ("agentx_context", "opnrs"),
        ("agentx_path", "/var/agentx/master"),
    ];
    let mut settings = vec![("enabled", "")];
    settings.extend_from_slice(&global_settings);
    let resp = ui.post("/services/relayd/settings", &settings).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    {
        let cfg = ui.t.state.config();
        assert!(!cfg.relayd.enabled);
        assert_eq!(cfg.relayd.timeout_ms, Some(1000));
        assert_eq!(cfg.relayd.interval_secs, Some(10));
        assert_eq!(cfg.relayd.prefork, Some(4));
        assert_eq!(cfg.relayd.log_level, Some(RelaydLogLevel::Verbose));
        assert!(cfg.relayd.log_state_changes);
        assert!(cfg.relayd.log_host_checks);
        assert!(cfg.relayd.log_connection);
        assert!(cfg.relayd.log_connection_errors);
        assert_eq!(
            cfg.relayd.socket_path.as_deref(),
            Some("/var/run/relayd.sock")
        );
        assert_eq!(
            cfg.relayd
                .agentx
                .as_ref()
                .and_then(|a| a.context.as_deref()),
            Some("opnrs")
        );
    }

    let relay_form = [
        ("name", "web"),
        ("listen_address", "127.0.0.1"),
        ("listen_port", "18443"),
        ("protocol", "http"),
        ("backends", "192.0.2.21:8080\n192.0.2.22:8080"),
        ("mode", "loadbalance"),
        ("mode_key", "sessid"),
        ("check_type", "http"),
        ("check_path", "/health"),
        ("check_host", "www.example.test"),
        ("check_expect", "code"),
        ("check_code", "204"),
        ("listen_tls", "1"),
        ("forward_tls", "1"),
        ("transparent", "1"),
        ("retry", "2"),
        ("proxy_protocol", "v2"),
        ("session_timeout_secs", "900"),
        ("table_disabled", "1"),
        ("table_retry", "3"),
        ("table_timeout_ms", "300"),
        ("table_interval_secs", "20"),
        ("demote_group", "uplinks"),
        ("http_websockets", "1"),
        ("http_headerlen", "16384"),
        ("tcp_nodelay", "0"),
        ("tcp_sack", "1"),
        ("tcp_splice", "0"),
        ("tls_ciphers", "HIGH:!aNULL"),
    ];
    let resp = ui.post("/services/relayd/relays", &relay_form).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    {
        let cfg = ui.t.state.config();
        let r = &cfg.relayd.relays[0];
        assert_eq!(r.name, "web");
        assert_eq!(r.mode, RelaydMode::LoadBalance);
        assert_eq!(r.mode_key.as_deref(), Some("sessid"));
        assert_eq!(
            r.check,
            RelaydCheck::Http {
                path: "/health".into(),
                host: Some("www.example.test".into()),
                expect: HttpExpect::Code(204),
            }
        );
        assert!(r.listen_tls);
        assert!(r.forward_tls);
        assert!(r.transparent);
        assert_eq!(r.retry, Some(2));
        assert_eq!(r.proxy_protocol, Some(RelaydProxyProtocol::V2));
        assert_eq!(r.session_timeout_secs, Some(900));
        assert!(r.table_disabled);
        assert_eq!(r.table_retry, Some(3));
        assert_eq!(r.table_timeout_ms, Some(300));
        assert_eq!(r.table_interval_secs, Some(20));
        assert_eq!(r.demote_group.as_deref(), Some("uplinks"));
        assert!(r.http_websockets);
        assert_eq!(r.http_headerlen, Some(16384));
        assert!(!r.tcp_nodelay);
        assert!(r.tcp_sack);
        assert!(!r.tcp_splice);
        assert_eq!(r.tls_ciphers.as_deref(), Some("HIGH:!aNULL"));
    }

    // Legacy form posting (only check_path, no check_type) stays compatible.
    let legacy_form = [
        ("name", "legacy"),
        ("listen_address", "127.0.0.1"),
        ("listen_port", "18080"),
        ("protocol", "http"),
        ("backends", "127.0.0.1:18081"),
        ("check_path", "/legacy"),
    ];
    let resp = ui.post("/services/relayd/relays", &legacy_form).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    {
        let cfg = ui.t.state.config();
        let r = &cfg.relayd.relays[1];
        assert_eq!(r.check_path.as_deref(), Some("/legacy"));
        assert_eq!(r.check, RelaydCheck::None);
        assert!(r.tcp_nodelay);
        assert!(r.tcp_splice);
    }

    let redirect_form = [
        ("name", "rdrweb"),
        ("listen_address", "127.0.0.1"),
        ("listen_port", "8080"),
        ("proto", "udp"),
        ("backends", "192.0.2.31:8080\n192.0.2.32:8080"),
        ("check_type", "tcp"),
        ("mode", "least-states"),
        ("mode_key", ""),
        ("pftag", "REDIRECTED"),
        ("session_timeout_secs", "600"),
        ("sticky_address", "1"),
        ("disabled", "1"),
        ("table_retry", "2"),
        ("table_timeout_ms", "300"),
        ("table_interval_secs", "20"),
        ("demote_group", "uplinks"),
    ];
    let resp = ui.post("/services/relayd/redirects", &redirect_form).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    {
        let cfg = ui.t.state.config();
        let r = &cfg.relayd.redirects[0];
        assert_eq!(r.name, "rdrweb");
        assert_eq!(r.proto, RelaydRedirectProto::Udp);
        assert_eq!(r.mode, RelaydMode::LeastStates);
        assert_eq!(r.check, RelaydCheck::Tcp);
        assert_eq!(r.pftag.as_deref(), Some("REDIRECTED"));
        assert_eq!(r.session_timeout_secs, Some(600));
        assert!(r.sticky_address);
        assert!(r.disabled);
        assert_eq!(r.table_retry, Some(2));
        assert_eq!(r.table_timeout_ms, Some(300));
        assert_eq!(r.table_interval_secs, Some(20));
        assert_eq!(r.demote_group.as_deref(), Some("uplinks"));
    }

    let router_form = [
        ("name", "uplinks"),
        ("routes", "0.0.0.0/0\n192.0.2.0/24"),
        ("gateways", "192.0.2.1:80\n192.0.2.2:80"),
        ("rtable", "7"),
        ("rtlabel", "wan"),
        ("check_type", "icmp"),
        ("mode", "roundrobin"),
    ];
    let resp = ui.post("/services/relayd/routers", &router_form).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    {
        let cfg = ui.t.state.config();
        let r = &cfg.relayd.routers[0];
        assert_eq!(r.name, "uplinks");
        assert_eq!(r.routes.len(), 2);
        assert_eq!(r.gateways.len(), 2);
        assert_eq!(r.rtable, Some(7));
        assert_eq!(r.rtlabel.as_deref(), Some("wan"));
        assert_eq!(r.check, RelaydCheck::Icmp);
        assert_eq!(r.mode, RelaydMode::RoundRobin);
    }
    let cfg_after = ui.t.state.config();
    let rendered = cfg_after.relayd.render();
    assert!(rendered.contains("rtable 7"), "{rendered}");
    assert!(rendered.contains("rtlabel \"wan\""), "{rendered}");
    assert!(rendered.contains("router \"uplinks\""), "{rendered}");
    assert!(rendered.contains("redirect \"rdrweb\""), "{rendered}");
    assert!(
        rendered.contains("mode least-states check tcp"),
        "{rendered}"
    );
    assert!(
        rendered
            .contains("table <opnrs_web_8080> disable { 192.0.2.21 retry 3, 192.0.2.22 retry 3 }"),
        "{rendered}"
    );

    // Enable and verify the page displays mode/check/TLS/router details.
    let mut enabled_settings = vec![("enabled", "1")];
    enabled_settings.extend_from_slice(&global_settings);
    let resp = ui
        .post("/services/relayd/settings", &enabled_settings)
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(ui.t.state.config().relayd.enabled);

    let page = ui.get("/services/relayd").await;
    assert_eq!(page.status, StatusCode::OK);
    for needle in [
        "web",
        "loadbalance",
        "sessid",
        "http /health host www.example.test code 204",
        "listen tls, forward tls",
        "legacy",
        "/legacy",
        "rdrweb",
        "least-states",
        "REDIRECTED",
        "uplinks",
        "192.0.2.1:80",
        "wan",
        "rtable",
        "/services/relayd/relays/0/delete",
        "/services/relayd/redirects/0/delete",
        "/services/relayd/routers/0/delete",
    ] {
        assert!(page.body.contains(needle), "missing {needle:?} in page");
    }

    // Parse errors return 400 before mutation.
    let before = ui.t.state.config();
    let bad_mode = [
        ("name", "badmode"),
        ("listen_address", "127.0.0.1"),
        ("listen_port", "8080"),
        ("protocol", "tcp"),
        ("backends", "127.0.0.1:8081"),
        ("mode", "bogus"),
    ];
    assert_eq!(
        ui.post("/services/relayd/relays", &bad_mode).await.status,
        StatusCode::BAD_REQUEST
    );
    let bad_http_check = [
        ("name", "badcheck"),
        ("listen_address", "127.0.0.1"),
        ("listen_port", "8080"),
        ("protocol", "http"),
        ("backends", "127.0.0.1:8081"),
        ("check_type", "http"),
        ("check_path", ""),
    ];
    assert_eq!(
        ui.post("/services/relayd/relays", &bad_http_check)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    let bad_rtable = [
        ("name", "badrt"),
        ("routes", "0.0.0.0/0"),
        ("gateways", "192.0.2.1:80"),
        ("rtable", "300"),
    ];
    assert_eq!(
        ui.post("/services/relayd/routers", &bad_rtable)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    let bad_proto = [
        ("name", "badproto"),
        ("listen_address", "127.0.0.1"),
        ("listen_port", "8080"),
        ("proto", "sctp"),
        ("backends", "192.0.2.10:8080"),
        ("check_type", "tcp"),
    ];
    assert_eq!(
        ui.post("/services/relayd/redirects", &bad_proto)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );

    // Model validation errors return 422 before mutation.
    let invalid_check = [
        ("name", "badcode"),
        ("listen_address", "127.0.0.1"),
        ("listen_port", "8080"),
        ("protocol", "http"),
        ("backends", "127.0.0.1:8081"),
        ("check_type", "http"),
        ("check_path", "/"),
        ("check_expect", "code"),
        ("check_code", "99"),
    ];
    assert_eq!(
        ui.post("/services/relayd/relays", &invalid_check)
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let redirect_no_check = [
        ("name", "nocheck"),
        ("listen_address", "127.0.0.1"),
        ("listen_port", "8080"),
        ("proto", "tcp"),
        ("backends", "192.0.2.10:8080"),
        ("check_type", "none"),
    ];
    assert_eq!(
        ui.post("/services/relayd/redirects", &redirect_no_check)
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let router_empty_routes = [
        ("name", "noroutes"),
        ("routes", ""),
        ("gateways", "192.0.2.1:80"),
        ("check_type", "icmp"),
    ];
    assert_eq!(
        ui.post("/services/relayd/routers", &router_empty_routes)
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(ui.t.state.config(), before);

    // New routes require CSRF.
    for (path, fields) in [
        (
            "/services/relayd/redirects",
            vec![
                ("name", "evil"),
                ("listen_address", "127.0.0.1"),
                ("listen_port", "80"),
                ("backends", "192.0.2.10:80"),
                ("check_type", "tcp"),
            ],
        ),
        (
            "/services/relayd/routers",
            vec![
                ("name", "evil"),
                ("routes", "0.0.0.0/0"),
                ("gateways", "192.0.2.1:80"),
            ],
        ),
    ] {
        let resp = ui.t.post_form(path, Some(&ui.cookie), &fields).await;
        assert_eq!(resp.status, StatusCode::FORBIDDEN, "{path}");
    }
    for path in [
        "/services/relayd/redirects/0/delete",
        "/services/relayd/routers/0/delete",
    ] {
        let resp = ui.t.post_form(path, Some(&ui.cookie), &[]).await;
        assert_eq!(resp.status, StatusCode::FORBIDDEN, "{path}");
    }

    // Disable before deleting everything; deleting missing indexes is 404.
    let mut disabled_settings = vec![("enabled", "")];
    disabled_settings.extend_from_slice(&global_settings);
    assert_eq!(
        ui.post("/services/relayd/settings", &disabled_settings)
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post("/services/relayd/redirects/0/delete", &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post("/services/relayd/routers/0/delete", &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post("/services/relayd/relays/1/delete", &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post("/services/relayd/relays/0/delete", &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert!(ui.t.state.config().relayd.relays.is_empty());
    assert!(ui.t.state.config().relayd.redirects.is_empty());
    assert!(ui.t.state.config().relayd.routers.is_empty());
    assert_eq!(
        ui.post("/services/relayd/redirects/0/delete", &[])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        ui.post("/services/relayd/routers/0/delete", &[])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}
