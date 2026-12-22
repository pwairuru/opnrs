mod common;

use axum::http::{Method, StatusCode};
use common::TestClient;
use serde_json::{json, Value};

fn httpd_payload() -> Value {
    json!({
        "enabled": true,
        "prefork": 2,
        "servers": [{
            "name": "opnrs.live",
            "listen_address": "127.0.0.1",
            "listen_port": 18084,
            "root": "/opnrs",
            "index_content": "hello\n",
            "locations": []
        }]
    })
}

#[tokio::test]
async fn network_extra_singleton_endpoints_put_get_and_rbac() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    for path in [
        "/api/v1/dhcpclient",
        "/api/v1/dhcrelay",
        "/api/v1/httpd",
        "/api/v1/unwind",
        "/api/v1/snmpd",
        "/api/v1/lldpd",
        "/api/v1/smtpd",
        "/api/v1/proxies",
    ] {
        let r = t.json_req(Method::PUT, path, Some(json!({})), &hdr).await;
        assert_eq!(r.status, StatusCode::OK, "PUT {path}: {}", r.body);
        let r = t.get(path, &[("cookie", &cookie)]).await;
        assert_eq!(r.status, StatusCode::OK, "GET {path}");
        assert_eq!(r.json()["data"]["enabled"], false, "GET {path} default");
    }

    let viewer = t.create_token("viewer").await;
    let vauth = format!("Bearer {viewer}");
    for path in [
        "/api/v1/dhcpclient",
        "/api/v1/dhcrelay",
        "/api/v1/httpd",
        "/api/v1/snmpd",
        "/api/v1/proxies",
    ] {
        let r = t
            .json_req(
                Method::PUT,
                path,
                Some(json!({})),
                &[("authorization", &vauth)],
            )
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "viewer PUT {path}");
    }
}

#[tokio::test]
async fn network_extra_validation_and_plan_artifacts() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    let bad = t
        .json_req(
            Method::PUT,
            "/api/v1/httpd",
            Some(json!({ "enabled": true, "servers": [] })),
            &hdr,
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", bad.body);

    let good = t
        .json_req(Method::PUT, "/api/v1/httpd", Some(httpd_payload()), &hdr)
        .await;
    assert_eq!(good.status, StatusCode::OK, "{}", good.body);
    assert_eq!(good.json()["data"]["servers"][0]["name"], "opnrs.live");

    let relays = t
        .json_req(
            Method::PUT,
            "/api/v1/dhcrelay",
            Some(json!({
                "enabled": true,
                "ipv4": {
                    "listen_interface": "em1",
                    "servers": ["192.0.2.10"],
                    "add_agent_info": true,
                    "replace_agent_info": false,
                    "circuit_id": null,
                    "remote_id": null
                },
                "ipv6": null
            })),
            &hdr,
        )
        .await;
    assert_eq!(relays.status, StatusCode::OK, "{}", relays.body);

    let proxies = t
        .json_req(
            Method::PUT,
            "/api/v1/proxies",
            Some(json!({
                "enabled": true,
                "ftp": {
                    "interface": "em1",
                    "listen_address": "127.0.0.1",
                    "listen_port": 8021,
                    "source_address": null,
                    "ipv6": false,
                    "anonymous_only": false,
                    "max_sessions": null,
                    "timeout": null,
                    "tag": null
                },
                "tftp": null
            })),
            &hdr,
        )
        .await;
    assert_eq!(proxies.status, StatusCode::OK, "{}", proxies.body);

    let unwind = t
        .json_req(
            Method::PUT,
            "/api/v1/unwind",
            Some(json!({
                "enabled": true,
                "forwarders": [{ "address": "127.0.0.1", "port": 15353, "tls": false, "auth_name": null }],
                "blocklist": ["blocked.live"],
                "log_blocked": true,
                "force": [{ "resolver": "forwarder", "domains": ["home.arpa"], "accept_bogus": true }]
            })),
            &hdr,
        )
        .await;
    assert_eq!(unwind.status, StatusCode::OK, "{}", unwind.body);
    assert_eq!(unwind.json()["data"]["force"][0]["resolver"], "forwarder");
    assert_eq!(unwind.json()["data"]["force"][0]["accept_bogus"], true);
    let unwind_get = t.get("/api/v1/unwind", &[("cookie", &cookie)]).await;
    assert_eq!(unwind_get.status, StatusCode::OK);
    assert_eq!(
        unwind_get.json()["data"]["force"][0]["domains"],
        json!(["home.arpa"])
    );

    let plan = t
        .get("/api/v1/config/plan", &[("cookie", &cookie)])
        .await
        .json();
    let paths: Vec<&str> = plan["data"]["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["path"].as_str().unwrap())
        .collect();
    for expected in [
        "etc/opnrs/httpd.conf",
        "var/www/opnrs/index.html",
        "etc/opnrs/unwind.conf",
        "etc/opnrs/unwind-blocklist",
        "etc/rc.conf.local",
        "etc/opnrs/pf/opnrs-plugin-proxies.anchor",
    ] {
        assert!(paths.contains(&expected), "missing {expected} in {paths:?}");
    }
    let rc = plan["data"]["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["path"] == "etc/rc.conf.local")
        .unwrap();
    let rc_text = rc["content"]
        .as_str()
        .unwrap_or_else(|| rc["preview"].as_str().unwrap_or(""));
    assert!(
        rc_text.is_empty() || rc_text.contains("dhcrelay_flags") || rc_text.contains("httpd_flags"),
        "unexpected rc.conf.local plan content: {rc}"
    );
}

fn snmp_payload(community: &str, auth_key: &str) -> Value {
    json!({
        "enabled": true,
        "listen_address": "127.0.0.1",
        "listen_port": 10161,
        "read_only_community": community,
        "seclevel": "auth",
        "system_contact": "ops@example.test",
        "system_location": "Lab",
        "system_name": "fw01.live",
        "users": [{
            "name": "monitor",
            "auth_key": auth_key,
            "auth_protocol": "sha256",
            "enc_key": "EncKey-2026X",
            "enc_cipher": "aes"
        }],
        "oids": [{
            "oid": "1.3.6.1.4.1.30155.42.1",
            "name": "opnrsLive",
            "read_write": false,
            "value_type": "string",
            "value": "ok"
        }]
    })
}

#[tokio::test]
async fn snmpd_secrets_are_redacted_and_preserved_on_roundtrip() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    let created = t
        .json_req(
            Method::PUT,
            "/api/v1/snmpd",
            Some(snmp_payload("LiveSnmpCommunity", "AuthKey-2026")),
            &hdr,
        )
        .await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.body);
    assert_eq!(created.json()["data"]["read_only_community"], "[redacted]");
    assert_eq!(created.json()["data"]["users"][0]["auth_key"], "[redacted]");
    assert_eq!(created.json()["data"]["users"][0]["enc_key"], "[redacted]");
    assert!(!created.body.contains("LiveSnmpCommunity"));
    assert!(!created.body.contains("AuthKey-2026"));

    let got = t.get("/api/v1/snmpd", &[("cookie", &cookie)]).await;
    assert_eq!(got.status, StatusCode::OK);
    assert!(!got.body.contains("LiveSnmpCommunity"));
    assert!(!got.body.contains("AuthKey-2026"));

    let mut update = snmp_payload("[redacted]", "[redacted]");
    update["system_location"] = json!("Lab Rack 2");
    let r = t
        .json_req(Method::PUT, "/api/v1/snmpd", Some(update), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let cfg = t.state.config();
    assert_eq!(
        cfg.snmpd.read_only_community.as_deref(),
        Some("LiveSnmpCommunity")
    );
    assert_eq!(cfg.snmpd.users[0].auth_key.as_deref(), Some("AuthKey-2026"));
    assert_eq!(cfg.snmpd.users[0].enc_key.as_deref(), Some("EncKey-2026X"));
    assert_eq!(cfg.snmpd.system_location.as_deref(), Some("Lab Rack 2"));

    // Placeholder for a new user must never become an active credential.
    let mut fresh = snmp_payload("[redacted]", "[redacted]");
    fresh["users"][0]["name"] = json!("brand-new");
    let r = t
        .json_req(Method::PUT, "/api/v1/snmpd", Some(fresh), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);

    // Full config GET redacts SNMP secrets too.
    let full = t.get("/api/v1/config", &[("cookie", &cookie)]).await;
    assert!(!full.body.contains("LiveSnmpCommunity"));
    assert!(!full.body.contains("AuthKey-2026"));
    assert_eq!(
        full.json()["data"]["snmpd"]["read_only_community"],
        "[redacted]"
    );
}

#[tokio::test]
async fn disabled_plugin_endpoints_return_not_found_and_recover_after_enable() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let created = t
        .json_req(Method::PUT, "/api/v1/httpd", Some(httpd_payload()), &hdr)
        .await;
    assert_eq!(created.status, StatusCode::OK);

    let disabled = t
        .json_req(Method::POST, "/api/v1/plugins/httpd/disable", None, &hdr)
        .await;
    assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.body);
    let get_hdr = [("cookie", cookie.as_str())];
    let r = t
        .json_req(Method::GET, "/api/v1/httpd", None, &get_hdr)
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "GET disabled httpd");
    assert!(r.body.contains("plugin `httpd` is disabled"), "{}", r.body);
    let r = t
        .json_req(Method::PUT, "/api/v1/httpd", Some(httpd_payload()), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "PUT disabled httpd");
    assert!(r.body.contains("plugin `httpd` is disabled"), "{}", r.body);
    // Unrelated endpoints keep working.
    let cfg = t.get("/api/v1/config", &[("cookie", &cookie)]).await;
    assert_eq!(cfg.status, StatusCode::OK);

    let enabled = t
        .json_req(Method::POST, "/api/v1/plugins/httpd/enable", None, &hdr)
        .await;
    assert_eq!(enabled.status, StatusCode::OK);
    let page = t.get("/api/v1/httpd", &[("cookie", &cookie)]).await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.json()["data"]["enabled"], true);
}
