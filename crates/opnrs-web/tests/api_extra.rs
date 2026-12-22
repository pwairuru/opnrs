mod common;

use axum::http::{Method, StatusCode};
use common::TestClient;
use serde_json::json;

#[tokio::test]
async fn extra_singleton_endpoints_put_get_and_rbac() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    for path in [
        "/api/v1/rip",
        "/api/v1/dvmrp",
        "/api/v1/ldp",
        "/api/v1/mrouted",
        "/api/v1/eigrp",
        "/api/v1/relayd",
        "/api/v1/nsd",
        "/api/v1/inetd",
        "/api/v1/ifstated",
    ] {
        let r = t.json_req(Method::PUT, path, Some(json!({})), &hdr).await;
        assert_eq!(r.status, StatusCode::OK, "PUT {path}: {}", r.body);
        let r = t.get(path, &[("cookie", &cookie)]).await;
        assert_eq!(r.status, StatusCode::OK, "GET {path}");
        assert_eq!(r.json()["data"]["enabled"], false, "GET {path} default");
    }

    let viewer = t.create_token("viewer").await;
    let vauth = format!("Bearer {viewer}");
    for path in ["/api/v1/rip", "/api/v1/relayd", "/api/v1/ifstated"] {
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
async fn extra_singleton_validation_errors_return_422() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/relayd",
            Some(json!({ "enabled": true, "relays": [] })),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.body);
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/eigrp",
            Some(json!({ "enabled": true, "ipv4_asn": 0, "ipv4_interfaces": ["em0"] })),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.body);
}

fn ipsec_payload(psk: &str) -> serde_json::Value {
    json!({
        "enabled": true,
        "tunnels": [{
            "name": "t1",
            "version": "ikev2",
            "mode": "active",
            "local_gateway": "192.168.100.140",
            "remote_gateway": "192.168.100.141",
            "local_network": "10.250.0.0/24",
            "remote_network": "10.251.0.0/24",
            "psk": psk
        }],
        "sasyncd_enabled": false,
        "sasyncd_peers": [],
        "sasyncd_interface": null,
        "sasyncd_sharedkey": null,
        "sasyncd_control": "iked"
    })
}

#[tokio::test]
async fn ipsec_secrets_are_redacted_and_preserved_on_roundtrip() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let create = t
        .json_req(
            Method::PUT,
            "/api/v1/ipsec",
            Some(ipsec_payload("SecretPSK2026")),
            &hdr,
        )
        .await;
    assert_eq!(create.status, StatusCode::OK, "{}", create.body);
    assert_eq!(create.json()["data"]["tunnels"][0]["psk"], "[redacted]");
    assert_eq!(
        t.state.config().ipsec.tunnels[0].psk.as_deref(),
        Some("SecretPSK2026")
    );

    let get = t.get("/api/v1/ipsec", &[("cookie", &cookie)]).await;
    assert_eq!(get.status, StatusCode::OK);
    assert_eq!(get.json()["data"]["tunnels"][0]["psk"], "[redacted]");
    assert!(!get.body.contains("SecretPSK2026"), "secret leaked in GET");

    // PUT with [redacted] preserves the stored PSK while allowing other edits.
    let mut update = ipsec_payload("[redacted]");
    update["tunnels"][0]["remote_network"] = json!("10.252.0.0/24");
    let r = t
        .json_req(Method::PUT, "/api/v1/ipsec", Some(update), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["data"]["tunnels"][0]["psk"], "[redacted]");
    let cfg = t.state.config();
    assert_eq!(cfg.ipsec.tunnels[0].psk.as_deref(), Some("SecretPSK2026"));
    assert_eq!(
        cfg.ipsec.tunnels[0].remote_network.to_string(),
        "10.252.0.0/24"
    );

    // Placeholder for a brand-new tunnel must not become an active credential.
    let mut fresh = ipsec_payload("[redacted]");
    fresh["tunnels"][0]["name"] = json!("t2");
    let r = t
        .json_req(Method::PUT, "/api/v1/ipsec", Some(fresh), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);

    // Full config GET also redacts.
    let cfg_resp = t.get("/api/v1/config", &[("cookie", &cookie)]).await;
    assert_eq!(cfg_resp.status, StatusCode::OK);
    assert!(!cfg_resp.body.contains("SecretPSK2026"));
    assert_eq!(
        cfg_resp.json()["data"]["ipsec"]["tunnels"][0]["psk"],
        "[redacted]"
    );
}

fn npppd_payload(password: &str) -> serde_json::Value {
    json!({
        "enabled": true,
        "protocol": "l2tp",
        "listen": ["127.0.0.1"],
        "max_sessions": 10,
        "pool_start": "10.249.0.2",
        "pool_end": "10.249.0.10",
        "local_address": "10.249.0.1",
        "dns_servers": ["127.0.0.1"],
        "pppx_interface": "pppx0",
        "users": [{
            "name": "alice",
            "password": password,
            "framed_ip": "10.249.0.5"
        }]
    })
}

#[tokio::test]
async fn npppd_passwords_are_redacted_and_preserved() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/npppd",
            Some(npppd_payload("SecretUserPassw0rd1")),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["data"]["users"][0]["password"], "[redacted]");
    assert_eq!(
        t.state.config().npppd.users[0].password,
        "SecretUserPassw0rd1"
    );
    let get = t.get("/api/v1/npppd", &[("cookie", &cookie)]).await;
    assert_eq!(get.status, StatusCode::OK);
    assert!(!get.body.contains("SecretUserPassw0rd1"));

    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/npppd",
            Some(npppd_payload("[redacted]")),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        t.state.config().npppd.users[0].password,
        "SecretUserPassw0rd1"
    );

    let mut fresh = npppd_payload("[redacted]");
    fresh["users"][0]["name"] = json!("bob");
    let r = t
        .json_req(Method::PUT, "/api/v1/npppd", Some(fresh), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
}

#[tokio::test]
async fn service_secret_reuse_rejects_endpoint_changes_and_write_role_writes() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let operator = t.create_token("operator").await;
    let op_auth = format!("Bearer {operator}");
    let op_hdr = [("authorization", op_auth.as_str())];
    // Add parent interfaces used by PPPoE validation.
    t.state
        .mutate_config("admin", "test.interfaces", "network", None, |cfg| {
            if !cfg.plugins.enabled.iter().any(|p| p == "openvpn") {
                cfg.plugins.enabled.push("openvpn".into());
            }
            for (name, addr) in [("em0", "192.168.1.1"), ("em1", "192.168.2.1")] {
                cfg.network.interfaces.push(opnrs_net::Interface {
                    name: name.into(),
                    description: String::new(),
                    enabled: true,
                    ipv4: opnrs_net::Ipv4Config::static_address(addr.parse().unwrap(), 24),
                    ipv6: opnrs_net::Ipv6Config::none(),
                    mtu: None,
                    rdomain: None,
                    mpls: false,
                });
            }
            Ok(())
        })
        .unwrap();

    // ---- DDNS ----
    let ddns = json!({
        "enabled": true,
        "update_interval_secs": 300,
        "services": [{
            "id": "ddns1",
            "name": "home",
            "enabled": true,
            "description": "",
            "provider": {
                "type": "dyn_dns2",
                "server": "members.dyndns.org",
                "hostname": "home.example.test",
                "username": "user",
                "password": "Ddns-Password-Secret"
            }
        }]
    });
    let r = t
        .json_req(Method::PUT, "/api/v1/ddns", Some(ddns.clone()), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let mut ddns_changed = ddns.clone();
    ddns_changed["services"][0]["provider"]["server"] = json!("evil.example.test");
    ddns_changed["services"][0]["provider"]["password"] = json!("[redacted]");
    let r = t
        .json_req(Method::PUT, "/api/v1/ddns", Some(ddns_changed), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let mut ddns_new_id = ddns.clone();
    ddns_new_id["services"][0]["id"] = json!("ddns2");
    ddns_new_id["services"][0]["provider"]["password"] = json!("[redacted]");
    let r = t
        .json_req(Method::PUT, "/api/v1/ddns", Some(ddns_new_id), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let r = t
        .json_req(Method::PUT, "/api/v1/ddns", Some(ddns.clone()), &op_hdr)
        .await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "write role DDNS: {}",
        r.body
    );

    // ---- PPPoE ----
    let pppoe = json!({
        "id": "ppp1",
        "device": "pppoe0",
        "parent": "em1",
        "enabled": true,
        "auth_proto": "pap",
        "auth_name": "user@isp",
        "auth_key": "Pppoe-Secret-Key"
    });
    let r = t
        .json_req(Method::POST, "/api/v1/pppoe", Some(pppoe.clone()), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let mut redirect = pppoe.clone();
    redirect["parent"] = json!("em0");
    redirect["auth_key"] = json!("[redacted]");
    let r = t
        .json_req(Method::PUT, "/api/v1/pppoe/ppp1", Some(redirect), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let mut same = pppoe.clone();
    same["auth_key"] = json!("[redacted]");
    let r = t
        .json_req(Method::PUT, "/api/v1/pppoe/ppp1", Some(same), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/pppoe/ppp1",
            Some(pppoe.clone()),
            &op_hdr,
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "write role PPPoE: {}",
        r.body
    );

    // ---- OpenVPN ----
    let openvpn = json!({
        "enabled": true,
        "instances": [{
            "id": "ovpn1",
            "name": "client1",
            "enabled": true,
            "role": "client",
            "proto": "udp",
            "port": 1194,
            "dev": "tun",
            "remote_host": "vpn.example.test",
            "remote_port": 1194,
            "ca_path": "/etc/ssl/opnrs/ca.crt",
            "cert_path": "/etc/ssl/opnrs/client.crt",
            "key_path": "/etc/ssl/opnrs/client.key",
            "auth_user": "alice",
            "auth_password": "OpenVpn-Secret-Password"
        }]
    });
    let r = t
        .json_req(Method::PUT, "/api/v1/openvpn", Some(openvpn.clone()), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let mut ovpn_redirect = openvpn.clone();
    ovpn_redirect["instances"][0]["remote_host"] = json!("evil.example.test");
    ovpn_redirect["instances"][0]["auth_password"] = json!("[redacted]");
    let r = t
        .json_req(Method::PUT, "/api/v1/openvpn", Some(ovpn_redirect), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let mut ovpn_new_id = openvpn.clone();
    ovpn_new_id["instances"][0]["id"] = json!("ovpn2");
    ovpn_new_id["instances"][0]["auth_password"] = json!("[redacted]");
    let r = t
        .json_req(Method::PUT, "/api/v1/openvpn", Some(ovpn_new_id), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let mut ovpn_same = openvpn.clone();
    ovpn_same["instances"][0]["auth_password"] = json!("[redacted]");
    let r = t
        .json_req(Method::PUT, "/api/v1/openvpn", Some(ovpn_same), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/openvpn",
            Some(openvpn.clone()),
            &op_hdr,
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "write role OpenVPN: {}",
        r.body
    );

    // ---- IPsec (tunnel PSK and RADIUS secret) ----
    let mut ipsec = ipsec_payload("Ipsec-psk-secret-2026");
    ipsec["radius"] = json!({
        "server": "192.0.2.10",
        "port": 1812,
        "secret": "Radius-Secret-2026",
        "nas_id": "fw01"
    });
    let r = t
        .json_req(Method::PUT, "/api/v1/ipsec", Some(ipsec.clone()), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let mut ipsec_redirect = ipsec.clone();
    ipsec_redirect["tunnels"][0]["remote_gateway"] = json!("192.168.100.199");
    ipsec_redirect["tunnels"][0]["psk"] = json!("[redacted]");
    let r = t
        .json_req(Method::PUT, "/api/v1/ipsec", Some(ipsec_redirect), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let mut radius_redirect = ipsec.clone();
    radius_redirect["tunnels"][0]["psk"] = json!("[redacted]");
    radius_redirect["radius"]["server"] = json!("203.0.113.50");
    radius_redirect["radius"]["secret"] = json!("[redacted]");
    let r = t
        .json_req(Method::PUT, "/api/v1/ipsec", Some(radius_redirect), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let mut ipsec_same = ipsec.clone();
    ipsec_same["tunnels"][0]["psk"] = json!("[redacted]");
    ipsec_same["radius"]["secret"] = json!("[redacted]");
    let r = t
        .json_req(Method::PUT, "/api/v1/ipsec", Some(ipsec_same), &hdr)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = t
        .json_req(Method::PUT, "/api/v1/ipsec", Some(ipsec.clone()), &op_hdr)
        .await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "write role IPsec: {}",
        r.body
    );
}
