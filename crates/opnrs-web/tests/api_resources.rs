mod common;

use axum::http::{Method, StatusCode};
use common::{TestClient, ADMIN_PASSWORD};
use serde_json::{json, Value};

const KEY1: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const KEY2: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
const KEY3: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";

fn iface_json(name: &str, desc: &str, mode: &str, addr: Option<&str>, bits: Option<u8>) -> Value {
    let mut ipv4 = json!({ "mode": mode });
    if let Some(a) = addr {
        ipv4["address"] = json!(a);
    }
    if let Some(b) = bits {
        ipv4["subnet_bits"] = json!(b);
    }
    json!({
        "name": name,
        "description": desc,
        "enabled": true,
        "ipv4": ipv4,
        "ipv6": { "mode": "none" }
    })
}

async fn create_iface(t: &TestClient, hdr: &[(&str, &str)], name: &str, addr: &str) {
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/interfaces",
            Some(iface_json(name, "test", "static", Some(addr), Some(24))),
            hdr,
        )
        .await;
    assert_eq!(
        resp.status,
        StatusCode::CREATED,
        "create {name}: {}",
        resp.body
    );
}

#[tokio::test]
async fn interface_crud_flow_with_audit_and_revisions() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    let created = t
        .json_req(
            Method::POST,
            "/api/v1/interfaces",
            Some(iface_json(
                "em0",
                "LAN",
                "static",
                Some("192.168.1.1"),
                Some(24),
            )),
            &hdr,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.json()["data"]["name"], "em0");
    assert_eq!(created.json()["data"]["ipv4"]["address"], "192.168.1.1");
    assert!(t.state.is_dirty());
    assert!(!t.state.store.list_revisions().unwrap().is_empty());

    let dup = t
        .json_req(
            Method::POST,
            "/api/v1/interfaces",
            Some(iface_json("em0", "dup", "none", None, None)),
            &hdr,
        )
        .await;
    assert_eq!(dup.status, StatusCode::CONFLICT);
    assert_eq!(dup.json()["error"]["code"], "conflict");

    let list = t.get("/api/v1/interfaces", &[("cookie", &cookie)]).await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.json()["meta"]["count"], 1);
    assert_eq!(list.json()["data"][0]["name"], "em0");

    let one = t
        .get("/api/v1/interfaces/em0", &[("cookie", &cookie)])
        .await;
    assert_eq!(one.status, StatusCode::OK);
    assert_eq!(one.json()["data"]["description"], "LAN");
    assert_eq!(
        t.get("/api/v1/interfaces/nope", &[("cookie", &cookie)])
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    let mut updated = iface_json(
        "em0",
        "LAN updated",
        "static",
        Some("192.168.1.1"),
        Some(24),
    );
    updated["mtu"] = json!(1400);
    let resp = t
        .json_req(Method::PUT, "/api/v1/interfaces/em0", Some(updated), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["data"]["description"], "LAN updated");
    assert_eq!(resp.json()["data"]["mtu"], 1400);

    let mismatch = t
        .json_req(
            Method::PUT,
            "/api/v1/interfaces/em0",
            Some(iface_json("em1", "x", "none", None, None)),
            &hdr,
        )
        .await;
    assert_eq!(mismatch.status, StatusCode::BAD_REQUEST);
    assert!(mismatch.json()["error"]["message"]
        .as_str()
        .unwrap()
        .contains("does not match"));

    let missing = t
        .json_req(
            Method::PUT,
            "/api/v1/interfaces/zz9",
            Some(iface_json("zz9", "x", "none", None, None)),
            &hdr,
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    let deleted = t
        .json_req(Method::DELETE, "/api/v1/interfaces/em0", None, &hdr)
        .await;
    assert_eq!(deleted.status, StatusCode::OK);
    assert_eq!(deleted.json()["data"]["deleted"], true);
    assert_eq!(
        t.get("/api/v1/interfaces/em0", &[("cookie", &cookie)])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        t.json_req(Method::DELETE, "/api/v1/interfaces/em0", None, &hdr)
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    let events = t.state.audit.read_events().unwrap();
    for action in ["interface.create", "interface.update", "interface.delete"] {
        assert!(
            events.iter().any(|e| e.action == action),
            "missing audit {action}"
        );
    }
}

#[tokio::test]
async fn invalid_interface_is_rejected_with_structured_validation_details() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    let bad = json!({
        "name": "BAD NAME",
        "description": "x",
        "enabled": true,
        "ipv4": { "mode": "static", "address": "192.168.1.1", "subnet_bits": 24 },
        "ipv6": { "mode": "none" }
    });
    let resp = t
        .json_req(Method::POST, "/api/v1/interfaces", Some(bad), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    let j = resp.json();
    assert_eq!(j["error"]["code"], "validation_failed");
    let issues = j["error"]["details"]["issues"].as_array().unwrap();
    assert!(!issues.is_empty());
    assert!(issues.iter().any(|i| i["path"]
        .as_str()
        .unwrap()
        .starts_with("network.interfaces[0]")));
    // Nothing was persisted.
    assert!(
        t.get("/api/v1/interfaces", &[("cookie", &cookie)])
            .await
            .json()["meta"]["count"]
            == 0
    );
    let stored = t.state.config();
    assert!(stored.network.interfaces.is_empty());
}

#[tokio::test]
async fn viewer_token_cannot_write_but_can_read_interfaces() {
    let t = TestClient::new();
    let token = t.create_token("viewer").await;
    let auth = format!("Bearer {token}");
    assert_eq!(
        t.get("/api/v1/interfaces", &[("authorization", &auth)])
            .await
            .status,
        StatusCode::OK
    );
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/interfaces",
            Some(iface_json("em0", "x", "none", None, None)),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn vlan_trunk_gateway_and_static_route_crud() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    create_iface(&t, &hdr, "em0", "192.168.1.1").await;
    create_iface(&t, &hdr, "em1", "192.0.2.2").await;
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/interfaces",
            Some(iface_json("em2", "trunk1", "none", None, None)),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::CREATED);
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/interfaces",
            Some(iface_json("em3", "trunk2", "none", None, None)),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::CREATED);

    // VLAN
    let vlan = json!({ "id": "vlan10", "device": "vlan10", "parent": "em0", "tag": 10, "description": "Guest",
        "ipv4": { "mode": "static", "address": "10.10.0.1", "subnet_bits": 24 } });
    let resp = t
        .json_req(Method::POST, "/api/v1/vlans", Some(vlan), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    assert_eq!(
        t.get("/api/v1/vlans/vlan10", &[("cookie", &cookie)])
            .await
            .json()["data"]["tag"],
        10
    );

    // Deleting the VLAN parent must fail validation.
    let resp = t
        .json_req(Method::DELETE, "/api/v1/interfaces/em0", None, &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );

    // Trunk
    let trunk = json!({ "id": "trunk0", "device": "trunk0", "members": ["em2", "em3"], "protocol": "loadbalance" });
    let resp = t
        .json_req(Method::POST, "/api/v1/trunks", Some(trunk), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);

    // Gateway
    let gw = json!({ "id": "gw1", "name": "WAN_GW", "interface": "em1", "family": "inet",
        "address": "192.0.2.1", "default_gateway": true, "description": "WAN upstream" });
    let resp = t
        .json_req(Method::POST, "/api/v1/gateways", Some(gw), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);

    // Static route
    let route = json!({ "id": "rt1", "network": "10.99.0.0/24", "gateway": "WAN_GW", "description": "lab" });
    let resp = t
        .json_req(Method::POST, "/api/v1/static_routes", Some(route), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    assert_eq!(
        t.get("/api/v1/static_routes/rt1", &[("cookie", &cookie)])
            .await
            .json()["data"]["gateway"],
        "WAN_GW"
    );

    // Route with unknown gateway fails validation.
    let bad_route = json!({ "id": "rt2", "network": "10.98.0.0/24", "gateway": "NOPE" });
    let resp = t
        .json_req(Method::POST, "/api/v1/static_routes", Some(bad_route), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Delete route + gateway + trunk + vlan works in dependency order.
    assert_eq!(
        t.json_req(Method::DELETE, "/api/v1/static_routes/rt1", None, &hdr)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        t.json_req(Method::DELETE, "/api/v1/gateways/gw1", None, &hdr)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        t.json_req(Method::DELETE, "/api/v1/trunks/trunk0", None, &hdr)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        t.json_req(Method::DELETE, "/api/v1/vlans/vlan10", None, &hdr)
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn bridge_crud_and_validation() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    create_iface(&t, &hdr, "em0", "192.168.1.1").await;
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/interfaces",
            Some(iface_json("em1", "port1", "none", None, None)),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::CREATED);
    let bridge = json!({ "id": "br0", "device": "bridge0", "members": ["em1"], "description": "LAN bridge" });
    let resp = t
        .json_req(Method::POST, "/api/v1/bridges", Some(bridge), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    let bad = json!({ "id": "br1", "device": "bridge1", "members": ["missing0"] });
    let resp = t
        .json_req(Method::POST, "/api/v1/bridges", Some(bad), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        t.json_req(Method::DELETE, "/api/v1/bridges/br0", None, &hdr)
            .await
            .status,
        StatusCode::OK
    );
    let _ = cookie;
}

fn alias_json(id: &str, name: &str, kind: &str, content: &[&str]) -> Value {
    json!({ "id": id, "name": name, "kind": kind, "content": content, "description": "", "enabled": true })
}

fn rule_json(id: &str, src_alias: &str) -> Value {
    json!({
        "id": id, "enabled": true, "action": "pass", "direction": "in", "interface": "em0",
        "family": "inet", "protocol": "tcp",
        "source": { "negate": false, "address": { "type": "alias", "value": src_alias }, "port": { "type": "any" } },
        "destination": { "negate": false, "address": { "type": "any" }, "port": { "type": "port", "value": 443 } },
        "state": "keep", "log": true, "quick": true, "label": "web", "description": "https"
    })
}

#[tokio::test]
async fn alias_and_rule_crud_with_cross_validation() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    create_iface(&t, &hdr, "em0", "192.168.1.1").await;

    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/rules",
            Some(rule_json("r-missing", "NO_SUCH")),
            &hdr,
        )
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );

    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/aliases",
            Some(alias_json(
                "a-lan",
                "LAN_NET",
                "network",
                &["192.168.1.0/24"],
            )),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/rules",
            Some(rule_json("r1", "LAN_NET")),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    assert_eq!(resp.json()["data"]["action"], "pass");

    let list = t
        .get("/api/v1/firewall/rules", &[("cookie", &cookie)])
        .await;
    assert_eq!(list.json()["meta"]["count"], 1);

    // Toggle
    let resp = t
        .json_req(Method::POST, "/api/v1/firewall/rules/r1/toggle", None, &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.json()["data"]["enabled"], false);
    assert_eq!(
        t.json_req(
            Method::POST,
            "/api/v1/firewall/rules/nope/toggle",
            None,
            &hdr
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );

    // Reorder
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/rules",
            Some(rule_json("r2", "LAN_NET")),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::CREATED);
    let moved = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/rules/r2/move",
            Some(json!({ "direction": "up" })),
            &hdr,
        )
        .await;
    assert_eq!(moved.status, StatusCode::OK);
    let moved_json = moved.json();
    let ids: Vec<&str> = moved_json["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["r2", "r1"]);
    let bad = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/rules/r1/move",
            Some(json!({ "direction": "sideways" })),
            &hdr,
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);

    // Deleting a referenced alias is rejected by validation.
    let resp = t
        .json_req(Method::DELETE, "/api/v1/firewall/aliases/a-lan", None, &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    // Remove rules, then alias deletion succeeds.
    assert_eq!(
        t.json_req(Method::DELETE, "/api/v1/firewall/rules/r1", None, &hdr)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        t.json_req(Method::DELETE, "/api/v1/firewall/rules/r2", None, &hdr)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        t.json_req(Method::DELETE, "/api/v1/firewall/aliases/a-lan", None, &hdr)
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn schedule_crud_and_validation() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let bad = json!({ "id": "s0", "name": "BAD", "days": [], "start_time": "18:00", "end_time": "08:00" });
    let resp = t
        .json_req(Method::POST, "/api/v1/firewall/schedules", Some(bad), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    let ok = json!({ "id": "s1", "name": "WORK", "days": ["mon", "tue", "wed", "thu", "fri"], "start_time": "08:00", "end_time": "18:00", "description": "office hours" });
    let resp = t
        .json_req(Method::POST, "/api/v1/firewall/schedules", Some(ok), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    let list = t
        .get("/api/v1/firewall/schedules", &[("cookie", &cookie)])
        .await;
    assert_eq!(list.json()["meta"]["count"], 1);
    assert_eq!(
        t.json_req(Method::DELETE, "/api/v1/firewall/schedules/s1", None, &hdr)
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn nat_port_forward_and_outbound_crud() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    create_iface(&t, &hdr, "em0", "192.168.1.1").await;
    create_iface(&t, &hdr, "em1", "192.0.2.2").await;

    let pf = json!({ "id": "pf1", "enabled": true, "interface": "em1", "family": "inet", "protocol": "tcp",
        "source": { "type": "any" }, "destination": { "type": "interface", "value": "em1" },
        "destination_port": 443, "redirect_target": "192.168.1.10", "redirect_port": 8443, "description": "web" });
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/nat/port_forwards",
            Some(pf),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    let dup = json!({ "id": "pf2", "enabled": true, "interface": "em1", "family": "inet", "protocol": "tcp",
        "source": { "type": "any" }, "destination": { "type": "interface", "value": "em1" },
        "destination_port": 443, "redirect_target": "192.168.1.11", "redirect_port": 443, "description": "" });
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/nat/port_forwards",
            Some(dup),
            &hdr,
        )
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    let bad = json!({ "id": "pf3", "enabled": true, "interface": "em1", "family": "inet", "protocol": "tcp",
        "source": { "type": "any" }, "destination": { "type": "any" },
        "destination_port": 0, "redirect_target": "192.168.1.12", "redirect_port": 80, "description": "" });
    assert_eq!(
        t.json_req(
            Method::POST,
            "/api/v1/firewall/nat/port_forwards",
            Some(bad),
            &hdr
        )
        .await
        .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    let list = t
        .get("/api/v1/firewall/nat/port_forwards", &[("cookie", &cookie)])
        .await;
    assert_eq!(list.json()["meta"]["count"], 1);
    assert_eq!(
        t.get(
            "/api/v1/firewall/nat/port_forwards/pf1",
            &[("cookie", &cookie)]
        )
        .await
        .json()["data"]["redirect_port"],
        8443
    );

    let outbound = json!({ "id": "o1", "enabled": true, "interface": "em1", "family": "inet", "protocol": "any",
        "source": { "negate": false, "address": { "type": "network", "value": "192.168.1.0/24" }, "port": { "type": "any" } },
        "destination": { "negate": false, "address": { "type": "any" }, "port": { "type": "any" } },
        "target": { "interface_address": "em1" }, "static_port": false, "description": "LAN out" });
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/nat/outbound",
            Some(outbound),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    let list = t
        .get("/api/v1/firewall/nat/outbound", &[("cookie", &cookie)])
        .await;
    assert_eq!(list.json()["meta"]["count"], 1);
    assert_eq!(
        t.json_req(
            Method::DELETE,
            "/api/v1/firewall/nat/outbound/o1",
            None,
            &hdr
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        t.json_req(
            Method::DELETE,
            "/api/v1/firewall/nat/port_forwards/pf1",
            None,
            &hdr
        )
        .await
        .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn singleton_sections_get_and_put() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    let d = t.get("/api/v1/dhcp", &[("cookie", &cookie)]).await;
    assert_eq!(d.status, StatusCode::OK);
    assert_eq!(d.json()["data"]["default_lease_time"], 43200);

    let ntp = json!({ "enabled": true, "servers": ["0.pool.ntp.org", "1.pool.ntp.org"], "listen": ["*"], "constraints": ["https://www.google.com/"] });
    let resp = t
        .json_req(Method::PUT, "/api/v1/ntp", Some(ntp), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let dns = json!({ "enabled": true, "port": 53, "interfaces": ["127.0.0.1"], "access_control": ["192.168.1.0/24"] });
    let resp = t
        .json_req(Method::PUT, "/api/v1/dns", Some(dns), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let resp = t
        .json_req(
            Method::PUT,
            "/api/v1/firewall/settings",
            Some(json!({ "limit_states": 5000, "block_policy": "return" })),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["data"]["limit_states"], 5000);
    assert_eq!(resp.json()["data"]["skip_interfaces"][0], "lo0");

    let resp = t
        .json_req(
            Method::PUT,
            "/api/v1/rad",
            Some(json!({ "enabled": true, "interfaces": [] })),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);

    // DHCP on an unknown interface is rejected until the interface exists.
    let dhcp = json!({ "enabled": true, "interfaces": [{ "interface": "em0", "subnet": "192.168.1.0", "subnet_bits": 24,
        "range_start": "192.168.1.100", "range_end": "192.168.1.200", "routers": ["192.168.1.1"] }] });
    let resp = t
        .json_req(Method::PUT, "/api/v1/dhcp", Some(dhcp.clone()), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    create_iface(&t, &hdr, "em0", "192.168.1.1").await;
    let resp = t
        .json_req(Method::PUT, "/api/v1/dhcp", Some(dhcp), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["data"]["enabled"], true);

    // web section is admin-only.
    let operator_token = t.create_token("operator").await;
    let auth = format!("Bearer {operator_token}");
    let resp = t
        .json_req(
            Method::PUT,
            "/api/v1/web",
            Some(json!({ "listen": "127.0.0.1:8080" })),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn firewall_settings_and_rule_ddos_fields_roundtrip_via_api() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    let resp = t
        .json_req(
            Method::PUT,
            "/api/v1/firewall/settings",
            Some(json!({
                "syncookies": "always",
                "state_defaults": { "pflow": true, "no_sync": true },
                "reassemble": { "enabled": true, "no_df": true },
                "limit_tables": 200,
                "limit_table_entries": 2000,
                "limit_anchors": 50,
                "limit_pktdelay_pkts": 128
            })),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let data = resp.json()["data"].clone();
    assert_eq!(data["syncookies"], "always");
    assert_eq!(data["state_defaults"]["pflow"], true);
    assert_eq!(data["state_defaults"]["no_sync"], true);
    assert_eq!(data["reassemble"]["enabled"], true);
    assert_eq!(data["reassemble"]["no_df"], true);
    assert_eq!(data["limit_tables"], 200);
    assert_eq!(data["limit_table_entries"], 2000);
    assert_eq!(data["limit_anchors"], 50);
    assert_eq!(data["limit_pktdelay_pkts"], 128);
    assert!(data.get("limit_src_states").is_none());
    let fetched = t
        .get("/api/v1/firewall/settings", &[("cookie", &cookie)])
        .await;
    assert_eq!(fetched.status, StatusCode::OK);
    let fetched_data = &fetched.json()["data"];
    assert_eq!(fetched_data["syncookies"], "always");
    assert_eq!(fetched_data["state_defaults"]["no_sync"], true);
    assert_eq!(fetched_data["reassemble"]["no_df"], true);
    assert_eq!(fetched_data["limit_table_entries"], 2000);

    create_iface(&t, &hdr, "em0", "192.168.1.1").await;
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/aliases",
            Some(alias_json(
                "a-lan",
                "LAN_NET",
                "network",
                &["192.168.1.0/24"],
            )),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);

    let mut rule = rule_json("r-ddos", "LAN_NET");
    rule["max_src_states"] = json!(100);
    rule["max_src_nodes"] = json!(50);
    rule["max_src_conn"] = json!(10);
    rule["max_src_conn_rate"] = json!({ "count": 5, "seconds": 30 });
    rule["source_track"] = json!("rule");
    rule["overload_table"] = json!("ddos_overloaded");
    rule["overload_flush"] = json!("global");
    rule["no_sync"] = json!(true);
    let resp = t
        .json_req(Method::POST, "/api/v1/firewall/rules", Some(rule), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    let data = resp.json()["data"].clone();
    assert_eq!(data["max_src_states"], 100);
    assert_eq!(data["max_src_nodes"], 50);
    assert_eq!(data["max_src_conn"], 10);
    assert_eq!(
        data["max_src_conn_rate"],
        json!({ "count": 5, "seconds": 30 })
    );
    assert_eq!(data["source_track"], "rule");
    assert_eq!(data["overload_table"], "ddos_overloaded");
    assert_eq!(data["overload_flush"], "global");
    assert_eq!(data["no_sync"], true);

    let list = t
        .get("/api/v1/firewall/rules", &[("cookie", &cookie)])
        .await;
    let listed = &list.json()["data"][0];
    assert_eq!(listed["max_src_conn"], 10);
    assert_eq!(listed["overload_table"], "ddos_overloaded");
    assert_eq!(listed["no_sync"], true);

    // API validation rejects overload tables without a connection limit.
    let mut bad = rule_json("r-bad", "LAN_NET");
    bad["max_src_states"] = json!(50);
    bad["overload_table"] = json!("ddos_overloaded");
    let resp = t
        .json_req(Method::POST, "/api/v1/firewall/rules", Some(bad), &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
}

#[tokio::test]
async fn wireguard_secrets_are_redacted_and_preserved_on_update() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let wg = json!({
        "enabled": true,
        "interfaces": [{
            "id": "wg1", "name": "wg0", "description": "road warrior", "private_key": KEY1,
            "listen_port": 51820, "addresses": ["10.200.0.1/24"], "enabled": true,
            "peers": [{ "id": "p1", "description": "laptop", "public_key": KEY2, "preshared_key": KEY3,
                "endpoint": "vpn.example.com:51820", "allowed_ips": ["10.200.0.2/32"],
                "persistent_keepalive": 25, "enabled": true }]
        }]
    });
    let resp = t
        .json_req(Method::PUT, "/api/v1/wireguard", Some(wg), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let j = resp.json();
    assert_eq!(j["data"]["interfaces"][0]["private_key"], "[redacted]");
    assert_eq!(
        j["data"]["interfaces"][0]["peers"][0]["preshared_key"],
        "[redacted]"
    );
    assert!(!resp.body.contains(KEY1));
    assert!(!resp.body.contains(KEY3));
    // Stored configuration still has the original secrets.
    assert_eq!(t.state.config().wireguard.interfaces[0].private_key, KEY1);
    assert_eq!(
        t.state.config().wireguard.interfaces[0].peers[0]
            .preshared_key
            .as_deref(),
        Some(KEY3)
    );

    let get = t.get("/api/v1/wireguard", &[("cookie", &cookie)]).await;
    assert_eq!(get.status, StatusCode::OK);
    assert!(!get.body.contains(KEY1));
    assert!(!get.body.contains(KEY3));
    assert!(get.body.contains("[redacted]"));

    // Sending the placeholder back must preserve existing secrets.
    let mut updated = get.json()["data"].clone();
    updated["enabled"] = json!(false);
    updated["interfaces"][0]["description"] = json!("changed");
    updated["interfaces"][0]["private_key"] = json!("[redacted]");
    updated["interfaces"][0]["peers"][0]["preshared_key"] = json!("[redacted]");
    let resp = t
        .json_req(Method::PUT, "/api/v1/wireguard", Some(updated), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let stored = t.state.config().wireguard;
    assert_eq!(stored.interfaces[0].private_key, KEY1);
    assert_eq!(
        stored.interfaces[0].peers[0].preshared_key.as_deref(),
        Some(KEY3)
    );
    assert_eq!(stored.interfaces[0].description, "changed");
    assert!(!stored.enabled);
}

#[tokio::test]
async fn bgp_password_is_redacted_and_preserved_on_update() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let bgp = json!({
        "enabled": true, "asn": 65001, "router_id": "192.0.2.1",
        "neighbors": [{ "address": "192.0.2.2", "remote_as": 65002, "description": "upstream",
            "enabled": true, "passive": false, "password": "bgp-md5-secret" }],
        "networks": ["203.0.113.0/24"], "log_updates": false
    });
    let resp = t
        .json_req(Method::PUT, "/api/v1/bgp", Some(bgp), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert!(!resp.body.contains("bgp-md5-secret"));
    assert_eq!(
        resp.json()["data"]["neighbors"][0]["password"],
        "[redacted]"
    );
    assert_eq!(
        t.state.config().bgp.neighbors[0].password.as_deref(),
        Some("bgp-md5-secret")
    );

    let mut updated = resp.json()["data"].clone();
    updated["neighbors"][0]["description"] = json!("updated");
    let resp = t
        .json_req(Method::PUT, "/api/v1/bgp", Some(updated), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(
        t.state.config().bgp.neighbors[0].password.as_deref(),
        Some("bgp-md5-secret")
    );
    assert_eq!(t.state.config().bgp.neighbors[0].description, "updated");
    let get = t.get("/api/v1/bgp", &[("cookie", &cookie)]).await;
    assert!(!get.body.contains("bgp-md5-secret"));

    // A literal redaction placeholder cannot become a new neighbor password.
    let mut new_neighbor = get.json()["data"].clone();
    new_neighbor["neighbors"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "address": "192.0.2.99",
            "remote_as": 65001,
            "enabled": true,
            "passive": false,
            "password": "[redacted]"
        }));
    let rejected = t
        .json_req(Method::PUT, "/api/v1/bgp", Some(new_neighbor), &hdr)
        .await;
    assert_eq!(
        rejected.status,
        StatusCode::BAD_REQUEST,
        "{}",
        rejected.body
    );
}

#[tokio::test]
async fn full_config_response_is_redacted() {
    let t = TestClient::new();
    let (cookie, _csrf) = t.admin_session().await;
    let token = t.create_token("viewer").await;
    let resp = t.get("/api/v1/config", &[("cookie", &cookie)]).await;
    assert_eq!(resp.status, StatusCode::OK);
    assert!(!resp.body.contains("$argon2id$"));
    assert!(!resp.body.contains(&token));
    let data = &resp.json()["data"];
    assert_eq!(data["users"][0]["password_hash"], "[redacted]");
    assert_eq!(data["api_tokens"][0]["token_hash"], "[redacted]");
    assert!(data["system"]["hostname"].is_string());
}

#[tokio::test]
async fn config_validate_endpoint_reports_issues_without_saving() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let valid_cfg = t.state.config();
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/config/validate",
            Some(serde_json::to_value(&valid_cfg).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.json()["data"]["valid"], true);
    assert_eq!(resp.json()["data"]["error_count"], 0);

    let mut bad = valid_cfg.clone();
    bad.system.hostname = "Not Valid".into();
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/config/validate",
            Some(serde_json::to_value(&bad).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK);
    let j = resp.json();
    assert_eq!(j["data"]["valid"], false);
    assert!(j["data"]["error_count"].as_u64().unwrap() >= 1);
    assert!(j["data"]["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["path"] == "system.hostname"));
    // Candidate was not saved.
    assert_eq!(t.state.config().system.hostname, "opnrs");
}

#[tokio::test]
async fn config_plan_endpoint_lists_artifacts_without_contents() {
    let t = TestClient::new();
    let (cookie, _csrf) = t.admin_session().await;
    let resp = t.get("/api/v1/config/plan", &[("cookie", &cookie)]).await;
    assert_eq!(resp.status, StatusCode::OK);
    let j = resp.json();
    let artifacts = j["data"]["artifacts"].as_array().unwrap();
    let paths: Vec<&str> = artifacts
        .iter()
        .map(|a| a["path"].as_str().unwrap())
        .collect();
    assert!(paths.contains(&"etc/pf.conf"));
    assert!(paths.contains(&"etc/rc.conf.local"));
    assert!(paths.contains(&"etc/opnrs/pf/opnrs-filter.anchor"));
    assert!(artifacts.iter().all(|a| a.get("content").is_none()));
    assert!(j["data"]["validators"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str().unwrap().contains("pfctl -nf")));
    assert_eq!(j["data"]["artifacts"][0]["mode"], "644");
    // Plan does not run any commands or write files.
    assert_eq!(t.mock.call_count(), 0);
    assert!(!t.deploy_root().join("etc/pf.conf").exists());
}

#[tokio::test]
async fn config_apply_dry_run_and_real_apply_with_mock_executor() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    // A mutation marks the configuration dirty.
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/aliases",
            Some(alias_json("a1", "LAN_NET", "network", &["192.168.1.0/24"])),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::CREATED);
    assert!(t.state.is_dirty());
    assert_eq!(
        t.get("/api/v1/health", &[]).await.json()["data"]["dirty"],
        true
    );

    // dry run
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/config/apply",
            Some(json!({ "dry_run": true })),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["data"]["dry_run"], true);
    assert_eq!(resp.json()["data"]["applied"], false);
    assert_eq!(resp.json()["data"]["artifacts_written"], 0);
    assert_eq!(t.mock.call_count(), 0);
    assert!(t.state.is_dirty());
    assert!(!t.deploy_root().join("etc/pf.conf").exists());
    assert!(!t.deploy_root().join("etc/rc.conf.local").exists());
    assert!(!t.deploy_root().join("var/db/opnrs/backups").exists());

    // real apply with mock executor (empty queue → every command succeeds)
    let resp = t
        .json_req(Method::POST, "/api/v1/config/apply", Some(json!({})), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let j = resp.json();
    assert_eq!(j["data"]["applied"], true);
    assert!(j["data"]["artifacts_written"].as_u64().unwrap() >= 5);
    assert!(j["data"]["validators_run"].as_u64().unwrap() >= 1);
    assert!(!t.state.is_dirty());
    assert!(t.deploy_root().join("etc/pf.conf").exists());
    assert!(t.deploy_root().join("etc/rc.conf.local").exists());
    assert!(t.deploy_root().join("etc/sysctl.conf").exists());
    assert!(t
        .deploy_root()
        .join("etc/opnrs/pf/opnrs-filter.anchor")
        .exists());
    let events = t.state.audit.read_events().unwrap();
    assert!(events
        .iter()
        .any(|e| e.action == "apply" && e.outcome == opnrs_core::AuditOutcome::Success));
    // mock saw pfctl -nf with the deployment root path
    let expected_pf = t
        .deploy_root()
        .join("etc/pf.conf")
        .to_string_lossy()
        .into_owned();
    assert!(t
        .mock
        .calls()
        .iter()
        .any(|c| c.program == "pfctl" && c.args == ["-nf", &expected_pf]));
}

#[tokio::test]
async fn apply_failure_returns_502_and_keeps_dirty_flag() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    // Validator pfctl -nf is the only validator for default config → make it fail.
    t.mock.push_output(1, "", "pfctl: syntax error");
    let resp = t
        .json_req(Method::POST, "/api/v1/config/apply", Some(json!({})), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::BAD_GATEWAY, "{}", resp.body);
    let j = resp.json();
    assert_eq!(j["error"]["code"], "apply_failed");
    assert!(j["error"]["message"]
        .as_str()
        .unwrap()
        .contains("rolled back"));
    assert!(!t.deploy_root().join("etc/pf.conf").exists());
    let events = t.state.audit.read_events().unwrap();
    assert!(events
        .iter()
        .any(|e| e.action == "apply" && e.outcome == opnrs_core::AuditOutcome::Failure));
}

#[tokio::test]
async fn apply_permissions_viewer_forbidden_operator_allowed() {
    let t = TestClient::new();
    let viewer = t.create_token("viewer").await;
    let operator = t.create_token("operator").await;
    let vb = format!("Bearer {viewer}");
    let ob = format!("Bearer {operator}");
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/config/apply",
            Some(json!({})),
            &[("authorization", &vb)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/config/apply",
            Some(json!({ "dry_run": true })),
            &[("authorization", &ob)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
}

#[tokio::test]
async fn revisions_export_import_and_rollback() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    // Two mutations → revisions with distinct hostnames.
    for host in ["edge1", "edge2"] {
        let system =
            json!({ "hostname": host, "domain": "lan", "timezone": "UTC", "dns_servers": [] });
        let resp = t
            .json_req(Method::PUT, "/api/v1/system", Some(system), &hdr)
            .await;
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    }
    let revs = t.get("/api/v1/revisions", &[("cookie", &cookie)]).await;
    assert_eq!(revs.status, StatusCode::OK);
    let revisions = revs.json()["data"].as_array().unwrap().clone();
    assert!(revisions.len() >= 3, "initial + 2 mutations");
    let newest = revisions[0]["id"].as_str().unwrap().to_string();
    let older = revisions
        .iter()
        .find(|r| r["id"].as_str().unwrap() != newest)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Operator cannot read revisions or export/import.
    let op = t.create_token("operator").await;
    let op_auth = format!("Bearer {op}");
    assert_eq!(
        t.get(
            &format!("/api/v1/revisions/{older}"),
            &[("authorization", &op_auth)]
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        t.get("/api/v1/config/export", &[("authorization", &op_auth)])
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    // Admin can inspect a revision (redacted).
    let rev = t
        .get(
            &format!("/api/v1/revisions/{older}"),
            &[("cookie", &cookie)],
        )
        .await;
    assert_eq!(rev.status, StatusCode::OK);
    assert!(!rev.body.contains("$argon2id$"));
    assert_eq!(
        rev.json()["data"]["config"]["users"][0]["password_hash"],
        "[redacted]"
    );
    assert_eq!(
        t.get("/api/v1/revisions/doesnotexist", &[("cookie", &cookie)])
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // Export returns the full unredacted configuration for backup.
    let export = t.get("/api/v1/config/export", &[("cookie", &cookie)]).await;
    assert_eq!(export.status, StatusCode::OK);
    assert!(export
        .header("content-disposition")
        .unwrap()
        .contains("attachment"));
    assert!(export.body.contains("$argon2id$"));
    let exported: Value = serde_json::from_str(&export.body).unwrap();
    assert_eq!(exported["system"]["hostname"], "edge2");

    // Import a modified configuration.
    let mut imported = exported.clone();
    imported["system"]["hostname"] = json!("imported");
    let resp = t
        .json_req(Method::POST, "/api/v1/config/import", Some(imported), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["data"]["system"]["hostname"], "imported");
    assert_eq!(t.state.config().system.hostname, "imported");

    // Rollback to the first revision restores the original hostname "opnrs".
    let first = revisions.last().unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let resp = t
        .json_req(
            Method::POST,
            &format!("/api/v1/revisions/{first}/rollback"),
            None,
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["data"]["system"]["hostname"], "opnrs");
    assert_eq!(t.state.config().system.hostname, "opnrs");
}

#[tokio::test]
async fn config_import_rejects_invalid_configuration() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let mut bad = t.state.config();
    bad.system.hostname = "BAD HOST".into();
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/config/import",
            Some(serde_json::to_value(&bad).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(t.state.config().system.hostname, "opnrs");
}

#[tokio::test]
async fn config_file_is_private_and_matches_memory() {
    use std::os::unix::fs::PermissionsExt;
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let resp = t
        .json_req(Method::PUT, "/api/v1/system", Some(json!({ "hostname": "edge", "domain": "lan", "timezone": "UTC", "dns_servers": [] })), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::OK);
    let cfg_path = t.state.paths.config_path.clone();
    let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let loaded = t.state.store.load().unwrap();
    assert_eq!(loaded.system.hostname, "edge");
    assert_eq!(loaded, t.state.config());
}

#[tokio::test]
async fn admin_login_remains_usable_after_repeated_resource_errors() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    for _ in 0..3 {
        assert_eq!(
            t.json_req(Method::GET, "/api/v1/interfaces/nope", None, &hdr)
                .await
                .status,
            StatusCode::NOT_FOUND
        );
    }
    let resp = t.api_login("admin", ADMIN_PASSWORD).await;
    assert_eq!(resp.status, StatusCode::OK);
}
