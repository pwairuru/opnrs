mod common;

use axum::http::{Method, StatusCode};
use common::{extract_meta_csrf, TestClient, ADMIN_PASSWORD};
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

fn first_id(html: &str, prefix: &str, suffix: &str) -> String {
    for part in html.split(prefix).skip(1) {
        if let Some(end) = part.find(suffix) {
            let id = &part[..end];
            if !id.is_empty() && !id.contains('"') && !id.contains('<') && !id.contains(' ') {
                return id.to_string();
            }
        }
    }
    panic!("no id found for prefix {prefix}");
}

fn iface_json(name: &str, rdomain: Option<u8>, mpls: bool) -> Value {
    json!({
        "name": name,
        "description": format!("iface {name}"),
        "enabled": true,
        "ipv4": { "mode": "none" },
        "ipv6": { "mode": "none" },
        "mtu": null,
        "rdomain": rdomain,
        "mpls": mpls
    })
}

fn rdomain_json(id: u8, name: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "description": format!("{name} domain"),
        "enabled": true
    })
}

fn aggr_json(id: &str, device: &str, members: &[&str]) -> Value {
    json!({
        "id": id,
        "device": device,
        "members": members,
        "lacpmode": "active",
        "lacptimeout": "fast",
        "description": "bundle",
        "enabled": true,
        "rdomain": 1,
        "mtu": null,
        "ipv4": { "mode": "none" },
        "ipv6": { "mode": "none" }
    })
}

fn mpls_json(id: &str, device: &str, kind: &str) -> Value {
    json!({
        "id": id,
        "device": device,
        "kind": kind,
        "description": "pseudowire",
        "enabled": true,
        "rdomain": 1,
        "tunneldomain": null,
        "mplslabel": 100,
        "pwecw": true,
        "pwefat": false,
        "pweneighbor": { "label": 200, "neighbor": "192.0.2.2" },
        "mtu": null,
        "ipv4": { "mode": "none" },
        "ipv6": { "mode": "none" }
    })
}

fn iface_form<'a>(name: &'a str, rdomain: &'a str, mpls: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("name", name),
        ("description", "test"),
        ("enabled", "1"),
        ("ipv4_mode", "none"),
        ("ipv4_address", ""),
        ("ipv4_subnet_bits", "24"),
        ("ipv6_mode", "none"),
        ("ipv6_address", ""),
        ("ipv6_prefix_len", "64"),
        ("mtu", ""),
        ("rdomain", rdomain),
        ("mpls", mpls),
    ]
}

#[tokio::test]
async fn api_aggr_rdomains_mpls_crud_and_validation() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    // Invalid routing domain id 0 is rejected by validation.
    let bad_domain = t
        .json_req(
            Method::POST,
            "/api/v1/rdomains",
            Some(rdomain_json(0, "invalid")),
            &hdr,
        )
        .await;
    assert_eq!(
        bad_domain.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        bad_domain.body
    );
    assert_eq!(bad_domain.json()["error"]["code"], "validation_failed");

    for name in ["em0", "em1", "em2", "em3"] {
        let resp = t
            .json_req(
                Method::POST,
                "/api/v1/interfaces",
                Some(iface_json(name, None, false)),
                &hdr,
            )
            .await;
        assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    }

    // Routing domain CRUD.
    let created = t
        .json_req(
            Method::POST,
            "/api/v1/rdomains",
            Some(rdomain_json(1, "guest")),
            &hdr,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.json()["data"]["id"], 1);
    assert_eq!(created.json()["data"]["name"], "guest");
    let get = t.get("/api/v1/rdomains/1", &[("cookie", &cookie)]).await;
    assert_eq!(get.status, StatusCode::OK);
    assert_eq!(get.json()["data"]["name"], "guest");
    let duplicate = t
        .json_req(
            Method::POST,
            "/api/v1/rdomains",
            Some(rdomain_json(1, "other")),
            &hdr,
        )
        .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);
    let mut updated = rdomain_json(1, "guest");
    updated["description"] = json!("updated guest domain");
    let resp = t
        .json_req(Method::PUT, "/api/v1/rdomains/1", Some(updated), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["data"]["description"], "updated guest domain");
    let list = t.get("/api/v1/rdomains", &[("cookie", &cookie)]).await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.json()["meta"]["count"], 1);

    // Aggr CRUD and validation.
    let created = t
        .json_req(
            Method::POST,
            "/api/v1/aggr",
            Some(aggr_json("aggr0", "aggr0", &["em2", "em3"])),
            &hdr,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let get = t.get("/api/v1/aggr/aggr0", &[("cookie", &cookie)]).await;
    assert_eq!(get.status, StatusCode::OK);
    assert_eq!(get.json()["data"]["lacpmode"], "active");
    assert_eq!(get.json()["data"]["lacptimeout"], "fast");
    assert_eq!(get.json()["data"]["rdomain"], 1);
    assert_eq!(get.json()["data"]["members"], json!(["em2", "em3"]));
    let bad_device = t
        .json_req(
            Method::POST,
            "/api/v1/aggr",
            Some(aggr_json("aggr1", "bond0", &["em2"])),
            &hdr,
        )
        .await;
    assert_eq!(
        bad_device.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        bad_device.body
    );
    let empty_members = t
        .json_req(
            Method::POST,
            "/api/v1/aggr",
            Some(aggr_json("aggr1", "aggr1", &[])),
            &hdr,
        )
        .await;
    assert_eq!(empty_members.status, StatusCode::UNPROCESSABLE_ENTITY);
    let list = t.get("/api/v1/aggr", &[("cookie", &cookie)]).await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.json()["meta"]["count"], 1);

    // MPLS CRUD and validation.
    let created = t
        .json_req(
            Method::POST,
            "/api/v1/mpls",
            Some(mpls_json("mpw0", "mpw0", "mpw")),
            &hdr,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let get = t.get("/api/v1/mpls/mpw0", &[("cookie", &cookie)]).await;
    assert_eq!(get.status, StatusCode::OK);
    assert_eq!(get.json()["data"]["device"], "mpw0");
    assert_eq!(get.json()["data"]["kind"], "mpw");
    assert_eq!(get.json()["data"]["mplslabel"], 100);
    assert_eq!(get.json()["data"]["pwecw"], true);
    assert_eq!(get.json()["data"]["pweneighbor"]["label"], 200);
    assert_eq!(get.json()["data"]["pweneighbor"]["neighbor"], "192.0.2.2");
    let mut bad_kind = mpls_json("mpe1", "mpe1", "mpe");
    bad_kind["pwecw"] = json!(true);
    let resp = t
        .json_req(Method::POST, "/api/v1/mpls", Some(bad_kind), &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    let mut bad_label = mpls_json("mpw1", "mpw1", "mpw");
    bad_label["mplslabel"] = json!(5);
    let resp = t
        .json_req(Method::POST, "/api/v1/mpls", Some(bad_label), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    let mut bad_device = mpls_json("mpw2", "mpw2", "mpe");
    bad_device["pwecw"] = json!(false);
    bad_device["pweneighbor"] = Value::Null;
    let resp = t
        .json_req(Method::POST, "/api/v1/mpls", Some(bad_device), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    let list = t.get("/api/v1/mpls", &[("cookie", &cookie)]).await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.json()["meta"]["count"], 1);

    // Referenced routing domain cannot be deleted.
    let resp = t
        .json_req(Method::DELETE, "/api/v1/rdomains/1", None, &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert_eq!(t.state.config().network.rdomains.len(), 1);

    // Delete dependants then the routing domain.
    assert_eq!(
        t.json_req(Method::DELETE, "/api/v1/aggr/aggr0", None, &hdr)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        t.json_req(Method::DELETE, "/api/v1/mpls/mpw0", None, &hdr)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        t.json_req(Method::DELETE, "/api/v1/rdomains/1", None, &hdr)
            .await
            .status,
        StatusCode::OK
    );
    assert!(t.state.config().network.rdomains.is_empty());

    let events = t.state.audit.read_events().unwrap();
    for action in [
        "rdomain.create",
        "rdomain.update",
        "rdomain.delete",
        "aggr.create",
        "aggr.delete",
        "mpls_interface.create",
        "mpls_interface.delete",
    ] {
        assert!(
            events.iter().any(|event| event.action == action),
            "missing audit event {action}"
        );
    }
}

#[tokio::test]
async fn api_network_core_fields_and_service_rtable_validation() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/rdomains",
            Some(rdomain_json(1, "guest")),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);

    for (name, rdomain, mpls) in [
        ("em0", Some(1), true),
        ("em1", None, false),
        ("em2", None, false),
        ("em3", None, false),
        ("em4", None, false),
        ("em5", None, false),
    ] {
        let resp = t
            .json_req(
                Method::POST,
                "/api/v1/interfaces",
                Some(iface_json(name, rdomain, mpls)),
                &hdr,
            )
            .await;
        assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    }
    let one = t
        .get("/api/v1/interfaces/em0", &[("cookie", &cookie)])
        .await;
    assert_eq!(one.json()["data"]["rdomain"], 1);
    assert_eq!(one.json()["data"]["mpls"], true);

    // VLAN with svlan driver, rxprio, txprio and rdomain.
    let vlan = json!({
        "id": "svlan100",
        "device": "svlan100",
        "parent": "em0",
        "tag": 100,
        "description": "Q-in-Q",
        "enabled": true,
        "ipv4": { "mode": "none" },
        "ipv6": { "mode": "none" },
        "mtu": null,
        "rxprio": "outer",
        "txprio": 2,
        "rdomain": 1
    });
    let resp = t
        .json_req(Method::POST, "/api/v1/vlans", Some(vlan), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    let vlan_get = t
        .get("/api/v1/vlans/svlan100", &[("cookie", &cookie)])
        .await;
    assert_eq!(vlan_get.json()["data"]["rxprio"], "outer");
    assert_eq!(vlan_get.json()["data"]["txprio"], 2);
    assert_eq!(vlan_get.json()["data"]["rdomain"], 1);

    // Bridge with rdomain.
    let bridge = json!({
        "id": "bridge0",
        "device": "bridge0",
        "members": ["em1"],
        "description": "LAN bridge",
        "enabled": true,
        "ipv4": { "mode": "none" },
        "ipv6": { "mode": "none" },
        "mtu": null,
        "rdomain": 1
    });
    let resp = t
        .json_req(Method::POST, "/api/v1/bridges", Some(bridge), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    let bridge_get = t
        .get("/api/v1/bridges/bridge0", &[("cookie", &cookie)])
        .await;
    assert_eq!(bridge_get.json()["data"]["rdomain"], 1);

    // Trunk protocol none is valid; lacp is rejected with a clear issue.
    let trunk = json!({
        "id": "trunk0",
        "device": "trunk0",
        "members": ["em4", "em5"],
        "protocol": "none",
        "description": "legacy bundle",
        "enabled": true,
        "ipv4": { "mode": "none" },
        "ipv6": { "mode": "none" },
        "mtu": null,
        "rdomain": 1
    });
    let resp = t
        .json_req(Method::POST, "/api/v1/trunks", Some(trunk), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    let trunk_get = t.get("/api/v1/trunks/trunk0", &[("cookie", &cookie)]).await;
    assert_eq!(trunk_get.json()["data"]["protocol"], "none");
    assert_eq!(trunk_get.json()["data"]["rdomain"], 1);

    let lacp_trunk = json!({
        "id": "trunk1",
        "device": "trunk1",
        "members": ["em2", "em3"],
        "protocol": "lacp"
    });
    let resp = t
        .json_req(Method::POST, "/api/v1/trunks", Some(lacp_trunk), &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    let body = resp.json();
    let issues = body["error"]["details"]["issues"].as_array().unwrap();
    assert!(
        issues
            .iter()
            .any(|issue| issue["code"] == "lacp_not_supported"
                && issue["message"].as_str().unwrap_or("").contains("aggr")),
        "{issues:?}"
    );

    // Gateway and static route rtable fields.
    let gw = json!({
        "id": "gw1",
        "name": "WAN_GW",
        "interface": "em1",
        "family": "inet",
        "address": "203.0.113.1",
        "default_gateway": true,
        "far": false,
        "description": "WAN upstream",
        "enabled": true,
        "rtable": 1
    });
    let resp = t
        .json_req(Method::POST, "/api/v1/gateways", Some(gw), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    let gw_get = t.get("/api/v1/gateways/gw1", &[("cookie", &cookie)]).await;
    assert_eq!(gw_get.json()["data"]["rtable"], 1);

    let route = json!({
        "id": "rt1",
        "network": "10.99.0.0/24",
        "gateway": "WAN_GW",
        "description": "lab",
        "enabled": true,
        "rtable": 1
    });
    let resp = t
        .json_req(Method::POST, "/api/v1/static_routes", Some(route), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    let route_get = t
        .get("/api/v1/static_routes/rt1", &[("cookie", &cookie)])
        .await;
    assert_eq!(route_get.json()["data"]["rtable"], 1);

    let bad_gw = json!({
        "id": "gw2",
        "name": "WAN_GW2",
        "interface": "em1",
        "family": "inet",
        "address": "203.0.113.2",
        "enabled": true,
        "rtable": 99
    });
    let resp = t
        .json_req(Method::POST, "/api/v1/gateways", Some(bad_gw), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);

    // service_rtables validation through /api/v1/config/validate.
    let candidate = t.state.config();
    let mut valid = candidate.clone();
    valid.service_rtables.insert("unbound".into(), 1);
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/config/validate",
            Some(serde_json::to_value(&valid).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["data"]["valid"], true, "{}", resp.body);

    let mut bad_name = candidate.clone();
    bad_name.service_rtables.insert("BAD".into(), 1);
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/config/validate",
            Some(serde_json::to_value(&bad_name).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.json()["data"]["valid"], false);
    assert!(resp.json()["data"]["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|issue| issue["code"] == "invalid_service_name"
            && issue["path"]
                .as_str()
                .unwrap()
                .contains("service_rtables.BAD")));

    let mut bad_zero = candidate.clone();
    bad_zero.service_rtables.insert("dhcpd".into(), 0);
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/config/validate",
            Some(serde_json::to_value(&bad_zero).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(resp.json()["data"]["valid"], false);
    assert!(resp.json()["data"]["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|issue| issue["code"] == "invalid_rtable"));

    let mut bad_ref = candidate.clone();
    bad_ref.service_rtables.insert("ntpd".into(), 99);
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/config/validate",
            Some(serde_json::to_value(&bad_ref).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(resp.json()["data"]["valid"], false);
    assert!(resp.json()["data"]["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|issue| issue["code"] == "unknown_rdomain"
            && issue["path"]
                .as_str()
                .unwrap()
                .contains("service_rtables.ntpd")));

    // Viewer token: read allowed, write forbidden on all new resources.
    let viewer = t.create_token("viewer").await;
    let auth = format!("Bearer {viewer}");
    for path in ["/api/v1/aggr", "/api/v1/rdomains", "/api/v1/mpls"] {
        let resp = t.get(path, &[("authorization", &auth)]).await;
        assert_eq!(resp.status, StatusCode::OK, "viewer GET {path}");
    }
    let write_cases = [
        ("/api/v1/aggr", aggr_json("aggr0", "aggr0", &["em2"])),
        ("/api/v1/rdomains", rdomain_json(2, "other")),
        ("/api/v1/mpls", mpls_json("mpw0", "mpw0", "mpw")),
    ];
    for (path, payload) in write_cases {
        let resp = t
            .json_req(
                Method::POST,
                path,
                Some(payload),
                &[("authorization", &auth)],
            )
            .await;
        assert_eq!(resp.status, StatusCode::FORBIDDEN, "viewer POST {path}");
    }
}

#[tokio::test]
async fn ui_new_network_pages_render_chrome_and_forms() {
    let ui = Ui::admin().await;
    for (path, title) in [
        ("/interfaces/rdomains", "Routing Domains"),
        ("/interfaces/aggr", "Link Aggregation (LACP)"),
        ("/interfaces/mpls", "MPLS"),
    ] {
        let page = ui.get(path).await;
        assert_eq!(page.status, StatusCode::OK, "{path}");
        assert!(
            page.body.contains(&format!("<h1>{title}</h1>")),
            "{path} title"
        );
        assert!(
            page.body
                .contains(&format!("class=\"menu-item active\" href=\"{path}\"")),
            "{path} active menu entry"
        );
        assert!(
            page.body.contains(&format!("value=\"{}\"", ui.csrf)),
            "{path} csrf"
        );
    }

    let rdomains = ui.get("/interfaces/rdomains").await;
    assert!(rdomains.body.contains("action=\"/interfaces/rdomains\""));
    assert!(rdomains
        .body
        .contains("action=\"/interfaces/rdomains/services\""));
    assert!(rdomains.body.contains("on rdomain"));
    assert!(rdomains.body.contains("wgrtable"));
    assert!(rdomains.body.contains("route -T"));
    assert!(rdomains.body.contains("_rtable"));
    assert!(rdomains.body.contains("name=\"id\""));
    assert!(rdomains.body.contains("name=\"service\""));
    assert!(rdomains.body.contains("name=\"rtable\""));

    let aggr = ui.get("/interfaces/aggr").await;
    assert!(aggr.body.contains("action=\"/interfaces/aggr\""));
    assert!(aggr.body.contains("name=\"lacpmode\""));
    assert!(aggr.body.contains("value=\"active\""));
    assert!(aggr.body.contains("value=\"passive\""));
    assert!(aggr.body.contains("name=\"lacptimeout\""));
    assert!(aggr.body.contains("value=\"slow\""));
    assert!(aggr.body.contains("value=\"fast\""));
    assert!(aggr.body.contains("name=\"members\""));
    assert!(aggr.body.contains("name=\"rdomain\""));

    let mpls = ui.get("/interfaces/mpls").await;
    assert!(mpls.body.contains("action=\"/interfaces/mpls\""));
    assert!(mpls.body.contains("name=\"kind\""));
    assert!(mpls.body.contains("value=\"mpe\""));
    assert!(mpls.body.contains("value=\"mpw\""));
    assert!(mpls.body.contains("value=\"mpip\""));
    assert!(mpls.body.contains("name=\"mplslabel\""));
    assert!(mpls.body.contains("name=\"pweneighbor_label\""));
    assert!(mpls.body.contains("name=\"pweneighbor_neighbor\""));
    assert!(mpls.body.contains("name=\"pwecw\""));
    assert!(mpls.body.contains("name=\"pwefat\""));
    assert!(mpls.body.contains("name=\"rdomain\""));
    assert!(mpls.body.contains("name=\"tunneldomain\""));
    assert!(mpls.body.contains("LDPD"));

    let interfaces = ui.get("/interfaces/assignments").await;
    assert!(interfaces.body.contains("name=\"rdomain\""));
    assert!(interfaces.body.contains("name=\"mpls\""));
    assert!(interfaces.body.contains("Enable MPLS forwarding"));

    let vlans = ui.get("/interfaces/vlans").await;
    assert!(vlans.body.contains("svlan"));
    assert!(vlans.body.contains("name=\"rxprio\""));
    assert!(vlans.body.contains("name=\"txprio\""));
    assert!(vlans.body.contains("name=\"rdomain\""));
    assert!(vlans.body.contains("value=\"outer\""));

    let bridges = ui.get("/interfaces/bridges").await;
    assert!(bridges.body.contains("name=\"rdomain\""));

    let trunks = ui.get("/interfaces/trunks").await;
    assert!(trunks.body.contains("value=\"none\""));
    assert!(!trunks.body.contains("value=\"lacp\""));
    assert!(trunks.body.contains("Link Aggregation (LACP)"));
    assert!(trunks.body.contains("name=\"rdomain\""));

    let gateways = ui.get("/interfaces/gateways").await;
    assert!(gateways.body.contains("name=\"rtable\""));
    let routes = ui.get("/interfaces/routes").await;
    assert!(routes.body.contains("name=\"rtable\""));
}

#[tokio::test]
async fn ui_network_core_create_edit_delete_flows() {
    let ui = Ui::admin().await;

    // Routing domain CRUD.
    let resp = ui
        .post(
            "/interfaces/rdomains",
            &[
                ("id", "1"),
                ("name", "guest"),
                ("description", "Guest isolation"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let cfg = ui.t.state.config();
    assert_eq!(cfg.network.rdomains.len(), 1);
    assert_eq!(cfg.network.rdomains[0].id, 1);
    assert_eq!(cfg.network.rdomains[0].name, "guest");

    let dup = ui
        .post(
            "/interfaces/rdomains",
            &[
                ("id", "1"),
                ("name", "dup"),
                ("description", ""),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(dup.status, StatusCode::CONFLICT);
    let bad_id = ui
        .post(
            "/interfaces/rdomains",
            &[
                ("id", "0"),
                ("name", "bad"),
                ("description", ""),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(bad_id.status, StatusCode::UNPROCESSABLE_ENTITY);
    let bad_name = ui
        .post(
            "/interfaces/rdomains",
            &[
                ("id", "2"),
                ("name", "bad name"),
                ("description", ""),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(bad_name.status, StatusCode::UNPROCESSABLE_ENTITY);

    let page = ui.get("/interfaces/rdomains").await;
    assert!(page.body.contains("guest"));
    assert!(page.body.contains("/interfaces/rdomains/1/edit"));
    let edit = ui.get("/interfaces/rdomains/1/edit").await;
    assert_eq!(edit.status, StatusCode::OK);
    assert!(edit.body.contains("value=\"guest\""));
    assert!(edit.body.contains("action=\"/interfaces/rdomains/1/edit\""));
    // The legacy edit path alias remains available too.
    assert_eq!(
        ui.get("/interfaces/rdomains/edit/1").await.status,
        StatusCode::OK
    );
    let resp = ui
        .post(
            "/interfaces/rdomains/1/edit",
            &[
                ("id", "1"),
                ("name", "guest2"),
                ("description", "Updated guest"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert_eq!(ui.t.state.config().network.rdomains[0].name, "guest2");

    // Service routing table mapping CRUD and validation.
    let resp = ui
        .post(
            "/interfaces/rdomains/services",
            &[("service", "unbound"), ("rtable", "1")],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert_eq!(ui.t.state.config().service_rtables.get("unbound"), Some(&1));
    let page = ui.get("/interfaces/rdomains").await;
    assert!(page.body.contains("unbound"));
    assert!(page.body.contains("unbound_rtable=1"));
    assert!(page
        .body
        .contains("/interfaces/rdomains/services/unbound/delete"));

    let bad_service = ui
        .post(
            "/interfaces/rdomains/services",
            &[("service", "BAD"), ("rtable", "1")],
        )
        .await;
    assert_eq!(bad_service.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!ui.t.state.config().service_rtables.contains_key("BAD"));
    let zero_table = ui
        .post(
            "/interfaces/rdomains/services",
            &[("service", "dhcpd"), ("rtable", "0")],
        )
        .await;
    assert_eq!(zero_table.status, StatusCode::UNPROCESSABLE_ENTITY);
    let unknown_table = ui
        .post(
            "/interfaces/rdomains/services",
            &[("service", "ntpd"), ("rtable", "99")],
        )
        .await;
    assert_eq!(unknown_table.status, StatusCode::UNPROCESSABLE_ENTITY);

    let resp = ui
        .post("/interfaces/rdomains/services/unbound/delete", &[])
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(ui.t.state.config().service_rtables.is_empty());
    let missing = ui
        .post("/interfaces/rdomains/services/unbound/delete", &[])
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    // Interfaces with rdomain and MPLS; em0 is the VLAN parent, em2/em3 aggr
    // members, em4/em5 trunk members.
    for (name, rdomain, mpls) in [
        ("em0", "1", "1"),
        ("em1", "", ""),
        ("em2", "", ""),
        ("em3", "", ""),
        ("em4", "", ""),
        ("em5", "", ""),
    ] {
        let resp = ui
            .post("/interfaces/assignments", &iface_form(name, rdomain, mpls))
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER, "{name}: {}", resp.body);
    }
    let cfg = ui.t.state.config();
    assert_eq!(cfg.network.interfaces[0].rdomain, Some(1));
    assert!(cfg.network.interfaces[0].mpls);
    let list = ui.get("/interfaces/assignments").await;
    assert!(list.body.contains(">MPLS<") || list.body.contains("MPLS</span>"));
    assert!(list.body.contains("rdomain 1"));
    let edit = ui.get("/interfaces/assignments/edit/em0").await;
    assert_eq!(edit.status, StatusCode::OK);
    assert!(edit.body.contains("name=\"mpls\""));
    // Edit form preserves rdomain and MPLS when resubmitted.
    let mut update_form = iface_form("em0", "1", "1");
    update_form[1] = ("description", "LAN updated");
    let resp = ui
        .post("/interfaces/assignments/edit/em0", &update_form)
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let cfg = ui.t.state.config();
    assert_eq!(cfg.network.interfaces[0].description, "LAN updated");
    assert_eq!(cfg.network.interfaces[0].rdomain, Some(1));
    assert!(cfg.network.interfaces[0].mpls);

    // VLAN svlan with rxprio, txprio and rdomain.
    let vlan_form = |rxprio: &'static str, txprio: &'static str, rdomain: &'static str| {
        vec![
            ("device", "svlan100"),
            ("parent", "em0"),
            ("tag", "100"),
            ("description", "QinQ"),
            ("rxprio", rxprio),
            ("txprio", txprio),
            ("rdomain", rdomain),
            ("ipv4_mode", "none"),
            ("ipv4_address", ""),
            ("ipv4_subnet_bits", "24"),
            ("ipv6_mode", "none"),
            ("ipv6_address", ""),
            ("ipv6_prefix_len", "64"),
            ("mtu", ""),
            ("enabled", "1"),
        ]
    };
    let resp = ui
        .post("/interfaces/vlans", &vlan_form("outer", "2", "1"))
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let cfg = ui.t.state.config();
    assert!(cfg.network.vlans[0].is_svlan());
    assert_eq!(
        cfg.network.vlans[0].rxprio,
        Some(opnrs_net::VlanRxPrio::Outer)
    );
    assert_eq!(
        cfg.network.vlans[0].txprio,
        Some(opnrs_net::VlanTxPrio::Prio(2))
    );
    assert_eq!(cfg.network.vlans[0].rdomain, Some(1));
    let vlans_page = ui.get("/interfaces/vlans").await;
    assert!(vlans_page.body.contains("svlan 100 on em0"));
    assert!(vlans_page.body.contains("rxprio outer"));
    assert!(vlans_page.body.contains("txprio 2"));
    assert!(vlans_page.body.contains("rdomain 1"));
    let vlan_id = first_id(&vlans_page.body, "href=\"/interfaces/vlans/edit/", "\"");
    let edit = ui.get(&format!("/interfaces/vlans/edit/{vlan_id}")).await;
    assert_eq!(edit.status, StatusCode::OK);
    assert!(edit.body.contains("value=\"svlan100\""));
    assert!(edit.body.contains("value=\"outer\""));
    let bad_txprio = ui
        .post("/interfaces/vlans", &vlan_form("packet", "outer", "1"))
        .await;
    assert_eq!(bad_txprio.status, StatusCode::BAD_REQUEST);
    // Edit updates prios and rdomain.
    let resp = ui
        .post(
            &format!("/interfaces/vlans/edit/{vlan_id}"),
            &vlan_form("packet", "0", "1"),
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let cfg = ui.t.state.config();
    assert_eq!(
        cfg.network.vlans[0].rxprio,
        Some(opnrs_net::VlanRxPrio::Packet)
    );
    assert_eq!(
        cfg.network.vlans[0].txprio,
        Some(opnrs_net::VlanTxPrio::Prio(0))
    );

    // Bridge with rdomain.
    let bridge = [
        ("device", "bridge0"),
        ("members", "em1"),
        ("description", "LAN bridge"),
        ("rdomain", "1"),
        ("ipv4_mode", "none"),
        ("ipv4_address", ""),
        ("ipv4_subnet_bits", "24"),
        ("ipv6_mode", "none"),
        ("ipv6_address", ""),
        ("ipv6_prefix_len", "64"),
        ("mtu", ""),
        ("enabled", "1"),
    ];
    let resp = ui.post("/interfaces/bridges", &bridge).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert_eq!(ui.t.state.config().network.bridges[0].rdomain, Some(1));
    let bridge_page = ui.get("/interfaces/bridges").await;
    let bridge_id = first_id(&bridge_page.body, "href=\"/interfaces/bridges/edit/", "\"");
    let edit = ui
        .get(&format!("/interfaces/bridges/edit/{bridge_id}"))
        .await;
    assert_eq!(edit.status, StatusCode::OK);
    assert!(edit.body.contains("name=\"rdomain\""));

    // Trunk protocol none and rdomain; lacp rejected with pointer to aggr.
    let trunk = [
        ("device", "trunk0"),
        ("members", "em4\nem5"),
        ("protocol", "none"),
        ("description", "legacy"),
        ("rdomain", "1"),
        ("ipv4_mode", "none"),
        ("ipv4_address", ""),
        ("ipv4_subnet_bits", "24"),
        ("ipv6_mode", "none"),
        ("ipv6_address", ""),
        ("ipv6_prefix_len", "64"),
        ("mtu", ""),
        ("enabled", "1"),
    ];
    let resp = ui.post("/interfaces/trunks", &trunk).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let cfg = ui.t.state.config();
    assert_eq!(cfg.network.trunks[0].protocol, opnrs_net::TrunkProto::None);
    assert_eq!(cfg.network.trunks[0].rdomain, Some(1));
    let trunk_page = ui.get("/interfaces/trunks").await;
    assert!(trunk_page.body.contains("(none)"));
    assert!(trunk_page.body.contains("rdomain 1"));
    let lacp_form = [
        ("device", "trunk1"),
        ("members", "em1"),
        ("protocol", "lacp"),
        ("description", ""),
        ("ipv4_mode", "none"),
        ("ipv4_address", ""),
        ("ipv4_subnet_bits", "24"),
        ("ipv6_mode", "none"),
        ("ipv6_address", ""),
        ("ipv6_prefix_len", "64"),
        ("mtu", ""),
        ("enabled", "1"),
    ];
    let lacp = ui.post("/interfaces/trunks", &lacp_form).await;
    assert_eq!(lacp.status, StatusCode::BAD_REQUEST);
    assert!(lacp.body.contains("Link Aggregation (LACP)"));
    assert!(lacp.body.contains("aggr"));
    assert_eq!(ui.t.state.config().network.trunks.len(), 1);

    // Aggr create, list, edit and duplicate conflict.
    let aggr = [
        ("device", "aggr0"),
        ("members", "em2\nem3"),
        ("lacpmode", "active"),
        ("lacptimeout", "fast"),
        ("description", "core bundle"),
        ("rdomain", "1"),
        ("ipv4_mode", "none"),
        ("ipv4_address", ""),
        ("ipv4_subnet_bits", "24"),
        ("ipv6_mode", "none"),
        ("ipv6_address", ""),
        ("ipv6_prefix_len", "64"),
        ("mtu", ""),
        ("enabled", "1"),
    ];
    let resp = ui.post("/interfaces/aggr", &aggr).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let cfg = ui.t.state.config();
    assert_eq!(cfg.network.aggr.len(), 1);
    assert_eq!(
        cfg.network.aggr[0].lacpmode,
        opnrs_net::AggrLacpMode::Active
    );
    assert_eq!(
        cfg.network.aggr[0].lacptimeout,
        opnrs_net::AggrLacpTimeout::Fast
    );
    assert_eq!(cfg.network.aggr[0].members, vec!["em2", "em3"]);
    assert_eq!(cfg.network.aggr[0].rdomain, Some(1));
    let aggr_page = ui.get("/interfaces/aggr").await;
    assert!(aggr_page.body.contains("aggr0"));
    assert!(aggr_page.body.contains("em2, em3"));
    assert!(aggr_page.body.contains("active"));
    assert!(aggr_page.body.contains("fast"));
    assert!(aggr_page.body.contains("rdomain 1"));
    let aggr_id = first_id(&aggr_page.body, "href=\"/interfaces/aggr/edit/", "\"");
    let edit = ui.get(&format!("/interfaces/aggr/edit/{aggr_id}")).await;
    assert_eq!(edit.status, StatusCode::OK);
    assert!(edit
        .body
        .contains(&format!("action=\"/interfaces/aggr/edit/{aggr_id}\"")));
    assert!(edit.body.contains("value=\"aggr0\""));
    let mut aggr_passive = aggr.to_vec();
    aggr_passive[2] = ("lacpmode", "passive");
    aggr_passive[3] = ("lacptimeout", "slow");
    let resp = ui
        .post(&format!("/interfaces/aggr/edit/{aggr_id}"), &aggr_passive)
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let cfg = ui.t.state.config();
    assert_eq!(
        cfg.network.aggr[0].lacpmode,
        opnrs_net::AggrLacpMode::Passive
    );
    assert_eq!(
        cfg.network.aggr[0].lacptimeout,
        opnrs_net::AggrLacpTimeout::Slow
    );
    let dup_aggr = ui.post("/interfaces/aggr", &aggr).await;
    assert_eq!(dup_aggr.status, StatusCode::CONFLICT);

    // MPLS create, list, edit and validation.
    let mpls = [
        ("kind", "mpip"),
        ("device", "mpip0"),
        ("description", "site pseudowire"),
        ("mplslabel", "100"),
        ("pweneighbor_label", "200"),
        ("pweneighbor_neighbor", "192.0.2.2"),
        ("pwecw", "1"),
        ("rdomain", "1"),
        ("tunneldomain", "1"),
        ("ipv4_mode", "none"),
        ("ipv4_address", ""),
        ("ipv4_subnet_bits", "24"),
        ("ipv6_mode", "none"),
        ("ipv6_address", ""),
        ("ipv6_prefix_len", "64"),
        ("mtu", ""),
        ("enabled", "1"),
    ];
    let resp = ui.post("/interfaces/mpls", &mpls).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let cfg = ui.t.state.config();
    assert_eq!(cfg.network.mpls_interfaces.len(), 1);
    let created = &cfg.network.mpls_interfaces[0];
    assert_eq!(created.device, "mpip0");
    assert_eq!(created.kind, opnrs_net::MplsKind::Mpip);
    assert_eq!(created.mplslabel, Some(100));
    assert!(created.pwecw);
    assert_eq!(created.rdomain, Some(1));
    assert_eq!(created.tunneldomain, Some(1));
    let neighbor = created.pweneighbor.as_ref().expect("pweneighbor");
    assert_eq!(neighbor.label, 200);
    assert_eq!(neighbor.neighbor.to_string(), "192.0.2.2");
    let mpls_page = ui.get("/interfaces/mpls").await;
    assert!(mpls_page.body.contains("mpip0"));
    assert!(mpls_page.body.contains("200 -&gt; 192.0.2.2") || mpls_page.body.contains("192.0.2.2"));
    assert!(mpls_page.body.contains("pwecw"));
    assert!(mpls_page.body.contains("rdomain 1"));
    assert!(mpls_page.body.contains("tunneldomain 1"));
    let mpls_id = first_id(&mpls_page.body, "href=\"/interfaces/mpls/edit/", "\"");
    let edit = ui.get(&format!("/interfaces/mpls/edit/{mpls_id}")).await;
    assert_eq!(edit.status, StatusCode::OK);
    assert!(edit
        .body
        .contains(&format!("action=\"/interfaces/mpls/edit/{mpls_id}\"")));
    assert!(edit.body.contains("value=\"mpip0\""));
    assert!(edit.body.contains("value=\"100\""));
    assert!(edit.body.contains("value=\"192.0.2.2\""));
    let mut mpls_edit = mpls.to_vec();
    mpls_edit[3] = ("mplslabel", "101");
    mpls_edit.push(("pwefat", "1"));
    let resp = ui
        .post(&format!("/interfaces/mpls/edit/{mpls_id}"), &mpls_edit)
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let cfg = ui.t.state.config();
    assert_eq!(cfg.network.mpls_interfaces[0].mplslabel, Some(101));
    assert!(cfg.network.mpls_interfaces[0].pwefat);
    let missing_pair = [
        ("kind", "mpw"),
        ("device", "mpw1"),
        ("description", ""),
        ("mplslabel", "100"),
        ("pweneighbor_label", "200"),
        ("pweneighbor_neighbor", ""),
        ("ipv4_mode", "none"),
        ("ipv4_address", ""),
        ("ipv4_subnet_bits", "24"),
        ("ipv6_mode", "none"),
        ("ipv6_address", ""),
        ("ipv6_prefix_len", "64"),
        ("mtu", ""),
        ("enabled", "1"),
    ];
    let resp = ui.post("/interfaces/mpls", &missing_pair).await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST);
    assert!(resp.body.contains("pseudowire neighbor"));
    let mpe_with_pwe = [
        ("kind", "mpe"),
        ("device", "mpe0"),
        ("description", ""),
        ("mplslabel", "100"),
        ("pwecw", "1"),
        ("ipv4_mode", "none"),
        ("ipv4_address", ""),
        ("ipv4_subnet_bits", "24"),
        ("ipv6_mode", "none"),
        ("ipv6_address", ""),
        ("ipv6_prefix_len", "64"),
        ("mtu", ""),
        ("enabled", "1"),
    ];
    let resp = ui.post("/interfaces/mpls", &mpe_with_pwe).await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    let bad_label = [
        ("kind", "mpw"),
        ("device", "mpw2"),
        ("description", ""),
        ("mplslabel", "5"),
        ("ipv4_mode", "none"),
        ("ipv4_address", ""),
        ("ipv4_subnet_bits", "24"),
        ("ipv6_mode", "none"),
        ("ipv6_address", ""),
        ("ipv6_prefix_len", "64"),
        ("mtu", ""),
        ("enabled", "1"),
    ];
    let resp = ui.post("/interfaces/mpls", &bad_label).await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Gateway and static route rtable.
    let gw = [
        ("name", "WAN_GW"),
        ("interface", "em1"),
        ("family", "inet"),
        ("address", "203.0.113.1"),
        ("description", "upstream"),
        ("default_gateway", "1"),
        ("enabled", "1"),
        ("rtable", "1"),
    ];
    let resp = ui.post("/interfaces/gateways", &gw).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let cfg = ui.t.state.config();
    assert_eq!(cfg.network.gateways[0].rtable, Some(1));
    let gateways_page = ui.get("/interfaces/gateways").await;
    assert!(gateways_page.body.contains("rtable 1"));
    let gw_id = first_id(
        &gateways_page.body,
        "href=\"/interfaces/gateways/edit/",
        "\"",
    );
    let gw_edit = ui.get(&format!("/interfaces/gateways/edit/{gw_id}")).await;
    assert_eq!(gw_edit.status, StatusCode::OK);
    assert!(gw_edit.body.contains("name=\"rtable\""));

    let route = [
        ("network", "10.99.0.0/24"),
        ("gateway", "WAN_GW"),
        ("description", "lab route"),
        ("enabled", "1"),
        ("rtable", "1"),
    ];
    let resp = ui.post("/interfaces/routes", &route).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let cfg = ui.t.state.config();
    assert_eq!(cfg.network.static_routes[0].rtable, Some(1));
    let routes_page = ui.get("/interfaces/routes").await;
    assert!(routes_page.body.contains("rtable 1"));
    let route_id = first_id(&routes_page.body, "href=\"/interfaces/routes/edit/", "\"");
    let route_edit = ui.get(&format!("/interfaces/routes/edit/{route_id}")).await;
    assert_eq!(route_edit.status, StatusCode::OK);
    assert!(route_edit.body.contains("name=\"rtable\""));
    let bad_route = [
        ("network", "10.98.0.0/24"),
        ("gateway", "WAN_GW"),
        ("description", "bad"),
        ("enabled", "1"),
        ("rtable", "99"),
    ];
    let resp = ui.post("/interfaces/routes", &bad_route).await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Service mapping blocks rdomain deletion; remove all dependants to delete.
    let resp = ui
        .post(
            "/interfaces/rdomains/services",
            &[("service", "unbound"), ("rtable", "1")],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    let blocked = ui.post("/interfaces/rdomains/1/delete", &[]).await;
    assert_eq!(blocked.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(ui
        .t
        .state
        .config()
        .network
        .rdomains
        .iter()
        .any(|r| r.id == 1));

    assert_eq!(
        ui.post(&format!("/interfaces/mpls/{mpls_id}/delete"), &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post(&format!("/interfaces/aggr/{aggr_id}/delete"), &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post(&format!("/interfaces/routes/{route_id}/delete"), &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post(&format!("/interfaces/gateways/{gw_id}/delete"), &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post("/interfaces/rdomains/services/unbound/delete", &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    let trunk_id = first_id(
        &ui.get("/interfaces/trunks").await.body,
        "href=\"/interfaces/trunks/edit/",
        "\"",
    );
    assert_eq!(
        ui.post(&format!("/interfaces/trunks/{trunk_id}/delete"), &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post(&format!("/interfaces/bridges/{bridge_id}/delete"), &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post(&format!("/interfaces/vlans/{vlan_id}/delete"), &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    for name in ["em0", "em1", "em2", "em3", "em4", "em5"] {
        assert_eq!(
            ui.post(&format!("/interfaces/assignments/{name}/delete"), &[])
                .await
                .status,
            StatusCode::SEE_OTHER
        );
    }
    let resp = ui.post("/interfaces/rdomains/1/delete", &[]).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert!(ui.t.state.config().network.rdomains.is_empty());

    let events = ui.t.state.audit.read_events().unwrap();
    for action in [
        "rdomain.create",
        "rdomain.update",
        "rdomain.delete",
        "service_rtable.create",
        "service_rtable.delete",
        "aggr.create",
        "aggr.update",
        "aggr.delete",
        "mpls_interface.create",
        "mpls_interface.update",
        "mpls_interface.delete",
    ] {
        assert!(
            events.iter().any(|event| event.action == action),
            "missing audit event {action}"
        );
    }
}

#[tokio::test]
async fn viewer_cannot_write_new_network_forms() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let resp = t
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
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);

    let viewer_cookie = t.ui_login("viewer1", "Quiet-Passw0rd#77").await;
    let viewer_page = t.get_cookie("/interfaces/rdomains", &viewer_cookie).await;
    assert_eq!(viewer_page.status, StatusCode::OK);
    let viewer_csrf = extract_meta_csrf(&viewer_page.body).expect("viewer csrf");
    for path in ["/interfaces/aggr", "/interfaces/mpls"] {
        assert_eq!(
            t.get_cookie(path, &viewer_cookie).await.status,
            StatusCode::OK,
            "viewer GET {path}"
        );
    }
    let forms: Vec<(&str, Vec<(&str, &str)>)> = vec![
        (
            "/interfaces/rdomains",
            vec![
                ("id", "3"),
                ("name", "nope"),
                ("description", ""),
                ("enabled", "1"),
            ],
        ),
        (
            "/interfaces/rdomains/services",
            vec![("service", "unbound"), ("rtable", "1")],
        ),
        (
            "/interfaces/aggr",
            vec![
                ("device", "aggr0"),
                ("members", "em0"),
                ("lacpmode", "active"),
                ("lacptimeout", "slow"),
                ("ipv4_mode", "none"),
                ("ipv4_address", ""),
                ("ipv4_subnet_bits", "24"),
                ("ipv6_mode", "none"),
                ("ipv6_address", ""),
                ("ipv6_prefix_len", "64"),
                ("mtu", ""),
                ("enabled", "1"),
            ],
        ),
        (
            "/interfaces/mpls",
            vec![
                ("kind", "mpw"),
                ("device", "mpw0"),
                ("description", ""),
                ("mplslabel", "100"),
                ("ipv4_mode", "none"),
                ("ipv4_address", ""),
                ("ipv4_subnet_bits", "24"),
                ("ipv6_mode", "none"),
                ("ipv6_address", ""),
                ("ipv6_prefix_len", "64"),
                ("mtu", ""),
                ("enabled", "1"),
            ],
        ),
    ];
    for (path, fields) in forms {
        let mut form = vec![("_csrf", viewer_csrf.as_str())];
        form.extend(fields);
        let resp = t.post_form(path, Some(&viewer_cookie), &form).await;
        assert_eq!(resp.status, StatusCode::FORBIDDEN, "viewer POST {path}");
        assert!(resp.body.contains("Error 403"), "{}", resp.body);
    }
    let cfg = t.state.config();
    assert!(cfg.network.rdomains.is_empty());
    assert!(cfg.network.aggr.is_empty());
    assert!(cfg.network.mpls_interfaces.is_empty());
    assert!(cfg.service_rtables.is_empty());
}
