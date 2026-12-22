mod common;

use axum::http::{Method, StatusCode};
use common::{TestClient, ADMIN_PASSWORD};
use opnrs_pf::render_filter_anchor;
use opnrs_services::ldp::{LdpMd5Sig, LdpPwType};
use serde_json::{json, Value};
use std::net::IpAddr;

const WG_PRIVATE_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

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

async fn api_session() -> (TestClient, String, String) {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    (t, cookie, csrf)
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

fn ldp_rich_payload() -> Value {
    json!({
        "enabled": false,
        "tcp_md5sig": [
            {
                "action": "password",
                "secret": "GlobalMd5Secret-1",
                "prefix": "192.0.2.0/24"
            },
            {
                "action": "key",
                "secret": "0011223344556677"
            }
        ],
        "neighbors": [{
            "lsr_id": "192.0.2.2",
            "keepalive": 180,
            "gtsm_enable": true,
            "gtsm_hops": 5,
            "md5sig": [
                { "action": "password", "secret": "NeighborMd5Secret-2" }
            ]
        }]
    })
}

#[tokio::test]
async fn ldp_api_redacts_preserves_and_validates_md5_secrets() {
    let (t, cookie, csrf) = api_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    let initial = t.get("/api/v1/ldp", &[("cookie", &cookie)]).await;
    assert_eq!(initial.status, StatusCode::OK);
    assert_eq!(initial.json()["data"]["enabled"], false);

    let created = t
        .json_req(Method::PUT, "/api/v1/ldp", Some(ldp_rich_payload()), &hdr)
        .await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.body);
    assert_eq!(
        created.json()["data"]["tcp_md5sig"][0]["secret"],
        "[redacted]"
    );
    assert_eq!(
        created.json()["data"]["tcp_md5sig"][1]["secret"],
        "[redacted]"
    );
    assert_eq!(
        created.json()["data"]["neighbors"][0]["md5sig"][0]["secret"],
        "[redacted]"
    );
    assert!(!created.body.contains("GlobalMd5Secret-1"));
    assert!(!created.body.contains("0011223344556677"));
    assert!(!created.body.contains("NeighborMd5Secret-2"));

    let stored = t.state.config().ldp;
    assert_eq!(
        stored.tcp_md5sig[0],
        LdpMd5Sig::Password {
            secret: "GlobalMd5Secret-1".into(),
            prefix: Some("192.0.2.0/24".parse().unwrap()),
        }
    );
    assert_eq!(
        stored.tcp_md5sig[1],
        LdpMd5Sig::Key {
            secret: "0011223344556677".into(),
            prefix: None,
        }
    );
    assert_eq!(
        stored.neighbors[0].md5sig[0],
        LdpMd5Sig::Password {
            secret: "NeighborMd5Secret-2".into(),
            prefix: None,
        }
    );

    let got = t.get("/api/v1/ldp", &[("cookie", &cookie)]).await;
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(
        got.json()["data"]["tcp_md5sig"][0]["prefix"],
        "192.0.2.0/24"
    );
    assert!(!got.body.contains("GlobalMd5Secret-1"));
    assert!(!got.body.contains("0011223344556677"));
    assert!(!got.body.contains("NeighborMd5Secret-2"));

    // Global config reads are redacted as well.
    let config = t.get("/api/v1/config", &[("cookie", &cookie)]).await;
    assert_eq!(config.status, StatusCode::OK);
    assert!(!config.body.contains("GlobalMd5Secret-1"));
    assert!(!config.body.contains("0011223344556677"));
    assert!(!config.body.contains("NeighborMd5Secret-2"));
    assert_eq!(
        config.json()["data"]["ldp"]["tcp_md5sig"][0]["secret"],
        "[redacted]"
    );

    // Sending back the redacted placeholders preserves the stored secrets.
    let mut update = ldp_rich_payload();
    update["tcp_md5sig"][0]["secret"] = json!("[redacted]");
    update["tcp_md5sig"][1]["secret"] = json!("[redacted]");
    update["neighbors"][0]["keepalive"] = json!(240);
    update["neighbors"][0]["md5sig"][0]["secret"] = json!("[redacted]");
    let resp = t
        .json_req(Method::PUT, "/api/v1/ldp", Some(update), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let stored = t.state.config().ldp;
    assert_eq!(
        stored.tcp_md5sig[0],
        LdpMd5Sig::Password {
            secret: "GlobalMd5Secret-1".into(),
            prefix: Some("192.0.2.0/24".parse().unwrap()),
        }
    );
    assert_eq!(
        stored.tcp_md5sig[1],
        LdpMd5Sig::Key {
            secret: "0011223344556677".into(),
            prefix: None,
        }
    );
    assert_eq!(stored.neighbors[0].keepalive, Some(240));
    assert_eq!(
        stored.neighbors[0].md5sig[0],
        LdpMd5Sig::Password {
            secret: "NeighborMd5Secret-2".into(),
            prefix: None,
        }
    );

    // A placeholder for a brand-new entry must never become a credential.
    let mut fresh = ldp_rich_payload();
    fresh["tcp_md5sig"].as_array_mut().unwrap().push(json!({
        "action": "password",
        "secret": "[redacted]",
        "prefix": "198.51.100.0/24"
    }));
    let resp = t
        .json_req(Method::PUT, "/api/v1/ldp", Some(fresh), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{}", resp.body);
    assert!(resp.body.contains("[redacted]"));
    assert!(!resp.body.contains("GlobalMd5Secret-1"));
    assert_eq!(t.state.config().ldp.tcp_md5sig.len(), 2);

    // A new explicit secret replaces the old one and is stored intact.
    let mut rotated = ldp_rich_payload();
    rotated["tcp_md5sig"][0]["secret"] = json!("RotatedMd5Secret-3");
    let resp = t
        .json_req(Method::PUT, "/api/v1/ldp", Some(rotated), &hdr)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert!(!resp.body.contains("RotatedMd5Secret-3"));
    assert_eq!(
        t.state.config().ldp.tcp_md5sig[0],
        LdpMd5Sig::Password {
            secret: "RotatedMd5Secret-3".into(),
            prefix: Some("192.0.2.0/24".parse().unwrap()),
        }
    );

    // Validation failures return 422 (keepalive range, L2VPN MTU range, bad key).
    let bad_keepalive = t
        .json_req(
            Method::PUT,
            "/api/v1/ldp",
            Some(json!({
                "enabled": false,
                "neighbors": [{ "lsr_id": "192.0.2.2", "keepalive": 1 }]
            })),
            &hdr,
        )
        .await;
    assert_eq!(
        bad_keepalive.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        bad_keepalive.body
    );
    let bad_mtu = t
        .json_req(
            Method::PUT,
            "/api/v1/ldp",
            Some(json!({
                "enabled": false,
                "l2vpns": [{
                    "name": "vpls1",
                    "interfaces": [],
                    "mtu": 100,
                    "pseudowires": []
                }]
            })),
            &hdr,
        )
        .await;
    assert_eq!(bad_mtu.status, StatusCode::UNPROCESSABLE_ENTITY);
    let bad_key = t
        .json_req(
            Method::PUT,
            "/api/v1/ldp",
            Some(json!({
                "enabled": false,
                "tcp_md5sig": [{ "action": "key", "secret": "abc" }]
            })),
            &hdr,
        )
        .await;
    assert_eq!(bad_key.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Viewer writes are forbidden.
    let viewer = t.create_token("viewer").await;
    let vauth = format!("Bearer {viewer}");
    let before = t.state.config();
    let denied = t
        .json_req(
            Method::PUT,
            "/api/v1/ldp",
            Some(ldp_rich_payload()),
            &[("authorization", &vauth)],
        )
        .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert_eq!(t.state.config(), before);
}

#[tokio::test]
async fn ldp_ui_settings_roundtrip_and_component_crud() {
    let ui = Ui::admin().await;
    let (cookie, csrf) = ui.t.admin_session().await;
    ensure_rdomains(&ui.t, &cookie, &csrf, &[7]).await;
    for name in ["em0", "em1", "em2"] {
        let resp = ui
            .post(
                "/interfaces/assignments",
                &[
                    ("name", name),
                    ("description", ""),
                    ("enabled", "1"),
                    ("ipv4_mode", "none"),
                    ("ipv4_address", ""),
                    ("ipv4_subnet_bits", "24"),
                    ("ipv6_mode", "none"),
                    ("ipv6_address", ""),
                    ("ipv6_prefix_len", "64"),
                    ("mtu", ""),
                ],
            )
            .await;
        assert_eq!(
            resp.status,
            StatusCode::SEE_OTHER,
            "iface {name}: {}",
            resp.body
        );
    }

    let page = ui.get("/routing/ldp").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("LDP Global Settings"));
    for marker in [
        "action=\"/routing/ldp/md5sig\"",
        "action=\"/routing/ldp/neighbors\"",
        "action=\"/routing/ldp/l2vpns\"",
        "Global TCP MD5 Signatures",
        "LDP Neighbors",
        "L2VPN / VPLS",
        "name=\"ds_cisco_interop\"",
        "name=\"fib_update\"",
        "name=\"rdomain\"",
        "name=\"ipv4_explicit_null\"",
        "name=\"ipv4_gtsm_enable\"",
        "name=\"ipv4_keepalive\"",
        "name=\"ipv4_targeted_hello_accept\"",
        "name=\"ipv4_transport_address\"",
        "name=\"ipv6_explicit_null\"",
        "name=\"ipv6_gtsm_enable\"",
        "name=\"ipv6_keepalive\"",
        "name=\"ipv6_targeted_hello_accept\"",
    ] {
        assert!(page.body.contains(marker), "LDP page missing {marker}");
    }

    let settings = [
        ("enabled", "1"),
        ("router_id", "192.0.2.1"),
        ("transport_preference", "ipv6"),
        ("ds_cisco_interop", "1"),
        ("fib_update", "no"),
        ("rdomain", "7"),
        ("ipv4_enabled", "1"),
        ("ipv4_interfaces", "em0\nem1 holdtime=180 interval=5"),
        (
            "ipv4_targeted_neighbors",
            "192.0.2.10\n192.0.2.11 holdtime=90 interval=10",
        ),
        ("ipv4_explicit_null", "yes"),
        ("ipv4_gtsm_enable", "no"),
        ("ipv4_keepalive", "60"),
        ("ipv4_targeted_hello_accept", "yes"),
        ("ipv4_transport_address", "192.0.2.1"),
        ("ipv6_enabled", "1"),
        ("ipv6_transport_address", "2001:db8::1"),
        ("ipv6_interfaces", "em2 holdtime=120 interval=3"),
        (
            "ipv6_targeted_neighbors",
            "2001:db8::2 holdtime=80 interval=4",
        ),
        ("ipv6_explicit_null", "no"),
        ("ipv6_gtsm_enable", "yes"),
        ("ipv6_keepalive", "45"),
        ("ipv6_targeted_hello_accept", "yes"),
    ];
    let resp = ui.post("/routing/ldp/settings", &settings).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(600)]
    );
    let l = ui.t.state.config().ldp;
    assert!(l.enabled);
    assert_eq!(l.router_id, Some("192.0.2.1".parse().unwrap()));
    assert_eq!(
        l.transport_preference,
        opnrs_services::ldp::LdpTransportPreference::Ipv6
    );
    assert!(l.ds_cisco_interop);
    assert_eq!(l.fib_update, Some(false));
    assert_eq!(l.rdomain, Some(7));
    assert_eq!(l.ipv4_interfaces.len(), 2);
    assert_eq!(l.ipv4_interfaces[0].name, "em0");
    assert_eq!(l.ipv4_interfaces[0].link_hello_holdtime, None);
    assert_eq!(l.ipv4_interfaces[1].name, "em1");
    assert_eq!(l.ipv4_interfaces[1].link_hello_holdtime, Some(180));
    assert_eq!(l.ipv4_interfaces[1].link_hello_interval, Some(5));
    assert_eq!(l.ipv4_targeted_neighbors.len(), 2);
    assert_eq!(
        l.ipv4_targeted_neighbors[1].targeted_hello_holdtime,
        Some(90)
    );
    assert_eq!(
        l.ipv4_targeted_neighbors[1].targeted_hello_interval,
        Some(10)
    );
    assert_eq!(l.ipv4_explicit_null, Some(true));
    assert_eq!(l.ipv4_gtsm_enable, Some(false));
    assert_eq!(l.ipv4_keepalive, Some(60));
    assert_eq!(l.ipv4_targeted_hello_accept, Some(true));
    assert_eq!(l.ipv4_transport_address, Some("192.0.2.1".parse().unwrap()));
    assert!(l.ipv6_enabled);
    assert_eq!(
        l.ipv6_transport_address,
        Some("2001:db8::1".parse().unwrap())
    );
    assert_eq!(l.ipv6_interfaces[0].name, "em2");
    assert_eq!(l.ipv6_interfaces[0].link_hello_holdtime, Some(120));
    assert_eq!(l.ipv6_interfaces[0].link_hello_interval, Some(3));
    assert_eq!(
        l.ipv6_targeted_neighbors[0].targeted_hello_holdtime,
        Some(80)
    );
    assert_eq!(
        l.ipv6_targeted_neighbors[0].targeted_hello_interval,
        Some(4)
    );
    assert_eq!(l.ipv6_explicit_null, Some(false));
    assert_eq!(l.ipv6_gtsm_enable, Some(true));
    assert_eq!(l.ipv6_keepalive, Some(45));
    assert_eq!(l.ipv6_targeted_hello_accept, Some(true));

    let rendered = l.render_ldpd_conf();
    assert!(rendered.contains("rdomain 7"), "{rendered}");
    assert!(rendered.contains("ds-cisco-interop yes"), "{rendered}");
    assert!(rendered.contains("fib-update no"), "{rendered}");
    assert!(rendered.contains("interface em1 {"), "{rendered}");
    assert!(rendered.contains("link-hello-holdtime 180"), "{rendered}");

    let page = ui.get("/routing/ldp").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("em1 holdtime=180 interval=5"));
    assert!(page.body.contains("192.0.2.11 holdtime=90 interval=10"));
    assert!(page.body.contains("em2 holdtime=120 interval=3"));
    assert!(page.body.contains("2001:db8::2 holdtime=80 interval=4"));
    assert!(page.body.contains("value=\"7\""));
    assert!(page.body.contains("selected"));

    // Global TCP MD5 signature entries: add, reject placeholder, delete.
    let resp = ui
        .post(
            "/routing/ldp/md5sig",
            &[
                ("action", "password"),
                ("secret", "UiGlobalSecret1"),
                ("prefix", "192.0.2.0/24"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let resp = ui
        .post(
            "/routing/ldp/md5sig",
            &[
                ("action", "key"),
                ("secret", "0011223344556677"),
                ("prefix", ""),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert_eq!(ui.t.state.config().ldp.tcp_md5sig.len(), 2);

    let placeholder = ui
        .post(
            "/routing/ldp/md5sig",
            &[
                ("action", "password"),
                ("secret", "[redacted]"),
                ("prefix", ""),
            ],
        )
        .await;
    assert_eq!(placeholder.status, StatusCode::BAD_REQUEST);
    assert_eq!(ui.t.state.config().ldp.tcp_md5sig.len(), 2);

    let page = ui.get("/routing/ldp").await;
    assert!(page.body.contains("192.0.2.0/24"));
    assert!(page.body.contains("configured (hidden)"));
    assert!(!page.body.contains("UiGlobalSecret1"));
    assert!(!page.body.contains("0011223344556677"));

    // Saving settings again must keep the separately managed entries.
    let resp = ui.post("/routing/ldp/settings", &settings).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert_eq!(ui.t.state.config().ldp.tcp_md5sig.len(), 2);

    let del = ui.post("/routing/ldp/md5sig/0/delete", &[]).await;
    assert_eq!(del.status, StatusCode::SEE_OTHER);
    let l = ui.t.state.config().ldp;
    assert_eq!(l.tcp_md5sig.len(), 1);
    assert_eq!(
        l.tcp_md5sig[0],
        LdpMd5Sig::Key {
            secret: "0011223344556677".into(),
            prefix: None,
        }
    );
    assert_eq!(
        ui.post("/routing/ldp/md5sig/9/delete", &[]).await.status,
        StatusCode::NOT_FOUND
    );

    // Neighbor parameter blocks with write-only MD5 lines.
    let resp = ui
        .post(
            "/routing/ldp/neighbors",
            &[
                ("lsr_id", "192.0.2.50"),
                ("keepalive", "120"),
                ("gtsm_enable", "yes"),
                ("gtsm_hops", "5"),
                ("md5sig", "password NeighborUiSecret\nkey aabbccdd\nno"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let l = ui.t.state.config().ldp;
    assert_eq!(l.neighbors.len(), 1);
    assert_eq!(l.neighbors[0].lsr_id.to_string(), "192.0.2.50");
    assert_eq!(l.neighbors[0].keepalive, Some(120));
    assert_eq!(l.neighbors[0].gtsm_enable, Some(true));
    assert_eq!(l.neighbors[0].gtsm_hops, Some(5));
    assert_eq!(l.neighbors[0].md5sig.len(), 3);
    assert_eq!(
        l.neighbors[0].md5sig[0],
        LdpMd5Sig::Password {
            secret: "NeighborUiSecret".into(),
            prefix: None,
        }
    );
    assert_eq!(
        l.neighbors[0].md5sig[1],
        LdpMd5Sig::Key {
            secret: "aabbccdd".into(),
            prefix: None,
        }
    );
    assert_eq!(
        l.neighbors[0].md5sig[2],
        LdpMd5Sig::Disable { prefix: None }
    );
    let rendered = l.render_ldpd_conf();
    assert!(rendered.contains("neighbor 192.0.2.50"), "{rendered}");
    assert!(
        rendered.contains("tcp md5sig password NeighborUiSecret"),
        "{rendered}"
    );
    assert!(rendered.contains("no tcp md5sig"), "{rendered}");

    let page = ui.get("/routing/ldp").await;
    assert!(page.body.contains("192.0.2.50"));
    assert!(!page.body.contains("NeighborUiSecret"));
    assert!(!page.body.contains("aabbccdd"));

    // Saving settings again must keep neighbors too.
    let resp = ui.post("/routing/ldp/settings", &settings).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert_eq!(ui.t.state.config().ldp.neighbors.len(), 1);

    assert_eq!(
        ui.post("/routing/ldp/neighbors/0/delete", &[]).await.status,
        StatusCode::SEE_OTHER
    );
    assert!(ui.t.state.config().ldp.neighbors.is_empty());
    assert_eq!(
        ui.post("/routing/ldp/neighbors/4/delete", &[]).await.status,
        StatusCode::NOT_FOUND
    );

    // L2VPN / VPLS add, validation failure and delete.
    let l2vpn = [
        ("name", "vpls1"),
        ("bridge", "bridge0"),
        ("interfaces", "em3"),
        ("mtu", "1500"),
        ("pw_type", "ethernet"),
        (
            "pseudowires",
            "mpw1 100 192.0.2.20 neighbor-addr=192.0.2.20 control-word=yes status-tlv=no\nmpw2 200 192.0.2.21 neighbor-addr=2001:db8::9 control-word=no status-tlv=yes",
        ),
    ];
    let resp = ui.post("/routing/ldp/l2vpns", &l2vpn).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(600)]
    );
    let l = ui.t.state.config().ldp;
    assert_eq!(l.l2vpns.len(), 1);
    let vpn = &l.l2vpns[0];
    assert_eq!(vpn.name, "vpls1");
    assert_eq!(vpn.bridge.as_deref(), Some("bridge0"));
    assert_eq!(vpn.interfaces, vec!["em3".to_string()]);
    assert_eq!(vpn.mtu, Some(1500));
    assert_eq!(vpn.pw_type, Some(LdpPwType::Ethernet));
    assert_eq!(vpn.pseudowires.len(), 2);
    assert_eq!(vpn.pseudowires[0].interface, "mpw1");
    assert_eq!(vpn.pseudowires[0].pw_id, 100);
    assert_eq!(
        vpn.pseudowires[0].neighbor_id,
        Some("192.0.2.20".parse().unwrap())
    );
    assert_eq!(
        vpn.pseudowires[0].neighbor_addr,
        Some("192.0.2.20".parse::<IpAddr>().unwrap())
    );
    assert_eq!(vpn.pseudowires[0].control_word, Some(true));
    assert_eq!(vpn.pseudowires[0].status_tlv, Some(false));
    assert_eq!(vpn.pseudowires[1].status_tlv, Some(true));
    let rendered = l.render_ldpd_conf();
    assert!(rendered.contains("l2vpn vpls1"), "{rendered}");
    assert!(rendered.contains("pw-type ethernet"), "{rendered}");

    let page = ui.get("/routing/ldp").await;
    for marker in ["vpls1", "bridge0", "em3", "1500", "mpw1", "192.0.2.20"] {
        assert!(page.body.contains(marker), "LDP page missing {marker}");
    }

    // Invalid MTU parses but fails validation with an HTML 422 page.
    let bad_mtu = ui
        .post(
            "/routing/ldp/l2vpns",
            &[
                ("name", "vpls2"),
                ("bridge", ""),
                ("interfaces", "em4"),
                ("mtu", "100"),
                ("pw_type", ""),
                ("pseudowires", "mpw3 300 192.0.2.22"),
            ],
        )
        .await;
    assert_eq!(bad_mtu.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(bad_mtu.body.contains("Error 422"));
    assert_eq!(ui.t.state.config().ldp.l2vpns.len(), 1);

    // Bad timer syntax is a parse-level 400.
    let bad_timer = ui
        .post(
            "/routing/ldp/l2vpns",
            &[
                ("name", "vpls3"),
                ("bridge", ""),
                ("interfaces", ""),
                ("mtu", ""),
                ("pw_type", ""),
                ("pseudowires", "mpw9"),
            ],
        )
        .await;
    assert_eq!(bad_timer.status, StatusCode::BAD_REQUEST);

    assert_eq!(
        ui.post("/routing/ldp/l2vpns/0/delete", &[]).await.status,
        StatusCode::SEE_OTHER
    );
    assert!(ui.t.state.config().ldp.l2vpns.is_empty());
    assert_eq!(
        ui.post("/routing/ldp/l2vpns/4/delete", &[]).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn routing_rdomain_and_rtable_ui_and_api_flow() {
    let ui = Ui::admin().await;
    let (cookie, csrf) = ui.t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    ensure_rdomains(&ui.t, &cookie, &csrf, &[3, 4, 5, 6, 8, 9, 11, 12, 13, 21]).await;

    // BGP: UI + API rtable and fib_update.
    let page = ui.get("/routing/bgp").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("name=\"rtable\""));
    assert!(page.body.contains("name=\"fib_update\""));
    assert!(page.body.contains("checked"));

    let bgp_form = [
        ("enabled", ""),
        ("asn", "65001"),
        ("router_id", ""),
        ("networks", ""),
        ("rtable", "12"),
        ("fib_update", ""),
        ("log_updates", ""),
    ];
    let resp = ui.post("/routing/bgp/settings", &bgp_form).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let b = ui.t.state.config().bgp;
    assert_eq!(b.rtable, Some(12));
    assert!(!b.fib_update);
    assert!(ui.get("/routing/bgp").await.body.contains("value=\"12\""));

    let resp = ui
        .post(
            "/routing/bgp/settings",
            &[
                ("enabled", ""),
                ("asn", "65001"),
                ("router_id", ""),
                ("networks", ""),
                ("rtable", "13"),
                ("fib_update", "1"),
                ("log_updates", ""),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let b = ui.t.state.config().bgp;
    assert_eq!(b.rtable, Some(13));
    assert!(b.fib_update);
    assert!(b.render().contains("rtable 13"));
    assert!(b.render().contains("fib-update yes"));

    let resp =
        ui.t.json_req(
            Method::PUT,
            "/api/v1/bgp",
            Some(json!({
                "enabled": false,
                "asn": 65001,
                "router_id": null,
                "neighbors": [],
                "networks": [],
                "log_updates": false,
                "rtable": 21,
                "fib_update": false
            })),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["data"]["rtable"], 21);
    assert_eq!(resp.json()["data"]["fib_update"], false);
    let b = ui.t.state.config().bgp;
    assert_eq!(b.rtable, Some(21));
    assert!(!b.fib_update);
    assert!(b.render().contains("rtable 21"));
    assert!(b.render().contains("fib-update no"));
    let got = ui.t.get("/api/v1/bgp", &[("cookie", &cookie)]).await;
    assert_eq!(got.json()["data"]["rtable"], 21);

    // OSPF: UI + API rdomain.
    let page = ui.get("/routing/ospf").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("name=\"rdomain\""));
    let ospf_form = [
        ("enabled", ""),
        ("router_id", "192.0.2.3"),
        ("fib_update", "1"),
        ("rdomain", "9"),
    ];
    let resp = ui.post("/routing/ospf/settings", &ospf_form).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let o = ui.t.state.config().ospf;
    assert_eq!(o.rdomain, Some(9));
    assert!(o.render().contains("rdomain 9"));
    assert!(ui.get("/routing/ospf").await.body.contains("value=\"9\""));

    let resp =
        ui.t.json_req(
            Method::PUT,
            "/api/v1/ospf",
            Some(json!({
                "enabled": false,
                "router_id": "192.0.2.3",
                "areas": [],
                "fib_update": true,
                "rdomain": 11
            })),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["data"]["rdomain"], 11);
    let o = ui.t.state.config().ospf;
    assert_eq!(o.rdomain, Some(11));
    assert!(o.render().contains("rdomain 11"));

    // RIP: UI + API rdomain, help text notes route6d has no native keyword.
    let page = ui.get("/routing/rip").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("name=\"rdomain\""));
    assert!(page
        .body
        .contains("route6d has no native rdomain configuration keyword"));
    let rip_form = [
        ("enabled", ""),
        ("fib_update", "1"),
        ("redistribute_connected", ""),
        ("split_horizon", ""),
        ("ipv6_advertise_statics", ""),
        ("ipv6_log_updates", ""),
        ("ipv6_ignore_interfaces", ""),
        ("rdomain", "5"),
    ];
    let resp = ui.post("/routing/rip/settings", &rip_form).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let r = ui.t.state.config().rip;
    assert_eq!(r.rdomain, Some(5));
    assert!(r.render().contains("rdomain 5"));
    assert!(ui.get("/routing/rip").await.body.contains("value=\"5\""));

    let resp =
        ui.t.json_req(
            Method::PUT,
            "/api/v1/rip",
            Some(json!({ "rdomain": 6 })),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["data"]["rdomain"], 6);
    assert_eq!(ui.t.state.config().rip.rdomain, Some(6));

    // EIGRP: UI + API rdomain.
    let page = ui.get("/routing/eigrp").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("name=\"rdomain\""));
    let eigrp_form = [
        ("enabled", ""),
        ("router_id", ""),
        ("ipv4_asn", ""),
        ("ipv4_interfaces", ""),
        ("ipv4_redistribute_connected", ""),
        ("ipv6_asn", ""),
        ("ipv6_interfaces", ""),
        ("ipv6_redistribute_connected", ""),
        ("rdomain", "4"),
    ];
    let resp = ui.post("/routing/eigrp/settings", &eigrp_form).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let e = ui.t.state.config().eigrp;
    assert_eq!(e.rdomain, Some(4));
    assert!(e.render_eigrpd_conf().contains("rdomain 4"));
    assert!(ui.get("/routing/eigrp").await.body.contains("value=\"4\""));

    let resp =
        ui.t.json_req(
            Method::PUT,
            "/api/v1/eigrp",
            Some(json!({ "rdomain": 8 })),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["data"]["rdomain"], 8);
    assert_eq!(ui.t.state.config().eigrp.rdomain, Some(8));

    // WireGuard interface rtable via UI and API.
    let page = ui.get("/vpn/wireguard").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("name=\"rtable\""));
    let resp = ui
        .post(
            "/vpn/wireguard/interfaces",
            &[
                ("name", "wg0"),
                ("description", "road warrior"),
                ("private_key", WG_PRIVATE_KEY),
                ("listen_port", "51820"),
                ("rtable", "3"),
                ("addresses", "10.200.0.1/24"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let wg = ui.t.state.config().wireguard;
    assert_eq!(wg.interfaces.len(), 1);
    assert_eq!(wg.interfaces[0].rtable, Some(3));
    assert_eq!(wg.interfaces[0].name, "wg0");
    let page = ui.get("/vpn/wireguard").await;
    assert!(page.body.contains("Routing table"));
    assert!(page.body.contains("<dd class=\"mono\">3</dd>"));
    assert!(!page.body.contains(WG_PRIVATE_KEY));

    let wg_id = wg.interfaces[0].id.to_string();
    let resp =
        ui.t.json_req(
            Method::PUT,
            "/api/v1/wireguard",
            Some(json!({
                "enabled": false,
                "interfaces": [{
                    "id": wg_id,
                    "name": "wg0",
                    "description": "road warrior",
                    "private_key": WG_PRIVATE_KEY,
                    "listen_port": 51820,
                    "rtable": 4,
                    "addresses": ["10.200.0.1/24"],
                    "enabled": true,
                    "peers": []
                }]
            })),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["data"]["interfaces"][0]["rtable"], 4);
    assert_eq!(
        resp.json()["data"]["interfaces"][0]["private_key"],
        "[redacted]"
    );
    assert!(!resp.body.contains(WG_PRIVATE_KEY));
    let wg = ui.t.state.config().wireguard;
    assert_eq!(wg.interfaces[0].rtable, Some(4));
    assert_eq!(wg.interfaces[0].private_key, WG_PRIVATE_KEY);

    // Bad rtable values are rejected as bad request in UI and unprocessable in API.
    let bad_ui = ui
        .post(
            "/vpn/wireguard/interfaces",
            &[
                ("name", "wg1"),
                ("private_key", WG_PRIVATE_KEY),
                ("rtable", "300"),
                ("addresses", "10.201.0.1/24"),
            ],
        )
        .await;
    assert_eq!(bad_ui.status, StatusCode::BAD_REQUEST);
    let bad_api =
        ui.t.json_req(
            Method::PUT,
            "/api/v1/wireguard",
            Some(json!({
                "enabled": false,
                "interfaces": [{
                    "id": wg_id,
                    "name": "wg0",
                    "description": "",
                    "private_key": WG_PRIVATE_KEY,
                    "listen_port": 51820,
                    "rtable": 300,
                    "addresses": ["10.200.0.1/24"],
                    "enabled": true,
                    "peers": []
                }]
            })),
            &hdr,
        )
        .await;
    assert!(
        matches!(
            bad_api.status,
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
        ),
        "unexpected status {}: {}",
        bad_api.status,
        bad_api.body
    );
}

fn pf_rule_form(interface: &str, rdomain: &str, rtable: &str) -> Vec<(&'static str, String)> {
    vec![
        ("action", "pass".into()),
        ("direction", "in".into()),
        ("interface", interface.into()),
        ("rdomain", rdomain.into()),
        ("rtable", rtable.into()),
        ("family", "inet".into()),
        ("protocol", "tcp".into()),
        ("src_negate", String::new()),
        ("src_addr_type", "any".into()),
        ("src_addr_value", String::new()),
        ("src_port_type", "any".into()),
        ("src_port_value", String::new()),
        ("dst_negate", String::new()),
        ("dst_addr_type", "any".into()),
        ("dst_addr_value", String::new()),
        ("dst_port_type", "any".into()),
        ("dst_port_value", String::new()),
        ("icmp_type", String::new()),
        ("schedule", String::new()),
        ("label", "rd-rule".into()),
        ("description", "rdomain rule".into()),
        ("use_flags", String::new()),
        ("flags_set", String::new()),
        ("flags_keep", String::new()),
        ("state", "keep".into()),
        ("enabled", "1".into()),
        ("log", String::new()),
        ("quick", "1".into()),
    ]
}

#[tokio::test]
async fn firewall_rule_rdomain_rtable_ui_api_and_rbac() {
    let ui = Ui::admin().await;
    let (cookie, csrf) = ui.t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    ensure_rdomains(&ui.t, &cookie, &csrf, &[2, 3, 4, 7, 9]).await;

    // API create with rdomain + rtable and render check.
    let created =
        ui.t.json_req(
            Method::POST,
            "/api/v1/firewall/rules",
            Some(json!({
                "action": "pass",
                "direction": "in",
                "interface": "",
                "rdomain": 7,
                "rtable": 3,
                "family": "any",
                "protocol": "any",
                "state": "keep",
                "enabled": true,
                "quick": true,
                "label": "api-rd"
            })),
            &hdr,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let api_id = created.json()["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(created.json()["data"]["rdomain"], 7);
    assert_eq!(created.json()["data"]["rtable"], 3);
    let cfg = ui.t.state.config();
    let rule = cfg
        .firewall
        .rules
        .iter()
        .find(|r| r.id.as_str() == api_id)
        .expect("api rule stored");
    assert_eq!(rule.rdomain, Some(7));
    assert_eq!(rule.rtable, Some(3));
    assert_eq!(rule.interface, "");
    let anchor = render_filter_anchor(&cfg.firewall);
    assert!(anchor.contains("on rdomain 7"), "{anchor}");
    assert!(anchor.contains("rtable 3"), "{anchor}");

    // API validation rejects both interface and rdomain together.
    let conflicting =
        ui.t.json_req(
            Method::POST,
            "/api/v1/firewall/rules",
            Some(json!({
                "action": "pass",
                "direction": "in",
                "interface": "em0",
                "rdomain": 7,
                "family": "any",
                "protocol": "any",
                "state": "keep",
                "enabled": true,
                "quick": true
            })),
            &hdr,
        )
        .await;
    assert_eq!(
        conflicting.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        conflicting.body
    );

    // UI create with rdomain and rtable, leaving interface empty.
    let fields = pf_rule_form("", "9", "4");
    let mut form: Vec<(&str, &str)> = vec![("_csrf", &ui.csrf)];
    form.extend(fields.iter().map(|(k, v)| (*k, v.as_str())));
    let resp =
        ui.t.post_form("/firewall/rules/new", Some(&ui.cookie), &form)
            .await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(600)]
    );
    let cfg = ui.t.state.config();
    let ui_rule = cfg
        .firewall
        .rules
        .iter()
        .find(|r| r.label == "rd-rule")
        .expect("ui rdomain rule stored");
    let ui_rule_id = ui_rule.id.to_string();
    assert_eq!(ui_rule.interface, "");
    assert_eq!(ui_rule.rdomain, Some(9));
    assert_eq!(ui_rule.rtable, Some(4));
    let anchor = render_filter_anchor(&cfg.firewall);
    assert!(anchor.contains("on rdomain 9"), "{anchor}");
    assert!(anchor.contains("rtable 4"), "{anchor}");

    let rules_page = ui.get("/firewall/rules").await;
    assert_eq!(rules_page.status, StatusCode::OK);
    assert!(rules_page.body.contains("rdomain 9"));

    let edit_page = ui.get(&format!("/firewall/rules/{ui_rule_id}/edit")).await;
    assert_eq!(edit_page.status, StatusCode::OK);
    assert!(edit_page.body.contains("name=\"rdomain\""));
    assert!(edit_page.body.contains("name=\"rtable\""));
    assert!(edit_page.body.contains("value=\"9\""));
    assert!(edit_page.body.contains("value=\"4\""));
    assert!(edit_page
        .body
        .contains("Required unless a routing domain is set"));

    // UI rejects interface and rdomain together, and rejects both missing.
    let fields = pf_rule_form("em0", "9", "");
    let mut form: Vec<(&str, &str)> = vec![("_csrf", &ui.csrf)];
    form.extend(fields.iter().map(|(k, v)| (*k, v.as_str())));
    let both =
        ui.t.post_form("/firewall/rules/new", Some(&ui.cookie), &form)
            .await;
    assert_eq!(both.status, StatusCode::BAD_REQUEST);
    assert!(both
        .body
        .contains("specify either interface or rdomain, not both"));

    let fields = pf_rule_form("", "", "");
    let mut form: Vec<(&str, &str)> = vec![("_csrf", &ui.csrf)];
    form.extend(fields.iter().map(|(k, v)| (*k, v.as_str())));
    let neither =
        ui.t.post_form("/firewall/rules/new", Some(&ui.cookie), &form)
            .await;
    assert_eq!(neither.status, StatusCode::BAD_REQUEST);
    assert!(neither.body.contains("Interface is required"));

    // Interface-only UI rules still work (rdomain/rtable empty).
    let fields = pf_rule_form("em0", "", "2");
    let mut form: Vec<(&str, &str)> = vec![("_csrf", &ui.csrf)];
    form.extend(fields.iter().map(|(k, v)| (*k, v.as_str())));
    let iface_rule =
        ui.t.post_form("/firewall/rules/new", Some(&ui.cookie), &form)
            .await;
    assert_eq!(
        iface_rule.status,
        StatusCode::SEE_OTHER,
        "{}",
        &iface_rule.body[..iface_rule.body.len().min(600)]
    );
    let cfg = ui.t.state.config();
    let iface_rule = cfg
        .firewall
        .rules
        .iter()
        .find(|r| r.interface == "em0")
        .expect("interface rule stored");
    assert_eq!(iface_rule.rdomain, None);
    assert_eq!(iface_rule.rtable, Some(2));

    // Viewer API writes are forbidden across affected endpoints.
    let viewer = ui.t.create_token("viewer").await;
    let vauth = format!("Bearer {viewer}");
    let before = ui.t.state.config();
    for (method, path, body) in [
        (Method::PUT, "/api/v1/ldp", Some(json!({}))),
        (Method::PUT, "/api/v1/bgp", Some(json!({}))),
        (Method::PUT, "/api/v1/ospf", Some(json!({}))),
        (Method::PUT, "/api/v1/rip", Some(json!({}))),
        (Method::PUT, "/api/v1/eigrp", Some(json!({}))),
        (Method::PUT, "/api/v1/wireguard", Some(json!({}))),
        (
            Method::POST,
            "/api/v1/firewall/rules",
            Some(json!({ "interface": "", "rdomain": 1 })),
        ),
    ] {
        let resp =
            ui.t.json_req(method, path, body, &[("authorization", &vauth)])
                .await;
        assert_eq!(resp.status, StatusCode::FORBIDDEN, "viewer {path}");
    }
    assert_eq!(ui.t.state.config(), before);

    // Viewer UI writes are rejected before mutation.
    let user_resp = ui
        .post(
            "/system/users",
            &[
                ("username", "routingviewer"),
                ("password", "Quiet-Strong-Passw0rd#5"),
                ("role", "viewer"),
                ("description", "viewer"),
            ],
        )
        .await;
    assert_eq!(
        user_resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        user_resp.body
    );
    let vc =
        ui.t.ui_login("routingviewer", "Quiet-Strong-Passw0rd#5")
            .await;
    let vcsrf = ui.t.ui_csrf(&vc).await;
    let before = ui.t.state.config();
    for (path, fields) in [
        (
            "/routing/ldp/md5sig",
            vec![("action", "password"), ("secret", "DeniedSecret1")],
        ),
        ("/routing/ldp/neighbors", vec![("lsr_id", "192.0.2.60")]),
        (
            "/routing/ldp/l2vpns",
            vec![("name", "deniedvpls"), ("pseudowires", "mpw1 1 192.0.2.1")],
        ),
        (
            "/routing/bgp/settings",
            vec![("asn", "65001"), ("rtable", "2")],
        ),
        (
            "/routing/ospf/settings",
            vec![("router_id", "192.0.2.3"), ("rdomain", "2")],
        ),
        ("/routing/rip/settings", vec![("rdomain", "2")]),
        ("/routing/eigrp/settings", vec![("rdomain", "2")]),
        (
            "/vpn/wireguard/interfaces",
            vec![
                ("name", "wg9"),
                ("private_key", WG_PRIVATE_KEY),
                ("addresses", "10.9.0.1/24"),
            ],
        ),
    ] {
        let mut form: Vec<(&str, &str)> = vec![("_csrf", &vcsrf)];
        form.extend(fields);
        let resp = ui.t.post_form(path, Some(&vc), &form).await;
        assert_eq!(resp.status, StatusCode::FORBIDDEN, "viewer UI {path}");
        assert!(resp.body.contains("insufficient privileges"), "{path}");
    }
    let fields = pf_rule_form("", "2", "");
    let mut form: Vec<(&str, &str)> = vec![("_csrf", &vcsrf)];
    form.extend(fields.iter().map(|(k, v)| (*k, v.as_str())));
    let resp =
        ui.t.post_form("/firewall/rules/new", Some(&vc), &form)
            .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    assert_eq!(ui.t.state.config(), before);
}
