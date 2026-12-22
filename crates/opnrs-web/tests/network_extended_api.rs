mod common;

use axum::http::{Method, StatusCode};
use common::{TestClient, ADMIN_PASSWORD};
use opnrs_auth::Role;
use opnrs_config::Config;
use opnrs_core::Id;
use opnrs_net::{
    Gateway, Interface, Ipv4Config, Ipv4Mode, Ipv6Config, NetFamily, PppoeAuthProto,
    PppoeInterface, PppoePeerFlag, Rdomain, TunnelInterface, TunnelKeepalive, TunnelKind,
    TunnelPrio, VxlanEndpoint,
};

fn base_network(cfg: &mut Config) {
    let em0 = Interface {
        name: "em0".into(),
        description: "LAN".into(),
        enabled: true,
        ipv4: Ipv4Config::static_address("192.168.1.1".parse().unwrap(), 24),
        ipv6: Ipv6Config::none(),
        mtu: None,
        rdomain: None,
        mpls: false,
    };
    let em1 = Interface {
        name: "em1".into(),
        description: "WAN".into(),
        enabled: true,
        ipv4: Ipv4Config::static_address("203.0.113.2".parse().unwrap(), 24),
        ipv6: Ipv6Config::none(),
        mtu: None,
        rdomain: None,
        mpls: false,
    };
    cfg.network.interfaces.push(em0);
    cfg.network.interfaces.push(em1);
    cfg.network.rdomains.push(Rdomain {
        id: 1,
        name: "red".into(),
        description: "E2E red".into(),
        enabled: true,
    });
    cfg.network.rdomains.push(Rdomain {
        id: 2,
        name: "blue".into(),
        description: String::new(),
        enabled: true,
    });
    cfg.network.gateways.push(Gateway {
        id: Id::parse("gw-wan1").unwrap(),
        name: "WAN1".into(),
        interface: "em1".into(),
        family: NetFamily::Inet,
        address: "203.0.113.1".parse().unwrap(),
        default_gateway: true,
        far: false,
        description: String::new(),
        enabled: true,
        rtable: None,
    });
}

async fn setup(t: &TestClient) -> String {
    let admin = t.create_token("admin").await;
    let auth = format!("Bearer {admin}");
    let hdr = [("authorization", auth.as_str())];
    let mut candidate = t.state.config();
    base_network(&mut candidate);
    let imported = t
        .json_req(
            Method::POST,
            "/api/v1/config/import",
            Some(serde_json::to_value(&candidate).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(imported.status, StatusCode::OK, "{}", imported.body);
    auth
}

fn pppoe(id: &str, device: &str) -> PppoeInterface {
    PppoeInterface {
        id: Id::parse(id).unwrap(),
        device: device.into(),
        parent: "em1".into(),
        description: String::new(),
        enabled: true,
        auth_proto: PppoeAuthProto::Pap,
        auth_name: "user@isp".into(),
        auth_key: Some("Pppoe-Auth-Secret".into()),
        peer_proto: Some(PppoeAuthProto::Chap),
        peer_name: "peer@isp".into(),
        peer_key: Some("Pppoe-Peer-Secret".into()),
        peer_flags: vec![PppoePeerFlag::Callin, PppoePeerFlag::Norechallenge],
        service: None,
        ac: None,
        mtu: Some(1492),
        ipv6_eui64: false,
        add_default_route: false,
        dial_on_demand: true,
        add_ipv6_default_route: true,
        rdomain: Some(1),
    }
}

fn tunnel(
    id: &str,
    device: &str,
    kind: TunnelKind,
    local: &str,
    remote: Option<&str>,
) -> TunnelInterface {
    TunnelInterface {
        id: Id::parse(id).unwrap(),
        device: device.into(),
        kind,
        description: String::new(),
        enabled: true,
        parent: None,
        local: local.parse().unwrap(),
        remote: remote.map(|v| v.parse().unwrap()),
        remote_port: None,
        vnetid: None,
        ttl: None,
        mtu: None,
        ipv4: Ipv4Config::none(),
        ipv6: Ipv6Config::none(),
        rdomain: None,
        tunneldomain: None,
        df: false,
        keepalive: None,
        rxprio: None,
        txprio: None,
        vnetflowid: false,
        endpoints: Vec::new(),
    }
}

async fn ui_post(
    t: &TestClient,
    cookie: &str,
    csrf: &str,
    path: &str,
    fields: &[(&str, &str)],
) -> common::Resp {
    let mut all: Vec<(&str, &str)> = vec![("_csrf", csrf)];
    all.extend_from_slice(fields);
    t.post_form(path, Some(cookie), &all).await
}

#[tokio::test]
async fn pppoe_api_redacts_and_preserves_auth_and_peer_keys() {
    let t = TestClient::new();
    let auth = setup(&t).await;
    let hdr = [("authorization", auth.as_str())];

    let mut item = pppoe("ppp1", "pppoe0");
    item.description = "WAN PPPoE".into();
    item.service = Some("svc".into());
    item.ac = Some("ac-1".into());
    item.auth_key = Some("Auth-Secret-Key".into());
    item.peer_key = Some("Peer-Secret-Key".into());

    let created = t
        .json_req(
            Method::POST,
            "/api/v1/pppoe",
            Some(serde_json::to_value(&item).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert!(!created.body.contains("Auth-Secret-Key"));
    assert!(!created.body.contains("Peer-Secret-Key"));
    let data = &created.json()["data"];
    assert_eq!(data["auth_key"], "<redacted>");
    assert_eq!(data["peer_key"], "<redacted>");
    assert_eq!(data["peer_proto"], "chap");
    assert_eq!(data["peer_name"], "peer@isp");
    assert_eq!(data["peer_flags"][0], "callin");
    assert_eq!(data["peer_flags"][1], "norechallenge");
    assert_eq!(data["dial_on_demand"], true);
    assert_eq!(data["add_ipv6_default_route"], true);
    assert_eq!(data["rdomain"], 1);

    let list = t.get("/api/v1/pppoe", &hdr).await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.json()["meta"]["count"], 1);
    assert!(!list.body.contains("Auth-Secret-Key"));
    assert!(!list.body.contains("Peer-Secret-Key"));
    assert_eq!(list.json()["data"][0]["auth_key"], "<redacted>");
    assert_eq!(list.json()["data"][0]["peer_key"], "<redacted>");

    let one = t.get("/api/v1/pppoe/ppp1", &hdr).await;
    assert_eq!(one.status, StatusCode::OK);
    assert!(!one.body.contains("Auth-Secret-Key"));
    assert!(!one.body.contains("Peer-Secret-Key"));
    assert_eq!(one.json()["data"]["auth_key"], "<redacted>");
    assert_eq!(one.json()["data"]["peer_key"], "<redacted>");

    // Placeholders preserve both stored keys on update.
    let mut updated = item.clone();
    updated.auth_key = Some("[redacted]".into());
    updated.peer_key = Some("<redacted>".into());
    updated.description = "Updated".into();
    updated.peer_flags = vec![PppoePeerFlag::Callin];
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/pppoe/ppp1",
            Some(serde_json::to_value(&updated).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(!r.body.contains("Auth-Secret-Key"));
    assert!(!r.body.contains("Peer-Secret-Key"));
    assert_eq!(r.json()["data"]["auth_key"], "<redacted>");
    assert_eq!(r.json()["data"]["peer_key"], "<redacted>");
    let stored = t.state.config().network.pppoe_interfaces[0].clone();
    assert_eq!(stored.auth_key.as_deref(), Some("Auth-Secret-Key"));
    assert_eq!(stored.peer_key.as_deref(), Some("Peer-Secret-Key"));
    assert_eq!(stored.description, "Updated");
    assert_eq!(stored.peer_flags, vec![PppoePeerFlag::Callin]);

    // New literal secrets replace both stored keys.
    let mut replaced = updated.clone();
    replaced.auth_key = Some("New-Auth-Secret".into());
    replaced.peer_key = Some("New-Peer-Secret".into());
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/pppoe/ppp1",
            Some(serde_json::to_value(&replaced).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(!r.body.contains("New-Auth-Secret"));
    assert!(!r.body.contains("New-Peer-Secret"));
    let stored = t.state.config().network.pppoe_interfaces[0].clone();
    assert_eq!(stored.auth_key.as_deref(), Some("New-Auth-Secret"));
    assert_eq!(stored.peer_key.as_deref(), Some("New-Peer-Secret"));

    // Placeholders preserve the newly replaced keys too.
    let mut preserved = replaced.clone();
    preserved.auth_key = Some("<redacted>".into());
    preserved.peer_key = Some("[redacted]".into());
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/pppoe/ppp1",
            Some(serde_json::to_value(&preserved).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let stored = t.state.config().network.pppoe_interfaces[0].clone();
    assert_eq!(stored.auth_key.as_deref(), Some("New-Auth-Secret"));
    assert_eq!(stored.peer_key.as_deref(), Some("New-Peer-Secret"));

    // New placeholders are rejected on create.
    let mut bad_auth = item.clone();
    bad_auth.id = Id::parse("ppp-bad-auth").unwrap();
    bad_auth.device = "pppoe8".into();
    bad_auth.auth_key = Some("<redacted>".into());
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/pppoe",
            Some(serde_json::to_value(&bad_auth).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let mut bad_peer = item.clone();
    bad_peer.id = Id::parse("ppp-bad-peer").unwrap();
    bad_peer.device = "pppoe9".into();
    bad_peer.peer_key = Some("[redacted]".into());
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/pppoe",
            Some(serde_json::to_value(&bad_peer).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);

    // Placeholder update is rejected when no key is stored for that field.
    let mut keyless = pppoe("ppp2", "pppoe1");
    keyless.auth_proto = PppoeAuthProto::None;
    keyless.auth_name = String::new();
    keyless.auth_key = None;
    keyless.peer_proto = None;
    keyless.peer_name = String::new();
    keyless.peer_key = None;
    keyless.peer_flags = Vec::new();
    let created = t
        .json_req(
            Method::POST,
            "/api/v1/pppoe",
            Some(serde_json::to_value(&keyless).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let mut bad_update = keyless.clone();
    bad_update.peer_key = Some("<redacted>".into());
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/pppoe/ppp2",
            Some(serde_json::to_value(&bad_update).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let mut bad_auth_update = keyless.clone();
    bad_auth_update.auth_key = Some("[redacted]".into());
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/pppoe/ppp2",
            Some(serde_json::to_value(&bad_auth_update).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_eq!(t.state.config().network.pppoe_interfaces[1].peer_key, None);

    // Validation errors surface as 422 and duplicates as 409.
    let mut invalid = pppoe("ppp3", "pppoe2");
    invalid.peer_proto = Some(PppoeAuthProto::Pap);
    invalid.peer_name = String::new();
    invalid.peer_key = None;
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/pppoe",
            Some(serde_json::to_value(&invalid).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.body);
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/pppoe",
            Some(serde_json::to_value(&item).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);

    // Delete redacts both keys in the response.
    let deleted = t
        .json_req(Method::DELETE, "/api/v1/pppoe/ppp1", None, &hdr)
        .await;
    assert_eq!(deleted.status, StatusCode::OK, "{}", deleted.body);
    assert!(!deleted.body.contains("New-Auth-Secret"));
    assert!(!deleted.body.contains("New-Peer-Secret"));
    assert_eq!(deleted.json()["data"]["item"]["auth_key"], "<redacted>");
    assert_eq!(deleted.json()["data"]["item"]["peer_key"], "<redacted>");
    assert_eq!(deleted.json()["data"]["deleted"], true);
}

#[tokio::test]
async fn pppoe_ui_adds_peer_options_and_never_renders_keys() {
    let t = TestClient::new();
    let _auth = setup(&t).await;
    let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
    let csrf = t.ui_csrf(&cookie).await;

    let page = t.get_cookie("/interfaces/pppoe", &cookie).await;
    assert_eq!(page.status, StatusCode::OK);
    for needle in [
        "name=\"peer_proto\"",
        "name=\"peer_name\"",
        "name=\"peer_key\"",
        "name=\"peer_flag_callin\"",
        "name=\"peer_flag_norechallenge\"",
        "name=\"dial_on_demand\"",
        "name=\"add_ipv6_default_route\"",
        "name=\"rdomain\"",
        "red (rdomain 1)",
        "peerflag",
        "link1",
    ] {
        assert!(page.body.contains(needle), "missing {needle}");
    }

    let resp = ui_post(
        &t,
        &cookie,
        &csrf,
        "/interfaces/pppoe",
        &[
            ("device", "pppoe0"),
            ("parent", "em1"),
            ("auth_proto", "pap"),
            ("auth_name", "user@isp"),
            ("auth_key", "Ui-Auth-Secret-2026"),
            ("peer_proto", "chap"),
            ("peer_name", "peer@isp"),
            ("peer_key", "Ui-Peer-Secret-2026"),
            ("peer_flag_callin", "1"),
            ("peer_flag_norechallenge", "1"),
            ("dial_on_demand", "1"),
            ("add_ipv6_default_route", "1"),
            ("rdomain", "1"),
            ("service", "svc"),
            ("ac", "ac1"),
            ("mtu", "1492"),
            ("ipv6_eui64", "1"),
            ("add_default_route", "1"),
            ("description", "UI PPPoE"),
            ("enabled", "1"),
        ],
    )
    .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);

    let stored = t.state.config().network.pppoe_interfaces[0].clone();
    assert_eq!(stored.device, "pppoe0");
    assert_eq!(stored.peer_proto, Some(PppoeAuthProto::Chap));
    assert_eq!(stored.peer_name, "peer@isp");
    assert_eq!(stored.peer_key.as_deref(), Some("Ui-Peer-Secret-2026"));
    assert_eq!(
        stored.peer_flags,
        vec![PppoePeerFlag::Callin, PppoePeerFlag::Norechallenge]
    );
    assert!(stored.dial_on_demand);
    assert!(stored.add_ipv6_default_route);
    assert_eq!(stored.rdomain, Some(1));
    assert_eq!(stored.auth_key.as_deref(), Some("Ui-Auth-Secret-2026"));
    assert_eq!(stored.mtu, Some(1492));

    let page = t.get_cookie("/interfaces/pppoe", &cookie).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.body.contains("Ui-Auth-Secret-2026"));
    assert!(!page.body.contains("Ui-Peer-Secret-2026"));
    for needle in [
        "pppoe0",
        "chap",
        "peer@isp",
        "callin",
        "norechallenge",
        "link1",
        "ipv6 default route",
        "stored",
    ] {
        assert!(page.body.contains(needle), "missing {needle}");
    }

    let api = t
        .get("/api/v1/pppoe", &[("authorization", _auth.as_str())])
        .await;
    assert_eq!(api.status, StatusCode::OK);
    assert!(!api.body.contains("Ui-Auth-Secret-2026"));
    assert!(!api.body.contains("Ui-Peer-Secret-2026"));
    assert_eq!(api.json()["data"][0]["auth_key"], "<redacted>");
    assert_eq!(api.json()["data"][0]["peer_key"], "<redacted>");

    // Redacted placeholders are rejected by the add form.
    let placeholder = ui_post(
        &t,
        &cookie,
        &csrf,
        "/interfaces/pppoe",
        &[
            ("device", "pppoe1"),
            ("parent", "em1"),
            ("auth_proto", "pap"),
            ("auth_name", "user"),
            ("auth_key", "secret"),
            ("peer_proto", "chap"),
            ("peer_name", "peer"),
            ("peer_key", "<redacted>"),
            ("enabled", "1"),
        ],
    )
    .await;
    assert_eq!(placeholder.status, StatusCode::BAD_REQUEST);
    let placeholder_auth = ui_post(
        &t,
        &cookie,
        &csrf,
        "/interfaces/pppoe",
        &[
            ("device", "pppoe1"),
            ("parent", "em1"),
            ("auth_proto", "pap"),
            ("auth_name", "user"),
            ("auth_key", "[redacted]"),
            ("enabled", "1"),
        ],
    )
    .await;
    assert_eq!(placeholder_auth.status, StatusCode::BAD_REQUEST);

    // Peer authentication without a peer name/key fails validation.
    let invalid = ui_post(
        &t,
        &cookie,
        &csrf,
        "/interfaces/pppoe",
        &[
            ("device", "pppoe1"),
            ("parent", "em1"),
            ("auth_proto", "pap"),
            ("auth_name", "user"),
            ("auth_key", "secret"),
            ("peer_proto", "pap"),
            ("enabled", "1"),
        ],
    )
    .await;
    assert_eq!(invalid.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(t.state.config().network.pppoe_interfaces.len(), 1);
}

#[tokio::test]
async fn tunnel_api_crud_all_kinds_and_options() {
    let t = TestClient::new();
    let auth = setup(&t).await;
    let hdr = [("authorization", auth.as_str())];

    let mut gif = tunnel(
        "t-gif",
        "gif0",
        TunnelKind::Gif,
        "192.168.1.1",
        Some("203.0.113.5"),
    );
    gif.description = "gif tunnel".into();
    gif.df = true;
    gif.rxprio = Some(TunnelPrio::Prio(0));
    gif.txprio = Some(TunnelPrio::Prio(7));
    gif.rdomain = Some(1);
    gif.tunneldomain = Some(2);

    let mut gre = tunnel(
        "t-gre",
        "gre0",
        TunnelKind::Gre,
        "192.168.1.1",
        Some("203.0.113.5"),
    );
    gre.description = "gre tunnel".into();
    gre.vnetid = Some(7);
    gre.df = true;
    gre.keepalive = Some(TunnelKeepalive {
        period: 10,
        count: 3,
    });
    gre.rxprio = Some(TunnelPrio::Outer);
    gre.txprio = Some(TunnelPrio::Payload);
    gre.vnetflowid = true;
    gre.rdomain = Some(1);
    gre.tunneldomain = Some(2);

    let mut mgre = tunnel("t-mgre", "mgre0", TunnelKind::Mgre, "192.168.1.1", None);
    mgre.description = "mgre tunnel".into();
    mgre.vnetid = Some(9);
    mgre.df = true;
    mgre.keepalive = Some(TunnelKeepalive {
        period: 5,
        count: 2,
    });
    mgre.rxprio = Some(TunnelPrio::Packet);

    let mut egre = tunnel(
        "t-egre",
        "egre0",
        TunnelKind::Egre,
        "192.168.1.1",
        Some("203.0.113.5"),
    );
    egre.description = "egre tunnel".into();
    egre.keepalive = Some(TunnelKeepalive {
        period: 7,
        count: 4,
    });
    egre.txprio = Some(TunnelPrio::Prio(2));
    egre.vnetflowid = true;

    let mut nvgre = tunnel(
        "t-nvgre",
        "nvgre0",
        TunnelKind::Nvgre,
        "192.168.1.1",
        Some("239.1.1.1"),
    );
    nvgre.parent = Some("em0".into());
    nvgre.vnetid = Some(42);
    nvgre.description = "nvgre tunnel".into();
    nvgre.keepalive = Some(TunnelKeepalive {
        period: 10,
        count: 3,
    });
    nvgre.df = true;
    nvgre.rdomain = Some(1);

    let mut vxlan_p2p = tunnel(
        "t-vxlan-p2p",
        "vxlan0",
        TunnelKind::Vxlan,
        "192.168.1.1",
        Some("203.0.113.5"),
    );
    vxlan_p2p.remote_port = Some(4789);
    vxlan_p2p.vnetid = Some(42);
    vxlan_p2p.description = "vxlan p2p".into();
    vxlan_p2p.df = true;
    vxlan_p2p.rxprio = Some(TunnelPrio::Prio(3));
    vxlan_p2p.txprio = Some(TunnelPrio::Packet);
    vxlan_p2p.vnetflowid = true;
    vxlan_p2p.rdomain = Some(1);
    vxlan_p2p.tunneldomain = Some(2);

    let mut vxlan_learning = tunnel(
        "t-vxlan-learn",
        "vxlan1",
        TunnelKind::Vxlan,
        "192.168.1.1",
        Some("239.1.1.1"),
    );
    vxlan_learning.parent = Some("em0".into());
    vxlan_learning.vnetid = Some(100);
    vxlan_learning.description = "vxlan learning".into();

    let mut vxlan_endpoint = tunnel(
        "t-vxlan-endpoint",
        "vxlan2",
        TunnelKind::Vxlan,
        "192.168.1.1",
        None,
    );
    vxlan_endpoint.vnetid = Some(200);
    vxlan_endpoint.description = "vxlan endpoint".into();
    vxlan_endpoint.ipv4 = Ipv4Config::static_address("10.10.0.1".parse().unwrap(), 24);
    vxlan_endpoint.df = true;
    vxlan_endpoint.rxprio = Some(TunnelPrio::Payload);
    vxlan_endpoint.txprio = Some(TunnelPrio::Prio(7));
    vxlan_endpoint.vnetflowid = true;
    vxlan_endpoint.rdomain = Some(1);
    vxlan_endpoint.tunneldomain = Some(2);
    vxlan_endpoint.endpoints = vec![
        VxlanEndpoint {
            dest_address: "203.0.113.20".parse().unwrap(),
            dest_mac: "02:00:00:00:00:20".into(),
        },
        VxlanEndpoint {
            dest_address: "203.0.113.21".parse().unwrap(),
            dest_mac: "02:00:00:00:00:21".into(),
        },
    ];

    let all = [
        gif.clone(),
        gre.clone(),
        mgre.clone(),
        egre.clone(),
        nvgre.clone(),
        vxlan_p2p.clone(),
        vxlan_learning.clone(),
        vxlan_endpoint.clone(),
    ];
    for item in &all {
        let r = t
            .json_req(
                Method::POST,
                "/api/v1/tunnels",
                Some(serde_json::to_value(item).unwrap()),
                &hdr,
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}: {}", item.device, r.body);
        assert_eq!(r.json()["data"]["device"], item.device);
    }

    let list = t.get("/api/v1/tunnels", &hdr).await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.json()["meta"]["count"], all.len());
    let data = list.json()["data"].as_array().unwrap().clone();
    let by_device = |device: &str| {
        data.iter()
            .find(|v| v["device"] == device)
            .cloned()
            .unwrap_or_else(|| panic!("missing device {device}"))
    };
    let gif_j = by_device("gif0");
    assert_eq!(gif_j["kind"], "gif");
    assert_eq!(gif_j["df"], true);
    assert_eq!(gif_j["rxprio"], 0);
    assert_eq!(gif_j["txprio"], 7);
    assert_eq!(gif_j["rdomain"], 1);
    assert_eq!(gif_j["tunneldomain"], 2);
    let gre_j = by_device("gre0");
    assert_eq!(gre_j["keepalive"]["period"], 10);
    assert_eq!(gre_j["keepalive"]["count"], 3);
    assert_eq!(gre_j["rxprio"], "outer");
    assert_eq!(gre_j["txprio"], "payload");
    assert_eq!(gre_j["vnetflowid"], true);
    let mgre_j = by_device("mgre0");
    assert_eq!(mgre_j["kind"], "mgre");
    assert!(mgre_j["remote"].is_null());
    assert_eq!(mgre_j["keepalive"]["period"], 5);
    let egre_j = by_device("egre0");
    assert_eq!(egre_j["kind"], "egre");
    assert_eq!(egre_j["txprio"], 2);
    let nvgre_j = by_device("nvgre0");
    assert_eq!(nvgre_j["kind"], "nvgre");
    assert_eq!(nvgre_j["parent"], "em0");
    assert_eq!(nvgre_j["vnetid"], 42);
    let p2p_j = by_device("vxlan0");
    assert_eq!(p2p_j["remote_port"], 4789);
    assert_eq!(p2p_j["rxprio"], 3);
    assert_eq!(p2p_j["txprio"], "packet");
    let learn_j = by_device("vxlan1");
    assert_eq!(learn_j["parent"], "em0");
    assert_eq!(learn_j["vnetid"], 100);
    let endpoint_j = by_device("vxlan2");
    assert!(endpoint_j["remote"].is_null());
    assert_eq!(endpoint_j["endpoints"][0]["dest_address"], "203.0.113.20");
    assert_eq!(endpoint_j["endpoints"][0]["dest_mac"], "02:00:00:00:00:20");
    assert_eq!(endpoint_j["endpoints"][1]["dest_mac"], "02:00:00:00:00:21");
    assert_eq!(endpoint_j["rxprio"], "payload");
    assert_eq!(endpoint_j["txprio"], 7);
    assert_eq!(endpoint_j["ipv4"]["mode"], "static");

    let one = t.get("/api/v1/tunnels/t-vxlan-endpoint", &hdr).await;
    assert_eq!(one.status, StatusCode::OK);
    assert_eq!(one.json()["data"]["endpoints"].as_array().unwrap().len(), 2);

    // Update an existing tunnel and reject mismatched path keys.
    let mut changed = gre.clone();
    changed.description = "gre updated".into();
    changed.keepalive = Some(TunnelKeepalive {
        period: 11,
        count: 4,
    });
    changed.txprio = Some(TunnelPrio::Prio(2));
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/tunnels/t-gre",
            Some(serde_json::to_value(&changed).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["data"]["description"], "gre updated");
    assert_eq!(r.json()["data"]["keepalive"]["count"], 4);
    let stored = t
        .state
        .config()
        .network
        .tunnels
        .iter()
        .find(|x| x.id.as_str() == "t-gre")
        .cloned()
        .unwrap();
    assert_eq!(stored.description, "gre updated");
    assert_eq!(stored.txprio, Some(TunnelPrio::Prio(2)));

    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/tunnels/t-gre",
            Some(serde_json::to_value(&gif).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);

    let duplicate = t
        .json_req(
            Method::POST,
            "/api/v1/tunnels",
            Some(serde_json::to_value(&gif).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT, "{}", duplicate.body);

    // Invalid combinations are rejected with 422.
    let invalid_cases: Vec<(&str, TunnelInterface)> = vec![
        ("vxlan p2p parent", {
            let mut bad = vxlan_p2p.clone();
            bad.id = Id::parse("bad-vxlan-parent").unwrap();
            bad.device = "vxlan8".into();
            bad.parent = Some("em0".into());
            bad
        }),
        ("vxlan p2p endpoints", {
            let mut bad = vxlan_p2p.clone();
            bad.id = Id::parse("bad-vxlan-endpoints").unwrap();
            bad.device = "vxlan9".into();
            bad.endpoints = vxlan_endpoint.endpoints.clone();
            bad
        }),
        ("vxlan endpoint remote_port", {
            let mut bad = vxlan_endpoint.clone();
            bad.id = Id::parse("bad-vxlan-port").unwrap();
            bad.device = "vxlan7".into();
            bad.remote_port = Some(4789);
            bad
        }),
        ("vxlan endpoint bad mac", {
            let mut bad = vxlan_endpoint.clone();
            bad.id = Id::parse("bad-vxlan-mac").unwrap();
            bad.device = "vxlan6".into();
            bad.endpoints[0].dest_mac = "not-a-mac".into();
            bad
        }),
        ("nvgre without parent", {
            let mut bad = nvgre.clone();
            bad.id = Id::parse("bad-nvgre-parent").unwrap();
            bad.device = "nvgre8".into();
            bad.parent = None;
            bad
        }),
        ("nvgre without vnetid", {
            let mut bad = nvgre.clone();
            bad.id = Id::parse("bad-nvgre-vnetid").unwrap();
            bad.device = "nvgre9".into();
            bad.vnetid = None;
            bad
        }),
        ("nvgre unicast remote", {
            let mut bad = nvgre.clone();
            bad.id = Id::parse("bad-nvgre-remote").unwrap();
            bad.device = "nvgre7".into();
            bad.remote = Some("203.0.113.5".parse().unwrap());
            bad
        }),
        ("gif keepalive", {
            let mut bad = gif.clone();
            bad.id = Id::parse("bad-gif-keepalive").unwrap();
            bad.device = "gif8".into();
            bad.keepalive = Some(TunnelKeepalive {
                period: 10,
                count: 3,
            });
            bad
        }),
        ("gif vnetflowid", {
            let mut bad = gif.clone();
            bad.id = Id::parse("bad-gif-flow").unwrap();
            bad.device = "gif9".into();
            bad.vnetflowid = true;
            bad
        }),
        ("gif vnetid", {
            let mut bad = gif.clone();
            bad.id = Id::parse("bad-gif-vnetid").unwrap();
            bad.device = "gif7".into();
            bad.vnetid = Some(5);
            bad
        }),
        ("gre txprio outer", {
            let mut bad = gre.clone();
            bad.id = Id::parse("bad-gre-txprio").unwrap();
            bad.device = "gre8".into();
            bad.txprio = Some(TunnelPrio::Outer);
            bad
        }),
        ("mgre with remote", {
            let mut bad = mgre.clone();
            bad.id = Id::parse("bad-mgre-remote").unwrap();
            bad.device = "mgre8".into();
            bad.remote = Some("203.0.113.5".parse().unwrap());
            bad
        }),
        ("unknown rdomain", {
            let mut bad = vxlan_p2p.clone();
            bad.id = Id::parse("bad-vxlan-rdomain").unwrap();
            bad.device = "vxlan5".into();
            bad.rdomain = Some(99);
            bad
        }),
    ];
    for (label, bad) in invalid_cases {
        let r = t
            .json_req(
                Method::POST,
                "/api/v1/tunnels",
                Some(serde_json::to_value(&bad).unwrap()),
                &hdr,
            )
            .await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{label}: {}",
            r.body
        );
    }

    let deleted = t
        .json_req(Method::DELETE, "/api/v1/tunnels/t-gif", None, &hdr)
        .await;
    assert_eq!(deleted.status, StatusCode::OK, "{}", deleted.body);
    assert_eq!(deleted.json()["data"]["deleted"], true);
    assert_eq!(deleted.json()["data"]["item"]["device"], "gif0");
    let missing = t
        .json_req(Method::DELETE, "/api/v1/tunnels/t-gif", None, &hdr)
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    let list = t.get("/api/v1/tunnels", &hdr).await;
    assert_eq!(list.json()["meta"]["count"], all.len() - 1);
}

#[tokio::test]
async fn tunnel_ui_adds_every_kind_and_renders_summary() {
    let t = TestClient::new();
    let _auth = setup(&t).await;
    let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
    let csrf = t.ui_csrf(&cookie).await;

    let page = t.get_cookie("/interfaces/tunnels", &cookie).await;
    assert_eq!(page.status, StatusCode::OK);
    for needle in [
        "name=\"kind\"",
        "value=\"mgre\"",
        "value=\"egre\"",
        "value=\"nvgre\"",
        "name=\"rdomain\"",
        "name=\"tunneldomain\"",
        "name=\"keepalive_period\"",
        "name=\"keepalive_count\"",
        "name=\"rxprio\"",
        "name=\"txprio\"",
        "name=\"df\"",
        "name=\"vnetflowid\"",
        "name=\"endpoints\"",
        "red (rdomain 1)",
        "blue (rdomain 2)",
        "tunneldf",
        "endpoint",
    ] {
        assert!(page.body.contains(needle), "missing {needle}");
    }

    let common_fields: &[(&str, &str)] = &[
        ("enabled", "1"),
        ("ipv4_mode", "none"),
        ("ipv6_mode", "none"),
    ];
    let forms: Vec<(&str, Vec<(&str, &str)>)> = vec![
        (
            "gif0",
            vec![
                ("kind", "gif"),
                ("device", "gif0"),
                ("local", "192.168.1.1"),
                ("remote", "203.0.113.5"),
                ("rdomain", "1"),
                ("tunneldomain", "2"),
                ("rxprio", "3"),
                ("txprio", "packet"),
                ("df", "1"),
                ("description", "UI gif"),
            ],
        ),
        (
            "gre0",
            vec![
                ("kind", "gre"),
                ("device", "gre0"),
                ("local", "192.168.1.1"),
                ("remote", "203.0.113.5"),
                ("keepalive_period", "10"),
                ("keepalive_count", "3"),
                ("rxprio", "outer"),
                ("txprio", "payload"),
                ("df", "1"),
                ("vnetflowid", "1"),
                ("description", "UI gre"),
            ],
        ),
        (
            "mgre0",
            vec![
                ("kind", "mgre"),
                ("device", "mgre0"),
                ("local", "192.168.1.1"),
                ("keepalive_period", "5"),
                ("keepalive_count", "2"),
                ("rxprio", "packet"),
                ("description", "UI mgre"),
            ],
        ),
        (
            "egre0",
            vec![
                ("kind", "egre"),
                ("device", "egre0"),
                ("local", "192.168.1.1"),
                ("remote", "203.0.113.5"),
                ("keepalive_period", "7"),
                ("keepalive_count", "4"),
                ("txprio", "4"),
                ("description", "UI egre"),
            ],
        ),
        (
            "nvgre0",
            vec![
                ("kind", "nvgre"),
                ("device", "nvgre0"),
                ("parent", "em0"),
                ("local", "192.168.1.1"),
                ("remote", "239.1.1.1"),
                ("vnetid", "42"),
                ("keepalive_period", "10"),
                ("keepalive_count", "3"),
                ("description", "UI nvgre"),
            ],
        ),
        (
            "vxlan0",
            vec![
                ("kind", "vxlan"),
                ("device", "vxlan0"),
                ("local", "192.168.1.1"),
                ("remote", "203.0.113.5"),
                ("remote_port", "4789"),
                ("vnetid", "42"),
                ("rxprio", "0"),
                ("txprio", "7"),
                ("df", "1"),
                ("vnetflowid", "1"),
                ("description", "UI vxlan p2p"),
            ],
        ),
        (
            "vxlan1",
            vec![
                ("kind", "vxlan"),
                ("device", "vxlan1"),
                ("parent", "em0"),
                ("local", "192.168.1.1"),
                ("remote", "239.1.1.1"),
                ("vnetid", "100"),
                ("description", "UI vxlan learning"),
            ],
        ),
        (
            "vxlan2",
            vec![
                ("kind", "vxlan"),
                ("device", "vxlan2"),
                ("local", "192.168.1.1"),
                ("vnetid", "200"),
                (
                    "endpoints",
                    "203.0.113.20 02:00:00:00:00:20\n203.0.113.21 02:00:00:00:00:21",
                ),
                ("ipv4_mode", "static"),
                ("ipv4_address", "10.10.0.1"),
                ("ipv4_subnet_bits", "24"),
                ("ipv6_mode", "none"),
                ("description", "UI vxlan endpoint"),
            ],
        ),
    ];
    for (device, fields) in &forms {
        let mut all = fields.clone();
        if all.iter().any(|(k, _)| *k == "ipv4_mode") {
            if !all.iter().any(|(k, _)| *k == "enabled") {
                all.push(("enabled", "1"));
            }
        } else {
            all.extend_from_slice(common_fields);
        }
        let resp = ui_post(&t, &cookie, &csrf, "/interfaces/tunnels", &all).await;
        assert_eq!(
            resp.status,
            StatusCode::SEE_OTHER,
            "{device}: {}",
            resp.body
        );
    }

    let cfg = t.state.config();
    assert_eq!(cfg.network.tunnels.len(), 8);
    let find = |device: &str| {
        cfg.network
            .tunnels
            .iter()
            .find(|x| x.device == device)
            .cloned()
            .unwrap_or_else(|| panic!("missing {device}"))
    };
    let gif = find("gif0");
    assert_eq!(gif.kind, TunnelKind::Gif);
    assert_eq!(gif.rxprio, Some(TunnelPrio::Prio(3)));
    assert_eq!(gif.txprio, Some(TunnelPrio::Packet));
    assert!(gif.df);
    assert_eq!(gif.rdomain, Some(1));
    assert_eq!(gif.tunneldomain, Some(2));
    let gre = find("gre0");
    assert_eq!(
        gre.keepalive,
        Some(TunnelKeepalive {
            period: 10,
            count: 3
        })
    );
    assert_eq!(gre.rxprio, Some(TunnelPrio::Outer));
    assert_eq!(gre.txprio, Some(TunnelPrio::Payload));
    assert!(gre.vnetflowid && gre.df);
    let mgre = find("mgre0");
    assert_eq!(mgre.kind, TunnelKind::Mgre);
    assert_eq!(mgre.remote, None);
    let egre = find("egre0");
    assert_eq!(egre.kind, TunnelKind::Egre);
    assert_eq!(egre.txprio, Some(TunnelPrio::Prio(4)));
    let nvgre = find("nvgre0");
    assert_eq!(nvgre.kind, TunnelKind::Nvgre);
    assert_eq!(nvgre.parent.as_deref(), Some("em0"));
    assert_eq!(nvgre.remote, Some("239.1.1.1".parse().unwrap()));
    assert_eq!(nvgre.vnetid, Some(42));
    let p2p = find("vxlan0");
    assert_eq!(p2p.remote_port, Some(4789));
    assert_eq!(p2p.rxprio, Some(TunnelPrio::Prio(0)));
    assert_eq!(p2p.txprio, Some(TunnelPrio::Prio(7)));
    let learning = find("vxlan1");
    assert_eq!(learning.parent.as_deref(), Some("em0"));
    assert_eq!(learning.remote, Some("239.1.1.1".parse().unwrap()));
    let endpoint = find("vxlan2");
    assert_eq!(endpoint.remote, None);
    assert_eq!(endpoint.endpoints.len(), 2);
    assert_eq!(endpoint.endpoints[1].dest_mac, "02:00:00:00:00:21");
    assert_eq!(endpoint.ipv4.mode, Ipv4Mode::Static);
    assert_eq!(endpoint.ipv4.address, Some("10.10.0.1".parse().unwrap()));
    assert_eq!(endpoint.ipv4.subnet_bits, Some(24));

    let page = t.get_cookie("/interfaces/tunnels", &cookie).await;
    assert_eq!(page.status, StatusCode::OK);
    for needle in [
        "vxlan0",
        "vxlan1",
        "vxlan2",
        "gre0",
        "mgre0",
        "egre0",
        "nvgre0",
        "learning",
        "p2p",
        "endpoint",
        "2 endpoints",
        "10s x3",
        "rx outer",
        "tx payload",
        "df",
        "vnetflowid",
    ] {
        assert!(page.body.contains(needle), "missing {needle}");
    }

    // Malformed forms are rejected without mutation.
    let before = t.state.config().network.tunnels.len();
    let partial_keepalive = ui_post(
        &t,
        &cookie,
        &csrf,
        "/interfaces/tunnels",
        &[
            ("kind", "gre"),
            ("device", "gre8"),
            ("local", "192.168.1.1"),
            ("remote", "203.0.113.5"),
            ("keepalive_period", "10"),
            ("enabled", "1"),
        ],
    )
    .await;
    assert_eq!(partial_keepalive.status, StatusCode::BAD_REQUEST);
    let bad_endpoint = ui_post(
        &t,
        &cookie,
        &csrf,
        "/interfaces/tunnels",
        &[
            ("kind", "vxlan"),
            ("device", "vxlan8"),
            ("local", "192.168.1.1"),
            ("endpoints", "203.0.113.20"),
            ("enabled", "1"),
        ],
    )
    .await;
    assert_eq!(bad_endpoint.status, StatusCode::BAD_REQUEST);
    let bad_prio = ui_post(
        &t,
        &cookie,
        &csrf,
        "/interfaces/tunnels",
        &[
            ("kind", "gre"),
            ("device", "gre9"),
            ("local", "192.168.1.1"),
            ("remote", "203.0.113.5"),
            ("rxprio", "9"),
            ("enabled", "1"),
        ],
    )
    .await;
    assert_eq!(bad_prio.status, StatusCode::BAD_REQUEST);
    let bad_kind = ui_post(
        &t,
        &cookie,
        &csrf,
        "/interfaces/tunnels",
        &[
            ("kind", "bogus"),
            ("device", "bogus0"),
            ("local", "192.168.1.1"),
            ("remote", "203.0.113.5"),
            ("enabled", "1"),
        ],
    )
    .await;
    assert_eq!(bad_kind.status, StatusCode::BAD_REQUEST);
    let invalid_combo = ui_post(
        &t,
        &cookie,
        &csrf,
        "/interfaces/tunnels",
        &[
            ("kind", "vxlan"),
            ("device", "vxlan9"),
            ("parent", "em0"),
            ("local", "192.168.1.1"),
            ("remote", "203.0.113.5"),
            ("enabled", "1"),
        ],
    )
    .await;
    assert_eq!(invalid_combo.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(t.state.config().network.tunnels.len(), before);

    // UI delete works and missing IDs return 404.
    let id = t.state.config().network.tunnels[0].id.to_string();
    let resp = ui_post(
        &t,
        &cookie,
        &csrf,
        &format!("/interfaces/tunnels/{id}/delete"),
        &[],
    )
    .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert_eq!(t.state.config().network.tunnels.len(), before - 1);
    let missing = ui_post(
        &t,
        &cookie,
        &csrf,
        &format!("/interfaces/tunnels/{id}/delete"),
        &[],
    )
    .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn ha_pfsync_settings_status_parse_and_anchor() {
    let t = TestClient::new();
    let auth = setup(&t).await;
    let hdr = [("authorization", auth.as_str())];
    let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
    let csrf = t.ui_csrf(&cookie).await;

    let page = t.get_cookie("/interfaces/ha", &cookie).await;
    assert_eq!(page.status, StatusCode::OK);
    for needle in [
        "name=\"pfsync_syncdev\"",
        "name=\"pfsync_syncpeer\"",
        "name=\"pfsync_defer\"",
        "name=\"pfsync_maxupd\"",
        "proto pfsync",
        "no-sync",
        "maxupd",
    ] {
        assert!(page.body.contains(needle), "missing {needle}");
    }

    let resp = ui_post(
        &t,
        &cookie,
        &csrf,
        "/interfaces/ha/settings",
        &[
            ("enabled", "1"),
            ("preempt", "1"),
            ("pfsync_enabled", "1"),
            ("pfsync_device", "pfsync0"),
            ("pfsync_syncdev", "em1"),
            ("pfsync_syncpeer", "203.0.113.9"),
            ("pfsync_defer", "1"),
            ("pfsync_maxupd", "5"),
            ("pfsync_description", "sync link"),
            ("config_sync_timeout_secs", "15"),
        ],
    )
    .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);

    let cfg = t.state.config();
    let ha = cfg.ha.clone();
    assert!(ha.enabled && ha.preempt);
    assert!(ha.pfsync.enabled && ha.pfsync.defer);
    assert_eq!(ha.pfsync.device, "pfsync0");
    assert_eq!(ha.pfsync.syncdev.as_deref(), Some("em1"));
    assert_eq!(ha.pfsync.syncpeer, Some("203.0.113.9".parse().unwrap()));
    assert_eq!(ha.pfsync.maxupd, Some(5));
    assert_eq!(ha.pfsync.description, "sync link");

    let api = t.get("/api/v1/ha", &hdr).await;
    assert_eq!(api.status, StatusCode::OK);
    assert_eq!(api.json()["data"]["pfsync"]["maxupd"], 5);
    assert_eq!(api.json()["data"]["pfsync"]["syncdev"], "em1");
    assert_eq!(api.json()["data"]["pfsync"]["syncpeer"], "203.0.113.9");
    assert_eq!(api.json()["data"]["pfsync"]["defer"], true);

    let rendered = t.state.registry.render_all(&cfg).unwrap();
    let anchor = rendered
        .artifacts
        .iter()
        .find(|a| String::from_utf8_lossy(&a.content).contains("proto pfsync"))
        .expect("HA anchor with pfsync rule");
    let anchor_text = String::from_utf8_lossy(&anchor.content);
    assert!(
        anchor_text.contains("pass quick on em1 proto pfsync keep state (no-sync)"),
        "{anchor_text}"
    );
    let hostname = rendered
        .artifacts
        .iter()
        .find(|a| a.path == "etc/hostname.pfsync0")
        .expect("pfsync hostname artifact");
    let hostname_text = String::from_utf8_lossy(&hostname.content);
    assert!(hostname_text.contains("syncdev em1"), "{hostname_text}");
    assert!(hostname_text.contains("defer"), "{hostname_text}");
    assert!(hostname_text.contains("maxupd 5"), "{hostname_text}");
    assert!(
        hostname_text.contains("syncpeer 203.0.113.9"),
        "{hostname_text}"
    );

    t.mock.push_stdout(
        "carp0: flags=8802<BROADCAST,SIMPLEX,MULTICAST> mtu 1500\n\tcarp: MASTER carpdev em0 vhid 10 advbase 1 advskew 0\npfsync0: flags=41<UP,RUNNING> mtu 1500\n\tsyncdev: em1 defer maxupd: 5 syncpeer: 203.0.113.9\n",
    );
    let page = t.get_cookie("/interfaces/ha", &cookie).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("pfsync0"));
    assert!(page.body.contains("em1"));
    assert!(page.body.contains("203.0.113.9"));
    assert!(page.body.contains("<td class=\"mono\">5</td>"));
    assert!(page.body.contains("defer"));

    t.mock.push_stdout(
        "pfsync0: flags=41<UP,RUNNING> mtu 1500\n\tsyncdev: em1 defer maxupd: 5 syncpeer: 203.0.113.9\n",
    );
    let status = t.get("/api/v1/ha/status", &hdr).await;
    assert_eq!(status.status, StatusCode::OK, "{}", status.body);
    let j = status.json();
    assert_eq!(j["data"]["pfsync"][0]["interface"], "pfsync0");
    assert_eq!(j["data"]["pfsync"][0]["syncdev"], "em1");
    assert_eq!(j["data"]["pfsync"][0]["syncpeer"], "203.0.113.9");
    assert_eq!(j["data"]["pfsync"][0]["defer"], true);
    assert_eq!(j["data"]["pfsync"][0]["maxupd"], 5);
}

#[tokio::test]
async fn viewer_cannot_write_pppoe_tunnels_or_ha() {
    let t = TestClient::new();
    let auth = setup(&t).await;
    let admin_hdr = [("authorization", auth.as_str())];
    // Seed one item of each kind so viewer update/delete paths hit auth first.
    let seeded_pppoe = pppoe("ppp-view", "pppoe0");
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/pppoe",
            Some(serde_json::to_value(&seeded_pppoe).unwrap()),
            &admin_hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let seeded_tunnel = tunnel(
        "t-view",
        "gif0",
        TunnelKind::Gif,
        "192.168.1.1",
        Some("203.0.113.5"),
    );
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/tunnels",
            Some(serde_json::to_value(&seeded_tunnel).unwrap()),
            &admin_hdr,
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);

    let viewer = t.create_token("viewer").await;
    let vauth = format!("Bearer {viewer}");
    let vhdr = [("authorization", vauth.as_str())];
    for path in [
        "/api/v1/pppoe",
        "/api/v1/tunnels",
        "/api/v1/ha",
        "/api/v1/ha/status",
    ] {
        let r = t.get(path, &vhdr).await;
        assert_eq!(r.status, StatusCode::OK, "viewer GET {path}: {}", r.body);
    }
    let pppoe_body = serde_json::to_value(&seeded_pppoe).unwrap();
    let tunnel_body = serde_json::to_value(&seeded_tunnel).unwrap();
    let ha_body = serde_json::to_value(&t.state.config().ha).unwrap();
    for (method, path, body) in [
        (Method::POST, "/api/v1/pppoe", Some(pppoe_body.clone())),
        (
            Method::PUT,
            "/api/v1/pppoe/ppp-view",
            Some(pppoe_body.clone()),
        ),
        (Method::DELETE, "/api/v1/pppoe/ppp-view", None),
        (Method::POST, "/api/v1/tunnels", Some(tunnel_body.clone())),
        (
            Method::PUT,
            "/api/v1/tunnels/t-view",
            Some(tunnel_body.clone()),
        ),
        (Method::DELETE, "/api/v1/tunnels/t-view", None),
        (Method::PUT, "/api/v1/ha", Some(ha_body.clone())),
        (Method::POST, "/api/v1/ha/sync-now", None),
    ] {
        let r = t.json_req(method.clone(), path, body, &vhdr).await;
        assert_eq!(
            r.status,
            StatusCode::FORBIDDEN,
            "viewer {method} {path}: {}",
            r.body
        );
    }

    // UI viewer cannot submit write forms either.
    let viewer_user = common::make_user(
        &t.hasher,
        "viewer",
        "Viewer-Strong-Passw0rd#5",
        Role::Viewer,
    );
    t.state
        .mutate_config("test", "user.create", "viewer", None, |cfg| {
            cfg.users.push(viewer_user);
            Ok(())
        })
        .unwrap();
    let vc = t.ui_login("viewer", "Viewer-Strong-Passw0rd#5").await;
    let vcsrf = t.ui_csrf(&vc).await;
    let before = t.state.config();
    let pppoe_form = ui_post(
        &t,
        &vc,
        &vcsrf,
        "/interfaces/pppoe",
        &[
            ("device", "pppoe9"),
            ("parent", "em1"),
            ("auth_proto", "none"),
            ("enabled", "1"),
        ],
    )
    .await;
    assert_eq!(pppoe_form.status, StatusCode::FORBIDDEN);
    let tunnel_form = ui_post(
        &t,
        &vc,
        &vcsrf,
        "/interfaces/tunnels",
        &[
            ("kind", "gre"),
            ("device", "gre9"),
            ("local", "192.168.1.1"),
            ("remote", "203.0.113.5"),
            ("enabled", "1"),
        ],
    )
    .await;
    assert_eq!(tunnel_form.status, StatusCode::FORBIDDEN);
    let ha_form = ui_post(
        &t,
        &vc,
        &vcsrf,
        "/interfaces/ha/settings",
        &[
            ("enabled", "1"),
            ("pfsync_enabled", "1"),
            ("pfsync_device", "pfsync0"),
        ],
    )
    .await;
    assert_eq!(ha_form.status, StatusCode::FORBIDDEN);
    assert_eq!(t.state.config(), before);
}
