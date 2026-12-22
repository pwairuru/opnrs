mod common;

use axum::http::StatusCode;
use common::{extract_meta_csrf, TestClient, ADMIN_PASSWORD};
use opnrs_services::dvmrp::DvmrpInterface;
use opnrs_services::ldp::LdpTransportPreference;
use opnrs_services::mrouted::{MroutedInterface, MroutedTunnel};
use opnrs_services::rip::{RipFamily, RipInterface};
use opnrs_services::routing::OspfAddressFamily;
use std::net::Ipv4Addr;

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

    async fn add_iface(&self, name: &str) -> common::Resp {
        let fields = [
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
        ];
        self.post("/interfaces/assignments", &fields).await
    }
}

fn assert_created(resp: &common::Resp) {
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "unexpected response: {}",
        &resp.body[..resp.body.len().min(500)]
    );
}

#[tokio::test]
async fn ui_extra_routing_pages_render() {
    let ui = Ui::admin().await;
    for (path, marker) in [
        ("/routing/rip", "RIP Global Settings"),
        ("/routing/eigrp", "EIGRP Global Settings"),
        ("/routing/ldp", "LDP Global Settings"),
        ("/routing/dvmrp", "DVMRP Global Settings"),
        ("/routing/mrouted", "mrouted Global Settings"),
        ("/routing/ospf", "Enable OSPF (ospfd/ospf6d)"),
    ] {
        let page = ui.get(path).await;
        assert_eq!(page.status, StatusCode::OK, "{path}");
        assert!(page.body.contains(marker), "{path} missing {marker}");
        assert!(page.body.contains("_csrf"), "{path} missing csrf input");
    }
    let rip = ui.get("/routing/rip").await;
    assert!(rip.body.contains("route6d"));
    let dvmrp = ui.get("/routing/dvmrp").await;
    assert!(dvmrp.body.contains("multicast"));
    let ospf = ui.get("/routing/ospf").await;
    assert!(ospf.body.contains("Add OSPF Area"));
    assert!(ospf.body.contains("Enable OSPF (ospfd/ospf6d)"));
}

#[tokio::test]
async fn ui_rip_settings_and_interfaces_flow() {
    let ui = Ui::admin().await;
    assert_created(&ui.add_iface("em0").await);
    assert_created(&ui.add_iface("em1").await);
    assert_created(&ui.add_iface("em2").await);

    // Enabling with no interfaces is rejected by validation.
    let no_ifaces = ui
        .post(
            "/routing/rip/settings",
            &[
                ("enabled", "1"),
                ("fib_update", "1"),
                ("redistribute_connected", "1"),
                ("split_horizon", "1"),
                ("ipv6_advertise_statics", "1"),
                ("ipv6_ignore_interfaces", ""),
            ],
        )
        .await;
    assert_eq!(no_ifaces.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(no_ifaces.body.contains("Error 422"));

    let settings = [
        ("enabled", ""),
        ("fib_update", "1"),
        ("redistribute_connected", "1"),
        ("split_horizon", ""),
        ("ipv6_advertise_statics", "1"),
        ("ipv6_log_updates", "1"),
        ("ipv6_ignore_interfaces", "em2\n"),
    ];
    let resp = ui.post("/routing/rip/settings", &settings).await;
    assert_created(&resp);
    let r = ui.t.state.config().rip;
    assert!(!r.enabled);
    assert!(r.fib_update);
    assert!(r.redistribute_connected);
    assert!(!r.split_horizon);
    assert!(r.ipv6_advertise_statics);
    assert!(r.ipv6_log_updates);
    assert_eq!(r.ipv6_ignore_interfaces, vec!["em2"]);

    // Add IPv4 interface with cost.
    let resp = ui
        .post(
            "/routing/rip/interfaces",
            &[("name", "em0"), ("family", "inet"), ("cost", "5")],
        )
        .await;
    assert_created(&resp);
    assert_eq!(
        ui.t.state.config().rip.interfaces,
        vec![RipInterface {
            name: "em0".into(),
            family: RipFamily::Inet,
            cost: Some(5),
        }]
    );

    // Add IPv6 interface.
    let resp = ui
        .post(
            "/routing/rip/interfaces",
            &[("name", "em1"), ("family", "inet6"), ("cost", "")],
        )
        .await;
    assert_created(&resp);
    let cfg = ui.t.state.config();
    assert_eq!(cfg.rip.interfaces.len(), 2);
    assert_eq!(cfg.rip.interfaces[1].family, RipFamily::Inet6);
    assert_eq!(cfg.rip.interfaces[1].cost, None);

    // Invalid family and invalid cost number are parse errors.
    let bad_family = ui
        .post(
            "/routing/rip/interfaces",
            &[("name", "em2"), ("family", "ipx"), ("cost", "")],
        )
        .await;
    assert_eq!(bad_family.status, StatusCode::BAD_REQUEST);
    let bad_cost = ui
        .post(
            "/routing/rip/interfaces",
            &[("name", "em2"), ("family", "inet"), ("cost", "abc")],
        )
        .await;
    assert_eq!(bad_cost.status, StatusCode::BAD_REQUEST);

    // Enable now that interfaces exist.
    let mut enable = settings.to_vec();
    enable[0] = ("enabled", "1");
    assert_created(&ui.post("/routing/rip/settings", &enable).await);
    assert!(ui.t.state.config().rip.enabled);

    let page = ui.get("/routing/rip").await;
    assert!(page.body.contains("em0"));
    assert!(page.body.contains("em1"));
    assert!(page.body.contains("IPv6 (inet6)"));
    assert!(page.body.contains("em2"));

    // Disable, then delete interfaces.
    let mut disable = enable.clone();
    disable[0] = ("enabled", "");
    assert_created(&ui.post("/routing/rip/settings", &disable).await);
    assert_created(&ui.post("/routing/rip/interfaces/0/delete", &[]).await);
    let cfg = ui.t.state.config();
    assert_eq!(cfg.rip.interfaces.len(), 1);
    assert_eq!(cfg.rip.interfaces[0].name, "em1");
    assert_eq!(
        ui.post("/routing/rip/interfaces/9/delete", &[])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn ui_eigrp_settings_flow() {
    let ui = Ui::admin().await;
    assert_created(&ui.add_iface("em0").await);
    assert_created(&ui.add_iface("em1").await);

    let settings = [
        ("enabled", "1"),
        ("router_id", "192.0.2.1"),
        ("ipv4_asn", "65001"),
        ("ipv4_interfaces", "em0\n"),
        ("ipv4_redistribute_connected", "1"),
        ("ipv6_asn", "65002"),
        ("ipv6_interfaces", "em1"),
        ("ipv6_redistribute_connected", ""),
    ];
    let resp = ui.post("/routing/eigrp/settings", &settings).await;
    assert_created(&resp);
    let e = ui.t.state.config().eigrp;
    assert!(e.enabled);
    assert_eq!(e.router_id, Some(Ipv4Addr::new(192, 0, 2, 1)));
    assert_eq!(e.ipv4_asn, Some(65001));
    assert_eq!(e.ipv4_interfaces, vec!["em0"]);
    assert!(e.ipv4_redistribute_connected);
    assert_eq!(e.ipv6_asn, Some(65002));
    assert_eq!(e.ipv6_interfaces, vec!["em1"]);
    assert!(!e.ipv6_redistribute_connected);

    let page = ui.get("/routing/eigrp").await;
    assert!(page.body.contains("192.0.2.1"));
    assert!(page.body.contains("65001"));

    let bad_rid = ui
        .post(
            "/routing/eigrp/settings",
            &[
                ("enabled", ""),
                ("router_id", "not-an-ip"),
                ("ipv4_asn", ""),
                ("ipv4_interfaces", ""),
                ("ipv6_asn", ""),
                ("ipv6_interfaces", ""),
            ],
        )
        .await;
    assert_eq!(bad_rid.status, StatusCode::BAD_REQUEST);
    let bad_asn = ui
        .post(
            "/routing/eigrp/settings",
            &[
                ("enabled", ""),
                ("router_id", ""),
                ("ipv4_asn", "abc"),
                ("ipv4_interfaces", ""),
                ("ipv6_asn", ""),
                ("ipv6_interfaces", ""),
            ],
        )
        .await;
    assert_eq!(bad_asn.status, StatusCode::BAD_REQUEST);

    // Validation rejects an ASN without interfaces / interfaces without ASN.
    let invalid = ui
        .post(
            "/routing/eigrp/settings",
            &[
                ("enabled", ""),
                ("router_id", ""),
                ("ipv4_asn", "65001"),
                ("ipv4_interfaces", ""),
                ("ipv6_asn", ""),
                ("ipv6_interfaces", ""),
            ],
        )
        .await;
    assert_eq!(invalid.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn ui_ldp_settings_flow() {
    let ui = Ui::admin().await;
    assert_created(&ui.add_iface("em0").await);
    assert_created(&ui.add_iface("em1").await);

    let settings = [
        ("enabled", "1"),
        ("router_id", "192.0.2.1"),
        ("transport_preference", "ipv6"),
        ("ipv4_enabled", "1"),
        ("ipv4_interfaces", "em0"),
        ("ipv4_targeted_neighbors", "192.0.2.2\n192.0.2.3"),
        ("ipv6_enabled", "1"),
        ("ipv6_transport_address", "2001:db8::1"),
        ("ipv6_interfaces", "em1"),
        ("ipv6_targeted_neighbors", "2001:db8::2"),
    ];
    let resp = ui.post("/routing/ldp/settings", &settings).await;
    assert_created(&resp);
    let l = ui.t.state.config().ldp;
    assert!(l.enabled);
    assert_eq!(l.router_id, Some(Ipv4Addr::new(192, 0, 2, 1)));
    assert_eq!(l.transport_preference, LdpTransportPreference::Ipv6);
    assert!(l.ipv4_enabled);
    assert_eq!(
        l.ipv4_interfaces
            .iter()
            .map(|i| i.name.as_str())
            .collect::<Vec<_>>(),
        vec!["em0"]
    );
    assert_eq!(l.ipv4_targeted_neighbors.len(), 2);
    assert!(l.ipv6_enabled);
    assert_eq!(
        l.ipv6_transport_address,
        Some("2001:db8::1".parse().unwrap())
    );
    assert_eq!(
        l.ipv6_interfaces
            .iter()
            .map(|i| i.name.as_str())
            .collect::<Vec<_>>(),
        vec!["em1"]
    );
    assert_eq!(l.ipv6_targeted_neighbors.len(), 1);

    let page = ui.get("/routing/ldp").await;
    assert!(page.body.contains("2001:db8::1"));
    assert!(page.body.contains("192.0.2.2"));
    assert!(page.body.contains("selected"));

    let bad_neighbor = ui
        .post(
            "/routing/ldp/settings",
            &[
                ("enabled", ""),
                ("router_id", ""),
                ("transport_preference", "ipv4"),
                ("ipv4_enabled", ""),
                ("ipv4_interfaces", ""),
                ("ipv4_targeted_neighbors", "999.1.1.1"),
                ("ipv6_enabled", ""),
                ("ipv6_transport_address", ""),
                ("ipv6_interfaces", ""),
                ("ipv6_targeted_neighbors", ""),
            ],
        )
        .await;
    assert_eq!(bad_neighbor.status, StatusCode::BAD_REQUEST);
    let bad_pref = ui
        .post(
            "/routing/ldp/settings",
            &[
                ("enabled", ""),
                ("router_id", ""),
                ("transport_preference", "sctp"),
                ("ipv4_enabled", ""),
                ("ipv4_interfaces", ""),
                ("ipv4_targeted_neighbors", ""),
                ("ipv6_enabled", ""),
                ("ipv6_transport_address", ""),
                ("ipv6_interfaces", ""),
                ("ipv6_targeted_neighbors", ""),
            ],
        )
        .await;
    assert_eq!(bad_pref.status, StatusCode::BAD_REQUEST);

    // Validation rejects enabled IPv6 without transport address.
    let invalid = ui
        .post(
            "/routing/ldp/settings",
            &[
                ("enabled", "1"),
                ("router_id", "192.0.2.1"),
                ("transport_preference", "ipv4"),
                ("ipv4_enabled", "1"),
                ("ipv4_interfaces", "em0"),
                ("ipv4_targeted_neighbors", ""),
                ("ipv6_enabled", "1"),
                ("ipv6_transport_address", ""),
                ("ipv6_interfaces", "em1"),
                ("ipv6_targeted_neighbors", ""),
            ],
        )
        .await;
    assert_eq!(invalid.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn ui_dvmrp_settings_and_interfaces_flow() {
    let ui = Ui::admin().await;
    assert_created(&ui.add_iface("em0").await);
    assert_created(&ui.add_iface("em1").await);

    let resp = ui
        .post(
            "/routing/dvmrp/settings",
            &[("enabled", ""), ("mfc_update", "1"), ("robustness", "2")],
        )
        .await;
    assert_created(&resp);
    let d = ui.t.state.config().dvmrp;
    assert!(!d.enabled);
    assert!(d.mfc_update);
    assert_eq!(d.robustness, Some(2));

    let resp = ui
        .post(
            "/routing/dvmrp/interfaces",
            &[
                ("name", "em0"),
                ("passive", "1"),
                ("metric", "10"),
                ("igmp_version", "2"),
            ],
        )
        .await;
    assert_created(&resp);
    assert_eq!(
        ui.t.state.config().dvmrp.interfaces,
        vec![DvmrpInterface {
            name: "em0".into(),
            passive: true,
            metric: Some(10),
            igmp_version: Some(2),
        }]
    );

    let resp = ui
        .post(
            "/routing/dvmrp/interfaces",
            &[
                ("name", "em1"),
                ("passive", ""),
                ("metric", ""),
                ("igmp_version", ""),
            ],
        )
        .await;
    assert_created(&resp);
    let d = ui.t.state.config().dvmrp;
    assert_eq!(d.interfaces.len(), 2);
    assert!(!d.interfaces[1].passive);
    assert_eq!(d.interfaces[1].metric, None);

    let bad_num = ui
        .post(
            "/routing/dvmrp/settings",
            &[("enabled", ""), ("mfc_update", "1"), ("robustness", "x")],
        )
        .await;
    assert_eq!(bad_num.status, StatusCode::BAD_REQUEST);
    let bad_range = ui
        .post(
            "/routing/dvmrp/settings",
            &[("enabled", ""), ("mfc_update", "1"), ("robustness", "5")],
        )
        .await;
    assert_eq!(bad_range.status, StatusCode::UNPROCESSABLE_ENTITY);

    let resp = ui
        .post(
            "/routing/dvmrp/settings",
            &[("enabled", "1"), ("mfc_update", "1"), ("robustness", "2")],
        )
        .await;
    assert_created(&resp);
    assert!(ui.t.state.config().dvmrp.enabled);

    let page = ui.get("/routing/dvmrp").await;
    assert!(page.body.contains("em0"));
    assert!(page.body.contains("em1"));
    assert!(page.body.contains("multicast"));

    // Disable then delete.
    assert_created(
        &ui.post(
            "/routing/dvmrp/settings",
            &[("enabled", ""), ("mfc_update", "1"), ("robustness", "2")],
        )
        .await,
    );
    assert_created(&ui.post("/routing/dvmrp/interfaces/0/delete", &[]).await);
    let d = ui.t.state.config().dvmrp;
    assert_eq!(d.interfaces.len(), 1);
    assert_eq!(d.interfaces[0].name, "em1");
    assert_eq!(
        ui.post("/routing/dvmrp/interfaces/7/delete", &[])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn ui_mrouted_settings_interfaces_tunnels_flow() {
    let ui = Ui::admin().await;
    assert_created(&ui.add_iface("em0").await);
    assert_created(&ui.add_iface("em1").await);

    let resp = ui
        .post(
            "/routing/mrouted/settings",
            &[("enabled", ""), ("cache_lifetime", "600"), ("pruning", "1")],
        )
        .await;
    assert_created(&resp);
    let m = ui.t.state.config().mrouted;
    assert!(!m.enabled);
    assert_eq!(m.cache_lifetime, Some(600));
    assert!(m.pruning);

    let bad_lifetime = ui
        .post(
            "/routing/mrouted/settings",
            &[("enabled", ""), ("cache_lifetime", "100"), ("pruning", "1")],
        )
        .await;
    assert_eq!(bad_lifetime.status, StatusCode::UNPROCESSABLE_ENTITY);
    let bad_lifetime_parse = ui
        .post(
            "/routing/mrouted/settings",
            &[("enabled", ""), ("cache_lifetime", "abc"), ("pruning", "1")],
        )
        .await;
    assert_eq!(bad_lifetime_parse.status, StatusCode::BAD_REQUEST);

    let resp = ui
        .post(
            "/routing/mrouted/interfaces",
            &[("name", "em0"), ("metric", "1"), ("threshold", "1")],
        )
        .await;
    assert_created(&resp);
    assert_eq!(
        ui.t.state.config().mrouted.interfaces,
        vec![MroutedInterface {
            name: "em0".into(),
            metric: Some(1),
            threshold: Some(1),
        }]
    );
    let resp = ui
        .post(
            "/routing/mrouted/interfaces",
            &[("name", "em1"), ("metric", ""), ("threshold", "")],
        )
        .await;
    assert_created(&resp);

    let resp = ui
        .post(
            "/routing/mrouted/tunnels",
            &[
                ("local", "192.0.2.1"),
                ("remote", "192.0.2.2"),
                ("metric", "5"),
                ("threshold", ""),
            ],
        )
        .await;
    assert_created(&resp);
    let m = ui.t.state.config().mrouted;
    assert_eq!(
        m.tunnels,
        vec![MroutedTunnel {
            local: Ipv4Addr::new(192, 0, 2, 1),
            remote: Ipv4Addr::new(192, 0, 2, 2),
            metric: Some(5),
            threshold: None,
        }]
    );
    let bad_tunnel = ui
        .post(
            "/routing/mrouted/tunnels",
            &[
                ("local", "192.0.2.1"),
                ("remote", "not-ip"),
                ("metric", ""),
                ("threshold", ""),
            ],
        )
        .await;
    assert_eq!(bad_tunnel.status, StatusCode::BAD_REQUEST);
    let same_tunnel = ui
        .post(
            "/routing/mrouted/tunnels",
            &[
                ("local", "192.0.2.9"),
                ("remote", "192.0.2.9"),
                ("metric", ""),
                ("threshold", ""),
            ],
        )
        .await;
    assert_eq!(same_tunnel.status, StatusCode::UNPROCESSABLE_ENTITY);

    let resp = ui
        .post(
            "/routing/mrouted/settings",
            &[
                ("enabled", "1"),
                ("cache_lifetime", "600"),
                ("pruning", "1"),
            ],
        )
        .await;
    assert_created(&resp);
    assert!(ui.t.state.config().mrouted.enabled);

    let page = ui.get("/routing/mrouted").await;
    assert!(page.body.contains("em0"));
    assert!(page.body.contains("192.0.2.1"));
    assert!(page.body.contains("192.0.2.2"));
    assert!(page.body.contains("vifs"));

    // Disable then delete tunnel/interface.
    assert_created(
        &ui.post(
            "/routing/mrouted/settings",
            &[("enabled", ""), ("cache_lifetime", "600"), ("pruning", "1")],
        )
        .await,
    );
    assert_created(&ui.post("/routing/mrouted/tunnels/0/delete", &[]).await);
    assert_created(&ui.post("/routing/mrouted/interfaces/0/delete", &[]).await);
    let m = ui.t.state.config().mrouted;
    assert!(m.tunnels.is_empty());
    assert_eq!(m.interfaces.len(), 1);
    assert_eq!(m.interfaces[0].name, "em1");
    assert_eq!(
        ui.post("/routing/mrouted/tunnels/4/delete", &[])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        ui.post("/routing/mrouted/interfaces/4/delete", &[])
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // Validation: enabling with fewer than two vifs is rejected.
    let remove_second = ui.post("/routing/mrouted/interfaces/0/delete", &[]).await;
    assert_created(&remove_second);
    assert!(ui.t.state.config().mrouted.interfaces.is_empty());
    let too_few = ui
        .post(
            "/routing/mrouted/settings",
            &[
                ("enabled", "1"),
                ("cache_lifetime", "600"),
                ("pruning", "1"),
            ],
        )
        .await;
    assert_eq!(too_few.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn ui_ospf_add_ipv6_interface_and_family() {
    let ui = Ui::admin().await;
    assert_created(&ui.add_iface("em0").await);
    assert_created(&ui.add_iface("em1").await);
    assert_created(
        &ui.post("/routing/ospf/areas", &[("area_id", "0.0.0.0")])
            .await,
    );
    let resp = ui
        .post(
            "/routing/ospf/areas/0/interfaces",
            &[
                ("name", "em1"),
                ("family", "inet6"),
                ("metric", "10"),
                ("passive", ""),
            ],
        )
        .await;
    assert_created(&resp);
    let cfg = ui.t.state.config();
    assert_eq!(cfg.ospf.areas[0].interfaces.len(), 1);
    assert_eq!(cfg.ospf.areas[0].interfaces[0].name, "em1");
    assert_eq!(
        cfg.ospf.areas[0].interfaces[0].family,
        OspfAddressFamily::Inet6
    );

    // Default family when omitted is inet.
    let resp = ui
        .post(
            "/routing/ospf/areas/0/interfaces",
            &[("name", "em0"), ("metric", ""), ("passive", "")],
        )
        .await;
    assert_created(&resp);
    let cfg = ui.t.state.config();
    assert_eq!(
        cfg.ospf.areas[0].interfaces[1].family,
        OspfAddressFamily::Inet
    );
    let bad = ui
        .post(
            "/routing/ospf/areas/0/interfaces",
            &[
                ("name", "em0"),
                ("family", "bogus"),
                ("metric", ""),
                ("passive", ""),
            ],
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);

    let page = ui.get("/routing/ospf").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("IPv6 (inet6)"));
    assert!(page.body.contains("IPv4 (inet)"));
    assert!(page.body.contains("Enable OSPF (ospfd/ospf6d)"));
    assert!(page.body.contains("IPv6 (ospf6d)"));
}

#[tokio::test]
async fn ui_extra_routing_csrf_and_viewer_rejected() {
    let ui = Ui::admin().await;
    let before = ui.t.state.config();
    for path in [
        "/routing/rip/settings",
        "/routing/rip/interfaces",
        "/routing/eigrp/settings",
        "/routing/ldp/settings",
        "/routing/dvmrp/settings",
        "/routing/mrouted/settings",
        "/routing/ospf/areas/0/interfaces",
    ] {
        let resp =
            ui.t.post_form(path, Some(&ui.cookie), &[("name", "em0")])
                .await;
        assert_eq!(resp.status, StatusCode::FORBIDDEN, "{path}");
        assert!(
            resp.body.contains("missing or invalid CSRF token"),
            "{path}"
        );
    }
    assert_eq!(ui.t.state.config(), before);

    // Viewer reads pages but cannot mutate.
    assert_created(
        &ui.post(
            "/system/users",
            &[
                ("username", "viewer1"),
                ("password", "Quiet-Strong-Passw0rd#5"),
                ("role", "viewer"),
                ("description", ""),
            ],
        )
        .await,
    );
    let vc = ui.t.ui_login("viewer1", "Quiet-Strong-Passw0rd#5").await;
    let vcsrf = extract_meta_csrf(&ui.t.get_cookie("/", &vc).await.body).unwrap();
    let page = ui.t.get_cookie("/routing/rip", &vc).await;
    assert_eq!(page.status, StatusCode::OK);
    let before = ui.t.state.config();
    let resp =
        ui.t.post_form(
            "/routing/rip/interfaces",
            Some(&vc),
            &[
                ("_csrf", &vcsrf),
                ("name", "em0"),
                ("family", "inet"),
                ("cost", ""),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    assert!(resp.body.contains("insufficient privileges"));
    assert_eq!(ui.t.state.config(), before);
}
