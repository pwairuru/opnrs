use ipnet::IpNet;
use opnrs_core::Severity;
use opnrs_services::routing::{
    render_bgpd_conf, render_ospf6d_conf, render_ospfd_conf, BgpConfig, BgpNeighbor,
    OspfAddressFamily, OspfArea, OspfConfig, OspfInterface,
};
use std::net::{IpAddr, Ipv4Addr};

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn neighbor(addr: &str, remote_as: u32) -> BgpNeighbor {
    BgpNeighbor {
        address: addr.parse().unwrap(),
        remote_as,
        description: String::new(),
        enabled: true,
        multihop: None,
        passive: false,
        password: None,
    }
}

fn bgp_config() -> BgpConfig {
    BgpConfig {
        enabled: true,
        asn: 65001,
        router_id: Some(Ipv4Addr::new(192, 0, 2, 1)),
        neighbors: vec![neighbor("192.0.2.2", 65002)],
        networks: vec![net("10.0.0.0/8")],
        log_updates: false,
        rtable: None,
        fib_update: true,
    }
}

fn bgp_rich() -> BgpConfig {
    let mut n1 = neighbor("192.0.2.2", 65002);
    n1.description = "upstream".to_string();
    n1.multihop = Some(2);
    n1.passive = true;
    n1.password = Some("secret".to_string());
    let mut n2 = neighbor("2001:db8::2", 65003);
    n2.description = "peer".to_string();
    let mut n3 = neighbor("192.0.2.3", 65004);
    n3.enabled = false;
    BgpConfig {
        enabled: true,
        asn: 65001,
        router_id: Some(Ipv4Addr::new(192, 0, 2, 1)),
        neighbors: vec![n1, n2, n3],
        networks: vec![net("10.0.0.0/8"), net("2001:db8::/48")],
        log_updates: true,
        rtable: None,
        fib_update: true,
    }
}

fn bgp_codes(cfg: &BgpConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn bgp_has(cfg: &BgpConfig, path: &str, code: &str) -> bool {
    bgp_codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

fn ospf_iface(name: &str) -> OspfInterface {
    OspfInterface {
        name: name.to_string(),
        family: OspfAddressFamily::Inet,
        passive: false,
        metric: None,
    }
}

fn ospf_iface_v6(name: &str) -> OspfInterface {
    OspfInterface {
        name: name.to_string(),
        family: OspfAddressFamily::Inet6,
        passive: false,
        metric: None,
    }
}

fn ospf_config() -> OspfConfig {
    OspfConfig {
        enabled: true,
        router_id: Some(Ipv4Addr::new(192, 0, 2, 5)),
        areas: vec![OspfArea {
            area_id: Ipv4Addr::new(0, 0, 0, 0),
            interfaces: vec![ospf_iface("em0")],
        }],
        fib_update: true,
        rdomain: None,
    }
}

fn ospf_rich() -> OspfConfig {
    let mut em0 = ospf_iface("em0");
    em0.passive = true;
    em0.metric = Some(10);
    let em1 = ospf_iface("em1");
    let mut em2 = ospf_iface("em2");
    em2.passive = true;
    OspfConfig {
        enabled: true,
        router_id: Some(Ipv4Addr::new(192, 0, 2, 5)),
        areas: vec![
            OspfArea {
                area_id: Ipv4Addr::new(0, 0, 0, 0),
                interfaces: vec![em0, em1],
            },
            OspfArea {
                area_id: Ipv4Addr::new(0, 0, 0, 1),
                interfaces: vec![em2],
            },
        ],
        fib_update: true,
        rdomain: None,
    }
}

fn ospf_codes(cfg: &OspfConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn ospf_has(cfg: &OspfConfig, path: &str, code: &str) -> bool {
    ospf_codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

// ---------------------------------------------------------------------------
// BGP
// ---------------------------------------------------------------------------

#[test]
fn bgp_defaults_and_partial_toml() {
    let cfg: BgpConfig = toml::from_str("enabled = false").unwrap();
    assert!(!cfg.enabled);
    assert_eq!(cfg.asn, 0);
    assert_eq!(cfg.router_id, None);
    assert!(cfg.neighbors.is_empty());
    assert!(cfg.networks.is_empty());
    assert!(!cfg.log_updates);
    assert_eq!(cfg, BgpConfig::default());
    assert!(cfg.validate().is_valid());
    assert_eq!(cfg.validate().warning_count(), 0);

    let cfg: BgpConfig = toml::from_str(
        r#"
enabled = true
asn = 65001
router_id = "192.0.2.1"
networks = ["10.0.0.0/8"]
[[neighbors]]
address = "192.0.2.2"
remote_as = 65002
"#,
    )
    .unwrap();
    let n = &cfg.neighbors[0];
    assert_eq!(n.description, "");
    assert!(n.enabled);
    assert_eq!(n.multihop, None);
    assert!(!n.passive);
    assert_eq!(n.password, None);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
}

#[test]
fn bgp_roundtrip() {
    let cfg = bgp_rich();
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let text = toml::to_string(&cfg).unwrap();
    let back: BgpConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: BgpConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn bgp_asn_rules() {
    let mut cfg = bgp_config();
    cfg.asn = 0;
    assert!(bgp_has(&cfg, "asn", "invalid_asn"));
    cfg.asn = 23456;
    assert!(bgp_has(&cfg, "asn", "invalid_asn"));
    cfg.asn = 1;
    assert!(cfg.validate().is_valid());
    cfg.asn = 4294967295;
    assert!(cfg.validate().is_valid());

    // disabled config does not require a valid ASN
    let mut cfg = bgp_config();
    cfg.enabled = false;
    cfg.asn = 0;
    assert!(cfg.validate().is_valid());
    let mut cfg = bgp_config();
    cfg.enabled = false;
    cfg.asn = 23456;
    assert!(cfg.validate().is_valid());
}

#[test]
fn bgp_router_id_rules() {
    let mut cfg = bgp_config();
    cfg.router_id = None;
    assert!(bgp_has(&cfg, "router_id", "router_id_required"));

    for bad in ["0.0.0.0", "224.0.0.1", "255.255.255.255"] {
        let mut cfg = bgp_config();
        cfg.router_id = Some(bad.parse().unwrap());
        assert!(
            bgp_has(&cfg, "router_id", "invalid_router_id"),
            "expected invalid_router_id for {bad}"
        );
    }
    let mut cfg = bgp_config();
    cfg.router_id = Some(Ipv4Addr::LOCALHOST);
    assert!(cfg.validate().is_valid());

    // disabled: None is fine, but an invalid provided value is still rejected
    let mut cfg = bgp_config();
    cfg.enabled = false;
    cfg.router_id = None;
    assert!(cfg.validate().is_valid());
    let mut cfg = bgp_config();
    cfg.enabled = false;
    cfg.router_id = Some(Ipv4Addr::UNSPECIFIED);
    assert!(bgp_has(&cfg, "router_id", "invalid_router_id"));
}

#[test]
fn bgp_no_neighbors_warning() {
    let mut cfg = bgp_config();
    cfg.neighbors.clear();
    let report = cfg.validate();
    assert!(report.is_valid());
    assert_eq!(report.warning_count(), 1);
    let w = report.warnings().next().unwrap();
    assert_eq!(w.path, "neighbors");
    assert_eq!(w.code, "no_neighbors");

    cfg.enabled = false;
    let report = cfg.validate();
    assert_eq!(report.warning_count(), 0);
}

#[test]
fn bgp_neighbor_address_and_remote_as() {
    for bad in ["0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255"] {
        let mut cfg = bgp_config();
        cfg.neighbors = vec![neighbor(bad, 65002)];
        assert!(
            bgp_has(&cfg, "neighbors[0].address", "invalid_neighbor_address"),
            "expected invalid neighbor address {bad}"
        );
    }
    for good in ["192.0.2.2", "127.0.0.1", "2001:db8::2", "fe80::1"] {
        let mut cfg = bgp_config();
        cfg.neighbors = vec![neighbor(good, 65002)];
        assert!(cfg.validate().is_valid(), "expected valid neighbor {good}");
    }

    let mut cfg = bgp_config();
    cfg.neighbors = vec![neighbor("192.0.2.2", 65002), neighbor("192.0.2.2", 65003)];
    assert!(bgp_has(&cfg, "neighbors[1].address", "duplicate_neighbor"));

    let mut cfg = bgp_config();
    cfg.neighbors = vec![neighbor("192.0.2.2", 0)];
    assert!(bgp_has(&cfg, "neighbors[0].remote_as", "invalid_remote_as"));
    cfg.neighbors[0].remote_as = 4294967295;
    assert!(cfg.validate().is_valid());

    // structural neighbor validation runs even when disabled
    let mut cfg = bgp_config();
    cfg.enabled = false;
    cfg.neighbors = vec![neighbor("224.0.0.1", 0)];
    assert!(bgp_has(
        &cfg,
        "neighbors[0].address",
        "invalid_neighbor_address"
    ));
    assert!(bgp_has(&cfg, "neighbors[0].remote_as", "invalid_remote_as"));
}

#[test]
fn bgp_neighbor_multihop_description_password() {
    let mut cfg = bgp_config();
    cfg.neighbors[0].multihop = Some(0);
    assert!(bgp_has(&cfg, "neighbors[0].multihop", "invalid_multihop"));
    cfg.neighbors[0].multihop = Some(1);
    assert!(cfg.validate().is_valid());
    cfg.neighbors[0].multihop = Some(255);
    assert!(cfg.validate().is_valid());

    for bad in [
        "x".repeat(129),
        "bad\"quote".to_string(),
        "bad\\slash".to_string(),
        "bad\nnewline".to_string(),
        "bad\u{07}bell".to_string(),
    ] {
        let mut cfg = bgp_config();
        cfg.neighbors[0].description = bad.clone();
        assert!(
            bgp_has(&cfg, "neighbors[0].description", "invalid_description"),
            "expected invalid neighbor description {bad:?}"
        );
        let mut cfg = bgp_config();
        cfg.neighbors[0].password = Some(bad.clone());
        assert!(
            bgp_has(&cfg, "neighbors[0].password", "invalid_password"),
            "expected invalid neighbor password {bad:?}"
        );
    }

    let mut cfg = bgp_config();
    cfg.neighbors[0].description = "x".repeat(128);
    assert!(cfg.validate().is_valid());

    let mut cfg = bgp_config();
    cfg.neighbors[0].password = Some(String::new());
    assert!(bgp_has(&cfg, "neighbors[0].password", "invalid_password"));
    cfg.neighbors[0].password = Some("p@ssw0rd!".to_string());
    assert!(cfg.validate().is_valid());
}

#[test]
fn bgp_network_rules() {
    let mut cfg = bgp_config();
    cfg.networks = vec![net("0.0.0.0/0")];
    assert!(bgp_has(&cfg, "networks[0]", "default_route_not_allowed"));
    cfg.networks = vec![net("::/0")];
    assert!(bgp_has(&cfg, "networks[0]", "default_route_not_allowed"));

    cfg.networks = vec![net("10.0.0.0/8"), net("10.1.2.3/8")];
    assert!(bgp_has(&cfg, "networks[1]", "duplicate_network"));

    cfg.networks = vec![net("10.0.0.0/8"), net("2001:db8::/48")];
    assert!(cfg.validate().is_valid());

    cfg.networks.clear();
    assert!(cfg.validate().is_valid());

    // disabled config still validates network structure
    cfg.enabled = false;
    cfg.networks = vec![net("::/0")];
    assert!(bgp_has(&cfg, "networks[0]", "default_route_not_allowed"));
}

#[test]
fn bgp_render_rich_exact() {
    let cfg = bgp_rich();
    let expected = "\
# Managed by opnrs - do not edit
AS 65001
router-id 192.0.2.1
fib-update yes
log updates

prefix-set opnrs_networks {
    10.0.0.0/8
    2001:db8::/48
}
network prefix-set opnrs_networks

neighbor 192.0.2.2 {
    remote-as 65002
    descr \"upstream\"
    multihop 2
    passive
    tcp md5sig password \"secret\"
}

neighbor 2001:db8::2 {
    remote-as 65003
    descr \"peer\"
}

allow from any inet prefixlen 8 - 24
allow from any inet6 prefixlen 16 - 48
allow to any prefix-set opnrs_networks
";
    assert_eq!(cfg.render(), expected);
    assert_eq!(cfg.render_bgpd_conf(), expected);
    assert_eq!(render_bgpd_conf(&cfg), expected);
}

#[test]
fn bgp_render_without_networks_or_neighbors() {
    let cfg = BgpConfig {
        enabled: false,
        asn: 65001,
        router_id: Some(Ipv4Addr::new(192, 0, 2, 1)),
        neighbors: vec![],
        networks: vec![],
        log_updates: false,
        rtable: None,
        fib_update: true,
    };
    let expected = "\
# Managed by opnrs - do not edit
AS 65001
router-id 192.0.2.1
fib-update yes

allow from any inet prefixlen 8 - 24
allow from any inet6 prefixlen 16 - 48
# no networks configured for announcement
";
    assert_eq!(cfg.render(), expected);

    let empty = BgpConfig::default().render();
    assert_eq!(
        empty,
        "\
# Managed by opnrs - do not edit
AS 0
fib-update yes

allow from any inet prefixlen 8 - 24
allow from any inet6 prefixlen 16 - 48
# no networks configured for announcement
"
    );
}

#[test]
fn bgp_render_never_panics_on_invalid_config() {
    let mut n = neighbor("192.0.2.2", 0);
    n.description = "bad\"desc\\x".to_string();
    n.password = Some("bad\"pass\\x".to_string());
    n.multihop = Some(0);
    let cfg = BgpConfig {
        enabled: true,
        asn: 23456,
        router_id: Some(Ipv4Addr::UNSPECIFIED),
        neighbors: vec![n],
        networks: vec![net("0.0.0.0/0")],
        log_updates: false,
        rtable: None,
        fib_update: true,
    };
    assert!(!cfg.validate().is_valid());
    let out = cfg.render();
    assert!(out.contains("AS 23456"));
    assert!(out.contains("tcp md5sig password \"bad\\\"pass\\\\x\""));
    assert!(out.contains("prefix-set opnrs_networks {\n    0.0.0.0/0\n}"));
}

// ---------------------------------------------------------------------------
// OSPF
// ---------------------------------------------------------------------------

#[test]
fn ospf_defaults_and_partial_toml() {
    let cfg: OspfConfig = toml::from_str("enabled = false").unwrap();
    assert!(!cfg.enabled);
    assert_eq!(cfg.router_id, None);
    assert!(cfg.areas.is_empty());
    assert!(cfg.fib_update);
    assert_eq!(cfg, OspfConfig::default());
    assert!(cfg.validate().is_valid());

    let cfg: OspfConfig = toml::from_str(
        r#"
enabled = true
router_id = "192.0.2.5"
[[areas]]
area_id = "0.0.0.0"
[[areas.interfaces]]
name = "em0"
"#,
    )
    .unwrap();
    let iface = &cfg.areas[0].interfaces[0];
    assert_eq!(iface.family, OspfAddressFamily::Inet);
    assert!(!iface.passive);
    assert_eq!(iface.metric, None);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    let cfg: OspfConfig = toml::from_str(
        r#"
enabled = true
router_id = "192.0.2.5"
[[areas]]
area_id = "0.0.0.0"
[[areas.interfaces]]
name = "em0"
family = "inet6"
"#,
    )
    .unwrap();
    assert_eq!(cfg.areas[0].interfaces[0].family, OspfAddressFamily::Inet6);
    let json = serde_json::to_string(&OspfAddressFamily::Inet6).unwrap();
    assert_eq!(json, "\"inet6\"");
    let back: OspfAddressFamily = serde_json::from_str("\"inet\"").unwrap();
    assert_eq!(back, OspfAddressFamily::Inet);
    assert_eq!(OspfAddressFamily::default(), OspfAddressFamily::Inet);
}

#[test]
fn ospf_roundtrip() {
    let cfg = ospf_rich();
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let text = toml::to_string(&cfg).unwrap();
    let back: OspfConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: OspfConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn ospf_router_id_rules() {
    let mut cfg = ospf_config();
    cfg.router_id = None;
    assert!(ospf_has(&cfg, "router_id", "router_id_required"));
    for bad in ["0.0.0.0", "224.0.0.1", "255.255.255.255"] {
        let mut cfg = ospf_config();
        cfg.router_id = Some(bad.parse().unwrap());
        assert!(ospf_has(&cfg, "router_id", "invalid_router_id"));
    }
    let mut cfg = ospf_config();
    cfg.router_id = Some(Ipv4Addr::LOCALHOST);
    assert!(cfg.validate().is_valid());

    let mut cfg = ospf_config();
    cfg.enabled = false;
    cfg.router_id = None;
    assert!(cfg.validate().is_valid());
    cfg.router_id = Some(Ipv4Addr::new(255, 255, 255, 255));
    assert!(ospf_has(&cfg, "router_id", "invalid_router_id"));
}

#[test]
fn ospf_areas_required_when_enabled() {
    let mut cfg = ospf_config();
    cfg.areas.clear();
    assert!(ospf_has(&cfg, "areas", "areas_required"));
    cfg.enabled = false;
    assert!(cfg.validate().is_valid());

    let mut cfg = ospf_config();
    cfg.areas[0].interfaces.clear();
    assert!(ospf_has(&cfg, "areas[0].interfaces", "interfaces_required"));
    cfg.enabled = false;
    assert!(cfg.validate().is_valid());
}

#[test]
fn ospf_area_and_interface_uniqueness() {
    let mut cfg = ospf_config();
    cfg.areas.push(OspfArea {
        area_id: Ipv4Addr::new(0, 0, 0, 0),
        interfaces: vec![ospf_iface("em1")],
    });
    assert!(ospf_has(&cfg, "areas[1].area_id", "duplicate_area"));

    let mut cfg = ospf_config();
    cfg.areas[0].interfaces.push(ospf_iface("em0"));
    assert!(ospf_has(
        &cfg,
        "areas[0].interfaces[1].name",
        "duplicate_interface"
    ));

    let mut cfg = ospf_config();
    cfg.areas.push(OspfArea {
        area_id: Ipv4Addr::new(0, 0, 0, 1),
        interfaces: vec![ospf_iface("em0")],
    });
    assert!(ospf_has(
        &cfg,
        "areas[1].interfaces[0].name",
        "interface_in_multiple_areas"
    ));

    // structural checks still apply when disabled
    let mut cfg = ospf_config();
    cfg.enabled = false;
    cfg.areas[0].interfaces.push(ospf_iface("BAD IF"));
    assert!(ospf_has(
        &cfg,
        "areas[0].interfaces[1].name",
        "invalid_ifname"
    ));
}

#[test]
fn ospf_interface_names_and_metrics() {
    for bad in ["", "EM0", "em-0", "em0.10", "0em", "a234567890123456"] {
        let mut cfg = ospf_config();
        cfg.areas[0].interfaces[0].name = bad.to_string();
        assert!(
            ospf_has(&cfg, "areas[0].interfaces[0].name", "invalid_ifname"),
            "expected invalid_ifname for {bad:?}"
        );
    }
    let mut cfg = ospf_config();
    cfg.areas[0].interfaces[0].name = "vio0".to_string();
    cfg.areas[0].interfaces[0].metric = Some(0);
    assert!(ospf_has(
        &cfg,
        "areas[0].interfaces[0].metric",
        "invalid_metric"
    ));
    cfg.areas[0].interfaces[0].metric = Some(1);
    assert!(cfg.validate().is_valid());
    cfg.areas[0].interfaces[0].metric = Some(65535);
    assert!(cfg.validate().is_valid());
}

#[test]
fn ospf_render_rich_exact() {
    let cfg = ospf_rich();
    let expected = "\
# Managed by opnrs - do not edit
router-id 192.0.2.5
fib-update yes
area 0.0.0.0 {
    interface em0 {
        passive
        metric 10
    }
    interface em1 {
    }
}

area 0.0.0.1 {
    interface em2 {
        passive
    }
}
";
    assert_eq!(cfg.render(), expected);
    assert_eq!(cfg.render_ospfd_conf(), expected);
    assert_eq!(render_ospfd_conf(&cfg), expected);
}

#[test]
fn ospf_render_flags_and_empty() {
    let mut cfg = ospf_config();
    cfg.enabled = false;
    cfg.fib_update = false;
    cfg.router_id = None;
    cfg.areas.clear();
    assert_eq!(
        cfg.render(),
        "# Managed by opnrs - do not edit\nfib-update no\n"
    );
    assert_eq!(
        OspfConfig::default().render(),
        "# Managed by opnrs - do not edit\nfib-update yes\n"
    );

    let mut cfg = ospf_config();
    cfg.areas[0].interfaces[0].metric = Some(5);
    let out = cfg.render();
    assert!(out.contains("    interface em0 {\n        metric 5\n    }\n"));
}

#[test]
fn ospf_render_never_panics_on_invalid_config() {
    let mut iface = ospf_iface("BAD IF");
    iface.metric = Some(0);
    iface.passive = true;
    let cfg = OspfConfig {
        enabled: true,
        router_id: Some(Ipv4Addr::UNSPECIFIED),
        areas: vec![OspfArea {
            area_id: Ipv4Addr::new(0, 0, 0, 1),
            interfaces: vec![iface],
        }],
        fib_update: true,
        rdomain: None,
    };
    assert!(!cfg.validate().is_valid());
    let out = cfg.render();
    assert!(out.contains("router-id 0.0.0.0"));
    assert!(out.contains("interface BAD IF {"));
    assert!(out.contains("metric 0"));
}

#[test]
fn ospf_dual_stack_splits_ospfd_and_ospf6d() {
    let mut em0_v4 = ospf_iface("em0");
    em0_v4.passive = true;
    em0_v4.metric = Some(10);
    let mut em0_v6 = ospf_iface_v6("em0");
    em0_v6.passive = true;
    em0_v6.metric = Some(20);
    let mut em3_v6 = ospf_iface_v6("em3");
    em3_v6.metric = Some(5);
    let cfg = OspfConfig {
        enabled: true,
        router_id: Some(Ipv4Addr::new(192, 0, 2, 5)),
        areas: vec![
            OspfArea {
                area_id: Ipv4Addr::new(0, 0, 0, 0),
                interfaces: vec![em0_v4, ospf_iface("em1"), em0_v6, ospf_iface_v6("em2")],
            },
            OspfArea {
                area_id: Ipv4Addr::new(0, 0, 0, 1),
                interfaces: vec![ospf_iface("em2")],
            },
            OspfArea {
                area_id: Ipv4Addr::new(0, 0, 0, 2),
                interfaces: vec![em3_v6],
            },
        ],
        fib_update: false,
        rdomain: None,
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    assert!(cfg.has_ipv4());
    assert!(cfg.has_ipv6());

    let expected_v4 = "\
# Managed by opnrs - do not edit
router-id 192.0.2.5
fib-update no
area 0.0.0.0 {
    interface em0 {
        passive
        metric 10
    }
    interface em1 {
    }
}

area 0.0.0.1 {
    interface em2 {
    }
}
";
    let expected_v6 = "\
# Managed by opnrs - do not edit
router-id 192.0.2.5
fib-update no
area 0.0.0.0 {
    interface em0 {
        passive
        metric 20
    }
    interface em2 {
    }
}

area 0.0.0.2 {
    interface em3 {
        metric 5
    }
}
";
    assert_eq!(cfg.render(), expected_v4);
    assert_eq!(cfg.render_ospfd_conf(), expected_v4);
    assert_eq!(render_ospfd_conf(&cfg), expected_v4);
    assert_eq!(cfg.render_ospf6d_conf(), expected_v6);
    assert_eq!(render_ospf6d_conf(&cfg), expected_v6);
    assert!(!expected_v4.contains("metric 20"));
    assert!(!expected_v6.contains("em1"));
}

#[test]
fn ospf_family_isolation_uniqueness_and_areas() {
    // Same interface name is allowed once per family within the same area.
    let mut cfg = ospf_config();
    cfg.areas[0].interfaces.push(ospf_iface_v6("em0"));
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    // Same interface name in different areas is allowed across families.
    let mut cross_area = OspfConfig {
        enabled: true,
        router_id: Some(Ipv4Addr::new(192, 0, 2, 5)),
        areas: vec![OspfArea {
            area_id: Ipv4Addr::new(0, 0, 0, 0),
            interfaces: vec![ospf_iface("em0")],
        }],
        fib_update: true,
        rdomain: None,
    };
    cross_area.areas.push(OspfArea {
        area_id: Ipv4Addr::new(0, 0, 0, 1),
        interfaces: vec![ospf_iface_v6("em0")],
    });
    assert!(
        cross_area.validate().is_valid(),
        "{:?}",
        cross_area.validate()
    );

    // Duplicate same family/name in one area is rejected.
    let mut cfg = ospf_config();
    cfg.areas[0].interfaces.push(ospf_iface_v6("em0"));
    cfg.areas[0].interfaces.push(ospf_iface_v6("em0"));
    assert!(ospf_has(
        &cfg,
        "areas[0].interfaces[2].name",
        "duplicate_interface"
    ));

    // Duplicate IPv4 in one area is still rejected.
    let mut cfg = ospf_config();
    cfg.areas[0].interfaces.push(ospf_iface("em0"));
    assert!(ospf_has(
        &cfg,
        "areas[0].interfaces[1].name",
        "duplicate_interface"
    ));

    // Same family/interface in multiple areas is rejected for IPv6 too.
    let mut cfg = OspfConfig {
        enabled: true,
        router_id: Some(Ipv4Addr::new(192, 0, 2, 5)),
        areas: vec![OspfArea {
            area_id: Ipv4Addr::new(0, 0, 0, 0),
            interfaces: vec![ospf_iface_v6("em0")],
        }],
        fib_update: true,
        rdomain: None,
    };
    cfg.areas.push(OspfArea {
        area_id: Ipv4Addr::new(0, 0, 0, 1),
        interfaces: vec![ospf_iface_v6("em0")],
    });
    assert!(ospf_has(
        &cfg,
        "areas[1].interfaces[0].name",
        "interface_in_multiple_areas"
    ));

    // Multiple areas for different families are valid.
    cfg.areas[1].interfaces[0].family = OspfAddressFamily::Inet;
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
}

#[test]
fn ospf_v6_only_render_and_validation() {
    let mut iface = ospf_iface_v6("em0");
    iface.passive = true;
    iface.metric = Some(10);
    let mut cfg = OspfConfig {
        enabled: true,
        router_id: Some(Ipv4Addr::new(192, 0, 2, 5)),
        areas: vec![OspfArea {
            area_id: Ipv4Addr::new(0, 0, 0, 0),
            interfaces: vec![iface],
        }],
        fib_update: true,
        rdomain: None,
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    assert!(!cfg.has_ipv4());
    assert!(cfg.has_ipv6());
    assert_eq!(
        cfg.render_ospfd_conf(),
        "# Managed by opnrs - do not edit\nrouter-id 192.0.2.5\nfib-update yes\n"
    );
    let expected_v6 = "\
# Managed by opnrs - do not edit
router-id 192.0.2.5
fib-update yes
area 0.0.0.0 {
    interface em0 {
        passive
        metric 10
    }
}
";
    assert_eq!(cfg.render_ospf6d_conf(), expected_v6);
    assert_eq!(render_ospf6d_conf(&cfg), expected_v6);

    // Disabled config with no identities renders safe headers only.
    cfg.enabled = false;
    cfg.router_id = None;
    cfg.fib_update = false;
    cfg.areas.clear();
    assert!(!cfg.has_ipv4());
    assert!(!cfg.has_ipv6());
    assert_eq!(
        render_ospf6d_conf(&cfg),
        "# Managed by opnrs - do not edit\nfib-update no\n"
    );

    // Interface name injection and control characters are rejected.
    for bad in [
        "em0\n}",
        "em0\n    interface em1 {",
        "em0 {",
        "em0 }",
        "em0\tX",
        "em0\r",
        "em0\u{07}",
        "em0;reboot",
        "em0#comment",
        "em0\"quoted",
        "em0\\slash",
        "em0 em1",
    ] {
        let mut cfg = OspfConfig {
            enabled: true,
            router_id: Some(Ipv4Addr::new(192, 0, 2, 5)),
            areas: vec![OspfArea {
                area_id: Ipv4Addr::new(0, 0, 0, 0),
                interfaces: vec![ospf_iface_v6(bad)],
            }],
            fib_update: true,
            rdomain: None,
        };
        assert!(
            ospf_has(&cfg, "areas[0].interfaces[0].name", "invalid_ifname"),
            "expected invalid_ifname for {bad:?}"
        );
        assert!(!cfg.validate().is_valid());
        // Rendering an invalid config must never panic.
        let _ = cfg.render_ospf6d_conf();
        cfg.enabled = false;
        assert!(ospf_has(
            &cfg,
            "areas[0].interfaces[0].name",
            "invalid_ifname"
        ));
    }
}

#[test]
fn ospf_has_ipv4_and_has_ipv6() {
    let empty = OspfConfig::default();
    assert!(!empty.has_ipv4());
    assert!(!empty.has_ipv6());

    let v4 = ospf_config();
    assert!(v4.has_ipv4());
    assert!(!v4.has_ipv6());

    let mut v6 = ospf_config();
    v6.areas[0].interfaces = vec![ospf_iface_v6("em0")];
    assert!(!v6.has_ipv4());
    assert!(v6.has_ipv6());

    let mut both = ospf_config();
    both.areas[0].interfaces.push(ospf_iface_v6("em0"));
    assert!(both.has_ipv4());
    assert!(both.has_ipv6());

    // Presence is independent of the enabled flag.
    both.enabled = false;
    assert!(both.has_ipv4());
    assert!(both.has_ipv6());
}

#[test]
fn bgp_dual_stack_render() {
    let cfg = BgpConfig {
        enabled: true,
        asn: 65001,
        router_id: Some(Ipv4Addr::new(192, 0, 2, 1)),
        neighbors: vec![neighbor("192.0.2.2", 65002), neighbor("2001:db8::2", 65003)],
        networks: vec![net("10.0.0.0/8"), net("2001:db8::/48")],
        log_updates: false,
        rtable: None,
        fib_update: true,
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let out = cfg.render();
    assert!(out.contains("\nneighbor 192.0.2.2 {\n"));
    assert!(out.contains("\nneighbor 2001:db8::2 {\n"));
    assert!(out.contains("prefix-set opnrs_networks {\n    10.0.0.0/8\n    2001:db8::/48\n}"));
    assert!(out.contains("neighbor 192.0.2.2 {\n    remote-as 65002\n}"));
    assert!(out.contains("neighbor 2001:db8::2 {\n    remote-as 65003\n}"));
    assert!(out.contains("allow from any inet prefixlen 8 - 24\n"));
    assert!(out.contains("allow from any inet6 prefixlen 16 - 48\n"));
    assert!(out.contains("allow to any prefix-set opnrs_networks\n"));
    // Secret rendering remains double-quoted.
    let mut secret = cfg.clone();
    secret.neighbors[0].password = Some("p@ssw0rd!".to_string());
    secret.neighbors[0].description = "up link".to_string();
    assert!(secret.validate().is_valid(), "{:?}", secret.validate());
    let rendered = secret.render();
    assert!(rendered.contains("    tcp md5sig password \"p@ssw0rd!\"\n"));
    assert!(rendered.contains("    descr \"up link\"\n"));
}

#[test]
fn ip_addr_import_is_used() {
    // Ensures IpAddr parsing helper paths stay exercised.
    let a: IpAddr = "192.0.2.2".parse().unwrap();
    assert!(a.is_ipv4());
}

#[test]
fn bgp_rtable_and_fib_update_defaults_validation_and_render() {
    let cfg: BgpConfig = toml::from_str("enabled = false\nrtable = 4\n").unwrap();
    assert_eq!(cfg.rtable, Some(4));
    assert!(cfg.fib_update);
    assert!(BgpConfig::default().fib_update);
    assert_eq!(BgpConfig::default().rtable, None);

    let mut cfg = bgp_config();
    cfg.rtable = Some(0);
    assert!(cfg.validate().is_valid());
    cfg.rtable = Some(255);
    assert!(cfg.validate().is_valid());
    cfg.fib_update = false;
    let out = cfg.render();
    assert!(out.contains("AS 65001\nrouter-id 192.0.2.1\nfib-update no\nrtable 255\n"));
    assert_eq!(render_bgpd_conf(&cfg), out);

    // Values outside u8 are rejected by serde.
    assert!(serde_json::from_str::<BgpConfig>(r#"{"rtable":256}"#).is_err());
    assert!(serde_json::from_str::<BgpConfig>(r#"{"rtable":-1}"#).is_err());
}

#[test]
fn ospf_rdomain_render_and_defaults() {
    let cfg: OspfConfig = toml::from_str("enabled = false\nrdomain = 7\n").unwrap();
    assert_eq!(cfg.rdomain, Some(7));
    assert_eq!(OspfConfig::default().rdomain, None);
    assert!(serde_json::from_str::<OspfConfig>(r#"{"rdomain":256}"#).is_err());

    let mut cfg = ospf_config();
    cfg.rdomain = Some(0);
    cfg.fib_update = false;
    let expected = "\
# Managed by opnrs - do not edit
router-id 192.0.2.5
rdomain 0
fib-update no
area 0.0.0.0 {
    interface em0 {
    }
}
";
    assert_eq!(cfg.render_ospfd_conf(), expected);
    assert_eq!(render_ospfd_conf(&cfg), expected);

    // ospf6d.conf carries the same global rdomain line.
    let mut iface = ospf_iface_v6("em0");
    iface.metric = Some(10);
    cfg.areas[0].interfaces = vec![iface];
    let expected_v6 = "\
# Managed by opnrs - do not edit
router-id 192.0.2.5
rdomain 0
fib-update no
area 0.0.0.0 {
    interface em0 {
        metric 10
    }
}
";
    assert_eq!(cfg.render_ospf6d_conf(), expected_v6);
    assert_eq!(render_ospf6d_conf(&cfg), expected_v6);
}

#[test]
fn bgp_neighbor_debug_redacts_password() {
    let neighbor = BgpNeighbor {
        address: "192.0.2.1".parse().unwrap(),
        remote_as: 65001,
        description: String::new(),
        enabled: true,
        multihop: None,
        passive: false,
        password: Some("TopSecretBgpPassword".into()),
    };
    let debug = format!("{neighbor:?}");
    assert!(!debug.contains("TopSecretBgpPassword"), "{debug}");
    assert!(debug.contains("redacted"), "{debug}");
}
