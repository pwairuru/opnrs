use ipnet::IpNet;
use opnrs_core::{Id, Severity, ValidationReport};
use opnrs_net::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn id(s: &str) -> Id {
    Id::parse(s).unwrap()
}

fn v4(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn v6(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn iface(name: &str) -> Interface {
    Interface {
        name: name.to_string(),
        description: String::new(),
        enabled: true,
        ipv4: Ipv4Config::none(),
        ipv6: Ipv6Config::none(),
        mtu: None,
        rdomain: None,
        mpls: false,
    }
}

fn vlan(id_s: &str, device: &str, parent: &str, tag: u16) -> Vlan {
    Vlan {
        id: id(id_s),
        device: device.to_string(),
        parent: parent.to_string(),
        tag,
        description: String::new(),
        enabled: true,
        ipv4: Ipv4Config::none(),
        ipv6: Ipv6Config::none(),
        mtu: None,
        rxprio: None,
        txprio: None,
        rdomain: None,
    }
}

fn bridge(id_s: &str, device: &str, members: &[&str]) -> Bridge {
    Bridge {
        id: id(id_s),
        device: device.to_string(),
        members: members.iter().map(|s| s.to_string()).collect(),
        description: String::new(),
        enabled: true,
        ipv4: Ipv4Config::none(),
        ipv6: Ipv6Config::none(),
        mtu: None,
        rdomain: None,
    }
}

fn trunk(id_s: &str, device: &str, members: &[&str]) -> Trunk {
    Trunk {
        id: id(id_s),
        device: device.to_string(),
        members: members.iter().map(|s| s.to_string()).collect(),
        protocol: TrunkProto::Failover,
        description: String::new(),
        enabled: true,
        ipv4: Ipv4Config::none(),
        ipv6: Ipv6Config::none(),
        mtu: None,
        rdomain: None,
    }
}

fn gateway(id_s: &str, name: &str, interface: &str, address: &str) -> Gateway {
    let addr: IpAddr = address.parse().unwrap();
    Gateway {
        id: id(id_s),
        name: name.to_string(),
        interface: interface.to_string(),
        family: NetFamily::of_ip(&addr),
        address: addr,
        default_gateway: false,
        far: false,
        description: String::new(),
        enabled: true,
        rtable: None,
    }
}

fn route(id_s: &str, cidr: &str, gateway: &str) -> StaticRoute {
    StaticRoute {
        id: id(id_s),
        network: net(cidr),
        gateway: gateway.to_string(),
        description: String::new(),
        enabled: true,
        rtable: None,
    }
}

fn has_error(r: &ValidationReport, code: &str) -> bool {
    r.errors().any(|i| i.code == code)
}

fn has_warning(r: &ValidationReport, code: &str) -> bool {
    r.warnings().any(|i| i.code == code)
}

fn report_for(cfg: &NetworkConfig) -> ValidationReport {
    validate_network(cfg)
}

// ---------------------------------------------------------------------------
// Model / serialization
// ---------------------------------------------------------------------------

#[test]
fn default_network_config_is_empty() {
    let cfg = NetworkConfig::default();
    assert!(cfg.interfaces.is_empty());
    assert!(cfg.vlans.is_empty());
    assert!(cfg.bridges.is_empty());
    assert!(cfg.trunks.is_empty());
    assert!(cfg.gateways.is_empty());
    assert!(cfg.static_routes.is_empty());
    assert!(cfg.validate().is_valid());
}

#[test]
fn toml_partial_config_with_all_sections() {
    let text = r#"
[[interfaces]]
name = "em0"
description = "WAN"
mtu = 1500

[interfaces.ipv4]
mode = "dhcp"

[[interfaces]]
name = "em1"

[[interfaces]]
name = "em2"

[[interfaces]]
name = "em3"

[[interfaces]]
name = "em4"

[[vlans]]
id = "vlan10"
device = "vlan10"
parent = "em0"
tag = 10

[[bridges]]
id = "lan-bridge"
device = "bridge0"
members = ["em1", "em2"]

[[trunks]]
id = "lag0"
device = "trunk0"
members = ["em3", "em4"]
protocol = "loadbalance"

[[gateways]]
id = "gw4"
name = "WAN_GW"
interface = "vlan10"
family = "inet"
address = "192.168.1.1"
default_gateway = true

[[static_routes]]
id = "r1"
network = "10.0.0.0/8"
gateway = "WAN_GW"
"#;
    let cfg: NetworkConfig = toml::from_str(text).unwrap();
    assert_eq!(cfg.interfaces.len(), 5);
    assert_eq!(cfg.interfaces[0].name, "em0");
    assert_eq!(cfg.interfaces[0].ipv4.mode, Ipv4Mode::Dhcp);
    assert_eq!(cfg.interfaces[0].mtu, Some(1500));
    assert!(cfg.interfaces[0].ipv6.mode == Ipv6Mode::None);

    let v = &cfg.vlans[0];
    assert_eq!(v.device, "vlan10");
    assert!(v.description.is_empty());
    assert!(v.enabled);
    assert_eq!(v.ipv4, Ipv4Config::none());

    let b = &cfg.bridges[0];
    assert_eq!(b.members, vec!["em1", "em2"]);
    assert!(b.enabled);

    let t = &cfg.trunks[0];
    assert_eq!(t.protocol, TrunkProto::Loadbalance);
    assert!(t.enabled);

    let g = &cfg.gateways[0];
    assert!(g.default_gateway);
    assert!(!g.far);
    assert!(g.enabled);

    let r = &cfg.static_routes[0];
    assert!(r.enabled);
    assert!(r.description.is_empty());

    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
}

#[test]
fn toml_partial_vlan_defaults() {
    let cfg: NetworkConfig =
        toml::from_str("[[vlans]]\nid = \"v1\"\ndevice = \"vlan5\"\nparent = \"em0\"\ntag = 5\n")
            .unwrap();
    let v = &cfg.vlans[0];
    assert!(v.enabled);
    assert!(!v.ipv4.is_configured());
    assert_eq!(v.ipv6.mode, Ipv6Mode::None);
    assert_eq!(v.mtu, None);
}

#[test]
fn toml_partial_gateway_and_route_defaults() {
    let cfg: NetworkConfig = toml::from_str(
        r#"
[[gateways]]
id = "g1"
name = "gw1"
interface = "em0"
family = "inet"
address = "10.0.0.1"

[[static_routes]]
id = "r1"
network = "192.168.0.0/16"
gateway = "gw1"
"#,
    )
    .unwrap();
    assert!(!cfg.gateways[0].default_gateway);
    assert!(!cfg.gateways[0].far);
    assert!(cfg.gateways[0].enabled);
    assert!(cfg.static_routes[0].enabled);
    assert!(cfg.static_routes[0].description.is_empty());
}

#[test]
fn serde_json_roundtrip_full_config() {
    let cfg = NetworkConfig {
        interfaces: vec![
            Interface {
                name: "em0".into(),
                description: "LAN".into(),
                enabled: true,
                ipv4: Ipv4Config::static_address(v4("192.168.1.1"), 24),
                ipv6: Ipv6Config::static_address(v6("2001:db8::1"), 64),
                mtu: Some(1500),
                rdomain: None,
                mpls: false,
            },
            iface("em1"),
            iface("em2"),
        ],
        vlans: vec![vlan("v1", "vlan10", "em0", 10)],
        bridges: vec![bridge("b1", "bridge0", &["em1"])],
        trunks: vec![trunk("t1", "trunk0", &["em2"])],
        gateways: vec![gateway("g1", "gw1", "em0", "192.168.1.254")],
        static_routes: vec![route("r1", "10.0.0.0/8", "gw1")],
        ..Default::default()
    };
    let json = serde_json::to_string(&cfg).unwrap();
    let back: NetworkConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(cfg, back);
    assert!(back.validate().is_valid(), "{:?}", back.validate());
}

#[test]
fn enums_serialize_snake_case() {
    assert_eq!(serde_json::to_string(&Ipv4Mode::None).unwrap(), "\"none\"");
    assert_eq!(serde_json::to_string(&Ipv4Mode::Dhcp).unwrap(), "\"dhcp\"");
    assert_eq!(
        serde_json::to_string(&Ipv4Mode::Static).unwrap(),
        "\"static\""
    );
    assert_eq!(
        serde_json::to_string(&Ipv6Mode::Autoconf).unwrap(),
        "\"autoconf\""
    );
    assert_eq!(
        serde_json::to_string(&Ipv6Mode::Dhcp6).unwrap(),
        "\"dhcp6\""
    );
    assert_eq!(
        serde_json::to_string(&TrunkProto::Roundrobin).unwrap(),
        "\"roundrobin\""
    );
    assert_eq!(
        serde_json::to_string(&TrunkProto::Loadbalance).unwrap(),
        "\"loadbalance\""
    );
    assert_eq!(
        serde_json::to_string(&NetFamily::Inet6).unwrap(),
        "\"inet6\""
    );
    let m: Ipv4Mode = serde_json::from_str("\"static\"").unwrap();
    assert_eq!(m, Ipv4Mode::Static);
    let m6: Ipv6Mode = serde_json::from_str("\"dhcp6\"").unwrap();
    assert_eq!(m6, Ipv6Mode::Dhcp6);
    let p: TrunkProto = serde_json::from_str("\"broadcast\"").unwrap();
    assert_eq!(p, TrunkProto::Broadcast);
}

#[test]
fn ipv6_constructors() {
    let none = Ipv6Config::none();
    assert_eq!(none.mode, Ipv6Mode::None);
    assert!(none.address.is_none() && none.prefix_len.is_none());
    assert_eq!(Ipv6Config::autoconf().mode, Ipv6Mode::Autoconf);
    assert_eq!(Ipv6Config::dhcp6().mode, Ipv6Mode::Dhcp6);
    let s = Ipv6Config::static_address(v6("2001:db8::1"), 64);
    assert_eq!(s.mode, Ipv6Mode::Static);
    assert_eq!(s.address, Some(v6("2001:db8::1")));
    assert_eq!(s.prefix_len, Some(64));
}

#[test]
fn ipv4_nonstatic_constructors_have_no_address() {
    let dhcp = Ipv4Config::dhcp();
    assert_eq!(dhcp.mode, Ipv4Mode::Dhcp);
    assert!(dhcp.address.is_none() && dhcp.subnet_bits.is_none());
    let none = Ipv4Config::none();
    assert_eq!(none.mode, Ipv4Mode::None);
}

#[test]
fn partial_ipv4_config_defaults() {
    let c: Ipv4Config = toml::from_str("mode = \"static\"").unwrap();
    assert_eq!(c.mode, Ipv4Mode::Static);
    assert!(c.address.is_none());
    let d: Ipv4Config = toml::from_str("").unwrap();
    assert_eq!(d, Ipv4Config::none());
}

// ---------------------------------------------------------------------------
// valid_ifname
// ---------------------------------------------------------------------------

#[test]
fn valid_ifname_accepts_openbsd_names() {
    for name in [
        "em0",
        "em1",
        "vlan10",
        "bridge0",
        "trunk0",
        "pppoe0",
        "a",
        "a_1",
        "abcdefghijklmno",
    ] {
        assert!(valid_ifname(name), "{name} should be valid");
    }
    assert_eq!("abcdefghijklmno".len(), 15);
}

#[test]
fn valid_ifname_rejects_bad_names() {
    for name in [
        "",
        "Em0",
        "0em",
        "_em",
        "em-0",
        "em.0",
        "em 0",
        "em0\n",
        "abcdefghijklmnop", // 16 chars
        "é0",
        "em/0",
        "em0;rm",
    ] {
        assert!(!valid_ifname(name), "{name:?} should be invalid");
    }
}

// ---------------------------------------------------------------------------
// Device namespace & basic validation
// ---------------------------------------------------------------------------

#[test]
fn interface_with_none_mode_is_valid() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1")],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(r.is_valid(), "{r:?}");
    assert_eq!(r.warning_count(), 0);
}

#[test]
fn duplicate_interface_names_error() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em0")],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "duplicate_device"), "{r:?}");
}

#[test]
fn duplicate_device_across_types_error() {
    let base = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1")],
        vlans: vec![vlan("v1", "em1", "em0", 10)],
        ..Default::default()
    };
    let r = report_for(&base);
    assert!(has_error(&r, "duplicate_device"), "{r:?}");

    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1"), iface("em2")],
        bridges: vec![bridge("b1", "bridge0", &["em1"])],
        trunks: vec![trunk("t1", "bridge0", &["em2"])],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "duplicate_device"), "{r:?}");
}

#[test]
fn invalid_device_names_error() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1"), iface("em2"), iface("em3")],
        vlans: vec![vlan("v1", "Vlan10", "em0", 10)],
        bridges: vec![bridge("b1", "bridge-0", &["em1"])],
        trunks: vec![trunk("t1", "trunk 0", &["em2"])],
        ..Default::default()
    };
    let r = report_for(&cfg);
    let count = r.errors().filter(|i| i.code == "invalid_ifname").count();
    assert_eq!(count, 3, "{r:?}");
}

#[test]
fn invalid_interface_name_error() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("EM1")],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "invalid_ifname"), "{r:?}");
}

// ---------------------------------------------------------------------------
// VLAN validation
// ---------------------------------------------------------------------------

#[test]
fn vlan_basic_valid_with_interface_or_trunk_parent() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1"), iface("em2")],
        trunks: vec![trunk("t1", "trunk0", &["em2"])],
        vlans: vec![
            vlan("v1", "vlan10", "em0", 10),
            vlan("v2", "vlan20", "em1", 20),
            vlan("v3", "vlan42", "trunk0", 42),
        ],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(r.is_valid(), "{r:?}");
}

#[test]
fn vlan_tag_must_be_1_to_4094() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1"), iface("em2")],
        vlans: vec![
            vlan("v1", "vlan1", "em0", 0),
            vlan("v2", "vlan4095", "em1", 4095),
            vlan("v3", "vlan4094", "em2", 4094),
        ],
        ..Default::default()
    };
    let r = report_for(&cfg);
    let errors: Vec<_> = r
        .errors()
        .filter(|i| i.code == "invalid_vlan_tag")
        .collect();
    assert_eq!(errors.len(), 2, "{r:?}");
    assert!(!r.is_valid());
    // 4094 is valid: only the two bad tags are reported.
    assert_eq!(r.error_count(), 2, "{r:?}");
}

#[test]
fn vlan_parent_must_exist_in_interfaces_or_trunks() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        vlans: vec![vlan("v1", "vlan10", "em9", 10)],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "unknown_parent"), "{r:?}");
}

#[test]
fn vlan_parent_can_be_vlan_but_not_bridge() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1")],
        vlans: vec![
            vlan("v1", "vlan10", "em0", 10),
            vlan("v2", "vlan20", "vlan10", 20),
        ],
        bridges: vec![bridge("b1", "bridge0", &["em1"])],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(r.is_valid(), "{r:?}");

    let r2 = report_for(&NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1")],
        bridges: vec![bridge("b1", "bridge0", &["em1"])],
        vlans: vec![vlan("v1", "vlan10", "bridge0", 10)],
        ..Default::default()
    });
    assert!(has_error(&r2, "unknown_parent"), "{r2:?}");
}

#[test]
fn vlan_parent_cannot_be_self() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        vlans: vec![vlan("v1", "em0", "em0", 10)],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(!r.is_valid(), "{r:?}");
    assert!(has_error(&r, "self_parent"), "{r:?}");
}

#[test]
fn vlan_parent_must_be_valid_ifname() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        vlans: vec![vlan("v1", "vlan10", "EM0", 10)],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "invalid_parent"), "{r:?}");
}

#[test]
fn vlan_duplicate_parent_tag_error() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        vlans: vec![
            vlan("v1", "vlan10", "em0", 10),
            vlan("v2", "vlan11", "em0", 10),
        ],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "duplicate_vlan_tag"), "{r:?}");
}

#[test]
fn vlan_same_tag_on_different_parents_ok() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1")],
        vlans: vec![
            vlan("v1", "vlan10", "em0", 10),
            vlan("v2", "vlan11", "em1", 10),
        ],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(r.is_valid(), "{r:?}");
}

#[test]
fn vlan_duplicate_id_error() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        vlans: vec![
            vlan("v1", "vlan10", "em0", 10),
            vlan("v1", "vlan20", "em0", 20),
        ],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "duplicate_id"), "{r:?}");
}

// ---------------------------------------------------------------------------
// Description and MTU
// ---------------------------------------------------------------------------

#[test]
fn device_description_rules() {
    let mut a = iface("em0");
    a.description = "x".repeat(128);
    let mut b = iface("em1");
    b.description = "x".repeat(129);
    let mut c = iface("em2");
    c.description = "bad\"quote".into();
    let mut d = iface("em3");
    d.description = "bad\\slash".into();
    let mut e = iface("em4");
    e.description = "line\nbreak".into();
    let cfg = NetworkConfig {
        interfaces: vec![a, b, c, d, e],
        ..Default::default()
    };
    let r = report_for(&cfg);
    let errs: Vec<_> = r
        .errors()
        .filter(|i| i.code == "invalid_description")
        .collect();
    assert_eq!(errs.len(), 4, "{r:?}");
    assert!(errs.iter().all(|i| i.path.starts_with("interfaces[")));
}

#[test]
fn hostname_file_descriptions_reject_shell_metacharacters() {
    for payload in [
        "$(id)",
        "`id`",
        "wan; reboot",
        "wan | logger",
        "wan & touch /tmp/x",
        "wan $(touch /tmp/x)",
    ] {
        let mut i = iface("em0");
        i.description = payload.into();
        let cfg = NetworkConfig {
            interfaces: vec![i],
            ..Default::default()
        };
        assert!(
            has_error(&report_for(&cfg), "invalid_description"),
            "description {payload:?} must be rejected"
        );
    }
}

#[test]
fn vlan_bridge_trunk_descriptions_validated() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1"), iface("em2")],
        vlans: vec![{
            let mut v = vlan("v1", "vlan10", "em0", 10);
            v.description = "a\tb".into();
            v
        }],
        bridges: vec![{
            let mut b = bridge("b1", "bridge0", &["em1"]);
            b.description = "say \"hi\"".into();
            b
        }],
        trunks: vec![{
            let mut t = trunk("t1", "trunk0", &["em2"]);
            t.description = "x".repeat(200);
            t
        }],
        ..Default::default()
    };
    let r = report_for(&cfg);
    let errs = r
        .errors()
        .filter(|i| i.code == "invalid_description")
        .count();
    assert_eq!(errs, 3, "{r:?}");
}

#[test]
fn gateway_and_route_descriptions() {
    let cfg = NetworkConfig {
        interfaces: vec![{
            let mut i = iface("em0");
            i.ipv4 = Ipv4Config::static_address(v4("10.0.0.2"), 24);
            i
        }],
        gateways: vec![{
            let mut g = gateway("g1", "gw1", "em0", "10.0.0.1");
            g.description = "quoted \"ok\"".into();
            g
        }],
        static_routes: vec![{
            let mut r = route("r1", "192.168.0.0/16", "gw1");
            r.description = "bad\ncontrol".into();
            r
        }],
        ..Default::default()
    };
    let r = report_for(&cfg);
    let errs: Vec<_> = r
        .errors()
        .filter(|i| i.code == "invalid_description")
        .collect();
    assert_eq!(errs.len(), 1, "{r:?}");
    assert!(errs[0].path.starts_with("static_routes[0]"));

    let mut cfg2 = cfg;
    cfg2.static_routes[0].description = "y".repeat(129);
    cfg2.gateways[0].description = "z".repeat(129);
    let r2 = report_for(&cfg2);
    assert_eq!(
        r2.errors()
            .filter(|i| i.code == "invalid_description")
            .count(),
        2
    );
}

#[test]
fn mtu_bounds() {
    let mut ok576 = iface("em0");
    ok576.mtu = Some(576);
    let mut ok9000 = iface("em1");
    ok9000.mtu = Some(9000);
    let cfg = NetworkConfig {
        interfaces: vec![ok576, ok9000],
        ..Default::default()
    };
    assert!(report_for(&cfg).is_valid());

    for bad in [0u16, 575, 9001, u16::MAX] {
        let mut i = iface("em0");
        i.mtu = Some(bad);
        let r = report_for(&NetworkConfig {
            interfaces: vec![i],
            ..Default::default()
        });
        assert!(has_error(&r, "invalid_mtu"), "mtu {bad}: {r:?}");
    }
}

#[test]
fn mtu_validated_for_pseudo_devices_even_disabled() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1"), iface("em2")],
        vlans: vec![{
            let mut v = vlan("v1", "vlan10", "em0", 10);
            v.mtu = Some(9001);
            v.enabled = false;
            v
        }],
        bridges: vec![{
            let mut b = bridge("b1", "bridge0", &["em1"]);
            b.mtu = Some(100);
            b
        }],
        trunks: vec![{
            let mut t = trunk("t1", "trunk0", &["em2"]);
            t.mtu = Some(42);
            t.enabled = false;
            t
        }],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert_eq!(
        r.errors().filter(|i| i.code == "invalid_mtu").count(),
        3,
        "{r:?}"
    );
}

// ---------------------------------------------------------------------------
// IPv4 validation
// ---------------------------------------------------------------------------

#[test]
fn ipv4_static_valid_variants() {
    let mut i1 = iface("em0");
    i1.ipv4 = Ipv4Config::static_address(v4("192.168.1.1"), 24);
    let mut i2 = iface("em1");
    i2.ipv4 = Ipv4Config::static_address(v4("10.0.0.1"), 32);
    let mut i3 = iface("em2");
    i3.ipv4 = Ipv4Config::dhcp();
    let cfg = NetworkConfig {
        interfaces: vec![i1, i2, i3],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(r.is_valid(), "{r:?}");
}

#[test]
fn ipv4_static_missing_address_or_prefix_error() {
    for cfg_ip in [
        Ipv4Config {
            mode: Ipv4Mode::Static,
            address: Some(v4("10.0.0.1")),
            subnet_bits: None,
        },
        Ipv4Config {
            mode: Ipv4Mode::Static,
            address: None,
            subnet_bits: Some(24),
        },
        Ipv4Config {
            mode: Ipv4Mode::Static,
            address: None,
            subnet_bits: None,
        },
    ] {
        let mut i = iface("em0");
        i.ipv4 = cfg_ip;
        let r = report_for(&NetworkConfig {
            interfaces: vec![i],
            ..Default::default()
        });
        assert!(has_error(&r, "ipv4_static_incomplete"), "{r:?}");
    }
}

#[test]
fn ipv4_static_prefix_range() {
    for bits in [0u8, 33, 64, 255] {
        let mut i = iface("em0");
        i.ipv4 = Ipv4Config::static_address(v4("10.0.0.1"), bits);
        let r = report_for(&NetworkConfig {
            interfaces: vec![i],
            ..Default::default()
        });
        assert!(has_error(&r, "ipv4_invalid_prefix"), "bits {bits}: {r:?}");
    }
}

#[test]
fn ipv4_static_rejects_special_addresses() {
    for addr in [
        "0.0.0.0",
        "127.0.0.1",
        "127.255.255.254",
        "224.0.0.1",
        "239.255.255.255",
        "255.255.255.255",
    ] {
        let mut i = iface("em0");
        i.ipv4 = Ipv4Config::static_address(v4(addr), 24);
        let r = report_for(&NetworkConfig {
            interfaces: vec![i],
            ..Default::default()
        });
        assert!(has_error(&r, "ipv4_invalid_address"), "{addr}: {r:?}");
    }
}

#[test]
fn ipv4_nonstatic_with_address_fields_error() {
    let mut i1 = iface("em0");
    i1.ipv4 = Ipv4Config {
        mode: Ipv4Mode::None,
        address: Some(v4("10.0.0.1")),
        subnet_bits: None,
    };
    let mut i2 = iface("em1");
    i2.ipv4 = Ipv4Config {
        mode: Ipv4Mode::Dhcp,
        address: None,
        subnet_bits: Some(24),
    };
    let cfg = NetworkConfig {
        interfaces: vec![i1, i2],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert_eq!(
        r.errors()
            .filter(|i| i.code == "ipv4_unexpected_config")
            .count(),
        2,
        "{r:?}"
    );
}

#[test]
fn ipv4_validated_even_when_device_disabled() {
    let mut i = iface("em0");
    i.enabled = false;
    i.ipv4 = Ipv4Config::static_address(v4("127.0.0.1"), 24);
    let r = report_for(&NetworkConfig {
        interfaces: vec![i],
        ..Default::default()
    });
    assert!(has_error(&r, "ipv4_invalid_address"), "{r:?}");
}

// ---------------------------------------------------------------------------
// IPv6 validation
// ---------------------------------------------------------------------------

#[test]
fn ipv6_static_valid_and_modes() {
    let mut i1 = iface("em0");
    i1.ipv6 = Ipv6Config::static_address(v6("2001:db8::1"), 64);
    let mut i2 = iface("em1");
    i2.ipv6 = Ipv6Config::autoconf();
    let cfg = NetworkConfig {
        interfaces: vec![i1, i2],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(r.is_valid(), "{r:?}");

    // OpenBSD base has no DHCPv6 address client; SLAAC/static are supported.
    let mut i3 = iface("em2");
    i3.ipv6 = Ipv6Config::dhcp6();
    let r = report_for(&NetworkConfig {
        interfaces: vec![i3],
        ..Default::default()
    });
    assert!(has_error(&r, "ipv6_dhcp6_unsupported"), "{r:?}");
}

#[test]
fn ipv6_static_incomplete_and_prefix_range() {
    let mut incomplete = iface("em0");
    incomplete.ipv6 = Ipv6Config {
        mode: Ipv6Mode::Static,
        address: Some(v6("2001:db8::1")),
        prefix_len: None,
    };
    let r = report_for(&NetworkConfig {
        interfaces: vec![incomplete],
        ..Default::default()
    });
    assert!(has_error(&r, "ipv6_static_incomplete"), "{r:?}");

    for len in [0u8, 129, 200] {
        let mut i = iface("em0");
        i.ipv6 = Ipv6Config::static_address(v6("2001:db8::1"), len);
        let r = report_for(&NetworkConfig {
            interfaces: vec![i],
            ..Default::default()
        });
        assert!(has_error(&r, "ipv6_invalid_prefix"), "len {len}: {r:?}");
    }
}

#[test]
fn ipv6_static_rejects_special_addresses() {
    for addr in ["::", "::1", "ff02::1", "ff00::"] {
        let mut i = iface("em0");
        i.ipv6 = Ipv6Config::static_address(v6(addr), 64);
        let r = report_for(&NetworkConfig {
            interfaces: vec![i],
            ..Default::default()
        });
        assert!(has_error(&r, "ipv6_invalid_address"), "{addr}: {r:?}");
    }
}

#[test]
fn ipv6_nonstatic_with_address_fields_error() {
    let mut i = iface("em0");
    i.ipv6 = Ipv6Config {
        mode: Ipv6Mode::Autoconf,
        address: Some(v6("2001:db8::1")),
        prefix_len: None,
    };
    let mut j = iface("em1");
    j.ipv6 = Ipv6Config {
        mode: Ipv6Mode::None,
        address: None,
        prefix_len: Some(64),
    };
    let r = report_for(&NetworkConfig {
        interfaces: vec![i, j],
        ..Default::default()
    });
    assert_eq!(
        r.errors()
            .filter(|i| i.code == "ipv6_unexpected_config")
            .count(),
        2,
        "{r:?}"
    );
}

#[test]
fn duplicate_static_ipv4_across_devices_error() {
    let mut iface_cfg = iface("em0");
    iface_cfg.ipv4 = Ipv4Config::static_address(v4("10.0.0.1"), 24);
    let mut v = vlan("v1", "vlan10", "em0", 10);
    v.ipv4 = Ipv4Config::static_address(v4("10.0.0.1"), 24);
    let cfg = NetworkConfig {
        interfaces: vec![iface_cfg],
        vlans: vec![v],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "duplicate_ipv4"), "{r:?}");
    assert_eq!(r.errors().filter(|i| i.code == "duplicate_ipv4").count(), 1);
}

#[test]
fn duplicate_static_ipv6_across_bridge_and_trunk_error() {
    let mut b = bridge("b1", "bridge0", &["em1"]);
    b.ipv6 = Ipv6Config::static_address(v6("2001:db8::10"), 64);
    let mut t = trunk("t1", "trunk0", &["em2"]);
    t.ipv6 = Ipv6Config::static_address(v6("2001:db8::10"), 64);
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1"), iface("em2")],
        bridges: vec![b],
        trunks: vec![t],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "duplicate_ipv6"), "{r:?}");
}

#[test]
fn same_subnet_on_two_interfaces_allowed() {
    let mut a = iface("em0");
    a.ipv4 = Ipv4Config::static_address(v4("10.0.0.1"), 24);
    let mut b = iface("em1");
    b.ipv4 = Ipv4Config::static_address(v4("10.0.0.2"), 24);
    let r = report_for(&NetworkConfig {
        interfaces: vec![a, b],
        ..Default::default()
    });
    assert!(r.is_valid(), "{r:?}");
}

// ---------------------------------------------------------------------------
// Bridge validation
// ---------------------------------------------------------------------------

#[test]
fn bridge_empty_members_error() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        bridges: vec![bridge("b1", "bridge0", &[])],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "empty_members"), "{r:?}");
}

#[test]
fn bridge_members_must_exist() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        bridges: vec![bridge("b1", "bridge0", &["em9"])],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "unknown_member"), "{r:?}");
}

#[test]
fn bridge_member_self_error() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        bridges: vec![bridge("b1", "bridge0", &["bridge0"])],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "self_member"), "{r:?}");
}

#[test]
fn bridge_duplicate_member_within_bridge_error() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1")],
        bridges: vec![bridge("b1", "bridge0", &["em0", "em0"])],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "duplicate_member"), "{r:?}");
}

#[test]
fn bridge_member_cannot_be_in_two_bridges() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1"), iface("em2")],
        bridges: vec![
            bridge("b1", "bridge0", &["em0", "em1"]),
            bridge("b2", "bridge1", &["em0"]),
        ],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "member_in_multiple_bridges"), "{r:?}");
}

#[test]
fn bridge_member_may_be_vlan_or_trunk() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1"), iface("em2")],
        vlans: vec![vlan("v1", "vlan10", "em0", 10)],
        trunks: vec![trunk("t1", "trunk0", &["em1"])],
        bridges: vec![bridge("b1", "bridge0", &["vlan10", "trunk0", "em2"])],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(r.is_valid(), "{r:?}");
}

#[test]
fn bridge_invalid_member_name_and_duplicate_id() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1")],
        bridges: vec![
            bridge("b1", "bridge0", &["em0", "EM1"]),
            bridge("b1", "bridge1", &["em1"]),
        ],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "invalid_member"), "{r:?}");
    assert!(has_error(&r, "duplicate_id"), "{r:?}");
}

// ---------------------------------------------------------------------------
// Trunk validation
// ---------------------------------------------------------------------------

#[test]
fn trunk_empty_members_error() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        trunks: vec![trunk("t1", "trunk0", &[])],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "empty_members"), "{r:?}");
}

#[test]
fn trunk_members_must_be_physical_interfaces() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1")],
        vlans: vec![vlan("v1", "vlan10", "em0", 10)],
        trunks: vec![trunk("t1", "trunk0", &["vlan10"])],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "unknown_member"), "{r:?}");
}

#[test]
fn trunk_member_self_and_duplicate_error() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1")],
        trunks: vec![trunk("t1", "trunk0", &["em0", "em0", "trunk0"])],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "duplicate_member"), "{r:?}");
    assert!(has_error(&r, "self_member"), "{r:?}");
}

#[test]
fn trunk_member_in_two_trunks_error() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1"), iface("em2")],
        trunks: vec![
            trunk("t1", "trunk0", &["em0", "em1"]),
            trunk("t2", "trunk1", &["em1", "em2"]),
        ],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "member_in_multiple_trunks"), "{r:?}");
}

#[test]
fn trunk_member_in_bridge_error() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1")],
        bridges: vec![bridge("b1", "bridge0", &["em0"])],
        trunks: vec![trunk("t1", "trunk0", &["em0", "em1"])],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "member_in_bridge_and_trunk"), "{r:?}");
}

#[test]
fn trunk_invalid_member_name_and_duplicate_id() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1")],
        trunks: vec![
            trunk("t1", "trunk0", &["em0", "em 1"]),
            trunk("t1", "trunk1", &["em1"]),
        ],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "invalid_member"), "{r:?}");
    assert!(has_error(&r, "duplicate_id"), "{r:?}");
}

#[test]
fn trunk_protocol_variants_valid() {
    let interfaces = vec![
        iface("em0"),
        iface("em1"),
        iface("em2"),
        iface("em3"),
        iface("em4"),
        iface("em5"),
        iface("em6"),
        iface("em7"),
        iface("em8"),
        iface("em9"),
    ];
    let protos = [
        TrunkProto::Failover,
        TrunkProto::Loadbalance,
        TrunkProto::Roundrobin,
        TrunkProto::None,
        TrunkProto::Broadcast,
    ];
    let trunks = protos
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let mut t = trunk(
                &format!("t{i}"),
                &format!("trunk{i}"),
                &[&format!("em{}", i * 2), &format!("em{}", i * 2 + 1)],
            );
            t.protocol = *p;
            t
        })
        .collect();
    let cfg = NetworkConfig {
        interfaces,
        trunks,
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(r.is_valid(), "{r:?}");
}

// ---------------------------------------------------------------------------
// Gateway validation
// ---------------------------------------------------------------------------

#[test]
fn gateway_valid_and_interface_may_be_pseudo_device() {
    let mut i = iface("em0");
    i.ipv4 = Ipv4Config::static_address(v4("192.168.1.2"), 24);
    let mut v = vlan("v1", "vlan10", "em0", 10);
    v.ipv4 = Ipv4Config::static_address(v4("10.0.0.2"), 24);
    v.ipv6 = Ipv6Config::static_address(v6("2001:db8:1::2"), 64);
    let mut g4 = gateway("g1", "WAN_GW", "vlan10", "10.0.0.1");
    g4.default_gateway = true;
    let mut g6 = gateway("g2", "WAN_GW6", "vlan10", "2001:db8:1::1");
    g6.default_gateway = true;
    let cfg = NetworkConfig {
        interfaces: vec![i],
        vlans: vec![v],
        gateways: vec![g4, g6],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(r.is_valid(), "{r:?}");
    assert_eq!(r.warning_count(), 0);
}

#[test]
fn gateway_name_rules() {
    let base_iface = || {
        let mut i = iface("em0");
        i.ipv4 = Ipv4Config::static_address(v4("10.0.0.2"), 24);
        i
    };
    let long = "A".repeat(32);
    for bad in ["", "1gw", "gw-1", "gw 1", &long, "_gw"] {
        let cfg = NetworkConfig {
            interfaces: vec![base_iface()],
            gateways: vec![gateway("g1", bad, "em0", "10.0.0.1")],
            ..Default::default()
        };
        let r = report_for(&cfg);
        assert!(has_error(&r, "invalid_gateway_name"), "{bad:?}: {r:?}");
    }
    let ok31 = format!("A{}", "b".repeat(30));
    assert_eq!(ok31.len(), 31);
    let cfg = NetworkConfig {
        interfaces: vec![base_iface()],
        gateways: vec![gateway("g1", &ok31, "em0", "10.0.0.1")],
        ..Default::default()
    };
    assert!(report_for(&cfg).is_valid());
}

#[test]
fn gateway_duplicate_names_case_insensitive_and_duplicate_ids() {
    let mut i = iface("em0");
    i.ipv4 = Ipv4Config::static_address(v4("10.0.0.2"), 24);
    let cfg = NetworkConfig {
        interfaces: vec![i],
        gateways: vec![
            gateway("g1", "WanGw", "em0", "10.0.0.1"),
            gateway("g1", "wangw", "em0", "10.0.0.2"),
        ],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "duplicate_gateway_name"), "{r:?}");
    assert!(has_error(&r, "duplicate_id"), "{r:?}");
}

#[test]
fn gateway_interface_must_exist_and_be_valid() {
    let cfg = NetworkConfig {
        interfaces: vec![{
            let mut i = iface("em0");
            i.ipv4 = Ipv4Config::static_address(v4("10.0.0.2"), 24);
            i
        }],
        gateways: vec![gateway("g1", "gw1", "em9", "10.0.0.1")],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "unknown_gateway_interface"), "{r:?}");

    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        gateways: vec![gateway("g1", "gw1", "EM0", "10.0.0.1")],
        ..Default::default()
    };
    let r = report_for(&cfg);
    assert!(has_error(&r, "invalid_gateway_interface"), "{r:?}");
}

#[test]
fn gateway_family_mismatch_error() {
    let mut i = iface("em0");
    i.ipv4 = Ipv4Config::static_address(v4("10.0.0.2"), 24);
    let mut g = gateway("g1", "gw1", "em0", "10.0.0.1");
    g.family = NetFamily::Inet6;
    let r = report_for(&NetworkConfig {
        interfaces: vec![i.clone()],
        gateways: vec![g],
        ..Default::default()
    });
    assert!(has_error(&r, "gateway_family_mismatch"), "{r:?}");

    let mut g2 = gateway("g2", "gw2", "em0", "2001:db8::1");
    g2.family = NetFamily::Inet;
    let r = report_for(&NetworkConfig {
        interfaces: vec![i],
        gateways: vec![g2],
        ..Default::default()
    });
    assert!(has_error(&r, "gateway_family_mismatch"), "{r:?}");
}

#[test]
fn gateway_invalid_addresses_error() {
    let interfaces = vec![iface("em0")];
    for addr in [
        "0.0.0.0",
        "127.0.0.1",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "ff02::1",
    ] {
        let cfg = NetworkConfig {
            interfaces: interfaces.clone(),
            gateways: vec![gateway("g1", "gw1", "em0", addr)],
            ..Default::default()
        };
        let r = report_for(&cfg);
        assert!(has_error(&r, "invalid_gateway_address"), "{addr}: {r:?}");
    }
}

#[test]
fn gateway_at_most_one_default_per_family() {
    let mut i = iface("em0");
    i.ipv4 = Ipv4Config::static_address(v4("10.0.0.2"), 24);
    i.ipv6 = Ipv6Config::static_address(v6("2001:db8::2"), 64);
    let mut a = gateway("g1", "gw1", "em0", "10.0.0.1");
    a.default_gateway = true;
    let mut b = gateway("g2", "gw2", "em0", "10.0.0.3");
    b.default_gateway = true;
    let mut c = gateway("g3", "gw3", "em0", "2001:db8::1");
    c.default_gateway = true;
    let r = report_for(&NetworkConfig {
        interfaces: vec![i.clone()],
        gateways: vec![a.clone(), b.clone(), c.clone()],
        ..Default::default()
    });
    assert_eq!(
        r.errors()
            .filter(|i| i.code == "duplicate_default_gateway")
            .count(),
        1,
        "{r:?}"
    );

    // One default per family is fine.
    let r = report_for(&NetworkConfig {
        interfaces: vec![i],
        gateways: vec![a, c],
        ..Default::default()
    });
    assert!(r.is_valid(), "{r:?}");
}

#[test]
fn disabled_gateway_not_counted_as_default() {
    let mut i = iface("em0");
    i.ipv4 = Ipv4Config::static_address(v4("10.0.0.2"), 24);
    let mut a = gateway("g1", "gw1", "em0", "10.0.0.1");
    a.default_gateway = true;
    let mut b = gateway("g2", "gw2", "em0", "10.0.0.3");
    b.default_gateway = true;
    b.enabled = false;
    let r = report_for(&NetworkConfig {
        interfaces: vec![i],
        gateways: vec![a, b],
        ..Default::default()
    });
    assert!(r.is_valid(), "{r:?}");
}

#[test]
fn gateway_far_enabled_is_error() {
    let mut i = iface("em0");
    i.ipv4 = Ipv4Config::static_address(v4("10.0.0.2"), 24);
    let mut g = gateway("g1", "gw1", "em0", "172.16.0.1");
    g.far = true;
    let r = report_for(&NetworkConfig {
        interfaces: vec![i.clone()],
        gateways: vec![g.clone()],
        ..Default::default()
    });
    assert!(has_error(&r, "far_gateway_enabled"), "{r:?}");

    g.enabled = false;
    let r = report_for(&NetworkConfig {
        interfaces: vec![i],
        gateways: vec![g],
        ..Default::default()
    });
    assert!(r.is_valid(), "{r:?}");
    assert_eq!(r.warning_count(), 0);
}

#[test]
fn gateway_off_link_warning_and_on_link_ok() {
    let mut i = iface("em0");
    i.ipv4 = Ipv4Config::static_address(v4("192.168.1.2"), 24);
    i.ipv6 = Ipv6Config::static_address(v6("2001:db8:1::2"), 64);
    let gw4 = gateway("g1", "gw4", "em0", "10.0.0.1");
    let gw6 = gateway("g2", "gw6", "em0", "2001:db8:2::1");
    let r = report_for(&NetworkConfig {
        interfaces: vec![i.clone()],
        gateways: vec![gw4, gw6],
        ..Default::default()
    });
    assert!(r.is_valid());
    assert!(has_warning(&r, "gateway_off_link"), "{r:?}");
    assert_eq!(
        r.warnings()
            .filter(|i| i.code == "gateway_off_link")
            .count(),
        2,
        "{r:?}"
    );
    assert!(r.warnings().all(|i| i.severity == Severity::Warning));

    let on4 = gateway("g3", "gw4ok", "em0", "192.168.1.1");
    let on6 = gateway("g4", "gw6ok", "em0", "2001:db8:1::1");
    let r = report_for(&NetworkConfig {
        interfaces: vec![i],
        gateways: vec![on4, on6],
        ..Default::default()
    });
    assert_eq!(r.warning_count(), 0, "{r:?}");
}

#[test]
fn gateway_off_link_skipped_for_dhcp_autoconf_and_disabled() {
    let mut i = iface("em0");
    i.ipv4 = Ipv4Config::dhcp();
    i.ipv6 = Ipv6Config::autoconf();
    let mut g1 = gateway("g1", "gw4", "em0", "10.0.0.1");
    let mut g2 = gateway("g2", "gw6", "em0", "2001:db8::1");
    let r = report_for(&NetworkConfig {
        interfaces: vec![i.clone()],
        gateways: vec![g1.clone(), g2.clone()],
        ..Default::default()
    });
    assert_eq!(r.warning_count(), 0, "{r:?}");

    // Disabled gateway with static off-link address produces no warning.
    g1.enabled = false;
    g2.enabled = false;
    let mut i2 = iface("em0");
    i2.ipv4 = Ipv4Config::static_address(v4("10.0.0.2"), 24);
    let r = report_for(&NetworkConfig {
        interfaces: vec![i2],
        gateways: vec![g1],
        ..Default::default()
    });
    assert_eq!(r.warning_count(), 0, "{r:?}");
}

// ---------------------------------------------------------------------------
// Static routes
// ---------------------------------------------------------------------------

fn route_base() -> NetworkConfig {
    let mut i = iface("em0");
    i.ipv4 = Ipv4Config::static_address(v4("10.0.0.2"), 24);
    i.ipv6 = Ipv6Config::static_address(v6("2001:db8::2"), 64);
    let mut g4 = gateway("g1", "gw4", "em0", "10.0.0.1");
    g4.default_gateway = true;
    let mut g6 = gateway("g2", "gw6", "em0", "2001:db8::1");
    g6.default_gateway = true;
    NetworkConfig {
        interfaces: vec![i],
        gateways: vec![g4, g6],
        ..Default::default()
    }
}

#[test]
fn static_routes_valid_v4_and_v6() {
    let mut cfg = route_base();
    cfg.static_routes = vec![
        route("r1", "192.168.0.0/16", "gw4"),
        route("r2", "2001:db8:99::/48", "gw6"),
        route("r3", "172.16.5.4/32", "gw4"),
    ];
    let r = report_for(&cfg);
    assert!(r.is_valid(), "{r:?}");
}

#[test]
fn static_route_rejects_default_v4_and_v6() {
    for (cidr, gw) in [("0.0.0.0/0", "gw4"), ("::/0", "gw6")] {
        let mut cfg = route_base();
        cfg.static_routes = vec![route("r1", cidr, gw)];
        let r = report_for(&cfg);
        let issue = r
            .errors()
            .find(|i| i.code == "default_route_use_gateway")
            .unwrap_or_else(|| panic!("{cidr}: {r:?}"));
        assert!(issue.message.contains("default_gateway"), "{issue:?}");
    }
}

#[test]
fn static_route_unknown_gateway_error() {
    let mut cfg = route_base();
    cfg.static_routes = vec![route("r1", "192.168.0.0/16", "nope")];
    let r = report_for(&cfg);
    assert!(has_error(&r, "unknown_gateway"), "{r:?}");
}

#[test]
fn static_route_disabled_gateway_error() {
    let mut cfg = route_base();
    cfg.gateways[0].enabled = false;
    cfg.static_routes = vec![route("r1", "192.168.0.0/16", "gw4")];
    let r = report_for(&cfg);
    assert!(has_error(&r, "disabled_gateway"), "{r:?}");
}

#[test]
fn static_route_family_mismatch_error() {
    let mut cfg = route_base();
    cfg.static_routes = vec![route("r1", "192.168.0.0/16", "gw6")];
    let r = report_for(&cfg);
    assert!(has_error(&r, "route_family_mismatch"), "{r:?}");
}

#[test]
fn static_route_duplicate_network_and_id_error() {
    let mut cfg = route_base();
    cfg.static_routes = vec![
        route("r1", "192.168.0.0/16", "gw4"),
        route("r2", "192.168.0.0/16", "gw4"),
    ];
    let r = report_for(&cfg);
    assert!(has_error(&r, "duplicate_route"), "{r:?}");

    let mut cfg = route_base();
    cfg.static_routes = vec![
        route("r1", "192.168.0.0/16", "gw4"),
        route("r1", "172.16.0.0/12", "gw4"),
    ];
    let r = report_for(&cfg);
    assert!(has_error(&r, "duplicate_id"), "{r:?}");
}
