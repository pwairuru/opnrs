use opnrs_core::{Error, Id};
use opnrs_net::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const HDR: &str = "# Managed by opnrs - do not edit\n";

fn id(s: &str) -> Id {
    Id::parse(s).unwrap()
}

fn v4(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn v6(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

fn addr(s: &str) -> IpAddr {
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

fn gateway(id_s: &str, name: &str, address: &str) -> Gateway {
    let a = addr(address);
    Gateway {
        id: id(id_s),
        name: name.to_string(),
        interface: "em0".to_string(),
        family: NetFamily::of_ip(&a),
        address: a,
        default_gateway: false,
        far: false,
        description: String::new(),
        enabled: true,
        rtable: None,
    }
}

fn alias(id_s: &str, interface: &str, address: &str) -> IpAlias {
    IpAlias {
        id: id(id_s),
        interface: interface.to_string(),
        address: addr(address),
        description: String::new(),
        enabled: true,
    }
}

fn pppoe(id_s: &str, device: &str, parent: &str) -> PppoeInterface {
    PppoeInterface {
        id: id(id_s),
        device: device.to_string(),
        parent: parent.to_string(),
        description: String::new(),
        enabled: true,
        auth_proto: PppoeAuthProto::Pap,
        auth_name: "testcaller".into(),
        auth_key: Some("donttell".into()),
        peer_proto: None,
        peer_name: String::new(),
        peer_key: None,
        peer_flags: Vec::new(),
        service: None,
        ac: None,
        mtu: None,
        ipv6_eui64: false,
        add_default_route: false,
        dial_on_demand: false,
        add_ipv6_default_route: false,
        rdomain: None,
    }
}

fn tunnel(id_s: &str, device: &str, kind: TunnelKind, local: &str) -> TunnelInterface {
    TunnelInterface {
        id: id(id_s),
        device: device.to_string(),
        kind,
        description: String::new(),
        enabled: true,
        parent: None,
        local: addr(local),
        remote: None,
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

fn member(gateway: &str, weight: Option<u16>) -> GatewayGroupMember {
    GatewayGroupMember {
        gateway: gateway.to_string(),
        weight,
    }
}

fn group(id_s: &str, name: &str, gateways: &[&str]) -> GatewayGroup {
    GatewayGroup {
        id: id(id_s),
        name: name.to_string(),
        mode: GatewayGroupMode::Failover,
        members: gateways.iter().map(|g| member(g, None)).collect(),
        check_targets: vec![],
        check_interval_secs: 5,
        check_timeout_ms: 1000,
        failures_threshold: 3,
        successes_threshold: 2,
        enabled: true,
        description: String::new(),
    }
}

fn has_error(r: &opnrs_core::ValidationReport, code: &str) -> bool {
    r.errors().any(|i| i.code == code)
}

// ---------------------------------------------------------------------------
// Serde defaults and serialization
// ---------------------------------------------------------------------------

#[test]
fn default_network_config_new_sections_empty() {
    let cfg = NetworkConfig::default();
    assert!(cfg.ip_aliases.is_empty());
    assert!(cfg.pppoe_interfaces.is_empty());
    assert!(cfg.tunnels.is_empty());
    assert!(cfg.gateway_groups.is_empty());
    assert!(cfg.validate().is_valid());
}

#[test]
fn toml_partial_new_sections_use_defaults() {
    let text = r#"
[[interfaces]]
name = "em0"

[[gateways]]
id = "gw1"
name = "WAN_GW"
interface = "em0"
family = "inet"
address = "192.0.2.1"

[[gateway_groups]]
id = "grp1"
name = "WAN_GROUP"

[[gateway_groups.members]]
gateway = "WAN_GW"

[[ip_aliases]]
id = "a1"
interface = "em0"
address = "192.0.2.10"

[[pppoe_interfaces]]
id = "p1"
device = "pppoe0"
parent = "em0"

[[tunnels]]
id = "t1"
device = "gif0"
kind = "gif"
local = "192.0.2.1"
remote = "192.0.2.2"
"#;
    let cfg: NetworkConfig = toml::from_str(text).unwrap();
    let a = &cfg.ip_aliases[0];
    assert!(a.description.is_empty());
    assert!(a.enabled);

    let p = &cfg.pppoe_interfaces[0];
    assert_eq!(p.auth_proto, PppoeAuthProto::Pap);
    assert_eq!(p.auth_name, "");
    assert_eq!(p.auth_key, None);
    assert_eq!(p.service, None);
    assert_eq!(p.ac, None);
    assert_eq!(p.mtu, None);
    assert!(!p.ipv6_eui64);
    assert!(!p.add_default_route);
    assert!(p.description.is_empty());
    assert!(p.enabled);

    let t = &cfg.tunnels[0];
    assert_eq!(t.kind, TunnelKind::Gif);
    assert_eq!(t.description, "");
    assert!(t.enabled);
    assert_eq!(t.parent, None);
    assert_eq!(t.remote, Some(addr("192.0.2.2")));
    assert_eq!(t.remote_port, None);
    assert_eq!(t.vnetid, None);
    assert_eq!(t.ttl, None);
    assert_eq!(t.mtu, None);
    assert_eq!(t.ipv4, Ipv4Config::none());
    assert_eq!(t.ipv6, Ipv6Config::none());

    let g = &cfg.gateway_groups[0];
    assert_eq!(g.mode, GatewayGroupMode::Failover);
    assert_eq!(g.members[0].weight, None);
    assert!(g.check_targets.is_empty());
    assert_eq!(g.check_interval_secs, 5);
    assert_eq!(g.check_timeout_ms, 1000);
    assert_eq!(g.failures_threshold, 3);
    assert_eq!(g.successes_threshold, 2);
    assert!(g.enabled);
    assert!(g.description.is_empty());

    // The PPPoE entry lacks credentials and is rejected; everything else is valid.
    let report = cfg.validate();
    assert!(has_error(&report, "auth_name_required"), "{report:?}");
    assert!(has_error(&report, "auth_key_required"), "{report:?}");
}

#[test]
fn new_sections_json_roundtrip() {
    let mut p = pppoe("p1", "pppoe0", "em0");
    p.ipv6_eui64 = true;
    p.add_default_route = true;
    p.mtu = Some(1492);
    let mut t = tunnel("t1", "vxlan5", TunnelKind::Vxlan, "192.0.2.1");
    t.remote = Some(addr("239.1.1.100"));
    t.remote_port = Some(4789);
    t.vnetid = Some(42);
    t.ttl = Some(16);
    t.parent = Some("em0".into());
    t.ipv4 = Ipv4Config::static_address(v4("10.9.0.1"), 24);
    let g = GatewayGroup {
        id: id("grp1"),
        name: "LB_GROUP".to_string(),
        mode: GatewayGroupMode::LoadBalance,
        members: vec![member("GW1", Some(2)), member("GW2", None)],
        check_targets: vec![addr("192.0.2.254")],
        check_interval_secs: 10,
        check_timeout_ms: 500,
        failures_threshold: 4,
        successes_threshold: 5,
        enabled: true,
        description: "load balancer".into(),
    };
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1")],
        ip_aliases: vec![alias("a1", "em0", "192.0.2.10")],
        pppoe_interfaces: vec![p],
        tunnels: vec![t],
        gateways: vec![
            gateway("gw1", "GW1", "192.0.2.1"),
            gateway("gw2", "GW2", "192.0.2.2"),
        ],
        gateway_groups: vec![g],
        ..Default::default()
    };
    let json = serde_json::to_string(&cfg).unwrap();
    let back: NetworkConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(cfg, back);
    assert!(back.validate().is_valid(), "{:?}", back.validate());
}

#[test]
fn new_enums_serialize_snake_case_and_defaults() {
    assert_eq!(
        serde_json::to_string(&PppoeAuthProto::Pap).unwrap(),
        "\"pap\""
    );
    assert_eq!(
        serde_json::to_string(&PppoeAuthProto::Chap).unwrap(),
        "\"chap\""
    );
    assert_eq!(
        serde_json::to_string(&PppoeAuthProto::None).unwrap(),
        "\"none\""
    );
    assert_eq!(PppoeAuthProto::default(), PppoeAuthProto::Pap);
    assert_eq!(
        serde_json::to_string(&TunnelKind::Vxlan).unwrap(),
        "\"vxlan\""
    );
    assert_eq!(
        serde_json::to_string(&GatewayGroupMode::LoadBalance).unwrap(),
        "\"load_balance\""
    );
    assert_eq!(GatewayGroupMode::default(), GatewayGroupMode::Failover);
    let proto: PppoeAuthProto = serde_json::from_str("\"chap\"").unwrap();
    assert_eq!(proto, PppoeAuthProto::Chap);
}

// ---------------------------------------------------------------------------
// IP aliases
// ---------------------------------------------------------------------------

#[test]
fn ip_alias_valid_on_all_parent_device_types() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1"), iface("em2")],
        vlans: vec![vlan("v1", "vlan10", "em0", 10)],
        bridges: vec![bridge("b1", "bridge0", &["em1"])],
        trunks: vec![trunk("t1", "trunk0", &["em2"])],
        ip_aliases: vec![
            alias("a1", "em0", "192.0.2.10"),
            alias("a2", "vlan10", "192.0.2.11"),
            alias("a3", "bridge0", "2001:db8::10"),
            alias("a4", "trunk0", "2001:db8::11"),
        ],
        ..Default::default()
    };
    let r = cfg.validate();
    assert!(r.is_valid(), "{r:?}");
    assert_eq!(r.warning_count(), 0);
}

#[test]
fn ip_alias_validation_errors() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        pppoe_interfaces: vec![pppoe("p1", "pppoe0", "em0")],
        ip_aliases: vec![
            alias("a1", "em9", "192.0.2.10"),
            alias("a2", "EM0", "192.0.2.11"),
            alias("a3", "pppoe0", "192.0.2.12"),
            alias("a1", "em0", "192.0.2.13"),
        ],
        ..Default::default()
    };
    let r = cfg.validate();
    assert!(has_error(&r, "unknown_interface"), "{r:?}");
    assert!(has_error(&r, "invalid_interface"), "{r:?}");
    assert!(has_error(&r, "duplicate_id"), "{r:?}");
    // Alias on PPPoE is rejected (only interfaces/vlans/bridges/trunks).
    assert_eq!(
        r.errors()
            .filter(|i| i.path == "ip_aliases[2].interface")
            .count(),
        1,
        "{r:?}"
    );
}

#[test]
fn ip_alias_duplicate_same_interface_but_not_across_interfaces() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1")],
        ip_aliases: vec![
            alias("a1", "em0", "192.0.2.10"),
            alias("a2", "em0", "192.0.2.10"),
        ],
        ..Default::default()
    };
    let r = cfg.validate();
    assert!(has_error(&r, "duplicate_alias"), "{r:?}");
    assert_eq!(
        r.errors().filter(|i| i.code == "duplicate_alias").count(),
        1
    );

    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1")],
        ip_aliases: vec![
            alias("a1", "em0", "192.0.2.10"),
            alias("a2", "em1", "192.0.2.10"),
        ],
        ..Default::default()
    };
    assert!(cfg.validate().is_valid());
}

#[test]
fn ip_alias_invalid_address_and_description() {
    for bad in [
        "0.0.0.0",
        "127.0.0.1",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "ff02::1",
    ] {
        let cfg = NetworkConfig {
            interfaces: vec![iface("em0")],
            ip_aliases: vec![alias("a1", "em0", bad)],
            ..Default::default()
        };
        let r = cfg.validate();
        assert!(has_error(&r, "invalid_alias_address"), "{bad}: {r:?}");
    }
    let mut a = alias("a1", "em0", "192.0.2.10");
    a.description = "bad\nline".into();
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        ip_aliases: vec![a],
        ..Default::default()
    };
    let r = cfg.validate();
    assert!(has_error(&r, "invalid_description"), "{r:?}");
}

#[test]
fn ip_alias_hostname_lines_inserted_before_up() {
    let mut em0 = iface("em0");
    em0.description = "WAN".into();
    em0.ipv4 = Ipv4Config::static_address(v4("192.0.2.1"), 24);
    let mut v = vlan("v1", "vlan10", "em0", 10);
    v.ipv4 = Ipv4Config::dhcp();
    let b = bridge("b1", "bridge0", &["em0"]);
    let t = trunk("t1", "trunk0", &["em0"]);
    let mut disabled_alias = alias("a4", "em0", "192.0.2.99");
    disabled_alias.enabled = false;
    let cfg = NetworkConfig {
        interfaces: vec![em0],
        vlans: vec![v],
        bridges: vec![b],
        trunks: vec![t],
        ip_aliases: vec![
            alias("a1", "em0", "192.0.2.10"),
            alias("a2", "em0", "2001:db8::10"),
            disabled_alias,
            alias("a3", "vlan10", "10.0.0.10"),
            alias("a5", "bridge0", "172.16.0.10"),
            alias("a6", "trunk0", "172.16.1.10"),
        ],
        ..Default::default()
    };
    let artifacts = cfg.hostname_artifacts();
    let content = |name: &str| {
        artifacts
            .iter()
            .find(|a| a.path == format!("etc/hostname.{name}"))
            .unwrap()
            .text_content()
            .unwrap()
            .to_string()
    };
    assert_eq!(
        content("em0"),
        format!(
            "{HDR}description \"WAN\"\ninet 192.0.2.1 255.255.255.0\ninet alias 192.0.2.10 255.255.255.255\ninet6 alias 2001:db8::10 128\nup\n"
        )
    );
    assert_eq!(
        content("vlan10"),
        format!("{HDR}parent em0 vnetid 10\ndhcp\ninet alias 10.0.0.10 255.255.255.255\nup\n")
    );
    assert!(content("bridge0").contains("inet alias"));
    assert!(content("trunk0").contains("inet alias"));
}

#[test]
fn ip_alias_not_rendered_on_disabled_parent() {
    let mut em0 = iface("em0");
    em0.enabled = false;
    let cfg = NetworkConfig {
        interfaces: vec![em0],
        ip_aliases: vec![alias("a1", "em0", "192.0.2.10")],
        ..Default::default()
    };
    let artifacts = cfg.hostname_artifacts();
    assert_eq!(artifacts[0].text_content().unwrap(), format!("{HDR}down\n"));
}

#[test]
fn render_ip_alias_line_formats() {
    let a4 = alias("a1", "em0", "192.0.2.10");
    assert_eq!(
        render_ip_alias_line(&a4),
        "inet alias 192.0.2.10 255.255.255.255\n"
    );
    let a6 = alias("a2", "em0", "2001:db8::10");
    assert_eq!(render_ip_alias_line(&a6), "inet6 alias 2001:db8::10 128\n");
}

#[test]
fn ip_alias_runtime_commands_after_devices() {
    let mut em0 = iface("em0");
    em0.ipv4 = Ipv4Config::static_address(v4("192.0.2.1"), 24);
    let mut disabled_alias = alias("a3", "em0", "192.0.2.99");
    disabled_alias.enabled = false;
    let cfg = NetworkConfig {
        interfaces: vec![em0],
        ip_aliases: vec![
            alias("a1", "em0", "192.0.2.10"),
            alias("a2", "em0", "2001:db8::10"),
            disabled_alias,
        ],
        ..Default::default()
    };
    let cmds = cfg.runtime_commands();
    let rendered: Vec<String> = cmds.iter().map(|c| c.redacted()).collect();
    assert_eq!(
        rendered,
        vec![
            "ifconfig em0 inet 192.0.2.1/24",
            "ifconfig em0 up",
            "ifconfig em0 inet alias 192.0.2.10/32",
            "ifconfig em0 inet6 alias 2001:db8::10/128",
        ]
    );
    assert!(cmds.iter().all(|c| !c.allow_failure && !c.sensitive));
}

#[test]
fn ip_alias_runtime_skipped_when_parent_disabled() {
    let mut em0 = iface("em0");
    em0.enabled = false;
    let cfg = NetworkConfig {
        interfaces: vec![em0],
        ip_aliases: vec![alias("a1", "em0", "192.0.2.10")],
        ..Default::default()
    };
    assert!(cfg.runtime_commands().is_empty());
}

// ---------------------------------------------------------------------------
// PPPoE interfaces
// ---------------------------------------------------------------------------

#[test]
fn pppoe_valid_variants() {
    let mut pap = pppoe("p1", "pppoe0", "em0");
    pap.ipv6_eui64 = true;
    pap.add_default_route = true;
    pap.mtu = Some(1492);

    let mut chap = pppoe("p2", "pppoe1", "vlan10");
    chap.auth_proto = PppoeAuthProto::Chap;

    let mut none = pppoe("p3", "pppoe2", "trunk0");
    none.auth_proto = PppoeAuthProto::None;
    none.auth_name = String::new();
    none.auth_key = None;

    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        vlans: vec![vlan("v1", "vlan10", "em0", 10)],
        trunks: vec![trunk("t1", "trunk0", &["em0"])],
        pppoe_interfaces: vec![pap, chap, none],
        ..Default::default()
    };
    let r = cfg.validate();
    assert!(r.is_valid(), "{r:?}");
    assert_eq!(r.warning_count(), 0);
}

#[test]
fn pppoe_device_name_regex_and_duplicates() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        pppoe_interfaces: vec![
            pppoe("p1", "gif0", "em0"),
            pppoe("p2", "pppoeX", "em0"),
            pppoe("p3", "pppoe2", "em0"),
            pppoe("p4", "pppoe2", "em0"),
        ],
        ..Default::default()
    };
    let r = cfg.validate();
    assert!(has_error(&r, "invalid_pppoe_device"), "{r:?}");
    assert!(has_error(&r, "duplicate_device"), "{r:?}");
    // pppoeX fails valid_ifname, pppoe2 is duplicated.
    assert_eq!(
        r.errors().filter(|i| i.code == "duplicate_device").count(),
        1,
        "{r:?}"
    );
}

#[test]
fn pppoe_duplicate_device_across_sections() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("pppoe0")],
        pppoe_interfaces: vec![pppoe("p1", "pppoe0", "em0")],
        ..Default::default()
    };
    let r = cfg.validate();
    assert!(has_error(&r, "duplicate_device"), "{r:?}");
}

#[test]
fn pppoe_parent_validation() {
    let cases = [
        (pppoe("p1", "pppoe0", "em9"), "unknown_parent"),
        (pppoe("p1", "pppoe0", "EM0"), "invalid_parent"),
        (pppoe("p1", "pppoe0", "pppoe0"), "self_parent"),
    ];
    for (p, code) in cases {
        let cfg = NetworkConfig {
            interfaces: vec![iface("em0")],
            pppoe_interfaces: vec![p],
            ..Default::default()
        };
        let r = cfg.validate();
        assert!(has_error(&r, code), "{code}: {r:?}");
    }
}

#[test]
fn pppoe_auth_validation() {
    let base_iface = || vec![iface("em0")];

    let mut missing_name = pppoe("p1", "pppoe0", "em0");
    missing_name.auth_name = String::new();
    let r = NetworkConfig {
        interfaces: base_iface(),
        pppoe_interfaces: vec![missing_name],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "auth_name_required"), "{r:?}");

    let mut missing_key = pppoe("p1", "pppoe0", "em0");
    missing_key.auth_key = None;
    let r = NetworkConfig {
        interfaces: base_iface(),
        pppoe_interfaces: vec![missing_key],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "auth_key_required"), "{r:?}");

    for (field, bad) in [
        ("auth_name", "bad name"),
        ("auth_name", "bad'name"),
        ("auth_name", "bad\"name"),
        ("auth_name", "bad\nname"),
        ("auth_name", "bad\\name"),
        ("auth_name", "$(id)"),
        ("auth_name", "`id`"),
        ("auth_key", "$(id)"),
        ("auth_key", "`id`"),
        ("service", "$(id)"),
        ("service", "`id`"),
        ("ac", "$(id)"),
        ("ac", "`id`"),
        ("auth_key", "bad key"),
        ("auth_key", "bad'key"),
        ("auth_key", "bad\"key"),
        ("auth_key", "bad\tkey"),
        ("auth_key", "bad\\key"),
        ("service", "bad\"service"),
        ("service", ""),
        ("ac", "bad\x07ac"),
        ("ac", "bad\\ac"),
    ] {
        let mut p = pppoe("p1", "pppoe0", "em0");
        match field {
            "auth_name" => p.auth_name = bad.into(),
            "auth_key" => p.auth_key = Some(bad.into()),
            "service" => p.service = Some(bad.into()),
            "ac" => p.ac = Some(bad.into()),
            _ => unreachable!(),
        }
        let cfg = NetworkConfig {
            interfaces: base_iface(),
            pppoe_interfaces: vec![p],
            ..Default::default()
        };
        let r = cfg.validate();
        assert!(!r.is_valid(), "{field} {bad:?}: {r:?}");
        let expected = match field {
            "auth_name" => "invalid_auth_name",
            "auth_key" => "invalid_auth_key",
            "service" => "invalid_service",
            "ac" => "invalid_ac",
            _ => unreachable!(),
        };
        assert!(has_error(&r, expected), "{field} {bad:?}: {r:?}");
    }

    let mut none = pppoe("p1", "pppoe0", "em0");
    none.auth_proto = PppoeAuthProto::None;
    none.auth_name = String::new();
    none.auth_key = None;
    assert!(NetworkConfig {
        interfaces: base_iface(),
        pppoe_interfaces: vec![none],
        ..Default::default()
    }
    .validate()
    .is_valid());
}

#[test]
fn pppoe_other_validation_errors() {
    let mut bad_mtu = pppoe("p1", "pppoe0", "em0");
    bad_mtu.mtu = Some(100);
    let mut bad_desc = pppoe("p2", "pppoe1", "em0");
    bad_desc.description = "line\nbreak".into();
    let mut dup_id = pppoe("p1", "pppoe2", "em0");
    dup_id.auth_proto = PppoeAuthProto::Chap;
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        pppoe_interfaces: vec![bad_mtu, bad_desc, dup_id],
        ..Default::default()
    };
    let r = cfg.validate();
    assert!(has_error(&r, "invalid_mtu"), "{r:?}");
    assert!(has_error(&r, "invalid_description"), "{r:?}");
    assert!(has_error(&r, "duplicate_id"), "{r:?}");
}

#[test]
fn pppoe_render_matches_man_example_layout() {
    let mut p = pppoe("p1", "pppoe0", "em0");
    p.description = "WAN PPPoE".into();
    p.service = Some("svc".into());
    p.ac = Some("ac1".into());
    p.mtu = Some(1492);
    p.ipv6_eui64 = true;
    p.add_default_route = true;
    assert_eq!(
        render_pppoe_hostname(&p),
        format!(
            "{HDR}description \"WAN PPPoE\"\n\
             inet 0.0.0.0 255.255.255.255 NONE pppoedev em0 authproto pap authname testcaller authkey donttell pppoesvc svc pppoeac ac1 mtu 1492 up\n\
             dest 0.0.0.1\n\
             inet6 eui64\n\
             !/sbin/route add default -ifp pppoe0 0.0.0.1\n"
        )
    );
}

#[test]
fn pppoe_render_minimal_chap_and_none() {
    let mut p = pppoe("p1", "pppoe1", "em0");
    p.auth_proto = PppoeAuthProto::Chap;
    p.auth_name = "user".into();
    p.auth_key = Some("secret".into());
    assert_eq!(
        render_pppoe_hostname(&p),
        format!(
            "{HDR}inet 0.0.0.0 255.255.255.255 NONE pppoedev em0 authproto chap authname user authkey secret up\ndest 0.0.0.1\n"
        )
    );

    let mut none = pppoe("p2", "pppoe2", "em0");
    none.auth_proto = PppoeAuthProto::None;
    none.auth_name = String::new();
    none.auth_key = None;
    assert_eq!(
        render_pppoe_hostname(&none),
        format!(
            "{HDR}inet 0.0.0.0 255.255.255.255 NONE pppoedev em0 authproto none up\ndest 0.0.0.1\n"
        )
    );
}

#[test]
fn pppoe_hostname_renderer_shell_quotes_unvalidated_metacharacters() {
    let mut p = pppoe("p1", "pppoe0", "em0");
    p.description = "WAN $(touch /tmp/x)".into();
    p.auth_name = "user$(id)".into();
    p.auth_key = Some("key`id`".into());
    p.service = Some("svc; reboot".into());
    p.ac = Some("ac | id".into());
    let rendered = render_pppoe_hostname(&p);
    assert!(
        rendered.contains("description 'WAN $(touch /tmp/x)'"),
        "{rendered}"
    );
    assert!(rendered.contains("authname 'user$(id)'"), "{rendered}");
    assert!(rendered.contains("authkey 'key`id`'"), "{rendered}");
    assert!(rendered.contains("pppoesvc 'svc; reboot'"), "{rendered}");
    assert!(rendered.contains("pppoeac 'ac | id'"), "{rendered}");
}

#[test]
fn pppoe_service_with_space_is_quoted_in_hostname() {
    let mut p = pppoe("p1", "pppoe0", "em0");
    p.service = Some("My ISP".into());
    p.ac = Some("ac 'one'".into());
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        pppoe_interfaces: vec![p],
        ..Default::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let rendered = render_pppoe_hostname(&cfg.pppoe_interfaces[0]);
    assert!(rendered.contains("pppoesvc \"My ISP\""), "{rendered}");
    assert!(rendered.contains("pppoeac \"ac 'one'\""), "{rendered}");
}

#[test]
fn pppoe_disabled_renders_down_only() {
    let mut p = pppoe("p1", "pppoe0", "em0");
    p.enabled = false;
    p.ipv6_eui64 = true;
    p.add_default_route = true;
    assert_eq!(render_pppoe_hostname(&p), format!("{HDR}down\n"));
}

#[test]
fn pppoe_hostname_artifact_is_private_0600() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        pppoe_interfaces: vec![pppoe("p1", "pppoe0", "em0")],
        ..Default::default()
    };
    let artifact = cfg
        .hostname_artifacts()
        .into_iter()
        .find(|a| a.path == "etc/hostname.pppoe0")
        .unwrap();
    assert_eq!(artifact.mode, 0o600);
    assert!(artifact.sensitive);
    assert!(artifact.validate().is_ok());
    assert!(artifact
        .text_content()
        .unwrap()
        .contains("authkey donttell"));
}

#[test]
fn pppoe_runtime_commands_and_redaction() {
    let mut p = pppoe("p1", "pppoe0", "em0");
    p.description = "WAN PPPoE".into();
    p.service = Some("svc".into());
    p.ac = Some("ac1".into());
    p.mtu = Some(1492);
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        pppoe_interfaces: vec![p],
        ..Default::default()
    };
    let cmds = cfg.runtime_commands();
    let rendered: Vec<String> = cmds.iter().map(|c| c.redacted()).collect();
    assert_eq!(
        rendered,
        vec![
            "ifconfig em0 up",
            "ifconfig pppoe0 create",
            "ifconfig pppoe0 description \"WAN PPPoE\"",
            "ifconfig [redacted 13 arg(s)]",
            "ifconfig pppoe0 mtu 1492",
            "ifconfig pppoe0 up",
        ]
    );
    assert!(cmds[1].allow_failure);
    assert!(!cmds[1].sensitive);
    assert!(cmds[3].sensitive);
    assert!(!cmds[3].allow_failure);
    assert!(cmds[3].args.contains(&"authkey".to_string()));
    assert!(cmds[3].args.contains(&"donttell".to_string()));
    assert!(!rendered.iter().any(|c| c.contains("donttell")));
}

#[test]
fn pppoe_runtime_skips_disabled() {
    let mut p = pppoe("p1", "pppoe0", "em0");
    p.enabled = false;
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        pppoe_interfaces: vec![p],
        ..Default::default()
    };
    assert!(cfg
        .runtime_commands()
        .iter()
        .all(|c| c.args.first().map(String::as_str) != Some("pppoe0")));
}

// ---------------------------------------------------------------------------
// Tunnel interfaces
// ---------------------------------------------------------------------------

#[test]
fn tunnel_valid_gif_gre_vxlan() {
    let mut gif = tunnel("t1", "gif0", TunnelKind::Gif, "192.0.2.1");
    gif.remote = Some(addr("192.0.2.2"));
    gif.ttl = Some(64);
    gif.mtu = Some(1400);
    gif.ipv4 = Ipv4Config::static_address(v4("10.0.0.1"), 30);
    gif.ipv6 = Ipv6Config::static_address(v6("2001:db8::1"), 64);

    let mut gre = tunnel("t2", "gre0", TunnelKind::Gre, "2001:db8::1");
    gre.remote = Some(addr("2001:db8::2"));

    let mut vxlan = tunnel("t3", "vxlan0", TunnelKind::Vxlan, "192.0.2.1");
    vxlan.remote = Some(addr("239.1.1.100"));
    vxlan.remote_port = Some(4789);
    vxlan.vnetid = Some(16_777_215);
    vxlan.parent = Some("em0".into());
    vxlan.ttl = Some(1);

    let mut vxlan_endpoint = tunnel("t4", "vxlan1", TunnelKind::Vxlan, "192.0.2.1");
    vxlan_endpoint.remote = None;
    vxlan_endpoint.vnetid = Some(0);

    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        tunnels: vec![gif, gre, vxlan, vxlan_endpoint],
        ..Default::default()
    };
    let r = cfg.validate();
    assert!(r.is_valid(), "{r:?}");
    assert_eq!(r.warning_count(), 0);
}

#[test]
fn tunnel_device_kind_consistency_and_duplicates() {
    let mut gif = tunnel("t1", "gre0", TunnelKind::Gif, "192.0.2.1");
    gif.remote = Some(addr("192.0.2.2"));
    let mut gre = tunnel("t2", "gif1", TunnelKind::Gre, "192.0.2.1");
    gre.remote = Some(addr("192.0.2.2"));
    let mut vxlan = tunnel("t3", "vxlanX", TunnelKind::Vxlan, "192.0.2.1");
    vxlan.remote = Some(addr("239.1.1.1"));
    let cfg = NetworkConfig {
        tunnels: vec![gif, gre, vxlan],
        ..Default::default()
    };
    let r = cfg.validate();
    assert_eq!(
        r.errors()
            .filter(|i| i.code == "invalid_tunnel_device")
            .count(),
        2,
        "{r:?}"
    );
    assert!(has_error(&r, "invalid_ifname"), "{r:?}");

    let mut a = tunnel("t1", "gif0", TunnelKind::Gif, "192.0.2.1");
    a.remote = Some(addr("192.0.2.2"));
    let mut b = tunnel("t1", "gif0", TunnelKind::Gif, "192.0.2.1");
    b.remote = Some(addr("192.0.2.3"));
    let cfg = NetworkConfig {
        tunnels: vec![a, b],
        ..Default::default()
    };
    let r = cfg.validate();
    assert!(!has_error(&r, "invalid_ifname"));
    assert!(has_error(&r, "duplicate_device"), "{r:?}");
    assert!(has_error(&r, "duplicate_id"), "{r:?}");
}

#[test]
fn tunnel_duplicate_device_with_interface() {
    let mut t = tunnel("t1", "gif0", TunnelKind::Gif, "192.0.2.1");
    t.remote = Some(addr("192.0.2.2"));
    let cfg = NetworkConfig {
        interfaces: vec![iface("gif0")],
        tunnels: vec![t],
        ..Default::default()
    };
    assert!(has_error(&cfg.validate(), "duplicate_device"));
}

#[test]
fn tunnel_remote_required_for_gif_gre() {
    for (dev, kind) in [("gif0", TunnelKind::Gif), ("gre0", TunnelKind::Gre)] {
        let cfg = NetworkConfig {
            tunnels: vec![tunnel("t1", dev, kind, "192.0.2.1")],
            ..Default::default()
        };
        let r = cfg.validate();
        assert!(has_error(&r, "remote_required"), "{dev}: {r:?}");
    }
}

#[test]
fn tunnel_local_remote_validation() {
    for local in [
        "0.0.0.0",
        "127.0.0.1",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "ff02::1",
    ] {
        let mut t = tunnel("t1", "gif0", TunnelKind::Gif, local);
        t.remote = Some(addr("192.0.2.2"));
        let cfg = NetworkConfig {
            tunnels: vec![t],
            ..Default::default()
        };
        let r = cfg.validate();
        assert!(has_error(&r, "invalid_local"), "{local}: {r:?}");
    }

    // Family mismatch.
    let mut t = tunnel("t1", "gif0", TunnelKind::Gif, "192.0.2.1");
    t.remote = Some(addr("2001:db8::2"));
    let r = NetworkConfig {
        tunnels: vec![t],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "tunnel_family_mismatch"), "{r:?}");

    // Gif/gre reject multicast remote; vxlan accepts multicast (learning mode).
    for bad in ["0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255"] {
        let mut t = tunnel("t1", "gif0", TunnelKind::Gif, "192.0.2.1");
        t.remote = Some(addr(bad));
        let r = NetworkConfig {
            tunnels: vec![t],
            ..Default::default()
        }
        .validate();
        assert!(has_error(&r, "invalid_remote"), "{bad}: {r:?}");
    }
    let mut v = tunnel("t1", "vxlan0", TunnelKind::Vxlan, "192.0.2.1");
    v.remote = Some(addr("239.1.1.100"));
    assert!(NetworkConfig {
        tunnels: vec![v],
        ..Default::default()
    }
    .validate()
    .is_valid());

    let mut v = tunnel("t1", "vxlan0", TunnelKind::Vxlan, "2001:db8::1");
    v.remote = Some(addr("ff02::1"));
    assert!(NetworkConfig {
        tunnels: vec![v],
        ..Default::default()
    }
    .validate()
    .is_valid());
}

#[test]
fn tunnel_kind_specific_fields() {
    // parent only for vxlan and must exist.
    let mut gif = tunnel("t1", "gif0", TunnelKind::Gif, "192.0.2.1");
    gif.remote = Some(addr("192.0.2.2"));
    gif.parent = Some("em0".into());
    let r = NetworkConfig {
        interfaces: vec![iface("em0")],
        tunnels: vec![gif],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "parent_not_supported"), "{r:?}");

    let mut vx = tunnel("t1", "vxlan0", TunnelKind::Vxlan, "192.0.2.1");
    vx.remote = Some(addr("239.1.1.1"));
    vx.parent = Some("em9".into());
    let r = NetworkConfig {
        interfaces: vec![iface("em0")],
        tunnels: vec![vx],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "unknown_parent"), "{r:?}");

    // remote_port: vxlan only, requires remote, nonzero.
    let mut t = tunnel("t1", "gif0", TunnelKind::Gif, "192.0.2.1");
    t.remote = Some(addr("192.0.2.2"));
    t.remote_port = Some(4789);
    let r = NetworkConfig {
        tunnels: vec![t],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "remote_port_not_supported"), "{r:?}");

    let mut t = tunnel("t1", "vxlan0", TunnelKind::Vxlan, "192.0.2.1");
    t.remote_port = Some(4789);
    let r = NetworkConfig {
        tunnels: vec![t],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "remote_port_requires_remote"), "{r:?}");

    let mut t = tunnel("t1", "vxlan0", TunnelKind::Vxlan, "192.0.2.1");
    t.remote = Some(addr("239.1.1.1"));
    t.remote_port = Some(0);
    let r = NetworkConfig {
        tunnels: vec![t],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "invalid_remote_port"), "{r:?}");

    // vnetid: GRE drivers use it as a 32-bit key; gif rejects it and VXLAN
    // uses the 24-bit VNI range.
    let mut t = tunnel("t1", "gif0", TunnelKind::Gif, "192.0.2.1");
    t.remote = Some(addr("192.0.2.2"));
    t.vnetid = Some(1);
    let r = NetworkConfig {
        tunnels: vec![t],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "vnetid_not_supported"), "{r:?}");

    let mut t = tunnel("t1", "vxlan0", TunnelKind::Vxlan, "192.0.2.1");
    t.vnetid = Some(16_777_216);
    let r = NetworkConfig {
        tunnels: vec![t],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "invalid_vnetid"), "{r:?}");
}

#[test]
fn tunnel_ttl_mtu_description_and_addressing_validation() {
    let mut t = tunnel("t1", "gif0", TunnelKind::Gif, "192.0.2.1");
    t.remote = Some(addr("192.0.2.2"));
    t.ttl = Some(0);
    t.mtu = Some(9001);
    t.description = "bad\"quote".into();
    t.ipv6 = Ipv6Config::dhcp6();
    let cfg = NetworkConfig {
        tunnels: vec![t],
        ..Default::default()
    };
    let r = cfg.validate();
    assert!(has_error(&r, "invalid_ttl"), "{r:?}");
    assert!(has_error(&r, "invalid_mtu"), "{r:?}");
    assert!(has_error(&r, "invalid_description"), "{r:?}");
    assert!(has_error(&r, "ipv6_dhcp6_unsupported"), "{r:?}");
}

#[test]
fn tunnel_render_gif_and_runtime_commands() {
    let mut t = tunnel("t1", "gif0", TunnelKind::Gif, "192.0.2.1");
    t.remote = Some(addr("192.0.2.2"));
    t.ttl = Some(64);
    t.description = "DC1".into();
    t.mtu = Some(1400);
    t.ipv4 = Ipv4Config::static_address(v4("10.0.0.1"), 30);
    t.ipv6 = Ipv6Config::static_address(v6("2001:db8::1"), 64);
    assert_eq!(
        render_tunnel_hostname(&t),
        format!(
            "{HDR}tunnel 192.0.2.1 192.0.2.2\ntunnelttl 64\ndescription \"DC1\"\nmtu 1400\ninet 10.0.0.1 255.255.255.252\ninet6 2001:db8::1/64\nup\n!/sbin/route -qn add -net 10.0.0.0/30 -iface 10.0.0.1\n!/sbin/route -qn add -inet6 2001:db8::/64 -iface 2001:db8::1\n"
        )
    );
    let cfg = NetworkConfig {
        tunnels: vec![t],
        ..Default::default()
    };
    let cmds = cfg.runtime_commands();
    let rendered: Vec<String> = cmds.iter().map(|c| c.redacted()).collect();
    assert_eq!(
        rendered,
        vec![
            "ifconfig gif0 create",
            "ifconfig gif0 tunnel 192.0.2.1 192.0.2.2",
            "ifconfig gif0 tunnelttl 64",
            "ifconfig gif0 description DC1",
            "ifconfig gif0 mtu 1400",
            "ifconfig gif0 inet 10.0.0.1/30",
            "ifconfig gif0 inet6 2001:db8::1/64",
            "ifconfig gif0 up",
            "route -qn add -net 10.0.0.0/30 -iface 10.0.0.1",
            "route -qn add -inet6 2001:db8::/64 -iface 2001:db8::1",
        ]
    );
    assert!(cmds[0].allow_failure);
    assert!(cmds[1..8].iter().all(|c| !c.allow_failure && !c.sensitive));
    assert!(cmds[8..].iter().all(|c| c.allow_failure && !c.sensitive));
}

#[test]
fn tunnel_render_vxlan_with_parent_vnetid_port() {
    let mut t = tunnel("t1", "vxlan0", TunnelKind::Vxlan, "192.0.2.1");
    t.remote = Some(addr("239.1.1.100"));
    t.remote_port = Some(8472);
    t.vnetid = Some(42);
    t.parent = Some("em0".into());
    t.description = "Overlay".into();
    t.mtu = Some(1450);
    t.ipv4 = Ipv4Config::static_address(v4("10.1.2.100"), 24);
    assert_eq!(
        render_tunnel_hostname(&t),
        format!(
            "{HDR}tunnel 192.0.2.1:8472 239.1.1.100\nparent em0\nvnetid 42\ndescription \"Overlay\"\nmtu 1450\ninet 10.1.2.100 255.255.255.0\nup\n"
        )
    );
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        tunnels: vec![t],
        ..Default::default()
    };
    let rendered: Vec<String> = cfg
        .runtime_commands()
        .iter()
        .map(|c| c.redacted())
        .collect();
    // Interface em0 commands come first, then the tunnel create/configure.
    let tunnel_cmds: Vec<&str> = rendered
        .iter()
        .map(String::as_str)
        .filter(|c| c.contains("vxlan0"))
        .collect();
    assert_eq!(
        tunnel_cmds,
        vec![
            "ifconfig vxlan0 create",
            "ifconfig vxlan0 tunnel 192.0.2.1:8472 239.1.1.100",
            "ifconfig vxlan0 parent em0",
            "ifconfig vxlan0 vnetid 42",
            "ifconfig vxlan0 description Overlay",
            "ifconfig vxlan0 mtu 1450",
            "ifconfig vxlan0 inet 10.1.2.100/24",
            "ifconfig vxlan0 up",
        ]
    );
}

#[test]
fn tunnel_vxlan_endpoint_mode_uses_tunneladdr() {
    let t = tunnel("t1", "vxlan0", TunnelKind::Vxlan, "192.0.2.1");
    assert_eq!(
        render_tunnel_hostname(&t),
        format!("{HDR}tunneladdr 192.0.2.1\nup\n")
    );
    let cfg = NetworkConfig {
        tunnels: vec![t],
        ..Default::default()
    };
    let rendered: Vec<String> = cfg
        .runtime_commands()
        .iter()
        .map(|c| c.redacted())
        .collect();
    assert_eq!(
        rendered,
        vec![
            "ifconfig vxlan0 create",
            "ifconfig vxlan0 tunneladdr 192.0.2.1",
            "ifconfig vxlan0 up",
        ]
    );
}

#[test]
fn tunnel_disabled_and_artifact_mode() {
    let mut t = tunnel("t1", "gif0", TunnelKind::Gif, "192.0.2.1");
    t.remote = Some(addr("192.0.2.2"));
    t.enabled = false;
    assert_eq!(render_tunnel_hostname(&t), format!("{HDR}down\n"));
    let cfg = NetworkConfig {
        tunnels: vec![t],
        ..Default::default()
    };
    assert!(cfg.runtime_commands().is_empty());
    let artifact = cfg
        .hostname_artifacts()
        .into_iter()
        .find(|a| a.path == "etc/hostname.gif0")
        .unwrap();
    assert_eq!(artifact.mode, 0o644);
    assert!(!artifact.sensitive);
    assert_eq!(artifact.text_content().unwrap(), format!("{HDR}down\n"));
}

// ---------------------------------------------------------------------------
// Gateway groups
// ---------------------------------------------------------------------------

fn group_base() -> NetworkConfig {
    NetworkConfig {
        interfaces: vec![iface("em0")],
        gateways: vec![
            gateway("g1", "GW1", "192.0.2.1"),
            gateway("g2", "GW2", "192.0.2.2"),
            gateway("g6", "GW6", "2001:db8::1"),
        ],
        gateway_groups: vec![group("grp1", "WAN_GROUP", &["GW1", "GW2"])],
        ..Default::default()
    }
}

#[test]
fn gateway_group_valid_variants_and_defaults() {
    let mut lb = group("grp2", "LB_GROUP", &["GW1", "GW2"]);
    lb.mode = GatewayGroupMode::LoadBalance;
    lb.members[0].weight = Some(1);
    lb.members[1].weight = Some(65535);
    lb.check_targets = vec![addr("192.0.2.254"), addr("2001:db8::254")];
    lb.check_interval_secs = 3600;
    lb.check_timeout_ms = 10000;
    lb.failures_threshold = 100;
    lb.successes_threshold = 1;
    lb.description = "load balanced".into();
    let mut cfg = group_base();
    cfg.gateway_groups.push(lb);
    let r = cfg.validate();
    assert!(r.is_valid(), "{r:?}");
    assert_eq!(r.warning_count(), 0);
}

#[test]
fn gateway_group_name_and_id_validation() {
    let long = "A".repeat(33);
    let ok32 = format!("A{}", "b".repeat(31));
    assert_eq!(ok32.len(), 32);
    for bad in ["", "1grp", "grp-1", "grp 1", "_grp", &long] {
        let mut cfg = group_base();
        cfg.gateway_groups[0].name = bad.to_string();
        let r = cfg.validate();
        assert!(has_error(&r, "invalid_group_name"), "{bad:?}: {r:?}");
    }
    let mut cfg = group_base();
    cfg.gateway_groups[0].name = ok32;
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    let mut cfg = group_base();
    cfg.gateway_groups
        .push(group("grp1", "OTHER_GROUP", &["GW1"]));
    let r = cfg.validate();
    assert!(has_error(&r, "duplicate_id"), "{r:?}");

    let mut cfg = group_base();
    cfg.gateway_groups
        .push(group("grp2", "wan_group", &["GW1"]));
    let r = cfg.validate();
    assert!(has_error(&r, "duplicate_group_name"), "{r:?}");
}

#[test]
fn gateway_and_group_names_share_a_case_insensitive_namespace() {
    // Gateway group name colliding with a gateway name.
    let mut cfg = group_base();
    cfg.gateway_groups.push(group("grp2", "gw1", &["GW1"]));
    let r = cfg.validate();
    assert!(has_error(&r, "duplicate_group_name"), "{r:?}");

    // Gateway name colliding with the existing group name.
    let mut cfg = group_base();
    cfg.gateways.push(gateway("g4", "wan_group", "192.0.2.4"));
    let r = cfg.validate();
    assert!(has_error(&r, "duplicate_gateway_name"), "{r:?}");
    assert!(has_error(&r, "duplicate_group_name"), "{r:?}");
    assert!(
        r.issues()
            .iter()
            .any(|i| i.path == "gateway_groups[0].name" && i.code == "duplicate_group_name"),
        "{r:?}"
    );
    assert!(
        r.issues()
            .iter()
            .any(|i| i.path == "gateways[3].name" && i.code == "duplicate_gateway_name"),
        "{r:?}"
    );
}

#[test]
fn gateway_group_member_validation() {
    let mut cfg = group_base();
    cfg.gateway_groups[0].members.clear();
    assert!(has_error(&cfg.validate(), "empty_members"));

    let mut cfg = group_base();
    cfg.gateway_groups[0].members.push(member("MISSING", None));
    assert!(has_error(&cfg.validate(), "unknown_gateway"));

    let mut cfg = group_base();
    cfg.gateways[0].enabled = false;
    assert!(has_error(&cfg.validate(), "disabled_gateway"));

    let mut cfg = group_base();
    cfg.gateway_groups[0].members.push(member("GW1", None));
    assert!(has_error(&cfg.validate(), "duplicate_member"));

    let mut cfg = group_base();
    cfg.gateway_groups[0].members.push(member("GW6", None));
    assert!(has_error(&cfg.validate(), "mixed_gateway_families"));
}

#[test]
fn gateway_group_weight_rules() {
    let mut cfg = group_base();
    cfg.gateway_groups[0].members[0].weight = Some(2);
    assert!(has_error(&cfg.validate(), "weight_not_allowed"));

    let mut cfg = group_base();
    cfg.gateway_groups[0].mode = GatewayGroupMode::LoadBalance;
    cfg.gateway_groups[0].members[0].weight = Some(0);
    assert!(has_error(&cfg.validate(), "invalid_weight"));

    let mut cfg = group_base();
    cfg.gateway_groups[0].mode = GatewayGroupMode::LoadBalance;
    // Weight None is valid in load balance too.
    assert!(cfg.validate().is_valid());
}

#[test]
fn gateway_group_check_targets_and_thresholds() {
    for bad in [
        "0.0.0.0",
        "127.0.0.1",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "ff02::1",
    ] {
        let mut cfg = group_base();
        cfg.gateway_groups[0].check_targets = vec![addr(bad)];
        let r = cfg.validate();
        assert!(has_error(&r, "invalid_check_target"), "{bad}: {r:?}");
    }

    for (interval, code) in [
        (0u32, "invalid_check_interval"),
        (3601, "invalid_check_interval"),
    ] {
        let mut cfg = group_base();
        cfg.gateway_groups[0].check_interval_secs = interval;
        assert!(has_error(&cfg.validate(), code), "{interval}");
    }
    for timeout in [0u32, 99, 10001] {
        let mut cfg = group_base();
        cfg.gateway_groups[0].check_timeout_ms = timeout;
        assert!(has_error(&cfg.validate(), "invalid_check_timeout"));
    }
    for value in [0u32, 101] {
        let mut cfg = group_base();
        cfg.gateway_groups[0].failures_threshold = value;
        assert!(has_error(&cfg.validate(), "invalid_failures_threshold"));
        let mut cfg = group_base();
        cfg.gateway_groups[0].successes_threshold = value;
        assert!(has_error(&cfg.validate(), "invalid_successes_threshold"));
    }
    for (timeout, failures, successes) in [(100u32, 1u32, 1u32), (10000, 100, 100)] {
        let mut cfg = group_base();
        cfg.gateway_groups[0].check_timeout_ms = timeout;
        cfg.gateway_groups[0].failures_threshold = failures;
        cfg.gateway_groups[0].successes_threshold = successes;
        assert!(cfg.validate().is_valid(), "{cfg:?}");
    }

    let mut cfg = group_base();
    cfg.gateway_groups[0].description = "bad\tcontrol".into();
    assert!(has_error(&cfg.validate(), "invalid_description"));
}

#[test]
fn gateway_group_helpers_route_targets() {
    let mut cfg = group_base();
    let mut lb = group("grp2", "LB_GROUP", &["GW1", "GW2"]);
    lb.mode = GatewayGroupMode::LoadBalance;
    lb.members[0].weight = Some(2);
    cfg.gateway_groups.push(lb);

    assert_eq!(
        cfg.gateway_by_name("GW1").unwrap().address,
        addr("192.0.2.1")
    );
    assert!(cfg.gateway_by_name("NOPE").is_none());

    // Direct gateway.
    assert_eq!(
        cfg.route_target_for("GW1", None).as_deref(),
        Some("192.0.2.1")
    );
    assert_eq!(
        cfg.route_target_for("GW6", None).as_deref(),
        Some("2001:db8::1")
    );
    // Failover default and explicit active member.
    assert_eq!(
        cfg.route_target_for("WAN_GROUP", None).as_deref(),
        Some("192.0.2.1")
    );
    assert_eq!(
        cfg.route_target_for("WAN_GROUP", Some("GW2")).as_deref(),
        Some("192.0.2.2")
    );
    assert_eq!(
        cfg.route_target_for("WAN_GROUP", Some("GW6")).as_deref(),
        Some("192.0.2.1")
    );
    // Load balance with weights verified in pf.conf(5) grammar.
    assert_eq!(
        cfg.route_target_for("LB_GROUP", None).as_deref(),
        Some("{ 192.0.2.1 weight 2, 192.0.2.2 }")
    );
    assert_eq!(cfg.route_target_for("UNKNOWN", None), None);
    // Rule validation accepts gateway/group IDs, so the resolver must too.
    let group_id = cfg.gateway_groups[0].id.to_string();
    assert_eq!(
        cfg.route_target_for(&group_id, None).as_deref(),
        Some("192.0.2.1")
    );

    // Disabled member falls back to next enabled member.
    cfg.gateways[0].enabled = false;
    assert_eq!(
        cfg.route_target_for("WAN_GROUP", Some("GW1")).as_deref(),
        Some("192.0.2.2")
    );
    assert_eq!(
        cfg.route_target_for("LB_GROUP", None).as_deref(),
        Some("{ 192.0.2.2 }")
    );
    assert_eq!(cfg.route_target_for("GW1", None), None);

    // Disabled group resolves to None.
    cfg.gateway_groups[0].enabled = false;
    assert_eq!(cfg.route_target_for("WAN_GROUP", None), None);
}

// ---------------------------------------------------------------------------
// Combined configuration, ordering and render()
// ---------------------------------------------------------------------------

#[test]
fn all_device_names_in_section_order() {
    let mut disabled_pppoe = pppoe("p1", "pppoe0", "em0");
    disabled_pppoe.enabled = false;
    let mut gif = tunnel("t1", "gif0", TunnelKind::Gif, "192.0.2.1");
    gif.remote = Some(addr("192.0.2.2"));
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1")],
        vlans: vec![vlan("v1", "vlan10", "em0", 10)],
        bridges: vec![bridge("b1", "bridge0", &["em1"])],
        trunks: vec![trunk("t1", "trunk0", &["em0"])],
        pppoe_interfaces: vec![disabled_pppoe],
        tunnels: vec![gif],
        ..Default::default()
    };
    assert_eq!(
        cfg.all_device_names(),
        vec!["em0", "em1", "vlan10", "bridge0", "trunk0", "pppoe0", "gif0"]
    );
}

#[test]
fn hostname_artifacts_include_new_files_in_order() {
    let mut p = pppoe("p1", "pppoe0", "em0");
    p.add_default_route = true;
    let mut t = tunnel("t1", "gif0", TunnelKind::Gif, "192.0.2.1");
    t.remote = Some(addr("192.0.2.2"));
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        ip_aliases: vec![alias("a1", "em0", "192.0.2.10")],
        pppoe_interfaces: vec![p],
        tunnels: vec![t],
        ..Default::default()
    };
    let artifacts = cfg.hostname_artifacts();
    let paths: Vec<&str> = artifacts.iter().map(|a| a.path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "etc/hostname.em0",
            "etc/hostname.pppoe0",
            "etc/hostname.gif0"
        ]
    );
    assert!(artifacts[0]
        .text_content()
        .unwrap()
        .contains("inet alias 192.0.2.10 255.255.255.255"));
    assert_eq!(artifacts[1].mode, 0o600);
    assert!(artifacts[1].sensitive);
    assert_eq!(artifacts[2].mode, 0o644);
    assert!(!artifacts[2].sensitive);
    assert!(artifacts.iter().all(|a| a.validate().is_ok()));
}

#[test]
fn runtime_commands_global_order_with_new_sections() {
    let mut em0 = iface("em0");
    em0.ipv4 = Ipv4Config::static_address(v4("192.0.2.2"), 24);
    let mut v = vlan("v1", "vlan10", "em0", 10);
    v.ipv4 = Ipv4Config::static_address(v4("10.0.0.1"), 24);
    let mut p = pppoe("p1", "pppoe0", "em0");
    p.mtu = Some(1492);
    let mut t = tunnel("t1", "gif0", TunnelKind::Gif, "192.0.2.2");
    t.remote = Some(addr("192.0.2.3"));
    t.ipv4 = Ipv4Config::static_address(v4("10.1.0.1"), 30);
    let cfg = NetworkConfig {
        interfaces: vec![em0],
        vlans: vec![v],
        pppoe_interfaces: vec![p],
        tunnels: vec![t],
        ip_aliases: vec![alias("a1", "vlan10", "10.0.0.2")],
        ..Default::default()
    };
    let rendered: Vec<String> = cfg
        .runtime_commands()
        .iter()
        .map(|c| c.redacted())
        .collect();
    assert_eq!(
        rendered,
        vec![
            "ifconfig em0 inet 192.0.2.2/24",
            "ifconfig em0 up",
            "ifconfig vlan10 create",
            "ifconfig vlan10 parent em0 vnetid 10",
            "ifconfig vlan10 inet 10.0.0.1/24",
            "ifconfig vlan10 up",
            "ifconfig pppoe0 create",
            "ifconfig [redacted 9 arg(s)]",
            "ifconfig pppoe0 mtu 1492",
            "ifconfig pppoe0 up",
            "ifconfig gif0 create",
            "ifconfig gif0 tunnel 192.0.2.2 192.0.2.3",
            "ifconfig gif0 inet 10.1.0.1/30",
            "ifconfig gif0 up",
            "route -qn add -net 10.1.0.0/30 -iface 10.1.0.1",
            "ifconfig vlan10 inet alias 10.0.0.2/32",
        ]
    );
}

#[test]
fn render_combined_valid_config_validates_output() {
    let mut p = pppoe("p1", "pppoe0", "em0");
    p.add_default_route = true;
    p.ipv6_eui64 = true;
    p.mtu = Some(1492);
    let mut t = tunnel("t1", "gre0", TunnelKind::Gre, "192.0.2.1");
    t.remote = Some(addr("192.0.2.2"));
    t.ipv4 = Ipv4Config::static_address(v4("10.5.0.1"), 30);
    let mut g = gateway("g1", "GW1", "192.0.2.3");
    g.default_gateway = true;
    let mut lb = group("grp1", "LB_GROUP", &["GW1"]);
    lb.mode = GatewayGroupMode::LoadBalance;
    lb.members[0].weight = Some(5);
    let mut em0 = iface("em0");
    em0.ipv4 = Ipv4Config::static_address(v4("192.0.2.2"), 24);
    let cfg = NetworkConfig {
        interfaces: vec![em0],
        ip_aliases: vec![alias("a1", "em0", "192.0.2.4")],
        pppoe_interfaces: vec![p],
        tunnels: vec![t],
        gateways: vec![g],
        gateway_groups: vec![lb],
        ..Default::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let out = cfg.render().unwrap();
    assert!(out.validate().is_ok());
    assert_eq!(out.artifacts.len(), 3);
    assert_eq!(out.warnings.len(), 0);
    // Route commands stay unchanged: only the default gateway route.
    let route_cmds: Vec<String> = cfg.route_commands().iter().map(|c| c.redacted()).collect();
    assert_eq!(route_cmds, vec!["route -qn add -inet default 192.0.2.3"]);
    // Combined reloads contain runtime commands plus route commands.
    let mut expected = cfg.runtime_commands();
    expected.extend(cfg.route_commands());
    assert_eq!(out.reloads, expected);
}

#[test]
fn render_invalid_new_section_returns_validation_error() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        pppoe_interfaces: vec![pppoe("p1", "pppoeX", "em0")],
        ..Default::default()
    };
    let err = cfg.render().unwrap_err();
    assert!(matches!(err, Error::Validation(_)), "{err:?}");
    assert!(err.to_string().contains("invalid_ifname"), "{err}");
}

#[test]
fn pppoe_debug_redacts_auth_and_peer_keys() {
    let mut iface = pppoe("pppoe1", "pppoe0", "em0");
    iface.auth_key = Some("TopSecretAuthKey".into());
    iface.peer_key = Some("TopSecretPeerKey".into());
    let debug = format!("{iface:?}");
    assert!(!debug.contains("TopSecretAuthKey"), "{debug}");
    assert!(!debug.contains("TopSecretPeerKey"), "{debug}");
    assert!(debug.contains("redacted"), "{debug}");
}
