use opnrs_core::{CommandSpec, Id, ValidationReport};
use opnrs_net::*;
use std::net::{IpAddr, Ipv4Addr};

const HDR: &str = "# Managed by opnrs - do not edit\n";

fn id(s: &str) -> Id {
    Id::parse(s).unwrap()
}

fn addr(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn v4(s: &str) -> Ipv4Addr {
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

fn aggr(id_s: &str, device: &str, members: &[&str]) -> Aggr {
    Aggr {
        id: id(id_s),
        device: device.to_string(),
        members: members.iter().map(|s| s.to_string()).collect(),
        lacpmode: AggrLacpMode::Active,
        lacptimeout: AggrLacpTimeout::Slow,
        description: String::new(),
        enabled: true,
        rdomain: None,
        mtu: None,
        ipv4: Ipv4Config::none(),
        ipv6: Ipv6Config::none(),
    }
}

fn gateway(id_s: &str, name: &str, interface: &str, address: &str) -> Gateway {
    let a = addr(address);
    Gateway {
        id: id(id_s),
        name: name.to_string(),
        interface: interface.to_string(),
        family: NetFamily::of_ip(&a),
        address: a,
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
        network: cidr.parse().unwrap(),
        gateway: gateway.to_string(),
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
        auth_name: "user".into(),
        auth_key: Some("secret".into()),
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

fn mpls(id_s: &str, device: &str, kind: MplsKind) -> MplsInterface {
    MplsInterface {
        id: id(id_s),
        device: device.to_string(),
        kind,
        description: String::new(),
        enabled: true,
        rdomain: None,
        tunneldomain: None,
        mplslabel: None,
        pwecw: false,
        pwefat: false,
        pweneighbor: None,
        mtu: None,
        ipv4: Ipv4Config::none(),
        ipv6: Ipv6Config::none(),
    }
}

fn rdomain(id_s: u8, name: &str) -> Rdomain {
    Rdomain {
        id: id_s,
        name: name.to_string(),
        description: String::new(),
        enabled: true,
    }
}

fn has_error(r: &ValidationReport, code: &str) -> bool {
    r.errors().any(|i| i.code == code)
}

fn rendered(cmds: &[CommandSpec]) -> Vec<String> {
    cmds.iter().map(|c| c.redacted()).collect()
}

// ---------------------------------------------------------------------------
// Routing domains and routing tables
// ---------------------------------------------------------------------------

#[test]
fn rdomain_defaults_and_serde_helpers() {
    let cfg: NetworkConfig = toml::from_str(
        r#"
[[rdomains]]
id = 1
name = "guest"

[[interfaces]]
name = "em0"
rdomain = 1
"#,
    )
    .unwrap();
    assert_eq!(cfg.rdomains.len(), 1);
    assert!(cfg.rdomains[0].enabled);
    assert_eq!(cfg.rdomains[0].description, "");
    assert_eq!(cfg.interfaces[0].rdomain, Some(1));
    assert!(!cfg.interfaces[0].mpls);
    assert_eq!(cfg.rdomain_by_id(1).unwrap().name, "guest");
    assert!(cfg.rdomain_by_id(2).is_none());
    assert_eq!(cfg.rdomain_ids().collect::<Vec<_>>(), vec![1]);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
}

#[test]
fn rdomain_definition_validation() {
    let mut zero = rdomain(0, "zero");
    zero.description = "bad\nline".into();
    let mut bad_name = rdomain(2, "bad name");
    bad_name.name = "bad name".into();
    let cfg = NetworkConfig {
        rdomains: vec![
            zero,
            rdomain(1, "wan"),
            rdomain(1, "other"),
            rdomain(2, "WAN"),
            bad_name,
            rdomain(3, &"x".repeat(33)),
        ],
        ..Default::default()
    };
    let r = cfg.validate();
    assert!(has_error(&r, "invalid_rdomain_id"), "{r:?}");
    assert!(has_error(&r, "duplicate_id"), "{r:?}");
    assert!(has_error(&r, "duplicate_rdomain_name"), "{r:?}");
    assert!(has_error(&r, "invalid_rdomain_name"), "{r:?}");
    assert!(has_error(&r, "invalid_description"), "{r:?}");
}

#[test]
fn rdomain_references_must_exist_and_be_enabled_and_zero_is_allowed() {
    let mut disabled = rdomain(2, "dmz");
    disabled.enabled = false;
    let mut em0 = iface("em0");
    em0.rdomain = Some(1);
    let mut em1 = iface("em1");
    em1.rdomain = Some(0); // default routing domain allowed

    let mut bad_iface = iface("em2");
    bad_iface.rdomain = Some(9);
    let mut bad_vlan = vlan("v1", "vlan10", "em0", 10);
    bad_vlan.rdomain = Some(9);
    let mut bad_bridge = bridge("b1", "bridge0", &["em1"]);
    bad_bridge.rdomain = Some(2);
    let mut bad_trunk = trunk("t1", "trunk0", &["em1"]);
    bad_trunk.rdomain = Some(9);
    let mut bad_aggr = aggr("a1", "aggr0", &["em0"]);
    bad_aggr.rdomain = Some(9);
    let mut bad_pppoe = pppoe("p1", "pppoe0", "em0");
    bad_pppoe.rdomain = Some(9);
    let mut bad_tunnel = tunnel("t1", "gif0", TunnelKind::Gif, "192.0.2.1");
    bad_tunnel.remote = Some(addr("192.0.2.2"));
    bad_tunnel.rdomain = Some(9);
    bad_tunnel.tunneldomain = Some(2);
    let mut bad_mpls = mpls("m1", "mpip0", MplsKind::Mpip);
    bad_mpls.rdomain = Some(9);
    bad_mpls.tunneldomain = Some(2);
    let mut bad_gw = gateway("g1", "GW1", "em0", "192.0.2.254");
    bad_gw.rtable = Some(9);
    let mut bad_route = route("r1", "10.0.0.0/8", "GW1");
    bad_route.rtable = Some(2);

    let cfg = NetworkConfig {
        rdomains: vec![rdomain(1, "wan"), disabled],
        interfaces: vec![em0, em1, bad_iface],
        vlans: vec![bad_vlan],
        bridges: vec![bad_bridge],
        trunks: vec![bad_trunk],
        aggr: vec![bad_aggr],
        pppoe_interfaces: vec![bad_pppoe],
        tunnels: vec![bad_tunnel],
        mpls_interfaces: vec![bad_mpls],
        gateways: vec![bad_gw],
        static_routes: vec![bad_route],
        ..Default::default()
    };
    let r = cfg.validate();
    assert!(has_error(&r, "unknown_rdomain"), "{r:?}");
    assert!(has_error(&r, "disabled_rdomain"), "{r:?}");
    let unknown_paths: Vec<&str> = r
        .errors()
        .filter(|i| i.code == "unknown_rdomain")
        .map(|i| i.path.as_str())
        .collect();
    assert!(unknown_paths.contains(&"interfaces[2].rdomain"), "{r:?}");
    assert!(unknown_paths.contains(&"vlans[0].rdomain"), "{r:?}");
    assert!(unknown_paths.contains(&"trunks[0].rdomain"), "{r:?}");
    assert!(unknown_paths.contains(&"aggr[0].rdomain"), "{r:?}");
    assert!(
        unknown_paths.contains(&"pppoe_interfaces[0].rdomain"),
        "{r:?}"
    );
    assert!(unknown_paths.contains(&"tunnels[0].rdomain"), "{r:?}");
    assert!(
        unknown_paths.contains(&"mpls_interfaces[0].rdomain"),
        "{r:?}"
    );
    assert!(unknown_paths.contains(&"gateways[0].rtable"), "{r:?}");
    let disabled_paths: Vec<&str> = r
        .errors()
        .filter(|i| i.code == "disabled_rdomain")
        .map(|i| i.path.as_str())
        .collect();
    assert!(disabled_paths.contains(&"bridges[0].rdomain"), "{r:?}");
    assert!(disabled_paths.contains(&"tunnels[0].tunneldomain"), "{r:?}");
    assert!(
        disabled_paths.contains(&"mpls_interfaces[0].tunneldomain"),
        "{r:?}"
    );
    assert!(disabled_paths.contains(&"static_routes[0].rtable"), "{r:?}");

    // Valid references and explicit zero table are accepted.
    let ok = NetworkConfig {
        rdomains: vec![rdomain(1, "wan")],
        interfaces: vec![{
            let mut i = iface("em0");
            i.rdomain = Some(1);
            i
        }],
        gateways: vec![{
            let mut g = gateway("g1", "GW1", "em0", "192.0.2.1");
            g.rtable = Some(0);
            g
        }],
        ..Default::default()
    };
    assert!(ok.validate().is_valid(), "{:?}", ok.validate());
}

#[test]
fn route_commands_use_explicit_and_derived_rtables() {
    let mut em0 = iface("em0");
    em0.rdomain = Some(3);
    em0.ipv4 = Ipv4Config::static_address(v4("192.0.2.2"), 24);
    let cfg = NetworkConfig {
        rdomains: vec![rdomain(1, "one"), rdomain(3, "three")],
        interfaces: vec![em0],
        vlans: vec![{
            let mut v = vlan("v1", "vlan10", "em0", 10);
            v.rdomain = Some(4);
            v
        }],
        aggr: vec![{
            let mut a = aggr("a1", "aggr0", &["em0"]);
            a.rdomain = Some(5);
            a
        }],
        gateways: vec![
            {
                let mut g = gateway("g1", "DERIVED", "em0", "192.0.2.1");
                g.default_gateway = true;
                g
            },
            {
                let mut g = gateway("g2", "EXPLICIT", "em0", "192.0.2.2");
                g.rtable = Some(7);
                g
            },
            {
                let mut g = gateway("g3", "ZERO", "em1", "192.0.2.3");
                g.rtable = Some(0);
                g.default_gateway = true;
                g
            },
        ],
        static_routes: vec![
            {
                let mut r = route("r1", "10.0.0.0/8", "DERIVED");
                r.rtable = Some(9);
                r
            },
            route("r2", "172.16.0.0/12", "EXPLICIT"),
            {
                let mut r = route("r3", "192.168.0.0/16", "DERIVED");
                r.rtable = Some(0);
                r
            },
        ],
        ..Default::default()
    };
    let cmds = rendered(&cfg.route_commands());
    assert_eq!(
        cmds,
        vec![
            "route -qn -T 3 add -inet default 192.0.2.1",
            "route -qn -T 0 add -inet default 192.0.2.3",
            "route -qn -T 9 add -inet 10.0.0.0/8 192.0.2.1",
            "route -qn -T 7 add -inet 172.16.0.0/12 192.0.2.2",
            "route -qn -T 0 add -inet 192.168.0.0/16 192.0.2.1",
        ]
    );
    assert_eq!(cfg.effective_gateway_rtable(&cfg.gateways[0]), Some(3));
    assert_eq!(cfg.effective_gateway_rtable(&cfg.gateways[1]), Some(7));
    assert_eq!(cfg.effective_gateway_rtable(&cfg.gateways[2]), Some(0));
    assert_eq!(
        cfg.effective_static_route_rtable(&cfg.static_routes[1], &cfg.gateways[1]),
        Some(7)
    );
    assert_eq!(cfg.device_rdomain("vlan10"), Some(4));
    assert_eq!(cfg.device_rdomain("aggr0"), Some(5));
    assert_eq!(cfg.device_rdomain("missing"), None);
}

#[test]
fn derived_zero_rdomain_is_omitted_from_route_commands() {
    let mut em0 = iface("em0");
    em0.rdomain = Some(0);
    let mut gw = gateway("g1", "GW0", "em0", "192.0.2.1");
    gw.default_gateway = true;
    let cfg = NetworkConfig {
        interfaces: vec![em0],
        gateways: vec![gw],
        static_routes: vec![route("r1", "10.0.0.0/8", "GW0")],
        ..Default::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    assert_eq!(
        rendered(&cfg.route_commands()),
        vec![
            "route -qn add -inet default 192.0.2.1",
            "route -qn add -inet 10.0.0.0/8 192.0.2.1",
        ]
    );
}

// ---------------------------------------------------------------------------
// MPLS interfaces and interface MPLS flag
// ---------------------------------------------------------------------------

#[test]
fn mpls_kind_names_and_defaults() {
    assert_eq!(MplsKind::Mpe.device_prefix(), "mpe");
    assert_eq!(MplsKind::Mpw.as_str(), "mpw");
    assert_eq!(MplsKind::Mpip.device_prefix(), "mpip");
    let cfg: NetworkConfig = toml::from_str(
        r#"
[[mpls_interfaces]]
id = "m1"
device = "mpe0"
kind = "mpe"
"#,
    )
    .unwrap();
    let m = &cfg.mpls_interfaces[0];
    assert!(m.enabled);
    assert_eq!(m.description, "");
    assert_eq!(m.rdomain, None);
    assert_eq!(m.tunneldomain, None);
    assert_eq!(m.mplslabel, None);
    assert!(!m.pwecw);
    assert!(!m.pwefat);
    assert_eq!(m.pweneighbor, None);
    assert_eq!(m.mtu, None);
    assert_eq!(m.ipv4, Ipv4Config::none());
    assert_eq!(m.ipv6, Ipv6Config::none());
}

#[test]
fn mpls_validation_errors() {
    let mut bad_device = mpls("m1", "mpw0", MplsKind::Mpe);
    bad_device.description = "bad\"quote".into();
    bad_device.mtu = Some(100);
    bad_device.mplslabel = Some(15);
    bad_device.pwecw = true;
    bad_device.pwefat = true;
    bad_device.pweneighbor = Some(MplsNeighbor {
        label: 100,
        neighbor: addr("192.0.2.2"),
    });
    bad_device.ipv6 = Ipv6Config::dhcp6();

    let mut dup_id = mpls("m2", "mpip1", MplsKind::Mpip);
    dup_id.id = id("m1");
    dup_id.mplslabel = Some(1_048_576);
    dup_id.pweneighbor = Some(MplsNeighbor {
        label: 1_048_576,
        neighbor: addr("224.0.0.1"),
    });

    let cfg = NetworkConfig {
        mpls_interfaces: vec![bad_device, dup_id],
        ..Default::default()
    };
    let r = cfg.validate();
    assert!(has_error(&r, "invalid_mpls_device"), "{r:?}");
    assert!(has_error(&r, "invalid_description"), "{r:?}");
    assert!(has_error(&r, "invalid_mtu"), "{r:?}");
    assert!(has_error(&r, "invalid_mplslabel"), "{r:?}");
    assert_eq!(
        r.errors()
            .filter(|i| i.code == "mpls_option_not_supported")
            .count(),
        3,
        "{r:?}"
    );
    assert!(has_error(&r, "invalid_pweneighbor_label"), "{r:?}");
    assert!(has_error(&r, "invalid_pweneighbor"), "{r:?}");
    assert!(has_error(&r, "ipv6_dhcp6_unsupported"), "{r:?}");
    assert!(has_error(&r, "duplicate_id"), "{r:?}");

    // Boundary labels are accepted.
    let mut ok = mpls("m1", "mpw0", MplsKind::Mpw);
    ok.mplslabel = Some(16);
    ok.pweneighbor = Some(MplsNeighbor {
        label: 1_048_575,
        neighbor: addr("2001:db8::2"),
    });
    ok.pwecw = true;
    ok.pwefat = true;
    ok.ipv4 = Ipv4Config::static_address(v4("10.0.0.1"), 24);
    assert!(NetworkConfig {
        mpls_interfaces: vec![ok],
        ..Default::default()
    }
    .validate()
    .is_valid());
}

#[test]
fn mpls_render_and_runtime_commands() {
    let mut m = mpls("m1", "mpip0", MplsKind::Mpip);
    m.description = "PW".into();
    m.mplslabel = Some(100);
    m.pweneighbor = Some(MplsNeighbor {
        label: 200,
        neighbor: addr("192.0.2.2"),
    });
    m.pwecw = true;
    m.pwefat = true;
    m.tunneldomain = Some(2);
    m.rdomain = Some(1);
    m.mtu = Some(1400);
    m.ipv4 = Ipv4Config::static_address(v4("10.0.1.1"), 30);
    assert_eq!(
        render_mpls_hostname(&m),
        format!(
            "{HDR}description \"PW\"\nmplslabel 100\npweneighbor 200 192.0.2.2\npwecw\npwefat\ntunneldomain 2\nrdomain 1\nmtu 1400\ninet 10.0.1.1 255.255.255.252\nup\n"
        )
    );
    let cfg = NetworkConfig {
        rdomains: vec![rdomain(1, "one"), rdomain(2, "two")],
        mpls_interfaces: vec![m],
        ..Default::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    assert_eq!(
        rendered(&cfg.runtime_commands()),
        vec![
            "ifconfig mpip0 create",
            "ifconfig mpip0 description PW",
            "ifconfig mpip0 mplslabel 100",
            "ifconfig mpip0 pweneighbor 200 192.0.2.2",
            "ifconfig mpip0 pwecw",
            "ifconfig mpip0 pwefat",
            "ifconfig mpip0 tunneldomain 2",
            "ifconfig mpip0 rdomain 1",
            "ifconfig mpip0 mtu 1400",
            "ifconfig mpip0 inet 10.0.1.1/30",
            "ifconfig mpip0 up",
        ]
    );

    let mut disabled = mpls("m2", "mpe1", MplsKind::Mpe);
    disabled.enabled = false;
    assert_eq!(render_mpls_hostname(&disabled), format!("{HDR}down\n"));
    assert!(NetworkConfig {
        mpls_interfaces: vec![disabled],
        ..Default::default()
    }
    .runtime_commands()
    .iter()
    .all(|c| c.args.first().map(String::as_str) != Some("mpe1")));
}

#[test]
fn interface_mpls_flag_render_and_runtime() {
    let mut iface = iface("em0");
    iface.rdomain = Some(1);
    iface.mpls = true;
    assert_eq!(
        render_interface_hostname(&iface),
        format!("{HDR}rdomain 1\nmpls\nup\n")
    );
    let cfg = NetworkConfig {
        rdomains: vec![rdomain(1, "wan")],
        interfaces: vec![iface],
        ..Default::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    assert_eq!(
        rendered(&cfg.runtime_commands()),
        vec![
            "ifconfig em0 rdomain 1",
            "ifconfig em0 mpls",
            "ifconfig em0 up",
        ]
    );
}

// ---------------------------------------------------------------------------
// Trunk protocols and aggr interfaces
// ---------------------------------------------------------------------------

#[test]
fn trunk_lacp_is_rejected_with_guidance_and_none_renders() {
    let mut t = trunk("t1", "trunk0", &["em0"]);
    t.protocol = TrunkProto::Lacp;
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        trunks: vec![t],
        ..Default::default()
    };
    let r = cfg.validate();
    let issue = r
        .errors()
        .find(|i| i.code == "lacp_not_supported")
        .unwrap_or_else(|| panic!("{r:?}"));
    assert!(issue.path == "trunks[0].protocol");
    assert!(issue.message.contains("aggr"), "{issue:?}");
    assert!(!TrunkProto::Lacp.is_supported_on_trunk());
    assert!(TrunkProto::None.is_supported_on_trunk());
    assert_eq!(TrunkProto::None.as_ifconfig_str(), "none");

    let mut t = trunk("t1", "trunk0", &["em0"]);
    t.protocol = TrunkProto::None;
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        trunks: vec![t],
        ..Default::default()
    };
    let t = &cfg.trunks[0];
    assert_eq!(
        render_trunk_hostname(t),
        format!("{HDR}trunkport em0\ntrunkproto none\nup\n")
    );
    assert_eq!(
        rendered(&cfg.runtime_commands()),
        vec![
            "ifconfig em0 up",
            "ifconfig trunk0 create",
            "ifconfig trunk0 trunkproto none",
            "ifconfig trunk0 trunkport em0",
            "ifconfig trunk0 up",
        ]
    );
}

#[test]
fn aggr_defaults_and_validation() {
    let cfg: NetworkConfig = toml::from_str(
        r#"
[[aggr]]
id = "a1"
device = "aggr0"
members = ["em0", "em1"]
"#,
    )
    .unwrap();
    let a = &cfg.aggr[0];
    assert_eq!(a.lacpmode, AggrLacpMode::Active);
    assert_eq!(a.lacptimeout, AggrLacpTimeout::Slow);
    assert!(a.enabled);
    assert_eq!(a.rdomain, None);
    assert_eq!(AggrLacpMode::Passive.as_ifconfig_str(), "passive");
    assert_eq!(AggrLacpTimeout::Fast.as_ifconfig_str(), "fast");

    let mut bad_device = aggr("a1", "trunk0", &["em0"]);
    bad_device.description = "bad\nline".into();
    bad_device.mtu = Some(9001);
    let empty = aggr("a2", "aggr1", &[]);
    let bad_members = aggr("a3", "aggr2", &["em0", "em0", "aggr2", "vlan10", "EM1"]);
    let shared_bridge = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1")],
        bridges: vec![bridge("b1", "bridge0", &["em0"])],
        aggr: vec![aggr("a1", "aggr0", &["em0", "em1"])],
        ..Default::default()
    };
    let r = shared_bridge.validate();
    assert!(has_error(&r, "member_in_bridge_and_aggr"), "{r:?}");

    let shared_trunk = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1")],
        trunks: vec![trunk("t1", "trunk0", &["em0", "em1"])],
        aggr: vec![aggr("a1", "aggr0", &["em0"])],
        ..Default::default()
    };
    assert!(has_error(
        &shared_trunk.validate(),
        "member_in_trunk_and_aggr"
    ));

    let shared_aggr = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1")],
        aggr: vec![
            aggr("a1", "aggr0", &["em0", "em1"]),
            aggr("a2", "aggr1", &["em1"]),
        ],
        ..Default::default()
    };
    assert!(has_error(
        &shared_aggr.validate(),
        "member_in_multiple_aggrs"
    ));

    let dup_id = aggr("a1", "aggr3", &["em1"]);
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1")],
        vlans: vec![vlan("v1", "vlan10", "em0", 10)],
        aggr: vec![bad_device, empty, bad_members, dup_id],
        ..Default::default()
    };
    let r = cfg.validate();
    assert!(has_error(&r, "invalid_aggr_device"), "{r:?}");
    assert!(has_error(&r, "invalid_description"), "{r:?}");
    assert!(has_error(&r, "invalid_mtu"), "{r:?}");
    assert!(has_error(&r, "empty_members"), "{r:?}");
    assert!(has_error(&r, "duplicate_member"), "{r:?}");
    assert!(has_error(&r, "self_member"), "{r:?}");
    assert!(has_error(&r, "unknown_member"), "{r:?}");
    assert!(has_error(&r, "invalid_member"), "{r:?}");
    assert!(has_error(&r, "duplicate_id"), "{r:?}");
}

#[test]
fn aggr_render_runtime_and_device_integration() {
    let mut a = aggr("a1", "aggr0", &["em0", "em1"]);
    a.lacpmode = AggrLacpMode::Passive;
    a.lacptimeout = AggrLacpTimeout::Fast;
    a.description = "LACP".into();
    a.rdomain = Some(1);
    a.mtu = Some(9000);
    a.ipv4 = Ipv4Config::static_address(v4("10.0.0.1"), 24);
    assert_eq!(
        render_aggr_hostname(&a),
        format!(
            "{HDR}trunkport em0\ntrunkport em1\nlacpmode passive\nlacptimeout fast\ndescription \"LACP\"\nrdomain 1\nmtu 9000\ninet 10.0.0.1 255.255.255.0\nup\n"
        )
    );
    let cfg = NetworkConfig {
        rdomains: vec![rdomain(1, "one")],
        interfaces: vec![iface("em0"), iface("em1")],
        aggr: vec![a],
        vlans: vec![vlan("v1", "vlan10", "aggr0", 10)],
        bridges: vec![bridge("b1", "bridge0", &["aggr0"])],
        ip_aliases: vec![alias("a1", "aggr0", "10.0.0.2")],
        gateways: vec![gateway("g1", "GW1", "aggr0", "10.0.0.254")],
        ..Default::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    assert_eq!(
        cfg.all_device_names(),
        vec!["em0", "em1", "vlan10", "bridge0", "aggr0"]
    );
    let artifact = cfg
        .hostname_artifacts()
        .into_iter()
        .find(|a| a.path == "etc/hostname.aggr0")
        .unwrap();
    assert_eq!(
        artifact.text_content().unwrap(),
        format!(
            "{HDR}trunkport em0\ntrunkport em1\nlacpmode passive\nlacptimeout fast\ndescription \"LACP\"\nrdomain 1\nmtu 9000\ninet 10.0.0.1 255.255.255.0\ninet alias 10.0.0.2 255.255.255.255\nup\n"
        )
    );
    let cmds = cfg.runtime_commands();
    let aggr_cmds: Vec<String> = cmds
        .iter()
        .filter(|c| c.args.first().map(String::as_str) == Some("aggr0"))
        .map(|c| c.redacted())
        .collect();
    let aggr_cmds: Vec<&str> = aggr_cmds.iter().map(String::as_str).collect();
    assert_eq!(
        aggr_cmds,
        vec![
            "ifconfig aggr0 create",
            "ifconfig aggr0 lacpmode passive",
            "ifconfig aggr0 lacptimeout fast",
            "ifconfig aggr0 trunkport em0",
            "ifconfig aggr0 trunkport em1",
            "ifconfig aggr0 rdomain 1",
            "ifconfig aggr0 description LACP",
            "ifconfig aggr0 mtu 9000",
            "ifconfig aggr0 inet 10.0.0.1/24",
            "ifconfig aggr0 up",
            "ifconfig aggr0 inet alias 10.0.0.2/32",
        ]
    );

    // Disabled aggr renders down and emits no runtime commands.
    let mut disabled = aggr("a2", "aggr1", &["em1"]);
    disabled.enabled = false;
    assert_eq!(render_aggr_hostname(&disabled), format!("{HDR}down\n"));
    let disabled_cfg = NetworkConfig {
        aggr: vec![disabled],
        ..Default::default()
    };
    assert!(disabled_cfg.runtime_commands().is_empty());
}

// ---------------------------------------------------------------------------
// VLAN and SVLAN options
// ---------------------------------------------------------------------------

#[test]
fn vlan_and_svlan_devices_parents_cycles_and_duplicate_tags() {
    let v10 = vlan("v1", "vlan10", "em0", 10);
    let sv10 = vlan("sv1", "svlan10", "em0", 10);
    assert!(!v10.is_svlan());
    assert!(sv10.is_svlan());
    assert_eq!(v10.driver_name(), "vlan");
    assert_eq!(sv10.driver_name(), "svlan");
    // Same parent+tag is allowed across vlan and svlan, but not twice on the
    // same driver.
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em1")],
        vlans: vec![
            vlan("v1", "vlan10", "em0", 10),
            vlan("sv1", "svlan10", "em0", 10),
            vlan("v2", "vlan20", "em1", 20),
        ],
        trunks: vec![],
        ..Default::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    let dup = NetworkConfig {
        interfaces: vec![iface("em0")],
        vlans: vec![
            vlan("v1", "vlan10", "em0", 10),
            vlan("v2", "vlan11", "em0", 10),
        ],
        ..Default::default()
    };
    assert!(has_error(&dup.validate(), "duplicate_vlan_tag"));

    let bad_prefix = NetworkConfig {
        vlans: vec![vlan("v1", "foo0", "em0", 10)],
        ..Default::default()
    };
    assert!(has_error(&bad_prefix.validate(), "invalid_vlan_device"));

    let stacked = NetworkConfig {
        interfaces: vec![iface("em0")],
        aggr: vec![aggr("a1", "aggr0", &["em0"])],
        vlans: vec![
            vlan("v1", "vlan10", "aggr0", 10),
            vlan("v2", "svlan20", "vlan10", 20),
        ],
        ..Default::default()
    };
    assert!(stacked.validate().is_valid(), "{:?}", stacked.validate());

    let cycle = NetworkConfig {
        interfaces: vec![iface("em0")],
        vlans: vec![
            vlan("v1", "vlan10", "vlan20", 10),
            vlan("v2", "vlan20", "vlan10", 20),
        ],
        ..Default::default()
    };
    assert!(has_error(&cycle.validate(), "vlan_parent_cycle"));
}

#[test]
fn vlan_prio_serde_validation_and_render() {
    let rx: VlanRxPrio = serde_json::from_str("\"packet\"").unwrap();
    assert_eq!(rx, VlanRxPrio::Packet);
    let rx2: VlanRxPrio = serde_json::from_str("7").unwrap();
    assert_eq!(rx2, VlanRxPrio::Prio(7));
    let rx3: VlanRxPrio = serde_json::from_str("\"outer\"").unwrap();
    assert_eq!(rx3, VlanRxPrio::Outer);
    assert_eq!(serde_json::to_string(&VlanRxPrio::Prio(3)).unwrap(), "3");
    assert!(serde_json::from_str::<VlanRxPrio>("8").is_err());
    let tx: VlanTxPrio = serde_json::from_str("\"packet\"").unwrap();
    assert_eq!(tx, VlanTxPrio::Packet);
    let tx2: VlanTxPrio = serde_json::from_str("0").unwrap();
    assert_eq!(tx2, VlanTxPrio::Prio(0));
    assert!(serde_json::from_str::<VlanTxPrio>("\"outer\"").is_err());

    let mut v = vlan("v1", "svlan10", "em0", 10);
    v.rxprio = Some(VlanRxPrio::Outer);
    v.txprio = Some(VlanTxPrio::Prio(3));
    v.description = "Customer".into();
    v.rdomain = Some(1);
    v.mtu = Some(1500);
    v.ipv4 = Ipv4Config::dhcp();
    assert_eq!(
        render_vlan_hostname(&v),
        format!(
            "{HDR}parent em0 vnetid 10\nrxprio outer\ntxprio 3\ndescription \"Customer\"\nrdomain 1\nmtu 1500\ndhcp\nup\n"
        )
    );
    let cfg = NetworkConfig {
        rdomains: vec![rdomain(1, "one")],
        interfaces: vec![iface("em0")],
        vlans: vec![v],
        ..Default::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    assert_eq!(
        rendered(&cfg.runtime_commands()),
        vec![
            "ifconfig em0 up",
            "ifconfig svlan10 create",
            "ifconfig svlan10 parent em0 vnetid 10",
            "ifconfig svlan10 rxprio outer",
            "ifconfig svlan10 txprio 3",
            "ifconfig svlan10 description Customer",
            "ifconfig svlan10 rdomain 1",
            "ifconfig svlan10 mtu 1500",
            "ifconfig svlan10 up",
        ]
    );

    // Manually constructed out-of-range numeric priorities are rejected.
    let mut bad = vlan("v1", "vlan10", "em0", 10);
    bad.rxprio = Some(VlanRxPrio::Prio(8));
    bad.txprio = Some(VlanTxPrio::Prio(9));
    let r = NetworkConfig {
        interfaces: vec![iface("em0")],
        vlans: vec![bad],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "invalid_rxprio"), "{r:?}");
    assert!(has_error(&r, "invalid_txprio"), "{r:?}");
}

// ---------------------------------------------------------------------------
// Tunnel interfaces
// ---------------------------------------------------------------------------

#[test]
fn tunnel_kind_names_new_prefixes_and_defaults() {
    assert_eq!(TunnelKind::Mgre.device_prefix(), "mgre");
    assert_eq!(TunnelKind::Egre.as_str(), "egre");
    assert_eq!(TunnelKind::Nvgre.device_prefix(), "nvgre");
    let cfg: NetworkConfig = toml::from_str(
        r#"
[[tunnels]]
id = "t1"
device = "gre0"
kind = "gre"
local = "192.0.2.1"
remote = "192.0.2.2"
"#,
    )
    .unwrap();
    let t = &cfg.tunnels[0];
    assert_eq!(t.rdomain, None);
    assert_eq!(t.tunneldomain, None);
    assert!(!t.df);
    assert_eq!(t.keepalive, None);
    assert_eq!(t.rxprio, None);
    assert_eq!(t.txprio, None);
    assert!(!t.vnetflowid);
    assert!(t.endpoints.is_empty());
}

#[test]
fn tunnel_kind_device_validation_and_remote_rules() {
    let mut mgre = tunnel("t1", "mgre0", TunnelKind::Mgre, "192.0.2.1");
    mgre.remote = Some(addr("192.0.2.2"));
    let mgre_ok = NetworkConfig {
        tunnels: vec![mgre],
        ..Default::default()
    };
    assert!(has_error(&mgre_ok.validate(), "remote_not_allowed"));

    let mut egre = tunnel("t2", "gre1", TunnelKind::Egre, "192.0.2.1");
    egre.remote = Some(addr("192.0.2.2"));
    let r = NetworkConfig {
        tunnels: vec![egre],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "invalid_tunnel_device"), "{r:?}");

    let mut nvgre = tunnel("t3", "nvgre0", TunnelKind::Nvgre, "192.0.2.1");
    nvgre.remote = Some(addr("192.0.2.2")); // unicast not allowed
    let r = NetworkConfig {
        tunnels: vec![nvgre],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "invalid_remote"), "{r:?}");
    assert!(has_error(&r, "parent_required"), "{r:?}");
    assert!(has_error(&r, "vnetid_required"), "{r:?}");
}

#[test]
fn tunnel_mgre_egre_nvgre_valid_and_render() {
    let mgre = tunnel("t1", "mgre0", TunnelKind::Mgre, "192.0.2.1");
    let cfg_mgre = NetworkConfig {
        tunnels: vec![mgre],
        ..Default::default()
    };
    assert!(cfg_mgre.validate().is_valid(), "{:?}", cfg_mgre.validate());

    let mut egre = tunnel("t2", "egre0", TunnelKind::Egre, "192.0.2.1");
    egre.remote = Some(addr("192.0.2.2"));
    egre.vnetid = Some(u32::MAX);
    egre.keepalive = Some(TunnelKeepalive {
        period: 60,
        count: 3,
    });
    egre.df = true;
    egre.rxprio = Some(TunnelPrio::Payload);
    egre.txprio = Some(TunnelPrio::Prio(2));
    egre.vnetflowid = true;
    egre.tunneldomain = Some(2);
    egre.rdomain = Some(1);
    let mut nvgre = tunnel("t3", "nvgre0", TunnelKind::Nvgre, "192.0.2.1");
    nvgre.remote = Some(addr("239.1.1.1"));
    nvgre.parent = Some("em0".into());
    nvgre.vnetid = Some(16_777_215);
    nvgre.keepalive = Some(TunnelKeepalive {
        period: 10,
        count: 2,
    });
    let cfg = NetworkConfig {
        rdomains: vec![rdomain(1, "one"), rdomain(2, "two")],
        interfaces: vec![iface("em0")],
        tunnels: vec![egre, nvgre],
        ..Default::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    assert_eq!(
        render_tunnel_hostname(&cfg.tunnels[0]),
        format!(
            "{HDR}tunnel 192.0.2.1 192.0.2.2\nkeepalive 60 3\nvnetid 4294967295\ntunneldf\ntunneldomain 2\nrxprio payload\ntxprio 2\nvnetflowid\nrdomain 1\nup\n"
        )
    );
    assert_eq!(
        render_tunnel_hostname(&cfg.tunnels[1]),
        format!(
            "{HDR}tunnel 192.0.2.1 239.1.1.1\nkeepalive 10 2\nparent em0\nvnetid 16777215\nup\n"
        )
    );
    let cmds = rendered(&cfg.runtime_commands());
    assert_eq!(
        cmds,
        vec![
            "ifconfig em0 up",
            "ifconfig egre0 create",
            "ifconfig egre0 tunnel 192.0.2.1 192.0.2.2",
            "ifconfig egre0 keepalive 60 3",
            "ifconfig egre0 vnetid 4294967295",
            "ifconfig egre0 tunneldf",
            "ifconfig egre0 tunneldomain 2",
            "ifconfig egre0 rxprio payload",
            "ifconfig egre0 txprio 2",
            "ifconfig egre0 vnetflowid",
            "ifconfig egre0 rdomain 1",
            "ifconfig egre0 up",
            "ifconfig nvgre0 create",
            "ifconfig nvgre0 tunnel 192.0.2.1 239.1.1.1",
            "ifconfig nvgre0 keepalive 10 2",
            "ifconfig nvgre0 parent em0",
            "ifconfig nvgre0 vnetid 16777215",
            "ifconfig nvgre0 up",
        ]
    );
}

#[test]
fn tunnel_keepalive_prio_and_vnetid_validation() {
    let mut gif = tunnel("t1", "gif0", TunnelKind::Gif, "192.0.2.1");
    gif.remote = Some(addr("192.0.2.2"));
    gif.keepalive = Some(TunnelKeepalive {
        period: 0,
        count: 1,
    });
    gif.vnetid = Some(1);
    gif.vnetflowid = true;
    gif.rxprio = Some(TunnelPrio::Prio(8));
    gif.txprio = Some(TunnelPrio::Outer);
    let r = NetworkConfig {
        tunnels: vec![gif],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "keepalive_not_supported"), "{r:?}");
    assert!(has_error(&r, "vnetid_not_supported"), "{r:?}");
    assert!(has_error(&r, "vnetflowid_not_supported"), "{r:?}");
    assert!(has_error(&r, "invalid_rxprio"), "{r:?}");
    assert!(has_error(&r, "invalid_txprio"), "{r:?}");

    let mut gre = tunnel("t1", "gre0", TunnelKind::Gre, "192.0.2.1");
    gre.remote = Some(addr("192.0.2.2"));
    gre.keepalive = Some(TunnelKeepalive {
        period: 0,
        count: 1,
    });
    gre.vnetid = Some(1234);
    let r = NetworkConfig {
        tunnels: vec![gre],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "invalid_keepalive"), "{r:?}");
    assert_eq!(
        r.errors().filter(|i| i.code == "invalid_keepalive").count(),
        2,
        "{r:?}"
    );
    assert!(!has_error(&r, "vnetid_not_supported"), "{r:?}");

    let mut vx = tunnel("t1", "vxlan0", TunnelKind::Vxlan, "192.0.2.1");
    vx.remote = Some(addr("239.1.1.1"));
    vx.vnetid = Some(16_777_216);
    let r = NetworkConfig {
        tunnels: vec![vx],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "invalid_vnetid"), "{r:?}");
}

#[test]
fn tunnel_vxlan_modes_validation_and_endpoints() {
    let unicast = tunnel("t1", "vxlan0", TunnelKind::Vxlan, "192.0.2.1");
    assert_eq!(unicast.vxlan_mode(), Some(VxlanMode::Endpoint));
    let mut p2p = tunnel("t2", "vxlan1", TunnelKind::Vxlan, "192.0.2.1");
    p2p.remote = Some(addr("192.0.2.2"));
    assert_eq!(p2p.vxlan_mode(), Some(VxlanMode::PointToPoint));
    let mut learning = tunnel("t3", "vxlan2", TunnelKind::Vxlan, "192.0.2.1");
    learning.remote = Some(addr("239.1.1.100"));
    learning.parent = Some("em0".into());
    assert_eq!(learning.vxlan_mode(), Some(VxlanMode::Learning));
    assert_eq!(
        tunnel("t4", "gif0", TunnelKind::Gif, "192.0.2.1").vxlan_mode(),
        None
    );

    // Point-to-point rejects a parent and endpoint entries.
    let mut bad_p2p = p2p.clone();
    bad_p2p.parent = Some("em0".into());
    bad_p2p.endpoints = vec![VxlanEndpoint {
        dest_address: addr("192.0.2.3"),
        dest_mac: "00:11:22:33:44:55".into(),
    }];
    let r = NetworkConfig {
        interfaces: vec![iface("em0")],
        tunnels: vec![bad_p2p],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "parent_not_supported"), "{r:?}");
    assert!(has_error(&r, "endpoints_not_supported"), "{r:?}");

    // Learning mode allows parent and remote port.
    let mut learn = learning.clone();
    learn.remote_port = Some(4789);
    learn.remote = Some(addr("239.1.1.100"));
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        tunnels: vec![learn],
        ..Default::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    // Endpoint-mode validation.
    let mut endpoint = unicast.clone();
    endpoint.endpoints = vec![
        VxlanEndpoint {
            dest_address: addr("192.0.2.20"),
            dest_mac: "00:11:22:33:44:55".into(),
        },
        VxlanEndpoint {
            dest_address: addr("2001:db8::20"),
            dest_mac: "AA:BB:CC:DD:EE:FF".into(),
        },
    ];
    endpoint.parent = Some("em0".into());
    endpoint.remote_port = Some(4789);
    let r = NetworkConfig {
        interfaces: vec![iface("em0")],
        tunnels: vec![endpoint.clone()],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "parent_not_supported"), "{r:?}");
    assert!(has_error(&r, "remote_port_requires_remote"), "{r:?}");

    let mut bad_endpoint = unicast.clone();
    bad_endpoint.endpoints = vec![
        VxlanEndpoint {
            dest_address: addr("239.1.1.5"),
            dest_mac: "00:11:22:33:44".into(),
        },
        VxlanEndpoint {
            dest_address: addr("192.0.2.20"),
            dest_mac: "00:11-22:33:44:55".into(),
        },
    ];
    let r = NetworkConfig {
        tunnels: vec![bad_endpoint],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "invalid_endpoint_address"), "{r:?}");
    assert_eq!(
        r.errors()
            .filter(|i| i.code == "invalid_endpoint_mac")
            .count(),
        2,
        "{r:?}"
    );

    let mut ok = endpoint;
    ok.parent = None;
    ok.remote_port = None;
    ok.description = "EP".into();
    ok.mtu = Some(1450);
    ok.vnetid = Some(42);
    let cfg = NetworkConfig {
        tunnels: vec![ok],
        ..Default::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    assert_eq!(
        render_tunnel_hostname(&cfg.tunnels[0]),
        format!(
            "{HDR}tunneladdr 192.0.2.1\nvnetid 42\nendpoint 192.0.2.20 00:11:22:33:44:55\nendpoint 2001:db8::20 AA:BB:CC:DD:EE:FF\ndescription \"EP\"\nmtu 1450\nup\n"
        )
    );
    assert_eq!(
        rendered(&cfg.runtime_commands()),
        vec![
            "ifconfig vxlan0 create",
            "ifconfig vxlan0 tunneladdr 192.0.2.1",
            "ifconfig vxlan0 vnetid 42",
            "ifconfig vxlan0 endpoint 192.0.2.20 00:11:22:33:44:55",
            "ifconfig vxlan0 endpoint 2001:db8::20 AA:BB:CC:DD:EE:FF",
            "ifconfig vxlan0 description EP",
            "ifconfig vxlan0 mtu 1450",
            "ifconfig vxlan0 up",
        ]
    );
}

#[test]
fn tunnel_prio_serde_and_mgre_render() {
    let prio: TunnelPrio = serde_json::from_str("\"payload\"").unwrap();
    assert_eq!(prio, TunnelPrio::Payload);
    assert_eq!(
        serde_json::to_string(&TunnelPrio::Outer).unwrap(),
        "\"outer\""
    );
    assert!(serde_json::from_str::<TunnelPrio>("9").is_err());

    let mgre = tunnel("t1", "mgre0", TunnelKind::Mgre, "192.0.2.1");
    assert_eq!(
        render_tunnel_hostname(&mgre),
        format!("{HDR}tunneladdr 192.0.2.1\nup\n")
    );
    let cfg = NetworkConfig {
        tunnels: vec![mgre],
        ..Default::default()
    };
    assert_eq!(
        rendered(&cfg.runtime_commands()),
        vec![
            "ifconfig mgre0 create",
            "ifconfig mgre0 tunneladdr 192.0.2.1",
            "ifconfig mgre0 up",
        ]
    );
}

// ---------------------------------------------------------------------------
// PPPoE options and redaction
// ---------------------------------------------------------------------------

#[test]
fn pppoe_full_options_render_and_runtime() {
    let mut p = pppoe("p1", "pppoe0", "em0");
    p.description = "WAN".into();
    p.auth_proto = PppoeAuthProto::Chap;
    p.auth_name = "user".into();
    p.auth_key = Some("secret".into());
    p.peer_proto = Some(PppoeAuthProto::Chap);
    p.peer_name = "peeruser".into();
    p.peer_key = Some("peersecret".into());
    p.peer_flags = vec![PppoePeerFlag::Callin, PppoePeerFlag::Norechallenge];
    p.service = Some("svc".into());
    p.ac = Some("ac1".into());
    p.mtu = Some(1492);
    p.dial_on_demand = true;
    p.rdomain = Some(1);
    p.ipv6_eui64 = true;
    p.add_default_route = true;
    p.add_ipv6_default_route = true;
    assert_eq!(PppoePeerFlag::Callin.as_ifconfig_str(), "callin");
    assert_eq!(
        PppoePeerFlag::Norechallenge.as_ifconfig_str(),
        "norechallenge"
    );
    assert_eq!(
        render_pppoe_hostname(&p),
        format!(
            "{HDR}description \"WAN\"\n\
             inet 0.0.0.0 255.255.255.255 NONE pppoedev em0 authproto chap authname user authkey secret peerproto chap peername peeruser peerkey peersecret peerflag callin peerflag norechallenge pppoesvc svc pppoeac ac1 mtu 1492 link1 rdomain 1 up\n\
             dest 0.0.0.1\n\
             inet6 eui64\n\
             !/sbin/route add default -ifp pppoe0 0.0.0.1\n\
             !/sbin/route add -inet6 default -ifp pppoe0 fe80::%pppoe0\n"
        )
    );
    let cfg = NetworkConfig {
        rdomains: vec![rdomain(1, "wan")],
        interfaces: vec![iface("em0")],
        pppoe_interfaces: vec![p],
        ..Default::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let artifact = cfg
        .hostname_artifacts()
        .into_iter()
        .find(|a| a.path == "etc/hostname.pppoe0")
        .unwrap();
    assert_eq!(artifact.mode, 0o600);
    assert!(artifact.sensitive);
    let cmds = cfg.runtime_commands();
    let redacted = rendered(&cmds);
    assert!(!redacted
        .iter()
        .any(|c| c.contains("secret") || c.contains("peersecret") || c.contains("user")));
    let config_cmd = cmds
        .iter()
        .find(|c| c.args.contains(&"pppoedev".to_string()))
        .unwrap();
    assert!(config_cmd.sensitive);
    let expected_args = [
        "pppoe0",
        "pppoedev",
        "em0",
        "authproto",
        "chap",
        "authname",
        "user",
        "authkey",
        "secret",
        "peerproto",
        "chap",
        "peername",
        "peeruser",
        "peerkey",
        "peersecret",
        "peerflag",
        "callin",
        "peerflag",
        "norechallenge",
        "pppoesvc",
        "svc",
        "pppoeac",
        "ac1",
    ];
    assert_eq!(config_cmd.args, expected_args);
    assert_eq!(
        redacted,
        vec![
            "ifconfig em0 up".to_string(),
            "ifconfig pppoe0 create".to_string(),
            "ifconfig pppoe0 description WAN".to_string(),
            format!("ifconfig [redacted {} arg(s)]", expected_args.len()),
            "ifconfig pppoe0 mtu 1492".to_string(),
            "ifconfig pppoe0 link1".to_string(),
            "ifconfig pppoe0 rdomain 1".to_string(),
            "ifconfig pppoe0 up".to_string(),
        ]
    );
}

#[test]
fn pppoe_peer_validation_and_redaction_helpers() {
    let mut missing = pppoe("p1", "pppoe0", "em0");
    missing.peer_proto = Some(PppoeAuthProto::Pap);
    let r = NetworkConfig {
        interfaces: vec![iface("em0")],
        pppoe_interfaces: vec![missing],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "peer_name_required"), "{r:?}");
    assert!(has_error(&r, "peer_key_required"), "{r:?}");

    let mut bad = pppoe("p1", "pppoe0", "em0");
    bad.peer_proto = Some(PppoeAuthProto::Chap);
    bad.peer_name = "bad name".into();
    bad.peer_key = Some("bad key".into());
    bad.peer_flags = vec![PppoePeerFlag::Callin, PppoePeerFlag::Callin];
    let r = NetworkConfig {
        interfaces: vec![iface("em0")],
        pppoe_interfaces: vec![bad],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "invalid_peer_name"), "{r:?}");
    assert!(has_error(&r, "invalid_peer_key"), "{r:?}");
    assert!(has_error(&r, "duplicate_peer_flag"), "{r:?}");

    let mut p = pppoe("p1", "pppoe0", "em0");
    p.auth_key = Some("authsecret".into());
    p.peer_key = Some("peersecret".into());
    assert_eq!(p.redacted_auth_key(), Some("<redacted>"));
    assert_eq!(p.redacted_peer_key(), Some("<redacted>"));
    let copy = p.redacted();
    assert_eq!(copy.auth_key.as_deref(), Some("<redacted>"));
    assert_eq!(copy.peer_key.as_deref(), Some("<redacted>"));
    assert_eq!(p.auth_key.as_deref(), Some("authsecret"));
    assert_eq!(p.peer_key.as_deref(), Some("peersecret"));
    p.auth_key = Some(String::new());
    p.peer_key = Some(String::new());
    assert_eq!(p.redacted_auth_key(), Some("<empty>"));
    assert_eq!(p.redacted_peer_key(), Some("<empty>"));
    let mut clone = p.clone();
    clone.redact_auth_key();
    clone.redact_peer_key();
    assert_eq!(clone.auth_key.as_deref(), Some("<redacted>"));
    assert_eq!(clone.peer_key.as_deref(), Some("<redacted>"));
}

#[test]
fn pppoe_peer_flag_serde_and_unknown_rdomain() {
    assert_eq!(
        serde_json::to_string(&PppoePeerFlag::Callin).unwrap(),
        "\"callin\""
    );
    assert_eq!(
        serde_json::to_string(&PppoePeerFlag::Norechallenge).unwrap(),
        "\"norechallenge\""
    );
    let mut p = pppoe("p1", "pppoe0", "em0");
    p.rdomain = Some(4);
    let r = NetworkConfig {
        interfaces: vec![iface("em0")],
        pppoe_interfaces: vec![p],
        ..Default::default()
    }
    .validate();
    assert!(has_error(&r, "unknown_rdomain"), "{r:?}");
}

// ---------------------------------------------------------------------------
// Combined serde, defaults and render()
// ---------------------------------------------------------------------------

#[test]
fn new_enum_serde_and_defaults() {
    assert_eq!(
        serde_json::to_string(&TrunkProto::None).unwrap(),
        "\"none\""
    );
    assert_eq!(
        serde_json::from_str::<TrunkProto>("\"none\"").unwrap(),
        TrunkProto::None
    );
    assert_eq!(
        serde_json::from_str::<TrunkProto>("\"lacp\"").unwrap(),
        TrunkProto::Lacp
    );
    assert_eq!(
        serde_json::to_string(&AggrLacpMode::Passive).unwrap(),
        "\"passive\""
    );
    assert_eq!(
        serde_json::to_string(&AggrLacpTimeout::Fast).unwrap(),
        "\"fast\""
    );
    assert_eq!(AggrLacpMode::default(), AggrLacpMode::Active);
    assert_eq!(AggrLacpTimeout::default(), AggrLacpTimeout::Slow);
    assert_eq!(
        serde_json::to_string(&TunnelKind::Nvgre).unwrap(),
        "\"nvgre\""
    );
    assert_eq!(serde_json::to_string(&MplsKind::Mpip).unwrap(), "\"mpip\"");
    assert_eq!(
        serde_json::to_string(&VxlanMode::Learning).unwrap(),
        "\"learning\""
    );
}

#[test]
fn partial_toml_all_new_sections_and_json_roundtrip() {
    let text = r#"
[[rdomains]]
id = 1
name = "one"

[[interfaces]]
name = "em0"

[[aggr]]
id = "a1"
device = "aggr0"
members = ["em0"]
lacpmode = "passive"
lacptimeout = "fast"
rdomain = 1

[[vlans]]
id = "v1"
device = "svlan10"
parent = "em0"
tag = 10
rxprio = "outer"
txprio = 3
rdomain = 1

[[tunnels]]
id = "t1"
device = "vxlan0"
kind = "vxlan"
local = "192.0.2.1"
endpoints = [{ dest_address = "192.0.2.2", dest_mac = "00:11:22:33:44:55" }]
rdomain = 1
tunneldomain = 1

[[mpls_interfaces]]
id = "m1"
device = "mpw0"
kind = "mpw"
mplslabel = 100
pweneighbor = { label = 200, neighbor = "192.0.2.2" }
"#;
    let cfg: NetworkConfig = toml::from_str(text).unwrap();
    assert_eq!(cfg.aggr[0].lacpmode, AggrLacpMode::Passive);
    assert_eq!(cfg.vlans[0].rxprio, Some(VlanRxPrio::Outer));
    assert_eq!(cfg.vlans[0].txprio, Some(VlanTxPrio::Prio(3)));
    assert!(cfg.vlans[0].is_svlan());
    assert_eq!(cfg.tunnels[0].vxlan_mode(), Some(VxlanMode::Endpoint));
    assert_eq!(cfg.tunnels[0].endpoints.len(), 1);
    assert_eq!(
        cfg.mpls_interfaces[0].pweneighbor.as_ref().unwrap().label,
        200
    );
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let json = serde_json::to_string(&cfg).unwrap();
    let back: NetworkConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(cfg, back);
}

#[test]
fn render_combined_openbsd80_config_validates() {
    let cfg = NetworkConfig {
        rdomains: vec![rdomain(1, "one")],
        interfaces: vec![{
            let mut i = iface("em0");
            i.mpls = true;
            i
        }],
        aggr: vec![aggr("a1", "aggr0", &["em0"])],
        gateways: vec![{
            let mut g = gateway("g1", "GW1", "aggr0", "192.0.2.1");
            g.default_gateway = true;
            g.rtable = Some(1);
            g
        }],
        static_routes: vec![{
            let mut r = route("r1", "10.0.0.0/8", "GW1");
            r.rtable = Some(1);
            r
        }],
        ..Default::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let out = cfg.render().unwrap();
    assert!(out.validate().is_ok());
    assert!(out
        .reloads
        .iter()
        .map(|c| c.redacted())
        .any(|c| c == "route -qn -T 1 add -inet default 192.0.2.1"));
}
