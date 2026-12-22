use ipnet::IpNet;
use opnrs_core::{CommandSpec, Error, Id};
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

fn trunk(id_s: &str, device: &str, members: &[&str], protocol: TrunkProto) -> Trunk {
    Trunk {
        id: id(id_s),
        device: device.to_string(),
        members: members.iter().map(|s| s.to_string()).collect(),
        protocol,
        description: String::new(),
        enabled: true,
        ipv4: Ipv4Config::none(),
        ipv6: Ipv6Config::none(),
        mtu: None,
        rdomain: None,
    }
}

fn gateway(id_s: &str, name: &str, iface: &str, addr: &str) -> Gateway {
    let address: IpAddr = addr.parse().unwrap();
    Gateway {
        id: id(id_s),
        name: name.to_string(),
        interface: iface.to_string(),
        family: NetFamily::of_ip(&address),
        address,
        default_gateway: false,
        far: false,
        description: String::new(),
        enabled: true,
        rtable: None,
    }
}

fn route(id_s: &str, cidr: &str, gw: &str) -> StaticRoute {
    StaticRoute {
        id: id(id_s),
        network: net(cidr),
        gateway: gw.to_string(),
        description: String::new(),
        enabled: true,
        rtable: None,
    }
}

fn spec(program: &str, args: &[&str]) -> CommandSpec {
    CommandSpec::new(program).args(args.iter().map(|s| s.to_string()))
}

// ---------------------------------------------------------------------------
// Interface hostname files
// ---------------------------------------------------------------------------

#[test]
fn interface_hostname_static_ipv4() {
    let mut i = iface("em0");
    i.ipv4 = Ipv4Config::static_address(v4("192.168.1.1"), 24);
    assert_eq!(
        render_interface_hostname(&i),
        format!("{HDR}inet 192.168.1.1 255.255.255.0\nup\n")
    );
}

#[test]
fn interface_hostname_netmask_variants() {
    for (bits, mask) in [
        (8u8, "255.0.0.0"),
        (30, "255.255.255.252"),
        (31, "255.255.255.254"),
        (32, "255.255.255.255"),
    ] {
        let mut i = iface("em0");
        i.ipv4 = Ipv4Config::static_address(v4("10.1.2.3"), bits);
        assert_eq!(
            render_interface_hostname(&i),
            format!("{HDR}inet 10.1.2.3 {mask}\nup\n"),
            "/{bits}"
        );
    }
}

#[test]
fn interface_hostname_dhcp_only() {
    let mut i = iface("em0");
    i.ipv4 = Ipv4Config::dhcp();
    assert_eq!(render_interface_hostname(&i), format!("{HDR}dhcp\nup\n"));
}

#[test]
fn interface_hostname_autoconf_only() {
    let mut i = iface("em0");
    i.ipv6 = Ipv6Config::autoconf();
    assert_eq!(
        render_interface_hostname(&i),
        format!("{HDR}inet6 autoconf\nup\n")
    );
}

#[test]
fn interface_hostname_dhcp6_only() {
    let mut i = iface("em0");
    i.ipv6 = Ipv6Config::dhcp6();
    assert_eq!(
        render_interface_hostname(&i),
        format!("{HDR}# DHCPv6 address mode is not supported by the OpenBSD base system\nup\n")
    );
}

#[test]
fn interface_hostname_full_order() {
    let mut i = iface("em0");
    i.description = "LAN".into();
    i.mtu = Some(1500);
    i.ipv4 = Ipv4Config::static_address(v4("192.168.1.1"), 24);
    i.ipv6 = Ipv6Config::static_address(v6("2001:db8::1"), 64);
    let expected = format!(
        "{HDR}description \"LAN\"\nmtu 1500\ninet 192.168.1.1 255.255.255.0\ninet6 2001:db8::1/64\nup\n"
    );
    assert_eq!(render_interface_hostname(&i), expected);
}

#[test]
fn interface_hostname_dhcp_and_autoconf() {
    let mut i = iface("em0");
    i.description = "WAN".into();
    i.ipv4 = Ipv4Config::dhcp();
    i.ipv6 = Ipv6Config::autoconf();
    let expected = format!("{HDR}description \"WAN\"\ndhcp\ninet6 autoconf\nup\n");
    assert_eq!(render_interface_hostname(&i), expected);
}

#[test]
fn interface_hostname_bare_up() {
    assert_eq!(
        render_interface_hostname(&iface("em9")),
        format!("{HDR}up\n")
    );
}

#[test]
fn interface_hostname_disabled_is_down_only() {
    let mut i = iface("em0");
    i.enabled = false;
    i.description = "WAN".into();
    i.mtu = Some(1500);
    i.ipv4 = Ipv4Config::static_address(v4("192.168.1.1"), 24);
    i.ipv6 = Ipv6Config::static_address(v6("2001:db8::1"), 64);
    assert_eq!(render_interface_hostname(&i), format!("{HDR}down\n"));
}

// ---------------------------------------------------------------------------
// VLAN hostname files
// ---------------------------------------------------------------------------

#[test]
fn vlan_hostname_full_order() {
    let mut v = vlan("v1", "vlan20", "em0", 20);
    v.description = "Guest".into();
    v.mtu = Some(1400);
    v.ipv4 = Ipv4Config::static_address(v4("10.0.0.1"), 24);
    v.ipv6 = Ipv6Config::static_address(v6("2001:db8::1"), 64);
    let expected = format!(
        "{HDR}parent em0 vnetid 20\ndescription \"Guest\"\nmtu 1400\ninet 10.0.0.1 255.255.255.0\ninet6 2001:db8::1/64\nup\n"
    );
    assert_eq!(render_vlan_hostname(&v), expected);
}

#[test]
fn vlan_hostname_minimal() {
    let v = vlan("v1", "vlan10", "em0", 10);
    assert_eq!(
        render_vlan_hostname(&v),
        format!("{HDR}parent em0 vnetid 10\nup\n")
    );
}

#[test]
fn vlan_hostname_dhcp_and_mtu() {
    let mut v = vlan("v1", "vlan10", "trunk0", 10);
    v.ipv4 = Ipv4Config::dhcp();
    v.mtu = Some(1500);
    let expected = format!("{HDR}parent trunk0 vnetid 10\nmtu 1500\ndhcp\nup\n");
    assert_eq!(render_vlan_hostname(&v), expected);
}

#[test]
fn vlan_hostname_disabled() {
    let mut v = vlan("v1", "vlan10", "em0", 10);
    v.enabled = false;
    v.description = "x".into();
    v.ipv4 = Ipv4Config::static_address(v4("10.0.0.1"), 24);
    assert_eq!(render_vlan_hostname(&v), format!("{HDR}down\n"));
}

// ---------------------------------------------------------------------------
// Bridge hostname files
// ---------------------------------------------------------------------------

#[test]
fn bridge_hostname_full_order() {
    let mut b = bridge("b1", "bridge0", &["em1", "em2"]);
    b.description = "LAN".into();
    b.mtu = Some(1500);
    b.ipv4 = Ipv4Config::dhcp();
    let expected = format!("{HDR}add em1\nadd em2\ndescription \"LAN\"\nmtu 1500\ndhcp\nup\n");
    assert_eq!(render_bridge_hostname(&b), expected);
}

#[test]
fn bridge_hostname_static_v6_only() {
    let mut b = bridge("b1", "bridge0", &["em1"]);
    b.ipv6 = Ipv6Config::static_address(v6("2001:db8::1"), 64);
    let expected = format!("{HDR}add em1\ninet6 2001:db8::1/64\nup\n");
    assert_eq!(render_bridge_hostname(&b), expected);
}

#[test]
fn bridge_hostname_disabled_has_no_add_lines() {
    let mut b = bridge("b1", "bridge0", &["em1", "em2"]);
    b.enabled = false;
    b.ipv4 = Ipv4Config::dhcp();
    assert_eq!(render_bridge_hostname(&b), format!("{HDR}down\n"));
}

// ---------------------------------------------------------------------------
// Trunk hostname files
// ---------------------------------------------------------------------------

#[test]
fn trunk_hostname_full_order() {
    let mut t = trunk("t1", "trunk0", &["em1", "em2"], TrunkProto::None);
    t.description = "WAN".into();
    t.mtu = Some(9000);
    t.ipv4 = Ipv4Config::static_address(v4("10.0.0.2"), 30);
    let expected = format!(
        "{HDR}trunkport em1\ntrunkport em2\ntrunkproto none\ndescription \"WAN\"\nmtu 9000\ninet 10.0.0.2 255.255.255.252\nup\n"
    );
    assert_eq!(render_trunk_hostname(&t), expected);
}

#[test]
fn trunk_hostname_all_protocols() {
    for (proto, kw) in [
        (TrunkProto::Failover, "failover"),
        (TrunkProto::Loadbalance, "loadbalance"),
        (TrunkProto::Roundrobin, "roundrobin"),
        (TrunkProto::None, "none"),
        (TrunkProto::Broadcast, "broadcast"),
    ] {
        let t = trunk("t1", "trunk0", &["em1"], proto);
        let expected = format!("{HDR}trunkport em1\ntrunkproto {kw}\nup\n");
        assert_eq!(render_trunk_hostname(&t), expected, "{kw}");
    }
}

#[test]
fn trunk_hostname_disabled() {
    let mut t = trunk("t1", "trunk0", &["em1", "em2"], TrunkProto::None);
    t.enabled = false;
    t.ipv6 = Ipv6Config::autoconf();
    assert_eq!(render_trunk_hostname(&t), format!("{HDR}down\n"));
}

// ---------------------------------------------------------------------------
// Artifacts and runtime commands
// ---------------------------------------------------------------------------

fn sample_config() -> NetworkConfig {
    let mut em0 = iface("em0");
    em0.description = "WAN".into();
    em0.mtu = Some(1500);
    em0.ipv4 = Ipv4Config::static_address(v4("10.0.0.2"), 24);

    let mut em1 = iface("em1");
    em1.enabled = false;

    let mut v = vlan("v1", "vlan10", "em0", 10);
    v.description = "Guest".into();
    v.ipv4 = Ipv4Config::static_address(v4("192.168.10.1"), 24);
    v.ipv6 = Ipv6Config::dhcp6();

    let mut b = bridge("b1", "bridge0", &["em1", "vlan10"]);
    b.ipv4 = Ipv4Config::dhcp();

    let mut t = trunk("t1", "trunk0", &["em2", "em3"], TrunkProto::None);
    t.enabled = false;

    NetworkConfig {
        interfaces: vec![em0, em1],
        vlans: vec![v],
        bridges: vec![b],
        trunks: vec![t],
        gateways: vec![],
        static_routes: vec![],
        ..Default::default()
    }
}

#[test]
fn hostname_artifacts_order_paths_modes_and_contents() {
    let cfg = sample_config();
    let artifacts = cfg.hostname_artifacts();
    let paths: Vec<&str> = artifacts.iter().map(|a| a.path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "etc/hostname.em0",
            "etc/hostname.em1",
            "etc/hostname.vlan10",
            "etc/hostname.bridge0",
            "etc/hostname.trunk0"
        ]
    );
    for a in &artifacts {
        assert_eq!(a.mode, 0o644);
        assert!(!a.sensitive);
        assert!(a.description.starts_with("hostname.if for "));
        assert!(a.validate().is_ok());
    }
    assert_eq!(artifacts[1].description, "hostname.if for em1");
    assert_eq!(
        artifacts[3].text_content().unwrap(),
        format!("{HDR}add em1\nadd vlan10\ndhcp\nup\n")
    );
    assert_eq!(artifacts[4].text_content().unwrap(), format!("{HDR}down\n"));
}

#[test]
fn runtime_commands_interface_static_order() {
    let mut i = iface("em0");
    i.description = "WAN".into();
    i.mtu = Some(1500);
    i.ipv4 = Ipv4Config::static_address(v4("192.168.1.1"), 24);
    i.ipv6 = Ipv6Config::static_address(v6("2001:db8::1"), 64);
    let cfg = NetworkConfig {
        interfaces: vec![i],
        ..Default::default()
    };
    let cmds = cfg.runtime_commands();
    assert_eq!(
        cmds,
        vec![
            spec("ifconfig", &["em0", "description", "WAN"]),
            spec("ifconfig", &["em0", "mtu", "1500"]),
            spec("ifconfig", &["em0", "inet", "192.168.1.1/24"]),
            spec("ifconfig", &["em0", "inet6", "2001:db8::1/64"]),
            spec("ifconfig", &["em0", "up"]),
        ]
    );
    assert!(cmds.iter().all(|c| !c.allow_failure));
}

#[test]
fn runtime_commands_interface_dhcp_has_no_dhcp_command() {
    let mut i = iface("em0");
    i.description = "Office LAN".into();
    i.mtu = Some(1400);
    i.ipv4 = Ipv4Config::dhcp();
    i.ipv6 = Ipv6Config::autoconf();
    let cfg = NetworkConfig {
        interfaces: vec![i],
        ..Default::default()
    };
    assert_eq!(
        cfg.runtime_commands(),
        vec![
            spec("ifconfig", &["em0", "description", "Office LAN"]),
            spec("ifconfig", &["em0", "mtu", "1400"]),
            spec("ifconfig", &["em0", "up"]),
        ]
    );
}

#[test]
fn runtime_commands_bare_interface_only_up() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0")],
        ..Default::default()
    };
    assert_eq!(
        cfg.runtime_commands(),
        vec![spec("ifconfig", &["em0", "up"])]
    );
}

#[test]
fn runtime_commands_skips_disabled_interfaces() {
    let mut a = iface("em0");
    a.enabled = false;
    let mut b = iface("em1");
    b.description = "ON".into();
    let cfg = NetworkConfig {
        interfaces: vec![a, b],
        ..Default::default()
    };
    assert_eq!(
        cfg.runtime_commands(),
        vec![
            spec("ifconfig", &["em1", "description", "ON"]),
            spec("ifconfig", &["em1", "up"]),
        ]
    );
}

#[test]
fn runtime_commands_vlan_sequence() {
    let mut v = vlan("v1", "vlan10", "em0", 10);
    v.description = "Guest".into();
    v.mtu = Some(1500);
    v.ipv6 = Ipv6Config::static_address(v6("2001:db8:10::1"), 64);
    let cfg = NetworkConfig {
        vlans: vec![v],
        ..Default::default()
    };
    let cmds = cfg.runtime_commands();
    assert_eq!(
        cmds,
        vec![
            spec("ifconfig", &["vlan10", "create"]).allow_failure(),
            spec("ifconfig", &["vlan10", "parent", "em0", "vnetid", "10"]),
            spec("ifconfig", &["vlan10", "description", "Guest"]),
            spec("ifconfig", &["vlan10", "mtu", "1500"]),
            spec("ifconfig", &["vlan10", "inet6", "2001:db8:10::1/64"]),
            spec("ifconfig", &["vlan10", "up"]),
        ]
    );
    assert!(cmds[0].allow_failure);
    assert!(cmds[1..].iter().all(|c| !c.allow_failure));
}

#[test]
fn runtime_commands_skips_disabled_vlan_entirely() {
    let mut v = vlan("v1", "vlan10", "em0", 10);
    v.enabled = false;
    let cfg = NetworkConfig {
        vlans: vec![v],
        ..Default::default()
    };
    assert!(cfg.runtime_commands().is_empty());
}

#[test]
fn runtime_commands_bridge_sequence() {
    let mut b = bridge("b1", "bridge0", &["em1", "em2"]);
    b.description = "LAN".into();
    b.mtu = Some(1500);
    b.ipv4 = Ipv4Config::static_address(v4("192.168.1.1"), 24);
    let cfg = NetworkConfig {
        bridges: vec![b],
        ..Default::default()
    };
    assert_eq!(
        cfg.runtime_commands(),
        vec![
            spec("ifconfig", &["bridge0", "create"]).allow_failure(),
            spec("ifconfig", &["bridge0", "add", "em1"]),
            spec("ifconfig", &["bridge0", "add", "em2"]),
            spec("ifconfig", &["bridge0", "description", "LAN"]),
            spec("ifconfig", &["bridge0", "mtu", "1500"]),
            spec("ifconfig", &["bridge0", "inet", "192.168.1.1/24"]),
            spec("ifconfig", &["bridge0", "up"]),
        ]
    );
}

#[test]
fn runtime_commands_trunk_sequence() {
    let mut t = trunk("t1", "trunk0", &["em1", "em2"], TrunkProto::Loadbalance);
    t.description = "WAN".into();
    t.mtu = Some(9000);
    t.ipv4 = Ipv4Config::static_address(v4("10.0.0.2"), 30);
    t.ipv6 = Ipv6Config::static_address(v6("2001:db8::2"), 64);
    let cfg = NetworkConfig {
        trunks: vec![t],
        ..Default::default()
    };
    assert_eq!(
        cfg.runtime_commands(),
        vec![
            spec("ifconfig", &["trunk0", "create"]).allow_failure(),
            spec("ifconfig", &["trunk0", "trunkproto", "loadbalance"]),
            spec("ifconfig", &["trunk0", "trunkport", "em1"]),
            spec("ifconfig", &["trunk0", "trunkport", "em2"]),
            spec("ifconfig", &["trunk0", "description", "WAN"]),
            spec("ifconfig", &["trunk0", "mtu", "9000"]),
            spec("ifconfig", &["trunk0", "inet", "10.0.0.2/30"]),
            spec("ifconfig", &["trunk0", "inet6", "2001:db8::2/64"]),
            spec("ifconfig", &["trunk0", "up"]),
        ]
    );
}

#[test]
fn runtime_commands_global_device_order() {
    let cfg = sample_config();
    let cmds = cfg.runtime_commands();
    let rendered: Vec<String> = cmds.iter().map(|c| c.redacted()).collect();
    assert_eq!(
        rendered,
        vec![
            "ifconfig em0 description WAN",
            "ifconfig em0 mtu 1500",
            "ifconfig em0 inet 10.0.0.2/24",
            "ifconfig em0 up",
            "ifconfig vlan10 create",
            "ifconfig vlan10 parent em0 vnetid 10",
            "ifconfig vlan10 description Guest",
            "ifconfig vlan10 inet 192.168.10.1/24",
            "ifconfig vlan10 up",
            "ifconfig bridge0 create",
            "ifconfig bridge0 add em1",
            "ifconfig bridge0 add vlan10",
            "ifconfig bridge0 up",
        ]
    );
    assert!(cmds[4].allow_failure);
    assert!(cmds[9].allow_failure);
    // trunk0 is disabled
    assert!(cmds
        .iter()
        .all(|c| c.args.first().map(String::as_str) != Some("trunk0")));
}

// ---------------------------------------------------------------------------
// Route commands and render()
// ---------------------------------------------------------------------------

fn route_config() -> NetworkConfig {
    let mut em0 = iface("em0");
    em0.ipv4 = Ipv4Config::static_address(v4("10.0.0.2"), 24);
    em0.ipv6 = Ipv6Config::static_address(v6("2001:db8::2"), 64);

    let mut g1 = gateway("g1", "WAN_GW", "em0", "10.0.0.1");
    g1.default_gateway = true;
    let g2 = gateway("g2", "BACKUP_GW", "em0", "10.0.0.254");
    let mut g3 = gateway("g3", "OLD_GW6", "em0", "2001:db8::99");
    g3.family = NetFamily::Inet6;
    g3.default_gateway = true;
    g3.enabled = false;
    let mut g4 = gateway("g4", "WAN_GW6", "em0", "2001:db8::1");
    g4.default_gateway = true;

    let r1 = route("r1", "192.168.0.0/16", "WAN_GW");
    let mut r2 = route("r2", "172.16.0.0/12", "WAN_GW");
    r2.enabled = false;
    let r3 = route("r3", "10.1.0.0/16", "BACKUP_GW");
    let r4 = route("r4", "10.2.0.0/16", "MISSING");
    let r5 = route("r5", "10.3.0.0/16", "OLD_GW6");
    let r6 = route("r6", "2001:db8:5::/48", "WAN_GW6");

    NetworkConfig {
        interfaces: vec![em0],
        gateways: vec![g1, g2, g3, g4],
        static_routes: vec![r1, r2, r3, r4, r5, r6],
        ..Default::default()
    }
}

#[test]
fn route_commands_default_and_static_filters() {
    let cfg = route_config();
    assert_eq!(
        cfg.route_commands(),
        vec![
            spec("route", &["-qn", "add", "-inet", "default", "10.0.0.1"]).allow_failure(),
            spec("route", &["-qn", "add", "-inet6", "default", "2001:db8::1"]).allow_failure(),
            spec(
                "route",
                &["-qn", "add", "-inet", "192.168.0.0/16", "10.0.0.1"]
            )
            .allow_failure(),
            spec(
                "route",
                &["-qn", "add", "-inet", "10.1.0.0/16", "10.0.0.254"]
            )
            .allow_failure(),
            spec(
                "route",
                &["-qn", "add", "-inet6", "2001:db8:5::/48", "2001:db8::1"]
            )
            .allow_failure(),
        ]
    );
}

#[test]
fn route_commands_empty_config_is_empty() {
    assert!(NetworkConfig::default().route_commands().is_empty());
}

#[test]
fn route_commands_only_resolve_enabled_gateway() {
    let mut cfg = route_config();
    cfg.gateways[1].enabled = false; // BACKUP_GW
    let cmds = cfg.route_commands();
    let rendered: Vec<String> = cmds.iter().map(|c| c.redacted()).collect();
    assert!(rendered
        .iter()
        .all(|c| !c.contains("10.0.0.254") && !c.contains("10.1.0.0/16")));
    assert!(rendered.iter().all(|c| !c.contains("OLD_GW6")));
    assert!(rendered.iter().all(|c| !c.contains("MISSING")));
}

#[test]
fn render_valid_config() {
    let mut cfg = route_config();
    cfg.static_routes
        .retain(|r| r.gateway != "MISSING" && r.gateway != "OLD_GW6");
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let out = cfg.render().unwrap();
    assert!(out.validators.is_empty());
    assert!(out.warnings.is_empty());
    assert_eq!(out.artifacts, cfg.hostname_artifacts());
    assert_eq!(out.artifacts.len(), 1);
    assert_eq!(out.artifacts[0].path, "etc/hostname.em0");
    assert_eq!(
        out.artifacts[0].text_content().unwrap(),
        format!("{HDR}inet 10.0.0.2 255.255.255.0\ninet6 2001:db8::2/64\nup\n")
    );
    let mut expected_reloads = cfg.runtime_commands();
    expected_reloads.extend(cfg.route_commands());
    assert_eq!(out.reloads, expected_reloads);
    assert!(out.validate().is_ok());
}

#[test]
fn render_invalid_config_returns_validation_error() {
    let cfg = NetworkConfig {
        interfaces: vec![iface("em0"), iface("em0")],
        ..Default::default()
    };
    let err = cfg.render().unwrap_err();
    assert!(matches!(err, Error::Validation(_)), "{err:?}");
    let msg = err.to_string();
    assert!(msg.contains("duplicate_device"), "{msg}");
    assert!(msg.contains("interfaces[1]"), "{msg}");
}

#[test]
fn render_validation_warning_still_succeeds() {
    let mut em0 = iface("em0");
    em0.ipv4 = Ipv4Config::static_address(v4("192.168.1.2"), 24);
    let mut g = gateway("g1", "OFFLINK", "em0", "10.0.0.1");
    g.default_gateway = true;
    let cfg = NetworkConfig {
        interfaces: vec![em0],
        gateways: vec![g],
        ..Default::default()
    };
    assert_eq!(cfg.validate().warning_count(), 1);
    let out = cfg.render().unwrap();
    assert!(out.warnings.is_empty());
    assert_eq!(out.reloads.len(), 3); // inet, up, route default
}
