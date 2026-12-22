use ipnet::IpNet;
use opnrs_core::Severity;
use opnrs_services::ldp::{
    preserve_ldp_secrets, redact_ldp, render_ldpd_conf, LdpConfig, LdpInterface, LdpL2vpn,
    LdpL2vpnKind, LdpMd5Sig, LdpNeighbor, LdpPseudowire, LdpPwType, LdpTargetedNeighbor,
    LdpTransportPreference,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn v4(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn v6(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

fn iface(name: &str) -> LdpInterface {
    LdpInterface {
        name: name.to_string(),
        ..LdpInterface::default()
    }
}

fn iface_timed(name: &str, holdtime: u16, interval: u16) -> LdpInterface {
    LdpInterface {
        name: name.to_string(),
        link_hello_holdtime: Some(holdtime),
        link_hello_interval: Some(interval),
    }
}

fn tnbr4(addr: &str) -> LdpTargetedNeighbor {
    LdpTargetedNeighbor {
        address: IpAddr::V4(v4(addr)),
        ..LdpTargetedNeighbor::default()
    }
}

fn tnbr6(addr: &str) -> LdpTargetedNeighbor {
    LdpTargetedNeighbor {
        address: IpAddr::V6(v6(addr)),
        ..LdpTargetedNeighbor::default()
    }
}

fn tnbr4_timed(addr: &str, holdtime: u16, interval: u16) -> LdpTargetedNeighbor {
    LdpTargetedNeighbor {
        address: IpAddr::V4(v4(addr)),
        targeted_hello_holdtime: Some(holdtime),
        targeted_hello_interval: Some(interval),
    }
}

fn prefix(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn md5_secret(sig: &LdpMd5Sig) -> Option<&str> {
    match sig {
        LdpMd5Sig::Password { secret, .. } | LdpMd5Sig::Key { secret, .. } => Some(secret),
        LdpMd5Sig::Disable { .. } => None,
    }
}

fn md5_prefix(sig: &LdpMd5Sig) -> Option<IpNet> {
    match sig {
        LdpMd5Sig::Password { prefix, .. }
        | LdpMd5Sig::Key { prefix, .. }
        | LdpMd5Sig::Disable { prefix } => *prefix,
    }
}

fn valid_config() -> LdpConfig {
    LdpConfig {
        enabled: true,
        router_id: Some(v4("10.0.0.1")),
        transport_preference: LdpTransportPreference::Ipv4,
        ipv4_enabled: true,
        ipv4_interfaces: vec![iface("em0")],
        ipv4_targeted_neighbors: vec![tnbr4("192.0.2.2")],
        ipv6_enabled: true,
        ipv6_transport_address: Some(v6("2001:db8::1")),
        ipv6_interfaces: vec![iface("em0")],
        ipv6_targeted_neighbors: vec![tnbr6("2001:db8::2")],
        ..LdpConfig::default()
    }
}

fn ipv4_only() -> LdpConfig {
    LdpConfig {
        enabled: true,
        router_id: Some(v4("10.0.0.1")),
        transport_preference: LdpTransportPreference::Ipv4,
        ipv4_enabled: true,
        ipv4_interfaces: vec![iface("em0"), iface("em1")],
        ipv4_targeted_neighbors: vec![tnbr4("192.0.2.2")],
        ipv6_enabled: false,
        ipv6_transport_address: None,
        ipv6_interfaces: vec![],
        ipv6_targeted_neighbors: vec![],
        ..LdpConfig::default()
    }
}

fn rich_config() -> LdpConfig {
    let mut cfg = valid_config();
    cfg.transport_preference = LdpTransportPreference::Ipv6;
    cfg.ds_cisco_interop = true;
    cfg.fib_update = Some(false);
    cfg.rdomain = Some(4);
    cfg.ipv4_explicit_null = Some(true);
    cfg.ipv4_gtsm_enable = Some(false);
    cfg.ipv4_keepalive = Some(30);
    cfg.ipv4_targeted_hello_accept = Some(true);
    cfg.ipv4_transport_address = Some(v4("10.0.0.2"));
    cfg.ipv6_explicit_null = Some(false);
    cfg.ipv6_gtsm_enable = Some(true);
    cfg.ipv6_keepalive = Some(45);
    cfg.ipv6_targeted_hello_accept = Some(false);
    cfg.ipv4_interfaces = vec![iface("em0"), iface_timed("em1", 9, 3)];
    cfg.ipv4_targeted_neighbors = vec![tnbr4("192.0.2.2"), tnbr4_timed("192.0.2.3", 90, 10)];
    cfg.ipv6_interfaces = vec![iface("em0")];
    cfg.ipv6_targeted_neighbors = vec![tnbr6("2001:db8::2")];
    cfg.tcp_md5sig = vec![
        LdpMd5Sig::Password {
            secret: "s3cret".to_string(),
            prefix: Some(prefix("192.168.0.0/24")),
        },
        LdpMd5Sig::Key {
            secret: "deadbeef".to_string(),
            prefix: None,
        },
        LdpMd5Sig::Disable {
            prefix: Some(prefix("192.168.0.25/32")),
        },
    ];
    cfg.neighbors = vec![LdpNeighbor {
        lsr_id: v4("10.0.0.9"),
        keepalive: Some(90),
        gtsm_enable: Some(false),
        gtsm_hops: Some(2),
        md5sig: vec![LdpMd5Sig::Password {
            secret: "nbrsecret".to_string(),
            prefix: None,
        }],
    }];
    cfg.l2vpns = vec![LdpL2vpn {
        name: "vpls1".to_string(),
        kind: LdpL2vpnKind::Vpls,
        bridge: Some("bridge0".to_string()),
        interfaces: vec!["em2".to_string()],
        mtu: Some(1500),
        pw_type: Some(LdpPwType::EthernetTagged),
        pseudowires: vec![LdpPseudowire {
            interface: "mpw1".to_string(),
            pw_id: 100,
            neighbor_id: Some(v4("192.168.1.10")),
            neighbor_addr: Some(IpAddr::V4(v4("192.168.1.10"))),
            control_word: Some(false),
            status_tlv: Some(true),
        }],
    }];
    cfg
}

fn codes(cfg: &LdpConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn has(cfg: &LdpConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn defaults_and_partial_toml() {
    let cfg: LdpConfig = toml::from_str("enabled = false").unwrap();
    assert!(!cfg.enabled);
    assert_eq!(cfg.router_id, None);
    assert_eq!(cfg.transport_preference, LdpTransportPreference::Ipv4);
    assert!(!cfg.ipv4_enabled);
    assert!(cfg.ipv4_interfaces.is_empty());
    assert!(cfg.ipv4_targeted_neighbors.is_empty());
    assert!(!cfg.ipv6_enabled);
    assert_eq!(cfg.ipv6_transport_address, None);
    assert!(cfg.ipv6_interfaces.is_empty());
    assert!(cfg.ipv6_targeted_neighbors.is_empty());
    assert!(!cfg.ds_cisco_interop);
    assert_eq!(cfg.fib_update, None);
    assert_eq!(cfg.rdomain, None);
    assert!(cfg.tcp_md5sig.is_empty());
    assert_eq!(cfg.ipv4_explicit_null, None);
    assert_eq!(cfg.ipv4_gtsm_enable, None);
    assert_eq!(cfg.ipv4_keepalive, None);
    assert_eq!(cfg.ipv4_targeted_hello_accept, None);
    assert_eq!(cfg.ipv4_transport_address, None);
    assert_eq!(cfg.ipv6_explicit_null, None);
    assert_eq!(cfg.ipv6_gtsm_enable, None);
    assert_eq!(cfg.ipv6_keepalive, None);
    assert_eq!(cfg.ipv6_targeted_hello_accept, None);
    assert!(cfg.neighbors.is_empty());
    assert!(cfg.l2vpns.is_empty());
    assert_eq!(cfg, LdpConfig::default());
    assert!(cfg.validate().is_valid());
    assert!(cfg.validate().issues().is_empty());

    // Legacy flat string arrays still deserialize into rich structs.
    let cfg: LdpConfig = toml::from_str(
        r#"
enabled = true
router_id = "10.0.0.1"
transport_preference = "ipv6"
ipv4_enabled = true
ipv4_interfaces = ["em0"]
ipv4_targeted_neighbors = ["192.0.2.2"]
"#,
    )
    .unwrap();
    assert_eq!(cfg.transport_preference, LdpTransportPreference::Ipv6);
    assert_eq!(cfg.ipv4_interfaces[0].name, "em0");
    assert_eq!(cfg.ipv4_interfaces[0].link_hello_holdtime, None);
    assert_eq!(cfg.ipv4_interfaces[0].link_hello_interval, None);
    assert_eq!(
        cfg.ipv4_targeted_neighbors[0].address,
        IpAddr::V4(v4("192.0.2.2"))
    );
    assert_eq!(cfg.ipv4_targeted_neighbors[0].targeted_hello_holdtime, None);
    assert!(cfg.ipv6_interfaces.is_empty());
    assert_eq!(cfg.ipv6_transport_address, None);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    // IPv6-only with just a targeted neighbor and explicit transport address.
    let cfg: LdpConfig = toml::from_str(
        r#"
enabled = true
router_id = "10.0.0.1"
ipv6_enabled = true
ipv6_transport_address = "2001:db8::1"
ipv6_targeted_neighbors = ["2001:db8::2"]
"#,
    )
    .unwrap();
    assert!(!cfg.ipv4_enabled);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    // Object entries work for rich fields, including arrays of tables.
    let cfg: LdpConfig = toml::from_str(
        r#"
enabled = true
router_id = "10.0.0.1"
ds_cisco_interop = true
fib_update = false
rdomain = 2
ipv4_enabled = true
[[ipv4_interfaces]]
name = "em0"
link_hello_holdtime = 9
link_hello_interval = 3
[[ipv4_targeted_neighbors]]
address = "192.0.2.2"
targeted_hello_holdtime = 90
targeted_hello_interval = 10
[[neighbors]]
lsr_id = "10.0.0.9"
keepalive = 90
gtsm_hops = 2
[[l2vpns]]
name = "vpls1"
bridge = "bridge0"
interfaces = ["em1"]
mtu = 1500
pw_type = "ethernet-tagged"
[[l2vpns.pseudowires]]
interface = "mpw1"
pw_id = 100
neighbor_id = "192.168.1.10"
"#,
    )
    .unwrap();
    assert_eq!(cfg.ipv4_interfaces[0], iface_timed("em0", 9, 3));
    assert_eq!(
        cfg.ipv4_targeted_neighbors[0],
        tnbr4_timed("192.0.2.2", 90, 10)
    );
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
}

#[test]
fn toml_and_json_roundtrip() {
    for cfg in [valid_config(), rich_config()] {
        assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
        let text = toml::to_string(&cfg).unwrap();
        let back: LdpConfig = toml::from_str(&text).unwrap();
        assert_eq!(back, cfg);
        let json = serde_json::to_string(&cfg).unwrap();
        let back: LdpConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, cfg);
    }

    // JSON legacy string arrays deserialize too.
    let cfg: LdpConfig = serde_json::from_str(
        r#"{"ipv4_interfaces":["em0"],"ipv4_targeted_neighbors":["192.0.2.2"]}"#,
    )
    .unwrap();
    assert_eq!(cfg.ipv4_interfaces[0].name, "em0");
    assert_eq!(
        cfg.ipv4_targeted_neighbors[0].address,
        IpAddr::V4(v4("192.0.2.2"))
    );

    assert_eq!(
        serde_json::to_string(&LdpTransportPreference::Ipv4).unwrap(),
        "\"ipv4\""
    );
    assert_eq!(
        serde_json::to_string(&LdpTransportPreference::Ipv6).unwrap(),
        "\"ipv6\""
    );
    assert_eq!(
        serde_json::to_string(&LdpPwType::EthernetTagged).unwrap(),
        "\"ethernet-tagged\""
    );
}

#[test]
fn valid_config_is_clean() {
    let report = valid_config().validate();
    assert!(report.is_valid(), "{report:?}");
    assert!(report.issues().is_empty());

    let rich = rich_config();
    let report = rich.validate();
    assert!(report.is_valid(), "{report:?}");
    assert!(report.issues().is_empty());
}

#[test]
fn router_id_rules() {
    let mut cfg = valid_config();
    cfg.router_id = None;
    assert!(has(&cfg, "router_id", "router_id_required"));

    for bad in ["0.0.0.0", "224.0.0.1", "255.255.255.255"] {
        let mut cfg = valid_config();
        cfg.router_id = Some(v4(bad));
        assert!(
            has(&cfg, "router_id", "invalid_router_id"),
            "expected invalid_router_id for {bad}"
        );
    }
    let mut cfg = valid_config();
    cfg.router_id = Some(Ipv4Addr::LOCALHOST);
    assert!(cfg.validate().is_valid());

    // Disabled: missing is fine, provided invalid value still rejected.
    let mut cfg = valid_config();
    cfg.enabled = false;
    cfg.router_id = None;
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
    cfg.router_id = Some(Ipv4Addr::UNSPECIFIED);
    assert!(has(&cfg, "router_id", "invalid_router_id"));
}

#[test]
fn address_family_requirements() {
    let mut cfg = valid_config();
    cfg.ipv4_enabled = false;
    cfg.ipv4_interfaces.clear();
    cfg.ipv4_targeted_neighbors.clear();
    cfg.ipv6_enabled = false;
    cfg.ipv6_transport_address = None;
    cfg.ipv6_interfaces.clear();
    cfg.ipv6_targeted_neighbors.clear();
    assert!(has(&cfg, "address_families", "address_family_required"));
    cfg.enabled = false;
    assert!(cfg.validate().is_valid());

    // Enabled AF with neither interfaces nor neighbors is rejected.
    let mut cfg = valid_config();
    cfg.ipv4_interfaces.clear();
    cfg.ipv4_targeted_neighbors.clear();
    assert!(has(&cfg, "ipv4", "interfaces_or_neighbors_required"));

    let mut cfg = valid_config();
    cfg.ipv6_interfaces.clear();
    cfg.ipv6_targeted_neighbors.clear();
    assert!(has(&cfg, "ipv6", "interfaces_or_neighbors_required"));

    // Neighbor-only AF is valid.
    let mut cfg = valid_config();
    cfg.ipv4_interfaces.clear();
    cfg.ipv6_interfaces.clear();
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
}

#[test]
fn disabled_address_family_data_is_rejected() {
    let mut cfg = valid_config();
    cfg.ipv4_enabled = false;
    cfg.ipv4_interfaces.clear();
    cfg.ipv4_targeted_neighbors.clear();
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));

    cfg.ipv4_interfaces = vec![iface("em0")];
    assert!(has(&cfg, "ipv4", "address_family_disabled"));

    let mut cfg = valid_config();
    cfg.ipv4_enabled = false;
    cfg.ipv4_interfaces.clear();
    cfg.ipv4_targeted_neighbors.clear();
    cfg.ipv4_targeted_neighbors = vec![tnbr4("192.0.2.2")];
    assert!(has(&cfg, "ipv4", "address_family_disabled"));

    let mut cfg = ipv4_only();
    cfg.ipv6_transport_address = Some(v6("2001:db8::1"));
    assert!(has(&cfg, "ipv6", "address_family_disabled"));
    cfg.ipv6_transport_address = None;
    cfg.ipv6_interfaces = vec![iface("em0")];
    assert!(has(&cfg, "ipv6", "address_family_disabled"));
    cfg.ipv6_interfaces.clear();
    cfg.ipv6_targeted_neighbors = vec![tnbr6("2001:db8::2")];
    assert!(has(&cfg, "ipv6", "address_family_disabled"));

    // New per-AF options are rejected while the family is disabled.
    let mut cfg = valid_config();
    cfg.ipv4_enabled = false;
    cfg.ipv4_interfaces.clear();
    cfg.ipv4_targeted_neighbors.clear();
    cfg.ipv4_explicit_null = Some(true);
    assert!(has(&cfg, "ipv4", "address_family_disabled"));
    cfg.ipv4_explicit_null = None;
    cfg.ipv4_gtsm_enable = Some(false);
    assert!(has(&cfg, "ipv4", "address_family_disabled"));
    cfg.ipv4_gtsm_enable = None;
    cfg.ipv4_keepalive = Some(30);
    assert!(has(&cfg, "ipv4", "address_family_disabled"));
    cfg.ipv4_keepalive = None;
    cfg.ipv4_targeted_hello_accept = Some(true);
    assert!(has(&cfg, "ipv4", "address_family_disabled"));
    cfg.ipv4_targeted_hello_accept = None;
    cfg.ipv4_transport_address = Some(v4("10.0.0.1"));
    assert!(has(&cfg, "ipv4", "address_family_disabled"));

    let mut cfg = valid_config();
    cfg.ipv6_gtsm_enable = Some(false);
    cfg.ipv6_enabled = false;
    cfg.ipv6_transport_address = None;
    cfg.ipv6_interfaces.clear();
    cfg.ipv6_targeted_neighbors.clear();
    assert!(has(&cfg, "ipv6", "address_family_disabled"));

    // Structural rule applies even when the daemon itself is disabled.
    let mut cfg = ipv4_only();
    cfg.enabled = false;
    cfg.ipv6_targeted_neighbors = vec![tnbr6("2001:db8::2")];
    assert!(has(&cfg, "ipv6", "address_family_disabled"));
}

#[test]
fn ipv6_transport_address_rules() {
    let mut cfg = valid_config();
    cfg.ipv6_transport_address = None;
    assert!(has(
        &cfg,
        "ipv6_transport_address",
        "ipv6_transport_address_required"
    ));

    // Required whenever the IPv6 AF is enabled, even if the daemon is off.
    cfg.enabled = false;
    assert!(has(
        &cfg,
        "ipv6_transport_address",
        "ipv6_transport_address_required"
    ));

    for bad in ["::", "::1", "ff02::1", "ff00::1"] {
        let mut cfg = valid_config();
        cfg.ipv6_transport_address = Some(v6(bad));
        assert!(
            has(
                &cfg,
                "ipv6_transport_address",
                "invalid_ipv6_transport_address"
            ),
            "expected invalid_ipv6_transport_address for {bad}"
        );
    }
    for good in ["2001:db8::1", "fd00::1", "fe80::1"] {
        let mut cfg = valid_config();
        cfg.ipv6_transport_address = Some(v6(good));
        assert!(cfg.validate().is_valid(), "expected valid transport {good}");
    }

    // IPv4-only config needs no transport address.
    let cfg = ipv4_only();
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
}

#[test]
fn ipv4_transport_keepalive_and_global_option_rules() {
    let mut cfg = ipv4_only();
    cfg.ipv4_transport_address = Some(v4("192.0.2.1"));
    assert!(cfg.validate().is_valid());
    for bad in ["0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255"] {
        let mut cfg = ipv4_only();
        cfg.ipv4_transport_address = Some(v4(bad));
        assert!(
            has(
                &cfg,
                "ipv4_transport_address",
                "invalid_ipv4_transport_address"
            ),
            "expected invalid IPv4 transport {bad}"
        );
    }

    for field in ["ipv4_keepalive", "ipv6_keepalive"] {
        for bad in [0u16, 1, 2] {
            let mut cfg = valid_config();
            if field == "ipv4_keepalive" {
                cfg.ipv4_keepalive = Some(bad);
            } else {
                cfg.ipv6_keepalive = Some(bad);
            }
            assert!(
                has(&cfg, field, "invalid_keepalive"),
                "expected invalid_keepalive for {field}={bad}"
            );
        }
        for good in [3u16, 180, 65535] {
            let mut cfg = valid_config();
            if field == "ipv4_keepalive" {
                cfg.ipv4_keepalive = Some(good);
            } else {
                cfg.ipv6_keepalive = Some(good);
            }
            assert!(cfg.validate().is_valid());
        }
    }

    // Global u8 settings serialize/deserialize ranges and reject >255.
    let cfg: LdpConfig = toml::from_str("rdomain = 0\n").unwrap();
    assert_eq!(cfg.rdomain, Some(0));
    let cfg: LdpConfig = toml::from_str("rdomain = 255\n").unwrap();
    assert_eq!(cfg.rdomain, Some(255));
    assert!(toml::from_str::<LdpConfig>("rdomain = 256\n").is_err());
    assert!(serde_json::from_str::<LdpConfig>(r#"{"rdomain":256}"#).is_err());
}

#[test]
fn global_bool_options_and_render_order() {
    let mut cfg = ipv4_only();
    cfg.ds_cisco_interop = true;
    cfg.fib_update = Some(true);
    cfg.rdomain = Some(3);
    let expected = "\
# Managed by opnrs - do not edit
router-id 10.0.0.1
fib-update yes
rdomain 3
transport-preference ipv4
ds-cisco-interop yes
address-family ipv4 {
    interface em0
    interface em1
    targeted-neighbor 192.0.2.2
}
";
    assert_eq!(render_ldpd_conf(&cfg), expected);

    let mut cfg = ipv4_only();
    cfg.fib_update = Some(false);
    let out = render_ldpd_conf(&cfg);
    assert!(out.contains("fib-update no\n"));
    assert!(!out.contains("ds-cisco-interop"));
    assert!(!out.contains("rdomain"));
}

#[test]
fn interface_names_and_uniqueness() {
    for bad in [
        "",
        "EM0",
        "em-0",
        "em0.10",
        "0em",
        "a234567890123456",
        "em0\n}",
    ] {
        let mut cfg = valid_config();
        cfg.ipv4_interfaces[0] = iface(bad);
        assert!(
            has(&cfg, "ipv4_interfaces[0]", "invalid_ifname"),
            "expected invalid IPv4 ifname for {bad:?}"
        );
        let mut cfg = valid_config();
        cfg.ipv6_interfaces[0] = iface(bad);
        assert!(
            has(&cfg, "ipv6_interfaces[0]", "invalid_ifname"),
            "expected invalid IPv6 ifname for {bad:?}"
        );
    }

    let mut cfg = valid_config();
    cfg.ipv4_interfaces.push(iface("em0"));
    assert!(has(&cfg, "ipv4_interfaces[1]", "duplicate_interface"));

    let mut cfg = valid_config();
    cfg.ipv6_interfaces.push(iface("em0"));
    assert!(has(&cfg, "ipv6_interfaces[1]", "duplicate_interface"));

    // Same interface name in both families is not a duplicate.
    cfg.ipv4_interfaces = vec![iface("em0")];
    cfg.ipv6_interfaces = vec![iface("em0")];
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));

    // Structural checks run when disabled.
    let mut cfg = valid_config();
    cfg.enabled = false;
    cfg.ipv4_interfaces.push(iface("BAD IF"));
    assert!(has(&cfg, "ipv4_interfaces[1]", "invalid_ifname"));
}

#[test]
fn interface_timer_validation() {
    let mut cfg = valid_config();
    cfg.ipv4_interfaces[0].link_hello_holdtime = Some(2);
    assert!(has(
        &cfg,
        "ipv4_interfaces[0].link_hello_holdtime",
        "invalid_hello_holdtime"
    ));
    cfg.ipv4_interfaces[0].link_hello_holdtime = Some(3);
    cfg.ipv4_interfaces[0].link_hello_interval = Some(0);
    assert!(has(
        &cfg,
        "ipv4_interfaces[0].link_hello_interval",
        "invalid_hello_interval"
    ));
    cfg.ipv4_interfaces[0].link_hello_interval = Some(1);
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.ipv6_interfaces[0].link_hello_holdtime = Some(0);
    assert!(has(
        &cfg,
        "ipv6_interfaces[0].link_hello_holdtime",
        "invalid_hello_holdtime"
    ));
}

#[test]
fn targeted_neighbor_validation() {
    for bad in ["0.0.0.0", "224.0.0.1", "255.255.255.255"] {
        let mut cfg = valid_config();
        cfg.ipv4_targeted_neighbors = vec![tnbr4(bad)];
        assert!(
            has(
                &cfg,
                "ipv4_targeted_neighbors[0]",
                "invalid_neighbor_address"
            ),
            "expected invalid IPv4 neighbor {bad}"
        );
    }
    for bad in ["::", "ff02::1", "ff00::1"] {
        let mut cfg = valid_config();
        cfg.ipv6_targeted_neighbors = vec![tnbr6(bad)];
        assert!(
            has(
                &cfg,
                "ipv6_targeted_neighbors[0]",
                "invalid_neighbor_address"
            ),
            "expected invalid IPv6 neighbor {bad}"
        );
    }
    for good in ["192.0.2.2", "127.0.0.1", "10.0.0.2"] {
        let mut cfg = valid_config();
        cfg.ipv4_targeted_neighbors = vec![tnbr4(good)];
        assert!(cfg.validate().is_valid(), "expected valid neighbor {good}");
    }
    for good in ["2001:db8::2", "::1", "fe80::1"] {
        let mut cfg = valid_config();
        cfg.ipv6_targeted_neighbors = vec![tnbr6(good)];
        assert!(cfg.validate().is_valid(), "expected valid neighbor {good}");
    }

    // Wrong address family inside a list is rejected even though the field is
    // stored as IpAddr.
    let mut cfg = valid_config();
    cfg.ipv4_targeted_neighbors = vec![tnbr6("2001:db8::2")];
    assert!(has(
        &cfg,
        "ipv4_targeted_neighbors[0]",
        "invalid_neighbor_address"
    ));
    let mut cfg = valid_config();
    cfg.ipv6_targeted_neighbors = vec![tnbr4("192.0.2.2")];
    assert!(has(
        &cfg,
        "ipv6_targeted_neighbors[0]",
        "invalid_neighbor_address"
    ));

    let mut cfg = valid_config();
    cfg.ipv4_targeted_neighbors = vec![tnbr4("192.0.2.2"), tnbr4("192.0.2.2")];
    assert!(has(
        &cfg,
        "ipv4_targeted_neighbors[1]",
        "duplicate_neighbor"
    ));

    let mut cfg = valid_config();
    cfg.ipv6_targeted_neighbors = vec![tnbr6("2001:db8::2"), tnbr6("2001:0db8::2")];
    assert!(has(
        &cfg,
        "ipv6_targeted_neighbors[1]",
        "duplicate_neighbor"
    ));

    // Timer ranges (3..=65535 holdtime, 1..=65535 interval).
    let mut cfg = valid_config();
    cfg.ipv4_targeted_neighbors[0].targeted_hello_holdtime = Some(2);
    assert!(has(
        &cfg,
        "ipv4_targeted_neighbors[0].targeted_hello_holdtime",
        "invalid_hello_holdtime"
    ));
    cfg.ipv4_targeted_neighbors[0].targeted_hello_holdtime = Some(3);
    cfg.ipv4_targeted_neighbors[0].targeted_hello_interval = Some(0);
    assert!(has(
        &cfg,
        "ipv4_targeted_neighbors[0].targeted_hello_interval",
        "invalid_hello_interval"
    ));
    cfg.ipv4_targeted_neighbors[0].targeted_hello_interval = Some(1);
    assert!(cfg.validate().is_valid());
}

#[test]
fn neighbor_and_md5sig_validation() {
    let mut cfg = valid_config();
    cfg.neighbors = vec![LdpNeighbor {
        lsr_id: v4("10.0.0.9"),
        ..LdpNeighbor::default()
    }];
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));

    let mut cfg = valid_config();
    cfg.neighbors = vec![
        LdpNeighbor {
            lsr_id: v4("10.0.0.9"),
            ..LdpNeighbor::default()
        },
        LdpNeighbor {
            lsr_id: v4("10.0.0.9"),
            ..LdpNeighbor::default()
        },
    ];
    assert!(has(&cfg, "neighbors[1].lsr_id", "duplicate_neighbor"));

    let mut cfg = valid_config();
    cfg.neighbors = vec![LdpNeighbor {
        lsr_id: Ipv4Addr::UNSPECIFIED,
        ..LdpNeighbor::default()
    }];
    assert!(has(&cfg, "neighbors[0].lsr_id", "invalid_lsr_id"));

    let mut cfg = valid_config();
    cfg.neighbors = vec![LdpNeighbor {
        lsr_id: v4("10.0.0.9"),
        keepalive: Some(2),
        gtsm_hops: Some(0),
        ..LdpNeighbor::default()
    }];
    assert!(has(&cfg, "neighbors[0].keepalive", "invalid_keepalive"));
    assert!(has(&cfg, "neighbors[0].gtsm_hops", "invalid_gtsm_hops"));
    cfg.neighbors[0].keepalive = Some(3);
    cfg.neighbors[0].gtsm_hops = Some(255);
    cfg.neighbors[0].gtsm_enable = Some(false);
    assert!(cfg.validate().is_valid());

    // Neighbor md5sig cannot carry prefix scoping.
    let mut cfg = valid_config();
    cfg.neighbors = vec![LdpNeighbor {
        lsr_id: v4("10.0.0.9"),
        ..LdpNeighbor::default()
    }];
    cfg.neighbors[0].md5sig = vec![LdpMd5Sig::Password {
        secret: "secret".to_string(),
        prefix: Some(prefix("192.0.2.0/24")),
    }];
    assert!(has(
        &cfg,
        "neighbors[0].md5sig[0].prefix",
        "md5sig_prefix_not_allowed"
    ));

    // Global tcp md5sig validation.
    let mut cfg = valid_config();
    cfg.tcp_md5sig = vec![
        LdpMd5Sig::Password {
            secret: "".to_string(),
            prefix: None,
        },
        LdpMd5Sig::Password {
            secret: "has space".to_string(),
            prefix: None,
        },
        LdpMd5Sig::Password {
            secret: "s3cret".to_string(),
            prefix: Some(prefix("2001:db8::/32")),
        },
        LdpMd5Sig::Key {
            secret: "xyz".to_string(),
            prefix: None,
        },
        LdpMd5Sig::Key {
            secret: "abc".to_string(),
            prefix: None,
        },
        LdpMd5Sig::Disable { prefix: None },
    ];
    assert!(has(&cfg, "tcp_md5sig[0].secret", "invalid_password"));
    assert!(has(&cfg, "tcp_md5sig[1].secret", "invalid_password"));
    assert!(has(&cfg, "tcp_md5sig[2].prefix", "invalid_md5sig_prefix"));
    assert!(has(&cfg, "tcp_md5sig[3].secret", "invalid_key"));
    assert!(has(&cfg, "tcp_md5sig[4].secret", "invalid_key"));
    assert!(!has(&cfg, "tcp_md5sig[5].secret", "invalid_password"));
}

#[test]
fn l2vpn_validation() {
    let mut base = rich_config();
    base.l2vpns[0].interfaces = vec!["em2".to_string()];
    assert!(base.validate().is_valid(), "{:?}", codes(&base));

    // Invalid and duplicate names.
    let mut cfg = rich_config();
    cfg.l2vpns[0].name = "bad name".to_string();
    assert!(has(&cfg, "l2vpns[0].name", "invalid_l2vpn_name"));
    let mut cfg = rich_config();
    cfg.l2vpns[0].name = "x".repeat(32);
    assert!(has(&cfg, "l2vpns[0].name", "invalid_l2vpn_name"));
    let mut cfg = rich_config();
    let mut second = cfg.l2vpns[0].clone();
    second.bridge = None;
    second.interfaces = vec!["em3".to_string()];
    second.pseudowires[0].interface = "mpw2".to_string();
    cfg.l2vpns.push(second);
    assert!(has(&cfg, "l2vpns[1].name", "duplicate_l2vpn_name"));

    // Bridge validation and uniqueness.
    let mut cfg = rich_config();
    cfg.l2vpns[0].bridge = Some("BAD BRIDGE".to_string());
    assert!(has(&cfg, "l2vpns[0].bridge", "invalid_ifname"));
    let mut cfg = rich_config();
    let mut second = cfg.l2vpns[0].clone();
    second.name = "vpls2".to_string();
    second.interfaces = vec!["em3".to_string()];
    second.pseudowires[0].interface = "mpw2".to_string();
    second.pseudowires[0].pw_id = 200;
    cfg.l2vpns.push(second);
    assert!(has(&cfg, "l2vpns[1].bridge", "duplicate_bridge"));

    // Member interfaces: syntax, duplicates and conflicts with AF interfaces.
    let mut cfg = rich_config();
    cfg.l2vpns[0].interfaces = vec!["BAD IF".to_string()];
    assert!(has(&cfg, "l2vpns[0].interfaces[0]", "invalid_ifname"));
    let mut cfg = rich_config();
    cfg.l2vpns[0].interfaces = vec!["em2".to_string(), "em2".to_string()];
    assert!(has(&cfg, "l2vpns[0].interfaces[1]", "duplicate_interface"));
    let mut cfg = rich_config();
    cfg.l2vpns[0].interfaces = vec!["em0".to_string()];
    assert!(has(&cfg, "l2vpns[0].interfaces[0]", "interface_in_use"));
    let mut cfg = rich_config();
    cfg.l2vpns[0].interfaces = vec!["bridge0".to_string()];
    assert!(has(&cfg, "l2vpns[0].interfaces[0]", "duplicate_interface"));

    // MTU range.
    let mut cfg = rich_config();
    cfg.l2vpns[0].mtu = Some(511);
    assert!(has(&cfg, "l2vpns[0].mtu", "invalid_mtu"));
    cfg.l2vpns[0].mtu = Some(512);
    assert!(cfg.validate().is_valid());
    cfg.l2vpns[0].mtu = Some(65535);
    assert!(cfg.validate().is_valid());

    // Pseudowire interface, id, neighbor-id, neighbor-addr and duplicates.
    let mut cfg = rich_config();
    cfg.l2vpns[0].pseudowires[0].interface = "em9".to_string();
    assert!(has(
        &cfg,
        "l2vpns[0].pseudowires[0].interface",
        "invalid_ifname"
    ));
    let mut cfg = rich_config();
    cfg.l2vpns[0].pseudowires[0].pw_id = 0;
    assert!(has(&cfg, "l2vpns[0].pseudowires[0].pw_id", "invalid_pw_id"));
    let mut cfg = rich_config();
    cfg.l2vpns[0].pseudowires[0].pw_id = u32::MAX;
    assert!(cfg.validate().is_valid());
    let mut cfg = rich_config();
    cfg.l2vpns[0].pseudowires[0].neighbor_id = None;
    assert!(has(
        &cfg,
        "l2vpns[0].pseudowires[0].neighbor_id",
        "neighbor_id_required"
    ));
    let mut cfg = rich_config();
    cfg.l2vpns[0].pseudowires[0].neighbor_id = Some(Ipv4Addr::UNSPECIFIED);
    assert!(has(
        &cfg,
        "l2vpns[0].pseudowires[0].neighbor_id",
        "invalid_lsr_id"
    ));
    let mut cfg = rich_config();
    cfg.l2vpns[0].pseudowires[0].neighbor_addr = Some(IpAddr::V6(v6("fe80::1")));
    assert!(has(
        &cfg,
        "l2vpns[0].pseudowires[0].neighbor_addr",
        "invalid_neighbor_address"
    ));
    let mut cfg = rich_config();
    cfg.l2vpns[0].pseudowires[0].neighbor_addr = Some(IpAddr::V6(v6("2001:db8::5")));
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
    let mut cfg = rich_config();
    let mut pw2 = cfg.l2vpns[0].pseudowires[0].clone();
    pw2.interface = "mpw2".to_string();
    cfg.l2vpns[0].pseudowires.push(pw2);
    assert!(has(
        &cfg,
        "l2vpns[0].pseudowires[1].pw_id",
        "duplicate_pseudowire"
    ));
    let mut cfg = rich_config();
    let mut pw2 = cfg.l2vpns[0].pseudowires[0].clone();
    pw2.interface = "mpw1".to_string();
    pw2.pw_id = 200;
    cfg.l2vpns[0].pseudowires.push(pw2);
    assert!(has(
        &cfg,
        "l2vpns[0].pseudowires[1].interface",
        "duplicate_interface"
    ));
}

#[test]
fn render_sample_exact() {
    let cfg = valid_config();
    let expected = "\
# Managed by opnrs - do not edit
router-id 10.0.0.1
transport-preference ipv4
address-family ipv4 {
    interface em0
    targeted-neighbor 192.0.2.2
}

address-family ipv6 {
    transport-address 2001:db8::1
    interface em0
    targeted-neighbor 2001:db8::2
}
";
    assert_eq!(cfg.render_ldpd_conf(), expected);
    assert_eq!(render_ldpd_conf(&cfg), expected);
}

#[test]
fn render_rich_exact() {
    let cfg = rich_config();
    let expected = "\
# Managed by opnrs - do not edit
router-id 10.0.0.1
fib-update no
rdomain 4
transport-preference ipv6
ds-cisco-interop yes
tcp md5sig password s3cret 192.168.0.0/24
tcp md5sig key deadbeef
no tcp md5sig 192.168.0.25/32
address-family ipv4 {
    explicit-null yes
    gtsm-enable no
    keepalive 30
    targeted-hello-accept yes
    transport-address 10.0.0.2
    interface em0
    interface em1 {
        link-hello-holdtime 9
        link-hello-interval 3
    }
    targeted-neighbor 192.0.2.2
    targeted-neighbor 192.0.2.3 {
        targeted-hello-holdtime 90
        targeted-hello-interval 10
    }
}

address-family ipv6 {
    explicit-null no
    gtsm-enable yes
    keepalive 45
    targeted-hello-accept no
    transport-address 2001:db8::1
    interface em0
    targeted-neighbor 2001:db8::2
}

neighbor 10.0.0.9 {
    keepalive 90
    gtsm-enable no
    gtsm-hops 2
    tcp md5sig password nbrsecret
}

l2vpn vpls1 type vpls {
    pw-type ethernet-tagged
    mtu 1500
    bridge bridge0
    interface em2
    pseudowire mpw1 {
        pw-id 100
        neighbor-id 192.168.1.10
        neighbor-addr 192.168.1.10
        control-word no
        status-tlv yes
    }
}
";
    assert_eq!(render_ldpd_conf(&cfg), expected);
}

#[test]
fn render_ipv4_only_ipv6_only_and_disabled_blocks() {
    let cfg = ipv4_only();
    let expected = "\
# Managed by opnrs - do not edit
router-id 10.0.0.1
transport-preference ipv4
address-family ipv4 {
    interface em0
    interface em1
    targeted-neighbor 192.0.2.2
}
";
    assert_eq!(render_ldpd_conf(&cfg), expected);

    let cfg = LdpConfig {
        enabled: true,
        router_id: Some(v4("10.0.0.1")),
        transport_preference: LdpTransportPreference::Ipv6,
        ipv4_enabled: false,
        ipv4_interfaces: vec![],
        ipv4_targeted_neighbors: vec![],
        ipv6_enabled: true,
        ipv6_transport_address: Some(v6("2001:db8::1")),
        ipv6_interfaces: vec![iface("em1")],
        ipv6_targeted_neighbors: vec![],
        ..LdpConfig::default()
    };
    let expected = "\
# Managed by opnrs - do not edit
router-id 10.0.0.1
transport-preference ipv6
address-family ipv6 {
    transport-address 2001:db8::1
    interface em1
}
";
    assert_eq!(render_ldpd_conf(&cfg), expected);

    // A disabled AF is not rendered even if data is present.
    let mut cfg = ipv4_only();
    cfg.enabled = false;
    cfg.ipv6_enabled = false;
    cfg.ipv6_interfaces = vec![iface("em2")];
    let out = render_ldpd_conf(&cfg);
    assert!(out.contains("address-family ipv4 {"));
    assert!(!out.contains("address-family ipv6"));
}

#[test]
fn render_neighbor_l2vpn_and_name_quoting() {
    let cfg = LdpConfig {
        neighbors: vec![LdpNeighbor {
            lsr_id: v4("10.0.0.2"),
            ..LdpNeighbor::default()
        }],
        l2vpns: vec![
            LdpL2vpn {
                name: "vpls".to_string(),
                pseudowires: vec![LdpPseudowire {
                    interface: "mpw1".to_string(),
                    pw_id: 10,
                    neighbor_id: Some(v4("192.0.2.10")),
                    ..LdpPseudowire::default()
                }],
                ..LdpL2vpn::default()
            },
            LdpL2vpn {
                name: "123".to_string(),
                ..LdpL2vpn::default()
            },
        ],
        ..LdpConfig::default()
    };
    let out = render_ldpd_conf(&cfg);
    assert!(out.contains("neighbor 10.0.0.2 {\n}\n"));
    assert!(out.contains("l2vpn \"vpls\" type vpls {\n"));
    assert!(out.contains("l2vpn \"123\" type vpls {\n"));
    assert!(out.contains(
        "    pseudowire mpw1 {\n        pw-id 10\n        neighbor-id 192.0.2.10\n    }\n"
    ));
}

#[test]
fn render_empty_and_invalid_configs() {
    assert_eq!(
        render_ldpd_conf(&LdpConfig::default()),
        "# Managed by opnrs - do not edit\ntransport-preference ipv4\n"
    );

    let cfg = LdpConfig {
        enabled: false,
        router_id: None,
        transport_preference: LdpTransportPreference::Ipv6,
        ipv4_enabled: true,
        ipv4_interfaces: vec![iface("bad if\n}")],
        ipv4_targeted_neighbors: vec![tnbr4("0.0.0.0")],
        ipv6_enabled: true,
        ipv6_transport_address: Some(Ipv6Addr::LOCALHOST),
        ipv6_interfaces: vec![],
        ipv6_targeted_neighbors: vec![tnbr6("::")],
        ..LdpConfig::default()
    };
    assert!(!cfg.validate().is_valid());
    let out = cfg.render_ldpd_conf();
    assert!(out.contains("transport-preference ipv6\n"));
    assert!(out.contains("address-family ipv4 {\n"));
    assert!(out.contains("    interface bad if\n}\n"));
    assert!(out.contains("    transport-address ::1\n"));
    assert!(out.contains("    targeted-neighbor ::\n"));
}

#[test]
fn injection_attempts_are_rejected() {
    let mut cfg = valid_config();
    cfg.ipv4_interfaces = vec![iface("em0\n}\nrouter-id 1.2.3.4")];
    assert!(has(&cfg, "ipv4_interfaces[0]", "invalid_ifname"));
    cfg.ipv4_interfaces = vec![iface("em0;")];
    assert!(has(&cfg, "ipv4_interfaces[0]", "invalid_ifname"));
    cfg.ipv6_interfaces = vec![iface("em0 {}")];
    assert!(has(&cfg, "ipv6_interfaces[0]", "invalid_ifname"));
    cfg.ipv6_interfaces = vec![iface("`whoami`")];
    assert!(has(&cfg, "ipv6_interfaces[0]", "invalid_ifname"));
}

#[test]
fn redaction_and_secret_preservation() {
    let original = rich_config();
    let mut cfg = original.clone();
    redact_ldp(&mut cfg);
    assert_eq!(md5_secret(&cfg.tcp_md5sig[0]).unwrap(), "[redacted]");
    assert_eq!(md5_secret(&cfg.tcp_md5sig[1]).unwrap(), "[redacted]");
    assert_eq!(
        md5_secret(&cfg.neighbors[0].md5sig[0]).unwrap(),
        "[redacted]"
    );
    // Prefixes and non-secret entries survive redaction.
    assert_eq!(
        md5_prefix(&cfg.tcp_md5sig[0]),
        Some(prefix("192.168.0.0/24"))
    );
    assert!(matches!(cfg.tcp_md5sig[2], LdpMd5Sig::Disable { .. }));

    // The redacted model roundtrips and can be restored from the old model.
    let mut restored = cfg.clone();
    preserve_ldp_secrets(&mut restored, &original).unwrap();
    assert_eq!(restored, original);

    // Methods mirror the free functions.
    let mut via_method = original.clone();
    via_method.redact_secrets();
    assert_eq!(via_method, cfg);
    via_method.preserve_secrets(&original).unwrap();
    assert_eq!(via_method, original);

    // A placeholder for a new signature or a new neighbor is rejected.
    let mut incoming = original.clone();
    incoming.tcp_md5sig.push(LdpMd5Sig::Password {
        secret: "[redacted]".to_string(),
        prefix: Some(prefix("10.0.0.0/8")),
    });
    assert!(preserve_ldp_secrets(&mut incoming, &original).is_err());

    let mut incoming = original.clone();
    incoming.neighbors.push(LdpNeighbor {
        lsr_id: v4("10.0.0.10"),
        md5sig: vec![LdpMd5Sig::Key {
            secret: "[redacted]".to_string(),
            prefix: None,
        }],
        ..LdpNeighbor::default()
    });
    assert!(preserve_ldp_secrets(&mut incoming, &original).is_err());

    // A literal new secret is left untouched.
    let mut incoming = original.clone();
    incoming.tcp_md5sig[0] = LdpMd5Sig::Password {
        secret: "newsecret".to_string(),
        prefix: Some(prefix("192.168.0.0/24")),
    };
    preserve_ldp_secrets(&mut incoming, &original).unwrap();
    assert_eq!(md5_secret(&incoming.tcp_md5sig[0]).unwrap(), "newsecret");

    // Debug output never leaks secrets.
    let debug = format!("{original:?}");
    for secret in ["s3cret", "deadbeef", "nbrsecret"] {
        assert!(!debug.contains(secret), "Debug leaked secret {secret}");
    }
    assert!(debug.contains("<redacted>"));
}

#[test]
fn render_secret_tokens_that_would_lex_as_numbers_are_quoted() {
    let cfg = LdpConfig {
        tcp_md5sig: vec![LdpMd5Sig::Key {
            secret: "00112233".to_string(),
            prefix: None,
        }],
        ..LdpConfig::default()
    };
    assert_eq!(
        render_ldpd_conf(&cfg),
        "# Managed by opnrs - do not edit\ntransport-preference ipv4\ntcp md5sig key \"00112233\"\n"
    );
}
