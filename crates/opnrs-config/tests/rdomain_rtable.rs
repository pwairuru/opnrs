use opnrs_config::Config;
use opnrs_core::Id;
use opnrs_net::{Interface, Ipv4Config, Ipv6Config, Rdomain, StaticRoute};
use opnrs_pf::FilterRule;
use opnrs_services::ldp::LdpConfig;
use opnrs_services::routing::OspfConfig;
use opnrs_services::WgInterface;

fn interface(name: &str, rdomain: Option<u8>) -> Interface {
    Interface {
        name: name.into(),
        description: String::new(),
        enabled: true,
        ipv4: Ipv4Config::none(),
        ipv6: Ipv6Config::none(),
        mtu: None,
        rdomain,
        mpls: false,
    }
}

fn valid_config() -> Config {
    let mut cfg = Config::default();
    cfg.network.rdomains.push(Rdomain {
        id: 1,
        name: "guest".into(),
        description: "Guest routing domain".into(),
        enabled: true,
    });
    cfg.network.interfaces.push(interface("em1", Some(1)));
    cfg.network.gateways.push(opnrs_net::Gateway {
        id: Id::parse("gw-guest").unwrap(),
        name: "GUEST_GW".into(),
        interface: "em1".into(),
        family: opnrs_net::NetFamily::Inet,
        address: "10.99.0.1".parse().unwrap(),
        default_gateway: true,
        far: false,
        description: String::new(),
        enabled: true,
        rtable: Some(1),
    });
    cfg.network.static_routes.push(StaticRoute {
        id: Id::parse("rt-guest").unwrap(),
        network: "10.100.0.0/24".parse().unwrap(),
        gateway: "GUEST_GW".into(),
        description: String::new(),
        enabled: true,
        rtable: Some(1),
    });
    cfg.service_rtables.insert("unbound".into(), 1);
    cfg.bgp.rtable = Some(1);
    cfg.bgp.fib_update = false;
    cfg.ospf = OspfConfig {
        rdomain: Some(1),
        ..OspfConfig::default()
    };
    cfg.rip.rdomain = Some(1);
    cfg.eigrp.rdomain = Some(1);
    cfg.ldp = LdpConfig {
        rdomain: Some(1),
        ..LdpConfig::default()
    };
    cfg.wireguard.interfaces.push(WgInterface {
        id: Id::parse("wg-guest").unwrap(),
        name: "wg0".into(),
        description: String::new(),
        private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
        listen_port: None,
        addresses: vec!["10.99.0.2/32".parse().unwrap()],
        enabled: true,
        peers: Vec::new(),
        rtable: Some(1),
    });
    cfg.firewall.rules.push(FilterRule {
        id: Id::parse("rule-guest").unwrap(),
        interface: String::new(),
        rdomain: Some(1),
        rtable: Some(1),
        label: "guest filtered".into(),
        ..FilterRule::default()
    });
    cfg
}

#[test]
fn valid_rdomain_and_rtable_references_pass_validation() {
    let cfg = valid_config();
    let report = cfg.validate();
    assert!(
        report.is_valid(),
        "{:?}",
        report.errors().collect::<Vec<_>>()
    );
}

#[test]
fn unknown_and_disabled_rdomains_are_rejected_across_subsystems() {
    let mut cfg = valid_config();
    cfg.service_rtables.insert("ntpd".into(), 2);
    cfg.bgp.rtable = Some(2);
    cfg.ospf.rdomain = Some(2);
    cfg.rip.rdomain = Some(2);
    cfg.eigrp.rdomain = Some(2);
    cfg.ldp.rdomain = Some(2);
    cfg.wireguard.interfaces[0].rtable = Some(2);
    cfg.firewall.rules[0].rdomain = Some(2);
    cfg.firewall.rules[0].rtable = Some(2);
    let report = cfg.validate();
    for path in [
        "service_rtables.ntpd",
        "bgp.rtable",
        "ospf.rdomain",
        "rip.rdomain",
        "eigrp.rdomain",
        "ldp.rdomain",
        "wireguard.interfaces[0].rtable",
        "firewall.rules[0].rdomain",
        "firewall.rules[0].rtable",
    ] {
        assert!(
            report
                .issues()
                .iter()
                .any(|issue| issue.path == path && issue.code == "unknown_rdomain"),
            "expected unknown_rdomain at {path}: {:?}",
            report.issues()
        );
    }

    let mut disabled = valid_config();
    disabled.network.rdomains[0].enabled = false;
    let report = disabled.validate();
    assert!(
        report
            .issues()
            .iter()
            .any(|issue| issue.code == "disabled_rdomain"),
        "{:?}",
        report.issues()
    );
}

#[test]
fn service_rtables_validation_and_rc_rendering() {
    let mut cfg = valid_config();
    cfg.service_rtables.insert("Bad-Service".into(), 1);
    assert!(cfg
        .validate()
        .issues()
        .iter()
        .any(|issue| issue.path == "service_rtables.Bad-Service"
            && issue.code == "invalid_service_name"));

    let mut zero = valid_config();
    zero.service_rtables.insert("ntpd".into(), 0);
    assert!(zero
        .validate()
        .issues()
        .iter()
        .any(|issue| issue.path == "service_rtables.ntpd" && issue.code == "invalid_rtable"));
}

#[test]
fn rdomain_rtable_toml_roundtrip() {
    let cfg = valid_config();
    let text = cfg.to_toml().unwrap();
    let back = Config::from_toml(&text).unwrap();
    assert_eq!(back.network.rdomains, cfg.network.rdomains);
    assert_eq!(back.network.interfaces[0].rdomain, Some(1));
    assert_eq!(back.network.gateways[0].rtable, Some(1));
    assert_eq!(back.network.static_routes[0].rtable, Some(1));
    assert_eq!(back.service_rtables.get("unbound"), Some(&1));
    assert_eq!(back.bgp.rtable, Some(1));
    assert!(!back.bgp.fib_update);
    assert_eq!(back.ospf.rdomain, Some(1));
    assert_eq!(back.rip.rdomain, Some(1));
    assert_eq!(back.eigrp.rdomain, Some(1));
    assert_eq!(back.ldp.rdomain, Some(1));
    assert_eq!(back.wireguard.interfaces[0].rtable, Some(1));
    assert_eq!(back.firewall.rules[0].rdomain, Some(1));
    assert_eq!(back.firewall.rules[0].rtable, Some(1));
}
