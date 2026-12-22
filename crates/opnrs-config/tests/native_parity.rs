use opnrs_config::Config;
use opnrs_core::Id;
use opnrs_pf::{Action, AddressFamily, AddressSpec, FilterRule, PortForward, Protocol};

fn base_with_network() -> Config {
    let mut cfg = Config::default();
    cfg.network.interfaces.push(opnrs_net::Interface {
        name: "em0".into(),
        description: String::new(),
        enabled: true,
        ipv4: opnrs_net::Ipv4Config::static_address("192.168.1.1".parse().unwrap(), 24),
        ipv6: opnrs_net::Ipv6Config::none(),
        mtu: None,
        rdomain: None,
        mpls: false,
    });
    cfg.network.gateways.push(opnrs_net::Gateway {
        id: Id::parse("gw1").unwrap(),
        name: "WAN".into(),
        interface: "em0".into(),
        family: opnrs_net::NetFamily::Inet,
        address: "192.168.1.254".parse().unwrap(),
        default_gateway: true,
        far: false,
        description: String::new(),
        enabled: true,
        rtable: None,
    });
    cfg
}

#[test]
fn default_config_valid_with_new_plugins() {
    let cfg = Config::default();
    let report = cfg.validate();
    assert!(
        report.is_valid(),
        "{:?}",
        report.errors().collect::<Vec<_>>()
    );
    assert!(cfg.plugins.enabled.iter().any(|p| p == "ha"));
    assert!(cfg.plugins.enabled.iter().any(|p| p == "captiveportal"));
    assert!(cfg.plugins.enabled.iter().any(|p| p == "aaa"));
}

#[test]
fn rule_gateway_requires_known_gateway_and_multiwan_plugin() {
    let mut cfg = base_with_network();
    let mut rule = FilterRule {
        id: Id::parse("r1").unwrap(),
        action: Action::Pass,
        interface: "em0".into(),
        gateway: Some("MISSING".into()),
        ..Default::default()
    };
    cfg.firewall.rules.push(rule.clone());
    let report = cfg.validate();
    assert!(
        report.errors().any(|i| i.code == "unknown_gateway"),
        "{:?}",
        report.issues()
    );
    rule.gateway = Some("WAN".into());
    cfg.firewall.rules[0] = rule;
    assert!(
        cfg.validate().is_valid(),
        "{:?}",
        cfg.validate().errors().collect::<Vec<_>>()
    );
    // Disabling multiwan rejects gateway clauses.
    cfg.plugins.enabled.retain(|p| p != "multiwan");
    let report = cfg.validate();
    assert!(
        report
            .errors()
            .any(|i| i.code == "multiwan_plugin_required"),
        "{:?}",
        report.issues()
    );
}

#[test]
fn ha_carp_parent_must_exist_and_plugin_disabled_skips_validation() {
    let mut cfg = base_with_network();
    cfg.ha.enabled = true;
    cfg.ha.carp.push(opnrs_services::CarpInterface {
        id: Id::parse("c1").unwrap(),
        device: "carp0".into(),
        parent: "em9".into(),
        address: "192.168.1.200".parse().unwrap(),
        prefix_len: 24,
        vhid: 1,
        advbase: 1,
        advskew: 0,
        pass: None,
        description: String::new(),
        enabled: true,
    });
    let report = cfg.validate();
    assert!(
        report.errors().any(|i| i.code == "unknown_interface"),
        "{:?}",
        report.issues()
    );
    // With ha plugin disabled the broken HA section is skipped by validation
    // (Config::validate only runs enabled plugin sections; cross checks guard too).
    cfg.plugins.enabled.retain(|p| p != "ha");
    let report = cfg.validate();
    assert!(
        report.is_valid(),
        "{:?}",
        report.errors().collect::<Vec<_>>()
    );
}

#[test]
fn captive_portal_interfaces_checked_only_when_plugin_enabled() {
    let mut cfg = base_with_network();
    cfg.captiveportal.enabled = true;
    cfg.captiveportal.interfaces = vec!["missing0".into()];
    let report = cfg.validate();
    assert!(
        report.errors().any(|i| i.code == "unknown_interface"),
        "{:?}",
        report.issues()
    );
    cfg.plugins.enabled.retain(|p| p != "captiveportal");
    let report = cfg.validate();
    assert!(
        report.is_valid(),
        "{:?}",
        report.errors().collect::<Vec<_>>()
    );
}

#[test]
fn backup_config_validation() {
    let mut cfg = Config::default();
    cfg.backup.enabled = true;
    let report = cfg.validate();
    assert!(
        report
            .errors()
            .any(|i| i.path.contains("backup.passphrase")),
        "{:?}",
        report.issues()
    );
    cfg.backup.passphrase = Some("Long-Backup-Passphrase".into());
    cfg.backup.remote_url = Some("https://backup.example.test/upload".into());
    assert!(
        cfg.validate().is_valid(),
        "{:?}",
        cfg.validate().errors().collect::<Vec<_>>()
    );
}

#[test]
fn port_forward_reflection_validation_and_pf_validation() {
    let mut cfg = base_with_network();
    let mut pf = PortForward {
        id: Id::parse("pf1").unwrap(),
        enabled: true,
        interface: "em0".into(),
        family: AddressFamily::Inet,
        protocol: Protocol::Tcp,
        source: AddressSpec::Any,
        destination: AddressSpec::Any,
        destination_port: 8080,
        redirect_target: "192.168.1.10".parse().unwrap(),
        redirect_port: 8080,
        nat_reflection: true,
        reflection_interfaces: vec!["not-an-iface!".into()],
        description: String::new(),
    };
    cfg.nat.port_forwards.push(pf.clone());
    let report = cfg.validate();
    assert!(!report.is_valid());
    pf.reflection_interfaces = vec!["em0".into()];
    cfg.nat.port_forwards[0] = pf;
    assert!(
        cfg.validate().is_valid(),
        "{:?}",
        cfg.validate().errors().collect::<Vec<_>>()
    );
}
