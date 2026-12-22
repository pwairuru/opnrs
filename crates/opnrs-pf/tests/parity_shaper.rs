use opnrs_core::Id;
use opnrs_pf::{
    Action, AddressFamily, AddressSpec, Alias, AliasKind, Endpoint, FilterRule, FirewallConfig,
    NatConfig, Protocol, ShaperClass, TrafficShapingConfig,
};

#[test]
fn shaper_class_supplies_rule_priorities_and_delay() {
    let mut fw = FirewallConfig {
        traffic_shaping: TrafficShapingConfig {
            enabled: true,
            classes: vec![ShaperClass {
                name: "interactive".into(),
                priority: 6,
                delay_ms: Some(5),
                description: "VoIP and SSH".into(),
            }],
            ..TrafficShapingConfig::default()
        },
        ..FirewallConfig::default()
    };
    fw.rules.push(FilterRule {
        id: Id::parse("r1").unwrap(),
        action: Action::Pass,
        interface: "em0".into(),
        family: AddressFamily::Inet,
        protocol: Protocol::Tcp,
        destination: Endpoint {
            negate: false,
            address: AddressSpec::Any,
            port: opnrs_pf::PortSpec::Port(443),
        },
        shaper_class: Some("interactive".into()),
        ..FilterRule::default()
    });
    let report = opnrs_pf::validate_firewall(&fw, &NatConfig::default());
    assert!(report.is_valid(), "{:?}", report.issues());
    let rendered = opnrs_pf::render_pf(&fw, &NatConfig::default(), &[]).unwrap();
    let line = rendered
        .filter_anchor
        .lines()
        .find(|l| l.starts_with("pass"))
        .unwrap();
    assert!(line.contains("set delay 5"), "{line}");
    assert!(line.contains("set prio 6"), "{line}");

    let mut bad = fw.clone();
    bad.rules[0].shaper_class = Some("missing".into());
    let report = opnrs_pf::validate_firewall(&bad, &NatConfig::default());
    assert!(report
        .issues()
        .iter()
        .any(|i| i.code == "unknown_shaper_class"));
}

#[test]
fn geoip_alias_is_rendered_as_empty_persistent_table() {
    let mut fw = FirewallConfig::default();
    fw.aliases.push(Alias {
        id: Id::parse("geo-us").unwrap(),
        name: "GEO_US".into(),
        kind: AliasKind::GeoIp,
        content: vec!["US".into()],
        description: "United States".into(),
        enabled: true,
    });
    let report = opnrs_pf::validate_firewall(&fw, &NatConfig::default());
    assert!(report.is_valid(), "{:?}", report.issues());
    let rendered = opnrs_pf::render_pf(&fw, &NatConfig::default(), &[]).unwrap();
    assert!(rendered.pf_conf.contains("table <GEO_US> persist"));
    assert!(!rendered.pf_conf.contains("GEO_US> persist {"));
    fw.aliases[0].content = vec!["usa".into()];
    let report = opnrs_pf::validate_firewall(&fw, &NatConfig::default());
    assert!(!report.is_valid());
}
