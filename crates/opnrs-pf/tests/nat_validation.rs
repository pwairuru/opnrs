//! Validation tests for NAT: port forwards and outbound NAT.

use opnrs_core::{Id, Severity, ValidationReport};
use opnrs_pf::{
    validate_firewall, AddressFamily, AddressSpec, Alias, AliasKind, Endpoint, FilterRule,
    FirewallConfig, NatConfig, OutboundRule, OutboundTarget, PortForward, PortSpec, Protocol,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn alias(name: &str, kind: AliasKind, content: &[&str]) -> Alias {
    Alias {
        id: Id::default(),
        name: name.to_string(),
        kind,
        content: content.iter().map(|s| s.to_string()).collect(),
        description: String::new(),
        enabled: true,
    }
}

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn v6(s: &str) -> IpAddr {
    IpAddr::V6(s.parse::<Ipv6Addr>().unwrap())
}

fn pf() -> PortForward {
    PortForward {
        id: Id::parse("pf1").unwrap(),
        enabled: true,
        interface: "em0".into(),
        family: AddressFamily::Inet,
        protocol: Protocol::Tcp,
        source: AddressSpec::Any,
        destination: AddressSpec::Any,
        destination_port: 8080,
        redirect_target: v4(10, 0, 0, 10),
        redirect_port: 80,
        nat_reflection: false,
        reflection_interfaces: vec![],
        description: String::new(),
    }
}

fn ob() -> OutboundRule {
    OutboundRule {
        id: Id::parse("ob1").unwrap(),
        enabled: true,
        interface: "em1".into(),
        family: AddressFamily::Any,
        protocol: Protocol::Any,
        source: Endpoint::any(),
        destination: Endpoint::any(),
        target: OutboundTarget::InterfaceAddress("em1".into()),
        static_port: false,
        description: String::new(),
    }
}

fn nat_with_pf(p: PortForward) -> NatConfig {
    NatConfig {
        port_forwards: vec![p],
        outbound: vec![],
        ..NatConfig::default()
    }
}

fn nat_with_ob(o: OutboundRule) -> NatConfig {
    NatConfig {
        port_forwards: vec![],
        outbound: vec![o],
        ..NatConfig::default()
    }
}

fn assert_has_issue(report: &ValidationReport, path: &str, code: &str) {
    assert!(
        report
            .issues()
            .iter()
            .any(|i| i.path == path && i.code == code && i.severity == Severity::Error),
        "expected error {path} [{code}], got: {:?}",
        report.issues()
    );
}

fn assert_valid(report: &ValidationReport) {
    assert!(
        report.is_valid(),
        "expected valid config, got: {:?}",
        report.issues()
    );
}

// ---------------------------------------------------------------------------
// Port forwards
// ---------------------------------------------------------------------------

#[test]
fn minimal_port_forward_is_valid() {
    assert_valid(
        &NatConfig {
            port_forwards: vec![pf()],
            outbound: vec![],
            ..NatConfig::default()
        }
        .validate(),
    );
}

#[test]
fn port_forward_enabled_and_all_protocols_valid() {
    for proto in [Protocol::Tcp, Protocol::Udp, Protocol::TcpUdp] {
        let mut p = pf();
        p.protocol = proto;
        assert_valid(&nat_with_pf(p).validate());
    }
    let mut p = pf();
    p.enabled = false;
    assert_valid(&nat_with_pf(p).validate());
}

#[test]
fn port_forward_invalid_interface() {
    for bad in ["", "EM0", "em-0", "0em"] {
        let mut p = pf();
        p.interface = bad.into();
        assert_has_issue(
            &nat_with_pf(p).validate(),
            "nat.port_forwards[0].interface",
            "invalid_interface",
        );
    }
}

#[test]
fn port_forward_duplicate_ids() {
    let mut a = pf();
    a.id = Id::parse("same").unwrap();
    let mut b = pf();
    b.id = Id::parse("same").unwrap();
    b.destination_port = 9090;
    let nat = NatConfig {
        port_forwards: vec![a, b],
        outbound: vec![],
        ..NatConfig::default()
    };
    assert_has_issue(&nat.validate(), "nat.port_forwards[1].id", "duplicate_id");
}

#[test]
fn port_forward_family_must_be_inet_or_inet6() {
    let mut p = pf();
    p.family = AddressFamily::Any;
    assert_has_issue(
        &nat_with_pf(p).validate(),
        "nat.port_forwards[0].family",
        "invalid_family",
    );
}

#[test]
fn port_forward_redirect_target_rejects_unspecified_and_multicast() {
    for ip in [
        v4(0, 0, 0, 0),
        v4(224, 0, 0, 1),
        v4(239, 255, 255, 250),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        v6("ff02::1"),
    ] {
        let mut p = pf();
        p.redirect_target = ip;
        assert_has_issue(
            &nat_with_pf(p).validate(),
            "nat.port_forwards[0].redirect_target",
            "invalid_address",
        );
    }
    let mut p = pf();
    p.family = AddressFamily::Inet6;
    p.redirect_target = v6("2001:db8::10");
    assert_valid(&nat_with_pf(p).validate());
}

#[test]
fn port_forward_redirect_target_family_must_match() {
    let mut p = pf();
    p.redirect_target = v6("2001:db8::10");
    assert_has_issue(
        &nat_with_pf(p).validate(),
        "nat.port_forwards[0].redirect_target",
        "address_family_mismatch",
    );

    let mut p = pf();
    p.family = AddressFamily::Inet6;
    p.redirect_target = v4(10, 0, 0, 10);
    assert_has_issue(
        &nat_with_pf(p).validate(),
        "nat.port_forwards[0].redirect_target",
        "address_family_mismatch",
    );

    let mut p = pf();
    p.family = AddressFamily::Inet6;
    p.redirect_target = v6("2001:db8::10");
    assert_valid(&nat_with_pf(p).validate());
}

#[test]
fn port_forward_protocol_restrictions() {
    for proto in [
        Protocol::Any,
        Protocol::Icmp,
        Protocol::Icmp6,
        Protocol::Gre,
        Protocol::Esp,
        Protocol::Ah,
    ] {
        let mut p = pf();
        p.protocol = proto;
        assert_has_issue(
            &nat_with_pf(p).validate(),
            "nat.port_forwards[0].protocol",
            "invalid_protocol",
        );
    }
}

#[test]
fn port_forward_ports_must_be_non_zero() {
    let mut p = pf();
    p.destination_port = 0;
    assert_has_issue(
        &nat_with_pf(p).validate(),
        "nat.port_forwards[0].destination_port",
        "invalid_port",
    );

    let mut p = pf();
    p.redirect_port = 0;
    assert_has_issue(
        &nat_with_pf(p).validate(),
        "nat.port_forwards[0].redirect_port",
        "invalid_port",
    );
}

#[test]
fn port_forward_address_specs_validate_addresses_and_family() {
    let mut p = pf();
    p.source = AddressSpec::Host("192.0.2.5".into());
    p.destination = AddressSpec::Network("203.0.113.0/24".into());
    assert_valid(&nat_with_pf(p).validate());

    let mut p = pf();
    p.source = AddressSpec::Host("not-an-ip".into());
    assert_has_issue(
        &nat_with_pf(p).validate(),
        "nat.port_forwards[0].source",
        "invalid_address",
    );

    let mut p = pf();
    p.destination = AddressSpec::Network("203.0.113.0/99".into());
    assert_has_issue(
        &nat_with_pf(p).validate(),
        "nat.port_forwards[0].destination",
        "invalid_address",
    );

    let mut p = pf();
    p.source = AddressSpec::Host("2001:db8::1".into());
    assert_has_issue(
        &nat_with_pf(p).validate(),
        "nat.port_forwards[0].source",
        "address_family_mismatch",
    );

    let mut p = pf();
    p.family = AddressFamily::Inet6;
    p.redirect_target = v6("2001:db8::10");
    p.destination = AddressSpec::Network("10.0.0.0/24".into());
    assert_has_issue(
        &nat_with_pf(p).validate(),
        "nat.port_forwards[0].destination",
        "address_family_mismatch",
    );
}

#[test]
fn port_forward_interface_address_spec_requires_valid_ifname() {
    let mut p = pf();
    p.destination = AddressSpec::Interface("em1".into());
    assert_valid(&nat_with_pf(p).validate());

    let mut p = pf();
    p.destination = AddressSpec::Interface("BAD".into());
    assert_has_issue(
        &nat_with_pf(p).validate(),
        "nat.port_forwards[0].destination",
        "invalid_interface",
    );
}

#[test]
fn port_forward_address_alias_checks() {
    let mut p = pf();
    p.source = AddressSpec::Alias("LAN_NET".into());
    let fw = FirewallConfig {
        aliases: vec![alias("LAN_NET", AliasKind::Network, &["10.0.0.0/24"])],
        ..FirewallConfig::default()
    };
    assert_valid(&nat_with_pf(p.clone()).validate_with(&fw));

    p.source = AddressSpec::Alias("MISSING".into());
    assert_has_issue(
        &nat_with_pf(p).validate_with(&fw),
        "nat.port_forwards[0].source",
        "unknown_alias",
    );

    let mut p = pf();
    p.destination = AddressSpec::Alias("WEB_PORTS".into());
    let fw = FirewallConfig {
        aliases: vec![alias("WEB_PORTS", AliasKind::Port, &["80"])],
        ..FirewallConfig::default()
    };
    assert_has_issue(
        &nat_with_pf(p).validate_with(&fw),
        "nat.port_forwards[0].destination",
        "wrong_alias_kind",
    );

    let mut p = pf();
    p.source = AddressSpec::Alias("OFF".into());
    let mut off = alias("OFF", AliasKind::Host, &["192.0.2.1"]);
    off.enabled = false;
    let fw = FirewallConfig {
        aliases: vec![off],
        ..FirewallConfig::default()
    };
    assert_has_issue(
        &nat_with_pf(p).validate_with(&fw),
        "nat.port_forwards[0].source",
        "alias_disabled",
    );
}

#[test]
fn port_forward_duplicate_tuple_is_rejected() {
    let a = pf();
    let mut b = pf();
    b.id = Id::parse("pf2").unwrap();
    let nat = NatConfig {
        port_forwards: vec![a, b],
        outbound: vec![],
        ..NatConfig::default()
    };
    assert_has_issue(
        &nat.validate(),
        "nat.port_forwards[1].destination_port",
        "duplicate_port_forward",
    );
}

#[test]
fn port_forward_differing_tuples_are_allowed() {
    let a = pf();

    let mut b = pf();
    b.id = Id::parse("pf2").unwrap();
    b.destination_port = 8443;
    assert_valid(
        &NatConfig {
            port_forwards: vec![a.clone(), b],
            outbound: vec![],
            ..NatConfig::default()
        }
        .validate(),
    );

    let mut c = pf();
    c.id = Id::parse("pf3").unwrap();
    c.protocol = Protocol::Udp;
    assert_valid(
        &NatConfig {
            port_forwards: vec![a.clone(), c],
            outbound: vec![],
            ..NatConfig::default()
        }
        .validate(),
    );

    let mut d = pf();
    d.id = Id::parse("pf4").unwrap();
    d.destination = AddressSpec::Host("203.0.113.5".into());
    assert_valid(
        &NatConfig {
            port_forwards: vec![a.clone(), d],
            outbound: vec![],
            ..NatConfig::default()
        }
        .validate(),
    );

    let mut e = pf();
    e.id = Id::parse("pf5").unwrap();
    e.interface = "em2".into();
    assert_valid(
        &NatConfig {
            port_forwards: vec![a.clone(), e],
            outbound: vec![],
            ..NatConfig::default()
        }
        .validate(),
    );

    let mut f = pf();
    f.id = Id::parse("pf6").unwrap();
    f.family = AddressFamily::Inet6;
    f.redirect_target = v6("2001:db8::10");
    assert_valid(
        &NatConfig {
            port_forwards: vec![a, f],
            outbound: vec![],
            ..NatConfig::default()
        }
        .validate(),
    );
}

#[test]
fn port_forward_description_constraints() {
    let mut p = pf();
    p.description = "z".repeat(257);
    assert_has_issue(
        &nat_with_pf(p).validate(),
        "nat.port_forwards[0].description",
        "description_too_long",
    );

    let mut p = pf();
    p.description = "a\nb".into();
    assert_has_issue(
        &nat_with_pf(p).validate(),
        "nat.port_forwards[0].description",
        "description_invalid_chars",
    );
}

#[test]
fn port_forward_redirect_target_accepts_hostnames_via_alias() {
    let mut p = pf();
    p.destination = AddressSpec::Alias("WAN_IP".into());
    let fw = FirewallConfig {
        aliases: vec![alias("WAN_IP", AliasKind::Host, &["198.51.100.7"])],
        ..FirewallConfig::default()
    };
    assert_valid(&nat_with_pf(p).validate_with(&fw));
}

// ---------------------------------------------------------------------------
// Outbound NAT
// ---------------------------------------------------------------------------

#[test]
fn minimal_outbound_rule_is_valid() {
    assert_valid(&nat_with_ob(ob()).validate());
}

#[test]
fn one_to_one_prefix_lengths_must_match() {
    let rule = opnrs_pf::OneToOneNat {
        id: Id::parse("o1").unwrap(),
        source: AddressSpec::Network("10.0.0.0/24".into()),
        target: AddressSpec::Network("203.0.113.0/25".into()),
        ..opnrs_pf::OneToOneNat::default()
    };
    let nat = NatConfig {
        one_to_one: vec![rule],
        ..NatConfig::default()
    };
    assert_has_issue(
        &nat.validate(),
        "nat.one_to_one[0].target",
        "prefix_length_mismatch",
    );

    let mut host_network = nat.clone();
    host_network.one_to_one[0].source = AddressSpec::Host("10.0.0.5".into());
    assert_has_issue(
        &host_network.validate(),
        "nat.one_to_one[0].target",
        "prefix_length_mismatch",
    );

    let mut equal = nat;
    equal.one_to_one[0].target = AddressSpec::Network("203.0.113.0/24".into());
    assert_valid(&equal.validate());

    let v6 = NatConfig {
        one_to_one: vec![opnrs_pf::OneToOneNat {
            id: Id::parse("o2").unwrap(),
            source: AddressSpec::Network("2001:db8:1::/64".into()),
            target: AddressSpec::Network("2001:db8:2::/48".into()),
            ..opnrs_pf::OneToOneNat::default()
        }],
        ..NatConfig::default()
    };
    assert_has_issue(
        &v6.validate(),
        "nat.one_to_one[0].target",
        "prefix_length_mismatch",
    );

    // Host and network aliases are resolved for prefix and family checks.
    let host_alias = FirewallConfig {
        aliases: vec![alias("HOSTS", AliasKind::Host, &["10.0.0.5"])],
        ..FirewallConfig::default()
    };
    let mut alias_rule = opnrs_pf::OneToOneNat {
        id: Id::parse("o3").unwrap(),
        source: AddressSpec::Alias("HOSTS".into()),
        target: AddressSpec::Network("203.0.113.0/24".into()),
        ..opnrs_pf::OneToOneNat::default()
    };
    assert_has_issue(
        &FirewallConfig {
            aliases: host_alias.aliases.clone(),
            ..FirewallConfig::default()
        }
        .validate_with_nat(&NatConfig {
            one_to_one: vec![alias_rule.clone()],
            ..NatConfig::default()
        }),
        "nat.one_to_one[0].target",
        "prefix_length_mismatch",
    );
    alias_rule.target = AddressSpec::Network("2001:db8::/64".into());
    assert_has_issue(
        &FirewallConfig {
            aliases: host_alias.aliases,
            ..FirewallConfig::default()
        }
        .validate_with_nat(&NatConfig {
            one_to_one: vec![alias_rule],
            ..NatConfig::default()
        }),
        "nat.one_to_one[0].target",
        "address_family_mismatch",
    );
}

#[test]
fn nptv6_prefix_invariants_are_validated() {
    let base = opnrs_pf::Nptv6Rule {
        id: Id::parse("n1").unwrap(),
        internal: AddressSpec::Network("2001:db8:1::/64".into()),
        external: AddressSpec::Network("2001:db8:2::/64".into()),
        ..opnrs_pf::Nptv6Rule::default()
    };
    let mk = |rule| NatConfig {
        nptv6: vec![rule],
        ..NatConfig::default()
    };
    assert_valid(&mk(base.clone()).validate());

    let mut mismatch = base.clone();
    mismatch.external = AddressSpec::Network("2001:db8:2::/48".into());
    assert_has_issue(
        &mk(mismatch).validate(),
        "nat.nptv6[0].external",
        "prefix_length_mismatch",
    );

    let mut too_long = base.clone();
    too_long.internal = AddressSpec::Network("2001:db8:1::/96".into());
    too_long.external = AddressSpec::Network("2001:db8:2::/96".into());
    assert_has_issue(
        &mk(too_long).validate(),
        "nat.nptv6[0].internal",
        "invalid_prefix",
    );

    for bad in ["::/64", "::1/128", "ff02::/64"] {
        let mut rule = base.clone();
        rule.internal = AddressSpec::Network(bad.into());
        rule.external = AddressSpec::Network("2001:db8:2::/64".into());
        assert_has_issue(
            &mk(rule).validate(),
            "nat.nptv6[0].internal",
            "invalid_address",
        );
    }

    let cfg = FirewallConfig {
        aliases: vec![alias(
            "MIXED",
            AliasKind::Network,
            &["2001:db8:1::/64", "2001:db8:2::/48"],
        )],
        ..FirewallConfig::default()
    };
    let mut aliased = base;
    aliased.internal = AddressSpec::Alias("MIXED".into());
    assert_has_issue(
        &cfg.validate_with_nat(&mk(aliased)),
        "nat.nptv6[0].internal",
        "prefix_length_mismatch",
    );
}

#[test]
fn outbound_invalid_interface() {
    for bad in ["", "EM1", "em-1"] {
        let mut o = ob();
        o.interface = bad.into();
        assert_has_issue(
            &nat_with_ob(o).validate(),
            "nat.outbound[0].interface",
            "invalid_interface",
        );
    }
}

#[test]
fn outbound_duplicate_ids() {
    let mut a = ob();
    a.id = Id::parse("same").unwrap();
    let mut b = ob();
    b.id = Id::parse("same").unwrap();
    let nat = NatConfig {
        port_forwards: vec![],
        outbound: vec![a, b],
        ..NatConfig::default()
    };
    assert_has_issue(&nat.validate(), "nat.outbound[1].id", "duplicate_id");
}

#[test]
fn outbound_protocol_restrictions() {
    for proto in [
        Protocol::Any,
        Protocol::Tcp,
        Protocol::Udp,
        Protocol::TcpUdp,
    ] {
        let mut o = ob();
        o.protocol = proto;
        assert_valid(&nat_with_ob(o).validate());
    }
    for proto in [
        Protocol::Icmp,
        Protocol::Icmp6,
        Protocol::Gre,
        Protocol::Esp,
        Protocol::Ah,
    ] {
        let mut o = ob();
        o.protocol = proto;
        assert_has_issue(
            &nat_with_ob(o).validate(),
            "nat.outbound[0].protocol",
            "invalid_protocol",
        );
    }
}

#[test]
fn outbound_ports_require_tcp_or_udp_protocol() {
    for proto in [Protocol::Any, Protocol::Icmp, Protocol::Gre] {
        let mut o = ob();
        o.protocol = proto;
        o.source = Endpoint::any().with_port(PortSpec::Port(1234));
        assert_has_issue(
            &nat_with_ob(o).validate(),
            "nat.outbound[0].protocol",
            "port_protocol_mismatch",
        );
    }
    for proto in [Protocol::Tcp, Protocol::Udp, Protocol::TcpUdp] {
        let mut o = ob();
        o.protocol = proto;
        o.source = Endpoint::any().with_port(PortSpec::Port(1234));
        o.destination = Endpoint::any().with_port(PortSpec::Range(8000, 8010));
        assert_valid(&nat_with_ob(o).validate());
    }
}

#[test]
fn outbound_endpoint_ports_are_validated() {
    let mut o = ob();
    o.protocol = Protocol::Tcp;
    o.source = Endpoint::any().with_port(PortSpec::Port(0));
    assert_has_issue(
        &nat_with_ob(o).validate(),
        "nat.outbound[0].source.port",
        "invalid_port",
    );

    let mut o = ob();
    o.protocol = Protocol::Tcp;
    o.destination = Endpoint::any().with_port(PortSpec::Range(90, 80));
    assert_has_issue(
        &nat_with_ob(o).validate(),
        "nat.outbound[0].destination.port",
        "invalid_port",
    );

    let mut o = ob();
    o.protocol = Protocol::Tcp;
    o.source = Endpoint::any().with_port(PortSpec::Alias("NOPE".into()));
    assert_has_issue(
        &nat_with_ob(o).validate(),
        "nat.outbound[0].source.port",
        "unknown_alias",
    );
}

#[test]
fn outbound_endpoint_addresses_are_validated() {
    let mut o = ob();
    o.source = Endpoint::address(AddressSpec::Host("bad".into()));
    assert_has_issue(
        &nat_with_ob(o).validate(),
        "nat.outbound[0].source.address",
        "invalid_address",
    );

    let mut o = ob();
    o.destination = Endpoint::address(AddressSpec::Network("10.0.0.1".into()));
    assert_has_issue(
        &nat_with_ob(o).validate(),
        "nat.outbound[0].destination.address",
        "invalid_address",
    );

    let mut o = ob();
    o.family = AddressFamily::Inet;
    o.source = Endpoint::address(AddressSpec::Host("2001:db8::1".into()));
    assert_has_issue(
        &nat_with_ob(o).validate(),
        "nat.outbound[0].source.address",
        "address_family_mismatch",
    );

    let mut o = ob();
    o.family = AddressFamily::Inet6;
    o.destination = Endpoint::address(AddressSpec::Network("10.0.0.0/8".into()));
    assert_has_issue(
        &nat_with_ob(o).validate(),
        "nat.outbound[0].destination.address",
        "address_family_mismatch",
    );

    let mut o = ob();
    o.source = Endpoint::address(AddressSpec::Interface("BAD".into()));
    assert_has_issue(
        &nat_with_ob(o).validate(),
        "nat.outbound[0].source.address",
        "invalid_interface",
    );
}

#[test]
fn outbound_endpoint_aliases_are_resolved_against_firewall() {
    let fw = FirewallConfig {
        aliases: vec![
            alias("LAN_NET", AliasKind::Network, &["10.0.0.0/24"]),
            alias("WEB_PORTS", AliasKind::Port, &["80", "443"]),
            alias("URL_LIST", AliasKind::Url, &["https://example.com/x"]),
        ],
        ..FirewallConfig::default()
    };
    let mut o = ob();
    o.protocol = Protocol::TcpUdp;
    o.source = Endpoint::address(AddressSpec::Alias("LAN_NET".into()))
        .with_port(PortSpec::Alias("WEB_PORTS".into()));
    o.destination = Endpoint::address(AddressSpec::Alias("URL_LIST".into()));
    assert_valid(&nat_with_ob(o).validate_with(&fw));

    let mut o = ob();
    o.source = Endpoint::address(AddressSpec::Alias("LAN_NET".into()));
    assert_has_issue(
        &nat_with_ob(o).validate(),
        "nat.outbound[0].source.address",
        "unknown_alias",
    );

    let mut o = ob();
    o.source = Endpoint::address(AddressSpec::Alias("WEB_PORTS".into()));
    assert_has_issue(
        &nat_with_ob(o).validate_with(&fw),
        "nat.outbound[0].source.address",
        "wrong_alias_kind",
    );
}

#[test]
fn outbound_target_interface_address_validated() {
    for bad in ["", "EM1", "em-1"] {
        let mut o = ob();
        o.target = OutboundTarget::InterfaceAddress(bad.into());
        assert_has_issue(
            &nat_with_ob(o).validate(),
            "nat.outbound[0].target",
            "invalid_interface",
        );
    }
    let mut o = ob();
    o.target = OutboundTarget::InterfaceAddress("em1".into());
    assert_valid(&nat_with_ob(o).validate());
}

#[test]
fn outbound_target_address_rejects_unspecified_and_multicast() {
    let bad = [
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        v4(224, 0, 0, 1),
        v4(239, 255, 255, 250),
        v6("ff02::1"),
        v6("ff00::1"),
    ];
    for ip in bad {
        let mut o = ob();
        o.target = OutboundTarget::Address(ip);
        assert_has_issue(
            &nat_with_ob(o).validate(),
            "nat.outbound[0].target",
            "invalid_address",
        );
    }
    for ip in [
        v4(203, 0, 113, 2),
        v4(192, 0, 2, 1),
        v6("2001:db8::2"),
        v4(255, 255, 255, 255),
    ] {
        let mut o = ob();
        o.target = OutboundTarget::Address(ip);
        assert_valid(&nat_with_ob(o).validate());
    }
}

#[test]
fn outbound_target_address_family_must_match() {
    let mut o = ob();
    o.family = AddressFamily::Inet;
    o.target = OutboundTarget::Address(v6("2001:db8::2"));
    assert_has_issue(
        &nat_with_ob(o).validate(),
        "nat.outbound[0].target",
        "address_family_mismatch",
    );

    let mut o = ob();
    o.family = AddressFamily::Inet6;
    o.target = OutboundTarget::Address(v4(203, 0, 113, 2));
    assert_has_issue(
        &nat_with_ob(o).validate(),
        "nat.outbound[0].target",
        "address_family_mismatch",
    );

    let mut o = ob();
    o.family = AddressFamily::Inet;
    o.target = OutboundTarget::Address(v4(203, 0, 113, 2));
    assert_valid(&nat_with_ob(o).validate());

    let mut o = ob();
    o.family = AddressFamily::Inet6;
    o.target = OutboundTarget::Address(v6("2001:db8::2"));
    assert_valid(&nat_with_ob(o).validate());
}

#[test]
fn outbound_target_alias_checks() {
    let mut o = ob();
    o.target = OutboundTarget::Alias("WAN_IP".into());
    let fw = FirewallConfig {
        aliases: vec![alias("WAN_IP", AliasKind::Host, &["203.0.113.2"])],
        ..FirewallConfig::default()
    };
    assert_valid(&nat_with_ob(o.clone()).validate_with(&fw));

    o.target = OutboundTarget::Alias("MISSING".into());
    assert_has_issue(
        &nat_with_ob(o.clone()).validate_with(&fw),
        "nat.outbound[0].target",
        "unknown_alias",
    );

    let mut o2 = ob();
    o2.target = OutboundTarget::Alias("WEB_PORTS".into());
    let fw2 = FirewallConfig {
        aliases: vec![alias("WEB_PORTS", AliasKind::Port, &["80"])],
        ..FirewallConfig::default()
    };
    assert_has_issue(
        &nat_with_ob(o2).validate_with(&fw2),
        "nat.outbound[0].target",
        "wrong_alias_kind",
    );

    let mut o3 = ob();
    o3.target = OutboundTarget::Alias("OFF".into());
    let mut off = alias("OFF", AliasKind::Host, &["203.0.113.2"]);
    off.enabled = false;
    let fw3 = FirewallConfig {
        aliases: vec![off],
        ..FirewallConfig::default()
    };
    assert_has_issue(
        &nat_with_ob(o3).validate_with(&fw3),
        "nat.outbound[0].target",
        "alias_disabled",
    );
}

#[test]
fn outbound_static_port_and_disabled_rule_are_valid() {
    let mut o = ob();
    o.protocol = Protocol::TcpUdp;
    o.static_port = true;
    assert_valid(&nat_with_ob(o.clone()).validate());

    o.enabled = false;
    assert_valid(&nat_with_ob(o).validate());
}

#[test]
fn outbound_description_constraints() {
    let mut o = ob();
    o.description = "q".repeat(257);
    assert_has_issue(
        &nat_with_ob(o).validate(),
        "nat.outbound[0].description",
        "description_too_long",
    );

    let mut o = ob();
    o.description = "bell\u{7}".into();
    assert_has_issue(
        &nat_with_ob(o).validate(),
        "nat.outbound[0].description",
        "description_invalid_chars",
    );
}

// ---------------------------------------------------------------------------
// Combined validation entry points
// ---------------------------------------------------------------------------

#[test]
fn nat_validate_ignores_aliases_without_firewall() {
    let mut p = pf();
    p.source = AddressSpec::Alias("LAN_NET".into());
    let nat = nat_with_pf(p);
    assert_has_issue(
        &nat.validate(),
        "nat.port_forwards[0].source",
        "unknown_alias",
    );
}

#[test]
fn firewall_validate_does_not_see_nat_issues() {
    let fw = FirewallConfig::default();
    assert_valid(&fw.validate());
    assert_valid(&fw.validate_with_nat(&NatConfig::default()));
}

#[test]
fn firewall_validate_with_nat_combines_issues() {
    let mut fw = FirewallConfig {
        rules: vec![FilterRule {
            id: Id::parse("r1").unwrap(),
            interface: "em0".into(),
            ..FilterRule::default()
        }],
        ..FirewallConfig::default()
    };
    fw.settings.limit_states = Some(0);

    let mut p = pf();
    p.destination_port = 0;
    let mut o = ob();
    o.target = OutboundTarget::InterfaceAddress("BAD".into());
    let nat = NatConfig {
        port_forwards: vec![p],
        outbound: vec![o],
        ..NatConfig::default()
    };

    let report = fw.validate_with_nat(&nat);
    assert_has_issue(&report, "settings.limit_states", "invalid_limit");
    assert_has_issue(
        &report,
        "nat.port_forwards[0].destination_port",
        "invalid_port",
    );
    assert_has_issue(&report, "nat.outbound[0].target", "invalid_interface");
}

#[test]
fn validate_firewall_function_matches_methods() {
    let mut fw = FirewallConfig::default();
    fw.aliases
        .push(alias("LAN_NET", AliasKind::Network, &["10.0.0.0/24"]));
    let mut p = pf();
    p.source = AddressSpec::Alias("LAN_NET".into());
    let nat = nat_with_pf(p);
    let report = validate_firewall(&fw, &nat);
    assert_valid(&report);
    assert_eq!(report, fw.validate_with_nat(&nat));
    assert_eq!(nat.validate_with(&fw), report);
}

#[test]
fn validate_firewall_cross_checks_all_sections() {
    let fw = FirewallConfig {
        aliases: vec![alias("BROKEN", AliasKind::Port, &["0"])],
        rules: vec![FilterRule {
            id: Id::parse("r1").unwrap(),
            interface: "BAD".into(),
            action: opnrs_pf::Action::Block,
            state: opnrs_pf::StateMode::None,
            ..FilterRule::default()
        }],
        ..FirewallConfig::default()
    };
    let mut p = pf();
    p.source = AddressSpec::Alias("NOPE".into());
    let nat = nat_with_pf(p);
    let report = validate_firewall(&fw, &nat);
    assert!(report.has_errors());
    assert_has_issue(&report, "aliases[0].content[0]", "invalid_alias_entry");
    assert_has_issue(&report, "rules[0].interface", "invalid_interface");
    assert_has_issue(&report, "nat.port_forwards[0].source", "unknown_alias");
}
