use opnrs_core::{Id, Severity};
use opnrs_services::dhcp::DhcpLease;
use opnrs_services::dns::{
    parse_dns_feed, render_unbound_blocklist, render_unbound_conf, render_unbound_leases,
    render_unbound_leases_for_domain, unbound_blocklist_needed, DnsBlocklist,
    DnsBlocklistSubscription, DnsConfig, DnsFeedFormat, DnsForwarder, DnsRecordType,
    DomainOverride, HostOverride,
};

fn id(s: &str) -> Id {
    Id::parse(s).unwrap()
}

fn host(
    id_s: &str,
    hostname: &str,
    domain: &str,
    record_type: DnsRecordType,
    value: &str,
) -> HostOverride {
    HostOverride {
        id: id(id_s),
        hostname: hostname.to_string(),
        domain: domain.to_string(),
        record_type,
        value: value.to_string(),
        description: String::new(),
    }
}

fn domain_override(id_s: &str, domain: &str, servers: &[&str]) -> DomainOverride {
    DomainOverride {
        id: id(id_s),
        domain: domain.to_string(),
        servers: servers.iter().map(|s| s.parse().unwrap()).collect(),
        description: String::new(),
    }
}

fn valid_config() -> DnsConfig {
    DnsConfig {
        enabled: true,
        interfaces: vec!["192.168.1.1".parse().unwrap()],
        access_control: vec!["192.168.1.0/24".to_string()],
        ..Default::default()
    }
}

fn codes(cfg: &DnsConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn has(cfg: &DnsConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn defaults_and_partial_toml() {
    let cfg: DnsConfig = toml::from_str("enabled = true").unwrap();
    assert!(cfg.enabled);
    assert_eq!(cfg.port, 53);
    assert!(cfg.interfaces.is_empty());
    assert!(cfg.access_control.is_empty());
    assert!(cfg.dnssec);
    assert!(cfg.harden);
    assert!(cfg.hide_identity);
    assert!(cfg.hide_version);
    assert!(cfg.prefetch);
    assert!(cfg.qname_minimisation);
    assert_eq!(cfg.num_threads, 1);
    assert_eq!(cfg.msg_cache_size, 4_194_304);
    assert_eq!(cfg.rrset_cache_size, 1_048_576);
    assert_eq!(cfg.cache_min_ttl, 0);
    assert_eq!(cfg.cache_max_ttl, 86400);
    assert!(cfg.forwarders.is_empty());
    assert!(cfg.host_overrides.is_empty());
    assert!(cfg.domain_overrides.is_empty());
    assert!(cfg.validate().is_valid());
    assert_eq!(
        DnsConfig::default(),
        toml::from_str::<DnsConfig>("").unwrap()
    );
}

#[test]
fn nested_partial_toml_and_enum_names() {
    let cfg: DnsConfig = toml::from_str(
        r#"
enabled = true
[[forwarders]]
address = "1.1.1.1"

[[host_overrides]]
id = "h1"
hostname = "printer"
domain = "home.lan"
record_type = "a"
value = "192.168.1.10"

[[host_overrides]]
id = "h2"
hostname = "printer6"
domain = "home.lan"
record_type = "aaaa"
value = "2001:db8::10"

[[domain_overrides]]
id = "d1"
domain = "corp.example"
servers = ["10.0.0.53"]
"#,
    )
    .unwrap();
    assert_eq!(cfg.forwarders[0].port, None);
    assert_eq!(cfg.host_overrides[0].description, "");
    assert_eq!(cfg.host_overrides[0].record_type, DnsRecordType::A);
    assert_eq!(cfg.host_overrides[1].record_type, DnsRecordType::Aaaa);
    assert_eq!(cfg.domain_overrides[0].description, "");
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    let json = serde_json::to_value(DnsRecordType::Aaaa).unwrap();
    assert_eq!(json, serde_json::json!("aaaa"));
    let json = serde_json::to_value(DnsRecordType::A).unwrap();
    assert_eq!(json, serde_json::json!("a"));
}

#[test]
fn full_roundtrip() {
    let cfg = rich_config();
    let text = toml::to_string(&cfg).unwrap();
    let back: DnsConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: DnsConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

fn rich_config() -> DnsConfig {
    DnsConfig {
        enabled: true,
        port: 53,
        interfaces: vec!["192.168.1.1".parse().unwrap()],
        access_control: vec!["192.168.1.0/24".to_string(), "fd00::/8".to_string()],
        dnssec: true,
        harden: true,
        hide_identity: true,
        hide_version: true,
        prefetch: true,
        qname_minimisation: true,
        num_threads: 1,
        msg_cache_size: 4_194_304,
        rrset_cache_size: 1_048_576,
        cache_min_ttl: 0,
        cache_max_ttl: 86400,
        forwarders: vec![
            DnsForwarder {
                address: "1.1.1.1".parse().unwrap(),
                port: None,
            },
            DnsForwarder {
                address: "9.9.9.9".parse().unwrap(),
                port: Some(5353),
            },
            DnsForwarder {
                address: "2606:4700:4700::1111".parse().unwrap(),
                port: Some(53),
            },
            DnsForwarder {
                address: "8.8.8.8".parse().unwrap(),
                port: Some(853),
            },
        ],
        host_overrides: vec![
            host(
                "h1",
                "printer",
                "home.lan",
                DnsRecordType::A,
                "192.168.1.10",
            ),
            host("h2", "nas", "home.lan", DnsRecordType::A, "192.168.1.11"),
            host(
                "h3",
                "v6",
                "corp.example",
                DnsRecordType::Aaaa,
                "2001:db8::10",
            ),
        ],
        domain_overrides: vec![
            domain_override("d1", "corp.example", &["10.0.0.53", "10.0.0.54"]),
            domain_override("d2", "internal.lan", &["192.168.1.53"]),
        ],
        tls_upstream: false,
        dns64_prefix: None,
        blocklists: vec![],
        subscriptions: vec![],
        register_dhcp_leases: false,
        local_domain: None,
    }
}

#[test]
fn rich_config_is_valid() {
    let report = rich_config().validate();
    assert!(report.is_valid(), "{report:?}");
    assert!(report.issues().is_empty());
}

#[test]
fn port_validation() {
    let mut cfg = valid_config();
    cfg.port = 0;
    assert!(has(&cfg, "port", "invalid_port"));
}

#[test]
fn interface_validation() {
    let mut cfg = valid_config();
    for bad in ["0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255"] {
        cfg.interfaces = vec![bad.parse().unwrap()];
        assert!(
            has(&cfg, "interfaces[0]", "invalid_ip"),
            "expected invalid_ip for {bad}"
        );
    }
    cfg.interfaces = vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
    assert!(cfg.validate().is_valid());
    cfg.interfaces.push("127.0.0.1".parse().unwrap());
    assert!(has(&cfg, "interfaces[2]", "duplicate_interface"));
}

#[test]
fn access_control_validation() {
    let mut cfg = valid_config();
    for bad in [
        "",
        "nope",
        "192.168.1.0/33",
        "192.168.1.1",
        "1.2.3.4/-1",
        "fd00::/129",
    ] {
        cfg.access_control = vec![bad.to_string()];
        assert!(
            has(&cfg, "access_control[0]", "invalid_cidr"),
            "expected invalid_cidr for {bad:?}"
        );
    }
    for good in [
        "0.0.0.0/0",
        "192.168.1.0/24",
        "2001:db8::/32",
        "::/0",
        "10.20.30.40/32",
    ] {
        cfg.access_control = vec![good.to_string()];
        assert!(cfg.validate().is_valid(), "expected valid CIDR {good:?}");
    }
    cfg.access_control = vec!["10.0.0.0/8".to_string(), "10.0.0.0/8".to_string()];
    assert!(has(&cfg, "access_control[1]", "duplicate_cidr"));
}

#[test]
fn threads_and_cache_bounds() {
    for bad in [0u8, 33, 255] {
        let mut cfg = valid_config();
        cfg.num_threads = bad;
        assert!(has(&cfg, "num_threads", "invalid_num_threads"));
    }
    for good in [1u8, 4, 32] {
        let mut cfg = valid_config();
        cfg.num_threads = good;
        assert!(cfg.validate().is_valid());
    }

    let mut cfg = valid_config();
    cfg.msg_cache_size = 4095;
    assert!(has(&cfg, "msg_cache_size", "cache_too_small"));
    cfg.msg_cache_size = 4096;
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.rrset_cache_size = 4095;
    assert!(has(&cfg, "rrset_cache_size", "cache_too_small"));
    cfg.rrset_cache_size = 4096;
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.cache_min_ttl = 100;
    cfg.cache_max_ttl = 50;
    assert!(has(&cfg, "cache_min_ttl", "ttl_order"));
    cfg.cache_min_ttl = 50;
    assert!(cfg.validate().is_valid());
}

#[test]
fn forwarder_validation() {
    for bad in ["0.0.0.0", "::", "224.0.0.1", "ff02::1"] {
        let mut cfg = valid_config();
        cfg.forwarders = vec![DnsForwarder {
            address: bad.parse().unwrap(),
            port: None,
        }];
        assert!(
            has(&cfg, "forwarders[0].address", "invalid_ip"),
            "expected invalid_ip for {bad}"
        );
    }

    let mut cfg = valid_config();
    cfg.forwarders = vec![DnsForwarder {
        address: "1.1.1.1".parse().unwrap(),
        port: Some(0),
    }];
    assert!(has(&cfg, "forwarders[0].port", "invalid_port"));

    // Same address with same effective port.
    cfg.forwarders = vec![
        DnsForwarder {
            address: "1.1.1.1".parse().unwrap(),
            port: None,
        },
        DnsForwarder {
            address: "1.1.1.1".parse().unwrap(),
            port: None,
        },
    ];
    assert!(has(&cfg, "forwarders[1]", "duplicate_forwarder"));

    cfg.forwarders = vec![
        DnsForwarder {
            address: "1.1.1.1".parse().unwrap(),
            port: None,
        },
        DnsForwarder {
            address: "1.1.1.1".parse().unwrap(),
            port: Some(53),
        },
    ];
    assert!(has(&cfg, "forwarders[1]", "duplicate_forwarder"));

    cfg.forwarders = vec![
        DnsForwarder {
            address: "1.1.1.1".parse().unwrap(),
            port: None,
        },
        DnsForwarder {
            address: "1.1.1.1".parse().unwrap(),
            port: Some(5353),
        },
    ];
    assert!(cfg.validate().is_valid());

    cfg.forwarders = vec![DnsForwarder {
        address: "127.0.0.1".parse().unwrap(),
        port: Some(5353),
    }];
    assert!(cfg.validate().is_valid());
}

#[test]
fn host_override_identity_and_names() {
    let mut cfg = valid_config();
    cfg.host_overrides = vec![
        host(
            "h1",
            "printer",
            "home.lan",
            DnsRecordType::A,
            "192.168.1.10",
        ),
        host("h1", "nas", "home.lan", DnsRecordType::A, "192.168.1.11"),
    ];
    assert!(has(&cfg, "host_overrides[1].id", "duplicate_id"));

    for bad in ["", "*", "a.b", "-a", "a-", "a b", "x".repeat(64).as_str()] {
        let mut cfg = valid_config();
        cfg.host_overrides = vec![host(
            "h1",
            bad,
            "home.lan",
            DnsRecordType::A,
            "192.168.1.10",
        )];
        assert!(
            has(&cfg, "host_overrides[0].hostname", "invalid_hostname"),
            "expected invalid_hostname for {bad:?}"
        );
    }

    for bad in [
        "",
        ".",
        "home.lan.",
        "-bad.lan",
        "a..b",
        "a b",
        "example.com..",
    ] {
        let mut cfg = valid_config();
        cfg.host_overrides = vec![host("h1", "printer", bad, DnsRecordType::A, "192.168.1.10")];
        assert!(
            has(&cfg, "host_overrides[0].domain", "invalid_domain"),
            "expected invalid_domain for {bad:?}"
        );
    }
    let mut cfg = valid_config();
    cfg.host_overrides = vec![host(
        "h1",
        "printer",
        "home.lan",
        DnsRecordType::A,
        "192.168.1.10",
    )];
    assert!(cfg.validate().is_valid());
}

#[test]
fn host_override_values() {
    let bad_a = [
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "2001:db8::1",
        "1.2.3",
        "not-ip",
    ];
    for bad in bad_a {
        let mut cfg = valid_config();
        cfg.host_overrides = vec![host("h1", "printer", "home.lan", DnsRecordType::A, bad)];
        assert!(
            has(&cfg, "host_overrides[0].value", "invalid_value"),
            "expected invalid_value for A {bad:?}"
        );
    }
    let bad_aaaa = ["::", "ff02::1", "192.168.1.10", "not-ip"];
    for bad in bad_aaaa {
        let mut cfg = valid_config();
        cfg.host_overrides = vec![host("h1", "printer", "home.lan", DnsRecordType::Aaaa, bad)];
        assert!(
            has(&cfg, "host_overrides[0].value", "invalid_value"),
            "expected invalid_value for AAAA {bad:?}"
        );
    }
    let mut cfg = valid_config();
    cfg.host_overrides = vec![
        host(
            "h1",
            "printer",
            "home.lan",
            DnsRecordType::A,
            "192.168.1.10",
        ),
        host("h2", "v6", "home.lan", DnsRecordType::Aaaa, "2001:0db8::1"),
    ];
    assert!(cfg.validate().is_valid());
}

#[test]
fn host_override_duplicates_and_description() {
    // duplicate (hostname, domain)
    let mut cfg = valid_config();
    cfg.host_overrides = vec![
        host(
            "h1",
            "printer",
            "home.lan",
            DnsRecordType::A,
            "192.168.1.10",
        ),
        host(
            "h2",
            "PRINTER",
            "Home.LAN",
            DnsRecordType::A,
            "192.168.1.11",
        ),
    ];
    assert!(has(
        &cfg,
        "host_overrides[1].hostname",
        "duplicate_host_override"
    ));

    // duplicate value across different names
    let mut cfg = valid_config();
    cfg.host_overrides = vec![
        host(
            "h1",
            "printer",
            "home.lan",
            DnsRecordType::A,
            "192.168.1.10",
        ),
        host("h2", "nas", "home.lan", DnsRecordType::A, "192.168.1.10"),
    ];
    assert!(has(&cfg, "host_overrides[1].value", "duplicate_value"));

    // duplicate IPv6 value in a non-canonical spelling
    let mut cfg = valid_config();
    cfg.host_overrides = vec![
        host("h1", "a", "home.lan", DnsRecordType::Aaaa, "2001:db8::1"),
        host(
            "h2",
            "b",
            "home.lan",
            DnsRecordType::Aaaa,
            "2001:0db8:0:0::1",
        ),
    ];
    assert!(has(&cfg, "host_overrides[1].value", "duplicate_value"));

    // description
    let mut cfg = valid_config();
    cfg.host_overrides = vec![host(
        "h1",
        "printer",
        "home.lan",
        DnsRecordType::A,
        "192.168.1.10",
    )];
    cfg.host_overrides[0].description = "x".repeat(129);
    assert!(has(
        &cfg,
        "host_overrides[0].description",
        "invalid_description"
    ));
    cfg.host_overrides[0].description = "fine".to_string();
    assert!(cfg.validate().is_valid());

    // same hostname in different domains is fine
    let mut cfg = valid_config();
    cfg.host_overrides = vec![
        host(
            "h1",
            "printer",
            "home.lan",
            DnsRecordType::A,
            "192.168.1.10",
        ),
        host(
            "h2",
            "printer",
            "other.lan",
            DnsRecordType::A,
            "192.168.1.11",
        ),
    ];
    assert!(cfg.validate().is_valid());
}

#[test]
fn domain_override_validation() {
    let mut cfg = valid_config();
    cfg.domain_overrides = vec![
        domain_override("d1", "corp.example", &["10.0.0.53"]),
        domain_override("d1", "other.example", &["10.0.0.54"]),
    ];
    assert!(has(&cfg, "domain_overrides[1].id", "duplicate_id"));

    for bad in [".", "", "corp.example.", "-a.example", "a..b", "a b"] {
        let mut cfg = valid_config();
        cfg.domain_overrides = vec![domain_override("d1", bad, &["10.0.0.53"])];
        assert!(
            has(&cfg, "domain_overrides[0].domain", "invalid_domain"),
            "expected invalid_domain for {bad:?}"
        );
    }

    let mut cfg = valid_config();
    cfg.domain_overrides = vec![
        domain_override("d1", "corp.example", &["10.0.0.53"]),
        domain_override("d2", "CORP.EXAMPLE", &["10.0.0.54"]),
    ];
    assert!(has(&cfg, "domain_overrides[1].domain", "duplicate_domain"));

    cfg.domain_overrides = vec![domain_override("d1", "corp.example", &[])];
    assert!(has(&cfg, "domain_overrides[0].servers", "servers_required"));

    for bad in ["0.0.0.0", "::", "224.0.0.1", "ff02::1"] {
        let mut cfg = valid_config();
        cfg.domain_overrides = vec![domain_override("d1", "corp.example", &[bad])];
        assert!(
            has(&cfg, "domain_overrides[0].servers[0]", "invalid_ip"),
            "expected invalid_ip for {bad}"
        );
    }

    let mut cfg = valid_config();
    cfg.domain_overrides = vec![domain_override(
        "d1",
        "corp.example",
        &["10.0.0.53", "10.0.0.53"],
    )];
    assert!(has(
        &cfg,
        "domain_overrides[0].servers[1]",
        "duplicate_server"
    ));

    cfg.domain_overrides[0].servers = vec!["10.0.0.53".parse().unwrap()];
    cfg.domain_overrides[0].description = "x".repeat(129);
    assert!(has(
        &cfg,
        "domain_overrides[0].description",
        "invalid_description"
    ));
    cfg.domain_overrides[0].description = "ok".to_string();
    assert!(cfg.validate().is_valid());
}

#[test]
fn render_rich_config_exact() {
    let cfg = rich_config();
    let expected = "\
# Managed by opnrs - do not edit
server:
    chroot: \"/var/unbound\"
    verbosity: 0
    interface: 192.168.1.1
    port: 53
    do-ip4: yes
    do-ip6: yes
    do-udp: yes
    do-tcp: yes
    private-address: 10.0.0.0/8
    private-address: 172.16.0.0/12
    private-address: 192.168.0.0/16
    private-address: 169.254.0.0/16
    private-address: 127.0.0.0/8
    private-address: 100.64.0.0/10
    private-address: fc00::/7
    private-address: fe80::/10
    private-address: ::1/128
    private-address: ::/128
    private-address: ::ffff:0:0/96
    access-control: 192.168.1.0/24 allow
    access-control: fd00::/8 allow
    hide-identity: yes
    hide-version: yes
    harden-glue: yes
    harden-dnssec-stripped: yes
    harden-below-nxdomain: yes
    qname-minimisation: yes
    auto-trust-anchor-file: \"/var/unbound/db/root.key\"
    prefetch: yes
    num-threads: 1
    msg-cache-size: 4194304
    rrset-cache-size: 1048576
    cache-min-ttl: 0
    cache-max-ttl: 86400
    local-zone: \"home.lan.\" static
    local-zone: \"corp.example.\" static
    local-data: \"printer.home.lan. IN A 192.168.1.10\"
    local-data-ptr: \"192.168.1.10 printer.home.lan.\"
    local-data: \"nas.home.lan. IN A 192.168.1.11\"
    local-data-ptr: \"192.168.1.11 nas.home.lan.\"
    local-data: \"v6.corp.example. IN AAAA 2001:db8::10\"
    local-data-ptr: \"2001:db8::10 v6.corp.example.\"

forward-zone:
    name: \".\"
    forward-addr: 1.1.1.1
    forward-addr: 9.9.9.9@5353
    forward-addr: 2606:4700:4700::1111
    forward-addr: 8.8.8.8@853

stub-zone:
    name: \"corp.example.\"
    stub-addr: 10.0.0.53
    stub-addr: 10.0.0.54

stub-zone:
    name: \"internal.lan.\"
    stub-addr: 192.168.1.53
";
    assert_eq!(cfg.render(), expected);
    assert_eq!(cfg.render_unbound_conf(), expected);
    assert_eq!(render_unbound_conf(&cfg), expected);
}

#[test]
fn render_defaults_and_fallback_interfaces() {
    let expected = "\
# Managed by opnrs - do not edit
server:
    chroot: \"/var/unbound\"
    verbosity: 0
    interface: 127.0.0.1
    interface: ::1
    port: 53
    do-ip4: yes
    do-ip6: yes
    do-udp: yes
    do-tcp: yes
    private-address: 10.0.0.0/8
    private-address: 172.16.0.0/12
    private-address: 192.168.0.0/16
    private-address: 169.254.0.0/16
    private-address: 127.0.0.0/8
    private-address: 100.64.0.0/10
    private-address: fc00::/7
    private-address: fe80::/10
    private-address: ::1/128
    private-address: ::/128
    private-address: ::ffff:0:0/96
    hide-identity: yes
    hide-version: yes
    harden-glue: yes
    harden-dnssec-stripped: yes
    harden-below-nxdomain: yes
    qname-minimisation: yes
    auto-trust-anchor-file: \"/var/unbound/db/root.key\"
    prefetch: yes
    num-threads: 1
    msg-cache-size: 4194304
    rrset-cache-size: 1048576
    cache-min-ttl: 0
    cache-max-ttl: 86400
";
    assert_eq!(DnsConfig::default().render(), expected);
    let disabled = DnsConfig {
        enabled: false,
        ..Default::default()
    };
    assert_eq!(disabled.render(), expected);
}

#[test]
fn render_flags_off_and_no_forward_or_stub() {
    let cfg = DnsConfig {
        enabled: false,
        port: 5353,
        interfaces: vec!["10.0.0.1".parse().unwrap(), "fd00::1".parse().unwrap()],
        access_control: vec![],
        dnssec: false,
        harden: false,
        hide_identity: false,
        hide_version: false,
        prefetch: false,
        qname_minimisation: false,
        num_threads: 8,
        msg_cache_size: 8_388_608,
        rrset_cache_size: 2_097_152,
        cache_min_ttl: 30,
        cache_max_ttl: 3600,
        forwarders: vec![],
        host_overrides: vec![],
        domain_overrides: vec![],
        tls_upstream: false,
        dns64_prefix: None,
        blocklists: vec![],
        subscriptions: vec![],
        register_dhcp_leases: false,
        local_domain: None,
    };
    let out = cfg.render();
    assert!(out.contains("    interface: 10.0.0.1\n    interface: fd00::1\n"));
    assert!(out.contains("    port: 5353\n"));
    assert!(out.contains("    hide-identity: no\n    hide-version: no\n"));
    assert!(out.contains(
        "    harden-glue: no\n    harden-dnssec-stripped: no\n    harden-below-nxdomain: no\n"
    ));
    assert!(out.contains(
        "    qname-minimisation: no\n    module-config: \"iterator\"\n    prefetch: no\n"
    ));
    assert!(!out.contains("auto-trust-anchor-file"));
    assert!(out.contains("    num-threads: 8\n"));
    assert!(out.contains("    msg-cache-size: 8388608\n"));
    assert!(out.contains("    rrset-cache-size: 2097152\n"));
    assert!(out.contains("    cache-min-ttl: 30\n    cache-max-ttl: 3600\n"));
    assert!(!out.contains("forward-zone"));
    assert!(!out.contains("stub-zone"));
    assert!(!out.contains("local-zone"));
}

#[test]
fn render_deduplicates_local_zones_in_first_seen_order() {
    let mut cfg = valid_config();
    cfg.host_overrides = vec![
        host("h1", "b", "zeta.lan", DnsRecordType::A, "10.0.0.2"),
        host("h2", "a", "alpha.lan", DnsRecordType::A, "10.0.0.1"),
        host("h3", "c", "zeta.lan", DnsRecordType::A, "10.0.0.3"),
    ];
    let out = cfg.render();
    let zeta = out.find("local-zone: \"zeta.lan.\" static").unwrap();
    let alpha = out.find("local-zone: \"alpha.lan.\" static").unwrap();
    assert!(zeta < alpha);
    assert_eq!(out.matches("local-zone:").count(), 2);
    let first_data = out.find("local-data:").unwrap();
    assert!(alpha < first_data);
}

#[test]
fn render_never_panics_on_invalid_values() {
    let mut cfg = valid_config();
    cfg.host_overrides = vec![host(
        "h1",
        "bad\"host",
        "bad\"domain",
        DnsRecordType::A,
        "not-an-ip",
    )];
    cfg.domain_overrides = vec![domain_override("d1", "corp.example", &["10.0.0.53"])];
    assert!(!cfg.validate().is_valid());
    let out = cfg.render();
    assert!(out.contains("local-data: \"not-an-ip\"") || out.contains("local-data: \"bad"));
    assert!(out.contains("stub-zone:"));
}

#[test]
fn new_depth_fields_defaults_and_partial_toml() {
    let cfg = DnsConfig::default();
    assert!(!cfg.tls_upstream);
    assert_eq!(cfg.dns64_prefix, None);
    assert!(cfg.blocklists.is_empty());
    assert!(!cfg.register_dhcp_leases);

    let parsed: DnsConfig = toml::from_str(
        r#"
tls_upstream = true
register_dhcp_leases = true
dns64_prefix = "64:ff9b::/96"
[[forwarders]]
address = "1.1.1.1"
[[blocklists]]
id = "b1"
name = "ads"
domains = [".ads.example", "tracker.example"]
"#,
    )
    .unwrap();
    assert!(parsed.tls_upstream);
    assert!(parsed.register_dhcp_leases);
    assert_eq!(parsed.dns64_prefix.unwrap().to_string(), "64:ff9b::/96");
    assert!(parsed.blocklists[0].enabled);
    assert!(parsed.validate().is_valid(), "{:?}", parsed.validate());
}

#[test]
fn tls_upstream_validation_and_render() {
    let mut cfg = valid_config();
    cfg.tls_upstream = true;
    assert!(has(&cfg, "tls_upstream", "forwarders_required"));

    cfg.forwarders = vec![
        DnsForwarder {
            address: "1.1.1.1".parse().unwrap(),
            port: None,
        },
        DnsForwarder {
            address: "9.9.9.9".parse().unwrap(),
            port: Some(8853),
        },
        DnsForwarder {
            address: "2606:4700:4700::1111".parse().unwrap(),
            port: None,
        },
    ];
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let out = cfg.render();
    assert!(out.contains("    tls-cert-bundle: \"/etc/ssl/cert.pem\"\n"));
    assert!(out.contains("forward-zone:\n    name: \".\"\n    forward-tls-upstream: yes\n"));
    assert!(out.contains("    forward-addr: 1.1.1.1@853\n"));
    assert!(out.contains("    forward-addr: 9.9.9.9@8853\n"));
    assert!(out.contains("    forward-addr: 2606:4700:4700::1111@853\n"));
    assert!(!out.contains("forward-addr: 1.1.1.1\n"));

    // Default port validation resolves to 853 under TLS.
    cfg.forwarders = vec![
        DnsForwarder {
            address: "1.1.1.1".parse().unwrap(),
            port: None,
        },
        DnsForwarder {
            address: "1.1.1.1".parse().unwrap(),
            port: Some(853),
        },
    ];
    assert!(has(&cfg, "forwarders[1]", "duplicate_forwarder"));

    // Without TLS the old port-53 default and rendering are unchanged.
    let mut plain = valid_config();
    plain.forwarders = vec![
        DnsForwarder {
            address: "1.1.1.1".parse().unwrap(),
            port: None,
        },
        DnsForwarder {
            address: "1.1.1.1".parse().unwrap(),
            port: Some(53),
        },
    ];
    assert!(has(&plain, "forwarders[1]", "duplicate_forwarder"));
    let out = plain.render();
    assert!(!out.contains("forward-tls-upstream"));
    assert!(!out.contains("tls-cert-bundle"));
    assert!(out.contains("    forward-addr: 1.1.1.1\n"));
}

#[test]
fn dns64_validation_and_module_config() {
    let mut cfg = valid_config();
    cfg.dns64_prefix = Some("64:ff9b::/96".parse().unwrap());
    assert!(cfg.validate().is_valid());
    let out = cfg.render();
    assert!(out.contains("    auto-trust-anchor-file: \"/var/unbound/db/root.key\"\n"));
    assert!(out.contains("    module-config: \"dns64 validator iterator\"\n"));
    assert!(out.contains("    dns64-prefix: 64:ff9b::/96\n"));
    assert_eq!(out.matches("module-config:").count(), 1);

    let mut cfg = valid_config();
    cfg.dnssec = false;
    cfg.dns64_prefix = Some("64:ff9b:1::/64".parse().unwrap());
    assert!(cfg.validate().is_valid());
    let out = cfg.render();
    assert!(!out.contains("auto-trust-anchor-file"));
    assert!(out.contains("    module-config: \"dns64 iterator\"\n"));
    assert!(out.contains("    dns64-prefix: 64:ff9b:1::/64\n"));
    assert!(!out.contains("validator"));

    let mut cfg = valid_config();
    cfg.dns64_prefix = Some("2001:db8::/120".parse().unwrap());
    assert!(has(&cfg, "dns64_prefix", "invalid_dns64_prefix"));
    cfg.dns64_prefix = Some("2001:db8::/97".parse().unwrap());
    assert!(has(&cfg, "dns64_prefix", "invalid_dns64_prefix"));
    cfg.dns64_prefix = Some("2001:db8::/96".parse().unwrap());
    assert!(cfg.validate().is_valid());
}

#[test]
fn blocklist_validation_needed_and_render() {
    let mut cfg = valid_config();
    assert!(!unbound_blocklist_needed(&cfg));
    assert!(!cfg.render().contains("unbound-blocklist.conf"));

    cfg.blocklists = vec![
        DnsBlocklist {
            id: id("b1"),
            name: "Ads".to_string(),
            enabled: true,
            domains: vec![
                ".ads.example".to_string(),
                "tracker.example".to_string(),
                "ADS.EXAMPLE".to_string(),
            ],
        },
        DnsBlocklist {
            id: id("b2"),
            name: "Disabled".to_string(),
            enabled: false,
            domains: vec!["disabled.example".to_string()],
        },
    ];
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    assert!(unbound_blocklist_needed(&cfg));
    let conf = cfg.render();
    assert!(conf.contains("    include: \"/etc/opnrs/unbound-blocklist.conf\"\n"));
    // The include directive must be inside the server: section.
    let include_pos = conf.find("include:").unwrap();
    let forward_pos = conf.find("forward-zone:").unwrap_or(conf.len());
    assert!(include_pos < forward_pos);

    let blocklist = render_unbound_blocklist(&cfg);
    assert_eq!(
        blocklist,
        "# Managed by opnrs - do not edit\n\
local-zone: \"ads.example.\" always_nxdomain\n\
local-zone: \"tracker.example.\" always_nxdomain\n"
    );
    assert!(!blocklist.contains("disabled.example"));
    assert!(!blocklist.contains("ADS.EXAMPLE"));

    // Disabled blocklists or empty domain lists do not require the artifact.
    let mut disabled = cfg.clone();
    for blocklist in &mut disabled.blocklists {
        blocklist.enabled = false;
    }
    assert!(!unbound_blocklist_needed(&disabled));
    assert!(!disabled.render().contains("unbound-blocklist.conf"));
    let mut empty = cfg.clone();
    empty.blocklists = vec![DnsBlocklist {
        id: id("b1"),
        name: "Empty".to_string(),
        enabled: true,
        domains: vec![],
    }];
    assert!(!unbound_blocklist_needed(&empty));

    // Validation of blocklist identities and domains.
    let mut bad = valid_config();
    bad.blocklists = vec![
        DnsBlocklist {
            id: id("b1"),
            name: "Ads".to_string(),
            enabled: true,
            domains: vec!["ads.example".to_string()],
        },
        DnsBlocklist {
            id: id("b1"),
            name: "ads".to_string(),
            enabled: true,
            domains: vec!["other.example".to_string()],
        },
    ];
    assert!(has(&bad, "blocklists[1].id", "duplicate_id"));
    assert!(has(&bad, "blocklists[1].name", "duplicate_name"));

    for invalid in [
        "",
        ".",
        "..",
        "bad domain",
        "example.com.",
        ".example.com.",
        "a..b",
        "-bad.example",
        "*.example.com",
    ] {
        let mut cfg = valid_config();
        cfg.blocklists = vec![DnsBlocklist {
            id: id("b1"),
            name: "Ads".to_string(),
            enabled: true,
            domains: vec![invalid.to_string()],
        }];
        assert!(
            has(&cfg, "blocklists[0].domains[0]", "invalid_domain"),
            "expected invalid_domain for {invalid:?}"
        );
    }

    let mut cfg = valid_config();
    cfg.blocklists = vec![DnsBlocklist {
        id: id("b1"),
        name: "Ads".to_string(),
        enabled: true,
        domains: vec!["ads.example".to_string()],
    }];
    cfg.blocklists[0].name = "x".repeat(129);
    assert!(has(&cfg, "blocklists[0].name", "invalid_name"));
}

#[test]
fn render_unbound_leases_exact_and_skips_invalid() {
    let leases = vec![
        DhcpLease {
            ip: "192.168.1.10".parse().unwrap(),
            mac: Some("aa:bb:cc:dd:ee:ff".to_string()),
            hostname: Some("printer".to_string()),
            state: "active".to_string(),
            starts: Some("4 2026/12/17 10:00:00".to_string()),
            ends: Some("4 2026/12/17 22:00:00".to_string()),
        },
        DhcpLease {
            ip: "192.168.1.11".parse().unwrap(),
            mac: None,
            hostname: Some("nas.home.lan".to_string()),
            state: "active".to_string(),
            starts: None,
            ends: None,
        },
        DhcpLease {
            ip: "192.168.1.12".parse().unwrap(),
            mac: None,
            hostname: None,
            state: "active".to_string(),
            starts: None,
            ends: None,
        },
        DhcpLease {
            ip: "192.168.1.13".parse().unwrap(),
            mac: None,
            hostname: Some("bad host".to_string()),
            state: "active".to_string(),
            starts: None,
            ends: None,
        },
        DhcpLease {
            ip: "0.0.0.0".parse().unwrap(),
            mac: None,
            hostname: Some("zero".to_string()),
            state: "active".to_string(),
            starts: None,
            ends: None,
        },
        DhcpLease {
            ip: "192.168.1.10".parse().unwrap(),
            mac: None,
            hostname: Some("duplicate-ip".to_string()),
            state: "active".to_string(),
            starts: None,
            ends: None,
        },
    ];
    let expected = "\
# Managed by opnrs - do not edit
local-zone: \"printer.lan.\" static
local-data: \"printer.lan. IN A 192.168.1.10\"
local-data-ptr: \"192.168.1.10 printer.lan.\"
";
    assert_eq!(render_unbound_leases(&leases), expected);
    assert_eq!(
        render_unbound_leases(&[]),
        "# Managed by opnrs - do not edit\n"
    );
    assert_eq!(
        render_unbound_leases_for_domain(&leases, Some("Home.LAN.")),
        expected.replace("printer.lan", "printer.home.lan")
    );
    assert_eq!(
        render_unbound_leases_for_domain(&leases, None),
        "# Managed by opnrs - do not edit\n"
    );

    let cfg = DnsConfig {
        local_domain: Some("corp.example".to_string()),
        ..valid_config()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let lease = leases[0].clone();
    let rendered = cfg.render_unbound_leases(&[lease]);
    assert!(rendered.contains("local-data: \"printer.corp.example. IN A 192.168.1.10\"\n"));
    assert!(!rendered.contains("nas.home.lan"));
}

fn subscription(id_s: &str, name: &str, url: &str) -> DnsBlocklistSubscription {
    DnsBlocklistSubscription {
        id: id(id_s),
        name: name.to_string(),
        url: url.to_string(),
        format: DnsFeedFormat::Auto,
        enabled: true,
        refresh_interval_secs: 86400,
        domains: Vec::new(),
        last_synced_at: None,
        last_status: None,
        last_count: 0,
        description: String::new(),
    }
}

#[test]
fn subscription_defaults_serde_and_enum_names() {
    let parsed: DnsConfig = toml::from_str(
        r#"
[[subscriptions]]
id = "ads"
name = "Ads"
url = "https://feeds.example.test/hosts.txt"
"#,
    )
    .unwrap();
    let sub = &parsed.subscriptions[0];
    assert_eq!(sub.format, DnsFeedFormat::Auto);
    assert!(sub.enabled);
    assert_eq!(sub.refresh_interval_secs, 86400);
    assert!(sub.domains.is_empty());
    assert_eq!(sub.last_synced_at, None);
    assert_eq!(sub.last_status, None);
    assert_eq!(sub.last_count, 0);
    assert_eq!(sub.description, "");
    assert!(parsed.validate().is_valid(), "{:?}", parsed.validate());

    for (format, name) in [
        (DnsFeedFormat::Hosts, "hosts"),
        (DnsFeedFormat::Domains, "domains"),
        (DnsFeedFormat::Adblock, "adblock"),
        (DnsFeedFormat::Auto, "auto"),
    ] {
        assert_eq!(
            serde_json::to_value(format).unwrap(),
            serde_json::json!(name)
        );
        assert_eq!(format.as_str(), name);
        let back: DnsFeedFormat = serde_json::from_value(serde_json::json!(name)).unwrap();
        assert_eq!(back, format);
    }
    assert_eq!(DnsFeedFormat::default(), DnsFeedFormat::Auto);

    let parsed: DnsConfig = toml::from_str(
        r#"
[[subscriptions]]
id = "ab"
name = "Adblock"
url = "https://feeds.example.test/list.txt"
format = "adblock"
enabled = false
refresh_interval_secs = 300
domains = ["Ads.Example.", ".tracker.example"]
last_synced_at = 1700000000
last_status = "ok: 2 domains"
last_count = 2
description = "test feed"
"#,
    )
    .unwrap();
    let sub = &parsed.subscriptions[0];
    assert_eq!(sub.format, DnsFeedFormat::Adblock);
    assert!(!sub.enabled);
    assert_eq!(sub.refresh_interval_secs, 300);
    assert_eq!(sub.last_synced_at, Some(1700000000));
    assert_eq!(sub.last_status.as_deref(), Some("ok: 2 domains"));
    assert_eq!(sub.last_count, 2);
    assert!(parsed.validate().is_valid(), "{:?}", parsed.validate());
}

#[test]
fn subscription_validation_checks_identity_url_interval_and_domains() {
    let mut cfg = valid_config();
    cfg.subscriptions = vec![subscription(
        "s1",
        "Threat Feed",
        "https://feeds.example.test/threats.txt",
    )];
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    let mut bad = cfg.clone();
    bad.subscriptions = vec![
        subscription("s1", "Threat Feed", "https://feeds.example.test/a"),
        subscription("s1", "threat feed", "http://feeds.example.test/b"),
    ];
    assert!(has(&bad, "subscriptions[1].id", "duplicate_id"));
    assert!(has(&bad, "subscriptions[1].name", "duplicate_name"));

    for url in [
        "",
        "ftp://feeds.example.test/list.txt",
        "https://",
        "https://bad host/list.txt",
        "https://feeds.example.test/bad\"quote",
        "javascript:alert(1)",
        "http://127.0.0.1/list.txt",
        "http://localhost/list.txt",
        "http://foo.localhost/list.txt",
        "http://local/list.txt",
        "http://printer.local/list.txt",
        "http://10.0.0.1/list.txt",
        "http://172.16.5.5/list.txt",
        "http://192.168.1.1/list.txt",
        "http://169.254.169.254/latest/meta-data",
        "http://0.0.0.0/list.txt",
        "http://224.0.0.1/list.txt",
        "http://[::1]/list.txt",
        "http://[fe80::1]/list.txt",
        "http://[fd00::1]/list.txt",
        "http://[::ffff:127.0.0.1]/list.txt",
        "http://2130706433/list.txt",
        "http://0177.0.0.1/list.txt",
        "http://0x7f000001/list.txt",
    ] {
        let mut cfg = valid_config();
        cfg.subscriptions = vec![subscription("s1", "Feed", url)];
        assert!(
            has(&cfg, "subscriptions[0].url", "invalid_url"),
            "expected invalid_url for {url:?}"
        );
    }

    for interval in [0, 299, 604801, u32::MAX] {
        let mut cfg = valid_config();
        cfg.subscriptions = vec![subscription(
            "s1",
            "Feed",
            "https://feeds.example.test/list.txt",
        )];
        cfg.subscriptions[0].refresh_interval_secs = interval;
        assert!(
            has(
                &cfg,
                "subscriptions[0].refresh_interval_secs",
                "invalid_refresh_interval"
            ),
            "expected invalid_refresh_interval for {interval}"
        );
    }

    let mut bad_name = cfg.clone();
    bad_name.subscriptions = vec![subscription(
        "s1",
        "",
        "https://feeds.example.test/list.txt",
    )];
    assert!(has(&bad_name, "subscriptions[0].name", "invalid_name"));
    bad_name.subscriptions[0].name = "x".repeat(129);
    assert!(has(&bad_name, "subscriptions[0].name", "invalid_name"));
    bad_name.subscriptions[0].name = "bad\nname".to_string();
    assert!(has(&bad_name, "subscriptions[0].name", "invalid_name"));

    let mut bad_desc = cfg.clone();
    bad_desc.subscriptions[0].description = "bad\u{0007}description".to_string();
    assert!(has(
        &bad_desc,
        "subscriptions[0].description",
        "invalid_description"
    ));
    bad_desc.subscriptions[0].description = "x".repeat(129);
    assert!(has(
        &bad_desc,
        "subscriptions[0].description",
        "invalid_description"
    ));

    for domain in [
        "",
        "localhost",
        "foo.localhost",
        "1.2.3.4",
        "*.wild.example",
        "http://url.example",
        "bad domain",
        "a..b",
        "-bad.example",
        "not_a_domain",
    ] {
        let mut cfg = valid_config();
        cfg.subscriptions = vec![subscription(
            "s1",
            "Feed",
            "https://feeds.example.test/list.txt",
        )];
        cfg.subscriptions[0].domains = vec![domain.to_string()];
        assert!(
            has(&cfg, "subscriptions[0].domains[0]", "invalid_domain"),
            "expected invalid_domain for {domain:?}"
        );
    }

    let mut normalized = cfg.clone();
    normalized.subscriptions[0].domains =
        vec!["Ads.Example.".to_string(), ".tracker.example".to_string()];
    assert!(
        normalized.validate().is_valid(),
        "{:?}",
        normalized.validate()
    );

    for good in [
        "https://feeds.example.test/list.txt",
        "http://feeds.example.test/list.txt",
        "https://8.8.8.8/list.txt",
        "https://[2001:4860:4860::8888]/list.txt",
    ] {
        let mut cfg = valid_config();
        cfg.subscriptions = vec![subscription("s1", "Feed", good)];
        assert!(
            cfg.validate().is_valid(),
            "expected valid subscription URL {good}"
        );
    }
}

#[test]
fn parse_dns_feed_formats_comments_normalization_and_deduplication() {
    let hosts = "\
# hosts comment
0.0.0.0 Ads.Example
127.0.0.1 tracker.example.
0.0.0.0 localhost
0.0.0.0 foo.localhost
0.0.0.0 localhost.localdomain
0.0.0.0 broadcast
0.0.0.0 1.2.3.4
0.0.0.0 *.wild.example
0.0.0.0 bad..example
0.0.0.0 http://url.example
0.0.0.0 duplicate.example
0.0.0.0 alias.example sub.example
0.0.0.0 duplicate.example # comment
255.255.255.255 broadcast.example
192.168.1.1 routed.example
:: ads6.example
plain.example # comment
not a plain line
";
    assert_eq!(
        parse_dns_feed(DnsFeedFormat::Hosts, hosts),
        vec![
            "ads.example",
            "tracker.example",
            "duplicate.example",
            "alias.example",
            "sub.example",
            "ads6.example",
            "plain.example",
        ]
    );

    let domains = "\
# comment
Example.COM
.leading.example.
bad domain
not_a_domain
http://evil.example
*.wild.example
1.2.3.4
a..b
example.com
[bracket]
! bang
localhost
valid.example # trailing comment
";
    assert_eq!(
        parse_dns_feed(DnsFeedFormat::Domains, domains),
        vec!["example.com", "leading.example", "valid.example"]
    );

    let adblock = "\
[Adblock Plus 2.0]
! comment
||ads.example^
||tracker.example^$third-party
@@||exception.example^
||path.example/ads^
||bare.example
||bad domain^
||bad..example^
||ads.example^
";
    assert_eq!(
        parse_dns_feed(DnsFeedFormat::Adblock, adblock),
        vec![
            "ads.example",
            "tracker.example",
            "path.example",
            "bare.example",
        ]
    );

    let auto = "\
# hosts
0.0.0.0 ads.example
||tracker.example^
plain.example
127.0.0.1 localhost
! comment
||tracker.example^$important
0.0.0.0 ads.example
";
    assert_eq!(
        parse_dns_feed(DnsFeedFormat::Auto, auto),
        vec!["ads.example", "tracker.example", "plain.example"]
    );
    assert!(parse_dns_feed(DnsFeedFormat::Auto, "").is_empty());
    assert!(parse_dns_feed(DnsFeedFormat::Hosts, "# only comments\n! bang\n").is_empty());
}

#[test]
fn subscription_blocklist_needed_render_and_dedup() {
    let mut cfg = valid_config();
    assert!(!unbound_blocklist_needed(&cfg));
    assert!(!cfg.render().contains("unbound-blocklist.conf"));

    cfg.blocklists = vec![DnsBlocklist {
        id: id("b1"),
        name: "Local".to_string(),
        enabled: true,
        domains: vec!["local.example".to_string(), "shared.example".to_string()],
    }];
    let mut enabled = subscription("s1", "Enabled", "https://feeds.example.test/hosts");
    enabled.domains = vec![
        "shared.example".to_string(),
        "feed.example".to_string(),
        "FEED.example".to_string(),
    ];
    let mut disabled = subscription("s2", "Disabled", "https://feeds.example.test/disabled");
    disabled.enabled = false;
    disabled.domains = vec!["disabled-feed.example".to_string()];
    cfg.subscriptions = vec![enabled, disabled];
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    assert!(unbound_blocklist_needed(&cfg));
    assert!(cfg
        .render()
        .contains("    include: \"/etc/opnrs/unbound-blocklist.conf\"\n"));
    let blocklist = render_unbound_blocklist(&cfg);
    assert_eq!(
        blocklist,
        "# Managed by opnrs - do not edit\n\
local-zone: \"local.example.\" always_nxdomain\n\
local-zone: \"shared.example.\" always_nxdomain\n\
local-zone: \"feed.example.\" always_nxdomain\n"
    );
    assert_eq!(
        blocklist.matches("local-zone: \"feed.example.\"").count(),
        1
    );
    assert!(!blocklist.contains("FEED.example"));
    assert!(!blocklist.contains("disabled-feed.example"));

    let mut sub_only = valid_config();
    let mut sub = subscription("s1", "Feed", "https://feeds.example.test/hosts");
    sub.domains = vec!["feed.example".to_string()];
    sub_only.subscriptions = vec![sub];
    assert!(unbound_blocklist_needed(&sub_only));
    assert!(sub_only.render().contains("unbound-blocklist.conf"));
    assert!(render_unbound_blocklist(&sub_only)
        .contains("local-zone: \"feed.example.\" always_nxdomain\n"));

    let mut empty = valid_config();
    empty.subscriptions = vec![subscription(
        "s1",
        "Empty",
        "https://feeds.example.test/empty",
    )];
    assert!(!unbound_blocklist_needed(&empty));
    assert!(!empty.render().contains("unbound-blocklist.conf"));

    let mut disabled_only = valid_config();
    let mut sub = subscription("s1", "Off", "https://feeds.example.test/off");
    sub.enabled = false;
    sub.domains = vec!["off.example".to_string()];
    disabled_only.subscriptions = vec![sub];
    assert!(!unbound_blocklist_needed(&disabled_only));
}

#[test]
fn blocklist_render_normalizes_and_validates_feed_domains() {
    let mut cfg = valid_config();
    cfg.blocklists = vec![DnsBlocklist {
        id: id("b1"),
        name: "Normalized".to_string(),
        enabled: true,
        domains: vec![
            " Ads.Example. ".to_string(),
            ".Tracker.Example".to_string(),
            "bad domain".to_string(),
            "example.com..".to_string(),
        ],
    }];
    let mut sub = subscription("s1", "Feed", "https://feeds.example.test/hosts");
    sub.domains = vec![" Feed.Example. ".to_string(), "not valid".to_string()];
    cfg.subscriptions = vec![sub];
    let blocklist = render_unbound_blocklist(&cfg);
    assert_eq!(
        blocklist,
        "# Managed by opnrs - do not edit\n\
local-zone: \"ads.example.\" always_nxdomain\n\
local-zone: \"tracker.example.\" always_nxdomain\n\
local-zone: \"example.com.\" always_nxdomain\n\
local-zone: \"feed.example.\" always_nxdomain\n"
    );
    assert!(!blocklist.contains(" Ads"));
    assert!(!blocklist.contains("Tracker"));
    assert!(!blocklist.contains("Feed"));
    assert!(!blocklist.contains(".."));
}

#[test]
fn unbound_rebinding_protection_and_chroot_defaults() {
    let conf = DnsConfig::default().render();
    assert!(conf.contains("    chroot: \"/var/unbound\"\n"));
    assert!(!conf.contains("chroot: \"\""));
    for expected in [
        "private-address: 10.0.0.0/8",
        "private-address: 172.16.0.0/12",
        "private-address: 192.168.0.0/16",
        "private-address: 169.254.0.0/16",
        "private-address: 127.0.0.0/8",
        "private-address: fc00::/7",
        "private-address: fe80::/10",
        "private-address: ::/128",
        "private-address: ::ffff:0:0/96",
    ] {
        assert!(conf.contains(expected), "missing {expected}");
    }
}

#[test]
fn local_domain_validation() {
    for bad in [
        "",
        ".",
        "home.lan.",
        "a..b",
        "localhost",
        "local",
        "bad domain",
    ] {
        let mut cfg = valid_config();
        cfg.local_domain = Some(bad.to_string());
        assert!(
            has(&cfg, "local_domain", "invalid_domain"),
            "expected invalid_domain for {bad:?}"
        );
    }
    let mut cfg = valid_config();
    cfg.local_domain = Some("home.lan".to_string());
    assert!(cfg.validate().is_valid());
}
