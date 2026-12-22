use opnrs_core::Severity;
use opnrs_services::dhcp::{
    normalize_mac, parse_dhcpd_leases, render_dhcpd_conf, DhcpConfig, DhcpInterface, DhcpLease,
    DhcpReservation,
};
use std::net::Ipv4Addr;

fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}

fn reservation(mac: &str, addr: Ipv4Addr, hostname: Option<&str>) -> DhcpReservation {
    DhcpReservation {
        mac: mac.to_string(),
        ip: addr,
        hostname: hostname.map(str::to_string),
        description: String::new(),
    }
}

fn valid_interface(name: &str) -> DhcpInterface {
    DhcpInterface {
        interface: name.to_string(),
        subnet: ip(192, 168, 1, 0),
        subnet_bits: 24,
        range_start: ip(192, 168, 1, 100),
        range_end: ip(192, 168, 1, 200),
        routers: vec![ip(192, 168, 1, 1)],
        dns_servers: vec![ip(192, 168, 1, 1), ip(1, 1, 1, 1)],
        domain: Some("home.lan".to_string()),
        ntp_servers: vec![ip(192, 168, 1, 1)],
        domain_search: vec![],
        next_server: None,
        boot_file: None,
        tftp_server: None,
        reservations: vec![reservation(
            "AA:BB:CC:DD:EE:FF",
            ip(192, 168, 1, 10),
            Some("printer"),
        )],
        description: "LAN".to_string(),
    }
}

fn valid_config() -> DhcpConfig {
    DhcpConfig {
        enabled: true,
        authoritative: true,
        default_lease_time: 43200,
        max_lease_time: 86400,
        interfaces: vec![valid_interface("em0")],
    }
}

fn codes(cfg: &DhcpConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn has(cfg: &DhcpConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn defaults_and_partial_toml() {
    let cfg: DhcpConfig = toml::from_str("enabled = false").unwrap();
    assert!(!cfg.enabled);
    assert!(!cfg.authoritative);
    assert_eq!(cfg.default_lease_time, 43200);
    assert_eq!(cfg.max_lease_time, 86400);
    assert!(cfg.interfaces.is_empty());
    assert!(cfg.validate().is_valid());
    assert_eq!(DhcpConfig::default(), cfg);
}

#[test]
fn partial_interface_toml_uses_defaults() {
    let cfg: DhcpConfig = toml::from_str(
        r#"
enabled = true
[[interfaces]]
interface = "em0"
subnet = "10.0.0.0"
subnet_bits = 24
range_start = "10.0.0.10"
range_end = "10.0.0.20"
"#,
    )
    .unwrap();
    let iface = &cfg.interfaces[0];
    assert!(iface.routers.is_empty());
    assert!(iface.dns_servers.is_empty());
    assert_eq!(iface.domain, None);
    assert!(iface.ntp_servers.is_empty());
    assert!(iface.reservations.is_empty());
    assert_eq!(iface.description, "");
    let report = cfg.validate();
    assert!(report.is_valid(), "{report:?}");
}

#[test]
fn full_toml_and_json_roundtrip() {
    let cfg = valid_config();
    let text = toml::to_string(&cfg).unwrap();
    let back: DhcpConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: DhcpConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn valid_config_has_no_issues() {
    let report = valid_config().validate();
    assert!(report.is_valid());
    assert_eq!(report.issues().len(), 0);
}

#[test]
fn lease_time_errors() {
    let mut cfg = valid_config();
    cfg.default_lease_time = 0;
    assert!(has(&cfg, "default_lease_time", "invalid_lease_time"));

    let mut cfg = valid_config();
    cfg.max_lease_time = 0;
    assert!(has(&cfg, "max_lease_time", "invalid_lease_time"));

    let mut cfg = valid_config();
    cfg.default_lease_time = 100;
    cfg.max_lease_time = 50;
    assert!(has(&cfg, "default_lease_time", "lease_time_order"));

    let mut cfg = valid_config();
    cfg.default_lease_time = 50;
    cfg.max_lease_time = 50;
    assert!(cfg.validate().is_valid());
}

#[test]
fn enabled_requires_interfaces() {
    let mut cfg = valid_config();
    cfg.interfaces.clear();
    cfg.enabled = true;
    assert!(has(&cfg, "interfaces", "interfaces_required"));
    cfg.enabled = false;
    assert!(cfg.validate().is_valid());
}

#[test]
fn interface_name_validation_and_uniqueness() {
    let mut cfg = valid_config();
    for bad in [
        "",
        "Ethernet0",
        "0em0",
        "em-0",
        "em0.100",
        "a_very_long_interface_name",
    ] {
        cfg.interfaces[0].interface = bad.to_string();
        assert!(
            has(&cfg, "interfaces[0].interface", "invalid_ifname"),
            "expected invalid_ifname for {bad:?}"
        );
    }
    cfg.interfaces[0].interface = "em0_1".to_string();
    assert!(cfg.validate().is_valid());
    cfg.interfaces[0].interface = "a23456789012345".to_string(); // 15 chars
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    let mut second = valid_interface("em0");
    second.subnet = ip(10, 0, 0, 0);
    second.range_start = ip(10, 0, 0, 10);
    second.range_end = ip(10, 0, 0, 20);
    second.reservations.clear();
    second.subnet_bits = 24;
    cfg.interfaces.push(second);
    assert!(has(&cfg, "interfaces[1].interface", "duplicate_interface"));
}

#[test]
fn subnet_bits_and_network_address() {
    let mut cfg = valid_config();
    cfg.interfaces[0].subnet_bits = 7;
    assert!(has(
        &cfg,
        "interfaces[0].subnet_bits",
        "invalid_subnet_bits"
    ));
    cfg.interfaces[0].subnet_bits = 31;
    assert!(has(
        &cfg,
        "interfaces[0].subnet_bits",
        "invalid_subnet_bits"
    ));
    cfg.interfaces[0].subnet_bits = 8;
    cfg.interfaces[0].subnet = ip(10, 0, 0, 0);
    cfg.interfaces[0].range_start = ip(10, 0, 0, 1);
    cfg.interfaces[0].range_end = ip(10, 0, 0, 2);
    cfg.interfaces[0].reservations.clear();
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.interfaces[0].subnet = ip(192, 168, 1, 1);
    assert!(has(&cfg, "interfaces[0].subnet", "subnet_not_network"));
}

#[test]
fn range_order_and_containment() {
    let mut cfg = valid_config();
    cfg.interfaces[0].reservations.clear();
    cfg.interfaces[0].range_start = ip(192, 168, 1, 201);
    assert!(has(&cfg, "interfaces[0].range_start", "invalid_range"));

    let mut cfg = valid_config();
    cfg.interfaces[0].reservations.clear();
    cfg.interfaces[0].range_start = ip(10, 0, 0, 10);
    assert!(has(
        &cfg,
        "interfaces[0].range_start",
        "range_outside_subnet"
    ));
    cfg.interfaces[0].range_start = ip(192, 168, 1, 0);
    assert!(has(
        &cfg,
        "interfaces[0].range_start",
        "range_reserved_address"
    ));
    cfg.interfaces[0].range_start = ip(192, 168, 1, 100);
    cfg.interfaces[0].range_end = ip(192, 168, 1, 255);
    assert!(has(
        &cfg,
        "interfaces[0].range_end",
        "range_reserved_address"
    ));
    cfg.interfaces[0].range_end = ip(192, 168, 2, 1);
    assert!(has(&cfg, "interfaces[0].range_end", "range_outside_subnet"));
}

#[test]
fn overlapping_ranges_on_same_subnet_rejected() {
    let mut cfg = valid_config();
    let mut second = valid_interface("em1");
    second.range_start = ip(192, 168, 1, 200);
    second.range_end = ip(192, 168, 1, 220);
    second.reservations.clear();
    cfg.interfaces.push(second.clone());
    assert!(has(&cfg, "interfaces[1].range_start", "overlapping_range"));

    // Adjacent, non-overlapping is fine.
    cfg.interfaces[1].range_start = ip(192, 168, 1, 201);
    cfg.interfaces[1].range_end = ip(192, 168, 1, 220);
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));

    // Same range on a different subnet is fine.
    let mut third = valid_interface("em2");
    third.subnet = ip(10, 0, 0, 0);
    third.subnet_bits = 24;
    third.range_start = ip(10, 0, 0, 100);
    third.range_end = ip(10, 0, 0, 200);
    third.reservations.clear();
    cfg.interfaces[1] = third;
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
}

#[test]
fn gateway_addresses_must_be_unicast_ipv4() {
    let bad = [
        ip(0, 0, 0, 0),
        ip(127, 0, 0, 1),
        ip(169, 254, 1, 1),
        ip(224, 0, 0, 1),
        ip(255, 255, 255, 255),
    ];
    for addr in bad {
        let mut cfg = valid_config();
        cfg.interfaces[0].routers = vec![addr];
        assert!(
            has(&cfg, "interfaces[0].routers[0]", "invalid_ipv4"),
            "routers {addr}"
        );
        cfg = valid_config();
        cfg.interfaces[0].dns_servers = vec![addr];
        assert!(
            has(&cfg, "interfaces[0].dns_servers[0]", "invalid_ipv4"),
            "dns {addr}"
        );
        cfg = valid_config();
        cfg.interfaces[0].ntp_servers = vec![addr];
        assert!(
            has(&cfg, "interfaces[0].ntp_servers[0]", "invalid_ipv4"),
            "ntp {addr}"
        );
    }
    let mut cfg = valid_config();
    cfg.interfaces[0].routers = vec![];
    cfg.interfaces[0].dns_servers = vec![];
    cfg.interfaces[0].ntp_servers = vec![];
    assert!(cfg.validate().is_valid());
}

#[test]
fn domain_and_description_validation() {
    let mut cfg = valid_config();
    for bad in [
        "",
        "-bad.lan",
        "bad-.lan",
        "a..b",
        "home.lan.",
        "a b",
        "x".repeat(64).as_str(),
    ] {
        cfg.interfaces[0].domain = Some(bad.to_string());
        assert!(
            has(&cfg, "interfaces[0].domain", "invalid_domain"),
            "expected invalid_domain for {bad:?}"
        );
    }
    cfg.interfaces[0].domain = Some("corp-1.example.org".to_string());
    assert!(cfg.validate().is_valid());
    cfg.interfaces[0].domain = None;
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.interfaces[0].description = "x".repeat(128);
    assert!(cfg.validate().is_valid());
    cfg.interfaces[0].description = "x".repeat(129);
    assert!(has(
        &cfg,
        "interfaces[0].description",
        "invalid_description"
    ));
    cfg.interfaces[0].description = "bell\u{07}".to_string();
    assert!(has(
        &cfg,
        "interfaces[0].description",
        "invalid_description"
    ));
    cfg.interfaces[0].description = "line\nbreak".to_string();
    assert!(has(
        &cfg,
        "interfaces[0].description",
        "invalid_description"
    ));
}

#[test]
fn normalize_mac_cases() {
    assert_eq!(
        normalize_mac("AA:BB:CC:DD:EE:FF").as_deref(),
        Some("aa:bb:cc:dd:ee:ff")
    );
    assert_eq!(
        normalize_mac("aa-bb-cc-dd-ee-ff").as_deref(),
        Some("aa:bb:cc:dd:ee:ff")
    );
    assert_eq!(
        normalize_mac("Aa-bB-Cc-Dd-Ee-Ff").as_deref(),
        Some("aa:bb:cc:dd:ee:ff")
    );
    assert_eq!(
        normalize_mac("00:11:22:33:44:55").as_deref(),
        Some("00:11:22:33:44:55")
    );
    for bad in [
        "",
        "aa:bb:cc:dd:ee",
        "aa:bb:cc:dd:ee:ff:00",
        "a:b:c:d:e:f",
        "aa:bb-cc:dd:ee:ff",
        "aa:bb:cc:dd:ee:gg",
        "aa:bb:cc:dd:ee:fff",
        " aa:bb:cc:dd:ee:ff",
        "aabb.ccdd.eeff",
    ] {
        assert_eq!(normalize_mac(bad), None, "expected None for {bad:?}");
    }
}

#[test]
fn reservation_mac_and_ip_rules() {
    // multicast MAC (LSB of first octet set)
    let mut cfg = valid_config();
    cfg.interfaces[0].reservations[0].mac = "01:00:5e:00:00:01".to_string();
    assert!(has(
        &cfg,
        "interfaces[0].reservations[0].mac",
        "multicast_mac"
    ));

    // all-zero MAC
    let mut cfg = valid_config();
    cfg.interfaces[0].reservations[0].mac = "00:00:00:00:00:00".to_string();
    assert!(has(
        &cfg,
        "interfaces[0].reservations[0].mac",
        "invalid_mac"
    ));

    // malformed MAC
    let mut cfg = valid_config();
    cfg.interfaces[0].reservations[0].mac = "not-a-mac".to_string();
    assert!(has(
        &cfg,
        "interfaces[0].reservations[0].mac",
        "invalid_mac"
    ));

    // hyphen/uppercase accepted
    let mut cfg = valid_config();
    cfg.interfaces[0].reservations[0].mac = "AA-BB-CC-DD-EE-FF".to_string();
    assert!(cfg.validate().is_valid());

    // outside subnet
    let mut cfg = valid_config();
    cfg.interfaces[0].reservations[0].ip = ip(10, 0, 0, 5);
    assert!(has(
        &cfg,
        "interfaces[0].reservations[0].ip",
        "ip_outside_subnet"
    ));

    // network and broadcast addresses
    let mut cfg = valid_config();
    cfg.interfaces[0].reservations[0].ip = ip(192, 168, 1, 0);
    assert!(has(
        &cfg,
        "interfaces[0].reservations[0].ip",
        "ip_reserved_address"
    ));
    cfg.interfaces[0].reservations[0].ip = ip(192, 168, 1, 255);
    assert!(has(
        &cfg,
        "interfaces[0].reservations[0].ip",
        "ip_reserved_address"
    ));

    // inside dynamic range
    let mut cfg = valid_config();
    cfg.interfaces[0].reservations[0].ip = ip(192, 168, 1, 100);
    assert!(has(
        &cfg,
        "interfaces[0].reservations[0].ip",
        "reservation_in_range"
    ));
    cfg.interfaces[0].reservations[0].ip = ip(192, 168, 1, 200);
    assert!(has(
        &cfg,
        "interfaces[0].reservations[0].ip",
        "reservation_in_range"
    ));

    // just outside range is fine
    cfg.interfaces[0].reservations[0].ip = ip(192, 168, 1, 99);
    assert!(cfg.validate().is_valid());
    cfg.interfaces[0].reservations[0].ip = ip(192, 168, 1, 201);
    assert!(cfg.validate().is_valid());
}

#[test]
fn reservation_hostname_and_description() {
    let mut cfg = valid_config();
    for bad in [
        "",
        "bad.host",
        "-bad",
        "bad-",
        "a b",
        "x".repeat(64).as_str(),
    ] {
        cfg.interfaces[0].reservations[0].hostname = Some(bad.to_string());
        assert!(
            has(
                &cfg,
                "interfaces[0].reservations[0].hostname",
                "invalid_hostname"
            ),
            "expected invalid_hostname for {bad:?}"
        );
    }
    cfg.interfaces[0].reservations[0].hostname = Some("printer-2".to_string());
    assert!(cfg.validate().is_valid());
    cfg.interfaces[0].reservations[0].hostname = None;
    assert!(cfg.validate().is_valid());

    cfg.interfaces[0].reservations[0].description = "x".repeat(129);
    assert!(has(
        &cfg,
        "interfaces[0].reservations[0].description",
        "invalid_description"
    ));
    cfg.interfaces[0].reservations[0].description = "ok".to_string();
    assert!(cfg.validate().is_valid());
}

#[test]
fn duplicate_reservation_mac_and_ip() {
    let mut cfg = valid_config();
    let mut r = reservation("aa-bb-cc-dd-ee-ff", ip(192, 168, 1, 11), None);
    r.description = String::new();
    cfg.interfaces[0].reservations.push(r);
    assert!(has(
        &cfg,
        "interfaces[0].reservations[1].mac",
        "duplicate_mac"
    ));

    let mut cfg = valid_config();
    cfg.interfaces[0].reservations.push(reservation(
        "02:00:00:00:00:02",
        ip(192, 168, 1, 10),
        None,
    ));
    assert!(has(
        &cfg,
        "interfaces[0].reservations[1].ip",
        "duplicate_ip"
    ));

    // duplicates across interfaces (different subnets)
    let mut cfg = valid_config();
    let mut second = valid_interface("em1");
    second.subnet = ip(10, 0, 0, 0);
    second.subnet_bits = 24;
    second.range_start = ip(10, 0, 0, 100);
    second.range_end = ip(10, 0, 0, 200);
    second.reservations = vec![reservation("AA:BB:CC:DD:EE:FF", ip(10, 0, 0, 5), None)];
    cfg.interfaces.push(second);
    assert!(has(
        &cfg,
        "interfaces[1].reservations[0].mac",
        "duplicate_mac"
    ));
    cfg.interfaces[1].reservations[0].mac = "02:00:00:00:00:03".to_string();
    cfg.interfaces[1].reservations[0].ip = ip(192, 168, 1, 10);
    // out of subnet AND duplicate IP
    assert!(has(
        &cfg,
        "interfaces[1].reservations[0].ip",
        "duplicate_ip"
    ));
    assert!(has(
        &cfg,
        "interfaces[1].reservations[0].ip",
        "ip_outside_subnet"
    ));
}

#[test]
fn render_rich_config_exact() {
    let cfg = valid_config();
    let expected = "\
# Managed by opnrs - do not edit
authoritative;
default-lease-time 43200;
max-lease-time 86400;

subnet 192.168.1.0 netmask 255.255.255.0 {
  range 192.168.1.100 192.168.1.200;
  option routers 192.168.1.1;
  option domain-name-servers 192.168.1.1, 1.1.1.1;
  option domain-name \"home.lan\";
  option ntp-servers 192.168.1.1;
  host printer {
    hardware ethernet aa:bb:cc:dd:ee:ff;
    fixed-address 192.168.1.10;
    option host-name \"printer\";
  }
}
";
    assert_eq!(cfg.render(), expected);
    assert_eq!(cfg.render_dhcpd_conf(), expected);
    assert_eq!(render_dhcpd_conf(&cfg), expected);
}

#[test]
fn render_non_authoritative_and_default_hostname() {
    let mut cfg = valid_config();
    cfg.authoritative = false;
    cfg.enabled = false; // rendering ignores enabled
    cfg.interfaces[0].domain = None;
    cfg.interfaces[0].ntp_servers.clear();
    cfg.interfaces[0].dns_servers.clear();
    cfg.interfaces[0].routers.clear();
    cfg.interfaces[0].reservations = vec![
        reservation("AA-BB-CC-DD-EE-FF", ip(192, 168, 1, 20), None),
        reservation("02:00:00:00:00:01", ip(192, 168, 1, 21), Some("nas")),
    ];
    cfg.interfaces[0].reservations[0].description = String::new();
    cfg.interfaces[0].reservations[1].description = String::new();
    let expected = "\
# Managed by opnrs - do not edit
default-lease-time 43200;
max-lease-time 86400;

subnet 192.168.1.0 netmask 255.255.255.0 {
  range 192.168.1.100 192.168.1.200;
  host res-192-168-1-20 {
    hardware ethernet aa:bb:cc:dd:ee:ff;
    fixed-address 192.168.1.20;
  }
  host nas {
    hardware ethernet 02:00:00:00:00:01;
    fixed-address 192.168.1.21;
    option host-name \"nas\";
  }
}
";
    let rendered = cfg.render();
    assert_eq!(rendered, expected);
    assert!(!rendered.contains("authoritative"));
    assert!(!rendered.contains("option routers"));
    assert!(!rendered.contains("domain-name-servers"));
    assert!(!rendered.contains("domain-name "));
    assert!(!rendered.contains("ntp-servers"));
}

#[test]
fn render_multiple_subnets_and_empty_config() {
    let mut cfg = valid_config();
    let mut second = valid_interface("em1");
    second.subnet = ip(10, 0, 0, 0);
    second.subnet_bits = 8;
    second.range_start = ip(10, 0, 0, 10);
    second.range_end = ip(10, 0, 0, 20);
    second.reservations.clear();
    second.routers = vec![];
    second.dns_servers = vec![];
    second.ntp_servers = vec![];
    second.domain = None;
    cfg.interfaces.push(second);
    let rendered = cfg.render();
    assert!(
        rendered.contains("subnet 10.0.0.0 netmask 255.0.0.0 {\n  range 10.0.0.10 10.0.0.20;\n}\n")
    );
    assert!(rendered.contains("}\n\nsubnet 10.0.0.0"));
    assert!(rendered.ends_with("}\n"));

    let empty = DhcpConfig::default().render();
    assert_eq!(
        empty,
        "# Managed by opnrs - do not edit\ndefault-lease-time 43200;\nmax-lease-time 86400;\n"
    );
}

#[test]
fn render_never_panics_on_invalid_weird_values() {
    let cfg = DhcpConfig {
        enabled: false,
        authoritative: false,
        default_lease_time: 0,
        max_lease_time: 0,
        interfaces: vec![DhcpInterface {
            interface: "BAD NAME".to_string(),
            subnet: ip(1, 2, 3, 4),
            subnet_bits: 0,
            range_start: ip(9, 9, 9, 9),
            range_end: ip(1, 1, 1, 1),
            routers: vec![],
            dns_servers: vec![],
            domain: Some("weird\"domain".to_string()),
            ntp_servers: vec![],
            domain_search: vec!["bad domain".to_string()],
            next_server: Some(ip(0, 0, 0, 0)),
            boot_file: Some("bad\nfile".to_string()),
            tftp_server: Some("bad host".to_string()),
            reservations: vec![DhcpReservation {
                mac: "zz".to_string(),
                ip: ip(0, 0, 0, 0),
                hostname: Some("bad\"host".to_string()),
                description: String::new(),
            }],
            description: String::new(),
        }],
    };
    assert!(!cfg.validate().is_valid());
    let out = cfg.render();
    assert!(out.contains("netmask 0.0.0.0"));
    assert!(out.contains("host bad\\\"host"));
    assert!(!out.contains("authoritative"));
}

#[test]
fn new_interface_fields_defaults_in_partial_toml() {
    let cfg: DhcpConfig = toml::from_str(
        r#"
enabled = true
[[interfaces]]
interface = "em0"
subnet = "10.0.0.0"
subnet_bits = 24
range_start = "10.0.0.10"
range_end = "10.0.0.20"
"#,
    )
    .unwrap();
    let iface = &cfg.interfaces[0];
    assert!(iface.domain_search.is_empty());
    assert_eq!(iface.next_server, None);
    assert_eq!(iface.boot_file, None);
    assert_eq!(iface.tftp_server, None);
    assert!(cfg.validate().is_valid());
}

#[test]
fn new_interface_fields_validation() {
    for bad in [
        "",
        "bad domain",
        "home.lan.",
        ".home.lan",
        "a..b",
        "-bad.lan",
        "bad\nlan",
    ] {
        let mut cfg = valid_config();
        cfg.interfaces[0].domain_search = vec![bad.to_string()];
        assert!(
            has(&cfg, "interfaces[0].domain_search[0]", "invalid_domain"),
            "expected invalid_domain for {bad:?}"
        );
    }
    let mut cfg = valid_config();
    cfg.interfaces[0].domain_search = vec!["home.lan".to_string(), "corp.example".to_string()];
    assert!(cfg.validate().is_valid());

    for bad in [
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "127.0.0.1",
        "169.254.0.1",
    ] {
        let mut cfg = valid_config();
        cfg.interfaces[0].next_server = Some(bad.parse().unwrap());
        assert!(
            has(&cfg, "interfaces[0].next_server", "invalid_ipv4"),
            "expected invalid_ipv4 for {bad}"
        );
    }
    let mut cfg = valid_config();
    cfg.interfaces[0].next_server = Some(ip(10, 0, 0, 2));
    assert!(cfg.validate().is_valid());

    for bad in ["", "bad\nboot", &"x".repeat(256)] {
        let mut cfg = valid_config();
        cfg.interfaces[0].boot_file = Some(bad.to_string());
        assert!(has(&cfg, "interfaces[0].boot_file", "invalid_boot_file"));
    }
    let mut cfg = valid_config();
    cfg.interfaces[0].boot_file = Some("pxeboot.0".to_string());
    assert!(cfg.validate().is_valid());

    for bad in [
        "",
        "bad host",
        "tftp.example.test.",
        "tftp.example:69",
        "a..b",
        "0.0.0.0",
        "127.0.0.1",
        "224.0.0.1",
        "255.255.255.255",
    ] {
        let mut cfg = valid_config();
        cfg.interfaces[0].tftp_server = Some(bad.to_string());
        assert!(
            has(&cfg, "interfaces[0].tftp_server", "invalid_host"),
            "expected invalid_host for {bad:?}"
        );
    }
    for good in ["tftp.example.test", "10.0.0.2"] {
        let mut cfg = valid_config();
        cfg.interfaces[0].tftp_server = Some(good.to_string());
        assert!(
            cfg.validate().is_valid(),
            "expected valid tftp server {good}"
        );
    }
}

#[test]
fn render_new_options_and_roundtrip() {
    let mut cfg = valid_config();
    cfg.interfaces[0].domain_search = vec!["home.lan".to_string(), "corp.example".to_string()];
    cfg.interfaces[0].next_server = Some(ip(10, 0, 0, 2));
    cfg.interfaces[0].boot_file = Some("pxeboot.0".to_string());
    cfg.interfaces[0].tftp_server = Some("tftp.home.lan".to_string());
    assert!(cfg.validate().is_valid());
    let out = cfg.render();
    assert!(out.contains("  option domain-search \"home.lan\", \"corp.example\";\n"));
    assert!(out.contains("  next-server 10.0.0.2;\n"));
    assert!(out.contains("  filename \"pxeboot.0\";\n"));
    assert!(out.contains("  option tftp-server-name \"tftp.home.lan\";\n"));
    // Ordering: all new options come after ntp-servers and before reservations.
    let ntp = out.find("option ntp-servers").unwrap();
    let search = out.find("option domain-search").unwrap();
    let next = out.find("next-server").unwrap();
    let filename = out.find("filename").unwrap();
    let tftp = out.find("tftp-server-name").unwrap();
    let host = out.find("host ").unwrap();
    assert!(ntp < search && search < next && next < filename && filename < tftp && tftp < host);

    let text = toml::to_string(&cfg).unwrap();
    let back: DhcpConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: DhcpConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn render_never_panics_on_invalid_new_options() {
    let mut cfg = valid_config();
    cfg.interfaces[0].domain_search = vec!["bad\"domain".to_string()];
    cfg.interfaces[0].boot_file = Some("bad\"boot\nfile".to_string());
    cfg.interfaces[0].next_server = Some(ip(0, 0, 0, 0));
    cfg.interfaces[0].tftp_server = Some("bad\"tftp".to_string());
    assert!(!cfg.validate().is_valid());
    let out = cfg.render();
    assert!(out.contains("option domain-search \"bad\\\"domain\";"));
    assert!(out.contains("filename \"bad\\\"boot\\nfile\";"));
    assert!(out.contains("next-server 0.0.0.0;"));
    assert!(out.contains("option tftp-server-name \"bad\\\"tftp\";"));
}

#[test]
fn parse_leases_sample_active_only() {
    let text = r#"
# The format of this file is documented in the dhcpd.leases(5) manual page.
lease 192.168.1.10 {
  starts 4 2026/12/17 10:00:00;
  ends 4 2026/12/17 22:00:00;
  tstp 4 2026/12/17 22:00:00;
  binding state active;
  next binding state free;
  rewind binding state free;
  hardware ethernet aa:bb:cc:dd:ee:ff;
  uid "\001\252\273\314\335\356\377";
  client-hostname "printer";
}
lease 192.168.1.11 {
  starts 4 2026/12/17 09:00:00;
  ends 4 2026/12/17 21:00:00;
  binding state free;
  hardware ethernet 11:22:33:44:55:66;
}
lease 192.168.1.12 {
  starts 4 2026/12/17 08:00:00;
  binding state abandoned;
  hardware ethernet 11:22:33:44:55:77;
  client-hostname "abandoned";
}
lease 192.168.1.13 {
  starts 4 2026/12/17 08:00:00;
  ends 4 2026/12/17 20:00:00;
  binding state active;
  hardware ethernet 11:22:33:44:55:88;
  client-hostname "nas";
}
lease 192.168.1.14 {
  binding state backup;
  hardware ethernet 11:22:33:44:55:99;
  client-hostname "backup";
}
"#;
    let leases = parse_dhcpd_leases(text);
    assert_eq!(
        leases,
        vec![
            DhcpLease {
                ip: ip(192, 168, 1, 10),
                mac: Some("aa:bb:cc:dd:ee:ff".to_string()),
                hostname: Some("printer".to_string()),
                state: "active".to_string(),
                starts: Some("4 2026/12/17 10:00:00".to_string()),
                ends: Some("4 2026/12/17 22:00:00".to_string()),
            },
            DhcpLease {
                ip: ip(192, 168, 1, 13),
                mac: Some("11:22:33:44:55:88".to_string()),
                hostname: Some("nas".to_string()),
                state: "active".to_string(),
                starts: Some("4 2026/12/17 08:00:00".to_string()),
                ends: Some("4 2026/12/17 20:00:00".to_string()),
            },
        ]
    );
}

#[test]
fn parse_leases_handles_missing_fields_escapes_and_garbage() {
    let text = r#"
lease 10.0.0.5 {
  binding state active;
  client-hostname "guest\"laptop";
  hardware ethernet 02:00:00:00:00:01;
}
lease not-an-ip {
  binding state active;
}
lease 10.0.0.6 {
  binding state active;
}
lease 10.0.0.7 {
  binding state active;
  client-hostname "unterminated";
"#;
    let leases = parse_dhcpd_leases(text);
    assert_eq!(leases.len(), 3);
    assert_eq!(leases[0].ip, ip(10, 0, 0, 5));
    assert_eq!(leases[0].hostname.as_deref(), Some("guest\"laptop"));
    assert_eq!(leases[0].mac.as_deref(), Some("02:00:00:00:00:01"));
    assert_eq!(leases[0].starts, None);
    assert_eq!(leases[0].ends, None);
    assert_eq!(leases[1].ip, ip(10, 0, 0, 6));
    assert_eq!(leases[1].mac, None);
    assert_eq!(leases[1].hostname, None);
    assert_eq!(leases[1].state, "active");
    // Unterminated block at EOF is still completed.
    assert_eq!(leases[2].ip, ip(10, 0, 0, 7));
    assert_eq!(leases[2].hostname.as_deref(), Some("unterminated"));

    assert!(parse_dhcpd_leases("").is_empty());
    assert!(parse_dhcpd_leases("garbage\n{{{\nlease 999.1.1.1 {\n}").is_empty());
}
