use opnrs_core::Severity;
use opnrs_services::nsd::{
    render_nsd_conf, render_nsd_zone, NsdConfig, NsdRecord, NsdRecordType, NsdZone,
};
use std::net::IpAddr;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn record(name: &str, record_type: NsdRecordType, value: &str) -> NsdRecord {
    NsdRecord {
        name: name.to_string(),
        record_type,
        value: value.to_string(),
        ttl: None,
    }
}

fn valid_zone() -> NsdZone {
    NsdZone {
        name: "example.com".to_string(),
        default_ttl: 3600,
        records: vec![
            record("ns1", NsdRecordType::A, "192.0.2.1"),
            NsdRecord {
                name: "www".to_string(),
                record_type: NsdRecordType::A,
                value: "192.0.2.2".to_string(),
                ttl: Some(60),
            },
            record("v6", NsdRecordType::Aaaa, "2001:db8::2"),
            record("alias", NsdRecordType::Cname, "www.example.com"),
            record("@", NsdRecordType::Mx, "10 mail.example.com"),
            record("sub", NsdRecordType::Ns, "ns1.example.com."),
            record("txt", NsdRecordType::Txt, "v=spf1 -all"),
        ],
    }
}

fn valid_config() -> NsdConfig {
    NsdConfig {
        enabled: true,
        listen: vec![ip("127.0.0.1"), ip("::1")],
        port: 53,
        zones: vec![valid_zone()],
    }
}

fn codes(cfg: &NsdConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn has(cfg: &NsdConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn defaults_and_partial_toml() {
    let cfg: NsdConfig = toml::from_str("").unwrap();
    assert!(!cfg.enabled);
    assert!(cfg.listen.is_empty());
    assert_eq!(cfg.port, 53);
    assert!(cfg.zones.is_empty());
    assert_eq!(cfg, NsdConfig::default());
    assert!(cfg.validate().is_valid());

    let cfg: NsdConfig = toml::from_str(
        r#"
enabled = true
[[zones]]
name = "example.com"
[[zones.records]]
name = "www"
record_type = "a"
value = "192.0.2.1"
"#,
    )
    .unwrap();
    let zone = &cfg.zones[0];
    assert_eq!(zone.default_ttl, 3600);
    assert_eq!(zone.records[0].ttl, None);
    assert_eq!(zone.records[0].record_type, NsdRecordType::A);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    let cfg: NsdConfig = toml::from_str(
        r#"
enabled = false
listen = ["127.0.0.1"]
port = 5353
"#,
    )
    .unwrap();
    assert_eq!(cfg.listen, vec![ip("127.0.0.1")]);
    assert_eq!(cfg.port, 5353);
    assert!(cfg.validate().is_valid());

    let cfg: NsdConfig = toml::from_str(
        r#"
[[zones]]
name = "example.org"
[[zones.records]]
name = "v6"
record_type = "aaaa"
value = "2001:db8::1"
ttl = 300
[[zones.records]]
name = "@"
record_type = "mx"
value = "10 mail.example.org"
[[zones.records]]
name = "txt"
record_type = "txt"
value = "hello"
[[zones.records]]
name = "alias"
record_type = "cname"
value = "v6.example.org"
[[zones.records]]
name = "sub"
record_type = "ns"
value = "ns1.example.org"
"#,
    )
    .unwrap();
    assert_eq!(cfg.zones[0].records[0].ttl, Some(300));
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
}

#[test]
fn toml_and_json_roundtrip() {
    let cfg = valid_config();
    let text = toml::to_string(&cfg).unwrap();
    let back: NsdConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: NsdConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn valid_config_is_clean() {
    let report = valid_config().validate();
    assert!(report.is_valid(), "{report:?}");
    assert!(report.issues().is_empty());
}

#[test]
fn listen_and_port_validation() {
    for bad in ["0.0.0.0", "224.0.0.1", "255.255.255.255", "::", "ff02::1"] {
        let mut cfg = valid_config();
        cfg.listen = vec![ip(bad)];
        assert!(
            has(&cfg, "listen[0]", "invalid_ip"),
            "expected invalid_ip for {bad}"
        );
    }
    let mut cfg = valid_config();
    cfg.listen = vec![ip("127.0.0.1"), ip("127.0.0.1")];
    assert!(has(&cfg, "listen[1]", "duplicate_listen"));

    let mut cfg = valid_config();
    cfg.listen = vec![ip("2001:db8::1"), ip("2001:0db8::1")];
    assert!(has(&cfg, "listen[1]", "duplicate_listen"));

    let mut cfg = valid_config();
    cfg.listen.clear();
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.port = 0;
    assert!(has(&cfg, "port", "invalid_port"));
}

#[test]
fn enabled_requires_zones() {
    let mut cfg = valid_config();
    cfg.zones.clear();
    assert!(has(&cfg, "zones", "zones_required"));
    cfg.enabled = false;
    assert!(cfg.validate().is_valid());
}

#[test]
fn zone_name_validation_and_uniqueness() {
    for bad in [
        "",
        "example.com.",
        "bad..com",
        "-bad.com",
        "bad-.com",
        "bad name.com",
        "bad;name.com",
        "bad\nname.com",
    ] {
        let mut cfg = valid_config();
        cfg.zones[0].name = bad.to_string();
        assert!(
            has(&cfg, "zones[0].name", "invalid_zone_name"),
            "expected invalid_zone_name for {bad:?}"
        );
    }

    let mut cfg = valid_config();
    cfg.zones.push(NsdZone {
        name: "Example.COM".to_string(),
        default_ttl: 3600,
        records: vec![],
    });
    assert!(has(&cfg, "zones[1].name", "duplicate_zone"));
}

#[test]
fn zone_ttl_validation() {
    let mut cfg = valid_config();
    cfg.zones[0].default_ttl = 2_147_483_647;
    assert!(cfg.validate().is_valid());
    cfg.zones[0].default_ttl = 2_147_483_648;
    assert!(has(&cfg, "zones[0].default_ttl", "invalid_ttl"));

    let mut cfg = valid_config();
    cfg.zones[0].records[0].ttl = Some(2_147_483_648);
    assert!(has(&cfg, "zones[0].records[0].ttl", "invalid_ttl"));
    cfg.zones[0].records[0].ttl = Some(0);
    assert!(cfg.validate().is_valid());
}

#[test]
fn record_name_validation() {
    let mut cfg = valid_config();
    for good in ["@", "*", "www", "a.b.c", "ns1"] {
        cfg.zones[0].records[0].name = good.to_string();
        assert!(
            cfg.validate().is_valid(),
            "expected valid record name {good:?}: {:?}",
            codes(&cfg)
        );
    }
    for bad in [
        "",
        "www.example.com.",
        "bad name",
        "bad;name",
        "bad\tname",
        "bad\nname",
        "bad/name",
        "-bad",
        "a..b",
        &"a".repeat(64),
    ] {
        let mut cfg = valid_config();
        cfg.zones[0].records[0].name = bad.to_string();
        assert!(
            has(&cfg, "zones[0].records[0].name", "invalid_record_name"),
            "expected invalid_record_name for {bad:?}"
        );
    }
    // A relative name whose FQDN would exceed 253 characters is rejected.
    let mut cfg = valid_config();
    cfg.zones[0].name = format!(
        "{}.{}.{}.{}",
        "a".repeat(50),
        "b".repeat(50),
        "c".repeat(50),
        "d".repeat(50)
    );
    cfg.zones[0].records[0].name = "x".repeat(60);
    assert!(has(&cfg, "zones[0].records[0].name", "invalid_record_name"));
}

#[test]
fn record_value_validation() {
    let cases: &[(NsdRecordType, &[&str], &[&str])] = &[
        (
            NsdRecordType::A,
            &["192.0.2.1", "0.0.0.0", "127.0.0.1"],
            &["", "999.1.1.1", "192.0.2.1 ", "::1", "host.example.com"],
        ),
        (
            NsdRecordType::Aaaa,
            &["2001:db8::1", "::1", "2001:0db8:0:0::1"],
            &["", "192.0.2.1", "2001:db8::zz", "2001:db8::1 "],
        ),
        (
            NsdRecordType::Cname,
            &["target.example.com", "target.example.com.", "target"],
            &[
                "",
                ".",
                "target..example.com",
                "bad host",
                "bad\nhost",
                "bad;host",
            ],
        ),
        (
            NsdRecordType::Ns,
            &["ns1.example.com", "ns1.example.com.", "ns1"],
            &["", ".", "ns1..example.com", "bad host", "bad\nhost"],
        ),
        (
            NsdRecordType::Mx,
            &[
                "10 mail.example.com",
                "10 mail.example.com.",
                "65535 mx.example.org",
            ],
            &[
                "",
                "mail.example.com",
                "10",
                "70000 mail.example.com",
                "10 mail.example.com extra",
                "10 bad host",
                "10 mail..example.com",
                "10 mail.example.com\n",
                "-1 mail.example.com",
            ],
        ),
        (
            NsdRecordType::Txt,
            &["v=spf1 -all", "hello world", "v=DMARC1; p=none"],
            &[
                "",
                "bad\"quote",
                "bad\\slash",
                "bad\nnewline",
                "bad\ttab",
                "café",
            ],
        ),
    ];

    for (record_type, good_values, bad_values) in cases {
        for good in *good_values {
            let mut cfg = valid_config();
            cfg.zones[0].records[0].record_type = *record_type;
            cfg.zones[0].records[0].value = good.to_string();
            assert!(
                cfg.validate().is_valid(),
                "expected valid {record_type:?} value {good:?}: {:?}",
                codes(&cfg)
            );
        }
        for bad in *bad_values {
            let mut cfg = valid_config();
            cfg.zones[0].records[0].record_type = *record_type;
            cfg.zones[0].records[0].value = bad.to_string();
            assert!(
                has(&cfg, "zones[0].records[0].value", "invalid_value"),
                "expected invalid_value for {record_type:?} value {bad:?}"
            );
        }
    }

    let mut cfg = valid_config();
    cfg.zones[0].records[0].record_type = NsdRecordType::Txt;
    cfg.zones[0].records[0].value = "a".repeat(255);
    assert!(cfg.validate().is_valid());
    cfg.zones[0].records[0].value = "a".repeat(256);
    assert!(has(&cfg, "zones[0].records[0].value", "invalid_value"));
}

#[test]
fn render_config_exact() {
    let cfg = valid_config();
    let expected = "\
# Managed by opnrs - do not edit
server:
    hide-version: yes
    username: \"_nsd\"
    chroot: \"\"
    ip-address: 127.0.0.1
    ip-address: ::1
    port: 53
    zonesdir: \"/var/nsd/opnrs/zones\"
    pidfile: \"/var/run/nsd.pid\"

remote-control:
    control-enable: yes
    control-interface: /var/run/nsd.sock

zone:
    name: \"example.com\"
    zonefile: \"example.com.zone\"
";
    assert_eq!(cfg.render(), expected);
    assert_eq!(cfg.render_nsd_conf(), expected);
    assert_eq!(render_nsd_conf(&cfg), expected);
}

#[test]
fn render_config_without_listen_and_multiple_zones() {
    let cfg = NsdConfig {
        enabled: true,
        listen: vec![],
        port: 5353,
        zones: vec![
            NsdZone {
                name: "example.com".to_string(),
                default_ttl: 3600,
                records: vec![],
            },
            NsdZone {
                name: "example.org".to_string(),
                default_ttl: 60,
                records: vec![],
            },
        ],
    };
    let expected = "\
# Managed by opnrs - do not edit
server:
    hide-version: yes
    username: \"_nsd\"
    chroot: \"\"
    port: 5353
    zonesdir: \"/var/nsd/opnrs/zones\"
    pidfile: \"/var/run/nsd.pid\"

remote-control:
    control-enable: yes
    control-interface: /var/run/nsd.sock

zone:
    name: \"example.com\"
    zonefile: \"example.com.zone\"

zone:
    name: \"example.org\"
    zonefile: \"example.org.zone\"
";
    assert_eq!(cfg.render(), expected);
    assert!(!cfg.render().contains("ip-address"));

    let empty = NsdConfig::default().render();
    assert!(empty.starts_with("# Managed by opnrs - do not edit\n"));
}

fn zone_serial(out: &str) -> u32 {
    let line = out.lines().nth(3).expect("SOA serial line");
    line.split_whitespace()
        .next()
        .unwrap()
        .parse()
        .expect("numeric SOA serial")
}

#[test]
fn render_zone_exact() {
    let zone = valid_zone();
    let out = render_nsd_zone(&zone);
    let serial = zone_serial(&out);
    assert_ne!(serial, 2_026_121_501);
    assert_ne!(serial, 0);
    let expected = format!(
        "\
$ORIGIN example.com.
$TTL 3600
@ IN SOA ns1.example.com. hostmaster.example.com. (
    {serial} 3600 900 1209600 3600 )
@ IN NS ns1.example.com.
ns1 IN A 192.0.2.1
www 60 IN A 192.0.2.2
v6 IN AAAA 2001:db8::2
alias IN CNAME www.example.com.
@ IN MX 10 mail.example.com.
sub IN NS ns1.example.com.
txt IN TXT \"v=spf1 -all\"
"
    );
    assert_eq!(out, expected);
    assert_eq!(render_nsd_zone(&zone), out);
}

#[test]
fn render_zone_canonicalizes_values_and_custom_ttl() {
    let zone = NsdZone {
        name: "example.org".to_string(),
        default_ttl: 300,
        records: vec![
            record("@", NsdRecordType::A, "192.0.2.1"),
            record(
                "v6",
                NsdRecordType::Aaaa,
                "2001:0db8:0000:0000:0000:0000:0000:0001",
            ),
            record("alias", NsdRecordType::Cname, "www.example.org."),
            record("*", NsdRecordType::A, "192.0.2.2"),
            record("mail", NsdRecordType::Mx, "020   mail.example.org.  "),
        ],
    };
    let out = render_nsd_zone(&zone);
    assert!(out.starts_with("$ORIGIN example.org.\n$TTL 300\n"));
    assert!(out.contains("@ IN SOA ns1.example.org. hostmaster.example.org. (\n"));
    let serial_line = out.lines().nth(3).unwrap();
    assert!(serial_line.ends_with(" 3600 900 1209600 3600 )"));
    let serial = zone_serial(&out);
    assert_ne!(serial, 2_026_121_501);
    assert!(out.contains("@ IN NS ns1.example.org.\n"));
    assert!(out.contains("@ IN A 192.0.2.1\n"));
    assert!(out.contains("v6 IN AAAA 2001:db8::1\n"));
    assert!(out.contains("alias IN CNAME www.example.org.\n"));
    assert!(out.contains("* IN A 192.0.2.2\n"));
    assert!(out.contains("mail IN MX 20 mail.example.org.\n"));
}

#[test]
fn soa_serial_changes_with_zone_content() {
    let zone = valid_zone();
    let first = render_nsd_zone(&zone);
    let serial = zone_serial(&first);
    assert_eq!(zone_serial(&render_nsd_zone(&zone)), serial);

    let mut changed = zone.clone();
    changed.records[1].value = "192.0.2.99".to_string();
    let updated = render_nsd_zone(&changed);
    assert_ne!(zone_serial(&updated), serial);

    let mut ttl_changed = zone.clone();
    ttl_changed.default_ttl = 7200;
    assert_ne!(zone_serial(&render_nsd_zone(&ttl_changed)), serial);

    let mut record_ttl_changed = zone.clone();
    record_ttl_changed.records[0].ttl = Some(120);
    assert_ne!(zone_serial(&render_nsd_zone(&record_ttl_changed)), serial);
}

#[test]
fn render_never_panics_on_weird_values() {
    let cfg = NsdConfig {
        enabled: true,
        listen: vec![IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)],
        port: 0,
        zones: vec![NsdZone {
            name: "bad zone\n".to_string(),
            default_ttl: 0,
            records: vec![NsdRecord {
                name: "bad name".to_string(),
                record_type: NsdRecordType::Txt,
                value: "bad\"quote\n".to_string(),
                ttl: Some(0),
            }],
        }],
    };
    assert!(!cfg.validate().is_valid());
    let conf = cfg.render();
    assert!(conf.starts_with("# Managed by opnrs - do not edit\n"));
    let zone = render_nsd_zone(&cfg.zones[0]);
    assert!(zone.starts_with("$ORIGIN bad zone\n.\n"));
    assert!(zone.contains("TXT \"bad\\\"quote\\n\"\n"));
}
