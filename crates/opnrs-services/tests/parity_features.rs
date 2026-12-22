use ipnet::IpNet;
use opnrs_core::Id;
use opnrs_services::geoip::{load_country_networks, render_country_table, GeoIpConfig};
use opnrs_services::openvpn::{
    preserve_openvpn_secrets, redact_openvpn, render_instance_auth, render_instance_conf,
    render_rc_script, OpenVpnConfig, OpenVpnInstance, OpenVpnProto, OpenVpnRole,
};
use opnrs_services::squid::{render_squid_anchor, render_squid_conf, SquidConfig};
use opnrs_services::suricata::{render_suricata_yaml, SuricataConfig, SuricataMode};
use std::collections::{BTreeSet, HashMap};

fn sample_squid() -> SquidConfig {
    SquidConfig {
        enabled: true,
        allowed_networks: vec!["192.168.1.0/24".into()],
        blocked_domains: vec!["ads.example.test".into()],
        transparent_interfaces: vec!["em0".into()],
        ..SquidConfig::default()
    }
}

#[test]
fn squid_validation_and_render() {
    let cfg = sample_squid();
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());
    let conf = render_squid_conf(&cfg);
    assert!(conf.contains("http_port 127.0.0.1:3128 intercept"));
    assert!(conf.contains("acl allowed_networks src 192.168.1.0/24"));
    assert!(conf.contains("acl blocked_domains dstdomain .ads.example.test"));
    assert!(conf.contains("http_access deny blocked_domains"));
    assert!(conf.contains("http_access deny all"));
    let anchor = render_squid_anchor(&cfg);
    assert!(anchor.contains(
        "on em0 inet proto tcp from 192.168.1.0/24 to any port 80 rdr-to 127.0.0.1 port 3128"
    ));

    // The transparent redirect follows the configured bind address and family.
    let mut lan_bind = cfg.clone();
    lan_bind.listen_address = "192.168.1.2".parse().unwrap();
    assert!(lan_bind.validate().is_valid());
    assert!(render_squid_anchor(&lan_bind).contains("rdr-to 192.168.1.2 port 3128"));
    let mut v6 = cfg.clone();
    v6.listen_address = "::1".parse().unwrap();
    v6.allowed_networks = vec!["fd00::/8".into()];
    assert!(v6.validate().is_valid(), "{:?}", v6.validate().issues());
    let anchor6 = render_squid_anchor(&v6);
    assert!(anchor6
        .contains("on em0 inet6 proto tcp from fd00::/8 to any port 80 rdr-to ::1 port 3128"));
    let mut mismatch = cfg.clone();
    mismatch.listen_address = "::1".parse().unwrap();
    assert!(mismatch
        .validate()
        .errors()
        .any(|issue| issue.code == "address_family_mismatch"));

    let mut bad = cfg.clone();
    bad.listen_port = 0;
    bad.allowed_networks = vec!["not-a-network".into()];
    bad.transparent_interfaces = vec!["BAD IFACE".into()];
    let report = bad.validate();
    assert!(report.error_count() >= 3);

    let mut empty = cfg.clone();
    empty.allowed_networks.clear();
    assert!(empty
        .validate()
        .errors()
        .any(|i| i.path == "allowed_networks"));
    let denied = render_squid_conf(&empty);
    assert!(!denied.contains("src all"));
    assert!(denied.contains("http_access deny all"));
}

#[test]
fn suricata_validation_and_yaml() {
    let cfg = SuricataConfig {
        enabled: true,
        interfaces: vec!["em1".into()],
        home_net: vec!["10.0.0.0/8".into()],
        external_net: vec!["!$HOME_NET".into()],
        mode: SuricataMode::Ids,
        ..SuricataConfig::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());
    let yaml = render_suricata_yaml(&cfg);
    assert!(yaml.contains("HOME_NET: \"10.0.0.0/8\""));
    assert!(yaml.contains("EXTERNAL_NET: \"!$HOME_NET\""));
    assert!(yaml.contains("- interface: em1"));
    assert!(yaml.contains("- suricata.rules"));
    assert!(yaml.contains("eve.json"));

    let bad = SuricataConfig {
        enabled: true,
        interfaces: vec![],
        rule_files: vec!["../bad".into()],
        ..SuricataConfig::default()
    };
    assert!(!bad.validate().is_valid());

    // IPS mode is intentionally rejected until inline blocking is implemented.
    let ips = SuricataConfig {
        enabled: true,
        interfaces: vec!["em1".into()],
        mode: SuricataMode::Ips,
        ..SuricataConfig::default()
    };
    assert!(ips
        .validate()
        .errors()
        .any(|i| i.path == "mode" && i.code == "ips_unsupported"));
}

fn sample_openvpn() -> OpenVpnConfig {
    OpenVpnConfig {
        enabled: true,
        instances: vec![
            OpenVpnInstance {
                id: Id::parse("vpn-server").unwrap(),
                name: "server".into(),
                role: OpenVpnRole::Server,
                proto: OpenVpnProto::Udp,
                port: 1194,
                dev: "tun".into(),
                server_network: Some("10.8.0.0/24".parse().unwrap()),
                ca_path: "/etc/ssl/opnrs/ca.crt".into(),
                cert_path: "/etc/ssl/opnrs/server.crt".into(),
                key_path: "/etc/ssl/opnrs/server.key".into(),
                push_routes: vec!["192.168.50.0/24".parse().unwrap()],
                push_dns: vec!["192.168.1.1".parse().unwrap()],
                client_to_client: true,
                ..OpenVpnInstance::default()
            },
            OpenVpnInstance {
                id: Id::parse("vpn-client").unwrap(),
                name: "client".into(),
                role: OpenVpnRole::Client,
                proto: OpenVpnProto::Tcp,
                port: 443,
                remote_host: Some("vpn.example.test".into()),
                remote_port: Some(443),
                ca_path: "/etc/ssl/opnrs/ca.crt".into(),
                cert_path: "/etc/ssl/opnrs/client.crt".into(),
                key_path: "/etc/ssl/opnrs/client.key".into(),
                auth_user: Some("alice".into()),
                auth_password: Some("Super-Secret-2026".into()),
                redirect_gateway: true,
                ..OpenVpnInstance::default()
            },
        ],
    }
}

#[test]
fn openvpn_validation_render_and_redaction() {
    let cfg = sample_openvpn();
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());
    let server = render_instance_conf(&cfg.instances[0]);
    assert!(server.contains("mode server"));
    assert!(server.contains("server 10.8.0.0 255.255.255.0"));
    assert!(server.contains("push \"route 192.168.50.0 255.255.255.0\""));
    assert!(server.contains("push \"dhcp-option DNS 192.168.1.1\""));
    assert!(server.contains("client-to-client"));
    let client = render_instance_conf(&cfg.instances[1]);
    assert!(client.contains("client"));
    assert!(client.contains("tls-client"));
    assert!(client.contains("remote-cert-tls server"));
    assert!(client.contains("remote vpn.example.test 443"));
    assert!(client.contains("redirect-gateway def1"));
    assert!(client.contains("auth-user-pass etc/opnrs/openvpn/client.auth"));
    assert!(!server.contains("remote-cert-tls server"));
    assert_eq!(
        render_instance_auth(&cfg.instances[1]).unwrap(),
        "alice\nSuper-Secret-2026\n"
    );
    let rc_script = render_rc_script(&cfg.instances[0]);
    assert!(rc_script.starts_with("#!/bin/ksh\n"));
    assert!(rc_script.contains("opnrs_openvpn_server"));
    assert!(rc_script.contains("--daemon --config /etc/opnrs/openvpn/server.conf"));
    assert!(!rc_script.contains("daemon_user"));
    let service = cfg.instances[0].rc_service_name();
    let mut redacted = cfg.clone();
    redact_openvpn(&mut redacted);
    assert_eq!(
        redacted.instances[1].auth_password.as_deref(),
        Some("[redacted]")
    );
    preserve_openvpn_secrets(&mut redacted, &cfg).expect("same endpoint preserves secret");
    assert_eq!(
        redacted.instances[1].auth_password.as_deref(),
        Some("Super-Secret-2026")
    );
    assert!(service.starts_with("opnrs_openvpn_"));
    let debug = format!("{cfg:?}");
    assert!(!debug.contains("Super-Secret-2026"));
    assert!(debug.contains("<redacted>"));
    let instance_debug = format!("{:?}", cfg.instances[1]);
    assert!(!instance_debug.contains("Super-Secret-2026"));

    let mut bad = cfg.clone();
    bad.instances[0].name = "bad name".into();
    bad.instances[0].ca_path = "relative".into();
    bad.instances[0].server_network = None;
    assert!(!bad.validate().is_valid());

    // Changing endpoint/trust fields while keeping a redacted password is rejected.
    let mut redirected = cfg.clone();
    redact_openvpn(&mut redirected);
    redirected.instances[1].remote_host = Some("evil.example.test".into());
    assert!(preserve_openvpn_secrets(&mut redirected, &cfg).is_err());
    let mut redirected_ca = cfg.clone();
    redact_openvpn(&mut redirected_ca);
    redirected_ca.instances[1].ca_path = "/etc/ssl/evil-ca.pem".into();
    assert!(preserve_openvpn_secrets(&mut redirected_ca, &cfg).is_err());
    // A new id with the same name cannot reuse the stored password.
    let mut renamed = cfg.clone();
    redact_openvpn(&mut renamed);
    renamed.instances[1].id = opnrs_core::Id::parse("other-id").unwrap();
    assert!(preserve_openvpn_secrets(&mut renamed, &cfg).is_err());
    // Instance names that would generate an invalid rc.d service name fail validation.
    let mut bad_name = cfg.clone();
    bad_name.instances[0].name = "VPN-1".into();
    assert!(!bad_name.validate().is_valid());
    let mut too_long = cfg.clone();
    too_long.instances[0].name = "a".repeat(19);
    assert!(!too_long.validate().is_valid());
    let mut boundary = cfg.clone();
    boundary.instances[0].name = "a".repeat(18);
    assert!(
        boundary.validate().is_valid()
            || !boundary
                .validate()
                .issues()
                .iter()
                .any(|i| i.path.ends_with(".name"))
    );
}

#[test]
fn geoip_csv_parsing_and_table_rendering() {
    let mut map: HashMap<String, BTreeSet<IpNet>> = HashMap::new();
    map.entry("US".into()).or_default().extend([
        "192.0.2.0/24".parse::<IpNet>().unwrap(),
        "2001:db8::/32".parse::<IpNet>().unwrap(),
    ]);
    map.entry("DE".into())
        .or_default()
        .insert("198.51.100.0/24".parse::<IpNet>().unwrap());
    assert_eq!(map.get("US").unwrap().len(), 2);
    assert_eq!(map.get("DE").unwrap().len(), 1);
    let (table, count) = render_country_table(&["US".into()], &map);
    assert_eq!(count, 2);
    assert!(table.contains("192.0.2.0/24"));
    assert!(table.contains("2001:db8::/32"));
    assert!(!table.contains("198.51.100.0/24"));

    let dir = tempfile::tempdir().unwrap();
    let blocks = dir.path().join("GeoLite2-Country-Blocks-IPv4.csv");
    let locations = dir.path().join("GeoLite2-Country-Locations-en.csv");
    std::fs::write(
        &blocks,
        "network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider\n203.0.113.0/24,1,,,0,0\n",
    )
    .unwrap();
    std::fs::write(
        &locations,
        "geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name,is_in_european_union\n1,en,EU,Europe,FR,France,1\n",
    )
    .unwrap();
    let cfg = GeoIpConfig {
        enabled: true,
        blocks_path: blocks.to_string_lossy().into_owned(),
        locations_path: Some(locations.to_string_lossy().into_owned()),
        ..GeoIpConfig::default()
    };
    assert!(cfg.validate().is_valid());
    let loaded = load_country_networks(&cfg).unwrap();
    let (french, count) = render_country_table(&["FR".into()], &loaded);
    assert_eq!(count, 1);
    assert!(french.contains("203.0.113.0/24"));
}
