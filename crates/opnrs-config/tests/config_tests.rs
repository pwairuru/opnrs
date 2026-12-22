#![allow(clippy::field_reassign_with_default, clippy::useless_format)]
use opnrs_auth::{ApiToken, Role, User};
use opnrs_config::{
    Config, ConfigStore, LoadRecovery, RecoverySource, SystemConfig, Theme, TlsConfig, WebConfig,
    CONFIG_VERSION,
};
use opnrs_core::crypto::sha256_hex;
use opnrs_core::Id;
use opnrs_net::{Interface, Ipv4Config, Ipv6Config, NetworkConfig};
use opnrs_pf::{AddressSpec, Endpoint, FilterRule, NatConfig, PortForward, PortSpec};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;

fn admin_user(name: &str) -> Config {
    let mut cfg = Config::default();
    cfg.users.push(User {
        id: Id::parse(&format!("{name}-id")).unwrap(),
        username: name.into(),
        password_hash: "$argon2id$v=19$m=4096,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo".into(),
        role: Role::Admin,
        description: String::new(),
        disabled: false,
        totp_secret: None,
        totp_enabled: false,
        permissions: Vec::new(),
    });
    cfg
}

fn full_config() -> Config {
    let json = json!({
        "version": 1,
        "system": {
            "hostname": "fw01",
            "domain": "home.arpa",
            "timezone": "Europe/Berlin",
            "dns_servers": ["9.9.9.9", "2620:fe::fe"]
        },
        "web": {
            "listen": "0.0.0.0:8443",
            "tls": { "cert_path": "/etc/ssl/opnrs/cert.pem", "key_path": "/etc/ssl/opnrs/key.pem" },
            "session_idle_timeout_secs": 900,
            "session_absolute_timeout_secs": 28800,
            "login_max_attempts": 3,
            "login_lockout_secs": 600,
            "theme": "opnsense-dark",
            "secure_cookies": true
        },
        "network": {
            "interfaces": [
                {
                    "name": "em0",
                    "description": "LAN",
                    "enabled": true,
                    "ipv4": { "mode": "static", "address": "192.168.1.1", "subnet_bits": 24 },
                    "ipv6": { "mode": "static", "address": "2001:db8:1::1", "prefix_len": 64 },
                    "mtu": 1500
                },
                {
                    "name": "em1",
                    "description": "WAN",
                    "enabled": true,
                    "ipv4": { "mode": "dhcp" },
                    "ipv6": { "mode": "autoconf" }
                }
            ],
            "vlans": [
                { "id": "vlan-guest", "device": "vlan10", "parent": "em0", "tag": 10, "description": "Guest",
                  "ipv4": { "mode": "static", "address": "10.10.0.1", "subnet_bits": 24 } }
            ],
            "bridges": [],
            "trunks": [],
            "gateways": [
                { "id": "gw-wan", "name": "WAN_GW", "interface": "em1", "family": "inet", "address": "192.0.2.1", "default_gateway": true }
            ],
            "static_routes": [
                { "id": "rt1", "network": "10.99.0.0/24", "gateway": "WAN_GW", "description": "lab" }
            ]
        },
        "firewall": {
            "settings": {
                "enabled": true,
                "skip_interfaces": ["lo0"],
                "block_policy": "return",
                "state_policy": "floating",
                "optimization": "conservative",
                "limit_states": 200000,
                "log_interface": "em1",
                "timeouts": { "tcp.established": 86400 }
            },
            "aliases": [
                { "id": "alias-lan", "name": "LAN_NET", "kind": "network", "content": ["192.168.1.0/24"], "description": "LAN" },
                { "id": "alias-web", "name": "WEB_PORTS", "kind": "port", "content": ["80", "443"], "description": "web" }
            ],
            "schedules": [
                { "id": "sched-work", "name": "WORK", "days": ["mon", "tue", "wed", "thu", "fri"], "start_time": "08:00", "end_time": "18:00" }
            ],
            "rules": [
                {
                    "id": "rule-lan-web", "action": "pass", "direction": "in", "interface": "em0",
                    "family": "inet", "protocol": "tcp",
                    "source": { "address": { "type": "alias", "value": "LAN_NET" } },
                    "destination": { "address": { "type": "any" }, "port": { "type": "alias", "value": "WEB_PORTS" } },
                    "state": "keep", "log": true, "quick": true, "label": "lan-web"
                },
                {
                    "id": "rule-block", "action": "block", "direction": "in", "interface": "em1",
                    "family": "inet", "protocol": "any",
                    "source": { "address": { "type": "any" } },
                    "destination": { "address": { "type": "network", "value": "192.168.1.0/24" } },
                    "state": "none"
                }
            ]
        },
        "nat": {
            "port_forwards": [
                { "id": "pf-https", "interface": "em1", "family": "inet", "protocol": "tcp",
                  "destination": { "type": "interface", "value": "em1" }, "destination_port": 443,
                  "redirect_target": "192.168.1.10", "redirect_port": 8443, "description": "web server" }
            ],
            "outbound": [
                { "id": "nat-out", "interface": "em1", "family": "inet", "protocol": "any",
                  "source": { "address": { "type": "network", "value": "192.168.1.0/24" } },
                  "destination": { "address": { "type": "any" } },
                  "target": { "interface_address": "em1" } }
            ]
        },
        "dhcp": {
            "enabled": true, "authoritative": true, "default_lease_time": 43200, "max_lease_time": 86400,
            "interfaces": [
                { "interface": "em0", "subnet": "192.168.1.0", "subnet_bits": 24,
                  "range_start": "192.168.1.100", "range_end": "192.168.1.200",
                  "routers": ["192.168.1.1"], "dns_servers": ["192.168.1.1"],
                  "domain": "home.arpa", "ntp_servers": ["192.168.1.1"],
                  "reservations": [ { "mac": "AA:BB:CC:DD:EE:FF", "ip": "192.168.1.10", "hostname": "printer" } ] }
            ]
        },
        "dns": {
            "enabled": true, "port": 53, "interfaces": ["192.168.1.1", "127.0.0.1"],
            "access_control": ["192.168.1.0/24", "10.10.0.0/24"],
            "dnssec": true, "harden": true, "hide_identity": true, "hide_version": true,
            "prefetch": true, "qname_minimisation": true, "num_threads": 2,
            "msg_cache_size": 8388608, "rrset_cache_size": 2097152,
            "cache_min_ttl": 60, "cache_max_ttl": 43200,
            "forwarders": [ { "address": "9.9.9.9", "port": 853 } ],
            "host_overrides": [
                { "id": "ho1", "hostname": "nas", "domain": "home.arpa", "record_type": "a", "value": "192.168.1.20" }
            ],
            "domain_overrides": [
                { "id": "do1", "domain": "corp.example", "servers": ["10.99.0.53"] }
            ]
        },
        "rad": {
            "enabled": true,
            "interfaces": [
                { "interface": "em0", "prefixes": [ { "prefix": "2001:db8:1::/64" } ],
                  "rdnss": ["2001:db8:1::1"], "dnssl": ["home.arpa"] }
            ]
        },
        "ntp": {
            "enabled": true,
            "servers": ["0.pool.ntp.org", "1.pool.ntp.org"],
            "listen": ["*"],
            "constraints": ["https://www.google.com/"]
        },
        "wireguard": {
            "enabled": true,
            "interfaces": [
                { "id": "wg1", "name": "wg0", "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                  "listen_port": 51820, "addresses": ["10.200.0.1/24"],
                  "peers": [] }
            ]
        },
        "bgp": { "enabled": false },
        "ospf": { "enabled": false },
        "users": [
            { "id": "admin-id", "username": "admin",
              "password_hash": "$argon2id$v=19$m=4096,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo",
              "role": "admin" }
        ],
        "api_tokens": [
            { "id": "tok1", "name": "monitoring", "token_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              "role": "viewer", "created_at": 1000, "expires_at": 2000 }
        ],
        "plugins": { "enabled": ["network", "firewall", "nat", "dhcp", "dns", "rad", "ntp", "wireguard", "routing"] }
    });
    Config::from_json(&json.to_string()).expect("full config parses")
}

#[test]
fn default_config_is_valid() {
    let cfg = Config::default();
    let report = cfg.validate();
    assert!(
        report.is_valid(),
        "default config errors: {:?}",
        report.errors().collect::<Vec<_>>()
    );
    assert_eq!(cfg.version, CONFIG_VERSION);
    assert!(cfg.plugins.enabled.contains(&"firewall".to_string()));
    assert!(cfg.plugins.enabled.contains(&"network".to_string()));
    assert_eq!(cfg.system.fqdn(), "opnrs.lan");
}

#[test]
fn default_config_toml_roundtrip() {
    let cfg = Config::default();
    let toml = cfg.to_toml().unwrap();
    assert!(toml.starts_with("# OPNrs configuration"));
    let back = Config::from_toml(&toml).unwrap();
    assert_eq!(cfg, back);
}

#[test]
fn default_config_json_roundtrip() {
    let cfg = Config::default();
    let json = cfg.to_json().unwrap();
    let back = Config::from_json(&json).unwrap();
    assert_eq!(cfg, back);
}

#[test]
fn minimal_toml_uses_defaults_and_default_version() {
    let cfg = Config::from_toml("version = 1\n").unwrap();
    assert_eq!(cfg, Config::default());
    let cfg2 = Config::from_toml("").unwrap();
    assert_eq!(cfg2.version, CONFIG_VERSION);
    assert_eq!(cfg2.system.hostname, "opnrs");
}

#[test]
fn partial_toml_merges_with_defaults() {
    let text = r#"
        version = 1
        [system]
        hostname = "edge"
        [firewall.settings]
        limit_states = 1000
        [[firewall.rules]]
        id = "r1"
        action = "pass"
        interface = "em0"
        [firewall.rules.destination]
        port = { type = "port", value = 22 }
    "#;
    let cfg = Config::from_toml(text).unwrap();
    assert_eq!(cfg.system.hostname, "edge");
    assert_eq!(cfg.system.domain, "lan");
    assert_eq!(cfg.firewall.settings.limit_states, Some(1000));
    assert_eq!(
        cfg.firewall.settings.skip_interfaces,
        vec!["lo0".to_string()]
    );
    assert_eq!(cfg.firewall.rules.len(), 1);
    assert_eq!(cfg.firewall.rules[0].interface, "em0");
}

#[test]
fn version_zero_migrates_to_current() {
    let cfg = Config::from_toml("version = 0\n").unwrap();
    assert_eq!(cfg.version, CONFIG_VERSION);
}

#[test]
fn future_version_is_rejected() {
    let err = Config::from_toml("version = 99\n").unwrap_err();
    assert!(err.to_string().contains("newer"), "unexpected: {err}");
    assert!(Config::from_json(r#"{"version":99}"#).is_err());
}

#[test]
fn full_config_is_valid() {
    let cfg = full_config();
    let report = cfg.validate();
    assert!(
        report.is_valid(),
        "full config errors: {:#?}",
        report.errors().collect::<Vec<_>>()
    );
}

#[test]
fn full_config_toml_roundtrip() {
    let cfg = full_config();
    let toml = cfg.to_toml().expect("serialize toml");
    let back = Config::from_toml(&toml).expect("parse toml");
    assert_eq!(cfg, back);
}

#[test]
fn full_config_json_roundtrip() {
    let cfg = full_config();
    let json = cfg.to_json().unwrap();
    let back = Config::from_json(&json).unwrap();
    assert_eq!(cfg, back);
}

#[test]
fn plugin_settings_toml_roundtrip() {
    let mut cfg = Config::default();
    cfg.plugins
        .settings
        .insert("example".into(), toml::Value::String("value".into()));
    cfg.plugins.settings.insert(
        "nested".into(),
        toml::Value::Table(
            [("limit".into(), toml::Value::Integer(42))]
                .into_iter()
                .collect(),
        ),
    );
    let text = cfg.to_toml().unwrap();
    let back = Config::from_toml(&text).unwrap();
    assert_eq!(cfg, back);
}

#[test]
fn system_validation_issues_are_prefixed() {
    let mut cfg = Config::default();
    cfg.system = SystemConfig {
        hostname: "Bad Host".into(),
        domain: "bad domain".into(),
        timezone: "../etc/passwd".into(),
        dns_servers: vec!["0.0.0.0".parse().unwrap(), "224.0.0.1".parse().unwrap()],
    };
    let report = cfg.validate();
    let paths: Vec<String> = report.errors().map(|i| i.path.clone()).collect();
    assert!(paths.contains(&"system.hostname".to_string()));
    assert!(paths.contains(&"system.domain".to_string()));
    assert!(paths.contains(&"system.timezone".to_string()));
    assert!(paths.contains(&"system.dns_servers[0]".to_string()));
    assert!(paths.contains(&"system.dns_servers[1]".to_string()));
}

#[test]
fn duplicate_system_dns_servers_rejected() {
    let mut cfg = Config::default();
    cfg.system.dns_servers = vec!["1.1.1.1".parse().unwrap(), "1.1.1.1".parse().unwrap()];
    let report = cfg.validate();
    assert!(report
        .issues()
        .iter()
        .any(|i| i.path == "system.dns_servers[1]" && i.code == "duplicate_dns_server"));
}

#[test]
fn web_validation_errors_are_prefixed() {
    let mut cfg = Config::default();
    cfg.web = WebConfig {
        listen: "nonsense".into(),
        tls: TlsConfig {
            cert_path: Some("/etc/cert.pem".into()),
            key_path: None,
            ..TlsConfig::default()
        },
        session_idle_timeout_secs: 0,
        session_absolute_timeout_secs: 0,
        login_max_attempts: 0,
        login_lockout_secs: 0,
        theme: Theme::Opnsense,
        secure_cookies: true,
        ..WebConfig::default()
    };
    let report = cfg.validate();
    let paths: Vec<String> = report.errors().map(|i| i.path.clone()).collect();
    assert!(paths.contains(&"web.listen".to_string()));
    assert!(paths.contains(&"web.tls".to_string()));
    assert!(paths.contains(&"web.session_idle_timeout_secs".to_string()));
    assert!(paths.contains(&"web.session_absolute_timeout_secs".to_string()));
    assert!(paths.contains(&"web.login_max_attempts".to_string()));
    assert!(paths.contains(&"web.login_lockout_secs".to_string()));
}

#[test]
fn web_tls_same_file_and_idle_exceeding_absolute_rejected() {
    let mut cfg = Config::default();
    cfg.web.tls = TlsConfig {
        cert_path: Some("/etc/ssl/x.pem".into()),
        key_path: Some("/etc/ssl/x.pem".into()),
        ..TlsConfig::default()
    };
    cfg.web.session_idle_timeout_secs = 1000;
    cfg.web.session_absolute_timeout_secs = 500;
    let report = cfg.validate();
    let codes: Vec<(String, String)> = report
        .errors()
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect();
    assert!(codes.contains(&("web.tls.key_path".into(), "same_path".into())));
    assert!(codes.contains(&(
        "web.session_idle_timeout_secs".into(),
        "idle_exceeds_absolute".into()
    )));
}

#[test]
fn web_tls_client_cert_auth_config_parses_and_validates() {
    let legacy = Config::from_json(
        r#"{"version":1,"web":{"tls":{"cert_path":"/etc/ssl/cert.pem","key_path":"/etc/ssl/key.pem"}}}"#,
    )
    .unwrap();
    assert_eq!(legacy.web.tls.client_ca_path, None);
    assert!(!legacy.web.tls.require_client_cert);

    let mtls = Config::from_json(
        r#"{"version":1,"web":{"listen":"127.0.0.1:8443","tls":{"cert_path":"/etc/ssl/cert.pem","key_path":"/etc/ssl/key.pem","client_ca_path":"/etc/ssl/clients-ca.pem","require_client_cert":true}}}"#,
    )
    .unwrap();
    assert_eq!(
        mtls.web.tls.client_ca_path.as_deref(),
        Some("/etc/ssl/clients-ca.pem")
    );
    assert!(mtls.web.tls.require_client_cert);
    assert!(
        mtls.validate().is_valid(),
        "{:?}",
        mtls.validate().errors().collect::<Vec<_>>()
    );

    let mut bad = Config::default();
    bad.web.tls = TlsConfig {
        cert_path: Some("/etc/ssl/cert.pem".into()),
        key_path: Some("/etc/ssl/key.pem".into()),
        client_ca_path: Some("relative/ca.pem".into()),
        require_client_cert: false,
    };
    let report = bad.validate();
    assert!(
        report
            .errors()
            .any(|i| i.path == "web.tls.client_ca_path" && i.code == "invalid_path"),
        "issues: {:?}",
        report.issues()
    );

    bad.web.tls.client_ca_path = None;
    bad.web.tls.require_client_cert = true;
    let report = bad.validate();
    assert!(
        report
            .errors()
            .any(|i| i.path == "web.tls.client_ca_path" && i.code == "client_ca_required"),
        "issues: {:?}",
        report.issues()
    );

    bad.web.tls = TlsConfig {
        client_ca_path: Some("/etc/ssl/clients-ca.pem".into()),
        ..TlsConfig::default()
    };
    let report = bad.validate();
    assert!(
        report
            .errors()
            .any(|i| i.path == "web.tls" && i.code == "client_ca_without_tls"),
        "issues: {:?}",
        report.issues()
    );
}

#[test]
fn firewall_validation_errors_are_prefixed() {
    let mut cfg = Config::default();
    cfg.firewall.aliases.push(opnrs_pf::Alias {
        id: Id::parse("bad-alias").unwrap(),
        name: "1BAD".into(),
        kind: opnrs_pf::AliasKind::Host,
        content: vec!["not an ip".into()],
        description: String::new(),
        enabled: true,
    });
    let report = cfg.validate();
    assert!(
        report
            .errors()
            .any(|i| i.path.starts_with("firewall.aliases[0]")),
        "issues: {:?}",
        report.issues()
    );
}

#[test]
fn firewall_rule_referencing_missing_alias_is_rejected() {
    let mut cfg = Config::default();
    cfg.firewall.rules.push(FilterRule {
        id: Id::parse("r1").unwrap(),
        enabled: true,
        action: opnrs_pf::Action::Pass,
        direction: opnrs_pf::Direction::In,
        interface: "em0".into(),
        family: opnrs_pf::AddressFamily::Inet,
        protocol: opnrs_pf::Protocol::Tcp,
        source: Endpoint::any(),
        destination: Endpoint::any().with_port(PortSpec::Alias("NO_SUCH_ALIAS".into())),
        icmp_type: None,
        tcp_flags: None,
        state: opnrs_pf::StateMode::Keep,
        log: false,
        quick: true,
        label: String::new(),
        schedule: None,
        description: String::new(),
        ..Default::default()
    });
    let report = cfg.validate();
    assert!(
        report
            .errors()
            .any(|i| i.path.starts_with("firewall.rules[0]") || i.path.contains("rules[0]")),
        "issues: {:?}",
        report.issues()
    );
}

#[test]
fn nat_validation_errors_are_prefixed() {
    let mut cfg = Config::default();
    cfg.nat = NatConfig {
        port_forwards: vec![PortForward {
            id: Id::parse("pf1").unwrap(),
            enabled: true,
            interface: "em1".into(),
            family: opnrs_pf::AddressFamily::Inet,
            protocol: opnrs_pf::Protocol::Tcp,
            source: AddressSpec::Any,
            destination: AddressSpec::Any,
            destination_port: 0,
            redirect_target: "192.168.1.10".parse().unwrap(),
            redirect_port: 8080,
            description: String::new(),
            ..Default::default()
        }],
        outbound: vec![],
        ..Default::default()
    };
    let report = cfg.validate();
    assert!(
        report.errors().any(|i| i.path.contains("port_forwards[0]")),
        "issues: {:?}",
        report.issues()
    );
}

fn network_with_lan() -> NetworkConfig {
    NetworkConfig {
        interfaces: vec![Interface {
            name: "em0".into(),
            description: "LAN".into(),
            enabled: true,
            ipv4: Ipv4Config::static_address("192.168.1.1".parse().unwrap(), 24),
            ipv6: Ipv6Config::none(),
            mtu: None,
            rdomain: None,
            mpls: false,
        }],
        ..NetworkConfig::default()
    }
}

fn network_with_gateway() -> NetworkConfig {
    let mut net = network_with_lan();
    net.gateways.push(opnrs_net::Gateway {
        id: Id::parse("gw-wan").unwrap(),
        name: "WAN_GW".into(),
        interface: "em0".into(),
        family: opnrs_net::NetFamily::Inet,
        address: "192.168.1.254".parse().unwrap(),
        default_gateway: false,
        far: false,
        description: String::new(),
        enabled: true,
        rtable: None,
    });
    net
}

fn gateway_group(enabled: bool) -> opnrs_net::GatewayGroup {
    opnrs_net::GatewayGroup {
        id: Id::parse("gg-wan").unwrap(),
        name: "WAN_GROUP".into(),
        mode: opnrs_net::GatewayGroupMode::Failover,
        members: vec![opnrs_net::GatewayGroupMember {
            gateway: "WAN_GW".into(),
            weight: None,
        }],
        check_targets: vec![],
        check_interval_secs: 1000,
        check_timeout_ms: 100,
        failures_threshold: 3,
        successes_threshold: 3,
        enabled,
        description: String::new(),
    }
}

fn gateway_rule(gateway: Option<&str>, reply_to: Option<&str>) -> FilterRule {
    FilterRule {
        id: Id::parse("r-gw").unwrap(),
        interface: "em0".into(),
        family: opnrs_pf::AddressFamily::Inet,
        gateway: gateway.map(str::to_string),
        reply_to: reply_to.map(str::to_string),
        ..Default::default()
    }
}

#[test]
fn firewall_rule_gateway_references_require_enabled_gateway_or_group() {
    let mut cfg = Config::default();
    cfg.network = network_with_gateway();
    cfg.network.gateway_groups.push(gateway_group(true));
    cfg.firewall.rules.push(gateway_rule(Some("WAN_GW"), None));
    let report = cfg.validate();
    assert!(
        report.is_valid(),
        "enabled gateway reference errors: {:?}",
        report.errors().collect::<Vec<_>>()
    );

    cfg.firewall.rules[0].gateway = Some("WAN_GROUP".into());
    let report = cfg.validate();
    assert!(
        report.is_valid(),
        "enabled gateway group reference errors: {:?}",
        report.errors().collect::<Vec<_>>()
    );

    cfg.network.gateways[0].enabled = false;
    cfg.firewall.rules[0].gateway = Some("WAN_GW".into());
    let report = cfg.validate();
    assert!(
        report
            .errors()
            .any(|i| i.path == "firewall.rules[0].gateway" && i.code == "disabled_gateway"),
        "issues: {:?}",
        report.issues()
    );

    cfg.network.gateways[0].enabled = true;
    cfg.network.gateway_groups[0].enabled = false;
    cfg.firewall.rules[0].gateway = None;
    cfg.firewall.rules[0].reply_to = Some("WAN_GROUP".into());
    let report = cfg.validate();
    assert!(
        report
            .errors()
            .any(|i| i.path == "firewall.rules[0].reply_to" && i.code == "disabled_gateway"),
        "issues: {:?}",
        report.issues()
    );

    cfg.firewall.rules[0].reply_to = None;
    cfg.firewall.rules[0].gateway = Some("MISSING_GW".into());
    let report = cfg.validate();
    assert!(
        report
            .errors()
            .any(|i| i.path == "firewall.rules[0].gateway" && i.code == "unknown_gateway"),
        "issues: {:?}",
        report.issues()
    );
}

#[test]
fn firewall_rule_unknown_gateway_rejected_without_network_devices() {
    let mut cfg = Config::default();
    cfg.firewall.rules.push(gateway_rule(Some("WAN_GW"), None));
    let report = cfg.validate();
    assert!(
        report
            .errors()
            .any(|i| i.path == "firewall.rules[0].gateway" && i.code == "unknown_gateway"),
        "issues: {:?}",
        report.issues()
    );
}

#[test]
fn dhcp_enabled_without_matching_interface_is_rejected() {
    let mut cfg = Config::default();
    cfg.dhcp.enabled = true;
    cfg.dhcp.interfaces.push(opnrs_services::DhcpInterface {
        interface: "em0".into(),
        subnet: "192.168.1.0".parse().unwrap(),
        subnet_bits: 24,
        range_start: "192.168.1.100".parse().unwrap(),
        range_end: "192.168.1.200".parse().unwrap(),
        routers: vec!["192.168.1.1".parse().unwrap()],
        dns_servers: vec![],
        domain: None,
        ntp_servers: vec![],
        domain_search: vec![],
        next_server: None,
        boot_file: None,
        tftp_server: None,
        reservations: vec![],
        description: String::new(),
    });
    let report = cfg.validate();
    assert!(report
        .errors()
        .any(|i| i.path == "dhcp.interfaces[0].interface" && i.code == "unknown_interface"));

    cfg.network = network_with_lan();
    let report = cfg.validate();
    assert!(
        report.is_valid(),
        "errors: {:?}",
        report.errors().collect::<Vec<_>>()
    );
}

#[test]
fn dhcp_interface_on_wrong_subnet_or_dhcp_mode_is_rejected() {
    let mut cfg = Config::default();
    cfg.network = network_with_lan();
    cfg.network.interfaces[0].ipv4 = Ipv4Config::static_address("10.0.0.1".parse().unwrap(), 24);
    cfg.dhcp.enabled = true;
    cfg.dhcp.interfaces.push(opnrs_services::DhcpInterface {
        interface: "em0".into(),
        subnet: "192.168.1.0".parse().unwrap(),
        subnet_bits: 24,
        range_start: "192.168.1.100".parse().unwrap(),
        range_end: "192.168.1.200".parse().unwrap(),
        routers: vec![],
        dns_servers: vec![],
        domain: None,
        ntp_servers: vec![],
        domain_search: vec![],
        next_server: None,
        boot_file: None,
        tftp_server: None,
        reservations: vec![],
        description: String::new(),
    });
    let report = cfg.validate();
    assert!(
        report.errors().any(|i| i.code == "subnet_mismatch"),
        "issues: {:?}",
        report.issues()
    );

    cfg.network.interfaces[0].ipv4 = Ipv4Config::dhcp();
    let report = cfg.validate();
    assert!(
        report.errors().any(|i| i.code == "interface_not_static"),
        "issues: {:?}",
        report.issues()
    );
}

#[test]
fn dhcp_disabled_skips_cross_checks() {
    let mut cfg = Config::default();
    cfg.dhcp.enabled = false;
    cfg.dhcp.interfaces.push(opnrs_services::DhcpInterface {
        interface: "em0".into(),
        subnet: "192.168.1.0".parse().unwrap(),
        subnet_bits: 24,
        range_start: "192.168.1.100".parse().unwrap(),
        range_end: "192.168.1.200".parse().unwrap(),
        routers: vec![],
        dns_servers: vec![],
        domain: None,
        ntp_servers: vec![],
        domain_search: vec![],
        next_server: None,
        boot_file: None,
        tftp_server: None,
        reservations: vec![],
        description: String::new(),
    });
    let report = cfg.validate();
    assert!(
        report.is_valid(),
        "{:?}",
        report.errors().collect::<Vec<_>>()
    );
}

#[test]
fn wireguard_name_colliding_with_network_device_is_rejected() {
    let mut cfg = Config::default();
    cfg.network = network_with_lan();
    cfg.wireguard.enabled = true;
    cfg.wireguard.interfaces.push(opnrs_services::WgInterface {
        id: Id::parse("wg-bad").unwrap(),
        name: "em0".into(),
        description: String::new(),
        private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
        listen_port: None,
        addresses: vec!["10.9.0.1/24".parse().unwrap()],
        enabled: true,
        peers: vec![],
        rtable: None,
    });
    let report = cfg.validate();
    assert!(
        report.errors().any(|i| i.code == "interface_conflict"),
        "issues: {:?}",
        report.issues()
    );
}

#[test]
fn firewall_unknown_interface_only_warns_when_network_configured() {
    let rule = FilterRule {
        id: Id::parse("r1").unwrap(),
        enabled: true,
        action: opnrs_pf::Action::Pass,
        direction: opnrs_pf::Direction::In,
        interface: "em9".into(),
        family: opnrs_pf::AddressFamily::Any,
        protocol: opnrs_pf::Protocol::Any,
        source: Endpoint::any(),
        destination: Endpoint::any(),
        icmp_type: None,
        tcp_flags: None,
        state: opnrs_pf::StateMode::Keep,
        log: false,
        quick: true,
        label: String::new(),
        schedule: None,
        description: String::new(),
        ..Default::default()
    };

    let mut cfg = Config::default();
    cfg.firewall.rules.push(rule.clone());
    let report = cfg.validate();
    assert!(report.is_valid());
    assert!(!report
        .issues()
        .iter()
        .any(|i| i.code == "unknown_interface"));

    cfg.network = network_with_lan();
    let report = cfg.validate();
    assert!(report.is_valid());
    assert!(report
        .warnings()
        .any(|i| i.path == "firewall.rules[0].interface" && i.code == "unknown_interface"));
}

#[test]
fn user_validation_rules_and_prefixes() {
    // no active admin
    let mut cfg = Config::default();
    cfg.users.push(User {
        id: Id::parse("u1").unwrap(),
        username: "viewer".into(),
        password_hash: "$argon2id$v=19$m=4096,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo".into(),
        role: Role::Viewer,
        description: String::new(),
        disabled: false,
        totp_secret: None,
        totp_enabled: false,
        permissions: Vec::new(),
    });
    let report = cfg.validate();
    assert!(report
        .errors()
        .any(|i| i.path == "users" && i.code == "no_active_admin"));

    // disabled admin doesn't count
    let mut cfg = Config::default();
    cfg.users.push(User {
        id: Id::parse("u1").unwrap(),
        username: "admin".into(),
        password_hash: "$argon2id$v=19$m=4096,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo".into(),
        role: Role::Admin,
        description: String::new(),
        disabled: true,
        totp_secret: None,
        totp_enabled: false,
        permissions: Vec::new(),
    });
    let report = cfg.validate();
    assert!(report.errors().any(|i| i.code == "no_active_admin"));

    // valid admin passes
    let cfg = admin_user("admin");
    assert!(
        cfg.validate().is_valid(),
        "{:?}",
        cfg.validate().errors().collect::<Vec<_>>()
    );

    // duplicate username case-insensitively and duplicate id
    let mut cfg = admin_user("admin");
    cfg.users.push(User {
        id: Id::parse("admin-id").unwrap(),
        username: "ADMIN".into(),
        password_hash: "$argon2id$v=19$m=4096,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo".into(),
        role: Role::Admin,
        description: String::new(),
        disabled: false,
        totp_secret: None,
        totp_enabled: false,
        permissions: Vec::new(),
    });
    let report = cfg.validate();
    assert!(report.errors().any(|i| i.code == "duplicate_username"));
    assert!(report.errors().any(|i| i.code == "duplicate_id"));

    // invalid username from User::validate prefixed under users[i]
    let mut cfg = admin_user("admin");
    cfg.users.push(User {
        id: Id::parse("u2").unwrap(),
        username: "Bad User".into(),
        password_hash: "not-a-hash".into(),
        role: Role::Operator,
        description: String::new(),
        disabled: false,
        totp_secret: None,
        totp_enabled: false,
        permissions: Vec::new(),
    });
    let report = cfg.validate();
    assert!(
        report.errors().any(|i| i.path.starts_with("users[1]")),
        "issues: {:?}",
        report.issues()
    );
}

#[test]
fn validate_installed_requires_active_admin_for_empty_users() {
    let cfg = Config::default();
    assert!(
        cfg.validate().is_valid(),
        "default bootstrap validation should stay valid"
    );
    let report = cfg.validate_installed();
    assert!(
        report
            .errors()
            .any(|i| i.path == "users" && i.code == "no_active_admin"),
        "issues: {:?}",
        report.issues()
    );
    assert!(cfg.validate_active_admin().has_errors());
    let admin = admin_user("admin");
    assert!(
        admin.validate_installed().is_valid(),
        "{:?}",
        admin.validate_installed().errors().collect::<Vec<_>>()
    );
    assert!(admin.validate_active_admin().is_valid());
}

#[test]
fn api_token_validation() {
    let mut cfg = Config::default();
    cfg.api_tokens.push(ApiToken {
        id: Id::parse("t1").unwrap(),
        name: "monitor".into(),
        token_hash: "short".into(),
        role: Role::Viewer,
        description: String::new(),
        disabled: false,
        expires_at: None,
        created_at: 0,
    });
    let report = cfg.validate();
    assert!(report
        .errors()
        .any(|i| i.path == "api_tokens[0].token_hash" && i.code == "invalid_hash"));

    cfg.api_tokens[0].token_hash = "a".repeat(64);
    cfg.api_tokens[0].created_at = 100;
    cfg.api_tokens[0].expires_at = Some(50);
    let report = cfg.validate();
    assert!(report
        .errors()
        .any(|i| i.path == "api_tokens[0].expires_at" && i.code == "invalid_expiry"));

    cfg.api_tokens[0].expires_at = Some(200);
    cfg.api_tokens.push(ApiToken {
        id: Id::parse("t2").unwrap(),
        name: "monitor".into(),
        token_hash: "b".repeat(64),
        role: Role::Admin,
        description: String::new(),
        disabled: false,
        expires_at: None,
        created_at: 0,
    });
    let report = cfg.validate();
    assert!(report.errors().any(|i| i.code == "duplicate_name"));
}

#[test]
fn plugin_list_validation() {
    let mut cfg = Config::default();
    cfg.plugins.enabled = vec!["firewall".into(), "firewall".into(), "Bad Id".into()];
    let report = cfg.validate();
    assert!(report.errors().any(|i| i.code == "duplicate_plugin"));
    assert!(report.errors().any(|i| i.code == "invalid_plugin_id"));
}

#[test]
fn theme_serde_uses_kebab_case() {
    assert_eq!(
        serde_json::to_string(&Theme::OpnsenseDark).unwrap(),
        "\"opnsense-dark\""
    );
    let t: Theme = serde_json::from_str("\"opnsense\"").unwrap();
    assert_eq!(t, Theme::Opnsense);
    assert_eq!(Theme::OpnsenseDark.as_str(), "opnsense-dark");
}

// ------------------------- ConfigStore tests -------------------------

fn store_in(dir: &tempfile::TempDir) -> ConfigStore {
    ConfigStore::new(dir.path().join("config.toml"), dir.path().join("history"))
}

#[test]
fn store_save_load_and_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir);
    assert!(!store.exists());
    assert!(store.load().is_err());
    let mut cfg = admin_user("admin");
    cfg.system.hostname = "edge".into();
    let rev = store.save(&cfg, "initial").unwrap();
    assert!(store.exists());
    assert_eq!(store.load().unwrap(), cfg);
    assert_eq!(rev.note, "initial");
    assert_eq!(rev.sha256.len(), 64);
    let mode = std::fs::metadata(store.config_path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "config file contains secrets and must be 0600");
    let rev_path = store.history_dir().join(format!("{}.json", rev.id));
    let rmode = std::fs::metadata(rev_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(rmode, 0o600);
}

#[test]
fn store_rejects_invalid_config_and_preserves_current() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir);
    let cfg = admin_user("admin");
    store.save(&cfg, "good").unwrap();
    let mut bad = cfg.clone();
    bad.system.hostname = "INVALID HOST".into();
    let err = store.save(&bad, "bad").unwrap_err();
    assert!(
        matches!(err, opnrs_core::Error::Validation(_)),
        "unexpected: {err:?}"
    );
    assert_eq!(store.load().unwrap(), cfg);
    assert_eq!(store.list_revisions().unwrap().len(), 1);
}

#[test]
fn store_lists_revisions_newest_first_and_rolls_back() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir);
    let mut cfg = admin_user("admin");
    cfg.system.hostname = "v1".into();
    let r1 = store.save(&cfg, "v1").unwrap();
    cfg.system.hostname = "v2".into();
    let r2 = store.save(&cfg, "v2").unwrap();
    let revisions = store.list_revisions().unwrap();
    assert_eq!(revisions.len(), 2);
    assert_eq!(revisions[0].id, r2.id);
    assert_eq!(revisions[1].id, r1.id);
    assert_ne!(r1.id, r2.id);
    assert_eq!(store.load_revision(&r1.id).unwrap().system.hostname, "v1");
    let rolled = store.rollback_to(&r1.id).unwrap();
    assert_eq!(rolled.system.hostname, "v1");
    assert_eq!(store.load().unwrap().system.hostname, "v1");
    let revisions = store.list_revisions().unwrap();
    assert_eq!(revisions.len(), 3);
    assert!(revisions[0].note.contains(&r1.id));
    assert_eq!(store.revision(&r1.id).unwrap(), r1);
}

#[test]
fn store_rejects_unsafe_revision_ids() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir);
    for bad in ["../config", "a/b", "", "x.json", "id with space"] {
        assert!(store.load_revision(bad).is_err(), "{bad:?}");
        assert!(store.revision(bad).is_err(), "{bad:?}");
    }
    let err = store.load_revision("does-not-exist").unwrap_err();
    assert!(matches!(err, opnrs_core::Error::NotFound(_)));
}

#[test]
fn store_prunes_old_revisions() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir).with_retain(2);
    let mut cfg = admin_user("admin");
    let mut ids = Vec::new();
    for i in 0..4 {
        cfg.system.timezone = format!("UTC");
        cfg.system.domain = format!("lan{i}");
        ids.push(store.save(&cfg, &format!("save {i}")).unwrap().id);
    }
    let revisions = store.list_revisions().unwrap();
    assert_eq!(revisions.len(), 2);
    let kept: Vec<String> = revisions.iter().map(|r| r.id.clone()).collect();
    assert!(kept.contains(&ids[2]) && kept.contains(&ids[3]));
    assert!(!kept.contains(&ids[0]) && !kept.contains(&ids[1]));
}

#[test]
fn store_handles_corrupt_revision_files_gracefully() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir);
    let cfg = admin_user("admin");
    let rev = store.save(&cfg, "good").unwrap();
    std::fs::write(store.history_dir().join("garbage.json"), "not json").unwrap();
    std::fs::write(store.history_dir().join("notes.txt"), "ignore me").unwrap();
    let revisions = store.list_revisions().unwrap();
    assert_eq!(revisions.len(), 1);
    assert_eq!(revisions[0].id, rev.id);
    assert!(store.load_revision("garbage").is_err());
    // corrupt current config surfaces as an error
    std::fs::write(store.config_path(), "this is [not toml").unwrap();
    assert!(store.load().is_err());
}

#[test]
fn store_sanitizes_revision_notes() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir);
    let cfg = admin_user("admin");
    let rev = store.save(&cfg, "line1\nline2\t\u{0007}").unwrap();
    let stored = store.revision(&rev.id).unwrap();
    assert!(!stored.note.contains('\n'));
    assert!(!stored.note.contains('\t'));
    assert!(stored.note.contains("line1line2"));
}

#[test]
fn store_existing_installation_rejects_zero_users() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir);
    let cfg = admin_user("admin");
    store.save(&cfg, "baseline").unwrap();
    let baseline_revisions = store.list_revisions().unwrap().len();

    let mut zero = cfg.clone();
    zero.users.clear();
    let err = store.save(&zero, "import zero users").unwrap_err();
    assert!(
        matches!(err, opnrs_core::Error::Validation(_)),
        "unexpected: {err:?}"
    );
    assert!(err.to_string().contains("no_active_admin"), "{err}");
    assert_eq!(store.load().unwrap(), cfg);
    assert_eq!(store.list_revisions().unwrap().len(), baseline_revisions);
}

#[test]
fn store_load_rejects_stored_config_with_zero_users() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir);
    std::fs::create_dir_all(store.config_path().parent().unwrap()).unwrap();
    let toml = Config::default().to_toml().unwrap();
    std::fs::write(store.config_path(), &toml).unwrap();
    let err = store.load().unwrap_err();
    assert!(
        matches!(err, opnrs_core::Error::Validation(_)),
        "unexpected: {err:?}"
    );
    assert!(err.to_string().contains("no_active_admin"), "{err}");
}

#[test]
fn store_write_failure_keeps_old_revisions_unpruned() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir).with_retain(1);
    let mut cfg = admin_user("admin");
    cfg.system.hostname = "v1".into();
    store.save(&cfg, "first").unwrap();
    cfg.system.hostname = "v2".into();
    store.save(&cfg, "second").unwrap();
    assert_eq!(store.list_revisions().unwrap().len(), 1);

    // Force the current-config write to fail while the history directory is
    // still writable; the retained revision must not be pruned.
    std::fs::remove_file(store.config_path()).unwrap();
    std::fs::create_dir(store.config_path()).unwrap();
    cfg.system.hostname = "v3".into();
    assert!(store.save(&cfg, "third").is_err());
    assert_eq!(store.list_revisions().unwrap().len(), 1);
}

#[test]
fn store_save_revision_write_failure_preserves_current_config() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir);
    let mut cfg = admin_user("admin");
    cfg.system.hostname = "v1".into();
    let r1 = store.save(&cfg, "v1").unwrap();
    let old_toml = std::fs::read_to_string(store.config_path()).unwrap();

    let moved = dir.path().join("history-old");
    std::fs::rename(store.history_dir(), &moved).unwrap();
    std::fs::write(store.history_dir(), "not a directory").unwrap();

    cfg.system.hostname = "v2".into();
    assert!(store.save(&cfg, "v2").is_err());
    assert_eq!(
        std::fs::read_to_string(store.config_path()).unwrap(),
        old_toml
    );
    assert_eq!(store.load().unwrap().system.hostname, "v1");

    std::fs::remove_file(store.history_dir()).unwrap();
    std::fs::rename(&moved, store.history_dir()).unwrap();
    let revisions = store.list_revisions().unwrap();
    assert_eq!(revisions.len(), 1);
    assert_eq!(revisions[0].id, r1.id);
}

#[test]
fn store_load_revision_verifies_hash_and_id_and_rejects_zero_users() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir);
    let cfg = admin_user("admin");
    let rev = store.save(&cfg, "good").unwrap();
    let path = store.history_dir().join(format!("{}.json", rev.id));
    let original: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();

    let mut tampered = original.clone();
    let toml = tampered["toml"].as_str().unwrap().to_string();
    tampered["toml"] = json!(format!("{toml}\n# tampered"));
    std::fs::write(&path, serde_json::to_vec(&tampered).unwrap()).unwrap();
    let err = store.load_revision(&rev.id).unwrap_err();
    assert!(err.to_string().contains("hash mismatch"), "{err}");

    let mut tampered = original.clone();
    tampered["meta"]["id"] = json!("different-revision-id");
    std::fs::write(&path, serde_json::to_vec(&tampered).unwrap()).unwrap();
    assert!(store.load_revision(&rev.id).is_err());
    assert!(store.revision(&rev.id).is_err());

    let mut tampered = original.clone();
    tampered["meta"]["sha256"] = json!("0".repeat(64));
    std::fs::write(&path, serde_json::to_vec(&tampered).unwrap()).unwrap();
    assert!(store.load_revision(&rev.id).is_err());
    std::fs::write(&path, serde_json::to_vec(&original).unwrap()).unwrap();
    assert_eq!(store.revision(&rev.id).unwrap(), rev);

    let zero_toml = Config::default().to_toml().unwrap();
    let zero_id = "20260101T000000000Z-zero";
    let zero_body = json!({
        "meta": {
            "id": zero_id,
            "created_at": "2026-01-01T00:00:00.000000000Z",
            "note": "legacy zero-user revision",
            "sha256": sha256_hex(zero_toml.as_bytes()),
        },
        "toml": zero_toml,
    });
    std::fs::write(
        store.history_dir().join(format!("{zero_id}.json")),
        serde_json::to_vec(&zero_body).unwrap(),
    )
    .unwrap();
    let err = store.load_revision(zero_id).unwrap_err();
    assert!(
        matches!(err, opnrs_core::Error::Validation(_)),
        "unexpected: {err:?}"
    );
    assert!(err.to_string().contains("no_active_admin"), "{err}");
    assert!(store.rollback_to(zero_id).is_err());
    assert_eq!(store.load().unwrap(), cfg);
    assert_eq!(store.revision(&rev.id).unwrap(), rev);
}

#[test]
fn store_prune_orders_revisions_by_subsecond_timestamp() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir).with_retain(2);
    let cfg = admin_user("admin");
    let toml = cfg.to_toml().unwrap();
    let sha = sha256_hex(toml.as_bytes());
    std::fs::create_dir_all(store.history_dir()).unwrap();
    let write_rev = |id: &str, created_at: &str| {
        let body = json!({
            "meta": {
                "id": id,
                "created_at": created_at,
                "note": "seeded",
                "sha256": sha,
            },
            "toml": toml,
        });
        std::fs::write(
            store.history_dir().join(format!("{id}.json")),
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
    };
    // IDs sort opposite to their subsecond timestamps.
    write_rev("zzz-older", "2000-01-01T00:00:00.100Z");
    write_rev("aaa-newer", "2000-01-01T00:00:00.900Z");

    let listed = store.list_revisions().unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].id, "aaa-newer");
    assert_eq!(listed[1].id, "zzz-older");

    let new_rev = store.save(&cfg, "new").unwrap();
    let revisions = store.list_revisions().unwrap();
    assert_eq!(revisions.len(), 2);
    assert_eq!(revisions[0].id, new_rev.id);
    assert!(revisions.iter().any(|r| r.id == "aaa-newer"));
    assert!(!revisions.iter().any(|r| r.id == "zzz-older"));
    assert!(!store.history_dir().join("zzz-older.json").exists());
}

#[test]
fn store_recovers_missing_config_from_last_good() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir);
    let mut cfg = admin_user("admin");
    cfg.system.hostname = "fw01".into();
    store.save(&cfg, "initial").unwrap();
    let last_good = store.last_good_path();
    assert!(last_good.exists());
    assert_eq!(
        std::fs::metadata(&last_good).unwrap().permissions().mode() & 0o777,
        0o600
    );

    std::fs::remove_file(store.config_path()).unwrap();
    let (loaded, recovery): (Config, Option<LoadRecovery>) = store.load_or_recover().unwrap();
    assert_eq!(loaded, cfg);
    assert_eq!(
        recovery.unwrap().source,
        RecoverySource::LastGood,
        "missing config should recover from last-known-good copy"
    );
    assert_eq!(store.load().unwrap(), cfg);
    assert_eq!(
        std::fs::metadata(store.config_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn store_recovers_corrupt_config_from_last_good() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir);
    let cfg = admin_user("admin");
    store.save(&cfg, "initial").unwrap();
    std::fs::write(store.config_path(), "this is [not toml").unwrap();

    assert!(store.load().is_err(), "strict load must reject corruption");
    let (loaded, recovery) = store.load_or_recover().unwrap();
    assert_eq!(loaded, cfg);
    assert_eq!(recovery.unwrap().source, RecoverySource::LastGood);
    assert_eq!(store.load().unwrap(), cfg);
    assert_eq!(
        std::fs::metadata(store.config_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn store_recovers_from_newest_revision_when_last_good_is_gone_or_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir);
    let mut cfg = admin_user("admin");
    cfg.system.hostname = "v1".into();
    store.save(&cfg, "v1").unwrap();
    cfg.system.hostname = "v2".into();
    let newest = store.save(&cfg, "v2").unwrap();

    std::fs::remove_file(store.config_path()).unwrap();
    std::fs::write(store.last_good_path(), "broken backup").unwrap();
    let (loaded, recovery) = store.load_or_recover().unwrap();
    assert_eq!(loaded, cfg);
    assert_eq!(
        recovery.unwrap().source,
        RecoverySource::Revision(newest.id.clone())
    );
    assert_eq!(store.load().unwrap().system.hostname, "v2");
    assert_eq!(
        std::fs::read_to_string(store.last_good_path()).unwrap(),
        std::fs::read_to_string(store.config_path()).unwrap()
    );
}

#[test]
fn store_creates_private_config_directory_for_new_install() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("etc/opnrs/config.toml");
    let store = ConfigStore::new(&config_path, dir.path().join("var/db/opnrs/revisions"));
    let cfg = admin_user("admin");
    store.save(&cfg, "initial").unwrap();
    let mode = std::fs::metadata(config_path.parent().unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700);
}

#[test]
fn store_load_or_recover_returns_primary_error_when_no_source_is_usable() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir);
    std::fs::create_dir_all(store.config_path().parent().unwrap()).unwrap();
    std::fs::write(store.config_path(), "this is [not toml").unwrap();
    let err = store.load_or_recover().unwrap_err();
    assert!(
        matches!(err, opnrs_core::Error::Serialization(_)),
        "{err:?}"
    );
    let missing = ConfigStore::new(
        dir.path().join("missing/config.toml"),
        dir.path().join("missing/history"),
    );
    let err = missing.load_or_recover().unwrap_err();
    assert!(matches!(err, opnrs_core::Error::NotFound(_)), "{err:?}");
}

#[test]
fn store_load_or_recover_refreshes_missing_last_good_for_valid_config() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir);
    let cfg = admin_user("admin");
    let text = cfg.to_toml().unwrap();
    std::fs::create_dir_all(store.config_path().parent().unwrap()).unwrap();
    std::fs::write(store.config_path(), &text).unwrap();
    assert!(!store.last_good_path().exists());

    let (loaded, recovery) = store.load_or_recover().unwrap();
    assert_eq!(loaded, cfg);
    assert!(recovery.is_none());
    assert_eq!(
        std::fs::read_to_string(store.last_good_path()).unwrap(),
        text
    );
}
