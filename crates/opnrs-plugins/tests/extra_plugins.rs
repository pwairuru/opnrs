#![allow(clippy::field_reassign_with_default)]

use opnrs_config::Config;
use opnrs_plugins::PluginRegistry;
use opnrs_services::dvmrp::{DvmrpConfig, DvmrpInterface};
use opnrs_services::eigrp::EigrpConfig;
use opnrs_services::ifstated::{IfstatedConfig, IfstatedState, IfstatedTransition};
use opnrs_services::inetd::{InetdConfig, InetdProtocol, InetdService, InetdSocketType};
use opnrs_services::ipsec::{IpsecConfig, IpsecIkeVersion, IpsecMode, IpsecTunnel, SasyncdControl};
use opnrs_services::ldp::{LdpConfig, LdpTransportPreference};
use opnrs_services::mrouted::{MroutedConfig, MroutedInterface};
use opnrs_services::npppd::{NpppdConfig, NpppdProtocol, NpppdUser};
use opnrs_services::nsd::{NsdConfig, NsdRecord, NsdRecordType, NsdZone};
use opnrs_services::relayd::{RelaydBackend, RelaydConfig, RelaydProtocol, RelaydRelay};
use opnrs_services::rip::{RipConfig, RipFamily, RipInterface};
use opnrs_services::routing::{OspfAddressFamily, OspfArea, OspfInterface};
use serde_json::json;

fn cfg_with_vether() -> Config {
    let mut cfg: Config = serde_json::from_value(json!({
        "network": {
            "interfaces": [{
                "name": "vether0",
                "description": "test",
                "enabled": true,
                "ipv4": { "mode": "static", "address": "10.250.0.1", "subnet_bits": 24 },
                "ipv6": { "mode": "static", "address": "fd10:250::1", "prefix_len": 64 }
            }]
        }
    }))
    .unwrap();
    cfg.plugins = Default::default();
    cfg
}

fn has_artifact<'a>(
    out: &'a opnrs_core::artifact::RenderOutput,
    path: &str,
) -> &'a opnrs_core::artifact::Artifact {
    out.artifacts
        .iter()
        .find(|a| a.path == path)
        .unwrap_or_else(|| panic!("missing artifact {path}"))
}

fn cmd_str(c: &opnrs_core::exec::CommandSpec) -> String {
    c.redacted()
}

#[test]
fn ipsec_plugin_renders_iked_ikev1_and_sasyncd() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = Config::default();
    cfg.ipsec = IpsecConfig {
        enabled: true,
        tunnels: vec![
            IpsecTunnel {
                name: "v2".into(),
                version: IpsecIkeVersion::Ikev2,
                mode: IpsecMode::Active,
                local_gateway: "192.168.100.140".parse().unwrap(),
                remote_gateway: "192.168.100.141".parse().unwrap(),
                local_network: "10.250.0.0/24".parse().unwrap(),
                remote_network: "10.251.0.0/24".parse().unwrap(),
                psk: Some("SecretPSK2026".into()),
                auth: opnrs_services::ipsec::IpsecAuth::Psk,
                local_cert_path: None,
                local_key_path: None,
                ca_path: None,
                srcid: None,
                dstid: None,
                config_pool: None,
                request_address: false,
                dns_servers: Vec::new(),
                ikeauth: None,
            },
            IpsecTunnel {
                name: "v1".into(),
                version: IpsecIkeVersion::Ikev1,
                mode: IpsecMode::Passive,
                local_gateway: "192.168.100.140".parse().unwrap(),
                remote_gateway: "192.168.100.142".parse().unwrap(),
                local_network: "10.250.0.0/24".parse().unwrap(),
                remote_network: "10.252.0.0/24".parse().unwrap(),
                psk: Some("LegacyPSK2026".into()),
                auth: opnrs_services::ipsec::IpsecAuth::Psk,
                local_cert_path: None,
                local_key_path: None,
                ca_path: None,
                srcid: None,
                dstid: None,
                config_pool: None,
                request_address: false,
                dns_servers: Vec::new(),
                ikeauth: None,
            },
        ],
        sasyncd_enabled: true,
        sasyncd_peers: vec!["192.168.100.141".parse().unwrap()],
        sasyncd_interface: Some("carp0".into()),
        sasyncd_sharedkey: Some(format!("0x{}", "ab".repeat(32))),
        sasyncd_control: SasyncdControl::Iked,
        radius: None,
    };
    let out = reg.render_all(&cfg).unwrap();
    let iked = has_artifact(&out, "etc/opnrs/iked.conf");
    assert_eq!(iked.mode, 0o600);
    assert!(iked.sensitive);
    assert!(String::from_utf8_lossy(&iked.content).contains("psk \"SecretPSK2026\""));
    let v1 = has_artifact(&out, "etc/isakmpd/isakmpd.conf");
    assert_eq!(v1.mode, 0o600);
    assert!(v1.sensitive);
    let policy = has_artifact(&out, "etc/isakmpd/isakmpd.policy");
    assert_eq!(policy.mode, 0o600);
    assert!(policy.content.is_empty());
    let sa = has_artifact(&out, "etc/opnrs/sasyncd.conf");
    assert_eq!(sa.mode, 0o600);
    assert!(sa.sensitive);
    let validators: Vec<String> = out.validators.iter().map(cmd_str).collect();
    assert!(validators.contains(&"iked -n -f @ROOT@/etc/opnrs/iked.conf".to_string()));
    assert!(validators.contains(&"sasyncd -n -c @ROOT@/etc/opnrs/sasyncd.conf".to_string()));
    let reloads: Vec<String> = out.reloads.iter().map(cmd_str).collect();
    for expected in [
        "rcctl restart iked",
        "rcctl restart isakmpd",
        "rcctl restart sasyncd",
    ] {
        assert!(
            reloads.contains(&expected.to_string()),
            "{expected} not in {reloads:?}"
        );
    }
    let services = reg.enabled_services(&cfg).unwrap();
    let names: Vec<&str> = services.iter().map(|s| s.name.as_str()).collect();
    assert!(names.contains(&"iked"));
    assert!(names.contains(&"isakmpd"));
    assert!(names.contains(&"sasyncd"));
    let iked_svc = services.iter().find(|s| s.name == "iked").unwrap();
    assert_eq!(iked_svc.flags, vec!["-f", "/etc/opnrs/iked.conf"]);
    let sync_svc = services.iter().find(|s| s.name == "sasyncd").unwrap();
    assert_eq!(sync_svc.flags, vec!["-c", "/etc/opnrs/sasyncd.conf"]);
}

#[test]
fn relayd_nsd_inetd_ifstated_plugins_render_and_declare_services() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = Config::default();
    cfg.relayd = RelaydConfig {
        enabled: true,
        relays: vec![RelaydRelay {
            name: "web".into(),
            listen_address: "127.0.0.1".parse().unwrap(),
            listen_port: 18082,
            protocol: RelaydProtocol::Http,
            backends: vec![RelaydBackend {
                address: "127.0.0.1".parse().unwrap(),
                port: 18083,
            }],
            check_path: Some("/".into()),
            ..RelaydRelay::default()
        }],
        ..RelaydConfig::default()
    };
    cfg.nsd = NsdConfig {
        enabled: true,
        listen: vec!["127.0.0.1".parse().unwrap()],
        port: 15353,
        zones: vec![NsdZone {
            name: "live.example".into(),
            default_ttl: 3600,
            records: vec![NsdRecord {
                name: "fw".into(),
                record_type: NsdRecordType::A,
                value: "192.0.2.10".into(),
                ttl: None,
            }],
        }],
    };
    cfg.inetd = InetdConfig {
        enabled: true,
        services: vec![InetdService {
            service: "daytime".into(),
            bind_address: Some("127.0.0.1".parse().unwrap()),
            socket_type: InetdSocketType::Stream,
            protocol: InetdProtocol::Tcp,
            wait: false,
            max_instances: None,
            user: "root".into(),
            internal: true,
            program: String::new(),
            args: vec![],
        }],
    };
    cfg.ifstated = IfstatedConfig {
        enabled: true,
        init_state: Some("up".into()),
        states: vec![
            IfstatedState {
                name: "up".into(),
                init_commands: vec!["logger up".into()],
                transitions: vec![IfstatedTransition {
                    expression: "vether0.link.down".into(),
                    commands: vec![],
                    set_state: Some("down".into()),
                }],
            },
            IfstatedState {
                name: "down".into(),
                init_commands: vec![],
                transitions: vec![IfstatedTransition {
                    expression: "vether0.link.up".into(),
                    commands: vec![],
                    set_state: Some("up".into()),
                }],
            },
        ],
    };
    let out = reg.render_all(&cfg).unwrap();
    has_artifact(&out, "etc/opnrs/relayd.conf");
    has_artifact(&out, "var/nsd/opnrs/nsd.conf");
    has_artifact(&out, "var/nsd/opnrs/zones/live.example.zone");
    has_artifact(&out, "etc/opnrs/inetd.conf");
    has_artifact(&out, "etc/opnrs/ifstated.conf");
    let validators: Vec<String> = out.validators.iter().map(cmd_str).collect();
    assert!(validators.contains(&"relayd -n -f @ROOT@/etc/opnrs/relayd.conf".to_string()));
    assert!(validators.contains(&"nsd-checkconf @ROOT@/var/nsd/opnrs/nsd.conf".to_string()));
    assert!(validators
        .iter()
        .any(|v| v.starts_with("nsd-checkzone live.example ")));
    assert!(validators.contains(&"ifstated -n -f @ROOT@/etc/opnrs/ifstated.conf".to_string()));
    assert!(
        !validators.iter().any(|v| v.starts_with("inetd")),
        "inetd has no configtest"
    );
    let services = reg.enabled_services(&cfg).unwrap();
    let by_name = |n: &str| services.iter().find(|s| s.name == n).unwrap();
    assert_eq!(
        by_name("relayd").flags,
        vec!["-f", "/etc/opnrs/relayd.conf"]
    );
    assert_eq!(by_name("nsd").flags, vec!["-c", "/var/nsd/opnrs/nsd.conf"]);
    assert_eq!(by_name("inetd").flags, vec!["/etc/opnrs/inetd.conf"]);
    assert_eq!(
        by_name("ifstated").flags,
        vec!["-f", "/etc/opnrs/ifstated.conf"]
    );
}

#[test]
fn routing_plugin_renders_all_extra_daemons_and_dual_stack_services() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = cfg_with_vether();
    cfg.ospf.enabled = true;
    cfg.ospf.router_id = Some("10.250.0.1".parse().unwrap());
    cfg.ospf.areas = vec![OspfArea {
        area_id: "0.0.0.0".parse().unwrap(),
        interfaces: vec![
            OspfInterface {
                name: "vether0".into(),
                passive: true,
                metric: Some(10),
                family: OspfAddressFamily::Inet,
            },
            OspfInterface {
                name: "vether0".into(),
                passive: true,
                metric: Some(10),
                family: OspfAddressFamily::Inet6,
            },
        ],
    }];
    cfg.rip = RipConfig {
        enabled: true,
        interfaces: vec![
            RipInterface {
                name: "vether0".into(),
                family: RipFamily::Inet,
                cost: Some(2),
            },
            RipInterface {
                name: "vether0".into(),
                family: RipFamily::Inet6,
                cost: None,
            },
        ],
        ipv6_ignore_interfaces: vec!["em0".into()],
        ..Default::default()
    };
    cfg.dvmrp = DvmrpConfig {
        enabled: true,
        interfaces: vec![DvmrpInterface {
            name: "vether0".into(),
            passive: true,
            metric: Some(10),
            igmp_version: Some(2),
        }],
        ..Default::default()
    };
    cfg.ldp = LdpConfig {
        enabled: true,
        router_id: Some("10.250.0.1".parse().unwrap()),
        transport_preference: LdpTransportPreference::Ipv4,
        ipv4_enabled: true,
        ipv4_interfaces: vec![opnrs_services::ldp::LdpInterface {
            name: "vether0".into(),
            ..Default::default()
        }],
        ipv6_enabled: true,
        ipv6_transport_address: Some("fd10:250::1".parse().unwrap()),
        ipv6_interfaces: vec![opnrs_services::ldp::LdpInterface {
            name: "vether0".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    cfg.mrouted = MroutedConfig {
        enabled: true,
        interfaces: vec![MroutedInterface {
            name: "vether0".into(),
            metric: Some(1),
            threshold: Some(1),
        }],
        ..Default::default()
    };
    cfg.eigrp = EigrpConfig {
        enabled: true,
        router_id: Some("10.250.0.1".parse().unwrap()),
        ipv4_asn: Some(65001),
        ipv4_interfaces: vec!["vether0".into()],
        ipv6_asn: Some(65001),
        ipv6_interfaces: vec!["vether0".into()],
        ..Default::default()
    };
    let out = reg.render_all(&cfg).unwrap();
    for path in [
        "etc/opnrs/ospfd.conf",
        "etc/opnrs/ospf6d.conf",
        "etc/opnrs/ripd.conf",
        "etc/opnrs/dvmrpd.conf",
        "etc/opnrs/ldpd.conf",
        "etc/opnrs/mrouted.conf",
        "etc/opnrs/eigrpd.conf",
    ] {
        has_artifact(&out, path);
    }
    let validators: Vec<String> = out.validators.iter().map(cmd_str).collect();
    for expected in [
        "ospfd -n -f @ROOT@/etc/opnrs/ospfd.conf",
        "ospf6d -n -f @ROOT@/etc/opnrs/ospf6d.conf",
        "ripd -n -f @ROOT@/etc/opnrs/ripd.conf",
        "dvmrpd -n -f @ROOT@/etc/opnrs/dvmrpd.conf",
        "ldpd -n -f @ROOT@/etc/opnrs/ldpd.conf",
        "eigrpd -n -f @ROOT@/etc/opnrs/eigrpd.conf",
    ] {
        assert!(
            validators.contains(&expected.to_string()),
            "missing validator {expected}"
        );
    }
    // sysctl mforwarding validator precedes dvmrpd configtest
    let sysctl_idx = validators
        .iter()
        .position(|v| v == "sysctl net.inet.ip.mforwarding=1")
        .unwrap();
    let dvmrp_idx = validators
        .iter()
        .position(|v| v == "dvmrpd -n -f @ROOT@/etc/opnrs/dvmrpd.conf")
        .unwrap();
    assert!(sysctl_idx < dvmrp_idx);

    let services = reg.enabled_services(&cfg).unwrap();
    let names: Vec<&str> = services.iter().map(|s| s.name.as_str()).collect();
    for expected in [
        "ospfd", "ospf6d", "ripd", "route6d", "dvmrpd", "ldpd", "mrouted", "eigrpd",
    ] {
        assert!(
            names.contains(&expected),
            "missing service {expected} in {names:?}"
        );
    }
    // Ensure no collisions from duplicate service names in the registry output.
    let mut unique = names.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), names.len());
}

#[test]
fn routing_extra_config_passes_registry_validation() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = cfg_with_vether();
    cfg.ospf.enabled = true;
    cfg.ospf.router_id = Some("10.250.0.1".parse().unwrap());
    cfg.ospf.areas = vec![OspfArea {
        area_id: "0.0.0.0".parse().unwrap(),
        interfaces: vec![OspfInterface {
            name: "vether0".into(),
            passive: true,
            metric: None,
            family: OspfAddressFamily::Inet6,
        }],
    }];
    cfg.rip = RipConfig {
        enabled: true,
        interfaces: vec![RipInterface {
            name: "vether0".into(),
            family: RipFamily::Inet,
            cost: Some(1),
        }],
        ..Default::default()
    };
    cfg.eigrp = EigrpConfig {
        enabled: true,
        router_id: Some("10.250.0.1".parse().unwrap()),
        ipv4_asn: Some(65001),
        ipv4_interfaces: vec!["vether0".into()],
        ..Default::default()
    };
    let report = reg.validate_config(&cfg);
    assert!(
        report.is_valid(),
        "{:?}",
        report.errors().collect::<Vec<_>>()
    );
}

#[test]
fn npppd_plugin_materializes_private_artifacts() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = Config::default();
    cfg.npppd = NpppdConfig {
        enabled: true,
        protocol: NpppdProtocol::L2tp,
        listen: vec!["127.0.0.1".parse().unwrap()],
        max_sessions: Some(10),
        pool_start: Some("10.249.0.2".parse().unwrap()),
        pool_end: Some("10.249.0.10".parse().unwrap()),
        local_address: Some("10.249.0.1".parse().unwrap()),
        dns_servers: vec!["127.0.0.1".parse().unwrap()],
        pppx_interface: "pppx0".into(),
        users: vec![NpppdUser {
            name: "alice".into(),
            password: "SecretPassw0rd1".into(),
            framed_ip: Some("10.249.0.5".parse().unwrap()),
        }],
    };
    let out = reg.render_all(&cfg).unwrap();
    let conf = has_artifact(&out, "etc/npppd/opnrs.conf");
    let users = has_artifact(&out, "etc/npppd/opnrs-users");
    assert_eq!(conf.mode, 0o600);
    assert!(conf.sensitive);
    assert_eq!(users.mode, 0o600);
    assert!(users.sensitive);
    assert!(String::from_utf8_lossy(&users.content).contains("password=SecretPassw0rd1"));
    let validators: Vec<String> = out.validators.iter().map(cmd_str).collect();
    assert!(validators.contains(&"npppd -n -f @ROOT@/etc/npppd/opnrs.conf".to_string()));
    let reloads: Vec<String> = out.reloads.iter().map(cmd_str).collect();
    assert!(reloads.contains(&"sysctl net.pipex.enable=1".to_string()));
    assert!(reloads.contains(&"rcctl restart npppd".to_string()));
    let services = reg.enabled_services(&cfg).unwrap();
    let svc = services.iter().find(|s| s.name == "npppd").unwrap();
    assert_eq!(svc.flags, vec!["-f", "/etc/npppd/opnrs.conf"]);
}
