#![allow(clippy::field_reassign_with_default)]

use opnrs_config::Config;
use opnrs_plugins::PluginRegistry;
use serde_json::json;

fn configured() -> Config {
    let mut cfg = Config::default();
    cfg.dhcpclient = serde_json::from_value(json!({
        "enabled": true,
        "rapid_commit": true,
        "slaacd": true,
        "resolvd": true,
        "v4_interfaces": [{
            "name": "vether0",
            "ignore_dns": true,
            "ignore_routes": true,
            "prefer_ipv6": true,
            "send_hostname": "edge",
            "no_hostname": false,
            "client_id": "01:aa:bb:cc:dd:ee:ff",
            "vendor_class_id": "opnrs"
        }],
        "prefix_delegation": [{
            "upstream_interface": "vether0",
            "downstream_interfaces": [
                { "interface": "vether1", "prefix_len": 64 }
            ]
        }]
    }))
    .unwrap();
    cfg.dhcrelay = serde_json::from_value(json!({
        "enabled": true,
        "ipv4": {
            "listen_interface": "vether0",
            "servers": ["10.251.0.1"],
            "add_agent_info": true,
            "replace_agent_info": false,
            "circuit_id": "live-circuit",
            "remote_id": null
        },
        "ipv6": {
            "listen_interface": "vether1",
            "destinations": ["fd10:250::2%vether0"],
            "lightweight": false,
            "interface_id": null,
            "remote_id": "live-remote6"
        }
    }))
    .unwrap();
    cfg.httpd = serde_json::from_value(json!({
        "enabled": true,
        "prefork": 2,
        "servers": [{
            "name": "opnrs.live",
            "listen_address": "127.0.0.1",
            "listen_port": 18084,
            "root": "/opnrs",
            "index_content": "OPNRS_HTTPD_LIVE\n",
            "locations": [{
                "path": "/old/*",
                "root": null,
                "redirect": "https://example.test/new"
            }]
        }]
    }))
    .unwrap();
    cfg.unwind = serde_json::from_value(json!({
        "enabled": true,
        "forwarders": [{ "address": "127.0.0.1", "port": 15353, "tls": false, "auth_name": null }],
        "blocklist": ["blocked.live"],
        "log_blocked": true,
        "force": [{ "resolver": "forwarder", "domains": ["home.arpa"], "accept_bogus": true }]
    }))
    .unwrap();
    cfg.snmpd = serde_json::from_value(json!({
        "enabled": true,
        "listen_address": "127.0.0.1",
        "listen_port": 10161,
        "read_only_community": "LiveSnmpCommunity",
        "seclevel": "auth",
        "system_contact": "ops@example.test",
        "system_location": "Lab",
        "system_name": "fw01.live",
        "users": [{
            "name": "monitor",
            "auth_key": "AuthKey-2026",
            "auth_protocol": "sha256",
            "enc_key": "EncKey-2026X",
            "enc_cipher": "aes"
        }],
        "oids": [{
            "oid": "1.3.6.1.4.1.30155.42.1",
            "name": "opnrsLive",
            "read_write": false,
            "value_type": "string",
            "value": "ok"
        }]
    }))
    .unwrap();
    cfg.lldpd.enabled = true;
    cfg.smtpd = serde_json::from_value(json!({
        "enabled": true,
        "listen_address": "127.0.0.1",
        "listen_port": 2525,
        "hostname": "mail.live.example",
        "local_delivery": true,
        "relay": null
    }))
    .unwrap();
    cfg.proxies = serde_json::from_value(json!({
        "enabled": true,
        "ftp": {
            "interface": "vether0",
            "listen_address": "127.0.0.1",
            "listen_port": 8021,
            "source_address": null,
            "ipv6": false,
            "anonymous_only": true,
            "max_sessions": 50,
            "timeout": null,
            "tag": "ftp-proxy"
        },
        "tftp": {
            "interface": "vether0",
            "listen_address": "127.0.0.1",
            "listen_port": 6969,
            "ipv6": false,
            "transwait": 3,
            "verbose": true
        }
    }))
    .unwrap();
    cfg
}

fn cmd_strings(cmds: &[opnrs_core::CommandSpec]) -> Vec<String> {
    cmds.iter().map(|c| c.redacted()).collect()
}

#[test]
fn new_network_plugins_render_artifacts_validators_services_and_anchor() {
    let reg = PluginRegistry::with_builtins();
    let cfg = configured();
    let report = reg.validate_config(&cfg);
    assert!(
        report.is_valid(),
        "{:?}",
        report.errors().collect::<Vec<_>>()
    );
    let out = reg.render_all(&cfg).unwrap();

    let artifact = |path: &str| {
        out.artifacts
            .iter()
            .find(|a| a.path == path)
            .unwrap_or_else(|| panic!("missing artifact {path}"))
    };
    let v4 = artifact("etc/opnrs/dhcpleased.conf");
    assert!(v4.text_content().unwrap().contains("    ignore dns\n"));
    assert!(artifact("etc/opnrs/dhcp6leased.conf")
        .text_content()
        .unwrap()
        .contains("request prefix delegation on vether0 for { vether1/64 }"));
    assert!(artifact("etc/opnrs/httpd.conf")
        .text_content()
        .unwrap()
        .contains("listen on 127.0.0.1 port 18084"));
    assert_eq!(
        artifact("var/www/opnrs/index.html").text_content().unwrap(),
        "OPNRS_HTTPD_LIVE\n"
    );
    let unwind_conf = artifact("etc/opnrs/unwind.conf").text_content().unwrap();
    assert!(unwind_conf.contains("forwarder { 127.0.0.1 port 15353 }"));
    assert!(unwind_conf.contains("force accept bogus forwarder { home.arpa }"));
    assert_eq!(
        artifact("etc/opnrs/unwind-blocklist")
            .text_content()
            .unwrap(),
        "blocked.live\n"
    );
    let snmp = artifact("etc/opnrs/snmpd.conf");
    assert_eq!(snmp.mode, 0o600);
    assert!(snmp.sensitive);
    assert!(snmp
        .text_content()
        .unwrap()
        .contains("read-only community \"LiveSnmpCommunity\""));
    assert!(artifact("etc/opnrs/smtpd.conf")
        .text_content()
        .unwrap()
        .contains("listen on 127.0.0.1 port 2525 hostname \"mail.live.example\""));
    assert!(out
        .artifacts
        .iter()
        .any(|a| a.path == "etc/opnrs/pf/opnrs-plugin-proxies.anchor"));

    let validators = cmd_strings(&out.validators);
    for expected in [
        "dhcpleased -n -f @ROOT@/etc/opnrs/dhcpleased.conf",
        "dhcp6leased -n -f @ROOT@/etc/opnrs/dhcp6leased.conf",
        "httpd -n -f @ROOT@/etc/opnrs/httpd.conf",
        "unwind -n -f @ROOT@/etc/opnrs/unwind.conf",
        "snmpd -n -f @ROOT@/etc/opnrs/snmpd.conf",
        "smtpd -n -f @ROOT@/etc/opnrs/smtpd.conf",
    ] {
        assert!(
            validators.contains(&expected.to_string()),
            "missing validator {expected}"
        );
    }

    let reloads = cmd_strings(&out.reloads);
    for expected in [
        "rcctl restart dhcpleased",
        "rcctl restart dhcp6leased",
        "rcctl restart slaacd",
        "rcctl restart resolvd",
        "rcctl restart dhcrelay",
        "rcctl restart dhcrelay6",
        "rcctl restart httpd",
        "rcctl restart unwind",
        "rcctl restart snmpd",
        "rcctl restart lldpd",
        "rcctl restart smtpd",
        "rcctl restart ftpproxy",
        "rcctl restart tftpproxy",
    ] {
        assert!(
            reloads.contains(&expected.to_string()),
            "missing reload {expected}"
        );
    }

    let services = reg.enabled_services(&cfg).unwrap();
    let by_name = |name: &str| {
        services
            .iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("missing service {name}"))
    };
    assert_eq!(
        by_name("dhcpleased").flags,
        vec!["-f", "/etc/opnrs/dhcpleased.conf"]
    );
    assert_eq!(
        by_name("dhcp6leased").flags,
        vec!["-f", "/etc/opnrs/dhcp6leased.conf"]
    );
    assert!(by_name("slaacd").flags.is_empty());
    assert!(by_name("resolvd").flags.is_empty());
    assert_eq!(
        by_name("dhcrelay").flags,
        vec!["-o", "-C", "live-circuit", "-i", "vether0", "10.251.0.1"]
    );
    assert_eq!(
        by_name("dhcrelay6").flags,
        vec!["-R", "live-remote6", "-i", "vether1", "fd10:250::2%vether0"]
    );
    assert_eq!(by_name("httpd").flags, vec!["-f", "/etc/opnrs/httpd.conf"]);
    assert_eq!(
        by_name("unwind").flags,
        vec!["-f", "/etc/opnrs/unwind.conf"]
    );
    assert_eq!(by_name("snmpd").flags, vec!["-f", "/etc/opnrs/snmpd.conf"]);
    assert!(by_name("lldpd").flags.is_empty());
    assert_eq!(by_name("smtpd").flags, vec!["-f", "/etc/opnrs/smtpd.conf"]);
    assert_eq!(
        by_name("ftpproxy").flags,
        vec![
            "-A",
            "-b",
            "127.0.0.1",
            "-p",
            "8021",
            "-m",
            "50",
            "-T",
            "ftp-proxy"
        ]
    );
    assert_eq!(
        by_name("tftpproxy").flags,
        vec!["-l", "127.0.0.1", "-p", "6969", "-w", "3", "-v"]
    );

    let anchor = artifact("etc/opnrs/pf/opnrs-plugin-proxies.anchor")
        .text_content()
        .unwrap();
    assert!(anchor.contains("anchor \"ftp-proxy/*\""));
    assert!(anchor.contains("port 21 divert-to 127.0.0.1 port 8021"));
    assert!(anchor.contains("port 69 divert-to 127.0.0.1 port 6969"));
}

#[test]
fn disabling_new_plugins_hides_menu_and_service_plans() {
    let reg = PluginRegistry::with_builtins();

    struct Case {
        id: &'static str,
        menu: &'static str,
        artifacts: &'static [&'static str],
        services: &'static [&'static str],
    }
    let cases = [
        Case {
            id: "dhcpclient",
            menu: "/services/dhcpclient",
            artifacts: &["etc/opnrs/dhcpleased.conf", "etc/opnrs/dhcp6leased.conf"],
            services: &["dhcpleased", "dhcp6leased", "slaacd", "resolvd"],
        },
        Case {
            id: "dhcrelay",
            menu: "/services/dhcrelay",
            artifacts: &[],
            services: &["dhcrelay", "dhcrelay6"],
        },
        Case {
            id: "httpd",
            menu: "/services/httpd",
            artifacts: &["etc/opnrs/httpd.conf", "var/www/opnrs/index.html"],
            services: &["httpd"],
        },
        Case {
            id: "unwind",
            menu: "/services/unwind",
            artifacts: &["etc/opnrs/unwind.conf", "etc/opnrs/unwind-blocklist"],
            services: &["unwind"],
        },
        Case {
            id: "snmpd",
            menu: "/services/snmpd",
            artifacts: &["etc/opnrs/snmpd.conf"],
            services: &["snmpd"],
        },
        Case {
            id: "lldpd",
            menu: "/services/lldpd",
            artifacts: &[],
            services: &["lldpd"],
        },
        Case {
            id: "smtpd",
            menu: "/services/smtpd",
            artifacts: &["etc/opnrs/smtpd.conf"],
            services: &["smtpd"],
        },
        Case {
            id: "proxies",
            menu: "/services/proxies",
            artifacts: &["etc/opnrs/pf/opnrs-plugin-proxies.anchor"],
            services: &["ftpproxy", "tftpproxy"],
        },
    ];

    for case in cases {
        let mut cfg = configured();
        // Baseline: the plugin contributes its menu, artifacts and services.
        assert!(
            reg.menu(&cfg).iter().any(|m| m.path == case.menu),
            "{} menu",
            case.id
        );
        let out = reg.render_all(&cfg).unwrap();
        for path in case.artifacts {
            assert!(
                out.artifacts.iter().any(|a| a.path == *path),
                "{} artifact {path}",
                case.id
            );
        }
        let services = reg.enabled_services(&cfg).unwrap();
        for svc in case.services {
            assert!(
                services.iter().any(|s| s.name == *svc),
                "{} service {svc}",
                case.id
            );
        }

        // Disabled: none of its UI entries, artifacts or services remain.
        cfg.plugins.enabled.retain(|p| p != case.id);
        let out = reg.render_all(&cfg).unwrap();
        let services = reg.enabled_services(&cfg).unwrap();
        assert!(
            !reg.menu(&cfg).iter().any(|m| m.path == case.menu),
            "disabled {} still has menu entry {}",
            case.id,
            case.menu
        );
        for path in case.artifacts {
            assert!(
                !out.artifacts.iter().any(|a| a.path == *path),
                "disabled {} still renders artifact {path}",
                case.id
            );
        }
        for svc in case.services {
            assert!(
                !services.iter().any(|s| s.name == *svc),
                "disabled {} still plans service {svc}",
                case.id
            );
        }
    }

    let mut cfg = configured();
    cfg.plugins.enabled.clear();
    let out = reg.render_all(&cfg).unwrap();
    assert!(out.artifacts.is_empty());
    assert!(reg.enabled_services(&cfg).unwrap().is_empty());
    assert!(reg.menu(&cfg).is_empty());
}

#[test]
fn new_plugin_sections_validate_invalid_config() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = Config::default();
    cfg.httpd.enabled = true;
    let report = reg.validate_config(&cfg);
    assert!(report.errors().any(|i| i.path.starts_with("httpd.servers")));
    cfg.httpd.enabled = false;
    cfg.httpd.servers.clear();

    cfg.snmpd.enabled = true;
    let report = reg.validate_config(&cfg);
    assert!(report.errors().any(|i| i.code == "access_required"));

    // Disabled plugin sections are ignored by validation.
    cfg.plugins.enabled.retain(|p| p != "snmpd");
    let report = reg.validate_config(&cfg);
    assert!(
        report.is_valid(),
        "{:?}",
        report.errors().collect::<Vec<_>>()
    );
}
