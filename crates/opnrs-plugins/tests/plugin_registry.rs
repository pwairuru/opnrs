use opnrs_config::Config;
use opnrs_core::artifact::RenderOutput;
use opnrs_core::validation::ValidationReport;
use opnrs_core::Error;
use opnrs_plugins::{Plugin, PluginInfo, PluginRegistry, ServiceSpec};
use serde_json::json;
use std::sync::Arc;

fn feature_config() -> Config {
    let json = json!({
        "version": 1,
        "network": {
            "interfaces": [
                { "name": "em0", "description": "LAN", "ipv4": { "mode": "static", "address": "192.168.1.1", "subnet_bits": 24 } },
                { "name": "em1", "description": "WAN", "ipv4": { "mode": "dhcp" } }
            ]
        },
        "firewall": {
            "aliases": [
                { "id": "a1", "name": "LAN_NET", "kind": "network", "content": ["192.168.1.0/24"] }
            ],
            "rules": [
                { "id": "r1", "action": "pass", "direction": "in", "interface": "em0", "family": "inet",
                  "protocol": "any", "source": { "address": { "type": "alias", "value": "LAN_NET" } },
                  "destination": { "address": { "type": "any" } } }
            ]
        },
        "nat": {
            "port_forwards": [
                { "id": "pf1", "interface": "em1", "family": "inet", "protocol": "tcp",
                  "destination": { "type": "interface", "value": "em1" }, "destination_port": 443,
                  "redirect_target": "192.168.1.10", "redirect_port": 8443 }
            ],
            "outbound": [
                { "id": "o1", "interface": "em1", "family": "inet", "protocol": "any",
                  "source": { "address": { "type": "network", "value": "192.168.1.0/24" } },
                  "destination": { "address": { "type": "any" } },
                  "target": { "interface_address": "em1" } }
            ]
        },
        "dhcp": {
            "enabled": true,
            "interfaces": [
                { "interface": "em0", "subnet": "192.168.1.0", "subnet_bits": 24,
                  "range_start": "192.168.1.100", "range_end": "192.168.1.200",
                  "routers": ["192.168.1.1"] }
            ]
        },
        "dns": { "enabled": true, "interfaces": ["192.168.1.1"] },
        "rad": {
            "enabled": true,
            "interfaces": [ { "interface": "em0", "prefixes": [ { "prefix": "2001:db8:1::/64" } ] } ]
        },
        "ntp": { "enabled": true, "servers": ["0.pool.ntp.org"], "listen": ["*"] },
        "wireguard": {
            "enabled": true,
            "interfaces": [
                { "id": "wg1", "name": "wg0", "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                  "listen_port": 51820, "addresses": ["10.200.0.1/24"] }
            ]
        },
        "bgp": {
            "enabled": true, "asn": 65001, "router_id": "192.0.2.1",
            "networks": ["10.0.0.0/8"]
        },
        "ospf": {
            "enabled": true, "router_id": "192.0.2.2",
            "areas": [ { "area_id": "0.0.0.0", "interfaces": [ { "name": "em0" } ] } ]
        }
    });
    Config::from_json(&json.to_string()).expect("feature config parses")
}

fn artifact<'a>(out: &'a RenderOutput, path: &str) -> &'a opnrs_core::Artifact {
    out.artifacts
        .iter()
        .find(|a| a.path == path)
        .unwrap_or_else(|| panic!("missing artifact {path}"))
}

fn has_artifact(out: &RenderOutput, path: &str) -> bool {
    out.artifacts.iter().any(|a| a.path == path)
}

fn cmd_exists(cmds: &[opnrs_core::CommandSpec], program: &str, args: &[&str]) -> bool {
    cmds.iter()
        .any(|c| c.program == program && c.args.iter().map(String::as_str).eq(args.iter().copied()))
}

struct CustomPlugin {
    info: PluginInfo,
    anchor: Option<(String, String)>,
    artifact: Option<String>,
    service: Option<ServiceSpec>,
    fail_validation: bool,
}

impl CustomPlugin {
    fn new(id: &str) -> Self {
        CustomPlugin {
            info: PluginInfo::new(id, "Custom", "1.2.3", "third-party style test plugin")
                .author("Test Author")
                .builtin(false)
                .depends_on("network")
                .menu("Services", "Custom", "/services/custom", "puzzle", 99),
            anchor: None,
            artifact: None,
            service: None,
            fail_validation: false,
        }
    }
}

impl Plugin for CustomPlugin {
    fn info(&self) -> PluginInfo {
        self.info.clone()
    }

    fn validate(&self, _config: &Config) -> ValidationReport {
        let mut r = ValidationReport::new();
        if self.fail_validation {
            r.error("setting", "bad_setting", "custom validation failure");
        }
        r
    }

    fn render(&self, _config: &Config) -> opnrs_core::Result<RenderOutput> {
        let mut out = RenderOutput::new();
        if let Some(path) = &self.artifact {
            out.artifacts.push(opnrs_core::Artifact::text(
                path.clone(),
                "custom = true\n",
                0o644,
                "custom config",
            ));
        }
        Ok(out)
    }

    fn pf_anchor(&self, _config: &Config) -> opnrs_core::Result<Option<(String, String)>> {
        Ok(self.anchor.clone())
    }

    fn services(&self, _config: &Config) -> Vec<ServiceSpec> {
        self.service.clone().into_iter().collect()
    }
}

// ------------------------------ registry basics ------------------------------

#[test]
fn builtins_are_registered() {
    let reg = PluginRegistry::with_builtins();
    let ids: Vec<String> = reg.descriptors().into_iter().map(|d| d.id).collect();
    assert_eq!(
        ids,
        vec![
            "network",
            "firewall",
            "nat",
            "dhcp",
            "dns",
            "rad",
            "ntp",
            "wireguard",
            "routing",
            "ipsec",
            "relayd",
            "npppd",
            "nsd",
            "inetd",
            "ifstated",
            "dhcpclient",
            "dhcrelay",
            "httpd",
            "unwind",
            "snmpd",
            "lldpd",
            "smtpd",
            "proxies",
            "ha",
            "multiwan",
            "shaper",
            "acme",
            "ddns",
            "captiveportal",
            "pflow",
            "syslog",
            "monitoring",
            "aaa",
            "backup",
            "squid",
            "suricata",
            "openvpn",
            "geoip",
            "wireless",
            "radiusd",
            "tftpd",
            "rtrd",
            "bgplgd",
            "spamd",
            "ftpd",
            "rarpd",
            "webfilter",
            "antivirus"
        ]
    );
    assert!(reg.descriptors().iter().all(|d| d.builtin));
    assert_eq!(reg.len(), 48);
    assert!(format!("{reg:?}").contains("firewall"));
}

#[test]
fn default_config_resolves_in_dependency_order() {
    let reg = PluginRegistry::with_builtins();
    let cfg = Config::default();
    let ids: Vec<String> = reg
        .resolve_config(&cfg)
        .unwrap()
        .into_iter()
        .map(|p| p.info().id)
        .collect();
    let pos = |id: &str| ids.iter().position(|x| x == id).unwrap();
    assert!(pos("network") < pos("firewall"));
    assert!(pos("firewall") < pos("nat"));
    assert!(pos("network") < pos("dhcp"));
    assert!(pos("network") < pos("wireguard"));
    assert!(pos("network") < pos("routing"));
    assert!(pos("network") < pos("ipsec"));
    assert!(pos("network") < pos("relayd"));
    assert!(pos("network") < pos("npppd"));
    assert!(pos("network") < pos("ha"));
    assert!(pos("firewall") < pos("shaper"));
    assert!(pos("firewall") < pos("captiveportal"));
    // Package-backed plugins are opt-in: they are registered but not enabled by default.
    assert!(!ids.iter().any(|id| id == "squid"));
    assert!(!ids.iter().any(|id| id == "suricata"));
    assert!(!ids.iter().any(|id| id == "openvpn"));
    assert_eq!(ids.len(), 43);
}

#[test]
fn default_config_passes_registry_validation() {
    let reg = PluginRegistry::with_builtins();
    let report = reg.validate_config(&Config::default());
    assert!(
        report.is_valid(),
        "{:?}",
        report.errors().collect::<Vec<_>>()
    );
}

#[test]
fn empty_enabled_list_renders_nothing() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = Config::default();
    cfg.plugins.enabled.clear();
    let out = reg.render_all(&cfg).unwrap();
    assert!(out.artifacts.is_empty());
    assert!(out.validators.is_empty());
    assert!(out.reloads.is_empty());
    assert!(out.warnings.is_empty());
    assert!(reg.enabled_services(&cfg).unwrap().is_empty());
    assert!(reg.menu(&cfg).is_empty());
    assert!(!reg.is_active("firewall", &cfg).unwrap());
}

#[test]
fn shadowed_rules_produce_validation_warnings() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = feature_config();
    let mut shadow = cfg.firewall.rules[0].clone();
    shadow.id = opnrs_core::Id::parse("r2").unwrap();
    shadow.label = "shadowed".into();
    cfg.firewall.rules[0].quick = true;
    cfg.firewall.rules[0].schedule = None;
    cfg.firewall.rules.push(shadow);
    let report = reg.validate_config(&cfg);
    assert!(
        report
            .issues()
            .iter()
            .any(|issue| issue.code == "shadowed_rule"),
        "{:?}",
        report.issues()
    );
}

#[test]
fn unknown_plugin_is_rejected_by_validation_and_render() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = Config::default();
    cfg.plugins.enabled.push("does-not-exist".into());
    let report = reg.validate_config(&cfg);
    assert!(report
        .errors()
        .any(|i| i.code == "unknown_plugin" && i.path.starts_with("plugins.enabled[")));
    assert!(reg.render_all(&cfg).is_err());
    assert!(reg.enabled_services(&cfg).is_err());
}

#[test]
fn disabled_dependency_is_reported() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = Config::default();
    cfg.plugins.enabled = vec!["firewall".into()];
    let report = reg.validate_config(&cfg);
    assert!(report.errors().any(|i| i.code == "disabled_dependency"));
    let err = reg.render_all(&cfg).unwrap_err();
    assert!(err.to_string().contains("disabled"));
}

#[test]
fn dependency_cycles_are_reported_by_validation() {
    let mut reg = PluginRegistry::with_builtins();
    let mut a = CustomPlugin::new("cycle-a");
    a.info.dependencies = vec!["cycle-b".into()];
    let mut b = CustomPlugin::new("cycle-b");
    b.info.dependencies = vec!["cycle-a".into()];
    reg.register(Arc::new(a)).unwrap();
    reg.register(Arc::new(b)).unwrap();
    let mut cfg = Config::default();
    cfg.plugins
        .enabled
        .extend(["cycle-a".into(), "cycle-b".into()]);
    let report = reg.validate_config(&cfg);
    assert!(report.errors().any(|i| i.code == "dependency_cycle"));
    assert!(reg.render_all(&cfg).is_err());
}

#[test]
fn plugin_validate_hook_errors_are_prefixed() {
    let mut reg = PluginRegistry::with_builtins();
    let mut custom = CustomPlugin::new("custom");
    custom.fail_validation = true;
    reg.register(Arc::new(custom)).unwrap();
    let mut cfg = Config::default();
    cfg.plugins.enabled.push("custom".into());
    let report = reg.validate_config(&cfg);
    let issue = report
        .errors()
        .find(|i| i.code == "bad_setting")
        .expect("plugin validation error present");
    assert_eq!(issue.path, "plugins.custom.setting");
}

#[test]
fn custom_plugin_builtin_flag_and_duplicate_registration() {
    let mut reg = PluginRegistry::new();
    reg.register(Arc::new(CustomPlugin::new("custom"))).unwrap();
    let err = reg
        .register(Arc::new(CustomPlugin::new("custom")))
        .unwrap_err();
    assert!(matches!(err, Error::Conflict(_)));
    assert!(!reg.descriptors()[0].builtin);
    let mut empty = Config::default();
    empty.plugins.enabled.clear();
    assert!(!reg.is_active("custom", &empty).unwrap());
}

// ------------------------------ rendering: default ------------------------------

#[test]
fn default_render_produces_pf_stack_with_default_deny() {
    let reg = PluginRegistry::with_builtins();
    let cfg = Config::default();
    let out = reg.render_all(&cfg).unwrap();

    let paths: Vec<&str> = out.artifacts.iter().map(|a| a.path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "etc/pf.conf",
            "etc/opnrs/pf/opnrs-filter.anchor",
            "etc/opnrs/pf/opnrs-nat.anchor"
        ]
    );

    assert!(cmd_exists(
        &out.validators,
        "pfctl",
        &["-nf", "@ROOT@/etc/pf.conf"]
    ));
    assert!(cmd_exists(
        &out.reloads,
        "pfctl",
        &["-f", "@ROOT@/etc/pf.conf"]
    ));
    assert!(cmd_exists(&out.reloads, "pfctl", &["-e"]));
    let enable = out
        .reloads
        .iter()
        .find(|c| c.program == "pfctl" && c.args == ["-e"])
        .unwrap();
    assert!(enable.allow_failure);
    assert_eq!(out.warnings.len(), 1);
    assert!(out.warnings[0].contains("default-deny"));

    let pfconf = artifact(&out, "etc/pf.conf").text_content().unwrap();
    assert!(pfconf.contains("set skip on lo0"));
    assert!(pfconf.contains("anchor \"opnrs-filter\""));
    assert!(
        pfconf.contains("load anchor \"opnrs-filter\" from \"/etc/opnrs/pf/opnrs-filter.anchor\"")
    );
    assert!(pfconf.contains("anchor \"opnrs-nat\""));
    assert!(pfconf.contains("load anchor \"opnrs-nat\" from \"/etc/opnrs/pf/opnrs-nat.anchor\""));

    let filter = artifact(&out, "etc/opnrs/pf/opnrs-filter.anchor")
        .text_content()
        .unwrap();
    assert!(filter
        .trim_end()
        .ends_with("block drop log quick all label \"opnrs-default-deny\""));

    let nat = artifact(&out, "etc/opnrs/pf/opnrs-nat.anchor")
        .text_content()
        .unwrap();
    assert!(!nat.contains("rdr"));
    assert!(!nat.contains("nat on"));
}

// ------------------------------ rendering: all features ------------------------------

#[test]
fn full_feature_render_contains_all_service_artifacts() {
    let reg = PluginRegistry::with_builtins();
    let cfg = feature_config();
    assert!(reg.validate_config(&cfg).is_valid());
    let out = reg.render_all(&cfg).unwrap();

    for path in [
        "etc/hostname.em0",
        "etc/hostname.em1",
        "etc/pf.conf",
        "etc/opnrs/pf/opnrs-filter.anchor",
        "etc/opnrs/pf/opnrs-nat.anchor",
        "etc/opnrs/dhcpd.conf",
        "etc/opnrs/unbound.conf",
        "etc/opnrs/rad.conf",
        "etc/opnrs/ntpd.conf",
        "etc/opnrs/bgpd.conf",
        "etc/opnrs/ospfd.conf",
    ] {
        assert!(has_artifact(&out, path), "missing {path}");
    }
    assert!(!has_artifact(&out, "etc/opnrs/wireguard.conf"));
    assert!(!has_artifact(&out, "etc/hostname.wg0"));

    assert_eq!(
        artifact(&out, "etc/opnrs/dhcpd.conf")
            .text_content()
            .unwrap(),
        opnrs_services::render_dhcpd_conf(&cfg.dhcp)
    );
    assert_eq!(
        artifact(&out, "etc/opnrs/unbound.conf")
            .text_content()
            .unwrap(),
        opnrs_services::render_unbound_conf(&cfg.dns)
    );
    assert_eq!(
        artifact(&out, "etc/opnrs/rad.conf").text_content().unwrap(),
        opnrs_services::render_rad_conf(&cfg.rad)
    );
    assert_eq!(
        artifact(&out, "etc/opnrs/ntpd.conf")
            .text_content()
            .unwrap(),
        opnrs_services::render_ntpd_conf(&cfg.ntp)
    );
    assert_eq!(
        artifact(&out, "etc/opnrs/bgpd.conf")
            .text_content()
            .unwrap(),
        opnrs_services::render_bgpd_conf(&cfg.bgp)
    );
    assert_eq!(
        artifact(&out, "etc/opnrs/ospfd.conf")
            .text_content()
            .unwrap(),
        opnrs_services::render_ospfd_conf(&cfg.ospf)
    );

    let filter = artifact(&out, "etc/opnrs/pf/opnrs-filter.anchor")
        .text_content()
        .unwrap();
    assert!(filter.contains("pass in quick on em0"));
    assert!(filter.contains("block drop log quick all label \"opnrs-default-deny\""));
    let nat = artifact(&out, "etc/opnrs/pf/opnrs-nat.anchor")
        .text_content()
        .unwrap();
    assert!(nat.contains("pass in quick on em1"));
    assert!(nat.contains("match out on em1"));
    let pfconf = artifact(&out, "etc/pf.conf").text_content().unwrap();
    assert!(pfconf.contains("table <LAN_NET>"));
    assert!(!out
        .warnings
        .iter()
        .any(|w| w.contains("no enabled filter rules")));
}

#[test]
fn full_feature_render_has_validators_for_every_daemon() {
    let reg = PluginRegistry::with_builtins();
    let out = reg.render_all(&feature_config()).unwrap();
    assert!(cmd_exists(
        &out.validators,
        "dhcpd",
        &["-n", "-c", "@ROOT@/etc/opnrs/dhcpd.conf"]
    ));
    assert!(cmd_exists(
        &out.validators,
        "unbound-checkconf",
        &["@ROOT@/etc/opnrs/unbound.conf"]
    ));
    assert!(cmd_exists(
        &out.validators,
        "rad",
        &["-n", "-f", "@ROOT@/etc/opnrs/rad.conf"]
    ));
    assert!(cmd_exists(
        &out.validators,
        "ntpd",
        &["-n", "-f", "@ROOT@/etc/opnrs/ntpd.conf"]
    ));
    assert!(cmd_exists(
        &out.validators,
        "bgpd",
        &["-n", "-f", "@ROOT@/etc/opnrs/bgpd.conf"]
    ));
    assert!(cmd_exists(
        &out.validators,
        "ospfd",
        &["-n", "-f", "@ROOT@/etc/opnrs/ospfd.conf"]
    ));
    assert!(cmd_exists(
        &out.validators,
        "pfctl",
        &["-nf", "@ROOT@/etc/pf.conf"]
    ));
    assert!(cmd_exists(
        &out.validators,
        "unbound-anchor",
        &["-a", "@ROOT@/var/unbound/db/root.key"]
    ));
    assert_eq!(out.validators.len(), 8);
    assert!(out.validators.iter().all(|c| !c.sensitive));
}

#[test]
fn wireguard_commands_are_sensitive_and_never_leak_keys() {
    let reg = PluginRegistry::with_builtins();
    let cfg = feature_config();
    let out = reg.render_all(&cfg).unwrap();
    let wg: Vec<_> = out
        .reloads
        .iter()
        .filter(|c| c.program == "ifconfig")
        .collect();
    assert!(!wg.is_empty());
    let key_cmd = wg
        .iter()
        .find(|c| c.args.iter().any(|a| a == "wgkey"))
        .expect("wgkey command");
    assert!(key_cmd.sensitive);
    assert!(!key_cmd.redacted().contains("AQEBAQ"));
    let create = wg
        .iter()
        .find(|c| c.args.contains(&"create".to_string()))
        .unwrap();
    assert!(
        !create.allow_failure,
        "interface create failure must abort apply"
    );
    assert!(!create.sensitive);
    assert!(wg.iter().any(|c| c.args == ["wg0", "up"]));
    for c in &out.reloads {
        if !c.sensitive {
            assert!(
                !c.redacted().contains("AQEBAQ"),
                "private key leaked in {}",
                c.redacted()
            );
        }
    }
}

#[test]
fn reload_order_places_network_then_services_then_pf_last() {
    let reg = PluginRegistry::with_builtins();
    let out = reg.render_all(&feature_config()).unwrap();
    let idx = |pred: &dyn Fn(&opnrs_core::CommandSpec) -> bool| -> usize {
        out.reloads.iter().position(pred).expect("reload present")
    };
    let network_idx =
        idx(&|c| c.program == "ifconfig" && c.args.first().map(String::as_str) == Some("em0"));
    let dhcp_idx = idx(&|c| c.program == "rcctl" && c.args == ["restart", "dhcpd"]);
    let dns_idx = idx(&|c| c.program == "rcctl" && c.args == ["restart", "unbound"]);
    let rad_idx = idx(&|c| c.program == "rcctl" && c.args == ["restart", "rad"]);
    let ntp_idx = idx(&|c| c.program == "rcctl" && c.args == ["restart", "ntpd"]);
    let bgp_idx = idx(&|c| c.program == "rcctl" && c.args == ["restart", "bgpd"]);
    let ospf_idx = idx(&|c| c.program == "rcctl" && c.args == ["restart", "ospfd"]);
    let pf_idx = idx(&|c| c.program == "pfctl" && c.args.first().map(String::as_str) == Some("-f"));
    assert!(network_idx < dhcp_idx && dhcp_idx < dns_idx && dns_idx < rad_idx && rad_idx < ntp_idx);
    assert!(ntp_idx < bgp_idx && bgp_idx < ospf_idx && ospf_idx < pf_idx);
    // pfctl -e comes after pfctl -f
    assert_eq!(out.reloads.last().unwrap().args, ["-e"]);
}

#[test]
fn disabled_services_produce_no_artifacts_validators_reloads_or_rc_services() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = feature_config();
    cfg.dhcp.enabled = false;
    cfg.dns.enabled = false;
    cfg.rad.enabled = false;
    cfg.ntp.enabled = false;
    cfg.wireguard.enabled = false;
    cfg.bgp.enabled = false;
    cfg.ospf.enabled = false;
    let out = reg.render_all(&cfg).unwrap();
    for path in [
        "etc/opnrs/dhcpd.conf",
        "etc/opnrs/unbound.conf",
        "etc/opnrs/rad.conf",
        "etc/opnrs/ntpd.conf",
        "etc/opnrs/bgpd.conf",
        "etc/opnrs/ospfd.conf",
    ] {
        assert!(!has_artifact(&out, path), "{path} should not be rendered");
    }
    assert!(!out
        .reloads
        .iter()
        .any(|c| c.args.iter().any(|a| a == "wgkey" || a == "wgpeer")));
    assert!(reg.enabled_services(&cfg).unwrap().is_empty());
    assert_eq!(out.validators.len(), 1); // only pfctl -nf
}

// ------------------------------ plugin toggles ------------------------------

#[test]
fn disabling_dhcp_plugin_removes_its_outputs() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = feature_config();
    cfg.plugins.enabled.retain(|id| id != "dhcp");
    assert!(reg.validate_config(&cfg).is_valid());
    let out = reg.render_all(&cfg).unwrap();
    assert!(!has_artifact(&out, "etc/opnrs/dhcpd.conf"));
    assert!(!cmd_exists(
        &out.validators,
        "dhcpd",
        &["-n", "-c", "@ROOT@/etc/opnrs/dhcpd.conf"]
    ));
    assert!(!out
        .reloads
        .iter()
        .any(|c| c.program == "rcctl" && c.args.get(1).map(String::as_str) == Some("dhcpd")));
    let services = reg.enabled_services(&cfg).unwrap();
    assert!(!services.iter().any(|s| s.name == "dhcpd"));
    // menus from the disabled plugin disappear too
    assert!(!reg.menu(&cfg).iter().any(|m| m.path == "/services/dhcp"));
}

#[test]
fn disabling_dns_plugin_removes_unbound_outputs_and_menu() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = feature_config();
    cfg.plugins.enabled.retain(|id| id != "dns");
    let out = reg.render_all(&cfg).unwrap();
    assert!(!has_artifact(&out, "etc/opnrs/unbound.conf"));
    assert!(!out
        .validators
        .iter()
        .any(|c| c.program == "unbound-checkconf"));
    assert!(!out
        .reloads
        .iter()
        .any(|c| c.args.contains(&"unbound".to_string())));
    assert!(!reg.menu(&cfg).iter().any(|m| m.path == "/services/dns"));
    assert!(!reg
        .enabled_services(&cfg)
        .unwrap()
        .iter()
        .any(|s| s.name == "unbound"));
}

#[test]
fn disabling_nat_plugin_loads_empty_nat_anchor() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = feature_config();
    cfg.plugins.enabled.retain(|id| id != "nat");
    assert!(reg.validate_config(&cfg).is_valid());
    let out = reg.render_all(&cfg).unwrap();
    let nat = artifact(&out, "etc/opnrs/pf/opnrs-nat.anchor")
        .text_content()
        .unwrap();
    assert!(!nat.contains("rdr pass"));
    assert!(!nat.contains("nat on"));
    // firewall still works and loads the anchor file
    let filter = artifact(&out, "etc/opnrs/pf/opnrs-filter.anchor")
        .text_content()
        .unwrap();
    assert!(filter.contains("pass in quick on em0"));
    let pfconf = artifact(&out, "etc/pf.conf").text_content().unwrap();
    assert!(pfconf.contains("load anchor \"opnrs-nat\" from \"/etc/opnrs/pf/opnrs-nat.anchor\""));
    // nat menu entries disappear
    let menu = reg.menu(&cfg);
    assert!(!menu.iter().any(|m| m.path == "/firewall/nat/port_forward"));
    assert!(menu.iter().any(|m| m.path == "/firewall/rules"));
}

#[test]
fn disabling_firewall_plugin_removes_entire_pf_stack_but_keeps_services() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = feature_config();
    cfg.plugins.enabled.retain(|id| {
        !matches!(
            id.as_str(),
            "proxies"
                | "nat"
                | "firewall"
                | "shaper"
                | "ha"
                | "multiwan"
                | "captiveportal"
                | "pflow"
                | "squid"
                | "suricata"
                | "geoip"
                | "spamd"
        )
    });
    assert!(reg.validate_config(&cfg).is_valid());
    let out = reg.render_all(&cfg).unwrap();
    for path in [
        "etc/pf.conf",
        "etc/opnrs/pf/opnrs-filter.anchor",
        "etc/opnrs/pf/opnrs-nat.anchor",
    ] {
        assert!(!has_artifact(&out, path), "{path}");
    }
    assert!(!out.reloads.iter().any(|c| c.program == "pfctl"));
    assert!(!out.validators.iter().any(|c| c.program == "pfctl"));
    assert!(has_artifact(&out, "etc/opnrs/dhcpd.conf"));
    assert!(has_artifact(&out, "etc/opnrs/unbound.conf"));
    assert!(!reg
        .menu(&cfg)
        .iter()
        .any(|m| m.path.starts_with("/firewall")));
}

#[test]
fn firewall_settings_disabled_stops_loading_pf() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = feature_config();
    cfg.firewall.settings.enabled = false;
    let out = reg.render_all(&cfg).unwrap();
    assert!(has_artifact(&out, "etc/pf.conf"));
    assert!(!out.validators.iter().any(|c| c.program == "pfctl"));
    assert!(!out
        .reloads
        .iter()
        .any(|c| c.program == "pfctl" && c.args.first().map(String::as_str) == Some("-f")));
    let disable = out
        .reloads
        .iter()
        .find(|c| c.program == "pfctl" && c.args == ["-d"])
        .expect("pfctl -d");
    assert!(disable.allow_failure);
    assert!(!out
        .warnings
        .iter()
        .any(|w| w.contains("no enabled filter rules")));
}

// ------------------------------ services ------------------------------

#[test]
fn enabled_services_report_flags_for_active_daemons() {
    let reg = PluginRegistry::with_builtins();
    let services = reg.enabled_services(&feature_config()).unwrap();
    let pairs: Vec<(String, Vec<String>)> =
        services.into_iter().map(|s| (s.name, s.flags)).collect();
    assert_eq!(
        pairs,
        vec![
            (
                "dhcpd".to_string(),
                vec!["-c".to_string(), "/etc/opnrs/dhcpd.conf".to_string()]
            ),
            (
                "unbound".to_string(),
                vec!["-c".to_string(), "/etc/opnrs/unbound.conf".to_string()]
            ),
            (
                "rad".to_string(),
                vec!["-f".to_string(), "/etc/opnrs/rad.conf".to_string()]
            ),
            (
                "ntpd".to_string(),
                vec!["-f".to_string(), "/etc/opnrs/ntpd.conf".to_string()]
            ),
            (
                "bgpd".to_string(),
                vec!["-f".to_string(), "/etc/opnrs/bgpd.conf".to_string()]
            ),
            (
                "ospfd".to_string(),
                vec!["-f".to_string(), "/etc/opnrs/ospfd.conf".to_string()]
            ),
        ]
    );
}

#[test]
fn service_spec_serde_roundtrip() {
    let spec = ServiceSpec::new("unbound", &["-c", "/etc/opnrs/unbound.conf"]);
    let json = serde_json::to_string(&spec).unwrap();
    let back: ServiceSpec = serde_json::from_str(&json).unwrap();
    assert_eq!(spec, back);

    let spec = spec.with_var("spamd_black", "YES");
    let json = serde_json::to_string(&spec).unwrap();
    let back: ServiceSpec = serde_json::from_str(&json).unwrap();
    assert_eq!(spec, back);
    assert_eq!(back.vars, vec![("spamd_black".into(), "YES".into())]);
}

#[test]
fn is_active_helper_reflects_enabled_plugins() {
    let reg = PluginRegistry::with_builtins();
    let cfg = Config::default();
    assert!(reg.is_active("firewall", &cfg).unwrap());
    assert!(!reg.is_active("ghost", &cfg).unwrap());
}

// ------------------------------ custom plugins ------------------------------

#[test]
fn custom_plugin_contributes_anchor_artifact_service_and_menu() {
    let mut reg = PluginRegistry::with_builtins();
    let mut custom = CustomPlugin::new("custom");
    custom.anchor = Some((
        "opnrs-plugin-custom".into(),
        "# custom anchor\npass in quick on em0 proto tcp to port 8443\n".into(),
    ));
    custom.artifact = Some("etc/opnrs/custom.conf".into());
    custom.service = Some(ServiceSpec::new("customd", &["-x"]));
    reg.register(Arc::new(custom)).unwrap();

    let mut cfg = feature_config();
    cfg.plugins.enabled.push("custom".into());
    assert!(reg.validate_config(&cfg).is_valid());
    let out = reg.render_all(&cfg).unwrap();

    let anchor = artifact(&out, "etc/opnrs/pf/opnrs-plugin-custom.anchor")
        .text_content()
        .unwrap();
    assert!(anchor.contains("pass in quick on em0 proto tcp to port 8443"));
    let pfconf = artifact(&out, "etc/pf.conf").text_content().unwrap();
    assert!(pfconf.contains("anchor \"opnrs-plugin-custom\""));
    assert!(pfconf.contains(
        "load anchor \"opnrs-plugin-custom\" from \"/etc/opnrs/pf/opnrs-plugin-custom.anchor\""
    ));
    assert_eq!(
        artifact(&out, "etc/opnrs/custom.conf")
            .text_content()
            .unwrap(),
        "custom = true\n"
    );
    assert!(reg
        .enabled_services(&cfg)
        .unwrap()
        .iter()
        .any(|s| s.name == "customd"));
    assert!(reg
        .menu(&cfg)
        .iter()
        .any(|m| m.label == "Custom" && m.path == "/services/custom"));
}

#[test]
fn custom_plugin_invalid_anchor_name_is_rejected() {
    let mut reg = PluginRegistry::with_builtins();
    let mut custom = CustomPlugin::new("custom");
    custom.anchor = Some(("Bad Name!".into(), "pass all\n".into()));
    reg.register(Arc::new(custom)).unwrap();
    let mut cfg = Config::default();
    cfg.plugins.enabled.push("custom".into());
    let err = reg.render_all(&cfg).unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)), "{err:?}");
}

#[test]
fn custom_plugin_anchor_cannot_shadow_builtin_anchor() {
    let mut reg = PluginRegistry::with_builtins();
    let mut custom = CustomPlugin::new("custom");
    custom.anchor = Some(("opnrs-filter".into(), "pass all\n".into()));
    reg.register(Arc::new(custom)).unwrap();
    let mut cfg = Config::default();
    cfg.plugins.enabled.push("custom".into());
    assert!(reg.render_all(&cfg).is_err());
}

#[test]
fn custom_plugin_duplicate_artifact_path_is_rejected() {
    let mut reg = PluginRegistry::with_builtins();
    let mut custom = CustomPlugin::new("custom");
    custom.artifact = Some("etc/pf.conf".into());
    reg.register(Arc::new(custom)).unwrap();
    let mut cfg = Config::default();
    cfg.plugins.enabled.push("custom".into());
    let err = reg.render_all(&cfg).unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err:?}");
}

#[test]
fn custom_plugin_requires_declared_dependency_enabled() {
    let mut reg = PluginRegistry::with_builtins();
    reg.register(Arc::new(CustomPlugin::new("custom"))).unwrap();
    let mut cfg = Config::default();
    cfg.plugins.enabled = vec!["custom".into()];
    let report = reg.validate_config(&cfg);
    assert!(report.errors().any(|i| i.code == "disabled_dependency"));
    cfg.plugins.enabled = vec!["network".into(), "custom".into()];
    assert!(reg.validate_config(&cfg).is_valid());
    assert!(reg.render_all(&cfg).unwrap().artifacts.is_empty());
}

// ------------------------------ menu ------------------------------

#[test]
fn menu_is_sorted_and_reflects_active_plugins() {
    let reg = PluginRegistry::with_builtins();
    let cfg = feature_config();
    let menu = reg.menu(&cfg);
    assert!(menu.len() >= 24);
    for pair in menu.windows(2) {
        let a = &pair[0];
        let b = &pair[1];
        assert!(
            (a.section.as_str(), a.order, a.label.as_str())
                <= (b.section.as_str(), b.order, b.label.as_str()),
            "menu not sorted: {a:?} then {b:?}"
        );
    }
    assert!(menu
        .iter()
        .any(|m| m.section == "Firewall" && m.path == "/firewall/rules"));
    assert!(menu
        .iter()
        .any(|m| m.section == "Firewall" && m.path == "/firewall/ddos"));
    assert!(menu
        .iter()
        .any(|m| m.section == "Firewall" && m.path == "/firewall/nat/port_forward"));
    assert!(menu
        .iter()
        .any(|m| m.section == "VPN" && m.path == "/vpn/wireguard"));
    assert!(menu
        .iter()
        .any(|m| m.section == "Routing" && m.path == "/routing/bgp"));
    assert!(menu
        .iter()
        .any(|m| m.section == "Services" && m.path == "/services/dhcp"));
    assert!(menu
        .iter()
        .any(|m| m.section == "Interfaces" && m.path == "/interfaces/vlans"));
}

#[test]
fn menu_is_empty_for_invalid_plugin_selection() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = Config::default();
    cfg.plugins.enabled = vec!["nope".into()];
    assert!(reg.menu(&cfg).is_empty());
}
