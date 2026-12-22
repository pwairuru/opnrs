use opnrs_apply::{
    apply, build_output, build_output_at_root, find_artifact, render_rc_conf_local,
    render_sysctl_conf, ApplyOptions,
};
use opnrs_config::Config;
use opnrs_core::artifact::RenderOutput;
use opnrs_core::testing::MockExecutor;
use opnrs_core::Error;
use opnrs_plugins::PluginRegistry;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn feature_config() -> Config {
    let json = json!({
        "version": 1,
        "system": { "hostname": "fw01", "domain": "home.arpa", "timezone": "UTC" },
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
            ]
        },
        "dhcp": {
            "enabled": true,
            "interfaces": [
                { "interface": "em0", "subnet": "192.168.1.0", "subnet_bits": 24,
                  "range_start": "192.168.1.100", "range_end": "192.168.1.200" }
            ]
        },
        "dns": { "enabled": true, "interfaces": ["192.168.1.1"] },
        "rad": { "enabled": true, "interfaces": [ { "interface": "em0", "prefixes": [ { "prefix": "2001:db8:1::/64" } ] } ] },
        "ntp": { "enabled": true, "servers": ["0.pool.ntp.org"], "listen": ["*"] },
        "wireguard": {
            "enabled": true,
            "interfaces": [
                { "id": "wg1", "name": "wg0", "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                  "listen_port": 51820, "addresses": ["10.200.0.1/24"] }
            ]
        },
        "bgp": { "enabled": true, "asn": 65001, "router_id": "192.0.2.1", "networks": ["10.0.0.0/8"] },
        "ospf": { "enabled": true, "router_id": "192.0.2.2", "areas": [ { "area_id": "0.0.0.0", "interfaces": [ { "name": "em0" } ] } ] }
    });
    Config::from_json(&json.to_string()).expect("feature config")
}

fn minimal_firewall_config() -> Config {
    let json = json!({
        "version": 1,
        "firewall": {
            "rules": [
                { "id": "r1", "action": "pass", "direction": "in", "interface": "em0", "family": "inet",
                  "protocol": "any", "source": { "address": { "type": "any" } }, "destination": { "address": { "type": "any" } } }
            ]
        }
    });
    Config::from_json(&json.to_string()).unwrap()
}

fn read(root: &Path, rel: &str) -> String {
    std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

fn mode_of(root: &Path, rel: &str) -> u32 {
    std::fs::metadata(root.join(rel))
        .unwrap()
        .permissions()
        .mode()
        & 0o777
}

#[test]
fn build_output_includes_system_files_first_then_plugin_outputs() {
    let reg = PluginRegistry::with_builtins();
    let cfg = feature_config();
    let out = build_output(&reg, &cfg).unwrap();
    let paths: Vec<&str> = out.artifacts.iter().map(|a| a.path.as_str()).collect();
    assert_eq!(paths[0], "etc/rc.conf.local");
    assert_eq!(paths[1], "etc/sysctl.conf");
    assert!(paths.contains(&"etc/pf.conf"));
    assert!(paths.contains(&"etc/opnrs/dhcpd.conf"));
    assert!(paths.contains(&"etc/hostname.em0"));
    assert_eq!(out.reloads[0].program, "sysctl");
    assert_eq!(out.reloads.last().unwrap().args, ["-e"]);

    let rc = find_artifact(&out, "etc/rc.conf.local")
        .unwrap()
        .text_content()
        .unwrap();
    assert!(rc.starts_with("# Managed by opnrs - do not edit\n"));
    assert!(rc.contains("pf=YES\n"));
    assert!(rc.contains("dhcpd_flags=\"-c /etc/opnrs/dhcpd.conf\"\n"));
    assert!(rc.contains("unbound_flags=\"-c /etc/opnrs/unbound.conf\"\n"));
    assert!(rc.contains("rad_flags=\"-f /etc/opnrs/rad.conf\"\n"));
    assert!(rc.contains("ntpd_flags=\"-f /etc/opnrs/ntpd.conf\"\n"));
    assert!(rc.contains("bgpd_flags=\"-f /etc/opnrs/bgpd.conf\"\n"));
    assert!(rc.contains("ospfd_flags=\"-f /etc/opnrs/ospfd.conf\"\n"));
    assert!(!rc.contains("wireguard"));
}

#[test]
fn build_output_default_config_still_has_rc_and_sysctl_and_pf() {
    let reg = PluginRegistry::with_builtins();
    let out = build_output(&reg, &Config::default()).unwrap();
    let paths: Vec<&str> = out.artifacts.iter().map(|a| a.path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "etc/rc.conf.local",
            "etc/sysctl.conf",
            "etc/myname",
            "etc/resolv.conf",
            "etc/pf.conf",
            "etc/opnrs/pf/opnrs-filter.anchor",
            "etc/opnrs/pf/opnrs-nat.anchor"
        ]
    );
    let rc = find_artifact(&out, "etc/rc.conf.local")
        .unwrap()
        .text_content()
        .unwrap();
    assert_eq!(
        rc,
        "# Managed by opnrs - do not edit\nopnrsd_flags=\"\"\npkg_scripts=\"opnrsd\"\npf=YES\n"
    );
}

#[test]
fn build_output_rejects_invalid_config_without_side_effects() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = Config::default();
    cfg.system.hostname = "Bad Host".into();
    let err = build_output(&reg, &cfg).unwrap_err();
    assert!(matches!(err, Error::Validation(_)), "{err:?}");
}

#[test]
fn rc_conf_local_omits_pf_when_firewall_plugin_disabled() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = Config::default();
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
    let rc = render_rc_conf_local(&reg, &cfg).unwrap();
    assert_eq!(
        rc,
        "# Managed by opnrs - do not edit\nopnrsd_flags=\"\"\npkg_scripts=\"opnrsd\"\n"
    );
}

#[test]
fn rc_conf_local_omits_pf_when_firewall_settings_disabled() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = Config::default();
    cfg.firewall.settings.enabled = false;
    let rc = render_rc_conf_local(&reg, &cfg).unwrap();
    assert!(!rc.contains("pf=YES"), "{rc}");
}

#[test]
fn rc_conf_local_rejects_shell_metacharacters_in_flags() {
    assert!(opnrs_apply::system::valid_service_flag("-C"));
    assert!(opnrs_apply::system::valid_service_flag("em0"));
    for bad in [
        "$(id)", "`id`", "a;b", "a|b", "a&b", "a$b", "a\"b", "a'b", "a b", "a`b",
    ] {
        assert!(
            !opnrs_apply::system::valid_service_flag(bad),
            "flag {bad:?} must be rejected"
        );
    }
}

#[test]
fn rc_conf_local_renders_validated_service_vars() {
    use opnrs_plugins::{Plugin, PluginInfo, ServiceSpec};
    struct VarPlugin;
    impl Plugin for VarPlugin {
        fn info(&self) -> PluginInfo {
            PluginInfo::new("varplug", "Var", "1.0", "test").builtin(false)
        }
        fn services(&self, _c: &Config) -> Vec<ServiceSpec> {
            vec![ServiceSpec::new("spamd", &["-p", "8025"]).with_var("spamd_black", "YES")]
        }
    }
    let mut reg = PluginRegistry::new();
    reg.register(std::sync::Arc::new(VarPlugin)).unwrap();
    let mut cfg = Config::default();
    cfg.plugins.enabled = vec!["varplug".into()];
    let rc = render_rc_conf_local(&reg, &cfg).unwrap();
    assert!(rc.contains("spamd_flags=\"-p 8025\"\n"), "{rc}");
    assert!(rc.contains("spamd_black=YES\n"), "{rc}");
}

#[test]
fn rc_conf_local_rejects_unsafe_service_vars() {
    use opnrs_plugins::{Plugin, PluginInfo, ServiceSpec};
    struct EvilVarPlugin;
    impl Plugin for EvilVarPlugin {
        fn info(&self) -> PluginInfo {
            PluginInfo::new("evilvar", "EvilVar", "1.0", "test").builtin(false)
        }
        fn services(&self, _c: &Config) -> Vec<ServiceSpec> {
            vec![ServiceSpec::new("spamd", &[]).with_var("spamd_black", "YES;reboot")]
        }
    }
    let mut reg = PluginRegistry::new();
    reg.register(std::sync::Arc::new(EvilVarPlugin)).unwrap();
    let mut cfg = Config::default();
    cfg.plugins.enabled = vec!["evilvar".into()];
    assert!(matches!(
        render_rc_conf_local(&reg, &cfg).unwrap_err(),
        Error::InvalidInput(_)
    ));
    assert!(!opnrs_apply::system::valid_rc_var_name("Bad"));
    assert!(!opnrs_apply::system::valid_rc_var_name("1bad"));
}

#[test]
fn rc_conf_local_renders_service_rtable_assignments() {
    let reg = PluginRegistry::new();
    let mut cfg = Config::default();
    cfg.plugins.enabled.clear();
    cfg.service_rtables.insert("unbound".into(), 2);
    cfg.service_rtables.insert("unbound".into(), 3);
    let rc = render_rc_conf_local(&reg, &cfg).unwrap();
    assert!(rc.contains("unbound_rtable=3\n"), "{rc}");
    cfg.service_rtables.insert("Bad-Service".into(), 1);
    assert!(matches!(
        render_rc_conf_local(&reg, &cfg).unwrap_err(),
        Error::InvalidInput(_)
    ));
    cfg.service_rtables.clear();
    cfg.service_rtables.insert("unbound".into(), 0);
    assert!(matches!(
        render_rc_conf_local(&reg, &cfg).unwrap_err(),
        Error::InvalidInput(_)
    ));
}

#[test]
fn rc_conf_local_rejects_unsafe_service_flags() {
    use opnrs_plugins::{Plugin, PluginInfo, ServiceSpec};
    struct EvilPlugin;
    impl Plugin for EvilPlugin {
        fn info(&self) -> PluginInfo {
            PluginInfo::new("evil", "Evil", "1.0", "test").builtin(false)
        }
        fn services(&self, _c: &Config) -> Vec<ServiceSpec> {
            vec![ServiceSpec::new("evil", &["-x\"\nrc=evil"])]
        }
    }
    let mut reg = PluginRegistry::new();
    reg.register(std::sync::Arc::new(EvilPlugin)).unwrap();
    let mut cfg = Config::default();
    cfg.plugins.enabled = vec!["evil".into()];
    let err = render_rc_conf_local(&reg, &cfg).unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)), "{err:?}");
}

#[test]
fn sysctl_conf_enables_gre_and_ipip_for_tunnels() {
    let body = opnrs_apply::render_sysctl_conf_for_features(false, false, true, true);
    assert!(body.contains("net.inet.gre.allow=1\n"), "{body}");
    assert!(body.contains("net.inet.ipip.allow=1\n"), "{body}");
    let args = opnrs_apply::sysctl_entries_for_features(false, false, true, true);
    assert!(args.iter().any(|a| a == "net.inet.gre.allow=1"));
    assert!(args.iter().any(|a| a == "net.inet.ipip.allow=1"));
    let base = render_sysctl_conf();
    assert!(!base.contains("net.inet.gre.allow"));
    assert!(!base.contains("net.inet.ipip.allow"));
}

#[test]
fn sysctl_conf_contains_forwarding_settings() {
    let body = render_sysctl_conf();
    assert!(body.starts_with("# Managed by opnrs - do not edit\n"));
    for line in [
        "net.inet.ip.forwarding=1",
        "net.inet6.ip6.forwarding=1",
        "net.inet.ip.redirect=0",
        "net.inet6.ip6.redirect=0",
        "net.inet.ip.sourceroute=0",
    ] {
        assert!(body.lines().any(|l| l == line), "missing {line}");
    }
}

#[test]
fn dry_run_touches_nothing_and_executes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let reg = PluginRegistry::with_builtins();
    let cfg = feature_config();
    let plan = build_output(&reg, &cfg).unwrap();
    let mock = MockExecutor::new();
    let opts = ApplyOptions::for_root(dir.path()).dry_run();
    let report = apply(&reg, &cfg, &mock, &opts).unwrap();
    assert!(report.dry_run);
    assert!(!report.applied);
    assert_eq!(report.artifacts_written, 0);
    assert_eq!(report.validators_run, 0);
    assert_eq!(report.reloads_run, 0);
    assert_eq!(mock.call_count(), 0);
    assert!(report.backup_dir.is_none());
    assert!(!report.rollback_performed);
    assert!(report.log[0].contains("dry run"));
    assert!(report.log[0].contains(&format!("{} artifacts", plan.artifacts.len())));
    assert!(!dir.path().join("etc").exists());
    assert!(!dir.path().join("var").exists());
}

#[test]
fn full_apply_writes_all_files_with_modes_and_runs_validators_before_reloads() {
    let dir = tempfile::tempdir().unwrap();
    let reg = PluginRegistry::with_builtins();
    let cfg = feature_config();
    let plan = build_output_at_root(&reg, &cfg, None, dir.path()).unwrap();
    let mock = MockExecutor::new();
    let report = apply(&reg, &cfg, &mock, &ApplyOptions::for_root(dir.path())).unwrap();

    assert!(report.applied);
    assert!(!report.dry_run);
    assert!(!report.rollback_performed);
    assert_eq!(report.artifacts_written, plan.artifacts.len());
    assert_eq!(report.validators_run, plan.validators.len());
    assert_eq!(report.reloads_run, plan.reloads.len());
    assert!(
        report.backup_dir.is_none(),
        "fresh install has nothing to back up"
    );

    for artifact in &plan.artifacts {
        let path = dir.path().join(&artifact.path);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            artifact.content,
            "{}",
            artifact.path
        );
        assert_eq!(
            mode_of(dir.path(), &artifact.path),
            artifact.mode,
            "{}",
            artifact.path
        );
    }
    assert_eq!(mode_of(dir.path(), "etc/pf.conf"), 0o644);
    assert!(read(dir.path(), "etc/opnrs/dhcpd.conf")
        .contains("subnet 192.168.1.0 netmask 255.255.255.0"));
    assert!(read(dir.path(), "etc/pf.conf").contains("anchor \"opnrs-filter\""));
    assert!(read(dir.path(), "etc/hostname.em0").contains("inet 192.168.1.1 255.255.255.0"));
    assert!(read(dir.path(), "etc/rc.conf.local").contains("pf=YES"));
    assert!(read(dir.path(), "etc/sysctl.conf").contains("net.inet.ip.forwarding=1"));

    let calls = mock.calls();
    assert_eq!(calls.len(), plan.validators.len() + plan.reloads.len());
    let first_reload = calls
        .iter()
        .position(|c| c.program == "sysctl")
        .expect("sysctl reload call");
    assert_eq!(
        first_reload,
        plan.validators.len(),
        "all validators must run before any reload"
    );
    for (i, validator) in plan.validators.iter().enumerate() {
        let resolved = validator.resolve_root(dir.path());
        assert_eq!(calls[i], resolved, "validator {i} mismatch");
    }
    // pfctl validator uses the deployment root prefix
    assert!(calls.iter().any(|c| {
        c.program == "pfctl"
            && c.args
                == [
                    "-nf".to_string(),
                    format!("{}/etc/pf.conf", dir.path().display()),
                ]
    }));
    // key-bearing reload commands stay sensitive
    let key_cmds: Vec<_> = calls
        .iter()
        .filter(|c| c.args.contains(&"wgkey".to_string()))
        .collect();
    assert_eq!(key_cmds.len(), 1);
    assert!(key_cmds[0].sensitive);
    // pf loads last
    assert_eq!(calls.last().unwrap().args, ["-e"]);
    assert!(calls.iter().any(|c| c.program == "pfctl"
        && c.args
            == [
                "-f".to_string(),
                format!("{}/etc/pf.conf", dir.path().display())
            ]));
    // no log line leaks the WireGuard private key
    assert!(!report.log.iter().any(|l| l.contains("AQEBAQ")));
}

#[test]
fn second_apply_creates_private_backup_snapshot_of_replaced_files() {
    let dir = tempfile::tempdir().unwrap();
    let reg = PluginRegistry::with_builtins();
    let cfg = feature_config();
    let root = dir.path().join("root");
    std::fs::create_dir_all(&root).unwrap();
    apply(
        &reg,
        &cfg,
        &MockExecutor::new(),
        &ApplyOptions::for_root(&root),
    )
    .unwrap();
    let old_pf = read(&root, "etc/pf.conf");
    let old_hostname = read(&root, "etc/hostname.em0");

    // Change the configuration so pf.conf and hostname.em0 differ.
    let mut cfg2 = cfg.clone();
    cfg2.firewall.aliases.push(opnrs_pf::Alias {
        id: opnrs_core::Id::parse("a2").unwrap(),
        name: "DMZ_NET".into(),
        kind: opnrs_pf::AliasKind::Network,
        content: vec!["10.20.0.0/24".into()],
        description: String::new(),
        enabled: true,
    });
    cfg2.network.interfaces[0].description = "LAN2".into();
    let mock = MockExecutor::new();
    let report = apply(&reg, &cfg2, &mock, &ApplyOptions::for_root(&root)).unwrap();
    assert!(report.applied);
    let backup_dir = report.backup_dir.expect("backup snapshot created");
    assert!(backup_dir.starts_with(root.join("var/db/opnrs/backups")));
    assert_eq!(
        std::fs::metadata(&backup_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(read(&backup_dir, "etc/pf.conf"), old_pf);
    assert_eq!(read(&backup_dir, "etc/hostname.em0"), old_hostname);
    assert_eq!(
        std::fs::metadata(backup_dir.join("etc/pf.conf"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    assert!(read(&root, "etc/pf.conf").contains("DMZ_NET"));
    assert!(read(&root, "etc/hostname.em0").contains("description \"LAN2\""));
    assert_ne!(read(&root, "etc/pf.conf"), old_pf);
}

#[test]
fn validator_failure_rolls_back_files_and_runs_no_reloads() {
    let dir = tempfile::tempdir().unwrap();
    let reg = PluginRegistry::with_builtins();
    let cfg = minimal_firewall_config();
    let plan = build_output(&reg, &cfg).unwrap();
    assert_eq!(plan.validators.len(), 1);

    // Pre-existing pf.conf that must be restored byte-for-byte with its mode.
    std::fs::create_dir_all(dir.path().join("etc")).unwrap();
    std::fs::write(dir.path().join("etc/pf.conf"), "# previous rules\n").unwrap();
    std::fs::set_permissions(
        dir.path().join("etc/pf.conf"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    let mock = MockExecutor::new();
    mock.push_output(1, "", "pfctl: syntax error");
    let err = apply(&reg, &cfg, &mock, &ApplyOptions::for_root(dir.path())).unwrap_err();
    let msg = err.to_string();
    assert!(matches!(err, Error::Apply(_)), "{err:?}");
    assert!(msg.contains("pfctl"), "{msg}");
    assert!(msg.contains("syntax error"), "{msg}");
    assert!(msg.contains("rolled back"), "{msg}");

    assert_eq!(read(dir.path(), "etc/pf.conf"), "# previous rules\n");
    assert_eq!(mode_of(dir.path(), "etc/pf.conf"), 0o600);
    // Newly created files are removed again.
    assert!(!dir.path().join("etc/opnrs/pf/opnrs-filter.anchor").exists());
    assert!(!dir.path().join("etc/rc.conf.local").exists());
    assert!(!dir.path().join("etc/sysctl.conf").exists());
    // Only the validator ran; no reload commands were executed.
    let calls = mock.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].program, "pfctl");
    assert_eq!(calls[0].args[0], "-nf");
}

#[test]
fn reload_failure_rolls_back_files_and_best_effort_reloads() {
    let dir = tempfile::tempdir().unwrap();
    let reg = PluginRegistry::with_builtins();
    let cfg = minimal_firewall_config();
    let root = dir.path().to_path_buf();
    // First apply installs a baseline.
    apply(
        &reg,
        &cfg,
        &MockExecutor::new(),
        &ApplyOptions::for_root(&root),
    )
    .unwrap();
    let baseline_pf = read(&root, "etc/pf.conf");

    // Second apply with a changed config; validator passes, sysctl reload fails.
    let mut cfg2 = cfg.clone();
    cfg2.firewall.aliases.push(opnrs_pf::Alias {
        id: opnrs_core::Id::parse("a3").unwrap(),
        name: "NEW_NET".into(),
        kind: opnrs_pf::AliasKind::Network,
        content: vec!["10.30.0.0/24".into()],
        description: String::new(),
        enabled: true,
    });
    let mock = MockExecutor::new();
    mock.push_output(0, "", ""); // pfctl -nf
    mock.push_output(1, "", "sysctl: permission denied"); // sysctl reload
    let err = apply(&reg, &cfg2, &mock, &ApplyOptions::for_root(&root)).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("sysctl"), "{msg}");
    assert!(msg.contains("rolled back"), "{msg}");
    assert_eq!(read(&root, "etc/pf.conf"), baseline_pf);
    assert!(!read(&root, "etc/pf.conf").contains("NEW_NET"));
    let calls = mock.calls();
    // The failed inline sysctl command is not replayed during rollback.
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].program, "pfctl");
    assert_eq!(calls[1].program, "sysctl");
}

#[test]
fn reload_execution_error_rolls_back_and_replays_prior_file_based_reloads() {
    let dir = tempfile::tempdir().unwrap();
    let reg = PluginRegistry::with_builtins();
    let cfg = feature_config();
    let root = dir.path().to_path_buf();
    apply(
        &reg,
        &cfg,
        &MockExecutor::new(),
        &ApplyOptions::for_root(&root),
    )
    .unwrap();
    let baseline_pf = read(&root, "etc/pf.conf");

    let mut cfg2 = cfg.clone();
    cfg2.firewall.aliases.push(opnrs_pf::Alias {
        id: opnrs_core::Id::parse("a4").unwrap(),
        name: "NEW_NET_ERR".into(),
        kind: opnrs_pf::AliasKind::Network,
        content: vec!["10.40.0.0/24".into()],
        description: String::new(),
        enabled: true,
    });
    let plan = build_output_at_root(&reg, &cfg2, None, &root).unwrap();
    assert!(
        plan.reloads.len() >= 2,
        "test needs an earlier reload and a later failure"
    );
    let failed_idx = plan.reloads.len() - 1;
    let mock = MockExecutor::new();
    for _ in 0..plan.validators.len() {
        mock.push_output(0, "", "");
    }
    for _ in 0..failed_idx {
        mock.push_output(0, "", ""); // earlier reloads succeed
    }
    mock.push_error(Error::Exec("spawn failed".into())); // final reload errors

    let err = apply(&reg, &cfg2, &mock, &ApplyOptions::for_root(&root)).unwrap_err();
    let msg = err.to_string();
    assert!(matches!(err, Error::Apply(_)), "{err:?}");
    assert!(msg.contains("could not run"), "{msg}");
    assert!(msg.contains("rolled back"), "{msg}");
    assert_eq!(read(&root, "etc/pf.conf"), baseline_pf);
    assert!(!read(&root, "etc/pf.conf").contains("NEW_NET_ERR"));

    let is_file_based = |cmd: &opnrs_core::exec::CommandSpec| match cmd.program.as_str() {
        "rcctl" => matches!(
            cmd.args.first().map(String::as_str),
            Some("restart" | "start" | "stop")
        ),
        "pfctl" => cmd
            .args
            .windows(2)
            .any(|pair| pair[0] == "-f" && pair[1].starts_with("@ROOT@/")),
        _ => false,
    };
    let replay_expected = plan.reloads[..failed_idx]
        .iter()
        .filter(|c| is_file_based(c))
        .count();
    assert!(
        replay_expected > 0,
        "feature plan should have file-based reloads"
    );
    let calls = mock.calls();
    let reload_start = plan.validators.len();
    assert_eq!(
        calls.len(),
        reload_start + plan.reloads.len() + replay_expected
    );
    let failed_command = plan.reloads[failed_idx].resolve_root(&root);
    let failed_calls = calls.iter().filter(|c| **c == failed_command).count();
    assert_eq!(failed_calls, 1, "failed command must never be replayed");
    for cmd in &calls[reload_start + plan.reloads.len()..] {
        let safe = match cmd.program.as_str() {
            "rcctl" => matches!(
                cmd.args.first().map(String::as_str),
                Some("restart" | "start" | "stop")
            ),
            "pfctl" => cmd.args.windows(2).any(|pair| {
                pair[0] == "-f" && pair[1].starts_with(&format!("{}/", root.display()))
            }),
            _ => false,
        };
        assert!(safe, "rollback replayed unsafe forward command: {cmd:?}");
        assert_ne!(cmd.program, "ifconfig");
        assert_ne!(cmd.program, "route");
        assert_ne!(cmd.program, "sysctl");
    }
}

#[test]
fn allow_failure_reload_does_not_abort_apply_but_records_warning() {
    let dir = tempfile::tempdir().unwrap();
    let reg = PluginRegistry::with_builtins();
    let cfg = minimal_firewall_config();
    let plan = build_output_at_root(&reg, &cfg, None, dir.path()).unwrap();
    let mock = MockExecutor::new();
    for _ in 0..plan.validators.len() {
        mock.push_output(0, "", "");
    }
    // Succeed in every reload except the last (pfctl -e, allow_failure).
    for _ in 0..plan.reloads.len().saturating_sub(1) {
        mock.push_output(0, "", "");
    }
    mock.push_output(1, "", "pfctl: pf already enabled?");
    let report = apply(&reg, &cfg, &mock, &ApplyOptions::for_root(dir.path())).unwrap();
    assert!(report.applied);
    assert!(!report.rollback_performed);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("exited with status 1")),
        "{:?}",
        report.warnings
    );
    assert!(report.log.iter().any(|l| l.contains("ignored failure")));
    assert!(dir.path().join("etc/pf.conf").exists());
}

#[test]
fn build_output_on_invalid_plugin_graph_fails_before_side_effects() {
    let dir = tempfile::tempdir().unwrap();
    let reg = PluginRegistry::with_builtins();
    let mut cfg = Config::default();
    cfg.plugins.enabled.push("ghost".into());
    let mock = MockExecutor::new();
    let err = apply(&reg, &cfg, &mock, &ApplyOptions::for_root(dir.path())).unwrap_err();
    assert!(matches!(err, Error::Validation(_)), "{err:?}");
    assert_eq!(mock.call_count(), 0);
    assert!(!dir.path().join("etc").exists());
}

#[test]
fn find_artifact_and_preview_helpers() {
    let reg = PluginRegistry::with_builtins();
    let out: RenderOutput = build_output(&reg, &Config::default()).unwrap();
    assert!(find_artifact(&out, "etc/pf.conf").is_some());
    assert!(find_artifact(&out, "etc/nope").is_none());
    assert!(!opnrs_apply::engine::artifact_paths(&out).is_empty());
    assert!(opnrs_apply::engine::artifact_bytes(&out) > 0);
    assert!(opnrs_apply::engine::describe_command(
        &opnrs_core::CommandSpec::new("pfctl").arg("-nf")
    )
    .contains("pfctl -nf"));
}

#[test]
fn apply_with_custom_backup_dir_stores_snapshots_there() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let backups = dir.path().join("backups");
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::write(root.join("etc/pf.conf"), "old").unwrap();
    let reg = PluginRegistry::with_builtins();
    let cfg = minimal_firewall_config();
    let opts = ApplyOptions::for_root(&root).with_backup_dir(&backups);
    let report = apply(&reg, &cfg, &MockExecutor::new(), &opts).unwrap();
    let snapshot = report.backup_dir.unwrap();
    assert!(snapshot.starts_with(&backups));
    assert_eq!(read(&snapshot, "etc/pf.conf"), "old");
}

#[test]
fn apply_rejects_symlinked_target_parent_and_target() {
    use std::os::unix::fs::symlink;

    let reg = PluginRegistry::with_builtins();
    let cfg = minimal_firewall_config();

    // Symlinked parent directory below root.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    symlink(&outside, root.join("etc")).unwrap();
    let err = apply(
        &reg,
        &cfg,
        &MockExecutor::new(),
        &ApplyOptions::for_root(&root),
    )
    .unwrap_err();
    assert!(matches!(err, Error::Apply(_)), "{err:?}");
    assert!(err.to_string().contains("symlink"), "{err}");
    assert!(std::fs::read_dir(&outside).unwrap().next().is_none());
    assert!(!root.join("var").exists());

    // Symlinked target file itself.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let outside_file = dir.path().join("outside-pf.conf");
    std::fs::write(&outside_file, "# outside\n").unwrap();
    std::fs::create_dir_all(root.join("etc")).unwrap();
    symlink(&outside_file, root.join("etc/pf.conf")).unwrap();
    let err = apply(
        &reg,
        &cfg,
        &MockExecutor::new(),
        &ApplyOptions::for_root(&root),
    )
    .unwrap_err();
    assert!(matches!(err, Error::Apply(_)), "{err:?}");
    assert!(err.to_string().contains("symlink"), "{err}");
    assert_eq!(
        std::fs::read_to_string(&outside_file).unwrap(),
        "# outside\n"
    );
    assert!(!root.join("var").exists());
}

#[test]
fn backup_snapshot_uses_source_file_mode() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::write(root.join("etc/pf.conf"), "# old rules\n").unwrap();
    std::fs::set_permissions(
        root.join("etc/pf.conf"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let reg = PluginRegistry::with_builtins();
    let cfg = minimal_firewall_config();
    let report = apply(
        &reg,
        &cfg,
        &MockExecutor::new(),
        &ApplyOptions::for_root(&root),
    )
    .unwrap();
    let snapshot = report.backup_dir.expect("snapshot");
    assert_eq!(read(&snapshot, "etc/pf.conf"), "# old rules\n");
    assert_eq!(
        std::fs::metadata(snapshot.join("etc/pf.conf"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn pkg_scripts_lists_package_backed_services_including_generated_openvpn() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = Config::default();
    for plugin in ["squid", "suricata", "openvpn"] {
        if !cfg.plugins.enabled.iter().any(|p| p == plugin) {
            cfg.plugins.enabled.push(plugin.into());
        }
    }
    cfg.squid.enabled = true;
    cfg.suricata.enabled = true;
    cfg.openvpn.enabled = true;
    let mut inst = opnrs_services::openvpn::OpenVpnInstance {
        name: "vpn1".into(),
        server_network: Some("10.8.0.0/24".parse().unwrap()),
        ..Default::default()
    };
    inst.id = opnrs_core::Id::parse("ovpn1").unwrap();
    cfg.openvpn.instances.push(inst);
    let rc = render_rc_conf_local(&reg, &cfg).unwrap();
    let line = rc
        .lines()
        .find(|line| line.starts_with("pkg_scripts="))
        .expect("pkg_scripts line");
    assert!(line.contains("opnrsd"), "{rc}");
    assert!(line.contains("squid"), "{rc}");
    assert!(line.contains("suricata"), "{rc}");
    assert!(line.contains("opnrs_openvpn_vpn1"), "{rc}");
}

#[test]
fn system_identity_resolver_and_timezone_artifacts_are_rendered_and_reloaded() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = Config::default();
    cfg.system.hostname = "fw01".into();
    cfg.system.domain = "example.test".into();
    cfg.system.timezone = "Europe/Berlin".into();
    cfg.system.dns_servers = vec!["9.9.9.9".parse().unwrap()];
    let out = build_output(&reg, &cfg).unwrap();
    assert_eq!(
        find_artifact(&out, "etc/myname")
            .unwrap()
            .text_content()
            .unwrap(),
        "fw01.example.test\n"
    );
    let resolv = find_artifact(&out, "etc/resolv.conf")
        .unwrap()
        .text_content()
        .unwrap();
    assert!(resolv.contains("search example.test\n"), "{resolv}");
    assert!(resolv.contains("nameserver 9.9.9.9\n"), "{resolv}");
    assert!(out
        .reloads
        .iter()
        .any(|c| { c.program == "hostname" && c.args == vec!["fw01.example.test".to_string()] }));
    assert!(out.reloads.iter().any(|c| {
        c.program == "ln"
            && c.args
                == vec![
                    "-sf".to_string(),
                    "/usr/share/zoneinfo/Europe/Berlin".to_string(),
                    "@ROOT@/etc/localtime".to_string(),
                ]
    }));
}

#[test]
fn dry_run_recovers_stale_uncommitted_apply_journal() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let backup_dir = root.join("var/db/opnrs/backups");
    let snapshot = backup_dir.join("snap-old");
    std::fs::create_dir_all(snapshot.join("etc")).unwrap();
    std::fs::write(snapshot.join("etc/pf.conf"), "# restored rules\n").unwrap();
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::write(root.join("etc/pf.conf"), "# broken new rules\n").unwrap();
    let journal = serde_json::json!({
        "version": 1,
        "snapshot_dir": snapshot,
        "files": [{"relative": "etc/pf.conf", "existed": true, "mode": 0o644}],
        "committed": false,
    });
    std::fs::write(
        backup_dir.join("apply.journal.json"),
        serde_json::to_vec(&journal).unwrap(),
    )
    .unwrap();
    let reg = PluginRegistry::with_builtins();
    let mut bad = Config::default();
    bad.system.hostname = "INVALID HOST".into();
    let opts = ApplyOptions::for_root(&root).dry_run();
    assert!(apply(&reg, &bad, &MockExecutor::new(), &opts).is_err());
    assert_eq!(read(&root, "etc/pf.conf"), "# restored rules\n");
    assert!(!backup_dir.join("apply.journal.json").exists());
}

#[test]
fn rollback_normalizes_hostile_target_mode_instead_of_failing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let reg = PluginRegistry::with_builtins();
    let cfg = minimal_firewall_config();
    apply(
        &reg,
        &cfg,
        &MockExecutor::new(),
        &ApplyOptions::for_root(&root),
    )
    .unwrap();
    let baseline = read(&root, "etc/pf.conf");
    std::fs::set_permissions(
        root.join("etc/pf.conf"),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    let mut cfg2 = cfg.clone();
    cfg2.firewall.aliases.push(opnrs_pf::Alias {
        id: opnrs_core::Id::parse("a9").unwrap(),
        name: "TEMP_NET".into(),
        kind: opnrs_pf::AliasKind::Network,
        content: vec!["10.99.0.0/24".into()],
        description: String::new(),
        enabled: true,
    });
    let mock = MockExecutor::new();
    mock.push_output(0, "", ""); // pfctl -nf
    mock.push_output(1, "", "sysctl failed"); // sysctl reload fails
    let err = apply(&reg, &cfg2, &mock, &ApplyOptions::for_root(&root)).unwrap_err();
    assert!(err.to_string().contains("rolled back"), "{err}");
    assert_eq!(read(&root, "etc/pf.conf"), baseline);
    assert_eq!(mode_of(&root, "etc/pf.conf") & 0o002, 0);
}

#[test]
fn stale_managed_hostname_files_are_pruned_and_restored_on_failure() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let reg = PluginRegistry::with_builtins();
    let cfg = feature_config();
    apply(
        &reg,
        &cfg,
        &MockExecutor::new(),
        &ApplyOptions::for_root(&root),
    )
    .unwrap();
    assert!(root.join("etc/hostname.em1").exists());
    let manifest_path = root.join("var/db/opnrs/managed-hostname-files.json");
    let manifest = std::fs::read_to_string(&manifest_path).unwrap();
    assert!(manifest.contains("etc/hostname.em1"), "{manifest}");

    // Remove em1 from the config; the stale hostname file must be pruned.
    let mut cfg2 = cfg.clone();
    cfg2.network.interfaces.retain(|i| i.name != "em1");
    cfg2.nat.port_forwards.clear();
    apply(
        &reg,
        &cfg2,
        &MockExecutor::new(),
        &ApplyOptions::for_root(&root),
    )
    .unwrap();
    assert!(!root.join("etc/hostname.em1").exists());
    let manifest = std::fs::read_to_string(&manifest_path).unwrap();
    assert!(!manifest.contains("etc/hostname.em1"), "{manifest}");
    assert!(manifest.contains("etc/hostname.em0"), "{manifest}");

    // Re-add em1, then fail the next apply: the existing file is preserved.
    apply(
        &reg,
        &cfg,
        &MockExecutor::new(),
        &ApplyOptions::for_root(&root),
    )
    .unwrap();
    let mut cfg3 = cfg.clone();
    cfg3.network.interfaces.retain(|i| i.name != "em1");
    cfg3.nat.port_forwards.clear();
    let plan = build_output_at_root(&reg, &cfg3, None, &root).unwrap();
    let mock = MockExecutor::new();
    for _ in 0..plan.validators.len() {
        mock.push_output(0, "", "");
    }
    mock.push_output(1, "", "sysctl failed");
    assert!(apply(&reg, &cfg3, &mock, &ApplyOptions::for_root(&root)).is_err());
    assert!(root.join("etc/hostname.em1").exists());
}
