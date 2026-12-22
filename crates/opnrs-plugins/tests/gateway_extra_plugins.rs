#![allow(clippy::field_reassign_with_default)]
use opnrs_config::Config;
use opnrs_plugins::PluginRegistry;
use opnrs_services::bgplgd::BgplgdConfig;
use opnrs_services::radiusd::{
    RadiusdAccountRule, RadiusdClient, RadiusdConfig, RadiusdListener, RadiusdModule,
};
use opnrs_services::rtrd::RtrdConfig;
use opnrs_services::spamd::{
    SpamdConfig, SpamdList, SpamdListCapability, SpamdListMethod, SpamdMode,
};
use opnrs_services::tftpd::TftpdConfig;

fn artifact<'a>(
    out: &'a opnrs_core::artifact::RenderOutput,
    path: &str,
) -> &'a opnrs_core::artifact::Artifact {
    out.artifacts
        .iter()
        .find(|a| a.path == path)
        .unwrap_or_else(|| panic!("missing artifact {path}"))
}

fn cmd(c: &opnrs_core::exec::CommandSpec) -> String {
    c.redacted()
}

fn spamd_config(mode: SpamdMode) -> SpamdConfig {
    SpamdConfig {
        enabled: true,
        mode,
        pf_interfaces: vec!["em0".into()],
        allowed_domains: vec!["example.test".into()],
        lists: vec![SpamdList {
            name: "liveblack".into(),
            capability: SpamdListCapability::Black,
            message: Some("554 5.7.1 Blacklisted\nsee http://example.test".into()),
            message_file: None,
            method: SpamdListMethod::File,
            source: "/etc/mail/spamlist.txt".into(),
        }],
        all_order: vec!["liveblack".into()],
        sync_key: Some("SyncKey-Secret-2026".into()),
        spamlogd_enabled: true,
        ..SpamdConfig::default()
    }
}

#[test]
fn spamd_plugin_renders_artifacts_anchor_and_services() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = Config::default();
    cfg.spamd = spamd_config(SpamdMode::Greylist);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());

    let out = reg.render_all(&cfg).unwrap();
    let conf = artifact(&out, "etc/mail/spamd.conf")
        .text_content()
        .unwrap();
    assert!(conf.contains("all:\\"));
    assert!(conf.contains(":liveblack:"));
    assert!(conf.contains(":black:"));
    assert!(conf.contains(":method=file:"));
    let allowed = artifact(&out, "etc/mail/spamd.alloweddomains")
        .text_content()
        .unwrap();
    assert!(allowed.contains("example.test"));
    let key = artifact(&out, "etc/mail/spamd.key");
    assert_eq!(key.mode, 0o600);
    assert!(key.sensitive);
    assert_eq!(key.text_content().unwrap(), "SyncKey-Secret-2026");

    let pf = artifact(&out, "etc/pf.conf").text_content().unwrap();
    assert!(pf.contains("anchor \"opnrs-plugin-spamd\""));
    let anchor = artifact(&out, "etc/opnrs/pf/opnrs-plugin-spamd.anchor")
        .text_content()
        .unwrap();
    assert!(anchor.contains("table <spamd-white> persist"));
    assert!(anchor.contains("divert-to 127.0.0.1 port 8025"));
    assert!(anchor.contains("pass in on em0 proto tcp from <spamd-white>"));

    let services = reg.enabled_services(&cfg).unwrap();
    assert!(services.iter().any(|s| s.name == "spamd"));
    assert!(services.iter().any(|s| s.name == "spamlogd"));
    assert!(services
        .iter()
        .find(|s| s.name == "spamd")
        .unwrap()
        .flags
        .iter()
        .all(|f| !f.contains("SyncKey")));
    assert!(out.reloads.iter().any(|c| cmd(c) == "rcctl restart spamd"));
    assert!(out
        .reloads
        .iter()
        .any(|c| cmd(c) == "rcctl restart spamlogd"));
}

#[test]
fn spamd_blacklist_mode_uses_rc_variable_and_skips_spamlogd() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = Config::default();
    cfg.spamd = spamd_config(SpamdMode::BlacklistOnly);
    let out = reg.render_all(&cfg).unwrap();
    let anchor = artifact(&out, "etc/opnrs/pf/opnrs-plugin-spamd.anchor")
        .text_content()
        .unwrap();
    assert!(anchor.contains("table <spamd> persist"));
    assert!(!anchor.contains("spamd-white"));
    let services = reg.enabled_services(&cfg).unwrap();
    let spamd = services.iter().find(|s| s.name == "spamd").unwrap();
    assert_eq!(spamd.vars, vec![("spamd_black".into(), "YES".into())]);
    assert!(!spamd.flags.iter().any(|f| f == "-b"));
    assert!(!services.iter().any(|s| s.name == "spamlogd"));
}

#[test]
fn radiusd_plugin_renders_private_config_validator_and_service() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = Config::default();
    cfg.radiusd = RadiusdConfig {
        enabled: true,
        listeners: vec![RadiusdListener {
            address: "127.0.0.1".parse().unwrap(),
            accounting: false,
            port: Some(18120),
        }],
        clients: vec![RadiusdClient {
            network: "127.0.0.1/32".parse().unwrap(),
            secret: "RadiusSecret2026".into(),
            msgauth_required: false,
        }],
        modules: vec![RadiusdModule {
            name: "standard".into(),
            path: None,
            options: Vec::new(),
        }],
        authenticate: Vec::new(),
        authentication_filters: Vec::new(),
        accounting: vec![RadiusdAccountRule {
            quick: true,
            patterns: vec!["*".into()],
            module: "standard".into(),
            decorate_by: Vec::new(),
        }],
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());
    let out = reg.render_all(&cfg).unwrap();
    let conf = artifact(&out, "etc/opnrs/radiusd.conf");
    assert_eq!(conf.mode, 0o600);
    assert!(conf.sensitive);
    let text = conf.text_content().unwrap();
    assert!(text.contains("listen on 127.0.0.1 port 18120"));
    assert!(text.contains("secret \"RadiusSecret2026\""));
    let validators: Vec<String> = out.validators.iter().map(cmd).collect();
    assert!(validators.contains(&"radiusd -n -f @ROOT@/etc/opnrs/radiusd.conf".to_string()));
    let services = reg.enabled_services(&cfg).unwrap();
    assert!(services
        .iter()
        .any(|s| s.name == "radiusd" && s.flags == vec!["-f", "/etc/opnrs/radiusd.conf"]));
}

#[test]
fn tftpd_rtrd_bgplgd_plugins_render_services_and_reloads() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = Config::default();
    cfg.tftpd = TftpdConfig {
        enabled: true,
        directory: "/tftpboot".into(),
        listen_address: Some("127.0.0.1".parse().unwrap()),
        port: Some(16969),
        verbose: true,
        ..TftpdConfig::default()
    };
    cfg.rtrd = RtrdConfig {
        enabled: true,
        bind_address: "127.0.0.1".parse().unwrap(),
        max_version: 2,
        port: 18323,
        socket: Some("/tmp/rtrd.sock".into()),
        verbose: false,
        foreground: false,
    };
    cfg.bgplgd = BgplgdConfig {
        enabled: true,
        socket: Some("/tmp/bgplgd.sock".into()),
        bgpd_socket: Some("/var/run/bgpd.rsock".into()),
        bgpctl_path: None,
        user: Some("www".into()),
        foreground: false,
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());
    let out = reg.render_all(&cfg).unwrap();
    assert!(out
        .artifacts
        .iter()
        .any(|a| a.path == "tftpboot/.opnrs-tftpd"));
    let services = reg.enabled_services(&cfg).unwrap();
    let flags = |name: &str| -> Vec<String> {
        services
            .iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("missing service {name}"))
            .flags
            .clone()
    };
    assert_eq!(
        flags("tftpd"),
        vec!["-l", "127.0.0.1", "-p", "16969", "-v", "/tftpboot"]
    );
    assert_eq!(
        flags("rtrd"),
        vec![
            "-b",
            "127.0.0.1",
            "-m",
            "2",
            "-p",
            "18323",
            "-s",
            "/tmp/rtrd.sock"
        ]
    );
    assert_eq!(
        flags("bgplgd"),
        vec![
            "-s",
            "/tmp/bgplgd.sock",
            "-S",
            "/var/run/bgpd.rsock",
            "-U",
            "www"
        ]
    );
    for reload in [
        "rcctl restart tftpd",
        "rcctl restart rtrd",
        "rcctl restart bgplgd",
    ] {
        assert!(
            out.reloads.iter().any(|c| cmd(c) == reload),
            "missing {reload}"
        );
    }
}
