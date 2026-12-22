use opnrs_apply::{
    list_all_services_command, list_enabled_services_command, managed_services, parse_service_list,
    service_command, valid_service_name, ServiceAction,
};
use opnrs_config::Config;
use opnrs_core::exec::CommandSpec;
use opnrs_plugins::PluginRegistry;

#[test]
fn service_action_parse_and_strings() {
    for (text, action) in [
        ("start", ServiceAction::Start),
        ("stop", ServiceAction::Stop),
        ("restart", ServiceAction::Restart),
        ("check", ServiceAction::Check),
    ] {
        assert_eq!(ServiceAction::parse(text).unwrap(), action);
        assert_eq!(action.as_str(), text);
    }
    for bad in ["", "enable", "START", "restart;reboot", "ls"] {
        assert!(ServiceAction::parse(bad).is_err(), "{bad:?}");
    }
    assert!(ServiceAction::Start.is_mutating());
    assert!(ServiceAction::Stop.is_mutating());
    assert!(ServiceAction::Restart.is_mutating());
    assert!(!ServiceAction::Check.is_mutating());
}

#[test]
fn service_names_are_strictly_validated() {
    for good in [
        "pf",
        "dhcpd",
        "unbound",
        "ospf6d",
        "iked",
        "a_b",
        &"a".repeat(32),
    ] {
        assert!(valid_service_name(good), "{good:?}");
    }
    for bad in [
        "",
        "PF",
        "1pf",
        "bad-name",
        "a b",
        "pf;reboot",
        "-f",
        "a\"b",
        "a\\b",
        "a\nb",
        "a/b",
        "-rf",
        &"a".repeat(33),
    ] {
        assert!(!valid_service_name(bad), "{bad:?}");
    }
}

#[test]
fn service_commands_are_shell_free_and_reject_flags() {
    let cmd = service_command(ServiceAction::Restart, "unbound").unwrap();
    assert_eq!(cmd, CommandSpec::new("rcctl").args(["restart", "unbound"]));
    assert!(!cmd.sensitive);
    assert_eq!(
        service_command(ServiceAction::Check, "pflogd").unwrap(),
        CommandSpec::new("rcctl").args(["check", "pflogd"])
    );
    for bad in ["unbound -f", "--all", "unbound;rm", "", "Unbound"] {
        assert!(
            service_command(ServiceAction::Start, bad).is_err(),
            "{bad:?}"
        );
    }
    assert_eq!(
        list_all_services_command(),
        CommandSpec::new("rcctl").args(["ls", "all"])
    );
    assert_eq!(
        list_enabled_services_command(),
        CommandSpec::new("rcctl").args(["ls", "on"])
    );
}

#[test]
fn parse_service_list_sanitizes_and_dedups() {
    let parsed = parse_service_list("pf\nsshd\nntpd\n\n  unbound  \npf\nBAD-NAME\nfish\n");
    assert_eq!(parsed, vec!["pf", "sshd", "ntpd", "unbound", "fish"]);
    assert!(parse_service_list("").is_empty());
}

#[test]
fn managed_services_include_pf_and_plugin_services() {
    let reg = PluginRegistry::with_builtins();
    let mut cfg = Config::default();
    // Default config has firewall active but all service sections disabled.
    let default = managed_services(&reg, &cfg).unwrap();
    assert_eq!(default.len(), 1);
    assert_eq!(default[0].name, "pf");
    assert_eq!(default[0].plugins, vec!["firewall"]);

    // Enabling a service section exposes its daemon.
    cfg.dns.enabled = true;
    let services = managed_services(&reg, &cfg).unwrap();
    let dns = services
        .iter()
        .find(|s| s.name == "unbound")
        .expect("unbound listed");
    assert_eq!(dns.plugins, vec!["dns"]);
    assert!(dns.flags.contains(&"-c".to_string()));
}
