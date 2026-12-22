use opnrs_core::Severity;
use opnrs_services::ifstated::{
    render_ifstated_conf, IfstatedConfig, IfstatedState, IfstatedTransition,
};

fn transition(expression: &str, commands: &[&str], set_state: Option<&str>) -> IfstatedTransition {
    IfstatedTransition {
        expression: expression.to_string(),
        commands: commands.iter().map(|s| s.to_string()).collect(),
        set_state: set_state.map(str::to_string),
    }
}

fn state(
    name: &str,
    init_commands: &[&str],
    transitions: Vec<IfstatedTransition>,
) -> IfstatedState {
    IfstatedState {
        name: name.to_string(),
        init_commands: init_commands.iter().map(|s| s.to_string()).collect(),
        transitions,
    }
}

fn valid_config() -> IfstatedConfig {
    let ping = r#""ping -q -c 1 -w 1 192.168.0.1 >/dev/null" every 10"#;
    IfstatedConfig {
        enabled: true,
        init_state: Some("one".to_string()),
        states: vec![
            state(
                "one",
                &[
                    "logger -t ifstated entering state one",
                    "ifconfig -g carp -carpdemote",
                ],
                vec![transition(
                    &format!("! em0.link.up || ! {ping}"),
                    &[],
                    Some("two"),
                )],
            ),
            state(
                "two",
                &[],
                vec![transition(
                    &format!("em0.link.up && {ping}"),
                    &[
                        "ifconfig -g carp -carpdemote",
                        "logger -t ifstated back to one",
                    ],
                    Some("one"),
                )],
            ),
        ],
    }
}

fn codes(cfg: &IfstatedConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn has(cfg: &IfstatedConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn defaults_and_partial_toml() {
    let cfg: IfstatedConfig = toml::from_str("").unwrap();
    assert!(!cfg.enabled);
    assert_eq!(cfg.init_state, None);
    assert!(cfg.states.is_empty());
    assert_eq!(cfg, IfstatedConfig::default());
    assert!(cfg.validate().is_valid());

    let cfg: IfstatedConfig = toml::from_str(
        r#"
enabled = true
[[states]]
name = "one"
[[states.transitions]]
expression = "em0.link.up"
set_state = "one"
"#,
    )
    .unwrap();
    assert_eq!(cfg.init_state, None);
    assert!(cfg.states[0].init_commands.is_empty());
    assert!(cfg.states[0].transitions[0].commands.is_empty());
    assert_eq!(
        cfg.states[0].transitions[0].set_state.as_deref(),
        Some("one")
    );
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    let cfg: IfstatedConfig = toml::from_str(
        r#"
init_state = "idle"
[[states]]
name = "idle"
init_commands = ["logger idle"]
"#,
    )
    .unwrap();
    assert!(!cfg.enabled);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
}

#[test]
fn full_toml_and_json_roundtrip() {
    let cfg = valid_config();
    let text = toml::to_string(&cfg).unwrap();
    let back: IfstatedConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: IfstatedConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn valid_config_has_no_issues() {
    let cfg = valid_config();
    let report = cfg.validate();
    assert!(report.is_valid(), "{report:?}");
    assert_eq!(report.issues().len(), 0);
}

#[test]
fn enabled_requires_states() {
    let mut cfg = IfstatedConfig {
        enabled: true,
        ..Default::default()
    };
    assert!(has(&cfg, "states", "states_required"));
    cfg.enabled = false;
    assert!(cfg.validate().is_valid());
}

#[test]
fn state_name_validation_and_uniqueness() {
    let mut cfg = valid_config();
    for good in ["one", "State_2", "_idle", "a", "UP"] {
        cfg.states[0].name = good.to_string();
        cfg.init_state = Some(good.to_string());
        cfg.states[1].transitions[0].set_state = Some(good.to_string());
        assert!(
            cfg.validate().is_valid(),
            "expected valid state name {good:?}: {:?}",
            codes(&cfg)
        );
    }
    for bad in [
        "", "1one", "one-two", "one two", "one\ntwo", "one.two", "$one", "one@", "stäte",
    ] {
        cfg.states[0].name = bad.to_string();
        cfg.init_state = None;
        cfg.states[1].transitions[0].set_state = Some("two".to_string());
        assert!(
            has(&cfg, "states[0].name", "invalid_state_name"),
            "expected invalid_state_name for {bad:?}"
        );
    }

    let mut cfg = valid_config();
    cfg.states[1].name = "one".to_string();
    assert!(has(&cfg, "states[1].name", "duplicate_state"));
}

#[test]
fn init_state_must_exist() {
    let mut cfg = valid_config();
    cfg.init_state = None;
    assert!(cfg.validate().is_valid());

    cfg.init_state = Some("missing".to_string());
    assert!(has(&cfg, "init_state", "unknown_state"));

    cfg.init_state = Some("two".to_string());
    assert!(cfg.validate().is_valid());

    let cfg = IfstatedConfig {
        enabled: false,
        init_state: Some("missing".to_string()),
        states: vec![],
    };
    assert!(has(&cfg, "init_state", "unknown_state"));
}

#[test]
fn set_state_must_exist() {
    let mut cfg = valid_config();
    cfg.states[0].transitions[0].set_state = None;
    cfg.states[0].transitions[0]
        .commands
        .push("logger acknowledge".to_string());
    assert!(cfg.validate().is_valid());

    cfg.states[0].transitions[0].set_state = Some("missing".to_string());
    assert!(has(
        &cfg,
        "states[0].transitions[0].set_state",
        "unknown_state"
    ));

    cfg.states[0].transitions[0].set_state = Some("mathbb".to_string());
    assert!(has(
        &cfg,
        "states[0].transitions[0].set_state",
        "unknown_state"
    ));
    cfg.states[0].transitions[0].set_state = Some("two".to_string());
    assert!(cfg.validate().is_valid());
}

#[test]
fn expression_validation() {
    let mut cfg = valid_config();
    for good in [
        "em0.link.up",
        "! $links || ! $net",
        "! em0.link.up || ( $net && em1.link.down )",
        r#""ping -q -c 1 -w 1 192.168.0.1 >/dev/null" every 10"#,
        "carp0.link.up && em0.link.up && ! ( em1.link.down || em2.link.unknown )",
        r#""date '+%s'" every 5"#,
    ] {
        cfg.states[0].transitions[0].expression = good.to_string();
        assert!(
            cfg.validate().is_valid(),
            "expected valid expression {good:?}: {:?}",
            codes(&cfg)
        );
    }
    for bad in [
        "",
        "   ",
        "em0.link.up\nstate x {\n}",
        "em0.link.up\r",
        "em0.link.up\t",
        "em0.link.up {",
        "em0.link.up }",
        "em0.link.up `whoami`",
        "em0.link.up\0",
    ] {
        cfg.states[0].transitions[0].expression = bad.to_string();
        assert!(
            has(
                &cfg,
                "states[0].transitions[0].expression",
                "invalid_expression"
            ),
            "expected invalid_expression for {bad:?}"
        );
    }
}

#[test]
fn command_validation() {
    let mut cfg = valid_config();
    for good in [
        "logger -t ifstated entering state one",
        "ifconfig -g carp -carpdemote",
        "ping -c 1 192.0.2.1 >/dev/null 2>&1 || true",
        "logger -st ifstated 'single quoted args ok'",
        "echo a; echo b",
        "sh -c 'test -f /tmp/x && touch /tmp/y'",
    ] {
        cfg.states[0].init_commands[0] = good.to_string();
        cfg.states[1].transitions[0].commands[0] = good.to_string();
        assert!(
            cfg.validate().is_valid(),
            "expected valid command {good:?}: {:?}",
            codes(&cfg)
        );
    }
    for bad in [
        "",
        "   ",
        "logger -t x\nif em0.link.up",
        "logger -t x\r",
        "logger -t x\t",
        "run \"quoted\"",
        "echo backslash \\ here",
        "echo {",
        "echo }",
        "echo\0",
    ] {
        cfg.states[0].init_commands[0] = bad.to_string();
        assert!(
            has(&cfg, "states[0].init_commands[0]", "invalid_command"),
            "expected invalid_command in init_commands for {bad:?}"
        );
        cfg.states[0].init_commands[0] = "logger ok".to_string();
        cfg.states[1].transitions[0].commands[0] = bad.to_string();
        assert!(
            has(
                &cfg,
                "states[1].transitions[0].commands[0]",
                "invalid_command"
            ),
            "expected invalid_command in transition commands for {bad:?}"
        );
    }
}

#[test]
fn render_conf_matches_expected_syntax() {
    let cfg = valid_config();
    let expected = r#"# Managed by opnrs - do not edit
init-state "one"
state "one" {
  init {
    run "logger -t ifstated entering state one"
    run "ifconfig -g carp -carpdemote"
  }
  if ! em0.link.up || ! "ping -q -c 1 -w 1 192.168.0.1 >/dev/null" every 10 {
    set-state "two"
  }
}

state "two" {
  if em0.link.up && "ping -q -c 1 -w 1 192.168.0.1 >/dev/null" every 10 {
    run "ifconfig -g carp -carpdemote"
    run "logger -t ifstated back to one"
    set-state "one"
  }
}
"#;
    assert_eq!(render_ifstated_conf(&cfg), expected);
    assert_eq!(cfg.render_ifstated_conf(), expected);
}

#[test]
fn empty_state_and_transition_are_rejected() {
    let mut cfg = valid_config();
    cfg.states[0].init_commands.clear();
    cfg.states[0].transitions.clear();
    assert!(has(&cfg, "states[0]", "empty_state"));

    let mut cfg = valid_config();
    cfg.states[0]
        .transitions
        .push(transition("em0.link.up", &[], None));
    assert!(has(&cfg, "states[0].transitions[1]", "empty_transition"));

    // Disabled configs with no states are still valid.
    assert!(IfstatedConfig::default().validate().is_valid());
}

#[test]
fn render_conf_minimal_and_multiple_transitions() {
    let cfg = IfstatedConfig {
        enabled: true,
        init_state: None,
        states: vec![
            state("idle", &["logger idle"], vec![]),
            state(
                "active",
                &["logger up"],
                vec![
                    transition("em0.link.down", &[], Some("idle")),
                    transition(
                        "carp0.link.up",
                        &["logger master", "ifconfig -g carp -carpdemote"],
                        None,
                    ),
                ],
            ),
        ],
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let expected = r#"# Managed by opnrs - do not edit
state "idle" {
  init {
    run "logger idle"
  }
}

state "active" {
  init {
    run "logger up"
  }
  if em0.link.down {
    set-state "idle"
  }
  if carp0.link.up {
    run "logger master"
    run "ifconfig -g carp -carpdemote"
  }
}
"#;
    assert_eq!(render_ifstated_conf(&cfg), expected);
    assert_eq!(cfg.render_ifstated_conf(), expected);
}
