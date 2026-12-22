use opnrs_core::error::Error;
use opnrs_core::exec::{run_checked, CommandExecutor, CommandOutput, CommandSpec, SystemExecutor};
use opnrs_core::testing::MockExecutor;
use std::path::Path;

#[test]
fn command_spec_builder_keeps_arguments_separate() {
    let spec = CommandSpec::new("pfctl")
        .arg("-nf")
        .args(["-q", "file with spaces.conf"]);
    assert_eq!(spec.program, "pfctl");
    assert_eq!(spec.args, vec!["-nf", "-q", "file with spaces.conf"]);
    assert!(!spec.sensitive);
    assert!(!spec.allow_failure);
    spec.validate().unwrap();
}

#[test]
fn command_spec_validate_rejects_bad_program_names() {
    for bad in [
        "", "pf ctl", "pf;rm", "../bin/x", "a/b", "pf\nctl", "pf\0ctl", "$(id)",
    ] {
        let spec = CommandSpec::new(bad);
        assert!(spec.validate().is_err(), "program {bad:?} must be rejected");
    }
    for good in [
        "pfctl",
        "ifconfig",
        "route",
        "/sbin/pfctl",
        "/usr/sbin/rcctl",
        "wg-keygen_1.0+",
    ] {
        CommandSpec::new(good)
            .validate()
            .unwrap_or_else(|e| panic!("{good}: {e}"));
    }
}

#[test]
fn command_spec_validate_rejects_nul_in_arguments() {
    let spec = CommandSpec::new("echo").arg("bad\0arg");
    assert!(spec.validate().is_err());
}

#[test]
fn sensitive_commands_are_redacted_in_display() {
    let spec = CommandSpec::new("ifconfig")
        .args(["wg0", "wgkey", "SUPERSECRETKEY==", "wgport", "51820"])
        .sensitive();
    let shown = spec.redacted();
    assert!(shown.contains("ifconfig"));
    assert!(shown.contains("redacted"));
    assert!(
        !shown.contains("wg0"),
        "sensitive args must be fully redacted: {shown}"
    );
    assert!(
        !shown.contains("SUPERSECRETKEY"),
        "secret leaked in {shown}"
    );
    let plain = CommandSpec::new("rcctl").args(["restart", "dhcpd"]);
    assert!(plain.redacted().contains("restart dhcpd"));
}

#[test]
fn allow_failure_builder_sets_flag() {
    let spec = CommandSpec::new("route").arg("-qn").allow_failure();
    assert!(spec.allow_failure);
    assert!(!spec.sensitive);
    let spec = spec.sensitive();
    assert!(spec.sensitive);
    assert!(spec.allow_failure);
}

#[test]
fn resolve_root_rewrites_only_root_placeholders() {
    let root = Path::new("/tmp/stage");
    let spec = CommandSpec::new("pfctl").args([
        "-nf",
        "@ROOT@/etc/pf.conf",
        "/etc/other",
        "@ROOT@",
        "prefix@ROOT@/x",
    ]);
    let resolved = spec.resolve_root(root);
    assert_eq!(resolved.args[0], "-nf");
    assert_eq!(resolved.args[1], "/tmp/stage/etc/pf.conf");
    assert_eq!(resolved.args[2], "/etc/other");
    assert_eq!(resolved.args[3], "/tmp/stage");
    assert_eq!(resolved.args[4], "prefix@ROOT@/x");
    assert_eq!(resolved.program, "pfctl");

    let on_target = spec.resolve_root(Path::new("/"));
    assert_eq!(on_target.args[1], "/etc/pf.conf");
    assert_eq!(on_target.args[3], "/");
}

#[test]
fn command_spec_serde_roundtrip_has_safe_defaults() {
    let json = r#"{"program":"rcctl","args":["ls","on"]}"#;
    let spec: CommandSpec = serde_json::from_str(json).unwrap();
    assert!(!spec.sensitive);
    assert!(!spec.allow_failure);
    let encoded = serde_json::to_value(&spec).unwrap();
    assert_eq!(encoded["program"], "rcctl");
    assert_eq!(encoded["args"][0], "ls");
}

#[test]
fn command_output_helpers() {
    let ok = CommandOutput::ok("hello\n");
    assert_eq!(ok.status, 0);
    assert!(ok.success());
    assert_eq!(ok.stdout, "hello\n");
    let bad = CommandOutput {
        status: 2,
        stdout: String::new(),
        stderr: "boom".into(),
    };
    assert!(!bad.success());
}

#[test]
fn mock_executor_records_calls_and_pops_queued_outputs() {
    let mock = MockExecutor::new();
    mock.push_output(0, "first", "");
    mock.push_output(1, "", "second failed");
    let exec = &mock as &dyn CommandExecutor;
    let o1 = exec
        .execute(&CommandSpec::new("rcctl").args(["status", "pf"]))
        .unwrap();
    assert_eq!(o1.stdout, "first");
    let o2 = exec.execute(&CommandSpec::new("pfctl").arg("-si")).unwrap();
    assert_eq!(o2.status, 1);
    // queue empty -> successful no-op by default
    let o3 = exec
        .execute(&CommandSpec::new("ifconfig").arg("em0"))
        .unwrap();
    assert!(o3.success());
    assert_eq!(mock.call_count(), 3);
    assert_eq!(mock.calls()[0].program, "rcctl");
    assert_eq!(mock.calls()[1].args, vec!["-si"]);
    assert!(mock.was_called("pfctl", &["-si"]));
    assert!(!mock.was_called("pfctl", &["-sr"]));
}

#[test]
fn mock_executor_can_return_execution_errors() {
    let mock = MockExecutor::new();
    mock.push_error(Error::Exec("spawn failed".into()));
    let err = mock.execute(&CommandSpec::new("pfctl")).unwrap_err();
    assert!(matches!(err, Error::Exec(_)));
}

#[test]
fn run_checked_maps_nonzero_exit_to_error_unless_allowed() {
    let mock = MockExecutor::new();
    mock.push_output(1, "", "syntax error");
    let spec = CommandSpec::new("pfctl").arg("-nf");
    let err = run_checked(&mock, &spec).unwrap_err();
    match err {
        Error::CommandFailed {
            program,
            status,
            stderr,
        } => {
            assert_eq!(program, "pfctl");
            assert_eq!(status, 1);
            assert_eq!(stderr, "syntax error");
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let mock = MockExecutor::new();
    mock.push_output(1, "", "already exists");
    let allowed = CommandSpec::new("route")
        .arg("-qn")
        .arg("add")
        .allow_failure();
    let out = run_checked(&mock, &allowed).unwrap();
    assert_eq!(out.status, 1);
}

#[test]
fn run_checked_redacts_sensitive_command_in_error() {
    let mock = MockExecutor::new();
    mock.push_output(1, "", "bad key");
    let spec = CommandSpec::new("ifconfig")
        .args(["wg0", "wgkey", "TOPSECRET"])
        .sensitive();
    let err = run_checked(&mock, &spec).unwrap_err().to_string();
    assert!(!err.contains("TOPSECRET"), "secret leaked in error: {err}");
    assert!(
        !err.contains("bad key"),
        "sensitive stderr leaked in error: {err}"
    );
    assert!(
        err.contains("<redacted>"),
        "stderr should be redacted: {err}"
    );
}

#[test]
fn system_executor_runs_commands_without_a_shell() {
    let exec = SystemExecutor::default();
    let out = exec
        .execute(&CommandSpec::new("/bin/echo").arg("hello; echo pwned"))
        .unwrap();
    assert!(out.success());
    assert_eq!(out.stdout, "hello; echo pwned\n");
    let failing = exec
        .execute(&CommandSpec::new("/bin/sh").args(["-c", "exit 7"]))
        .unwrap();
    assert_eq!(failing.status, 7);
    assert!(!failing.success());
}

#[test]
fn system_executor_reports_spawn_failures() {
    let exec = SystemExecutor::default();
    let err = exec
        .execute(&CommandSpec::new("/nonexistent/binary-opnrs"))
        .unwrap_err();
    assert!(
        matches!(err, Error::Exec(_) | Error::Io(_)),
        "unexpected: {err:?}"
    );
}

#[test]
fn system_executor_rejects_invalid_specs_before_spawning() {
    let exec = SystemExecutor::default();
    assert!(exec.execute(&CommandSpec::new("bad program")).is_err());
    assert!(exec
        .execute(&CommandSpec::new("/bin/echo").arg("a\0b"))
        .is_err());
}

#[test]
fn command_spec_debug_redacts_sensitive_arguments() {
    let spec = CommandSpec::new("ifconfig")
        .args(["wg0", "wgkey", "TOP-SECRET-KEY"])
        .sensitive();
    let debug = format!("{spec:?}");
    assert!(!debug.contains("TOP-SECRET-KEY"), "{debug}");
    assert!(!debug.contains("wg0"), "{debug}");
    assert!(debug.contains("redacted"), "{debug}");
    let plain = format!("{:?}", CommandSpec::new("rcctl").args(["restart", "dhcpd"]));
    assert!(plain.contains("dhcpd"), "{plain}");
}

#[test]
fn system_executor_kills_command_on_timeout() {
    let exec = SystemExecutor::default();
    let spec = CommandSpec::new("/bin/sleep").arg("5").timeout(1);
    let started = std::time::Instant::now();
    let err = exec.execute(&spec).unwrap_err();
    assert!(err.to_string().contains("timed out"), "{err}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(4),
        "timed out command was not killed promptly: {:?}",
        started.elapsed()
    );
}

#[test]
fn command_spec_timeout_roundtrips_through_resolve_root() {
    let spec = CommandSpec::new("tcpdump")
        .arg("@ROOT@/tmp/file")
        .timeout(7);
    let resolved = spec.resolve_root(Path::new("/stage"));
    assert_eq!(resolved.timeout_secs, Some(7));
    assert_eq!(resolved.args[0], "/stage/tmp/file");
    let json = serde_json::to_value(CommandSpec::new("true")).unwrap();
    assert!(json.get("timeout_secs").is_none());
}
