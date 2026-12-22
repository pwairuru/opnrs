use chrono::DateTime;
use opnrs_core::artifact::{Artifact, MenuEntry, RenderOutput};
use opnrs_core::audit::{AuditEvent, AuditOutcome, AuditSink, JsonlAuditLog, MemoryAuditLog};
use opnrs_core::exec::CommandSpec;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

#[test]
fn audit_event_sets_rfc3339_timestamp_and_optional_fields() {
    let event = AuditEvent::new("admin", "login", "session", AuditOutcome::Success)
        .detail("password ok")
        .remote("192.0.2.10");
    let parsed = DateTime::parse_from_rfc3339(&event.timestamp).expect("valid RFC3339 timestamp");
    assert_eq!(parsed.offset().local_minus_utc(), 0);

    let json = serde_json::to_value(&event).unwrap();
    assert_eq!(json["actor"], "admin");
    assert_eq!(json["outcome"], "success");
    assert_eq!(json["remote_addr"], "192.0.2.10");

    let bare = AuditEvent::new("admin", "logout", "session", AuditOutcome::Denied);
    let json = serde_json::to_value(&bare).unwrap();
    assert!(json.get("detail").is_none());
    assert!(json.get("remote_addr").is_none());
    let back: AuditEvent = serde_json::from_value(json).unwrap();
    assert_eq!(back, bare);
}

#[test]
fn memory_audit_log_records_and_returns_recent_events() {
    let log = MemoryAuditLog::new();
    for i in 0..5 {
        log.record(AuditEvent::new(
            "admin",
            "test",
            format!("target-{i}"),
            AuditOutcome::Success,
        ));
    }
    assert_eq!(log.events().len(), 5);
    let recent = log.recent(2);
    assert_eq!(recent.len(), 2);
    assert_eq!(recent[0].target, "target-3");
    assert_eq!(recent[1].target, "target-4");
    assert_eq!(log.recent(0).len(), 0);
    assert_eq!(log.recent(100).len(), 5);
}

#[test]
fn audit_sink_is_object_safe() {
    let memory = Arc::new(MemoryAuditLog::new());
    let sink: Arc<dyn AuditSink> = memory.clone();
    sink.record(AuditEvent::new(
        "bob",
        "apply",
        "config",
        AuditOutcome::Failure,
    ));
    assert_eq!(memory.events()[0].outcome, AuditOutcome::Failure);
    assert_eq!(memory.events()[0].actor, "bob");
}

#[test]
fn jsonl_audit_log_appends_reads_and_sets_private_mode() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit/audit.jsonl");
    let log = JsonlAuditLog::new(&path).unwrap();
    log.record(AuditEvent::new(
        "admin",
        "login",
        "session",
        AuditOutcome::Success,
    ));
    log.record(
        AuditEvent::new("admin", "apply", "config", AuditOutcome::Failure).detail("pfctl failed"),
    );

    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let raw = std::fs::read_to_string(&path).unwrap();
    assert_eq!(raw.lines().count(), 2);

    let events = log.read_events().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].action, "login");
    assert_eq!(events[1].outcome, AuditOutcome::Failure);
    assert_eq!(events[1].detail.as_deref(), Some("pfctl failed"));
}

#[test]
fn jsonl_audit_log_missing_file_reads_as_empty() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("does-not-exist.jsonl");
    let log = JsonlAuditLog::new(&path).unwrap();
    assert!(log.read_events().unwrap().is_empty());
}

#[test]
fn jsonl_audit_log_handles_concurrent_appends() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let log = Arc::new(JsonlAuditLog::new(&path).unwrap());
    let mut handles = Vec::new();
    for t in 0..8 {
        let log = log.clone();
        handles.push(std::thread::spawn(move || {
            for i in 0..10 {
                log.record(AuditEvent::new(
                    "worker",
                    "test",
                    format!("{t}-{i}"),
                    AuditOutcome::Success,
                ));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let events = log.read_events().unwrap();
    assert_eq!(events.len(), 80);
}

#[test]
fn artifact_constructors_assign_safe_modes() {
    let text = Artifact::text("etc/hostname.em0", "up\n", 0o644, "hostname file");
    assert_eq!(text.mode, 0o644);
    assert!(!text.sensitive);
    text.validate().unwrap();

    let private = Artifact::private("etc/opnrs/secret.key", "k", "wg key");
    assert_eq!(private.mode, 0o600);
    assert!(private.sensitive);
    private.validate().unwrap();

    let script = Artifact::script("etc/opnrs/boot.sh", "#!/bin/sh\n", "boot helper");
    assert_eq!(script.mode, 0o755);
    script.validate().unwrap();

    assert_eq!(text.text_content().unwrap(), "up\n");
}

#[test]
fn artifact_validation_rejects_unsafe_paths_and_modes() {
    for bad_path in [
        "",
        "/etc/pf.conf",
        "../escape",
        "etc/../escape",
        "etc//pf.conf",
        "etc/./pf.conf",
        "etc\\pf.conf",
        "etc/pf\0.conf",
        "etc/pf.conf/",
    ] {
        let a = Artifact::text(bad_path, "x", 0o644, "bad");
        assert!(
            a.validate().is_err(),
            "path {bad_path:?} must fail validation"
        );
    }
    for bad_mode in [0o666, 0o777, 0o1000, 0o200, 0o000] {
        let a = Artifact::text("etc/x.conf", "x", bad_mode, "bad mode");
        assert!(
            a.validate().is_err(),
            "mode {bad_mode:o} must fail validation"
        );
    }
    let leaky = Artifact::new("etc/key", "secret", 0o644, "key", true);
    assert!(
        leaky.validate().is_err(),
        "sensitive artifact must not be group/world readable"
    );
    let mut nul = Artifact::text("etc/x.conf", "ok", 0o644, "x");
    nul.content = b"bad\0content".to_vec();
    assert!(nul.validate().is_err());
}

#[test]
fn artifact_text_content_rejects_non_utf8() {
    let a = Artifact::new("etc/key.bin", vec![0xff, 0xfe], 0o600, "binary", false);
    assert!(a.validate().is_ok());
    assert!(a.text_content().is_err());
}

#[test]
fn render_output_merges_extend_and_validates() {
    let mut out = RenderOutput::default();
    out.artifacts
        .push(Artifact::text("etc/a.conf", "a", 0o644, "a"));
    out.validators
        .push(CommandSpec::new("pfctl").args(["-nf", "@ROOT@/etc/a.conf"]));
    out.warnings.push("first warning".into());
    let mut more = RenderOutput::default();
    more.artifacts
        .push(Artifact::text("etc/b.conf", "b", 0o644, "b"));
    more.reloads
        .push(CommandSpec::new("rcctl").args(["reload", "pf"]));
    out.extend(more);
    assert_eq!(out.artifacts.len(), 2);
    assert_eq!(out.validators.len(), 1);
    assert_eq!(out.reloads.len(), 1);
    assert_eq!(out.warnings.len(), 1);
    out.validate().unwrap();
}

#[test]
fn render_output_validate_surfaces_bad_artifact_and_command() {
    let mut out = RenderOutput::default();
    out.artifacts
        .push(Artifact::text("/abs", "x", 0o644, "bad"));
    assert!(out.validate().is_err());

    let mut out = RenderOutput::default();
    out.reloads.push(CommandSpec::new("bad prog"));
    assert!(out.validate().is_err());
}

#[test]
fn menu_entry_serde_roundtrip() {
    let entry = MenuEntry {
        section: "Firewall".into(),
        label: "Rules".into(),
        path: "/firewall/rules".into(),
        icon: "shield".into(),
        order: 10,
    };
    let json = serde_json::to_string(&entry).unwrap();
    let back: MenuEntry = serde_json::from_str(&json).unwrap();
    assert_eq!(entry, back);
}

#[test]
fn jsonl_audit_log_rejects_symlinked_parent_directory() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let path = link.join("audit.jsonl");
    assert!(JsonlAuditLog::new(&path).is_err());
    assert!(!real.join("audit.jsonl").exists());
}

#[test]
fn jsonl_audit_log_creates_missing_parents_private_without_chmodding_ancestors() {
    let dir = tempfile::tempdir().unwrap();
    let existing = dir.path().join("existing");
    std::fs::create_dir(&existing).unwrap();
    std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = existing.join("a/b/audit.jsonl");
    let log = JsonlAuditLog::new(&path).unwrap();
    log.record(AuditEvent::new("a", "b", "c", AuditOutcome::Success));
    assert_eq!(
        std::fs::metadata(&existing).unwrap().permissions().mode() & 0o777,
        0o755,
        "existing ancestor must keep its mode"
    );
    for rel in ["a", "a/b"] {
        assert_eq!(
            std::fs::metadata(existing.join(rel))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700,
            "{rel} must be private"
        );
    }
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}
