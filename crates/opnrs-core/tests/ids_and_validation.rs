use opnrs_core::error::Error;
use opnrs_core::id::Id;
use opnrs_core::validation::{Severity, ValidationIssue, ValidationReport};
use std::str::FromStr;

#[test]
fn id_new_is_valid_and_unique() {
    let a = Id::new();
    let b = Id::new();
    assert_ne!(a, b);
    assert!(!a.as_str().is_empty());
    assert!(a.as_str().len() <= 64);
    assert!(a
        .as_str()
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    assert!(a.as_str().starts_with(|c: char| c.is_ascii_alphanumeric()));
}

#[test]
fn id_display_and_from_str_roundtrip() {
    let id = Id::new();
    let text = id.to_string();
    let parsed = Id::from_str(&text).expect("uuid id parses");
    assert_eq!(id, parsed);
}

#[test]
fn id_accepts_readable_slugs() {
    for slug in ["lan-rule", "WAN_1", "a", "abc_DEF-123"] {
        let id = Id::from_str(slug).unwrap_or_else(|e| panic!("{slug}: {e}"));
        assert_eq!(id.as_str(), slug);
        assert_eq!(id.to_string(), slug);
    }
}

#[test]
fn id_rejects_unsafe_or_empty_values() {
    let too_long = "a".repeat(65);
    for bad in [
        "",
        "-lead",
        "_lead",
        "has space",
        "slash/inside",
        "dot.ted",
        "uni-é",
        &too_long,
        "tab\tid",
    ] {
        assert!(Id::from_str(bad).is_err(), "should reject {bad:?}");
    }
}

#[test]
fn id_serde_roundtrip_and_validation() {
    let id = Id::from_str("rule_01").unwrap();
    let json = serde_json::to_string(&id).unwrap();
    assert_eq!(json, "\"rule_01\"");
    let back: Id = serde_json::from_str(&json).unwrap();
    assert_eq!(id, back);
    assert!(serde_json::from_str::<Id>("\"bad/id\"").is_err());
    assert!(serde_json::from_str::<Id>("123").is_err());
}

#[test]
fn validation_report_starts_valid() {
    let report = ValidationReport::new();
    assert!(report.is_valid());
    assert!(!report.has_errors());
    assert_eq!(report.error_count(), 0);
    assert_eq!(report.warning_count(), 0);
    assert!(report.into_result().is_ok());
}

#[test]
fn warnings_keep_report_valid_but_are_recorded() {
    let mut report = ValidationReport::new();
    report.warning(
        "firewall.rules[0].source",
        "gateway_off_link",
        "gateway is not in subnet",
    );
    assert!(report.is_valid());
    assert!(!report.has_errors());
    assert_eq!(report.error_count(), 0);
    assert_eq!(report.warning_count(), 1);
    let issues: Vec<_> = report.issues().to_vec();
    assert_eq!(issues[0].severity, Severity::Warning);
    assert_eq!(issues[0].code, "gateway_off_link");
    assert!(report.into_result().is_ok());
}

#[test]
fn errors_invalidate_and_into_result_reports_paths() {
    let mut report = ValidationReport::new();
    report.error(
        "firewall.rules[0].protocol",
        "invalid_protocol",
        "unknown protocol",
    );
    assert!(!report.is_valid());
    assert!(report.has_errors());
    assert_eq!(report.error_count(), 1);
    let err = report.clone().into_result().unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("firewall.rules[0].protocol"),
        "message was: {msg}"
    );
    assert!(msg.contains("invalid_protocol"), "message was: {msg}");
}

#[test]
fn prefixing_nested_reports_rewrites_paths() {
    let mut inner = ValidationReport::new();
    inner.error("interfaces[0].name", "bad_name", "invalid");
    inner.warning("interfaces[1].mtu", "mtu_range", "unusual");
    let mut outer = ValidationReport::new();
    outer.error("system.hostname", "bad_hostname", "invalid");
    outer.extend_prefixed("network", inner);
    assert_eq!(outer.error_count(), 2);
    assert_eq!(outer.warning_count(), 1);
    let paths: Vec<&str> = outer.issues().iter().map(|i| i.path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "system.hostname",
            "network.interfaces[0].name",
            "network.interfaces[1].mtu"
        ]
    );
}

#[test]
fn prefixed_empty_path_is_not_given_trailing_dot() {
    let mut inner = ValidationReport::new();
    inner.error("", "bad", "bad");
    let mut outer = ValidationReport::new();
    outer.extend_prefixed("firewall", inner);
    assert_eq!(outer.issues()[0].path, "firewall");
}

#[test]
fn validation_issue_serde_and_severity() {
    let issue = ValidationIssue::error("a.b", "code", "message");
    let json = serde_json::to_value(&issue).unwrap();
    assert_eq!(json["severity"], "error");
    assert_eq!(json["path"], "a.b");
    let back: ValidationIssue = serde_json::from_value(json).unwrap();
    assert_eq!(issue, back);
    assert_ne!(Severity::Error, Severity::Warning);
}

#[test]
fn into_result_maps_to_error_validation_variant() {
    let mut report = ValidationReport::new();
    report.error("x", "c", "m");
    match report.into_result().unwrap_err() {
        Error::Validation(msg) => assert!(msg.contains('x')),
        other => panic!("unexpected error variant: {other:?}"),
    }
}

#[test]
fn report_extend_keeps_all_issues() {
    let mut a = ValidationReport::new();
    a.error("a", "c1", "m1");
    let mut b = ValidationReport::new();
    b.error("b", "c2", "m2");
    b.warning("c", "c3", "m3");
    a.extend(b);
    assert_eq!(a.issues().len(), 3);
    assert_eq!(a.errors().count(), 2);
    assert_eq!(a.warnings().count(), 1);
}
