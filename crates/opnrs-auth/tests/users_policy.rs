mod common;

use common::test_user;
use opnrs_auth::{
    generate_totp_secret, totp_code, valid_username, validate_username, verify_user_totp,
    PasswordPolicy, Role, TotpAlgorithm, User,
};
use opnrs_core::{Error, Id};
use std::str::FromStr;

// ---------------------------------------------------------------------------
// Role
// ---------------------------------------------------------------------------

#[test]
fn role_default_is_viewer() {
    assert_eq!(Role::default(), Role::Viewer);
}

#[test]
fn role_as_str_and_display() {
    assert_eq!(Role::Admin.as_str(), "admin");
    assert_eq!(Role::Operator.as_str(), "operator");
    assert_eq!(Role::Viewer.as_str(), "viewer");
    assert_eq!(Role::Admin.to_string(), "admin");
    assert_eq!(Role::Operator.to_string(), "operator");
    assert_eq!(Role::Viewer.to_string(), "viewer");
}

#[test]
fn role_serde_is_snake_case() {
    assert_eq!(serde_json::to_string(&Role::Admin).unwrap(), "\"admin\"");
    assert_eq!(
        serde_json::to_string(&Role::Operator).unwrap(),
        "\"operator\""
    );
    assert_eq!(serde_json::to_string(&Role::Viewer).unwrap(), "\"viewer\"");
    for role in [Role::Admin, Role::Operator, Role::Viewer] {
        let json = serde_json::to_string(&role).unwrap();
        let back: Role = serde_json::from_str(&json).unwrap();
        assert_eq!(back, role);
    }
    assert!(serde_json::from_str::<Role>("\"Admin\"").is_err());
}

#[test]
fn role_from_str_is_case_insensitive() {
    assert_eq!(Role::from_str("admin").unwrap(), Role::Admin);
    assert_eq!(Role::from_str("ADMIN").unwrap(), Role::Admin);
    assert_eq!(Role::from_str("AdMiN").unwrap(), Role::Admin);
    assert_eq!(Role::from_str("operator").unwrap(), Role::Operator);
    assert_eq!(Role::from_str("OPERATOR").unwrap(), Role::Operator);
    assert_eq!(Role::from_str("viewer").unwrap(), Role::Viewer);
    assert_eq!(Role::from_str("Viewer").unwrap(), Role::Viewer);
}

#[test]
fn role_from_str_rejects_unknown_as_invalid_input() {
    for bad in ["", "superuser", "admin ", " admin", "root", "write"] {
        let err = Role::from_str(bad).unwrap_err();
        assert!(
            matches!(err, Error::InvalidInput(_)),
            "role {bad:?} gave {err:?}"
        );
    }
}

#[test]
fn role_permission_matrix() {
    for role in [Role::Admin, Role::Operator, Role::Viewer] {
        assert!(role.can_view(), "{role} must be able to view");
    }

    assert!(Role::Admin.can_write());
    assert!(Role::Admin.can_apply());
    assert!(Role::Admin.can_manage_users());
    assert!(Role::Admin.can_manage_plugins());

    assert!(Role::Operator.can_write());
    assert!(Role::Operator.can_apply());
    assert!(!Role::Operator.can_manage_users());
    assert!(!Role::Operator.can_manage_plugins());

    assert!(!Role::Viewer.can_write());
    assert!(!Role::Viewer.can_apply());
    assert!(!Role::Viewer.can_manage_users());
    assert!(!Role::Viewer.can_manage_plugins());
}

// ---------------------------------------------------------------------------
// Username validation
// ---------------------------------------------------------------------------

#[test]
fn valid_usernames_are_accepted() {
    for name in [
        "ab",
        "a1",
        "12",
        "admin",
        "root",
        "host-1.example_2",
        "a_",
        "a..b",
        "x_y-z.0",
        &"x".repeat(32),
    ] {
        assert!(valid_username(name), "{name:?} should be valid");
        assert!(validate_username(name).is_ok(), "{name:?} should validate");
    }
}

#[test]
fn invalid_usernames_are_rejected() {
    for name in [
        "",
        "a",
        "A1",
        "Alice",
        "-ab",
        ".ab",
        "_ab",
        "a b",
        "a/b",
        "a@b",
        "ab.",
        "ab-",
        "éé",
        "ab\n",
        "a+b",
        "ab!",
        "a:b",
        &"x".repeat(33),
    ] {
        assert!(!valid_username(name), "{name:?} should be invalid");
        let err = validate_username(name).unwrap_err();
        assert!(
            matches!(err, Error::InvalidInput(_)),
            "{name:?} gave {err:?}"
        );
    }
}

#[test]
fn username_max_length_boundary() {
    assert!(valid_username(&"x".repeat(32)));
    assert!(!valid_username(&"x".repeat(33)));
    assert!(valid_username("ab"));
    assert!(!valid_username("a"));
}

// ---------------------------------------------------------------------------
// User model
// ---------------------------------------------------------------------------

#[test]
fn user_serde_defaults_and_roundtrip() {
    let json = r#"{
        "id": "alice",
        "username": "alice",
        "password_hash": "$argon2id$v=19$m=4096,t=1,p=1$c29tZXNhbHQ$abcdefghijklmnop",
        "role": "operator"
    }"#;
    let user: User = serde_json::from_str(json).unwrap();
    assert_eq!(user.id, Id::parse("alice").unwrap());
    assert_eq!(user.username, "alice");
    assert_eq!(user.role, Role::Operator);
    assert_eq!(user.description, "");
    assert!(!user.disabled);

    let encoded = serde_json::to_string(&user).unwrap();
    let decoded: User = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, user);
}

#[test]
fn user_validate_accepts_valid_user() {
    let user = test_user("alice");
    let report = user.validate();
    assert!(report.is_valid());
    assert_eq!(report.error_count(), 0);
}

#[test]
fn user_validate_flags_invalid_username() {
    let mut user = test_user("alice");
    user.username = "Bad Name".into();
    let report = user.validate();
    assert!(!report.is_valid());
    assert!(report
        .errors()
        .any(|i| i.path == "username" && i.code == "invalid_username"));
}

#[test]
fn user_validate_accepts_known_argon2_variants() {
    let mut user = test_user("alice");
    for hash in [
        "$argon2id$v=19$m=4096,t=1,p=1$c2FsdHNhbHRzYWx0c2FsdA$abcdefghijklmnopqrstuv",
        "$argon2i$v=19$m=4096,t=1,p=1$c2FsdHNhbHRzYWx0c2FsdA$abcdefghijklmnopqrstuv",
        "$argon2d$v=19$m=4096,t=1,p=1$c2FsdHNhbHRzYWx0c2FsdA$abcdefghijklmnopqrstuv",
    ] {
        user.password_hash = hash.to_string();
        assert!(user.validate().is_valid(), "hash {hash:?} should be valid");
    }
}

#[test]
fn user_validate_flags_invalid_password_hash() {
    let mut user = test_user("alice");
    for hash in [
        "",
        "plain-password-that-is-long-enough",
        "$argon2id$short",
        "$argon2i$",
        "$2b$12$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ012345",
        "argon2id$v=19$m=4096,t=1,p=1$c2FsdHNhbHRzYWx0c2FsdA$abcdefghijklmnopqrstuv",
        "$ARGON2ID$v=19$m=4096,t=1,p=1$c2FsdHNhbHRzYWx0c2FsdA$abcdefghijklmnopqrstuv",
    ] {
        user.password_hash = hash.to_string();
        let report = user.validate();
        assert!(!report.is_valid(), "hash {hash:?} should be invalid");
        assert!(
            report
                .errors()
                .any(|i| i.path == "password_hash" && i.code == "invalid_password_hash"),
            "hash {hash:?} issues: {:?}",
            report.issues()
        );
    }
}

#[test]
fn user_validate_description_length_limit() {
    let mut user = test_user("alice");
    user.description = "x".repeat(128);
    assert!(user.validate().is_valid());

    user.description = "x".repeat(129);
    let report = user.validate();
    assert!(!report.is_valid());
    assert!(report
        .errors()
        .any(|i| i.path == "description" && i.code == "description_too_long"));
}

#[test]
fn user_validate_description_rejects_control_chars() {
    for bad in ["line\nbreak", "tab\tchar", "nul\0byte", "del\u{7f}"] {
        let mut user = test_user("alice");
        user.description = bad.to_string();
        let report = user.validate();
        assert!(!report.is_valid(), "description {bad:?} should be invalid");
        assert!(
            report
                .errors()
                .any(|i| i.path == "description" && i.code == "description_control_chars"),
            "description {bad:?} issues: {:?}",
            report.issues()
        );
    }
}

#[test]
fn user_validate_reports_multiple_issues() {
    let user = User {
        id: Id::parse("alice").unwrap(),
        username: "Bad Name".into(),
        password_hash: "nope".into(),
        role: Role::Admin,
        description: "x".repeat(200),
        disabled: true,
        totp_secret: None,
        totp_enabled: false,
        permissions: Vec::new(),
    };
    let report = user.validate();
    assert!(!report.is_valid());
    assert!(report.error_count() >= 3);
    let codes: Vec<&str> = report.errors().map(|i| i.code.as_str()).collect();
    assert!(codes.contains(&"invalid_username"));
    assert!(codes.contains(&"invalid_password_hash"));
    assert!(codes.contains(&"description_too_long"));
}

// ---------------------------------------------------------------------------
// Password policy
// ---------------------------------------------------------------------------

#[test]
fn policy_default_values() {
    let policy = PasswordPolicy::default();
    assert_eq!(policy.min_length, 12);
    assert_eq!(policy.max_length, 128);
    assert!(!policy.require_uppercase);
    assert!(!policy.require_lowercase);
    assert!(!policy.require_digit);
    assert!(!policy.require_symbol);
    assert!(policy.reject_username);
}

#[test]
fn policy_strict_values() {
    let policy = PasswordPolicy::strict();
    assert_eq!(policy.min_length, 14);
    assert_eq!(policy.max_length, 128);
    assert!(policy.require_uppercase);
    assert!(policy.require_lowercase);
    assert!(policy.require_digit);
    assert!(policy.require_symbol);
    assert!(policy.reject_username);
}

#[test]
fn policy_empty_password_always_too_short() {
    let policy = PasswordPolicy {
        min_length: 0,
        require_uppercase: false,
        require_lowercase: false,
        require_digit: false,
        require_symbol: false,
        reject_username: false,
        ..Default::default()
    };
    assert_eq!(policy.violations("alice", ""), vec!["too_short"]);
    let err = policy.validate("alice", "").unwrap_err();
    assert!(matches!(err, Error::Validation(_)));
    assert!(err.to_string().contains("too_short"));
}

#[test]
fn policy_length_boundaries() {
    let policy = PasswordPolicy {
        min_length: 12,
        max_length: 128,
        require_uppercase: false,
        require_lowercase: false,
        require_digit: false,
        require_symbol: false,
        reject_username: false,
    };

    assert_eq!(
        policy.violations("alice", &"a".repeat(11)),
        vec!["too_short"]
    );
    assert!(policy.violations("alice", &"a".repeat(12)).is_empty());
    assert!(policy.violations("alice", &"a".repeat(128)).is_empty());
    assert_eq!(
        policy.violations("alice", &"a".repeat(129)),
        vec!["too_long"]
    );
    assert!(policy.validate("alice", &"a".repeat(128)).is_ok());
    assert!(policy.validate("alice", &"a".repeat(11)).is_err());
}

#[test]
fn policy_length_checks_chars_and_bytes() {
    let policy = PasswordPolicy {
        min_length: 12,
        max_length: 24,
        require_uppercase: false,
        require_lowercase: false,
        require_digit: false,
        require_symbol: false,
        reject_username: false,
    };
    // 11 characters -> too short even though it is 22 bytes.
    assert_eq!(
        policy.violations("alice", &"é".repeat(11)),
        vec!["too_short"]
    );
    // 15 characters (30 bytes) -> byte length exceeds max_length.
    assert_eq!(
        policy.violations("alice", &"é".repeat(15)),
        vec!["too_long"]
    );
    // 12 characters, 24 bytes -> valid at both bounds.
    assert!(policy.violations("alice", &"é".repeat(12)).is_empty());

    // Both bounds are checked independently and can be violated at once:
    // 11 characters is below min_length 12 and 22 bytes exceeds max_length 20.
    let tight = PasswordPolicy {
        max_length: 20,
        ..policy
    };
    assert_eq!(
        tight.violations("alice", &"é".repeat(11)),
        vec!["too_short", "too_long"]
    );
}

#[test]
fn policy_requires_all_character_classes() {
    let policy = PasswordPolicy {
        min_length: 1,
        max_length: 128,
        require_uppercase: true,
        require_lowercase: true,
        require_digit: true,
        require_symbol: true,
        reject_username: false,
    };

    assert_eq!(
        policy.violations("alice", "!!!!!!!!"),
        vec!["missing_uppercase", "missing_lowercase", "missing_digit"]
    );
    assert_eq!(
        policy.violations("alice", "abcdefgh"),
        vec!["missing_uppercase", "missing_digit", "missing_symbol"]
    );
    assert_eq!(
        policy.violations("alice", "ABCDEFGH"),
        vec!["missing_lowercase", "missing_digit", "missing_symbol"]
    );
    assert_eq!(
        policy.violations("alice", "Abcdefg!"),
        vec!["missing_digit"]
    );
    assert_eq!(
        policy.violations("alice", "Abcdefg1"),
        vec!["missing_symbol"]
    );
    assert_eq!(
        policy.violations("alice", "Abcdefg1 "),
        vec!["missing_symbol"]
    );
    assert!(policy.violations("alice", "Abcdefg1!").is_empty());
    // Non-ASCII letters count as letters; non-ASCII symbols count as symbols.
    assert!(policy.violations("alice", "Äbcdefg1!").is_empty());
    assert!(policy.validate("alice", "Abcdefg1!").is_ok());
}

#[test]
fn policy_strict_requires_everything() {
    let policy = PasswordPolicy::strict();
    let violations = policy.violations("alice", "short");
    for code in [
        "too_short",
        "missing_uppercase",
        "missing_digit",
        "missing_symbol",
    ] {
        assert!(violations.contains(&code.to_string()), "missing {code}");
    }
    assert!(!violations.contains(&"missing_lowercase".to_string()));
    // An all-uppercase password triggers missing_lowercase instead.
    let upper = policy.violations("alice", "SHORT");
    assert!(upper.contains(&"missing_lowercase".to_string()));
    assert!(!upper.contains(&"missing_uppercase".to_string()));
    // 13 characters: too short and missing the symbol class.
    assert_eq!(
        policy.violations("alice", "CorrectHorse1"),
        vec!["too_short", "missing_symbol"]
    );
    // Exactly 14 characters with every class is the strict minimum.
    assert!(policy.violations("alice", "CorrectHorse1!").is_empty());
    assert!(policy.validate("alice", "CorrectHorse1!").is_ok());
    assert!(policy.validate("alice", "CorrectHorse12!").is_ok());
}

#[test]
fn policy_rejects_password_containing_username_case_insensitively() {
    let policy = PasswordPolicy::default();
    assert_eq!(
        policy.violations("alice", "MyAlicePass1"),
        vec!["contains_username"]
    );
    assert_eq!(
        policy.violations("alice", "xxALICExx123"),
        vec!["contains_username"]
    );
    assert_eq!(
        policy.violations("alice", "alicealice12"),
        vec!["contains_username"]
    );
    let err = policy.validate("alice", "MyAlicePass1").unwrap_err();
    assert!(matches!(err, Error::Validation(_)));
    assert!(err.to_string().contains("contains_username"));
}

#[test]
fn policy_reject_username_can_be_disabled() {
    let policy = PasswordPolicy {
        reject_username: false,
        ..Default::default()
    };
    assert!(policy.violations("alice", "alicealicealice").is_empty());
    assert!(policy.validate("alice", "alicealicealice").is_ok());
}

#[test]
fn policy_ignores_empty_username_for_reject_username() {
    let policy = PasswordPolicy::default();
    assert_eq!(policy.violations("", "short"), vec!["too_short"]);
    assert!(policy.violations("", "longenoughpass").is_empty());
    assert!(policy.validate("", "longenoughpass").is_ok());
}

#[test]
fn policy_validate_lists_all_violations() {
    let policy = PasswordPolicy::default();
    let err = policy.validate("alice", "ALICE").unwrap_err();
    assert!(matches!(err, Error::Validation(_)));
    let msg = err.to_string();
    assert!(msg.contains("too_short"), "message: {msg}");
    assert!(msg.contains("contains_username"), "message: {msg}");
    assert_eq!(
        policy.violations("alice", "ALICE"),
        vec!["too_short", "contains_username"]
    );
}

#[test]
fn policy_username_longer_than_password_is_not_contained() {
    let policy = PasswordPolicy::default();
    assert!(policy
        .violations("administrator", "ShortPass12!")
        .is_empty());
}

// ---------------------------------------------------------------------------
// User TOTP fields and validation
// ---------------------------------------------------------------------------

#[test]
fn user_totp_fields_default_when_deserializing_old_records() {
    let json = r#"{
        "id": "alice",
        "username": "alice",
        "password_hash": "$argon2id$v=19$m=4096,t=1,p=1$c29tZXNhbHRzYWx0c2FsdA$abcdefghijklmnopqrstuv",
        "role": "viewer"
    }"#;
    let user: User = serde_json::from_str(json).unwrap();
    assert_eq!(user.totp_secret, None);
    assert!(!user.totp_enabled);
    assert!(user.validate().is_valid());
    let roundtrip = serde_json::to_string(&user).unwrap();
    let back: User = serde_json::from_str(&roundtrip).unwrap();
    assert_eq!(back, user);
}

#[test]
fn user_validate_accepts_valid_base32_totp_secret() {
    let mut user = test_user("alice");
    let secret = generate_totp_secret();
    user.totp_secret = Some(secret.clone());
    user.totp_enabled = true;
    let report = user.validate();
    assert!(report.is_valid(), "issues: {:?}", report.issues());

    // Lower-case and padded secrets are valid base32 too.
    user.totp_secret = Some("jbswy3dpehpk3pxp".into());
    assert!(user.validate().is_valid());
    user.totp_secret = Some("MZXW6===".into());
    assert!(user.validate().is_valid());

    // Secret present while TOTP is not yet enabled is valid (enrollment).
    user.totp_enabled = false;
    user.totp_secret = Some(secret);
    assert!(user.validate().is_valid());
}

#[test]
fn user_validate_rejects_invalid_or_missing_totp_secret() {
    let mut user = test_user("alice");
    user.totp_secret = Some("not base32!".into());
    let report = user.validate();
    assert!(report
        .errors()
        .any(|i| i.path == "totp_secret" && i.code == "invalid_totp_secret"));

    user.totp_secret = Some(String::new());
    let report = user.validate();
    assert!(report
        .errors()
        .any(|i| i.path == "totp_secret" && i.code == "invalid_totp_secret"));

    user.totp_secret = Some("MZ".into()); // non-zero base32 pad bits
    let report = user.validate();
    assert!(report
        .errors()
        .any(|i| i.path == "totp_secret" && i.code == "invalid_totp_secret"));

    // Even a disabled TOTP secret must be well formed.
    user.totp_secret = Some("***".into());
    user.totp_enabled = false;
    assert!(!user.validate().is_valid());

    // Enabled TOTP requires a secret.
    let mut enabled_without_secret = test_user("alice");
    enabled_without_secret.totp_enabled = true;
    let report = enabled_without_secret.validate();
    assert!(report
        .errors()
        .any(|i| i.path == "totp_secret" && i.code == "missing_totp_secret"));
}

#[test]
fn user_totp_verification_uses_enabled_flag_and_window() {
    let secret = generate_totp_secret();
    let now = 1_700_000_000u64;
    let code = totp_code(&secret, now, 30, 6, TotpAlgorithm::Sha1).unwrap();
    let mut user = test_user("alice");
    user.totp_secret = Some(secret);
    user.totp_enabled = true;
    assert!(verify_user_totp(&user, &code, now));
    assert!(verify_user_totp(&user, &code, now + 30));
    assert!(!verify_user_totp(&user, &code, now + 60));
    assert!(!verify_user_totp(&user, "000000", now));

    user.totp_enabled = false;
    assert!(!verify_user_totp(&user, &code, now));
}
