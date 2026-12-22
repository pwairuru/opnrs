use opnrs_auth::{
    generate_api_token, hash_api_token, verify_api_token, ApiToken, Clock, LoginLimiter,
    LoginLimiterConfig, ManualClock, Role, SystemClock,
};
use opnrs_core::crypto::sha256_hex;
use opnrs_core::{Error, Id};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Clocks
// ---------------------------------------------------------------------------

#[test]
fn manual_clock_new_advance_set() {
    let clock = ManualClock::new(100);
    assert_eq!(clock.now_unix(), 100);
    clock.advance(50);
    assert_eq!(clock.now_unix(), 150);
    clock.set(7);
    assert_eq!(clock.now_unix(), 7);
}

#[test]
fn manual_clock_clones_share_time() {
    let clock = ManualClock::new(100);
    let clone = clock.clone();
    clone.advance(3);
    assert_eq!(clock.now_unix(), 103);
    clock.set(500);
    assert_eq!(clone.now_unix(), 500);

    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    clone.advance(1);
    assert_eq!(shared.now_unix(), 501);
}

#[test]
fn system_clock_returns_current_unix_time() {
    let before = SystemClock.now_unix();
    assert!(before > 1_700_000_000, "clock returned {before}");
    let default_clock: SystemClock = Default::default();
    let after = default_clock.now_unix();
    assert!(after >= before);
    let swapped = before.abs_diff(after);
    assert!(swapped < 60, "system clock jumped {swapped}s");
}

// ---------------------------------------------------------------------------
// API tokens
// ---------------------------------------------------------------------------

#[test]
fn hash_api_token_is_sha256_hex() {
    let raw = "opnrs_test_secret";
    let hash = hash_api_token(raw);
    assert_eq!(hash, sha256_hex(raw.as_bytes()));
    assert_eq!(hash.len(), 64);
    assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(hash, raw);
    assert_ne!(hash_api_token("a"), hash_api_token("b"));
}

#[test]
fn generate_api_token_fields() {
    let (token, raw) = generate_api_token("ci runner", Role::Operator, 1_000, Some(5_000)).unwrap();

    assert_eq!(token.name, "ci runner");
    assert_eq!(token.role, Role::Operator);
    assert_eq!(token.description, "");
    assert!(!token.disabled);
    assert_eq!(token.expires_at, Some(5_000));
    assert_eq!(token.created_at, 1_000);
    assert_eq!(token.token_hash, hash_api_token(&raw));
    assert_eq!(token.token_hash.len(), 64);
    assert_ne!(token.token_hash, raw);

    let prefix = format!("opnrs_{}_", token.id);
    assert!(raw.starts_with(&prefix), "raw token was {raw}");
    // 32 random bytes -> 43 base64url characters after the id.
    assert_eq!(raw.len(), prefix.len() + 43);
    assert_eq!(Id::parse(token.id.as_str()).unwrap(), token.id);
}

#[test]
fn generate_api_token_without_expiry() {
    let (token, raw) = generate_api_token("forever", Role::Admin, 42, None).unwrap();
    assert_eq!(token.expires_at, None);
    assert_eq!(token.created_at, 42);
    assert!(verify_api_token(&raw, std::slice::from_ref(&token), u64::MAX).is_some());
}

#[test]
fn generate_api_token_rejects_bad_names() {
    for bad in [
        "",
        "   ",
        "-leading-dash",
        "_leading_underscore",
        ".leading-dot",
        "has!symbol",
        "has/slash",
        "has@at",
        "inner\ttab",
        "inner\nnewline",
        "tökén",
        &"a".repeat(49),
    ] {
        let err = generate_api_token(bad, Role::Viewer, 100, None).unwrap_err();
        assert!(
            matches!(err, Error::InvalidInput(_)),
            "name {bad:?} gave {err:?}"
        );
    }
}

#[test]
fn generate_api_token_accepts_valid_names() {
    for name in ["a", "A1", "ops bot 1", "ops_bot-1.test", &"x".repeat(48)] {
        let (token, _raw) = generate_api_token(name, Role::Viewer, 100, None).unwrap();
        assert_eq!(token.name, name);
    }

    // Surrounding whitespace is trimmed before validation and storage.
    let (token, _raw) = generate_api_token("  padded name  ", Role::Viewer, 100, None).unwrap();
    assert_eq!(token.name, "padded name");
}

#[test]
fn generate_api_token_expiry_must_be_in_the_future() {
    assert!(matches!(
        generate_api_token("token", Role::Viewer, 1_000, Some(1_000)),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        generate_api_token("token", Role::Viewer, 1_000, Some(999)),
        Err(Error::InvalidInput(_))
    ));
    let (token, _raw) = generate_api_token("token", Role::Viewer, 1_000, Some(1_001)).unwrap();
    assert_eq!(token.expires_at, Some(1_001));
}

#[test]
fn verify_api_token_matches_correct_token() {
    let (token, raw) = generate_api_token("ci", Role::Operator, 1_000, None).unwrap();
    let tokens = vec![token.clone()];
    let found = verify_api_token(&raw, &tokens, 2_000).unwrap();
    assert_eq!(found.id, token.id);
    assert!(std::ptr::eq(found, &tokens[0]));
}

#[test]
fn verify_api_token_rejects_wrong_and_malformed_raw() {
    let (token, raw) = generate_api_token("ci", Role::Operator, 1_000, None).unwrap();
    let tokens = vec![token];

    assert!(verify_api_token("", &tokens, 1_000).is_none());
    assert!(verify_api_token("garbage", &tokens, 1_000).is_none());
    assert!(verify_api_token(&raw.replacen("opnrs_", "opnrs-", 1), &tokens, 1_000).is_none());
    assert!(verify_api_token(&raw.replacen("opnrs_", "other_", 1), &tokens, 1_000).is_none());
    assert!(verify_api_token(&raw[..raw.len() - 1], &tokens, 1_000).is_none());
    assert!(verify_api_token(&format!("{raw}x"), &tokens, 1_000).is_none());
    // An "opnrs_"-prefixed value that is the stored hash rather than the raw token fails.
    assert!(verify_api_token(&format!("opnrs_{}", tokens[0].token_hash), &tokens, 1_000).is_none());

    assert!(verify_api_token(&raw, &[], 1_000).is_none());
}

#[test]
fn verify_api_token_compares_against_hash_not_raw() {
    let raw = "opnrs_raw-value";
    let fake = ApiToken {
        id: Id::new(),
        name: "fake".into(),
        token_hash: raw.to_string(),
        role: Role::Admin,
        description: String::new(),
        disabled: false,
        expires_at: None,
        created_at: 0,
    };
    assert!(verify_api_token(raw, &[fake], 1_000).is_none());
}

#[test]
fn verify_api_token_skips_disabled_tokens() {
    let (token, raw) = generate_api_token("ci", Role::Operator, 1_000, None).unwrap();
    let disabled = ApiToken {
        disabled: true,
        ..token.clone()
    };
    assert!(verify_api_token(&raw, std::slice::from_ref(&disabled), 1_000).is_none());

    let second = generate_api_token("ci2", Role::Operator, 1_000, None).unwrap();
    let slice = [disabled, token, second.0];
    let found = verify_api_token(&raw, &slice, 1_000).unwrap();
    assert!(std::ptr::eq(found, &slice[1]));
}

#[test]
fn verify_api_token_expiry_boundary() {
    let (token, raw) = generate_api_token("short-lived", Role::Viewer, 1_000, Some(2_000)).unwrap();

    assert!(verify_api_token(&raw, std::slice::from_ref(&token), 1_999).is_some());
    // expires_at <= now is expired.
    assert!(verify_api_token(&raw, std::slice::from_ref(&token), 2_000).is_none());
    assert!(verify_api_token(&raw, std::slice::from_ref(&token), 2_001).is_none());
}

#[test]
fn verify_api_token_searches_all_and_returns_first_match() {
    let (t1, r1) = generate_api_token("first", Role::Admin, 1_000, None).unwrap();
    let (t2, r2) = generate_api_token("second", Role::Operator, 1_000, None).unwrap();
    let tokens = vec![t1.clone(), t2.clone()];

    let found2 = verify_api_token(&r2, &tokens, 1_000).unwrap();
    assert!(std::ptr::eq(found2, &tokens[1]));

    let duplicate = vec![t1.clone(), t1.clone()];
    let found_dup = verify_api_token(&r1, &duplicate, 1_000).unwrap();
    assert!(std::ptr::eq(found_dup, &duplicate[0]));

    // Token ids/hashes differ even for identical metadata.
    assert_ne!(t1.id, t2.id);
    assert_ne!(t1.token_hash, t2.token_hash);
}

#[test]
fn api_token_serde_defaults_and_roundtrip() {
    let (token, _raw) = generate_api_token("ci", Role::Operator, 1_000, Some(4_000)).unwrap();
    let json = serde_json::to_string(&token).unwrap();
    let back: ApiToken = serde_json::from_str(&json).unwrap();
    assert_eq!(back, token);

    let minimal = format!(
        r#"{{"id":"{}","name":"ci","token_hash":"abc","role":"admin"}}"#,
        token.id
    );
    let parsed: ApiToken = serde_json::from_str(&minimal).unwrap();
    assert_eq!(parsed.description, "");
    assert!(!parsed.disabled);
    assert_eq!(parsed.expires_at, None);
    assert_eq!(parsed.created_at, 0);
}

// ---------------------------------------------------------------------------
// Login limiter
// ---------------------------------------------------------------------------

fn limiter(config: LoginLimiterConfig, start: u64) -> (LoginLimiter, ManualClock) {
    let clock = ManualClock::new(start);
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    (LoginLimiter::new(config, shared), clock)
}

fn config(
    max_attempts: u32,
    window_secs: u64,
    lockout_secs: u64,
    max_keys: usize,
) -> LoginLimiterConfig {
    LoginLimiterConfig {
        max_attempts,
        window_secs,
        lockout_secs,
        max_keys,
    }
}

#[test]
fn limiter_config_defaults() {
    let config = LoginLimiterConfig::default();
    assert_eq!(config.max_attempts, 5);
    assert_eq!(config.window_secs, 300);
    assert_eq!(config.lockout_secs, 900);
    assert_eq!(config.max_keys, 4096);

    let partial: LoginLimiterConfig = serde_json::from_str(r#"{"max_attempts": 3}"#).unwrap();
    assert_eq!(partial.max_attempts, 3);
    assert_eq!(partial.window_secs, 300);
    assert_eq!(partial.lockout_secs, 900);
    assert_eq!(partial.max_keys, 4096);
}

#[test]
fn limiter_with_defaults_works() {
    let limiter = LoginLimiter::with_defaults();
    assert_eq!(limiter.is_locked("user"), None);
    assert_eq!(limiter.remaining_attempts("user"), 5);
    limiter.record_failure("user");
    assert_eq!(limiter.remaining_attempts("user"), 4);
    assert_eq!(limiter.is_locked("user"), None);
    limiter.record_success("user");
    assert_eq!(limiter.remaining_attempts("user"), 5);
}

#[test]
fn limiter_locks_at_threshold() {
    let (limiter, clock) = limiter(config(3, 300, 900, 100), 1_000);
    assert_eq!(limiter.is_locked("alice"), None);
    assert_eq!(limiter.remaining_attempts("alice"), 3);

    limiter.record_failure("alice");
    assert_eq!(limiter.is_locked("alice"), None);
    assert_eq!(limiter.remaining_attempts("alice"), 2);

    limiter.record_failure("alice");
    assert_eq!(limiter.is_locked("alice"), None);
    assert_eq!(limiter.remaining_attempts("alice"), 1);

    clock.advance(10);
    limiter.record_failure("alice");
    assert_eq!(limiter.is_locked("alice"), Some(900));
    assert_eq!(limiter.remaining_attempts("alice"), 0);

    clock.advance(100);
    assert_eq!(limiter.is_locked("alice"), Some(800));
    assert_eq!(limiter.remaining_attempts("alice"), 0);
}

#[test]
fn limiter_ignores_failures_while_locked() {
    let (limiter, clock) = limiter(config(2, 300, 100, 100), 0);
    limiter.record_failure("alice");
    limiter.record_failure("alice");
    assert_eq!(limiter.is_locked("alice"), Some(100));

    clock.advance(50);
    limiter.record_failure("alice");
    limiter.record_failure("alice");
    assert_eq!(limiter.is_locked("alice"), Some(50));
    assert_eq!(limiter.remaining_attempts("alice"), 0);
}

#[test]
fn limiter_lock_expiry_boundary_and_relock() {
    let (limiter, clock) = limiter(config(2, 300, 100, 100), 0);
    limiter.record_failure("alice");
    limiter.record_failure("alice");
    assert_eq!(limiter.is_locked("alice"), Some(100));

    clock.advance(99);
    assert_eq!(limiter.is_locked("alice"), Some(1));

    clock.advance(1); // exactly at locked_until -> unlocked and entry cleaned
    assert_eq!(limiter.is_locked("alice"), None);
    assert_eq!(limiter.remaining_attempts("alice"), 2);

    limiter.record_failure("alice");
    assert_eq!(limiter.is_locked("alice"), None);
    assert_eq!(limiter.remaining_attempts("alice"), 1);

    limiter.record_failure("alice");
    assert_eq!(limiter.is_locked("alice"), Some(100));
    clock.advance(100);
    assert_eq!(limiter.is_locked("alice"), None);
    assert_eq!(limiter.remaining_attempts("alice"), 2);
}

#[test]
fn limiter_remaining_attempts_after_lock_expires_without_is_locked() {
    let (limiter, clock) = limiter(config(2, 300, 100, 100), 0);
    limiter.record_failure("alice");
    limiter.record_failure("alice");
    clock.advance(100);
    assert_eq!(limiter.remaining_attempts("alice"), 2);
    // A fresh failure starts from one again rather than immediately locking.
    limiter.record_failure("alice");
    assert_eq!(limiter.is_locked("alice"), None);
    assert_eq!(limiter.remaining_attempts("alice"), 1);
}

#[test]
fn limiter_record_success_resets_failures() {
    let (limiter, _clock) = limiter(config(5, 300, 900, 100), 1_000);
    limiter.record_failure("alice");
    limiter.record_failure("alice");
    limiter.record_failure("alice");
    assert_eq!(limiter.remaining_attempts("alice"), 2);

    limiter.record_success("alice");
    assert_eq!(limiter.remaining_attempts("alice"), 5);
    assert_eq!(limiter.is_locked("alice"), None);

    limiter.record_failure("alice");
    assert_eq!(limiter.remaining_attempts("alice"), 4);
    assert_eq!(limiter.is_locked("alice"), None);
}

#[test]
fn limiter_record_success_on_unknown_key_is_noop() {
    let (limiter, _clock) = limiter(config(5, 300, 900, 100), 1_000);
    limiter.record_success("nobody");
    assert_eq!(limiter.remaining_attempts("nobody"), 5);
    assert_eq!(limiter.is_locked("nobody"), None);
}

#[test]
fn limiter_reset_clears_failures_and_lock() {
    let (limiter, _clock) = limiter(config(2, 300, 900, 100), 1_000);
    limiter.record_failure("alice");
    limiter.record_failure("alice");
    assert_eq!(limiter.is_locked("alice"), Some(900));
    limiter.reset("alice");
    assert_eq!(limiter.is_locked("alice"), None);
    assert_eq!(limiter.remaining_attempts("alice"), 2);
    limiter.record_failure("alice");
    assert_eq!(limiter.remaining_attempts("alice"), 1);
}

#[test]
fn limiter_window_rollover_boundary() {
    // Exactly window_secs after the first failure still counts in the window.
    let (limiter, clock) = limiter(config(5, 300, 900, 100), 1_000);
    limiter.record_failure("alice");
    limiter.record_failure("alice");
    limiter.record_failure("alice");
    limiter.record_failure("alice");
    assert_eq!(limiter.remaining_attempts("alice"), 1);

    clock.advance(300);
    assert_eq!(limiter.remaining_attempts("alice"), 1);
    limiter.record_failure("alice");
    assert_eq!(limiter.is_locked("alice"), Some(900));
    assert_eq!(limiter.remaining_attempts("alice"), 0);
}

#[test]
fn limiter_window_rollover_resets_count() {
    let (limiter, clock) = limiter(config(5, 300, 900, 100), 1_000);
    limiter.record_failure("alice");
    limiter.record_failure("alice");
    limiter.record_failure("alice");
    limiter.record_failure("alice");

    clock.advance(301);
    assert_eq!(limiter.remaining_attempts("alice"), 5);
    limiter.record_failure("alice");
    assert_eq!(limiter.remaining_attempts("alice"), 4);
    assert_eq!(limiter.is_locked("alice"), None);

    // The new window starts at the resetting failure (1 failure recorded so
    // far), so four more failures inside the window reach the threshold of 5.
    clock.advance(300);
    for _ in 0..3 {
        limiter.record_failure("alice");
        assert_eq!(limiter.is_locked("alice"), None);
    }
    assert_eq!(limiter.remaining_attempts("alice"), 1);
    limiter.record_failure("alice");
    assert_eq!(limiter.is_locked("alice"), Some(900));
}

#[test]
fn limiter_window_rollover_directly_on_record_failure() {
    let (limiter, clock) = limiter(config(5, 300, 900, 100), 1_000);
    for _ in 0..4 {
        limiter.record_failure("alice");
    }
    clock.advance(301);
    limiter.record_failure("alice");
    assert_eq!(limiter.remaining_attempts("alice"), 4);
    assert_eq!(limiter.is_locked("alice"), None);
}

#[test]
fn limiter_keys_are_isolated() {
    let (limiter, _clock) = limiter(config(5, 300, 900, 100), 1_000);
    for _ in 0..4 {
        limiter.record_failure("alice");
    }
    assert_eq!(limiter.remaining_attempts("alice"), 1);
    assert_eq!(limiter.remaining_attempts("bob"), 5);
    assert_eq!(limiter.remaining_attempts("10.0.0.1"), 5);
    assert_eq!(limiter.is_locked("bob"), None);
}

#[test]
fn limiter_max_attempts_zero_is_clamped_to_one() {
    let (limiter, _clock) = limiter(config(0, 300, 900, 100), 1_000);
    assert_eq!(limiter.remaining_attempts("alice"), 1);
    assert_eq!(limiter.is_locked("alice"), None);
    limiter.record_failure("alice");
    assert_eq!(limiter.is_locked("alice"), Some(900));
    assert_eq!(limiter.remaining_attempts("alice"), 0);
}

#[test]
fn limiter_zero_lockout_expires_immediately() {
    let (limiter, _clock) = limiter(config(2, 300, 0, 100), 1_000);
    limiter.record_failure("alice");
    assert_eq!(limiter.remaining_attempts("alice"), 1);
    limiter.record_failure("alice");
    // locked_until == now, so the lock is already expired.
    assert_eq!(limiter.is_locked("alice"), None);
    assert_eq!(limiter.remaining_attempts("alice"), 2);
    limiter.record_failure("alice");
    assert_eq!(limiter.remaining_attempts("alice"), 1);
    assert_eq!(limiter.is_locked("alice"), None);
}

#[test]
fn limiter_evicts_oldest_unlocked_key() {
    let (limiter, clock) = limiter(config(5, 300, 900, 2), 1_000);
    limiter.record_failure("a");
    clock.advance(1);
    limiter.record_failure("b");
    clock.advance(1);
    limiter.record_failure("c");

    assert_eq!(limiter.remaining_attempts("a"), 5);
    assert_eq!(limiter.remaining_attempts("b"), 4);
    assert_eq!(limiter.remaining_attempts("c"), 4);

    clock.advance(1);
    limiter.record_failure("d");
    assert_eq!(limiter.remaining_attempts("b"), 5);
    assert_eq!(limiter.remaining_attempts("c"), 4);
    assert_eq!(limiter.remaining_attempts("d"), 4);
}

#[test]
fn limiter_eviction_same_timestamp_is_deterministic() {
    let (limiter, _clock) = limiter(config(5, 300, 900, 2), 1_000);
    limiter.record_failure("a");
    limiter.record_failure("b");
    limiter.record_failure("c");

    assert_eq!(limiter.remaining_attempts("a"), 5);
    assert_eq!(limiter.remaining_attempts("b"), 4);
    assert_eq!(limiter.remaining_attempts("c"), 4);
}

#[test]
fn limiter_eviction_skips_locked_keys() {
    let (limiter, clock) = limiter(config(2, 300, 900, 2), 1_000);
    limiter.record_failure("locked");
    limiter.record_failure("locked");
    assert_eq!(limiter.is_locked("locked"), Some(900));

    clock.advance(10);
    limiter.record_failure("x");
    clock.advance(10);
    limiter.record_failure("y");

    // "x" is the oldest unlocked entry, so it is evicted; "locked" survives.
    assert_eq!(limiter.remaining_attempts("x"), 2);
    assert_eq!(limiter.remaining_attempts("y"), 1);
    assert_eq!(limiter.is_locked("locked"), Some(880));
    assert_eq!(limiter.remaining_attempts("locked"), 0);
}

#[test]
fn limiter_never_evicts_the_key_being_recorded() {
    let (limiter, clock) = limiter(config(2, 300, 900, 2), 1_000);
    limiter.record_failure("a");
    limiter.record_failure("a");
    limiter.record_failure("b");
    limiter.record_failure("b");
    assert_eq!(limiter.is_locked("a"), Some(900));
    assert_eq!(limiter.is_locked("b"), Some(900));

    clock.advance(10);
    limiter.record_failure("c");
    assert_eq!(limiter.remaining_attempts("c"), 1);
    assert_eq!(limiter.is_locked("c"), None);
    assert_eq!(limiter.is_locked("a"), Some(890));
    assert_eq!(limiter.is_locked("b"), Some(890));

    clock.advance(10);
    limiter.record_failure("d");
    assert_eq!(limiter.remaining_attempts("d"), 1);
    // "c" was the only evictable unlocked entry.
    assert_eq!(limiter.remaining_attempts("c"), 2);
    assert_eq!(limiter.is_locked("a"), Some(880));
    assert_eq!(limiter.is_locked("b"), Some(880));
}

#[test]
fn limiter_max_keys_zero_is_clamped_to_one() {
    let (limiter, clock) = limiter(config(5, 300, 900, 0), 1_000);
    limiter.record_failure("a");
    clock.advance(1);
    limiter.record_failure("b");
    assert_eq!(limiter.remaining_attempts("a"), 5);
    assert_eq!(limiter.remaining_attempts("b"), 4);
}

#[test]
fn limiter_is_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<LoginLimiter>();
}
