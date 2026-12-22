mod common;

use common::test_user;
use opnrs_auth::{
    external_user_id, verify_csrf, Clock, CreatedSession, ManualClock, Role, Session,
    SessionConfig, SessionStore, SystemClock, MAX_EXTERNAL_USERNAME_LEN,
};
use opnrs_core::crypto::sha256_hex;
use opnrs_core::{Error, Id};
use std::collections::HashSet;
use std::sync::Arc;

fn store_with_clock(config: SessionConfig, start: u64) -> (SessionStore, ManualClock) {
    let clock = ManualClock::new(start);
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    (SessionStore::with_clock(config, shared), clock)
}

// ---------------------------------------------------------------------------
// Config and construction
// ---------------------------------------------------------------------------

#[test]
fn session_config_defaults() {
    let config = SessionConfig::default();
    assert_eq!(config.idle_timeout_secs, 1800);
    assert_eq!(config.absolute_timeout_secs, 43200);
    assert_eq!(config.max_sessions_per_user, 16);
    assert_eq!(config, SessionConfig::default());
}

#[test]
fn session_config_serde_defaults_and_roundtrip() {
    let partial: SessionConfig = serde_json::from_str(r#"{"idle_timeout_secs": 60}"#).unwrap();
    assert_eq!(partial.idle_timeout_secs, 60);
    assert_eq!(partial.absolute_timeout_secs, 43200);
    assert_eq!(partial.max_sessions_per_user, 16);

    let config = SessionConfig {
        idle_timeout_secs: 10,
        absolute_timeout_secs: 100,
        max_sessions_per_user: 3,
    };
    let json = serde_json::to_string(&config).unwrap();
    let back: SessionConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, config);
}

#[test]
fn new_uses_system_clock_and_default_config() {
    let store = SessionStore::new();
    assert_eq!(store.count(), 0);
    let user = test_user("alice");
    let before = SystemClock.now_unix();
    let created = store.create(&user).unwrap();
    let after = SystemClock.now_unix();
    assert!(created.session.created_at >= before);
    assert!(created.session.created_at <= after);
    assert_eq!(created.session.last_seen, created.session.created_at);
    assert_eq!(
        created.session.expires_at,
        created.session.created_at + 43200
    );
    assert!(store.validate(&created.token).is_some());
    assert_eq!(store.count(), 1);
}

#[test]
fn default_store_works() {
    let store = SessionStore::default();
    let user = test_user("alice");
    let created = store.create(&user).unwrap();
    assert!(store.validate(&created.token).is_some());
}

#[test]
fn with_config_uses_system_clock_and_custom_limits() {
    let store = SessionStore::with_config(SessionConfig {
        max_sessions_per_user: 1,
        ..Default::default()
    });
    let user = test_user("alice");
    let first = store.create(&user).unwrap();
    let second = store.create(&user).unwrap();
    assert_eq!(store.count(), 1);
    assert!(store.validate(&first.token).is_none());
    assert!(store.validate(&second.token).is_some());
}

// ---------------------------------------------------------------------------
// Creation
// ---------------------------------------------------------------------------

#[test]
fn create_copies_user_and_sets_times() {
    let (store, _clock) = store_with_clock(SessionConfig::default(), 1_000);
    let user = test_user("alice");
    let created = store.create(&user).unwrap();

    assert_eq!(created.session.user_id, user.id);
    assert_eq!(created.session.username, "alice");
    assert_eq!(created.session.role, Role::Viewer);
    assert_eq!(created.session.created_at, 1_000);
    assert_eq!(created.session.last_seen, 1_000);
    assert_eq!(created.session.expires_at, 1_000 + 43_200);

    // random_token(32) -> 43 base64url chars, random_token(24) -> 32 chars.
    assert_eq!(created.token.len(), 43);
    assert_eq!(created.session.csrf_token.len(), 32);
    assert_ne!(created.token, created.session.csrf_token);

    assert_eq!(store.count(), 1);
    assert_eq!(store.count_for_user(&user.id), 1);
}

#[test]
fn create_tokens_are_unique() {
    let (store, _clock) = store_with_clock(SessionConfig::default(), 1_000);
    let user = test_user("alice");
    let mut tokens = HashSet::new();
    let mut csrf = HashSet::new();
    for _ in 0..8 {
        let created = store.create(&user).unwrap();
        assert!(tokens.insert(created.token));
        assert!(csrf.insert(created.session.csrf_token));
    }
    assert_eq!(store.count(), 8);
}

#[test]
fn created_token_is_not_stored_raw() {
    let (store, _clock) = store_with_clock(SessionConfig::default(), 1_000);
    let user = test_user("alice");
    let created = store.create(&user).unwrap();

    // Passing the SHA-256 of the token as a raw token must not match.
    let hashed = sha256_hex(created.token.as_bytes());
    assert!(store.validate(&hashed).is_none());
    assert!(store.validate("garbage").is_none());

    // The raw token still validates.
    let session = store.validate(&created.token).unwrap();
    assert_eq!(session.user_id, user.id);
}

#[test]
fn create_rejects_disabled_user() {
    let (store, _clock) = store_with_clock(SessionConfig::default(), 1_000);
    let mut user = test_user("alice");
    user.disabled = true;
    let err = store.create(&user).unwrap_err();
    assert!(matches!(err, Error::Forbidden(_)));
    assert_eq!(store.count(), 0);
}

// ---------------------------------------------------------------------------
// Validation and timeouts
// ---------------------------------------------------------------------------

#[test]
fn validate_empty_or_unknown_token_is_none() {
    let (store, _clock) = store_with_clock(SessionConfig::default(), 1_000);
    assert!(store.validate("").is_none());
    assert!(store.validate("does-not-exist").is_none());
    assert_eq!(store.count(), 0);
}

#[test]
fn validate_updates_last_seen_and_returns_session() {
    let (store, clock) = store_with_clock(SessionConfig::default(), 1_000);
    let user = test_user("alice");
    let created = store.create(&user).unwrap();

    clock.advance(10);
    let session = store.validate(&created.token).unwrap();
    assert_eq!(session.created_at, 1_000);
    assert_eq!(session.last_seen, 1_010);
    assert_eq!(session.expires_at, 1_000 + 43_200);
    assert_eq!(session.csrf_token, created.session.csrf_token);
    assert_eq!(session.username, created.session.username);
    assert_eq!(session.role, created.session.role);
    assert_eq!(session.user_id, created.session.user_id);
    assert_eq!(
        session,
        Session {
            last_seen: 1_010,
            ..created.session.clone()
        }
    );

    clock.advance(5);
    let again = store.validate(&created.token).unwrap();
    assert_eq!(again.last_seen, 1_015);
}

#[test]
fn sessions_remain_valid_while_active() {
    let (store, clock) = store_with_clock(
        SessionConfig {
            idle_timeout_secs: 60,
            absolute_timeout_secs: 3600,
            max_sessions_per_user: 16,
        },
        1_000,
    );
    let user = test_user("alice");
    let created = store.create(&user).unwrap();
    for _ in 0..5 {
        clock.advance(59);
        assert!(store.validate(&created.token).is_some());
    }
    assert_eq!(store.count(), 1);
}

#[test]
fn idle_timeout_boundary() {
    let (store, clock) = store_with_clock(
        SessionConfig {
            idle_timeout_secs: 60,
            absolute_timeout_secs: 3600,
            max_sessions_per_user: 16,
        },
        1_000,
    );
    let user = test_user("alice");
    let created = store.create(&user).unwrap();

    // Exactly idle_timeout_secs is still valid (expiry requires strictly greater).
    clock.advance(60);
    assert!(store.validate(&created.token).is_some());

    // One second past the refreshed idle deadline is expired and removed.
    clock.advance(61);
    assert!(store.validate(&created.token).is_none());
    assert_eq!(store.count(), 0);
}

#[test]
fn idle_timeout_expires_without_validation_call() {
    let (store, clock) = store_with_clock(
        SessionConfig {
            idle_timeout_secs: 60,
            absolute_timeout_secs: 3600,
            max_sessions_per_user: 16,
        },
        1_000,
    );
    let user = test_user("alice");
    let created = store.create(&user).unwrap();
    clock.advance(61);
    assert!(store.validate(&created.token).is_none());
    assert_eq!(store.count(), 0);
}

#[test]
fn absolute_timeout_boundary() {
    let (store, clock) = store_with_clock(
        SessionConfig {
            idle_timeout_secs: 100,
            absolute_timeout_secs: 300,
            max_sessions_per_user: 16,
        },
        1_000,
    );
    let user = test_user("alice");
    let created = store.create(&user).unwrap();
    assert_eq!(created.session.expires_at, 1_300);

    // Keep the session active so idle timeout never triggers.
    clock.advance(100);
    assert!(store.validate(&created.token).is_some());
    clock.advance(100);
    assert!(store.validate(&created.token).is_some());
    clock.advance(90);
    assert!(store.validate(&created.token).is_some());
    assert_eq!(store.count(), 1);

    // At exactly expires_at (now >= expires_at) the session is invalid.
    clock.advance(10);
    assert!(store.validate(&created.token).is_none());
    assert_eq!(store.count(), 0);
}

// ---------------------------------------------------------------------------
// Concurrency limits / eviction
// ---------------------------------------------------------------------------

#[test]
fn max_sessions_evicts_oldest_by_creation_order() {
    let (store, clock) = store_with_clock(
        SessionConfig {
            max_sessions_per_user: 2,
            ..Default::default()
        },
        1_000,
    );
    let user = test_user("alice");
    let s1 = store.create(&user).unwrap();
    clock.advance(5);
    let s2 = store.create(&user).unwrap();
    clock.advance(5);
    let s3 = store.create(&user).unwrap();

    assert_eq!(store.count(), 2);
    assert_eq!(store.count_for_user(&user.id), 2);
    assert!(store.validate(&s1.token).is_none());
    assert!(store.validate(&s2.token).is_some());
    assert!(store.validate(&s3.token).is_some());
    assert_eq!(store.count(), 2);
}

#[test]
fn max_sessions_evicts_oldest_last_seen() {
    let (store, clock) = store_with_clock(
        SessionConfig {
            max_sessions_per_user: 2,
            ..Default::default()
        },
        1_000,
    );
    let user = test_user("alice");
    let s1 = store.create(&user).unwrap();
    clock.advance(10);
    let s2 = store.create(&user).unwrap();
    clock.advance(10);
    // Refresh s1 so s2 becomes the least recently used session.
    assert!(store.validate(&s1.token).is_some());
    clock.advance(10);
    let s3 = store.create(&user).unwrap();

    assert_eq!(store.count(), 2);
    assert!(store.validate(&s2.token).is_none());
    assert!(store.validate(&s1.token).is_some());
    assert!(store.validate(&s3.token).is_some());
    assert_eq!(store.count(), 2);
}

#[test]
fn max_sessions_is_enforced_per_user() {
    let (store, clock) = store_with_clock(
        SessionConfig {
            max_sessions_per_user: 1,
            ..Default::default()
        },
        1_000,
    );
    let alice = test_user("alice");
    let bob = test_user("bob");

    let a1 = store.create(&alice).unwrap();
    clock.advance(1);
    let b1 = store.create(&bob).unwrap();
    clock.advance(1);
    let a2 = store.create(&alice).unwrap();

    assert_eq!(store.count(), 2);
    assert_eq!(store.count_for_user(&alice.id), 1);
    assert_eq!(store.count_for_user(&bob.id), 1);
    assert!(store.validate(&a1.token).is_none());
    assert!(store.validate(&a2.token).is_some());
    assert!(store.validate(&b1.token).is_some());
}

#[test]
fn max_sessions_zero_is_treated_as_one() {
    let (store, clock) = store_with_clock(
        SessionConfig {
            max_sessions_per_user: 0,
            ..Default::default()
        },
        1_000,
    );
    let user = test_user("alice");
    let s1 = store.create(&user).unwrap();
    clock.advance(1);
    let s2 = store.create(&user).unwrap();

    assert_eq!(store.count(), 1);
    assert!(store.validate(&s1.token).is_none());
    assert!(store.validate(&s2.token).is_some());
}

// ---------------------------------------------------------------------------
// Revocation, purge, counts, roles
// ---------------------------------------------------------------------------

#[test]
fn revoke_removes_only_the_matching_session() {
    let (store, clock) = store_with_clock(SessionConfig::default(), 1_000);
    let user = test_user("alice");
    let s1 = store.create(&user).unwrap();
    clock.advance(1);
    let s2 = store.create(&user).unwrap();

    assert!(store.revoke(&s1.token));
    assert!(!store.revoke(&s1.token));
    assert!(!store.revoke(""));
    assert!(!store.revoke("unknown-token"));
    assert!(store.validate(&s1.token).is_none());
    assert!(store.validate(&s2.token).is_some());
    assert_eq!(store.count(), 1);
}

#[test]
fn revoke_all_for_user_removes_only_that_users_sessions() {
    let (store, clock) = store_with_clock(SessionConfig::default(), 1_000);
    let alice = test_user("alice");
    let bob = test_user("bob");
    let a1 = store.create(&alice).unwrap();
    clock.advance(1);
    let a2 = store.create(&alice).unwrap();
    let b1 = store.create(&bob).unwrap();

    assert_eq!(store.revoke_all_for_user(&alice.id), 2);
    assert!(store.validate(&a1.token).is_none());
    assert!(store.validate(&a2.token).is_none());
    assert!(store.validate(&b1.token).is_some());
    assert_eq!(store.count(), 1);

    assert_eq!(store.revoke_all_for_user(&alice.id), 0);
    assert_eq!(store.revoke_all_for_user(&Id::parse("nobody").unwrap()), 0);
}

#[test]
fn purge_expired_removes_idle_and_absolute_expired_only() {
    let (store, clock) = store_with_clock(
        SessionConfig {
            idle_timeout_secs: 200,
            absolute_timeout_secs: 250,
            max_sessions_per_user: 16,
        },
        1_000,
    );
    let user = test_user("alice");
    let a_abs = store.create(&user).unwrap();
    let b_idle = store.create(&user).unwrap();

    clock.advance(100); // t = 1100
    assert!(store.validate(&a_abs.token).is_some());
    let c_active = store.create(&user).unwrap();

    clock.advance(160); // t = 1260
    assert_eq!(store.count(), 3);
    assert_eq!(store.purge_expired(), 2);
    assert_eq!(store.count(), 1);

    assert!(store.validate(&a_abs.token).is_none());
    assert!(store.validate(&b_idle.token).is_none());
    assert!(store.validate(&c_active.token).is_some());
    assert_eq!(store.purge_expired(), 0);
}

#[test]
fn purge_expired_on_empty_store_is_zero() {
    let (store, _clock) = store_with_clock(SessionConfig::default(), 1_000);
    assert_eq!(store.purge_expired(), 0);
    assert_eq!(store.count(), 0);
}

#[test]
fn count_and_count_for_user() {
    let (store, _clock) = store_with_clock(SessionConfig::default(), 1_000);
    let alice = test_user("alice");
    let bob = test_user("bob");
    let _ = store.create(&alice).unwrap();
    let _ = store.create(&alice).unwrap();
    let _ = store.create(&bob).unwrap();

    assert_eq!(store.count(), 3);
    assert_eq!(store.count_for_user(&alice.id), 2);
    assert_eq!(store.count_for_user(&bob.id), 1);
    assert_eq!(store.count_for_user(&Id::parse("carol").unwrap()), 0);
}

#[test]
fn set_role_for_user_updates_all_active_sessions() {
    let (store, clock) = store_with_clock(SessionConfig::default(), 1_000);
    let alice = test_user("alice");
    let bob = test_user("bob");
    let a1 = store.create(&alice).unwrap();
    clock.advance(1);
    let a2 = store.create(&alice).unwrap();
    let b1 = store.create(&bob).unwrap();

    assert_eq!(store.set_role_for_user(&alice.id, Role::Operator), 2);
    let s1 = store.validate(&a1.token).unwrap();
    let s2 = store.validate(&a2.token).unwrap();
    assert_eq!(s1.role, Role::Operator);
    assert_eq!(s2.role, Role::Operator);
    assert_eq!(s1.username, "alice");
    assert_eq!(store.validate(&b1.token).unwrap().role, Role::Viewer);

    assert_eq!(store.set_role_for_user(&bob.id, Role::Admin), 1);
    assert_eq!(store.validate(&b1.token).unwrap().role, Role::Admin);

    assert_eq!(
        store.set_role_for_user(&Id::parse("carol").unwrap(), Role::Admin),
        0
    );
}

#[test]
fn set_role_for_user_skips_expired_sessions() {
    let (store, clock) = store_with_clock(
        SessionConfig {
            idle_timeout_secs: 60,
            absolute_timeout_secs: 3600,
            max_sessions_per_user: 16,
        },
        1_000,
    );
    let alice = test_user("alice");
    let s1 = store.create(&alice).unwrap();
    clock.advance(30);
    let s2 = store.create(&alice).unwrap();
    clock.advance(31); // s1 idle for 61s (expired), s2 idle for 31s

    assert_eq!(store.set_role_for_user(&alice.id, Role::Operator), 1);
    assert!(store.validate(&s1.token).is_none());
    assert_eq!(store.validate(&s2.token).unwrap().role, Role::Operator);
}

// ---------------------------------------------------------------------------
// CSRF
// ---------------------------------------------------------------------------

#[test]
fn verify_csrf_requires_exact_non_empty_match() {
    let session = Session {
        user_id: Id::parse("alice").unwrap(),
        username: "alice".into(),
        role: Role::Viewer,
        csrf_token: "AbCdEf012345".into(),
        created_at: 1,
        last_seen: 1,
        expires_at: 100,
        external: false,
    };
    assert!(verify_csrf(&session, "AbCdEf012345"));
    assert!(!verify_csrf(&session, "abcdef012345"));
    assert!(!verify_csrf(&session, "ABCDEF012345"));
    assert!(!verify_csrf(&session, ""));
    assert!(!verify_csrf(&session, "AbCdEf01234"));
    assert!(!verify_csrf(&session, "AbCdEf0123456"));
    assert!(!verify_csrf(&session, "XbCdEf012345"));
}

#[test]
fn verify_csrf_on_created_session_and_empty_csrf() {
    let (store, _clock) = store_with_clock(SessionConfig::default(), 1_000);
    let user = test_user("alice");
    let created = store.create(&user).unwrap();
    assert!(verify_csrf(&created.session, &created.session.csrf_token));
    assert!(!verify_csrf(&created.session, ""));
    assert!(!verify_csrf(&created.session, &created.token));

    let empty_session = Session {
        csrf_token: String::new(),
        ..created.session.clone()
    };
    assert!(!verify_csrf(&empty_session, ""));
    assert!(!verify_csrf(&empty_session, "anything"));
}

// ---------------------------------------------------------------------------
// Serialization and thread safety
// ---------------------------------------------------------------------------

#[test]
fn session_and_created_session_serde_roundtrip_without_raw_token() {
    let (store, _clock) = store_with_clock(SessionConfig::default(), 1_000);
    let user = test_user("alice");
    let created = store.create(&user).unwrap();

    let session_json = serde_json::to_string(&created.session).unwrap();
    assert!(!session_json.contains(&created.token));
    let session_back: Session = serde_json::from_str(&session_json).unwrap();
    assert_eq!(session_back, created.session);

    let created_json = serde_json::to_string(&created).unwrap();
    let created_back: CreatedSession = serde_json::from_str(&created_json).unwrap();
    assert_eq!(created_back, created);
}

#[test]
fn session_store_is_send_sync_and_thread_safe() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SessionStore>();

    let store = Arc::new(SessionStore::new());
    let handles: Vec<_> = (0..4)
        .map(|i| {
            let store = Arc::clone(&store);
            std::thread::spawn(move || {
                let user = test_user(&format!("user{i}"));
                let created = store.create(&user).unwrap();
                assert!(store.validate(&created.token).is_some());
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
    assert_eq!(store.count(), 4);
}

// ---------------------------------------------------------------------------
// External sessions
// ---------------------------------------------------------------------------

#[test]
fn create_marks_session_as_local_and_serde_defaults_external_false() {
    let (store, _clock) = store_with_clock(SessionConfig::default(), 1_000);
    let user = test_user("alice");
    let created = store.create(&user).unwrap();
    assert!(!created.session.external);

    // Old serialized sessions without the external field deserialize as local.
    let mut value = serde_json::to_value(&created.session).unwrap();
    value.as_object_mut().unwrap().remove("external");
    let old: Session = serde_json::from_value(value).unwrap();
    assert!(!old.external);
    assert_eq!(old.user_id, created.session.user_id);
}

#[test]
fn create_external_sets_flag_accepts_directory_usernames_and_uses_synthetic_id() {
    let (store, clock) = store_with_clock(SessionConfig::default(), 1_000);
    let created = store
        .create_external("Alice.Admin@Example.COM", Role::Operator)
        .unwrap();
    assert!(created.session.external);
    assert_eq!(created.session.username, "Alice.Admin@Example.COM");
    assert_eq!(created.session.role, Role::Operator);
    assert_eq!(
        created.session.user_id,
        external_user_id("Alice.Admin@Example.COM")
    );
    assert!(created.session.user_id.as_str().starts_with("ext-"));
    assert_ne!(created.session.user_id, Id::parse("alice").unwrap());
    assert_eq!(created.session.created_at, 1_000);
    assert_eq!(created.session.expires_at, 1_000 + 43_200);
    assert_eq!(created.token.len(), 43);
    assert_eq!(created.session.csrf_token.len(), 32);

    let validated = store.validate(&created.token).unwrap();
    assert!(validated.external);
    assert_eq!(validated.username, "Alice.Admin@Example.COM");
    assert_eq!(validated.user_id, created.session.user_id);

    // Surrounding whitespace is trimmed and the synthetic id is deterministic.
    clock.advance(5);
    let again = store
        .create_external("  Alice.Admin@Example.COM  ", Role::Admin)
        .unwrap();
    assert_eq!(again.session.user_id, created.session.user_id);
    assert_eq!(again.session.username, "Alice.Admin@Example.COM");
    assert_eq!(again.session.role, Role::Admin);
    assert_eq!(store.count_for_user(&created.session.user_id), 2);

    // Local sessions are separate and marked external=false.
    let local = store.create(&test_user("alice")).unwrap();
    assert!(!local.session.external);
    assert_ne!(local.session.user_id, created.session.user_id);
    assert_eq!(store.count(), 3);
}

#[test]
fn create_external_evicts_oldest_sessions_for_same_username() {
    let (store, clock) = store_with_clock(
        SessionConfig {
            max_sessions_per_user: 2,
            ..Default::default()
        },
        1_000,
    );
    let s1 = store.create_external("Carol@Corp", Role::Viewer).unwrap();
    clock.advance(5);
    let s2 = store.create_external("Carol@Corp", Role::Operator).unwrap();
    clock.advance(5);
    // Refresh s1 so s2 becomes the least recently used.
    assert!(store.validate(&s1.token).is_some());
    clock.advance(5);
    let s3 = store.create_external("Carol@Corp", Role::Admin).unwrap();

    assert_eq!(store.count(), 2);
    assert!(store.validate(&s2.token).is_none());
    assert!(store.validate(&s1.token).is_some());
    assert!(store.validate(&s3.token).is_some());
    assert_eq!(store.count_for_user(&s1.session.user_id), 2);

    // A different external username has its own bucket.
    let other = store.create_external("dave@corp", Role::Viewer).unwrap();
    assert_eq!(store.count(), 3);
    assert_ne!(other.session.user_id, s1.session.user_id);
    assert!(store.validate(&s1.token).is_some());
}

#[test]
fn create_external_rejects_invalid_usernames() {
    let (store, _clock) = store_with_clock(SessionConfig::default(), 1_000);
    for bad in ["", "   ", "bad\nname", "bad\tname", "bad\u{0000}name"] {
        let err = store.create_external(bad, Role::Viewer).unwrap_err();
        assert!(
            matches!(err, Error::InvalidInput(_)),
            "username {bad:?} gave {err:?}"
        );
    }
    let too_long = "a".repeat(MAX_EXTERNAL_USERNAME_LEN + 1);
    assert!(matches!(
        store.create_external(&too_long, Role::Viewer),
        Err(Error::InvalidInput(_))
    ));
    let max_len = "a".repeat(MAX_EXTERNAL_USERNAME_LEN);
    assert!(store.create_external(&max_len, Role::Viewer).is_ok());
    assert_eq!(store.count(), 1);
}

#[test]
fn revoke_all_for_user_works_for_external_sessions() {
    let (store, clock) = store_with_clock(SessionConfig::default(), 1_000);
    let a1 = store.create_external("Ext.User", Role::Operator).unwrap();
    clock.advance(1);
    let a2 = store.create_external("Ext.User", Role::Operator).unwrap();
    let b1 = store.create_external("other.user", Role::Viewer).unwrap();
    assert_eq!(store.revoke_all_for_user(&a1.session.user_id), 2);
    assert!(store.validate(&a1.token).is_none());
    assert!(store.validate(&a2.token).is_none());
    assert!(store.validate(&b1.token).is_some());
}

#[test]
fn debug_never_exposes_session_tokens_or_csrf_tokens() {
    let (store, _clock) = store_with_clock(SessionConfig::default(), 1_000);
    let user = test_user("admin");
    let created = store.create(&user).unwrap();
    let session_debug = format!("{:?}", created.session);
    assert!(
        !session_debug.contains(&created.session.csrf_token),
        "{session_debug}"
    );
    let created_debug = format!("{created:?}");
    assert!(!created_debug.contains(&created.token), "{created_debug}");
    assert!(
        !created_debug.contains(&created.session.csrf_token),
        "{created_debug}"
    );
    assert!(created_debug.contains("redacted"));
}
