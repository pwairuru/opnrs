//! Server-side sessions with hashed bearer tokens and CSRF tokens.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use opnrs_core::crypto::{constant_time_eq, random_token, sha256_hex};
use opnrs_core::{Error, Id, Result};
use serde::{Deserialize, Serialize};

use crate::clock::{Clock, SystemClock};
use crate::user::{Role, User};

const SESSION_TOKEN_BYTES: usize = 32;
const CSRF_TOKEN_BYTES: usize = 24;
/// Maximum length of an external (LDAP or RADIUS) username stored in a session.
pub const MAX_EXTERNAL_USERNAME_LEN: usize = 128;

/// Session lifetime and concurrency limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionConfig {
    pub idle_timeout_secs: u64,
    pub absolute_timeout_secs: u64,
    pub max_sessions_per_user: usize,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            idle_timeout_secs: 1800,
            absolute_timeout_secs: 43_200,
            max_sessions_per_user: 16,
        }
    }
}

/// Stored session metadata. Never contains the raw session token; it carries
/// the CSRF token that is handed to the browser alongside the session cookie.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub user_id: Id,
    pub username: String,
    pub role: Role,
    pub csrf_token: String,
    pub created_at: u64,
    pub last_seen: u64,
    pub expires_at: u64,
    /// True for sessions created through [`SessionStore::create_external`].
    #[serde(default)]
    pub external: bool,
}

/// Result of creating a session. The raw `token` is only returned here and is
/// never stored by [`SessionStore`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedSession {
    pub session: Session,
    pub token: String,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("user_id", &self.user_id)
            .field("username", &self.username)
            .field("role", &self.role)
            .field("csrf_token", &"<redacted>")
            .field("created_at", &self.created_at)
            .field("last_seen", &self.last_seen)
            .field("expires_at", &self.expires_at)
            .field("external", &self.external)
            .finish()
    }
}

impl std::fmt::Debug for CreatedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatedSession")
            .field("session", &self.session)
            .field("token", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone)]
struct StoredSession {
    session: Session,
    seq: u64,
}

#[derive(Debug, Default)]
struct Inner {
    sessions: HashMap<String, StoredSession>,
    next_seq: u64,
}

/// Thread-safe in-memory session store.
///
/// Sessions are keyed by the SHA-256 hex digest of the raw bearer token. Every
/// operation takes `&self`; interior mutability is guarded by a mutex.
pub struct SessionStore {
    config: Mutex<SessionConfig>,
    clock: Arc<dyn Clock>,
    inner: Mutex<Inner>,
}

impl SessionStore {
    /// Store with [`SessionConfig::default`] and [`SystemClock`].
    pub fn new() -> Self {
        Self::with_config(SessionConfig::default())
    }

    /// Store with a custom config and [`SystemClock`].
    pub fn with_config(config: SessionConfig) -> Self {
        Self::with_clock(config, Arc::new(SystemClock))
    }

    /// Store with a custom config and injected clock.
    pub fn with_clock(config: SessionConfig, clock: Arc<dyn Clock>) -> Self {
        Self {
            config: Mutex::new(config),
            clock,
            inner: Mutex::new(Inner::default()),
        }
    }

    /// Update the live session timeout and concurrency policy.
    pub fn update_config(&self, config: SessionConfig) {
        let mut guard = self
            .config
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = config;
    }

    fn current_config(&self) -> SessionConfig {
        *self
            .config
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Create a session for `user`, returning the stored metadata and the raw
    /// bearer token. Disabled users are rejected with [`Error::Forbidden`].
    ///
    /// If the user already has `max_sessions_per_user` sessions, the ones
    /// with the oldest `last_seen` (ties broken by creation order) are evicted
    /// first. Creation, eviction and rejection of a disabled user are logged
    /// with the username and session metadata; token and CSRF values are never
    /// logged.
    pub fn create(&self, user: &User) -> Result<CreatedSession> {
        if user.disabled {
            tracing::debug!(
                username = %user.username,
                "session creation rejected for disabled user"
            );
            return Err(Error::Forbidden("user disabled".into()));
        }
        self.insert_session(user.id.clone(), user.username.clone(), user.role, false)
    }

    /// Create a session for a user authenticated by an external backend
    /// (LDAP or RADIUS). The session is marked `external: true` and uses a
    /// deterministic synthetic user id derived from the username so session
    /// limits and revocation apply consistently across logins.
    ///
    /// External usernames are not restricted to the local username charset:
    /// upper-case letters, `@`, spaces inside the name and other directory
    /// spellings are accepted as long as the trimmed name is non-empty, at
    /// most [`MAX_EXTERNAL_USERNAME_LEN`] characters and free of control
    /// characters. Token and CSRF values are never logged.
    pub fn create_external(&self, username: &str, role: Role) -> Result<CreatedSession> {
        let username = username.trim();
        if username.is_empty()
            || username.chars().count() > MAX_EXTERNAL_USERNAME_LEN
            || username.chars().any(char::is_control)
        {
            return Err(Error::InvalidInput(
                "external username must be non-empty, at most 128 characters and contain no control characters"
                    .into(),
            ));
        }
        let user_id = external_user_id(username);
        self.insert_session(user_id, username.to_string(), role, true)
    }

    fn insert_session(
        &self,
        user_id: Id,
        username: String,
        role: Role,
        external: bool,
    ) -> Result<CreatedSession> {
        let now = self.clock.now_unix();
        let token = random_token(SESSION_TOKEN_BYTES);
        let csrf_token = random_token(CSRF_TOKEN_BYTES);
        let token_hash = sha256_hex(token.as_bytes());
        let config = self.current_config();

        let session = Session {
            user_id,
            username,
            role,
            csrf_token,
            created_at: now,
            last_seen: now,
            expires_at: now.saturating_add(config.absolute_timeout_secs),
            external,
        };

        let mut inner = self.lock();
        let max_sessions = config.max_sessions_per_user.max(1);
        let mut existing: Vec<(u64, u64, String)> = inner
            .sessions
            .iter()
            .filter(|(_, stored)| stored.session.user_id == session.user_id)
            .map(|(hash, stored)| (stored.session.last_seen, stored.seq, hash.clone()))
            .collect();
        let to_remove = (existing.len() + 1).saturating_sub(max_sessions);
        if to_remove > 0 {
            existing.sort_by_key(|(last_seen, seq, _)| (*last_seen, *seq));
            let mut evicted = 0;
            for (_, _, hash) in existing.into_iter().take(to_remove) {
                if inner.sessions.remove(&hash).is_some() {
                    evicted += 1;
                }
            }
            tracing::info!(
                username = %session.username,
                evicted = evicted,
                max_sessions_per_user = max_sessions,
                "evicted oldest sessions for user"
            );
        }

        let seq = inner.next_seq;
        inner.next_seq = inner.next_seq.wrapping_add(1);
        inner.sessions.insert(
            token_hash,
            StoredSession {
                session: session.clone(),
                seq,
            },
        );
        tracing::info!(
            username = %session.username,
            user_id = %session.user_id,
            role = %session.role,
            external = session.external,
            expires_at = session.expires_at,
            "session created"
        );

        Ok(CreatedSession { session, token })
    }

    /// Validate a raw bearer token. Expired sessions are removed. On success
    /// `last_seen` is refreshed to the current time and the updated session is
    /// returned. Expired and unknown tokens are logged at `debug` without
    /// logging token values.
    pub fn validate(&self, raw_token: &str) -> Option<Session> {
        if raw_token.is_empty() {
            return None;
        }
        let token_hash = sha256_hex(raw_token.as_bytes());
        let now = self.clock.now_unix();
        let idle_timeout_secs = self.current_config().idle_timeout_secs;
        let mut inner = self.lock();

        let expired = match inner.sessions.get(&token_hash) {
            Some(stored) => is_expired(&stored.session, now, idle_timeout_secs),
            None => {
                tracing::debug!("session validation failed: token did not match a stored session");
                return None;
            }
        };
        if expired {
            if let Some(stored) = inner.sessions.remove(&token_hash) {
                tracing::debug!(
                    username = %stored.session.username,
                    expires_at = stored.session.expires_at,
                    last_seen = stored.session.last_seen,
                    "expired session rejected and removed"
                );
            }
            return None;
        }
        let stored = inner.sessions.get_mut(&token_hash)?;
        stored.session.last_seen = now;
        Some(stored.session.clone())
    }

    /// Revoke the session identified by `raw_token`. Returns `true` if it
    /// existed. Revocation logs the username and user id at `info` without
    /// logging the token value.
    pub fn revoke(&self, raw_token: &str) -> bool {
        if raw_token.is_empty() {
            return false;
        }
        let token_hash = sha256_hex(raw_token.as_bytes());
        let removed = self.lock().sessions.remove(&token_hash);
        match removed {
            Some(stored) => {
                tracing::info!(
                    username = %stored.session.username,
                    user_id = %stored.session.user_id,
                    "session revoked"
                );
                true
            }
            None => false,
        }
    }

    /// Revoke every session belonging to `user_id`. Returns the number removed.
    /// Non-zero removals are logged at `info` with the user id and count.
    pub fn revoke_all_for_user(&self, user_id: &Id) -> usize {
        let mut inner = self.lock();
        let before = inner.sessions.len();
        inner
            .sessions
            .retain(|_, stored| &stored.session.user_id != user_id);
        let removed = before - inner.sessions.len();
        if removed > 0 {
            tracing::info!(
                user_id = %user_id,
                removed = removed,
                "revoked all sessions for user"
            );
        }
        removed
    }

    /// Revoke every external (LDAP or RADIUS) session. Called when AAA
    /// settings or plugin enablement change so cached external roles cannot
    /// outlive the authentication policy that produced them.
    pub fn revoke_external(&self) -> usize {
        let mut inner = self.lock();
        let before = inner.sessions.len();
        inner.sessions.retain(|_, stored| !stored.session.external);
        let removed = before - inner.sessions.len();
        if removed > 0 {
            tracing::info!(removed = removed, "revoked all external AAA sessions");
        }
        removed
    }

    /// Remove all idle-expired and absolute-expired sessions. Returns the
    /// number removed. Non-zero removals are logged at `debug`.
    pub fn purge_expired(&self) -> usize {
        let now = self.clock.now_unix();
        let idle_timeout_secs = self.current_config().idle_timeout_secs;
        let mut inner = self.lock();
        let before = inner.sessions.len();
        inner
            .sessions
            .retain(|_, stored| !is_expired(&stored.session, now, idle_timeout_secs));
        let removed = before - inner.sessions.len();
        if removed > 0 {
            tracing::debug!(removed = removed, "purged expired sessions");
        }
        removed
    }

    /// Total number of stored sessions, including not-yet-purged expired ones.
    pub fn count(&self) -> usize {
        self.lock().sessions.len()
    }

    /// Number of stored sessions for `user_id`, including not-yet-purged
    /// expired ones.
    pub fn count_for_user(&self, user_id: &Id) -> usize {
        self.lock()
            .sessions
            .values()
            .filter(|stored| &stored.session.user_id == user_id)
            .count()
    }

    /// Update the cached role on all non-expired sessions for `user_id`.
    /// Returns the number of sessions updated. Non-zero updates are logged at
    /// `debug` with the user id, role and session count.
    pub fn set_role_for_user(&self, user_id: &Id, role: Role) -> usize {
        let now = self.clock.now_unix();
        let idle_timeout_secs = self.current_config().idle_timeout_secs;
        let mut inner = self.lock();
        let mut updated = 0;
        for stored in inner.sessions.values_mut() {
            if &stored.session.user_id == user_id
                && !is_expired(&stored.session, now, idle_timeout_secs)
            {
                stored.session.role = role;
                updated += 1;
            }
        }
        if updated > 0 {
            tracing::debug!(
                user_id = %user_id,
                role = %role,
                sessions = updated,
                "updated cached role on active sessions"
            );
        }
        updated
    }
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

fn is_expired(session: &Session, now: u64, idle_timeout_secs: u64) -> bool {
    now >= session.expires_at || now.saturating_sub(session.last_seen) > idle_timeout_secs
}

/// Constant-time CSRF token check. An empty provided value never matches, even
/// if the stored CSRF token is empty.
pub fn verify_csrf(session: &Session, provided: &str) -> bool {
    !provided.is_empty() && constant_time_eq(provided.as_bytes(), session.csrf_token.as_bytes())
}

/// Deterministic synthetic user id for an external username. The id is a
/// valid [`Id`] slug built from a domain-separated SHA-256 digest, so it
/// works for directory usernames that are not valid local usernames (for
/// example upper-case names or email addresses).
pub fn external_user_id(username: &str) -> Id {
    let digest = sha256_hex(format!("opnrs-external:{username}").as_bytes());
    let slug = format!("ext-{}", &digest[..32]);
    Id::parse(&slug).expect("hex digest produces a valid id")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_csrf_rejects_mismatches() {
        let session = Session {
            user_id: Id::parse("alice").unwrap(),
            username: "alice".into(),
            role: Role::Viewer,
            csrf_token: "token-value".into(),
            created_at: 0,
            last_seen: 0,
            expires_at: 10,
            external: false,
        };
        assert!(verify_csrf(&session, "token-value"));
        assert!(!verify_csrf(&session, "token-valuE"));
        assert!(!verify_csrf(&session, ""));
        assert!(!verify_csrf(&session, "token"));
    }

    #[test]
    fn session_store_default_config() {
        let store = SessionStore::default();
        assert_eq!(store.count(), 0);
    }
}
