//! Brute-force login limiter with sliding failure windows and lockouts.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use serde::{Deserialize, Serialize};

use crate::clock::{Clock, SystemClock};

/// Failure thresholds and capacity for [`LoginLimiter`].
///
/// `max_attempts` and `max_keys` are clamped to at least `1` by
/// [`LoginLimiter::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LoginLimiterConfig {
    pub max_attempts: u32,
    pub window_secs: u64,
    pub lockout_secs: u64,
    pub max_keys: usize,
}

impl Default for LoginLimiterConfig {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            window_secs: 300,
            lockout_secs: 900,
            max_keys: 4096,
        }
    }
}

#[derive(Debug, Clone)]
struct AttemptEntry {
    count: u32,
    first_failure_at: u64,
    locked_until: Option<u64>,
    order: u64,
}

#[derive(Debug, Default)]
struct Inner {
    entries: HashMap<String, AttemptEntry>,
    next_order: u64,
}

/// Tracks failed attempts per key (username, IP address, …) and locks keys
/// out for a configurable duration once the threshold is reached.
pub struct LoginLimiter {
    config: Mutex<LoginLimiterConfig>,
    clock: Arc<dyn Clock>,
    inner: Mutex<Inner>,
}

impl LoginLimiter {
    /// Create a limiter with the given config and clock. `max_attempts` and
    /// `max_keys` values of `0` are treated as `1`.
    pub fn new(config: LoginLimiterConfig, clock: Arc<dyn Clock>) -> Self {
        let config = LoginLimiterConfig {
            max_attempts: config.max_attempts.max(1),
            max_keys: config.max_keys.max(1),
            ..config
        };
        Self {
            config: Mutex::new(config),
            clock,
            inner: Mutex::new(Inner::default()),
        }
    }

    fn current_config(&self) -> LoginLimiterConfig {
        *self
            .config
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Update the live attempt threshold and lockout duration while keeping
    /// the capacity and failure window.
    pub fn update_policy(&self, max_attempts: u32, lockout_secs: u64) {
        let mut guard = self
            .config
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.max_attempts = max_attempts.max(1);
        guard.lockout_secs = lockout_secs;
    }

    /// Limiter with default config and [`SystemClock`].
    pub fn with_defaults() -> Self {
        Self::new(LoginLimiterConfig::default(), Arc::new(SystemClock))
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// If `key` is currently locked, return the seconds remaining until the
    /// lock expires (always `> 0`). Expired locks are cleaned up and yield
    /// `None`; an expired lock is logged at `info`.
    pub fn is_locked(&self, key: &str) -> Option<u64> {
        let now = self.clock.now_unix();
        let mut inner = self.lock();
        let locked_until = inner.entries.get(key).and_then(|entry| entry.locked_until);
        match locked_until {
            Some(until) if now < until => Some(until - now),
            Some(until) => {
                inner.entries.remove(key);
                tracing::info!(key = %log_key(key), expired_at = until, "login lockout expired");
                None
            }
            None => None,
        }
    }

    /// Record a failed attempt for `key`.
    ///
    /// Failures while already locked are ignored. Otherwise the count is reset
    /// if there is no entry or the first failure is older than `window_secs`;
    /// when the count reaches `max_attempts`, the key is locked for
    /// `lockout_secs` and the failure counter/window are reset. Reaching the
    /// threshold logs the key, attempt count and lockout duration at `warn`;
    /// ignored attempts while locked log at `trace`.
    pub fn record_failure(&self, key: &str) {
        let now = self.clock.now_unix();
        let config = self.current_config();
        let mut inner = self.lock();

        let needs_reset = match inner.entries.get(key) {
            None => true,
            Some(entry) => match entry.locked_until {
                Some(until) => {
                    if now < until {
                        // Already locked: ignore the attempt.
                        tracing::trace!(
                            key = %log_key(key),
                            remaining_secs = until - now,
                            "ignoring login failure while key is locked"
                        );
                        return;
                    }
                    // Lock expired: start a fresh window.
                    tracing::info!(
                        key = %log_key(key),
                        expired_at = until,
                        "login lockout expired; starting a fresh failure window"
                    );
                    true
                }
                None => now.saturating_sub(entry.first_failure_at) > config.window_secs,
            },
        };

        if needs_reset {
            let order = inner.next_order;
            inner.next_order = inner.next_order.wrapping_add(1);
            inner.entries.insert(
                key.to_string(),
                AttemptEntry {
                    count: 0,
                    first_failure_at: now,
                    locked_until: None,
                    order,
                },
            );
            evict_to_capacity(&mut inner, now, config.max_keys, key);
        }

        let max_attempts = config.max_attempts;
        let lockout_secs = config.lockout_secs;
        if let Some(entry) = inner.entries.get_mut(key) {
            entry.count = entry.count.saturating_add(1);
            if entry.count >= max_attempts {
                entry.locked_until = Some(now.saturating_add(lockout_secs));
                entry.count = 0;
                entry.first_failure_at = now;
                tracing::warn!(
                    key = %log_key(key),
                    attempts = max_attempts,
                    lockout_secs = lockout_secs,
                    "login key locked out after repeated failures"
                );
            }
        }
    }

    /// Clear all failure state for `key` (for example after a successful
    /// login). Removal of a lock logs the unlock at `info`; clearing plain
    /// failure counts logs at `debug`.
    pub fn record_success(&self, key: &str) {
        let removed = self.lock().entries.remove(key);
        if let Some(entry) = removed {
            let now = self.clock.now_unix();
            match entry.locked_until {
                Some(until) if now < until => {
                    tracing::info!(
                        key = %log_key(key),
                        remaining_secs = until - now,
                        "login lockout cleared after successful login"
                    );
                }
                Some(_) => {
                    tracing::debug!(key = %log_key(key), "cleared expired login lockout state");
                }
                None => {
                    tracing::debug!(key = %log_key(key), "cleared login failure state after successful login");
                }
            }
        }
    }

    /// Remaining attempts before `key` is locked. Returns `0` while locked and
    /// `max_attempts` for unknown, stale-window or expired-lock keys. An
    /// expired lock that is cleaned up here is logged at `info`.
    pub fn remaining_attempts(&self, key: &str) -> u32 {
        let now = self.clock.now_unix();
        let config = self.current_config();
        let max_attempts = config.max_attempts;
        let mut inner = self.lock();
        let (locked_until, first_failure_at, count) = match inner.entries.get(key) {
            Some(entry) => (entry.locked_until, entry.first_failure_at, entry.count),
            None => return max_attempts,
        };
        if let Some(until) = locked_until {
            if now < until {
                return 0;
            }
            inner.entries.remove(key);
            tracing::info!(key = %log_key(key), expired_at = until, "login lockout expired");
            return max_attempts;
        }
        if now.saturating_sub(first_failure_at) > config.window_secs {
            inner.entries.remove(key);
            return max_attempts;
        }
        max_attempts.saturating_sub(count)
    }

    /// Remove all state for `key` (alias of [`LoginLimiter::record_success`]).
    pub fn reset(&self, key: &str) {
        self.record_success(key);
    }
}

/// Prepare a limiter key for a log field. Control characters become `?` and
/// long values are truncated so attacker-supplied usernames cannot inject log
/// lines or inflate log records.
fn log_key(key: impl AsRef<str>) -> String {
    key.as_ref()
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(128)
        .collect()
}

fn is_locked_entry(entry: &AttemptEntry, now: u64) -> bool {
    matches!(entry.locked_until, Some(until) if now < until)
}

/// Evict unlocked entries with the lowest failure count (then oldest
/// `first_failure_at`, then insertion order) until the map fits `max_keys`.
/// `protected` is never evicted during the operation that inserted it; locked
/// entries are never evicted. Each evicted key is logged at `debug` with the
/// configured capacity.
fn evict_to_capacity(inner: &mut Inner, now: u64, max_keys: usize, protected: &str) {
    while inner.entries.len() > max_keys {
        // Prefer evicting entries with the lowest failure count so accounts
        // near their lockout threshold are not pushed out by a flood of
        // one-off random usernames.
        let victim = inner
            .entries
            .iter()
            .filter(|(key, entry)| key.as_str() != protected && !is_locked_entry(entry, now))
            .min_by_key(|(_, entry)| (entry.count, entry.first_failure_at, entry.order))
            .map(|(key, _)| key.clone());
        match victim {
            Some(key) => {
                inner.entries.remove(&key);
                tracing::debug!(
                    key = %log_key(key),
                    max_keys = max_keys,
                    "evicted login limiter entry at capacity"
                );
            }
            None => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use std::sync::Arc;

    #[test]
    fn locks_after_max_attempts() {
        let clock = ManualClock::new(0);
        let shared: Arc<dyn Clock> = Arc::new(clock.clone());
        let limiter = LoginLimiter::new(
            LoginLimiterConfig {
                max_attempts: 2,
                window_secs: 10,
                lockout_secs: 30,
                max_keys: 8,
            },
            shared,
        );
        limiter.record_failure("k");
        assert_eq!(limiter.is_locked("k"), None);
        limiter.record_failure("k");
        assert_eq!(limiter.is_locked("k"), Some(30));
        clock.advance(30);
        assert_eq!(limiter.is_locked("k"), None);
    }

    #[test]
    fn capacity_eviction_prefers_lowest_failure_count() {
        let clock = ManualClock::new(0);
        let shared: Arc<dyn Clock> = Arc::new(clock.clone());
        let limiter = LoginLimiter::new(
            LoginLimiterConfig {
                max_attempts: 6,
                window_secs: 60,
                lockout_secs: 30,
                max_keys: 2,
            },
            shared,
        );
        limiter.record_failure("target");
        limiter.record_failure("target");
        limiter.record_failure("target");
        limiter.record_failure("noise");
        // Inserting a third entry must evict the one-off key, not the older
        // target key that is close to its lockout threshold.
        limiter.record_failure("new");
        assert_eq!(limiter.remaining_attempts("target"), 3);
        assert_eq!(limiter.remaining_attempts("noise"), 6);
    }

    #[test]
    fn success_and_reset_clear_state() {
        let limiter = LoginLimiter::with_defaults();
        limiter.record_failure("k");
        assert_eq!(limiter.remaining_attempts("k"), 4);
        limiter.reset("k");
        assert_eq!(limiter.remaining_attempts("k"), 5);
    }
}
