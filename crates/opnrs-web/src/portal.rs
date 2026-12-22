//! Captive portal session state.
//!
//! Pure in-memory session tracking; the web layer performs pf table updates
//! through the configured command executor and the daemon runs a periodic
//! expiry pass.

use opnrs_core::crypto::random_token;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

/// Active captive portal authorization for one client address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortalSession {
    pub id: String,
    pub ip: IpAddr,
    pub identity: String,
    #[serde(default)]
    pub voucher: Option<String>,
    pub started_at: u64,
    pub last_seen: u64,
    pub expires_at: u64,
    /// Maximum idle time between touches. `0` disables idle expiry for legacy
    /// deserialized sessions.
    #[serde(default)]
    pub idle_timeout_secs: u64,
}

/// Thread-safe portal session table keyed by session id and client address.
#[derive(Debug, Default)]
pub struct PortalState {
    sessions: Mutex<HashMap<String, PortalSession>>,
    /// Client addresses whose `pfctl -t opnrs_cp_authed -T delete` failed and
    /// must be retried until the table entry is really removed.
    pending_deletes: Mutex<Vec<IpAddr>>,
}

/// Result of expiring sessions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExpiredSessions {
    pub sessions: Vec<PortalSession>,
    pub removed_ips: Vec<IpAddr>,
}

impl PortalState {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, PortalSession>> {
        self.sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Create or replace authorization for a client address. An existing
    /// session for the same address is returned so the caller can refresh the
    /// pf table if needed.
    pub fn authorize(
        &self,
        ip: IpAddr,
        identity: String,
        voucher: Option<String>,
        now: u64,
        timeout_secs: u64,
    ) -> PortalSession {
        self.authorize_with_idle(ip, identity, voucher, now, timeout_secs, timeout_secs)
    }

    /// Create or replace authorization with separate absolute and idle
    /// timeouts.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_with_idle(
        &self,
        ip: IpAddr,
        identity: String,
        voucher: Option<String>,
        now: u64,
        timeout_secs: u64,
        idle_timeout_secs: u64,
    ) -> PortalSession {
        let timeout = timeout_secs.max(1);
        let session = PortalSession {
            id: random_token(12),
            ip,
            identity,
            voucher,
            started_at: now,
            last_seen: now,
            expires_at: now.saturating_add(timeout),
            idle_timeout_secs,
        };
        let mut sessions = self.lock();
        sessions.retain(|_, s| s.ip != ip);
        sessions.insert(session.id.clone(), session.clone());
        session
    }

    /// Atomically check the voucher client limit and insert a new session.
    /// Returns `None` without changing state when `max_clients` active
    /// sessions (other than an existing session for the same address) already
    /// use `voucher`.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_voucher_limited(
        &self,
        ip: IpAddr,
        identity: String,
        voucher: &str,
        max_clients: u8,
        now: u64,
        timeout_secs: u64,
        idle_timeout_secs: u64,
    ) -> Option<PortalSession> {
        let timeout = timeout_secs.max(1);
        let mut sessions = self.lock();
        let active = sessions
            .values()
            .filter(|s| {
                s.ip != ip && s.voucher.as_deref() == Some(voucher) && !session_expired(s, now)
            })
            .count();
        if active >= max_clients as usize {
            return None;
        }
        let session = PortalSession {
            id: random_token(12),
            ip,
            identity,
            voucher: Some(voucher.to_string()),
            started_at: now,
            last_seen: now,
            expires_at: now.saturating_add(timeout),
            idle_timeout_secs,
        };
        sessions.retain(|_, s| s.ip != ip);
        sessions.insert(session.id.clone(), session.clone());
        Some(session)
    }

    /// Whether any active session is tracked for `ip`.
    pub fn has_ip(&self, ip: IpAddr) -> bool {
        self.lock().values().any(|s| s.ip == ip)
    }

    /// Queue a PF table deletion that failed and must be retried.
    pub fn queue_pending_delete(&self, ip: IpAddr) {
        let mut pending = self
            .pending_deletes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !pending.contains(&ip) {
            pending.push(ip);
        }
    }

    /// Drain pending PF table deletions for a retry pass.
    pub fn take_pending_deletes(&self) -> Vec<IpAddr> {
        let mut pending = self
            .pending_deletes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::mem::take(&mut *pending)
    }

    /// Find the active session for a client address, refreshing `last_seen`.
    pub fn touch(&self, ip: IpAddr, now: u64) -> Option<PortalSession> {
        let mut sessions = self.lock();
        let expired_ids: Vec<String> = sessions
            .values()
            .filter(|s| s.ip == ip && session_expired(s, now))
            .map(|s| s.id.clone())
            .collect();
        for id in expired_ids {
            sessions.remove(&id);
        }
        for session in sessions.values_mut() {
            if session.ip == ip && !session_expired(session, now) {
                session.last_seen = now;
                return Some(session.clone());
            }
        }
        None
    }

    /// List all sessions sorted by start time then id.
    pub fn list(&self) -> Vec<PortalSession> {
        let mut out: Vec<PortalSession> = self.lock().values().cloned().collect();
        out.sort_by(|a, b| {
            a.started_at
                .cmp(&b.started_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        out
    }

    /// Number of active sessions using a voucher code.
    pub fn voucher_count(&self, voucher: &str, now: u64) -> usize {
        self.lock()
            .values()
            .filter(|s| s.expires_at > now && s.voucher.as_deref() == Some(voucher))
            .count()
    }

    /// Remove one session by id, returning it if present.
    pub fn remove(&self, id: &str) -> Option<PortalSession> {
        self.lock().remove(id)
    }

    /// Remove the session for a client address (portal logout).
    pub fn remove_ip(&self, ip: IpAddr) -> Option<PortalSession> {
        let mut sessions = self.lock();
        let id = sessions
            .iter()
            .find(|(_, s)| s.ip == ip)
            .map(|(id, _)| id.clone());
        id.and_then(|id| sessions.remove(&id))
    }

    /// Remove all sessions whose expiry has passed at `now`.
    pub fn expire(&self, now: u64) -> ExpiredSessions {
        let mut sessions = self.lock();
        let mut expired = Vec::new();
        let mut removed_ips = Vec::new();
        let ids: Vec<String> = sessions
            .iter()
            .filter(|(_, s)| session_expired(s, now))
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            if let Some(s) = sessions.remove(&id) {
                if !removed_ips.contains(&s.ip) {
                    removed_ips.push(s.ip);
                }
                expired.push(s);
            }
        }
        let remaining_ips: Vec<IpAddr> = sessions.values().map(|s| s.ip).collect();
        removed_ips.retain(|ip| !remaining_ips.contains(ip));
        ExpiredSessions {
            sessions: expired,
            removed_ips,
        }
    }

    /// Drop every session and return their distinct client addresses.
    pub fn clear(&self) -> Vec<IpAddr> {
        let mut sessions = self.lock();
        let mut ips = Vec::new();
        for (_, s) in sessions.drain() {
            if !ips.contains(&s.ip) {
                ips.push(s.ip);
            }
        }
        ips
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn session_expired(session: &PortalSession, now: u64) -> bool {
    session.expires_at <= now
        || (session.idle_timeout_secs > 0
            && now.saturating_sub(session.last_seen) > session.idle_timeout_secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
    }

    #[test]
    fn authorize_touch_list_and_replace_same_ip() {
        let state = PortalState::new();
        let s1 = state.authorize(ip(2), "guest".into(), None, 100, 60);
        assert_eq!(s1.expires_at, 160);
        assert_eq!(state.len(), 1);
        assert_eq!(state.touch(ip(2), 120).unwrap().last_seen, 120);
        let s2 = state.authorize(ip(2), "guest2".into(), None, 130, 30);
        assert_ne!(s2.id, s1.id);
        assert_eq!(state.len(), 1);
        assert_eq!(state.touch(ip(2), 140).unwrap().identity, "guest2");
        assert_eq!(state.list()[0].id, s2.id);
    }

    #[test]
    fn voucher_counts_and_expiry_cleanup() {
        let state = PortalState::new();
        state.authorize(ip(2), "v1".into(), Some("CODE".into()), 100, 10);
        state.authorize(ip(3), "v2".into(), Some("CODE".into()), 100, 50);
        state.authorize(ip(4), "click".into(), None, 100, 100);
        assert_eq!(state.voucher_count("CODE", 100), 2);
        let expired = state.expire(110);
        assert_eq!(expired.sessions.len(), 1);
        assert_eq!(expired.removed_ips, vec![ip(2)]);
        assert_eq!(state.len(), 2);
        assert_eq!(state.voucher_count("CODE", 110), 1);
        let expired = state.expire(1000);
        assert_eq!(expired.removed_ips.len(), 2);
        assert!(state.is_empty());
    }

    #[test]
    fn voucher_limit_is_atomic_across_threads() {
        use std::sync::Arc;
        let state = Arc::new(PortalState::new());
        let mut handles = Vec::new();
        for n in 0..8u8 {
            let state = state.clone();
            handles.push(std::thread::spawn(move || {
                state
                    .authorize_voucher_limited(
                        ip(10 + n),
                        "voucher:v".into(),
                        "CODE",
                        2,
                        100,
                        60,
                        60,
                    )
                    .is_some()
            }));
        }
        let mut admitted = 0usize;
        for handle in handles {
            if handle.join().unwrap() {
                admitted += 1;
            }
        }
        assert_eq!(admitted, 2);
        assert_eq!(state.len(), 2);
        assert_eq!(state.voucher_count("CODE", 100), 2);
    }

    #[test]
    fn remove_and_clear_return_client_addresses() {
        let state = PortalState::new();
        let s = state.authorize(ip(2), "a".into(), None, 10, 60);
        assert_eq!(state.remove(&s.id).unwrap().ip, ip(2));
        assert!(state.remove(&s.id).is_none());
        state.authorize(ip(3), "b".into(), None, 10, 60);
        state.authorize(ip(4), "c".into(), None, 10, 60);
        assert_eq!(state.clear().len(), 2);
        assert!(state.is_empty());
        assert!(state.remove_ip(ip(5)).is_none());
    }
}
