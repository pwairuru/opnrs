//! Multi-WAN gateway health state.
//!
//! Tracks per-gateway probe results with failure/success hysteresis and picks
//! the active member of failover groups. Rendering of pf `route-to` clauses is
//! done by the firewall plugin from these selections.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

/// Health counters for one gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayHealth {
    pub gateway: String,
    pub interface: String,
    pub address: IpAddr,
    pub healthy: bool,
    pub consecutive_failures: u32,
    pub consecutive_successes: u32,
    pub last_checked_at: u64,
    pub last_changed_at: u64,
}

impl GatewayHealth {
    fn new(gateway: &str, interface: &str, address: IpAddr, now: u64) -> Self {
        GatewayHealth {
            gateway: gateway.to_string(),
            interface: interface.to_string(),
            address,
            healthy: true,
            consecutive_failures: 0,
            consecutive_successes: 0,
            last_checked_at: now,
            last_changed_at: now,
        }
    }
}

/// Shared health state for configured gateways.
#[derive(Debug, Default)]
pub struct MultiWanState {
    gateways: Mutex<HashMap<String, GatewayHealth>>,
    last_probe: Mutex<HashMap<String, u64>>,
}

/// Result of recording one probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeUpdate {
    pub health: GatewayHealth,
    pub changed: bool,
}

impl MultiWanState {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, GatewayHealth>> {
        self.gateways
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Record a probe result for a gateway. A gateway starts healthy; it is
    /// marked down after `failures_threshold` consecutive failures and up
    /// again after `successes_threshold` consecutive successes.
    pub fn record_probe(
        &self,
        gateway: &str,
        interface: &str,
        address: IpAddr,
        ok: bool,
        thresholds: (u32, u32),
        now: u64,
    ) -> ProbeUpdate {
        let (failures_threshold, successes_threshold) = (thresholds.0.max(1), thresholds.1.max(1));
        let mut map = self.lock();
        let health = map
            .entry(gateway.to_string())
            .or_insert_with(|| GatewayHealth::new(gateway, interface, address, now));
        health.interface = interface.to_string();
        health.address = address;
        health.last_checked_at = now;
        let previously = health.healthy;
        if ok {
            health.consecutive_failures = 0;
            health.consecutive_successes = health.consecutive_successes.saturating_add(1);
            if !health.healthy && health.consecutive_successes >= successes_threshold {
                health.healthy = true;
            }
        } else {
            health.consecutive_successes = 0;
            health.consecutive_failures = health.consecutive_failures.saturating_add(1);
            if health.healthy && health.consecutive_failures >= failures_threshold {
                health.healthy = false;
            }
        }
        if health.healthy != previously {
            health.last_changed_at = now;
        }
        ProbeUpdate {
            health: health.clone(),
            changed: health.healthy != previously,
        }
    }

    /// Whether a probe for `key` is due now given `interval_secs`. Marks the
    /// probe time when due so concurrent ticks do not double-probe.
    pub fn probe_due(&self, key: &str, interval_secs: u32, now: u64) -> bool {
        let interval = u64::from(interval_secs.max(1));
        let mut last = self
            .last_probe
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match last.get(key).copied() {
            Some(previous) if now.saturating_sub(previous) < interval => false,
            _ => {
                last.insert(key.to_string(), now);
                true
            }
        }
    }

    /// Ensure a gateway entry exists (healthy) without probing yet.
    pub fn ensure(&self, gateway: &str, interface: &str, address: IpAddr, now: u64) {
        let mut map = self.lock();
        map.entry(gateway.to_string())
            .or_insert_with(|| GatewayHealth::new(gateway, interface, address, now));
    }

    /// Return health for all known gateways sorted by name.
    pub fn list(&self) -> Vec<GatewayHealth> {
        let mut out: Vec<GatewayHealth> = self.lock().values().cloned().collect();
        out.sort_by(|a, b| a.gateway.cmp(&b.gateway));
        out
    }

    /// Whether a gateway is currently healthy (unknown gateways default true).
    pub fn is_healthy(&self, gateway: &str) -> bool {
        self.lock().get(gateway).map(|h| h.healthy).unwrap_or(true)
    }

    /// Pick the active failover member: first healthy member in configured
    /// order, falling back to the first member when all are down.
    pub fn active_failover_member(&self, members: &[String]) -> Option<String> {
        if members.is_empty() {
            return None;
        }
        let map = self.lock();
        members
            .iter()
            .find(|name| map.get(*name).map(|h| h.healthy).unwrap_or(true))
            .cloned()
            .or_else(|| members.first().cloned())
    }

    /// Healthy members for a load-balance group, or all members if none are
    /// healthy.
    pub fn active_loadbalance_members(&self, members: &[String]) -> Vec<String> {
        let map = self.lock();
        let healthy: Vec<String> = members
            .iter()
            .filter(|name| map.get(*name).map(|h| h.healthy).unwrap_or(true))
            .cloned()
            .collect();
        if healthy.is_empty() {
            members.to_vec()
        } else {
            healthy
        }
    }

    pub fn clear(&self) {
        self.lock().clear();
        self.last_probe
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn gw_ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))
    }

    #[test]
    fn hysteresis_marks_down_and_up() {
        let state = MultiWanState::new();
        let (fails, succs) = (3, 2);
        for i in 0..2 {
            let u = state.record_probe("WAN1", "em1", gw_ip(1), false, (fails, succs), 10 + i);
            assert!(u.health.healthy);
            assert!(!u.changed);
        }
        let u = state.record_probe("WAN1", "em1", gw_ip(1), false, (fails, succs), 12);
        assert!(!u.health.healthy);
        assert!(u.changed);
        assert_eq!(u.health.last_changed_at, 12);
        // One success is not enough to recover.
        let u = state.record_probe("WAN1", "em1", gw_ip(1), true, (fails, succs), 13);
        assert!(!u.health.healthy);
        let u = state.record_probe("WAN1", "em1", gw_ip(1), true, (fails, succs), 14);
        assert!(u.health.healthy);
        assert!(u.changed);
        assert_eq!(u.health.consecutive_successes, 2);
    }

    #[test]
    fn failover_and_loadbalance_selection() {
        let state = MultiWanState::new();
        state.ensure("WAN1", "em1", gw_ip(1), 1);
        state.ensure("WAN2", "em2", gw_ip(2), 1);
        let members = vec!["WAN1".to_string(), "WAN2".to_string()];
        assert_eq!(
            state.active_failover_member(&members).as_deref(),
            Some("WAN1")
        );
        assert_eq!(state.active_loadbalance_members(&members), members);
        // Take WAN1 down.
        for i in 0..2 {
            state.record_probe("WAN1", "em1", gw_ip(1), false, (2, 1), 10 + i);
        }
        assert!(!state.is_healthy("WAN1"));
        assert_eq!(
            state.active_failover_member(&members).as_deref(),
            Some("WAN2")
        );
        assert_eq!(
            state.active_loadbalance_members(&members),
            vec!["WAN2".to_string()]
        );
        // Unknown gateway defaults healthy.
        assert!(state.is_healthy("UNKNOWN"));
        assert_eq!(state.active_failover_member(&[]), None);
        // All down falls back to first member.
        for i in 0..2 {
            state.record_probe("WAN2", "em2", gw_ip(2), false, (2, 1), 20 + i);
        }
        assert_eq!(
            state.active_failover_member(&members).as_deref(),
            Some("WAN1")
        );
        assert_eq!(state.active_loadbalance_members(&members), members);
        assert_eq!(state.list().len(), 2);
    }
}
