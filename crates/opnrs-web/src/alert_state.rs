//! In-memory alert state machine with duration hysteresis and event history.
//!
//! The daemon evaluates configured alert rules against sampled metrics and
//! calls [`AlertState::evaluate`] for each rule/target series. An alert fires
//! when its condition remains true for at least `duration_secs`; it resolves
//! when the condition becomes false again.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

/// Maximum number of alert events retained in memory.
pub const MAX_ALERT_EVENTS: usize = 500;

/// One fired or resolved alert event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertEvent {
    pub id: u64,
    pub rule_id: String,
    pub rule_name: String,
    pub metric: String,
    pub target: String,
    pub value: f64,
    pub threshold: f64,
    pub severity: String,
    pub started_at: u64,
    pub resolved_at: Option<u64>,
    pub message: String,
}

/// Active or pending alert condition for one rule/target key.
#[derive(Debug, Clone, PartialEq)]
struct Pending {
    since: u64,
    firing_event_id: Option<u64>,
    last_value: f64,
}

/// Transition produced by one evaluation.
#[derive(Debug, Clone, PartialEq)]
pub enum AlertTransition {
    None,
    Fired(AlertEvent),
    Resolved(AlertEvent),
}

/// Alert evaluator state.
#[derive(Debug, Default)]
pub struct AlertState {
    pending: Mutex<HashMap<String, Pending>>,
    events: Mutex<VecDeque<AlertEvent>>,
    next_id: Mutex<u64>,
}

impl AlertState {
    pub fn new() -> Self {
        Self::default()
    }

    fn next_id(&self) -> u64 {
        let mut guard = self
            .next_id
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = guard.saturating_add(1);
        *guard
    }

    /// Evaluate one rule/target condition.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate(
        &self,
        rule_id: &str,
        rule_name: &str,
        metric: &str,
        target: &str,
        value: f64,
        threshold: f64,
        severity: &str,
        condition_true: bool,
        duration_secs: u64,
        now: u64,
        message: String,
    ) -> AlertTransition {
        let key = format!("{rule_id}|{metric}|{target}");
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if condition_true {
            let entry = pending.entry(key.clone()).or_insert_with(|| Pending {
                since: now,
                firing_event_id: None,
                last_value: value,
            });
            entry.last_value = value;
            if entry.firing_event_id.is_none() && now.saturating_sub(entry.since) >= duration_secs {
                let id = self.next_id();
                let event = AlertEvent {
                    id,
                    rule_id: rule_id.to_string(),
                    rule_name: rule_name.to_string(),
                    metric: metric.to_string(),
                    target: target.to_string(),
                    value,
                    threshold,
                    severity: severity.to_string(),
                    started_at: entry.since,
                    resolved_at: None,
                    message,
                };
                entry.firing_event_id = Some(id);
                drop(pending);
                self.push_event(event.clone());
                AlertTransition::Fired(event)
            } else {
                AlertTransition::None
            }
        } else if let Some(entry) = pending.get_mut(&key) {
            let firing = entry.firing_event_id.take();
            if let Some(id) = firing {
                let resolved = AlertEvent {
                    id,
                    rule_id: rule_id.to_string(),
                    rule_name: rule_name.to_string(),
                    metric: metric.to_string(),
                    target: target.to_string(),
                    value,
                    threshold,
                    severity: severity.to_string(),
                    started_at: entry.since,
                    resolved_at: Some(now),
                    message: format!("resolved: {}", rule_name),
                };
                pending.remove(&key);
                drop(pending);
                self.update_event_resolved(id, now, value);
                AlertTransition::Resolved(resolved)
            } else {
                pending.remove(&key);
                AlertTransition::None
            }
        } else {
            AlertTransition::None
        }
    }

    fn push_event(&self, event: AlertEvent) {
        let mut events = self
            .events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        events.push_back(event);
        while events.len() > MAX_ALERT_EVENTS {
            events.pop_front();
        }
    }

    fn update_event_resolved(&self, id: u64, now: u64, value: f64) {
        let mut events = self
            .events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(event) = events.iter_mut().find(|e| e.id == id) {
            event.resolved_at = Some(now);
            event.value = value;
        }
    }

    /// Recent alert events newest first.
    pub fn events(&self, limit: usize) -> Vec<AlertEvent> {
        let events = self
            .events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        events.iter().rev().take(limit.max(1)).cloned().collect()
    }

    /// Currently firing rule/target keys.
    pub fn active_count(&self) -> usize {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .filter(|p| p.firing_event_id.is_some())
            .count()
    }

    /// Remove pending state for rules that no longer exist.
    pub fn retain_rules(&self, rule_ids: &[String]) {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pending.retain(|key, _| {
            let rule = key.split('|').next().unwrap_or("");
            rule_ids.iter().any(|id| id == rule)
        });
    }

    /// Clear all pending conditions (events history is retained).
    pub fn reset_active(&self) {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }
}

/// Evaluate threshold condition helpers. High metrics fire at `value >= threshold`;
/// availability metrics fire at `value <= threshold`.
pub fn condition_true(high_is_bad: bool, value: f64, threshold: f64) -> bool {
    if high_is_bad {
        value >= threshold
    } else {
        value <= threshold
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fires_after_duration_and_resolves() {
        let state = AlertState::new();
        let eval = |value: f64, cond: bool, now: u64| {
            state.evaluate(
                "r1",
                "High states",
                "opnrs_pf_states",
                "",
                value,
                100.0,
                "critical",
                cond,
                30,
                now,
                "PF state table is high".into(),
            )
        };
        assert_eq!(eval(120.0, true, 100), AlertTransition::None);
        assert_eq!(eval(120.0, true, 129), AlertTransition::None);
        let fired = match eval(120.0, true, 130) {
            AlertTransition::Fired(e) => e,
            other => panic!("expected fired, got {other:?}"),
        };
        assert_eq!(fired.started_at, 100);
        assert_eq!(fired.value, 120.0);
        assert_eq!(state.active_count(), 1);
        // Still firing; no duplicate event.
        assert_eq!(eval(140.0, true, 200), AlertTransition::None);
        assert_eq!(state.events(10).len(), 1);
        // Resolves.
        let resolved = eval(50.0, false, 250);
        assert!(matches!(resolved, AlertTransition::Resolved(_)));
        assert_eq!(state.active_count(), 0);
        let events = state.events(10);
        assert_eq!(events[0].resolved_at, Some(250));
        // Flapping shorter than duration never fires.
        assert_eq!(eval(120.0, true, 300), AlertTransition::None);
        assert_eq!(eval(50.0, false, 310), AlertTransition::None);
        assert_eq!(state.events(10).len(), 1);
    }

    #[test]
    fn separate_targets_have_independent_state_and_retention() {
        let state = AlertState::new();
        state.evaluate(
            "r1",
            "iface down",
            "iface_up",
            "em0",
            0.0,
            0.0,
            "warning",
            true,
            0,
            1,
            "down".into(),
        );
        state.evaluate(
            "r2",
            "iface down",
            "iface_up",
            "em1",
            0.0,
            0.0,
            "warning",
            true,
            0,
            1,
            "down".into(),
        );
        assert_eq!(state.active_count(), 2);
        state.retain_rules(&["r2".to_string()]);
        assert_eq!(state.active_count(), 1);
        state.reset_active();
        assert_eq!(state.active_count(), 0);
        assert_eq!(state.events(10).len(), 2);
        assert!(condition_true(true, 10.0, 10.0));
        assert!(!condition_true(false, 1.0, 0.0));
        assert!(condition_true(false, 0.0, 0.0));
    }
}
