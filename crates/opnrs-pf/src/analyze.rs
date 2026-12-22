//! Conservative, deterministic shadowed-rule analysis.
//!
//! A rule `B` is reported as shadowed when an earlier enabled, unscheduled,
//! `quick` rule `A` with a deciding action (`pass`, `block`, `reject` — never
//! `match`) certainly matches every packet `B` could match. The analysis
//! never expands alias contents and never claims shadowing when TCP flags or
//! negation would make the claim unsound.
//!
//! Only enabled rules without a schedule participate. The report contains one
//! [`ShadowedRule`] per shadowed rule, in rule order, naming the first earlier
//! rule that shadows it.
//!
//! Analysis logs a summary with the number of considered rules and shadowed
//! rules. Rule contents and ids are not logged.

use crate::alias::parse_cidr;
use crate::model::{
    Action, AddressFamily, AddressSpec, Direction, Endpoint, FilterRule, FirewallConfig, PortSpec,
    Protocol,
};
use opnrs_core::Id;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// A filter rule made unreachable by an earlier `quick` rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ShadowedRule {
    /// Id of the unreachable (later) rule.
    pub rule_id: Id,
    /// Id of the earlier rule that shadows it.
    pub shadowed_by: Id,
}

/// Find rules shadowed by earlier quick rules.
///
/// The result is deterministic: rules are examined in configuration order and
/// each shadowed rule is reported once with the first earlier rule that
/// contains it. A rule with the same action as the earlier rule is still
/// reported because it is unreachable/redundant.
pub fn find_shadowed_rules(cfg: &FirewallConfig) -> Vec<ShadowedRule> {
    let considered: Vec<&FilterRule> = cfg
        .rules
        .iter()
        .filter(|rule| rule.enabled && rule.schedule.is_none())
        .collect();
    let mut out = Vec::new();
    for (i, later) in considered.iter().enumerate() {
        if let Some(earlier) = considered[..i]
            .iter()
            .find(|earlier| shadows(earlier, later))
        {
            out.push(ShadowedRule {
                rule_id: later.id.clone(),
                shadowed_by: earlier.id.clone(),
            });
        }
    }
    let considered_count = considered.len();
    let shadowed = out.len();
    if shadowed > 0 {
        tracing::info!(
            event = "pf.shadowed_rules",
            considered = considered_count,
            shadowed = shadowed,
            "shadowed filter rules detected"
        );
    } else {
        tracing::debug!(
            event = "pf.shadowed_rules",
            considered = considered_count,
            shadowed = shadowed,
            "no shadowed filter rules detected"
        );
    }
    out
}

/// Whether `a` certainly shadows `b`.
fn shadows(a: &FilterRule, b: &FilterRule) -> bool {
    if !a.quick || a.action == Action::Match {
        return false;
    }
    if a.interface != b.interface || a.rdomain != b.rdomain || a.rtable != b.rtable {
        return false;
    }
    if !direction_covers(a.direction, b.direction) {
        return false;
    }
    if !family_covers(a.family, b.family) {
        return false;
    }
    if !protocol_covers(a.protocol, b.protocol) {
        return false;
    }
    // TCP flag tests make the match sets incomparable unless we know both
    // rules ignore flags. Be conservative whenever either rule inspects them
    // and the earlier rule is TCP or TCP+UDP.
    if matches!(a.protocol, Protocol::Tcp | Protocol::TcpUdp)
        && (a.tcp_flags.is_some() || b.tcp_flags.is_some())
    {
        return false;
    }
    // An ICMP type restriction on A can only be covered by an identical type
    // on B; A without a type matches every ICMP type.
    if let Some(icmp_type) = &a.icmp_type {
        if b.icmp_type.as_deref() != Some(icmp_type.as_str()) {
            return false;
        }
    }
    endpoint_contains(&a.source, &b.source) && endpoint_contains(&a.destination, &b.destination)
}

fn direction_covers(a: Direction, b: Direction) -> bool {
    a == Direction::Any || a == b
}

fn family_covers(a: AddressFamily, b: AddressFamily) -> bool {
    a == AddressFamily::Any || a == b
}

fn protocol_covers(a: Protocol, b: Protocol) -> bool {
    a == Protocol::Any
        || a == b
        || (a == Protocol::TcpUdp && matches!(b, Protocol::Tcp | Protocol::Udp))
}

fn endpoint_contains(a: &Endpoint, b: &Endpoint) -> bool {
    address_contains(&a.address, a.negate, &b.address, b.negate) && port_contains(&a.port, &b.port)
}

/// Whether the traffic set selected by `(a, a_neg)` is a superset of the set
/// selected by `(b, b_neg)`.
///
/// * Non-negated `any` selects every address, including the subset selected
///   by a negated endpoint.
/// * Negated `any` selects nothing and never contains anything.
/// * A non-`any` negated address selects the complement of its inner address;
///   `!inner_a` contains `!inner_b` exactly when `inner_a` is a subset of
///   `inner_b` (reversed inner containment).
fn address_contains(a: &AddressSpec, a_neg: bool, b: &AddressSpec, b_neg: bool) -> bool {
    if matches!(a, AddressSpec::Any) {
        return !a_neg;
    }
    if matches!(b, AddressSpec::Any) {
        return false;
    }
    if a_neg != b_neg {
        return false;
    }
    if a_neg {
        inner_address_contains(b, a)
    } else {
        inner_address_contains(a, b)
    }
}

/// Containment between non-`any` addresses without negation.
fn inner_address_contains(a: &AddressSpec, b: &AddressSpec) -> bool {
    match (a, b) {
        (AddressSpec::Host(x), AddressSpec::Host(y)) => hosts_equal(x, y),
        (AddressSpec::Network(x), AddressSpec::Network(y)) => {
            match (parse_cidr(x), parse_cidr(y)) {
                (Some(nx), Some(ny)) => nx.contains(&ny),
                _ => x == y,
            }
        }
        (AddressSpec::Network(x), AddressSpec::Host(y)) => {
            match (parse_cidr(x), y.parse::<IpAddr>()) {
                (Some(nx), Ok(ip)) => nx.contains(&ip),
                _ => false,
            }
        }
        (AddressSpec::Alias(x), AddressSpec::Alias(y)) => x == y,
        (AddressSpec::Interface(x), AddressSpec::Interface(y)) => x == y,
        _ => false,
    }
}

fn hosts_equal(a: &str, b: &str) -> bool {
    match (a.parse::<IpAddr>(), b.parse::<IpAddr>()) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

/// Port-set containment. Alias port specs are only comparable when they name
/// the same alias; alias contents are never expanded.
fn port_contains(a: &PortSpec, b: &PortSpec) -> bool {
    match (a, b) {
        (PortSpec::Any, _) => true,
        (_, PortSpec::Any) => false,
        (PortSpec::Port(p), PortSpec::Port(q)) => p == q,
        (PortSpec::Port(p), PortSpec::Range(s, e)) => s == p && e == p,
        (PortSpec::Range(s, e), PortSpec::Port(q)) => s <= q && q <= e,
        (PortSpec::Range(s1, e1), PortSpec::Range(s2, e2)) => s1 <= s2 && e2 <= e1,
        (PortSpec::Alias(x), PortSpec::Alias(y)) => x == y,
        _ => false,
    }
}
