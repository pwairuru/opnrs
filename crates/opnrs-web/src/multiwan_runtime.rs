//! Multi-WAN probing and dynamic route-to reloads.

use crate::multiwan::GatewayHealth;
use crate::scheduler::current_schedule_time;
use crate::state::AppState;
use opnrs_config::Config;
use opnrs_core::exec::CommandSpec;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Build an OpenBSD ping/ping6 command for a gateway health check.
///
/// OpenBSD `ping` has no `-W` option; `-w` chooses the wait time in seconds.
/// IPv6 targets use `ping6`. When an interface or routing table is supplied the
/// probe is bound to it so secondary WAN checks do not travel over the primary
/// path.
pub fn health_ping_spec(target: std::net::IpAddr, timeout_ms: u32) -> CommandSpec {
    health_ping_spec_for(target, timeout_ms, None, None)
}

/// Build a health probe bound to a gateway interface and optional routing table.
pub fn health_ping_spec_for(
    target: std::net::IpAddr,
    timeout_ms: u32,
    interface: Option<&str>,
    rtable: Option<u8>,
) -> CommandSpec {
    let wait_secs = timeout_ms.div_ceil(1000).clamp(1, 60).to_string();
    let program = if target.is_ipv6() { "ping6" } else { "ping" };
    let mut args = vec![
        "-c".to_string(),
        "1".to_string(),
        "-w".to_string(),
        wait_secs,
    ];
    if let Some(interface) = interface.filter(|i| !i.is_empty()) {
        args.push("-I".to_string());
        args.push(interface.to_string());
    }
    args.push(target.to_string());
    if let Some(rtable) = rtable {
        let mut route_args = vec![
            "-T".to_string(),
            rtable.to_string(),
            "exec".to_string(),
            program.to_string(),
        ];
        route_args.extend(args);
        CommandSpec::new("route").args(route_args)
    } else {
        CommandSpec::new(program).args(args)
    }
}

/// Build the route target map using current health state.
pub fn routes_with_health(config: &Config, state: &AppState) -> BTreeMap<String, String> {
    let mut routes = BTreeMap::new();
    for gw in config.network.gateways.iter().filter(|g| g.enabled) {
        routes.insert(gw.name.clone(), gw.address.to_string());
        routes.insert(gw.id.to_string(), gw.address.to_string());
    }
    for group in config.network.gateway_groups.iter().filter(|g| g.enabled) {
        let names: Vec<String> = group.members.iter().map(|m| m.gateway.clone()).collect();
        let target = match group.mode {
            opnrs_net::GatewayGroupMode::Failover => state
                .multiwan
                .active_failover_member(&names)
                .and_then(|name| {
                    config
                        .network
                        .gateways
                        .iter()
                        .find(|g| g.enabled && (g.name == name || g.id.as_str() == name))
                        .map(|g| g.address.to_string())
                }),
            opnrs_net::GatewayGroupMode::LoadBalance => {
                let healthy = state.multiwan.active_loadbalance_members(&names);
                let mut parts = Vec::new();
                for member in healthy {
                    if let Some(gw) = config
                        .network
                        .gateways
                        .iter()
                        .find(|g| g.enabled && (g.name == member || g.id.as_str() == member))
                    {
                        let weight = group
                            .members
                            .iter()
                            .find(|m| m.gateway == member)
                            .and_then(|m| m.weight);
                        match weight {
                            Some(w) => parts.push(format!("{} weight {w}", gw.address)),
                            None => parts.push(gw.address.to_string()),
                        }
                    }
                }
                match parts.len() {
                    0 => None,
                    1 => Some(parts[0].clone()),
                    _ => Some(format!("{{ {} }}", parts.join(", "))),
                }
            }
        };
        if let Some(t) = target {
            routes.insert(group.name.clone(), t.clone());
            routes.insert(group.id.to_string(), t);
        }
    }
    routes
}

/// Probe every gateway referenced by enabled groups and reload the filter
/// anchor when a group's selected route changed. Returns the names of groups
/// whose selected route changed.
pub async fn run_health_tick(state: &Arc<AppState>, now: u64) -> Result<Vec<String>, String> {
    let config = state.applied_config();
    if !config.plugins.enabled.iter().any(|p| p == "multiwan") {
        return Ok(Vec::new());
    }
    if !config.plugins.enabled.iter().any(|p| p == "firewall") || !config.firewall.settings.enabled
    {
        return Ok(Vec::new());
    }
    let groups: Vec<_> = config
        .network
        .gateway_groups
        .iter()
        .filter(|g| g.enabled)
        .cloned()
        .collect();
    if groups.is_empty() {
        return Ok(Vec::new());
    }
    for group in &groups {
        for member in &group.members {
            let Some(gw) = config.network.gateways.iter().find(|g| {
                g.enabled && (g.name == member.gateway || g.id.as_str() == member.gateway)
            }) else {
                continue;
            };
            let probe_key = format!("{}:{}", group.id, gw.name);
            if !state
                .multiwan
                .probe_due(&probe_key, group.check_interval_secs, now)
            {
                continue;
            }
            state
                .multiwan
                .ensure(&gw.name, &gw.interface, gw.address, now);
            let targets: Vec<std::net::IpAddr> = if group.check_targets.is_empty() {
                vec![gw.address]
            } else {
                group.check_targets.clone()
            };
            // Probe every configured target; the gateway probe succeeds only
            // when all targets answer.
            let mut ok = true;
            for target in targets {
                let spec = health_ping_spec_for(
                    target,
                    group.check_timeout_ms,
                    Some(&gw.interface),
                    gw.rtable,
                );
                let st = state.clone();
                let one = tokio::task::spawn_blocking(move || st.executor.execute(&spec))
                    .await
                    .map_err(|e| format!("gateway probe task failed: {e}"))?
                    .map(|out| out.success())
                    .unwrap_or(false);
                ok &= one;
            }
            let update = state.multiwan.record_probe(
                &gw.name,
                &gw.interface,
                gw.address,
                ok,
                (group.failures_threshold, group.successes_threshold),
                now,
            );
            if update.changed {
                tracing::info!(
                    gateway = %gw.name,
                    healthy = update.health.healthy,
                    "gateway health state changed"
                );
            }
        }
    }
    let (day, minute) = current_schedule_time();
    let reloaded = crate::scheduler::reload_filter_anchor(state, day, minute).await?;
    if !reloaded {
        return Ok(Vec::new());
    }
    state.audit_event(
        "system",
        "multiwan.reload",
        "opnrs-filter",
        opnrs_core::AuditOutcome::Success,
    );
    tracing::info!("reloaded filter anchor after gateway health change");
    Ok(groups.into_iter().map(|g| g.name).collect())
}

/// Snapshot for the status API: health records plus selected routes.
pub fn status_snapshot(state: &AppState) -> serde_json::Value {
    let config = state.config();
    let health: Vec<GatewayHealth> = state.multiwan.list();
    let routes = routes_with_health(&config, state);
    let groups: Vec<serde_json::Value> = config
        .network
        .gateway_groups
        .iter()
        .map(|g| {
            serde_json::json!({
                "id": g.id.to_string(),
                "name": g.name,
                "mode": match g.mode {
                    opnrs_net::GatewayGroupMode::Failover => "failover",
                    opnrs_net::GatewayGroupMode::LoadBalance => "load_balance",
                },
                "enabled": g.enabled,
                "members": g.members.iter().map(|m| m.gateway.clone()).collect::<Vec<_>>(),
                "route_target": routes.get(&g.name),
            })
        })
        .collect();
    serde_json::json!({ "gateways": health, "groups": groups })
}

#[cfg(test)]
mod tests {
    use super::*;
    use opnrs_core::testing::MockExecutor;
    use opnrs_core::Id;
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    fn base_config() -> Config {
        let mut cfg = Config::default();
        cfg.network.interfaces.push(opnrs_net::Interface {
            name: "em1".into(),
            description: String::new(),
            enabled: true,
            ipv4: opnrs_net::Ipv4Config::static_address(Ipv4Addr::new(203, 0, 113, 2), 24),
            ipv6: opnrs_net::Ipv6Config::none(),
            mtu: None,
            rdomain: None,
            mpls: false,
        });
        cfg.network.interfaces.push(opnrs_net::Interface {
            name: "em2".into(),
            description: String::new(),
            enabled: true,
            ipv4: opnrs_net::Ipv4Config::static_address(Ipv4Addr::new(198, 51, 100, 2), 24),
            ipv6: opnrs_net::Ipv6Config::none(),
            mtu: None,
            rdomain: None,
            mpls: false,
        });
        cfg.network.gateways.push(opnrs_net::Gateway {
            id: Id::parse("gw1").unwrap(),
            name: "WAN1".into(),
            interface: "em1".into(),
            family: opnrs_net::NetFamily::Inet,
            address: std::net::IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            default_gateway: true,
            far: false,
            description: String::new(),
            enabled: true,
            rtable: None,
        });
        cfg.network.gateways.push(opnrs_net::Gateway {
            id: Id::parse("gw2").unwrap(),
            name: "WAN2".into(),
            interface: "em2".into(),
            family: opnrs_net::NetFamily::Inet,
            address: std::net::IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            default_gateway: false,
            far: false,
            description: String::new(),
            enabled: true,
            rtable: None,
        });
        cfg.network.gateway_groups.push(opnrs_net::GatewayGroup {
            id: Id::parse("grp1").unwrap(),
            name: "WAN_FAIL".into(),
            mode: opnrs_net::GatewayGroupMode::Failover,
            members: vec![
                opnrs_net::GatewayGroupMember {
                    gateway: "WAN1".into(),
                    weight: None,
                },
                opnrs_net::GatewayGroupMember {
                    gateway: "WAN2".into(),
                    weight: None,
                },
            ],
            check_targets: vec![std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))],
            check_interval_secs: 5,
            check_timeout_ms: 1000,
            failures_threshold: 2,
            successes_threshold: 1,
            enabled: true,
            description: String::new(),
        });
        cfg.firewall.rules.push(opnrs_pf::FilterRule {
            id: Id::parse("r-route").unwrap(),
            interface: "em1".into(),
            gateway: Some("WAN_FAIL".into()),
            label: "routed".into(),
            ..Default::default()
        });
        cfg
    }

    #[tokio::test]
    async fn failover_switches_route_to_second_gateway_and_reloads_anchor() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = base_config();
        let paths = crate::AppPaths::under(dir.path());
        let exec = Arc::new(MockExecutor::new());
        // First check: WAN1 ping fails, WAN2 succeeds (threshold 2 failures before down).
        exec.push_output(1, "", "timeout");
        exec.push_output(0, "pong", "");
        exec.push_output(0, "", "");
        // Second check: WAN1 fails again -> threshold reached -> failover.
        exec.push_output(1, "", "timeout");
        exec.push_output(0, "pong", "");
        exec.push_output(0, "", "");
        let registry = Arc::new(opnrs_plugins::PluginRegistry::with_builtins());
        let hasher = opnrs_auth::PasswordHasher::testing();
        let state = crate::state::AppState::new(
            cfg,
            paths,
            registry,
            exec.clone(),
            hasher,
            Arc::new(opnrs_auth::ManualClock::new(1_700_000_000)),
        )
        .unwrap();
        // Seed URL state etc not needed.
        let _ = run_health_tick(&state, 100).await.unwrap();
        assert!(state.multiwan.is_healthy("WAN1"));
        assert_eq!(
            exec.calls()
                .into_iter()
                .filter(|c| c.program == "pfctl")
                .count(),
            1
        );
        let changed = run_health_tick(&state, 110).await.unwrap();
        assert_eq!(changed, vec!["WAN_FAIL".to_string()]);
        assert!(!state.multiwan.is_healthy("WAN1"));
        let anchor =
            std::fs::read_to_string(dir.path().join("etc/opnrs/pf/opnrs-filter.anchor")).unwrap();
        assert!(anchor.contains("route-to 198.51.100.1"), "{anchor}");
        assert!(!anchor.contains("route-to 203.0.113.1"), "{anchor}");
        let pf_calls: Vec<_> = exec
            .calls()
            .into_iter()
            .filter(|c| c.program == "pfctl")
            .collect();
        assert_eq!(pf_calls.len(), 2);
        assert_eq!(pf_calls[1].args[1], "opnrs-filter");
        // Re-running with unchanged health does not reload again.
        exec.push_output(1, "", "timeout");
        exec.push_output(0, "pong", "");
        assert!(run_health_tick(&state, 120).await.unwrap().is_empty());
        assert_eq!(
            exec.calls()
                .into_iter()
                .filter(|c| c.program == "pfctl")
                .count(),
            2
        );
        let status = status_snapshot(&state);
        assert_eq!(status["groups"][0]["mode"], "failover");
        assert_eq!(status["groups"][0]["route_target"], "198.51.100.1");

        // A full apply also uses live gateway health instead of reverting to
        // the static first member.
        state.apply_config("test", false, None).unwrap();
        let anchor =
            std::fs::read_to_string(dir.path().join("etc/opnrs/pf/opnrs-filter.anchor")).unwrap();
        assert!(anchor.contains("route-to 198.51.100.1"), "{anchor}");
        assert!(!anchor.contains("route-to 203.0.113.1"), "{anchor}");
    }
    #[test]
    fn ping_specs_use_valid_openbsd_flags_and_ipv6_program() {
        let v4 = health_ping_spec("192.0.2.1".parse().unwrap(), 1500);
        assert_eq!(v4.program, "ping");
        assert_eq!(v4.args, vec!["-c", "1", "-w", "2", "192.0.2.1"]);
        let v6 = health_ping_spec("2001:db8::1".parse().unwrap(), 100);
        assert_eq!(v6.program, "ping6");
        assert_eq!(v6.args, vec!["-c", "1", "-w", "1", "2001:db8::1"]);
        let bound = health_ping_spec_for("192.0.2.1".parse().unwrap(), 999, Some("em2"), Some(7));
        assert_eq!(bound.program, "route");
        assert_eq!(
            bound.args,
            vec![
                "-T",
                "7",
                "exec",
                "ping",
                "-c",
                "1",
                "-w",
                "1",
                "-I",
                "em2",
                "192.0.2.1"
            ]
        );
        assert!(!health_ping_spec("192.0.2.1".parse().unwrap(), 1000)
            .args
            .contains(&"-W".to_string()));
    }

    #[tokio::test]
    async fn health_tick_honors_interval_and_probes_all_targets() {
        use opnrs_core::testing::MockExecutor;
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = base_config();
        cfg.network.gateway_groups[0].check_interval_secs = 10;
        cfg.network.gateway_groups[0].check_targets = vec![
            std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        ];
        let exec = Arc::new(MockExecutor::new());
        // Tick 1: WAN1 fails both targets once (threshold not reached); WAN2 ok.
        // The initial anchor load also runs once.
        for (status, stdout) in [(1, ""), (1, ""), (0, "pong"), (0, "pong"), (0, "")] {
            exec.push_output(status, stdout, "");
        }
        let state = crate::state::AppState::new(
            cfg,
            crate::AppPaths::under(dir.path()),
            Arc::new(opnrs_plugins::PluginRegistry::with_builtins()),
            exec.clone(),
            opnrs_auth::PasswordHasher::testing(),
            Arc::new(opnrs_auth::ManualClock::new(1_700_000_000)),
        )
        .unwrap();
        assert_eq!(
            run_health_tick(&state, 100).await.unwrap(),
            vec!["WAN_FAIL"]
        );
        assert_eq!(exec.call_count(), 5);
        let all_calls = exec.calls();
        let probe_calls: Vec<_> = all_calls.iter().filter(|c| c.program == "ping").collect();
        assert_eq!(probe_calls.len(), 4);
        assert!(probe_calls.iter().all(|c| c.program == "ping"));
        assert!(probe_calls
            .iter()
            .all(|c| c.args.contains(&"-w".to_string())));
        assert!(probe_calls
            .iter()
            .all(|c| !c.args.contains(&"-W".to_string())));
        assert!(probe_calls
            .iter()
            .any(|c| c.args.contains(&"192.0.2.1".to_string())));
        assert!(probe_calls
            .iter()
            .any(|c| c.args.contains(&"192.0.2.2".to_string())));
        assert!(probe_calls
            .iter()
            .all(|c| c.args.windows(2).any(|w| w == ["-I", "em1"])
                || c.args.windows(2).any(|w| w == ["-I", "em2"])));

        // Interval has not elapsed: no probes are issued.
        assert!(run_health_tick(&state, 105).await.unwrap().is_empty());
        assert_eq!(exec.call_count(), 5);

        // Tick 2 (due): WAN1 fails both targets again -> down; reload occurs.
        for (status, stdout) in [(1, ""), (1, ""), (0, "pong"), (0, "pong"), (0, "")] {
            exec.push_output(status, stdout, "");
        }
        let changed = run_health_tick(&state, 110).await.unwrap();
        assert_eq!(changed, vec!["WAN_FAIL".to_string()]);
        assert_eq!(exec.call_count(), 10);
        assert!(!state.multiwan.is_healthy("WAN1"));
        assert!(state.multiwan.is_healthy("WAN2"));
        assert_eq!(
            exec.calls().iter().filter(|c| c.program == "pfctl").count(),
            2
        );
    }
}
