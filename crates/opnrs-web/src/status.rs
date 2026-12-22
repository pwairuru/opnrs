//! Runtime status collection for the dashboard, status pages and API.

use crate::metrics_parse::{
    parse_df_root, parse_load_averages, parse_vmstat_cpu, parse_vmstat_memory_mb,
};
use crate::state::AppState;
use opnrs_core::exec::{CommandExecutor, CommandSpec};
use opnrs_net::{parse_ifconfig, parse_rcctl_ls, parse_routes, InterfaceStatus, RouteEntry};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PfInfo {
    pub enabled: Option<bool>,
    pub current_entries: Option<u64>,
    #[serde(default)]
    pub half_open_tcp: Option<u64>,
    #[serde(default)]
    pub searches: Option<u64>,
    #[serde(default)]
    pub search_rate: Option<f64>,
    #[serde(default)]
    pub inserts: Option<u64>,
    #[serde(default)]
    pub removals: Option<u64>,
    /// Count of `state-limit` hits reported by `pfctl -s info`.
    #[serde(default)]
    pub state_limit: Option<u64>,
    /// Count of `src-limit` hits reported by `pfctl -s info`.
    #[serde(default)]
    pub src_limit: Option<u64>,
    /// Count of synproxy events reported by `pfctl -s info`.
    #[serde(default)]
    pub synproxy: Option<u64>,
}

/// Parse a pf counter line: total followed by an optional per-second rate.
fn parse_pf_counter(rest: &str) -> (Option<u64>, Option<f64>) {
    let mut tokens = rest.split_whitespace();
    let total = tokens.next().and_then(|t| t.parse::<u64>().ok());
    let rate = tokens
        .next()
        .and_then(|t| t.strip_suffix("/s"))
        .and_then(|t| t.parse::<f64>().ok())
        .filter(|v| v.is_finite());
    (total, rate)
}

/// Parse `pfctl -s info` output.
pub fn parse_pf_info(output: &str) -> PfInfo {
    let mut info = PfInfo::default();
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Status:") {
            let rest = rest.trim_start();
            if rest.starts_with("Enabled") {
                info.enabled = Some(true);
            } else if rest.starts_with("Disabled") {
                info.enabled = Some(false);
            }
        } else if let Some(rest) = trimmed.strip_prefix("current entries") {
            info.current_entries = parse_pf_counter(rest).0;
        } else if let Some(rest) = trimmed.strip_prefix("half-open tcp") {
            info.half_open_tcp = parse_pf_counter(rest).0;
        } else if let Some(rest) = trimmed.strip_prefix("searches") {
            let (total, rate) = parse_pf_counter(rest);
            info.searches = total;
            info.search_rate = rate;
        } else if let Some(rest) = trimmed.strip_prefix("inserts") {
            info.inserts = parse_pf_counter(rest).0;
        } else if let Some(rest) = trimmed.strip_prefix("removals") {
            info.removals = parse_pf_counter(rest).0;
        } else if let Some(rest) = trimmed.strip_prefix("state-limit") {
            info.state_limit = parse_pf_counter(rest).0;
        } else if let Some(rest) = trimmed.strip_prefix("src-limit") {
            info.src_limit = parse_pf_counter(rest).0;
        } else if let Some(rest) = trimmed.strip_prefix("synproxy") {
            info.synproxy = parse_pf_counter(rest).0;
        }
    }
    info
}

/// Load averages collected from `uptime`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LoadMetrics {
    pub one: f64,
    pub five: f64,
    pub fifteen: f64,
}

/// CPU utilization collected from `vmstat`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CpuMetrics {
    pub user_pct: f64,
    pub sys_pct: f64,
    pub idle_pct: f64,
}

impl CpuMetrics {
    pub fn busy_pct(&self) -> f64 {
        (self.user_pct + self.sys_pct).clamp(0.0, 100.0)
    }
}

/// Root filesystem usage collected from `df -h /`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DiskMetrics {
    pub mount: String,
    pub size: String,
    pub used: String,
    pub avail: String,
    pub percent: f64,
}

/// Lightweight host health metrics for the dashboard.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SystemMetrics {
    #[serde(default)]
    pub load: Option<LoadMetrics>,
    #[serde(default)]
    pub cpu: Option<CpuMetrics>,
    #[serde(default)]
    pub memory_used_mb: Option<f64>,
    #[serde(default)]
    pub memory_free_mb: Option<f64>,
    #[serde(default)]
    pub disk: Option<DiskMetrics>,
}

impl SystemMetrics {
    pub fn memory_total_mb(&self) -> Option<f64> {
        match (self.memory_used_mb, self.memory_free_mb) {
            (Some(used), Some(free)) if used + free > 0.0 => Some(used + free),
            _ => None,
        }
    }

    pub fn memory_used_pct(&self) -> Option<f64> {
        let used = self.memory_used_mb?;
        let total = self.memory_total_mb()?;
        Some((used / total * 100.0).clamp(0.0, 100.0))
    }
}

/// Cumulative per-interface byte counters from `netstat -i -b -n`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceTraffic {
    pub name: String,
    pub in_bytes: u64,
    pub out_bytes: u64,
}

/// Parse `netstat -i -b -n` output, using the `<Link>` row of each interface
/// (which carries the unique byte counters without per-address duplicates).
pub fn parse_netstat_bytes(output: &str) -> Vec<InterfaceTraffic> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if !(fields.len() == 5 || fields.len() == 6) || fields[2] != "<Link>" {
            continue;
        }
        let name = fields[0];
        if name == "Name" || !seen.insert(name.to_string()) {
            continue;
        }
        let n = fields.len();
        let (Ok(in_bytes), Ok(out_bytes)) =
            (fields[n - 2].parse::<u64>(), fields[n - 1].parse::<u64>())
        else {
            continue;
        };
        out.push(InterfaceTraffic {
            name: name.to_string(),
            in_bytes,
            out_bytes,
        });
    }
    out
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemStatus {
    pub hostname: String,
    pub domain: String,
    pub timezone: String,
    pub version: String,
    pub platform: String,
    pub daemon_uptime_secs: u64,
    pub interfaces: Vec<InterfaceStatus>,
    pub routes: Vec<RouteEntry>,
    pub services: Vec<String>,
    pub pf: PfInfo,
    pub traffic: Vec<InterfaceTraffic>,
    #[serde(default)]
    pub metrics: SystemMetrics,
    pub config_dirty: bool,
    pub validation_errors: usize,
    pub validation_warnings: usize,
    pub command_errors: Vec<String>,
    #[serde(default)]
    pub simulated: bool,
}

fn run(
    executor: &dyn CommandExecutor,
    spec: CommandSpec,
    errors: &mut Vec<String>,
) -> Option<String> {
    let command = spec.redacted();
    match executor.execute(&spec) {
        Ok(out) if out.success() => Some(out.stdout),
        Ok(out) => {
            tracing::debug!(
                command = %command,
                status = out.status,
                "status command failed"
            );
            errors.push(format!(
                "`{}` exited with status {}: {}",
                command,
                out.status,
                out.stderr.trim()
            ));
            None
        }
        Err(e) => {
            tracing::debug!(
                command = %command,
                error = %e,
                "status command could not run"
            );
            errors.push(format!("`{}` failed: {e}", command));
            None
        }
    }
}

fn query_enabled_services(state: &AppState) -> std::result::Result<Vec<String>, String> {
    let spec = CommandSpec::new("rcctl").args(["ls", "on"]);
    let command = spec.redacted();
    match state.executor.execute(&spec) {
        Ok(out) if out.success() => Ok(parse_rcctl_ls(&out.stdout)),
        Ok(out) => Err(format!(
            "`{}` exited with status {}: {}",
            command,
            out.status,
            out.stderr.trim()
        )),
        Err(e) => Err(format!("`{}` failed: {e}", command)),
    }
}

/// Refresh the cached `rcctl ls on` result. `rcctl ls on` can take many
/// seconds on slow hosts, so background refresh keeps requests off that path.
pub fn refresh_services_cache(state: &AppState) -> bool {
    refresh_services_cache_inner(state, 0)
}

/// Refresh the enabled-services cache only when it is missing or older than
/// `ttl_secs`. Double-checks under the refresh lock so concurrent callers do
/// not run the slow probe twice.
pub fn refresh_services_cache_if_stale(state: &AppState, ttl_secs: u64) -> bool {
    refresh_services_cache_inner(state, ttl_secs)
}

fn refresh_services_cache_inner(state: &AppState, ttl_secs: u64) -> bool {
    if ttl_secs > 0 && !state.services_cache_stale(ttl_secs) {
        return true;
    }
    let _guard = match state.services_refresh_lock.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if ttl_secs > 0 && !state.services_cache_stale(ttl_secs) {
        return true;
    }
    match query_enabled_services(state) {
        Ok(services) => {
            tracing::debug!(
                services = services.len(),
                "enabled services cache refreshed"
            );
            state.set_services_cache(services);
            true
        }
        Err(err) => {
            tracing::debug!(error = %err, "enabled services refresh failed");
            false
        }
    }
}

/// Rebuild the cached status snapshot for page and API handlers. Uses the
/// cached enabled-services list so only the fast status commands run; falls
/// back to the full collection when no cache exists yet.
pub fn refresh_status_snapshot(state: &AppState) -> SystemStatus {
    let status = match state.services_cache() {
        Some(services) => collect_status_with_services(state, services),
        None => {
            let services = {
                let _guard = match state.services_refresh_lock.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                if let Some(cached) = state.services_cache() {
                    Ok(cached)
                } else {
                    let refreshed = query_enabled_services(state);
                    if let Ok(services) = &refreshed {
                        state.set_services_cache(services.clone());
                    }
                    refreshed
                }
            };
            match services {
                Ok(services) => collect_status_with_services(state, services),
                Err(_) => collect_status(state),
            }
        }
    };
    if state.config_read(|c| c.monitoring.enabled) {
        let now = state.clock.now_unix();
        let _ = crate::monitor_runtime::record_status_metrics(state, &status, now);
    }
    state.store_status_snapshot(status.clone());
    status
}

/// Collect the complete live system status, including a fresh `rcctl ls on`
/// probe. This is the fallback used when no cached snapshot exists and by
/// scripts/tests that expect every status command to run.
pub fn collect_status(state: &AppState) -> SystemStatus {
    collect_status_impl(state, None)
}

/// Collect live system status while reusing a cached enabled-services list.
pub fn collect_status_with_services(state: &AppState, services: Vec<String>) -> SystemStatus {
    collect_status_impl(state, Some(services))
}

fn collect_status_impl(state: &AppState, cached_services: Option<Vec<String>>) -> SystemStatus {
    let cfg = state.config();
    let reg_report = state.validation_report();
    let mut status = SystemStatus {
        hostname: cfg.system.hostname.clone(),
        domain: cfg.system.domain.clone(),
        timezone: cfg.system.timezone.clone(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        platform: "unknown".into(),
        daemon_uptime_secs: state.clock.now_unix().saturating_sub(state.started_at),
        interfaces: Vec::new(),
        routes: Vec::new(),
        services: Vec::new(),
        pf: PfInfo::default(),
        traffic: Vec::new(),
        metrics: SystemMetrics::default(),
        config_dirty: state.is_dirty(),
        validation_errors: reg_report.error_count(),
        validation_warnings: reg_report.warning_count(),
        command_errors: Vec::new(),
        simulated: state.is_simulated(),
    };

    if let Some(out) = run(
        state.executor.as_ref(),
        CommandSpec::new("uname").args(["-sr"]),
        &mut status.command_errors,
    ) {
        let text = out.trim();
        if !text.is_empty() {
            status.platform = text.to_string();
        }
    }

    if let Some(out) = run(
        state.executor.as_ref(),
        CommandSpec::new("ifconfig").arg("-a"),
        &mut status.command_errors,
    ) {
        status.interfaces = parse_ifconfig(&out);
    }

    for family in ["-inet", "-inet6"] {
        if let Some(out) = run(
            state.executor.as_ref(),
            CommandSpec::new("route").args(["-n", "show", family]),
            &mut status.command_errors,
        ) {
            status.routes.extend(parse_routes(&out));
        }
    }

    if let Some(services) = cached_services {
        status.services = services;
    } else if let Some(out) = run(
        state.executor.as_ref(),
        CommandSpec::new("rcctl").args(["ls", "on"]),
        &mut status.command_errors,
    ) {
        let services = parse_rcctl_ls(&out);
        state.set_services_cache(services.clone());
        status.services = services;
    }

    // pfctl reports a non-zero exit when pf is disabled; interpret that as disabled.
    match state
        .executor
        .execute(&CommandSpec::new("pfctl").args(["-s", "info"]))
    {
        Ok(out) if out.success() => {
            status.pf = parse_pf_info(&out.stdout);
        }
        Ok(out) => {
            if out.stderr.to_ascii_lowercase().contains("not configured")
                || out.stderr.contains("No such file")
                || out
                    .stderr
                    .to_ascii_lowercase()
                    .contains("device not configured")
            {
                status.pf.enabled = Some(false);
            } else {
                tracing::debug!(
                    command = "pfctl -s info",
                    status = out.status,
                    "status command failed"
                );
                status.command_errors.push(format!(
                    "`pfctl -s info` exited with status {}: {}",
                    out.status,
                    out.stderr.trim()
                ));
            }
        }
        Err(e) => {
            tracing::debug!(
                command = "pfctl -s info",
                error = %e,
                "status command could not run"
            );
            status
                .command_errors
                .push(format!("`pfctl -s info` failed: {e}"));
        }
    }

    if let Some(out) = run(
        state.executor.as_ref(),
        CommandSpec::new("netstat").args(["-i", "-b", "-n"]),
        &mut status.command_errors,
    ) {
        status.traffic = parse_netstat_bytes(&out);
    }

    if let Some(out) = run(
        state.executor.as_ref(),
        CommandSpec::new("uptime"),
        &mut status.command_errors,
    ) {
        status.metrics.load = parse_load_averages(&out).map(|load| LoadMetrics {
            one: load.one,
            five: load.five,
            fifteen: load.fifteen,
        });
    }

    if let Some(out) = run(
        state.executor.as_ref(),
        CommandSpec::new("vmstat"),
        &mut status.command_errors,
    ) {
        status.metrics.cpu = parse_vmstat_cpu(&out).map(|cpu| CpuMetrics {
            user_pct: cpu.user_pct,
            sys_pct: cpu.sys_pct,
            idle_pct: cpu.idle_pct,
        });
        if let Some((used, free)) = parse_vmstat_memory_mb(&out) {
            status.metrics.memory_used_mb = Some(used);
            status.metrics.memory_free_mb = Some(free);
        }
    }

    if let Some(out) = run(
        state.executor.as_ref(),
        CommandSpec::new("df").args(["-h", "/"]),
        &mut status.command_errors,
    ) {
        status.metrics.disk = parse_df_root(&out).map(|disk| DiskMetrics {
            mount: disk.mount,
            size: disk.size,
            used: disk.used,
            avail: disk.avail,
            percent: disk.percent,
        });
    }

    if status.command_errors.is_empty() {
        if state.update_status_errors(&status.command_errors) {
            tracing::info!("status command errors cleared");
        }
    } else if state.update_status_errors(&status.command_errors) {
        tracing::warn!(
            errors = status.command_errors.len(),
            "status collection reported command errors"
        );
        for error in &status.command_errors {
            tracing::debug!(error = %error, "status command error detail");
        }
    } else {
        tracing::debug!(
            errors = status.command_errors.len(),
            "status collection still reporting command errors"
        );
    }

    state.record_metrics(&status);
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pf_info_enabled_and_entries() {
        let sample = "Status: Enabled for 3 days 04:05:06           Debug: Urgent\n\n\
State Table                          Total             Rate\n\
  current entries                       42\n\
  searches                             100          0.0/s\n";
        let info = parse_pf_info(sample);
        assert_eq!(info.enabled, Some(true));
        assert_eq!(info.current_entries, Some(42));
    }

    #[test]
    fn pf_info_disabled() {
        let info = parse_pf_info(
            "Status: Disabled                                Debug: none\n\nState Table ...\n",
        );
        assert_eq!(info.enabled, Some(false));
        assert_eq!(info.current_entries, None);
    }

    #[test]
    fn pf_info_parses_counter_rates_and_half_open() {
        let sample = "Status: Enabled for 1 days 12:00:20              Debug: err\n\n\
State Table                          Total             Rate\n\
  current entries                        41\n\
  half-open tcp                           2\n\
  searches                         2357287           18.2/s\n\
  inserts                             4565            0.0/s\n\
  removals                            4559            0.0/s\n\
Counters\n\
  state-limit                            4            0.0/s\n\
  src-limit                             11            0.0/s\n\
  synproxy                               7            0.0/s\n";
        let info = parse_pf_info(sample);
        assert_eq!(info.current_entries, Some(41));
        assert_eq!(info.half_open_tcp, Some(2));
        assert_eq!(info.searches, Some(2_357_287));
        assert_eq!(info.search_rate, Some(18.2));
        assert_eq!(info.inserts, Some(4565));
        assert_eq!(info.removals, Some(4559));
        assert_eq!(info.state_limit, Some(4));
        assert_eq!(info.src_limit, Some(11));
        assert_eq!(info.synproxy, Some(7));
    }

    #[test]
    fn memory_metrics_compute_usage_percent() {
        let metrics = SystemMetrics {
            memory_used_mb: Some(120.0),
            memory_free_mb: Some(392.0),
            ..SystemMetrics::default()
        };
        assert_eq!(metrics.memory_total_mb(), Some(512.0));
        assert_eq!(metrics.memory_used_pct(), Some(23.4375));
        assert_eq!(SystemMetrics::default().memory_used_pct(), None);
    }

    #[test]
    fn pf_info_empty_or_garbage() {
        assert_eq!(parse_pf_info(""), PfInfo::default());
        assert_eq!(
            parse_pf_info("nonsense\ncurrent entries lots\n").current_entries,
            None
        );
    }

    #[test]
    fn netstat_bytes_parses_link_rows_and_dedupes() {
        let sample = "Name    Mtu   Network     Address               Ibytes     Obytes\n\
lo0     32768 <Link>                                 0          0\n\
lo0     32768 127/8       127.0.0.1                  0          0\n\
em0     1500  <Link>      08:00:27:cc:9e:06   10273446     701500\n\
em0     1500  192.168.100 192.168.100.140     10273446     701500\n\
em1     1500  <Link>      aa:bb:cc:dd:ee:ff        123         456\n";
        let out = parse_netstat_bytes(sample);
        assert_eq!(out.len(), 3);
        assert_eq!(
            out[0],
            InterfaceTraffic {
                name: "lo0".into(),
                in_bytes: 0,
                out_bytes: 0
            }
        );
        assert_eq!(
            out[1],
            InterfaceTraffic {
                name: "em0".into(),
                in_bytes: 10_273_446,
                out_bytes: 701_500
            }
        );
        assert_eq!(
            out[2],
            InterfaceTraffic {
                name: "em1".into(),
                in_bytes: 123,
                out_bytes: 456
            }
        );
    }

    #[test]
    fn netstat_bytes_ignores_malformed_lines() {
        let sample = "Name Mtu Network Address Ibytes Obytes\n\nfoo\nem0 1500 <Link> aa:bb:cc:dd:ee:ff notanumber 5\nwg0 1420 <Link> aa:bb:cc:dd:ee:00 10 20\nwg1 1500 <Link> aa:bb:cc:dd:ee:01 10 20 extra\n";
        let out = parse_netstat_bytes(sample);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "wg0");
    }
}
