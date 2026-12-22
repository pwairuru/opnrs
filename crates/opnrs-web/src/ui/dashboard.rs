//! Dashboard page with live status widgets, host health metrics and SVG charts.

use super::{common_for, render_template, Flash};
use crate::auth::AuthActor;
use crate::state::{AppState, MetricSample};
use crate::status::{collect_status, InterfaceTraffic, PfInfo, SystemMetrics};
use askama::Template;
use axum::extract::{Query, State};
use axum::response::Response;
use axum::Extension;
use chrono::{Local, TimeZone};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;

// Chart viewBox is 680 x 230. The plot area leaves room for Y labels on the
// left and time labels along the bottom. app.js mirrors these plot bounds
// when it rebuilds SVG tick marks from live payloads.
const CHART_W: f64 = 680.0;
const CHART_H: f64 = 230.0;
const PLOT_LEFT: f64 = 68.0;
const PLOT_RIGHT: f64 = 14.0;
const PLOT_TOP: f64 = 12.0;
const PLOT_BOTTOM: f64 = 32.0;
const PLOT_X_END: f64 = CHART_W - PLOT_RIGHT;
const PLOT_Y_BOTTOM: f64 = CHART_H - PLOT_BOTTOM;
const MAX_CHART_POINTS: usize = 40;

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate {
    common: super::PageCommon,
    firewall_enabled: bool,
    health_class: &'static str,
    health_title: String,
    health_detail: String,
    updated_at: String,
    tiles: Vec<MetricTile>,
    fqdn: String,
    platform: String,
    version: String,
    timezone: String,
    uptime: String,
    load_detail: String,
    cpu_detail: String,
    memory_detail: String,
    disk_detail: String,
    config_state: String,
    validation_summary: String,
    pf_status: String,
    pf_entries: String,
    pf_search_detail: String,
    pf_policy_detail: String,
    pf_rules_detail: String,
    pf_nat_detail: String,
    pf_limit_detail: String,
    interfaces: Vec<IfaceRow>,
    iface_up_count: usize,
    iface_total: usize,
    routes: Vec<RouteRow>,
    route_summary: String,
    default_gateways: Vec<GatewaySummary>,
    services: Vec<String>,
    service_count: usize,
    features: Vec<FeatureChip>,
    issues: Vec<String>,
    command_errors: Vec<String>,
    traffic_chart: TrafficChartView,
    pf_chart: PfChartView,
    iface_bars: Vec<IfaceBarView>,
}

struct IfaceRow {
    name: String,
    description: String,
    addresses: Vec<String>,
    link: String,
    link_class: &'static str,
    mtu: String,
    rx_human: String,
    tx_human: String,
    has_traffic: bool,
}

struct RouteRow {
    family: String,
    destination: String,
    gateway: String,
    interface: String,
    flags: String,
}

struct GatewaySummary {
    family: &'static str,
    gateway: String,
    interface: String,
    available: bool,
}

#[derive(Debug, Clone)]
struct MetricTile {
    key: &'static str,
    label: &'static str,
    value: String,
    detail: String,
    href: String,
    tone: &'static str,
    icon: &'static str,
    show_progress: bool,
    progress_pct: f64,
    progress_tone: &'static str,
}

#[derive(Debug, Clone)]
struct FeatureChip {
    name: &'static str,
    enabled: bool,
    href: &'static str,
    detail: String,
}

/// One tick mark on a chart axis. `pos` is in SVG viewBox coordinates;
/// `anchor` is used for X-axis labels (`start`, `middle` or `end`).
#[derive(Debug, Clone, Default, Serialize)]
pub struct ChartTick {
    pub label: String,
    pub pos: f64,
    pub anchor: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TrafficChartView {
    pub has_data: bool,
    pub rx_points: String,
    pub tx_points: String,
    pub max_label: String,
    pub rx_now: String,
    pub tx_now: String,
    pub sample_label: String,
    #[serde(default)]
    pub y_ticks: Vec<ChartTick>,
    #[serde(default)]
    pub x_ticks: Vec<ChartTick>,
    #[serde(default)]
    pub rx_last_x: f64,
    #[serde(default)]
    pub rx_last_y: f64,
    #[serde(default)]
    pub tx_last_x: f64,
    #[serde(default)]
    pub tx_last_y: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PfChartView {
    pub has_data: bool,
    pub points: String,
    pub current: String,
    pub max_label: String,
    pub sample_label: String,
    #[serde(default)]
    pub y_ticks: Vec<ChartTick>,
    #[serde(default)]
    pub x_ticks: Vec<ChartTick>,
    #[serde(default)]
    pub last_x: f64,
    #[serde(default)]
    pub last_y: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct IfaceBarView {
    pub name: String,
    pub rx_pct: f64,
    pub tx_pct: f64,
    pub rx_human: String,
    pub tx_human: String,
}

/// Payload polled by the dashboard to refresh charts without a page reload.
#[derive(Debug, Clone, Default, Serialize)]
pub struct LiveCharts {
    pub traffic_chart: TrafficChartView,
    pub pf_chart: PfChartView,
    pub iface_bars: Vec<IfaceBarView>,
}

/// Build live chart data from the shared metric history and cached status.
pub fn live_charts(state: &AppState) -> LiveCharts {
    let history = state.history();
    let traffic = state
        .status_snapshot()
        .map(|status| status.traffic)
        .unwrap_or_default();
    LiveCharts {
        traffic_chart: build_traffic_chart(&history),
        pf_chart: build_pf_chart(&history),
        iface_bars: build_iface_bars(&traffic),
    }
}

pub fn format_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hours = rem / 3600;
    let minutes = (rem % 3600) / 60;
    let seconds = rem % 60;
    if days > 0 {
        format!("{days}d {hours:02}:{minutes:02}:{seconds:02}")
    } else {
        format!("{hours:02}:{minutes:02}:{seconds:02}")
    }
}

/// Human readable byte count (binary units).
pub fn human_bytes(bytes: f64) -> String {
    if !bytes.is_finite() || bytes < 0.0 {
        return "0 B".into();
    }
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes;
    let mut idx = 0;
    while value >= 1024.0 && idx < UNITS.len() - 1 {
        value /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{:.0} {}", value, UNITS[idx])
    } else {
        format!("{:.1} {}", value, UNITS[idx])
    }
}

fn format_rate(bytes_per_sec: f64) -> String {
    format!("{}/s", human_bytes(bytes_per_sec))
}

fn format_count(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn format_pct(value: f64) -> String {
    if value.fract().abs() < 0.05 {
        format!("{value:.0}%")
    } else {
        format!("{value:.1}%")
    }
}

fn plot_width() -> f64 {
    PLOT_X_END - PLOT_LEFT
}

fn plot_height() -> f64 {
    PLOT_Y_BOTTOM - PLOT_TOP
}

fn y_for(value: f64, axis_max: f64) -> f64 {
    let frac = if axis_max > 0.0 {
        (value / axis_max).clamp(0.0, 1.0)
    } else {
        0.0
    };
    PLOT_Y_BOTTOM - frac * plot_height()
}

/// Map series values into the chart plot area. Returns the polyline points
/// and the last plotted `(x, y)` coordinate for the endpoint marker.
fn map_series(values: &[f64], axis_max: f64) -> (String, (f64, f64)) {
    let n = values.len();
    if n == 0 {
        return (String::new(), (PLOT_X_END, PLOT_Y_BOTTOM));
    }
    if n == 1 {
        let y = y_for(values[0], axis_max);
        return (
            format!("{PLOT_LEFT:.1},{y:.1} {PLOT_X_END:.1},{y:.1}"),
            (PLOT_X_END, y),
        );
    }
    let mut points = Vec::with_capacity(n);
    let mut last = (PLOT_X_END, PLOT_Y_BOTTOM);
    for (i, value) in values.iter().enumerate() {
        let x = PLOT_LEFT + i as f64 * plot_width() / (n - 1) as f64;
        let y = y_for(*value, axis_max);
        points.push(format!("{x:.1},{y:.1}"));
        last = (x, y);
    }
    (points.join(" "), last)
}

fn format_chart_time(unix: u64) -> String {
    Local
        .timestamp_opt(unix as i64, 0)
        .single()
        .map(|dt| dt.format("%H:%M:%S").to_string())
        .unwrap_or_else(|| "--:--:--".into())
}

fn x_ticks_for(times: &[u64]) -> Vec<ChartTick> {
    let n = times.len();
    if n == 0 {
        return Vec::new();
    }
    let tick = |idx: usize, pos: f64, anchor: &str| ChartTick {
        label: format_chart_time(times[idx]),
        pos,
        anchor: anchor.into(),
    };
    if n == 1 {
        return vec![tick(0, PLOT_LEFT + plot_width() / 2.0, "middle")];
    }
    if n == 2 {
        return vec![tick(0, PLOT_LEFT, "start"), tick(1, PLOT_X_END, "end")];
    }
    let mid = n / 2;
    let mid_x = PLOT_LEFT + mid as f64 * plot_width() / (n - 1) as f64;
    vec![
        tick(0, PLOT_LEFT, "start"),
        tick(mid, mid_x, "middle"),
        tick(n - 1, PLOT_X_END, "end"),
    ]
}

fn traffic_y_ticks(axis_max: f64) -> Vec<ChartTick> {
    (0..=4)
        .rev()
        .map(|i| {
            let value = axis_max * i as f64 / 4.0;
            ChartTick {
                label: format_rate(value),
                pos: y_for(value, axis_max),
                anchor: "end".into(),
            }
        })
        .collect()
}

fn pf_y_ticks(step: u64, axis_top: f64) -> Vec<ChartTick> {
    (0..=4)
        .rev()
        .map(|i| {
            let value = step * i;
            ChartTick {
                label: value.to_string(),
                pos: y_for(value as f64, axis_top),
                anchor: "end".into(),
            }
        })
        .collect()
}

/// Build the traffic rate chart (bytes/second) from metric history.
pub fn build_traffic_chart(samples: &[MetricSample]) -> TrafficChartView {
    let mut rx_rates = Vec::new();
    let mut tx_rates = Vec::new();
    let mut rate_times = Vec::new();
    for pair in samples.windows(2) {
        let (prev, cur) = (&pair[0], &pair[1]);
        let dt = cur.at.saturating_sub(prev.at);
        if dt == 0 {
            continue;
        }
        let rx_delta = if cur.rx_bytes >= prev.rx_bytes {
            cur.rx_bytes - prev.rx_bytes
        } else {
            cur.rx_bytes
        };
        let tx_delta = if cur.tx_bytes >= prev.tx_bytes {
            cur.tx_bytes - prev.tx_bytes
        } else {
            cur.tx_bytes
        };
        rx_rates.push(rx_delta as f64 / dt as f64);
        tx_rates.push(tx_delta as f64 / dt as f64);
        rate_times.push(cur.at);
    }
    if rx_rates.len() > MAX_CHART_POINTS {
        let skip = rx_rates.len() - MAX_CHART_POINTS;
        rx_rates.drain(..skip);
        tx_rates.drain(..skip);
        rate_times.drain(..skip);
    }
    let first = samples.first().map(|s| s.at).unwrap_or(0);
    let last = samples.last().map(|s| s.at).unwrap_or(0);
    let window = last.saturating_sub(first);
    if rx_rates.is_empty() {
        return TrafficChartView {
            has_data: false,
            rx_now: format_rate(0.0),
            tx_now: format_rate(0.0),
            max_label: format_rate(0.0),
            sample_label: format!("{} samples", samples.len()),
            ..TrafficChartView::default()
        };
    }
    let max = rx_rates
        .iter()
        .chain(tx_rates.iter())
        .cloned()
        .fold(0.0_f64, f64::max);
    let chart_max = if max > 0.0 { max * 1.1 } else { 1.0 };
    let rx_last = rx_rates.last().copied().unwrap_or(0.0);
    let tx_last = tx_rates.last().copied().unwrap_or(0.0);
    let (rx_points, (rx_x, rx_y)) = map_series(&rx_rates, chart_max);
    let (tx_points, (tx_x, tx_y)) = map_series(&tx_rates, chart_max);
    TrafficChartView {
        has_data: true,
        rx_points,
        tx_points,
        max_label: format_rate(max),
        rx_now: format_rate(rx_last),
        tx_now: format_rate(tx_last),
        sample_label: format!("{} samples over {}s", samples.len(), window),
        y_ticks: traffic_y_ticks(chart_max),
        x_ticks: x_ticks_for(&rate_times),
        rx_last_x: rx_x,
        rx_last_y: rx_y,
        tx_last_x: tx_x,
        tx_last_y: tx_y,
    }
}

/// Build the pf state table chart from metric history.
pub fn build_pf_chart(samples: &[MetricSample]) -> PfChartView {
    let mut pairs: Vec<(u64, f64)> = samples
        .iter()
        .filter_map(|s| s.pf_entries.map(|v| (s.at, v as f64)))
        .collect();
    if pairs.len() > MAX_CHART_POINTS {
        pairs.drain(..pairs.len() - MAX_CHART_POINTS);
    }
    let times: Vec<u64> = pairs.iter().map(|(at, _)| *at).collect();
    let values: Vec<f64> = pairs.iter().map(|(_, value)| *value).collect();
    let max = values.iter().cloned().fold(0.0_f64, f64::max);
    let current = values.last().copied().unwrap_or(0.0);
    let step = ((max / 4.0).ceil() as u64).max(1);
    let axis_top = (step * 4) as f64;
    let (points, (last_x, last_y)) = map_series(&values, axis_top);
    PfChartView {
        has_data: !values.is_empty(),
        points,
        current: format!("{:.0}", current),
        max_label: format!("{:.0}", max),
        sample_label: format!("{} samples", values.len()),
        y_ticks: pf_y_ticks(step, axis_top),
        x_ticks: x_ticks_for(&times),
        last_x,
        last_y,
    }
}

/// Build per-interface cumulative traffic bars.
pub fn build_iface_bars(traffic: &[InterfaceTraffic]) -> Vec<IfaceBarView> {
    let max = traffic
        .iter()
        .flat_map(|t| [t.in_bytes, t.out_bytes])
        .max()
        .unwrap_or(0);
    traffic
        .iter()
        .map(|t| {
            let pct = |v: u64| -> f64 {
                if max == 0 {
                    0.0
                } else {
                    ((v as f64 / max as f64) * 100.0).clamp(0.0, 100.0)
                }
            };
            IfaceBarView {
                name: t.name.clone(),
                rx_pct: pct(t.in_bytes),
                tx_pct: pct(t.out_bytes),
                rx_human: human_bytes(t.in_bytes as f64),
                tx_human: human_bytes(t.out_bytes as f64),
            }
        })
        .collect()
}

fn usage_tone(pct: f64) -> &'static str {
    if pct >= 90.0 {
        "danger"
    } else if pct >= 80.0 {
        "warn"
    } else {
        "ok"
    }
}

fn is_default_route(destination: &str) -> bool {
    matches!(destination, "default" | "0.0.0.0/0" | "::/0")
}

fn wireguard_counts(cfg: &opnrs_config::Config) -> (usize, usize) {
    let mut tunnels = 0;
    let mut peers = 0;
    for iface in cfg.wireguard.interfaces.iter().filter(|i| i.enabled) {
        tunnels += 1;
        peers += iface.peers.iter().filter(|p| p.enabled).count();
    }
    (tunnels, peers)
}

fn feature_chips(cfg: &opnrs_config::Config) -> Vec<FeatureChip> {
    let rad_ifaces = cfg.rad.interfaces.len();
    let wg = wireguard_counts(cfg);
    vec![
        FeatureChip {
            name: "Unbound DNS",
            enabled: cfg.dns.enabled,
            href: "/services/dns",
            detail: if cfg.dns.enabled {
                format!("port {}", cfg.dns.port)
            } else {
                "Disabled".into()
            },
        },
        FeatureChip {
            name: "DHCPv4",
            enabled: cfg.dhcp.enabled,
            href: "/services/dhcp",
            detail: if cfg.dhcp.enabled {
                let n = cfg.dhcp.interfaces.len();
                format!("{n} interface(s)")
            } else {
                "Disabled".into()
            },
        },
        FeatureChip {
            name: "NTP",
            enabled: cfg.ntp.enabled,
            href: "/services/ntp",
            detail: if cfg.ntp.enabled {
                format!("{} server(s)", cfg.ntp.servers.len())
            } else {
                "Disabled".into()
            },
        },
        FeatureChip {
            name: "Router Advertisements",
            enabled: cfg.rad.enabled,
            href: "/services/rad",
            detail: if cfg.rad.enabled {
                format!("{rad_ifaces} interface(s)")
            } else {
                "Disabled".into()
            },
        },
        FeatureChip {
            name: "WireGuard",
            enabled: cfg.wireguard.enabled,
            href: "/vpn/wireguard",
            detail: if cfg.wireguard.enabled {
                format!("{} tunnel(s), {} peer(s)", wg.0, wg.1)
            } else {
                "Disabled".into()
            },
        },
    ]
}

struct TileSummary<'a> {
    firewall_enabled: bool,
    pf: &'a PfInfo,
    metrics: &'a SystemMetrics,
    iface_up: usize,
    iface_total: usize,
    route_total: usize,
    service_count: usize,
    wireguard: (usize, usize),
}

fn build_metric_tiles(ctx: TileSummary<'_>) -> Vec<MetricTile> {
    let TileSummary {
        firewall_enabled,
        pf,
        metrics,
        iface_up,
        iface_total,
        route_total,
        service_count,
        wireguard: wg,
    } = ctx;
    let pf_status = match pf.enabled {
        Some(true) => "Enabled",
        Some(false) => "Disabled",
        None => "Unknown",
    };
    let pf_tone = match pf.enabled {
        Some(true) => "ok",
        Some(false) => "danger",
        None => "neutral",
    };
    let pf_detail = match pf.current_entries {
        Some(n) => format!("{} active state(s)", format_count(n)),
        None => "State table count unavailable".into(),
    };
    let firewall_href = if firewall_enabled {
        "/firewall/rules"
    } else {
        ""
    };

    let load_tile = match (metrics.load.as_ref(), metrics.cpu.as_ref()) {
        (Some(load), Some(cpu)) => MetricTile {
            key: "load",
            label: "System load",
            value: format!("{:.2}", load.one),
            detail: format!(
                "5m {:.2} · 15m {:.2} · CPU {:.0}% busy",
                load.five,
                load.fifteen,
                cpu.busy_pct()
            ),
            href: String::new(),
            tone: "neutral",
            icon: "activity",
            show_progress: false,
            progress_pct: 0.0,
            progress_tone: "ok",
        },
        (None, Some(cpu)) => MetricTile {
            key: "load",
            label: "System load",
            value: "—".into(),
            detail: format!("CPU {:.0}% busy", cpu.busy_pct()),
            href: String::new(),
            tone: "neutral",
            icon: "activity",
            show_progress: false,
            progress_pct: 0.0,
            progress_tone: "ok",
        },
        _ => MetricTile {
            key: "load",
            label: "System load",
            value: "—".into(),
            detail: "Load average unavailable".into(),
            href: String::new(),
            tone: "neutral",
            icon: "activity",
            show_progress: false,
            progress_pct: 0.0,
            progress_tone: "ok",
        },
    };

    let (mem_value, mem_detail, mem_pct, mem_has, mem_tone) = match (
        metrics.memory_used_pct(),
        metrics.memory_used_mb,
        metrics.memory_total_mb(),
    ) {
        (Some(pct), Some(used), Some(total)) => (
            format_pct(pct),
            format!(
                "{} used of {} total",
                human_bytes(used * 1024.0 * 1024.0),
                human_bytes(total * 1024.0 * 1024.0)
            ),
            pct,
            true,
            usage_tone(pct),
        ),
        _ => (
            "—".into(),
            "Memory metrics unavailable".into(),
            0.0,
            false,
            "neutral",
        ),
    };
    let memory_tile = MetricTile {
        key: "memory",
        label: "Memory",
        value: mem_value,
        detail: mem_detail,
        href: String::new(),
        tone: "neutral",
        icon: "server",
        show_progress: mem_has,
        progress_pct: mem_pct,
        progress_tone: mem_tone,
    };

    let (disk_value, disk_detail, disk_pct, disk_has, disk_tone) = match metrics.disk.as_ref() {
        Some(disk) => (
            format_pct(disk.percent),
            format!(
                "{} used of {} ({})",
                disk.used,
                disk.size,
                if disk.mount.is_empty() {
                    "/"
                } else {
                    &disk.mount
                }
            ),
            disk.percent,
            true,
            usage_tone(disk.percent),
        ),
        None => (
            "—".into(),
            "Disk usage unavailable".into(),
            0.0,
            false,
            "neutral",
        ),
    };
    let disk_tile = MetricTile {
        key: "disk",
        label: "Storage",
        value: disk_value,
        detail: disk_detail,
        href: String::new(),
        tone: "neutral",
        icon: "backup",
        show_progress: disk_has,
        progress_pct: disk_pct,
        progress_tone: disk_tone,
    };

    let iface_tone = if iface_total == 0 {
        "neutral"
    } else if iface_up == iface_total {
        "ok"
    } else if iface_up == 0 {
        "danger"
    } else {
        "warn"
    };
    let interfaces_tile = MetricTile {
        key: "interfaces",
        label: "Interfaces up",
        value: format!("{iface_up} / {iface_total}"),
        detail: format!(
            "{} route(s) in the routing table",
            format_count(route_total as u64)
        ),
        href: "/status/interfaces".into(),
        tone: iface_tone,
        icon: "network",
        show_progress: false,
        progress_pct: 0.0,
        progress_tone: iface_tone,
    };

    let services_detail = if wg.0 > 0 || wg.1 > 0 {
        format!("WireGuard: {} tunnel(s), {} peer(s)", wg.0, wg.1)
    } else {
        "rc.d services enabled".into()
    };
    let services_tile = MetricTile {
        key: "services",
        label: "Services",
        value: format!("{service_count} enabled"),
        detail: services_detail,
        href: "/status/services".into(),
        tone: "neutral",
        icon: "services",
        show_progress: false,
        progress_pct: 0.0,
        progress_tone: "ok",
    };

    vec![
        MetricTile {
            key: "firewall",
            label: "Firewall",
            value: pf_status.into(),
            detail: pf_detail,
            href: firewall_href.into(),
            tone: pf_tone,
            icon: "shield",
            show_progress: false,
            progress_pct: 0.0,
            progress_tone: pf_tone,
        },
        load_tile,
        memory_tile,
        disk_tile,
        interfaces_tile,
        services_tile,
    ]
}

pub async fn dashboard_page(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let flash = Flash::from_query(&q);
    let common = common_for(&state, &actor, "/", "Dashboard", flash.as_ref());
    let status = state
        .status_snapshot()
        .unwrap_or_else(|| collect_status(&state));
    let history = state.history();
    let cfg = state.config();
    let report = state.validation_report();

    let fqdn = cfg.system.fqdn();
    let uptime = format_uptime(status.daemon_uptime_secs);
    let iface_total = status.interfaces.len();
    let iface_up_count = status
        .interfaces
        .iter()
        .filter(|i| {
            i.status.as_deref() == Some("active")
                || (i.status.is_none() && i.flags.iter().any(|f| f == "UP"))
        })
        .count();
    let traffic_by_name: HashMap<&str, &InterfaceTraffic> = status
        .traffic
        .iter()
        .map(|t| (t.name.as_str(), t))
        .collect();
    let interfaces = status
        .interfaces
        .iter()
        .map(|i| {
            let addresses = i
                .addresses
                .iter()
                .map(|a| match a.prefix_len {
                    Some(p) => format!("{}/{}", a.address, p),
                    None => a.address.to_string(),
                })
                .collect();
            let link = i.status.clone().unwrap_or_else(|| "unknown".into());
            let link_class = if link == "active" {
                "status-ok"
            } else if link == "unknown" || link.is_empty() {
                "status-unknown"
            } else {
                "status-warn"
            };
            let traffic = traffic_by_name.get(i.name.as_str()).copied();
            IfaceRow {
                name: i.name.clone(),
                description: i.description.clone().unwrap_or_default(),
                addresses,
                link,
                link_class,
                mtu: i.mtu.map(|m| m.to_string()).unwrap_or_default(),
                rx_human: traffic
                    .map(|t| human_bytes(t.in_bytes as f64))
                    .unwrap_or_else(|| "—".into()),
                tx_human: traffic
                    .map(|t| human_bytes(t.out_bytes as f64))
                    .unwrap_or_else(|| "—".into()),
                has_traffic: traffic.is_some(),
            }
        })
        .collect::<Vec<_>>();

    let routes = status
        .routes
        .iter()
        .map(|r| RouteRow {
            family: match r.family {
                opnrs_net::NetFamily::Inet => "IPv4".into(),
                opnrs_net::NetFamily::Inet6 => "IPv6".into(),
            },
            destination: r.destination.clone(),
            gateway: r.gateway.clone(),
            interface: r.interface.clone().unwrap_or_default(),
            flags: r.flags.clone(),
        })
        .collect::<Vec<_>>();
    let routes4 = status
        .routes
        .iter()
        .filter(|r| r.family == opnrs_net::NetFamily::Inet)
        .count();
    let routes6 = status.routes.len().saturating_sub(routes4);
    let route_summary = format!(
        "{} route(s): {} IPv4, {} IPv6",
        status.routes.len(),
        routes4,
        routes6
    );
    let default_route = |family: opnrs_net::NetFamily| {
        status
            .routes
            .iter()
            .find(|r| r.family == family && is_default_route(&r.destination))
    };
    let default_gateways = vec![
        {
            let r4 = default_route(opnrs_net::NetFamily::Inet);
            GatewaySummary {
                family: "IPv4",
                gateway: r4
                    .map(|r| r.gateway.clone())
                    .unwrap_or_else(|| "No default route".into()),
                interface: r4.and_then(|r| r.interface.clone()).unwrap_or_default(),
                available: r4.is_some(),
            }
        },
        {
            let r6 = default_route(opnrs_net::NetFamily::Inet6);
            GatewaySummary {
                family: "IPv6",
                gateway: r6
                    .map(|r| r.gateway.clone())
                    .unwrap_or_else(|| "No default route".into()),
                interface: r6.and_then(|r| r.interface.clone()).unwrap_or_default(),
                available: r6.is_some(),
            }
        },
    ];

    let issues: Vec<String> = report
        .issues()
        .iter()
        .take(10)
        .map(|i| {
            let sev = match i.severity {
                opnrs_core::Severity::Error => "error",
                opnrs_core::Severity::Warning => "warning",
            };
            format!("[{sev}] {}: {}", i.path, i.message)
        })
        .collect();
    let pf_status = match status.pf.enabled {
        Some(true) => "Enabled".to_string(),
        Some(false) => "Disabled".to_string(),
        None => "Unknown".to_string(),
    };
    let pf_entries = status
        .pf
        .current_entries
        .map(|n| n.to_string())
        .unwrap_or_else(|| "—".into());
    let pf_search_detail = match status.pf.searches {
        Some(total) => {
            let total = format_count(total);
            match status.pf.search_rate {
                Some(rate) => format!("{total} total · {rate:.1}/s"),
                None => format!("{total} total"),
            }
        }
        None => "—".into(),
    };
    let pf_policy_detail = match cfg.firewall.settings.block_policy {
        opnrs_pf::BlockPolicy::Drop => "Drop (silent)".to_string(),
        opnrs_pf::BlockPolicy::Return => "Return (TCP RST / ICMP)".to_string(),
    };
    let pf_rules_enabled = cfg.firewall.rules.iter().filter(|r| r.enabled).count();
    let pf_rules_detail = format!(
        "{pf_rules_enabled} enabled of {} rule(s) · {} alias(es)",
        cfg.firewall.rules.len(),
        cfg.firewall.aliases.len()
    );
    let pf_nat_detail = format!(
        "{} port forward(s) · {} outbound · {} 1:1",
        cfg.nat.port_forwards.len(),
        cfg.nat.outbound.len(),
        cfg.nat.one_to_one.len()
    );
    let pf_limit_detail = match cfg.firewall.settings.limit_states {
        Some(limit) => format!("{} states (configured)", format_count(limit as u64)),
        None => "Not set (pf default)".into(),
    };

    let metrics = &status.metrics;
    let load_detail = match metrics.load.as_ref() {
        Some(load) => format!("{:.2} / {:.2} / {:.2}", load.one, load.five, load.fifteen),
        None => "—".into(),
    };
    let cpu_detail = match metrics.cpu.as_ref() {
        Some(cpu) => format!(
            "{:.0}% busy (user {:.0}%, sys {:.0}%, idle {:.0}%)",
            cpu.busy_pct(),
            cpu.user_pct,
            cpu.sys_pct,
            cpu.idle_pct
        ),
        None => "—".into(),
    };
    let memory_detail = match (
        metrics.memory_used_pct(),
        metrics.memory_used_mb,
        metrics.memory_total_mb(),
    ) {
        (Some(pct), Some(used), Some(total)) => format!(
            "{} used of {} ({})",
            human_bytes(used * 1024.0 * 1024.0),
            human_bytes(total * 1024.0 * 1024.0),
            format_pct(pct)
        ),
        _ => "—".into(),
    };
    let disk_detail = match metrics.disk.as_ref() {
        Some(disk) => format!(
            "{} used, {} available on {} ({})",
            disk.used,
            disk.avail,
            if disk.mount.is_empty() {
                "/"
            } else {
                &disk.mount
            },
            format_pct(disk.percent)
        ),
        None => "—".into(),
    };

    let wg = wireguard_counts(&cfg);
    let firewall_enabled = cfg.plugins.enabled.iter().any(|p| p == "firewall");
    let features = feature_chips(&cfg);
    let tiles = build_metric_tiles(TileSummary {
        firewall_enabled,
        pf: &status.pf,
        metrics,
        iface_up: iface_up_count,
        iface_total,
        route_total: status.routes.len(),
        service_count: status.services.len(),
        wireguard: wg,
    });

    let pf_ok = !firewall_enabled || status.pf.enabled == Some(true);
    let has_problem = !report.is_valid() || !status.command_errors.is_empty() || !pf_ok;
    let (health_class, health_title) = if has_problem {
        ("danger", "Attention required")
    } else if status.config_dirty {
        ("warn", "Pending configuration changes")
    } else if status.simulated {
        ("warn", "Simulation mode active")
    } else {
        ("ok", "Firewall operational")
    };
    let mut health_bits = vec![
        fqdn.clone(),
        status.platform.clone(),
        format!("{iface_up_count}/{iface_total} interfaces active"),
        format!("up {uptime}"),
    ];
    if !pf_ok {
        health_bits.push(format!("pf {pf_status}"));
    }
    if !report.is_valid() {
        health_bits.push(format!("{} config error(s)", report.error_count()));
    }
    if !status.command_errors.is_empty() {
        health_bits.push(format!(
            "{} status command(s) failed",
            status.command_errors.len()
        ));
    }
    if status.config_dirty && !has_problem {
        health_bits.push("configuration saved, apply pending".into());
    }
    if status.simulated && !has_problem && !status.config_dirty {
        health_bits.push("values are simulated".into());
    }
    let health_detail = health_bits.join(" · ");
    let updated_at = Local::now().format("%H:%M:%S").to_string();

    let traffic_chart = build_traffic_chart(&history);
    let pf_chart = build_pf_chart(&history);
    let iface_bars = build_iface_bars(&status.traffic);
    let tpl = DashboardTemplate {
        firewall_enabled,
        health_class,
        health_title: health_title.into(),
        health_detail,
        updated_at,
        tiles,
        fqdn,
        platform: status.platform.clone(),
        version: status.version.clone(),
        timezone: status.timezone.clone(),
        uptime,
        load_detail,
        cpu_detail,
        memory_detail,
        disk_detail,
        config_state: if status.config_dirty {
            "Pending apply".into()
        } else {
            "Applied".into()
        },
        validation_summary: if report.is_valid() {
            format!("OK ({} warning(s))", report.warning_count())
        } else {
            format!(
                "{} error(s), {} warning(s)",
                report.error_count(),
                report.warning_count()
            )
        },
        pf_status,
        pf_entries,
        pf_search_detail,
        pf_policy_detail,
        pf_rules_detail,
        pf_nat_detail,
        pf_limit_detail,
        interfaces,
        iface_up_count,
        iface_total,
        routes,
        route_summary,
        default_gateways,
        service_count: status.services.len(),
        services: status.services,
        features,
        issues,
        command_errors: status.command_errors,
        traffic_chart,
        pf_chart,
        iface_bars,
        common,
    };
    render_template(axum::http::StatusCode::OK, &tpl)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::InterfaceTraffic;

    fn sample(at: u64, rx: u64, tx: u64, pf: Option<u64>) -> MetricSample {
        MetricSample {
            at,
            pf_entries: pf,
            rx_bytes: rx,
            tx_bytes: tx,
            dirty: false,
        }
    }

    #[test]
    fn human_bytes_units() {
        assert_eq!(human_bytes(0.0), "0 B");
        assert_eq!(human_bytes(512.0), "512 B");
        assert_eq!(human_bytes(1024.0), "1.0 KiB");
        assert_eq!(human_bytes(1024.0 * 1024.0), "1.0 MiB");
        assert_eq!(human_bytes(1024.0 * 1024.0 * 1024.0), "1.0 GiB");
        assert_eq!(human_bytes(f64::NAN), "0 B");
    }

    #[test]
    fn format_count_groups_thousands() {
        assert_eq!(format_count(0), "0");
        assert_eq!(format_count(999), "999");
        assert_eq!(format_count(1_000), "1,000");
        assert_eq!(format_count(2_357_287), "2,357,287");
    }

    #[test]
    fn traffic_chart_needs_two_samples_and_computes_rates() {
        let single = build_traffic_chart(&[sample(10, 1000, 500, Some(1))]);
        assert!(!single.has_data);
        let samples = vec![
            sample(10, 1000, 500, Some(2)),
            sample(20, 3048, 1524, Some(3)),
            sample(30, 5096, 2548, Some(4)),
        ];
        let chart = build_traffic_chart(&samples);
        assert!(chart.has_data);
        assert_eq!(chart.rx_now, "205 B/s");
        assert_eq!(chart.tx_now, "102 B/s");
        assert_eq!(chart.rx_points.split(' ').count(), 2);
        assert!(chart.max_label.contains("/s"));
        assert_eq!(chart.sample_label, "3 samples over 20s");
        assert_eq!(chart.y_ticks.len(), 5);
        assert!(chart.y_ticks.first().unwrap().label.ends_with("/s"));
        assert_eq!(chart.y_ticks.last().unwrap().label, "0 B/s");
        assert_eq!(chart.x_ticks.len(), 2);
        assert!(chart.x_ticks.iter().all(|t| t.label.len() == 8));
        assert!(chart.y_ticks.iter().all(|t| t.label.ends_with("/s")));
    }

    #[test]
    fn traffic_chart_handles_counter_reset() {
        let samples = vec![sample(0, 10_000, 10_000, None), sample(10, 100, 200, None)];
        let chart = build_traffic_chart(&samples);
        assert!(chart.has_data);
        // Counter reset treats the new counter as the delta.
        assert_eq!(chart.rx_now, "10 B/s");
        assert_eq!(chart.x_ticks.len(), 1);
        assert_eq!(chart.x_ticks[0].anchor, "middle");
    }

    #[test]
    fn pf_chart_only_uses_numeric_samples_and_labels_axes() {
        let samples = vec![
            sample(0, 0, 0, Some(10)),
            sample(10, 0, 0, None),
            sample(20, 0, 0, Some(20)),
        ];
        let chart = build_pf_chart(&samples);
        assert!(chart.has_data);
        assert_eq!(chart.current, "20");
        assert_eq!(chart.max_label, "20");
        assert_eq!(chart.y_ticks.len(), 5);
        assert_eq!(chart.y_ticks.first().unwrap().label, "20");
        assert_eq!(chart.y_ticks.last().unwrap().label, "0");
        assert_eq!(chart.x_ticks.len(), 2);
        assert!(chart.points.split(' ').count() == 2);
    }

    #[test]
    fn iface_bars_scale_relative_to_max() {
        let bars = build_iface_bars(&[
            InterfaceTraffic {
                name: "em0".into(),
                in_bytes: 1000,
                out_bytes: 500,
            },
            InterfaceTraffic {
                name: "em1".into(),
                in_bytes: 0,
                out_bytes: 0,
            },
        ]);
        assert_eq!(bars.len(), 2);
        assert_eq!(bars[0].rx_pct, 100.0);
        assert_eq!(bars[0].tx_pct, 50.0);
        assert_eq!(bars[1].rx_pct, 0.0);
        assert_eq!(bars[0].rx_human, "1000 B");
    }

    #[test]
    fn points_stay_inside_the_plot_area() {
        let samples = vec![
            sample(0, 0, 0, Some(10)),
            sample(10, 5000, 100, Some(30)),
            sample(20, 9000, 700, Some(20)),
        ];
        let traffic = build_traffic_chart(&samples);
        let pf = build_pf_chart(&samples);
        for polyline in [&traffic.rx_points, &traffic.tx_points, &pf.points] {
            for pair in polyline.split(' ') {
                let (x, y) = pair.split_once(',').unwrap();
                let x: f64 = x.parse().unwrap();
                let y: f64 = y.parse().unwrap();
                assert!((PLOT_LEFT..=PLOT_X_END).contains(&x), "x={x}");
                assert!((PLOT_TOP..=PLOT_Y_BOTTOM).contains(&y), "y={y}");
            }
        }
    }

    #[test]
    fn usage_tone_thresholds() {
        assert_eq!(usage_tone(27.0), "ok");
        assert_eq!(usage_tone(80.0), "warn");
        assert_eq!(usage_tone(90.0), "danger");
    }
}
