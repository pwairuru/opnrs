//! Parsers for monitoring metrics gathered from native OpenBSD commands.

/// Three load averages from `uptime` output.
#[derive(Debug, Clone, PartialEq)]
pub struct LoadAverages {
    pub one: f64,
    pub five: f64,
    pub fifteen: f64,
}

/// Parse all three load averages from `uptime` output.
///
/// Example: `11:10PM  up 1 day, 1:51, 2 users, load averages: 0.12, 0.18, 0.21`
pub fn parse_load_averages(uptime: &str) -> Option<LoadAverages> {
    let idx = uptime.find("load averages:")?;
    let rest = uptime[idx + "load averages:".len()..].trim();
    let mut values = rest
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0);
    let one = values.next()?;
    let five = values.next()?;
    let fifteen = values.next()?;
    Some(LoadAverages { one, five, fifteen })
}

/// Parse the 1-minute load average from `uptime` output.
///
/// Example: `11:10PM  up 1 day, 1:51, 2 users, load averages: 0.12, 0.18, 0.21`
pub fn parse_load1(uptime: &str) -> Option<f64> {
    parse_load_averages(uptime).map(|load| load.one)
}

/// CPU time percentages from the trailing `us sy id` columns of `vmstat`.
#[derive(Debug, Clone, PartialEq)]
pub struct CpuTimes {
    pub user_pct: f64,
    pub sys_pct: f64,
    pub idle_pct: f64,
}

impl CpuTimes {
    pub fn busy_pct(&self) -> f64 {
        (self.user_pct + self.sys_pct).clamp(0.0, 100.0)
    }
}

/// Parse CPU utilization from the first data row of `vmstat`.
///
/// OpenBSD prints `us sy id` as the last three columns of each data row.
pub fn parse_vmstat_cpu(vmstat: &str) -> Option<CpuTimes> {
    let mut saw_header = false;
    for line in vmstat.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if !saw_header {
            if cols.windows(3).any(|w| w == ["us", "sy", "id"]) {
                saw_header = true;
            }
            continue;
        }
        if cols.len() < 3 {
            continue;
        }
        let n = cols.len();
        let parse = |s: &str| s.parse::<f64>().ok().filter(|v| v.is_finite());
        let (Some(user_pct), Some(sys_pct), Some(idle_pct)) =
            (parse(cols[n - 3]), parse(cols[n - 2]), parse(cols[n - 1]))
        else {
            continue;
        };
        if user_pct < 0.0 || sys_pct < 0.0 || idle_pct < 0.0 {
            continue;
        }
        return Some(CpuTimes {
            user_pct,
            sys_pct,
            idle_pct,
        });
    }
    None
}

/// Root filesystem usage from `df -h /`.
#[derive(Debug, Clone, PartialEq)]
pub struct DiskUsageInfo {
    pub mount: String,
    pub size: String,
    pub used: String,
    pub avail: String,
    pub percent: f64,
}

/// Parse the root filesystem row from `df -h /` output.
///
/// Example: `/dev/wd0a  986M  246M  690M  27%  /`
pub fn parse_df_root(df: &str) -> Option<DiskUsageInfo> {
    for line in df.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let n = cols.len();
        let Ok(percent) = cols[n - 2].trim_end_matches('%').parse::<f64>() else {
            continue;
        };
        if !percent.is_finite() || !(0.0..=100.0).contains(&percent) {
            continue;
        }
        return Some(DiskUsageInfo {
            mount: cols[n - 1].to_string(),
            size: cols[n - 5].to_string(),
            used: cols[n - 4].to_string(),
            avail: cols[n - 3].to_string(),
            percent,
        });
    }
    None
}

/// Parse the first percentage capacity value for each mount from `df -h` output.
///
/// Returns `(mount_point, used_percent)` pairs. Examples:
/// `/dev/wd0a  986M  246M  690M  27%  /`
pub fn parse_df_usage(df: &str) -> Vec<(String, f64)> {
    let mut out = Vec::new();
    for line in df.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let pct = cols[cols.len() - 2].trim_end_matches('%');
        let Ok(value) = pct.parse::<f64>() else {
            continue;
        };
        if !value.is_finite() {
            continue;
        }
        let mount = cols[cols.len() - 1];
        out.push((mount.to_string(), value));
    }
    out
}

/// Parse `vmstat` memory usage in MiB from the `avm`/`fre` columns.
pub fn parse_vmstat_memory_mb(vmstat: &str) -> Option<(f64, f64)> {
    let mut lines = vmstat.lines().filter(|l| !l.trim().is_empty());
    let mut found_header = false;
    let mut line = None;
    for candidate in lines.by_ref() {
        if !found_header {
            if candidate.contains("avm") {
                found_header = true;
            }
            continue;
        }
        line = Some(candidate);
        break;
    }
    if !found_header {
        return None;
    }
    let line = line?;
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 4 {
        return None;
    }
    let parse_mb = |s: &str| -> Option<f64> {
        if let Some(v) = s.strip_suffix('M') {
            v.parse::<f64>().ok()
        } else if let Some(v) = s.strip_suffix('G') {
            v.parse::<f64>().ok().map(|g| g * 1024.0)
        } else if let Some(v) = s.strip_suffix('K') {
            v.parse::<f64>().ok().map(|k| k / 1024.0)
        } else {
            None
        }
    };
    Some((parse_mb(cols[2])?, parse_mb(cols[3])?))
}

/// Metric names written to the persistent store and Prometheus endpoint.
pub mod names {
    pub const PF_STATES: &str = "opnrs_pf_states";
    pub const IFACE_RX_BPS: &str = "opnrs_interface_rx_bytes_per_second";
    pub const IFACE_TX_BPS: &str = "opnrs_interface_tx_bytes_per_second";
    pub const IFACE_UP: &str = "opnrs_interface_up";
    pub const SERVICE_UP: &str = "opnrs_service_up";
    pub const LOAD1: &str = "opnrs_load1";
    pub const DISK_USED_PERCENT: &str = "opnrs_disk_used_percent";
    pub const MEM_AVAILABLE_MB: &str = "opnrs_memory_available_mb";
    pub const CONFIG_DIRTY: &str = "opnrs_config_dirty";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_load_average() {
        assert_eq!(
            parse_load1("11:10PM  up 1 day,  1:51, 2 users, load averages: 0.12, 0.18, 0.21\n"),
            Some(0.12)
        );
        assert_eq!(
            parse_load1("up 1 min, load averages: 1.50, 0.20, 0.10"),
            Some(1.50)
        );
        assert_eq!(parse_load1("nothing here"), None);
        assert_eq!(parse_load1("load averages: nan"), None);
    }

    #[test]
    fn parses_disk_usage() {
        let df = "Filesystem     Size    Used   Avail Capacity  Mounted on\n/dev/wd0a      986M    246M    690M    27%    /\n/dev/wd0k     16.9G    6.2G    9.9G    39%    /home\n";
        let usage = parse_df_usage(df);
        assert_eq!(
            usage,
            vec![("/".to_string(), 27.0), ("/home".to_string(), 39.0)]
        );
        assert!(parse_df_usage("").is_empty());
    }

    #[test]
    fn parses_all_load_averages() {
        let load = parse_load_averages(
            "11:10PM  up 1 day,  1:51, 2 users, load averages: 0.12, 0.18, 0.21\n",
        )
        .unwrap();
        assert_eq!(
            load,
            LoadAverages {
                one: 0.12,
                five: 0.18,
                fifteen: 0.21
            }
        );
        assert!(parse_load_averages("load averages: 0.12, 0.18").is_none());
        assert!(parse_load_averages("load averages: 0.12, nope, 0.21").is_none());
    }

    #[test]
    fn parses_vmstat_cpu_from_header_and_row() {
        let vm = " procs    memory       page                    disks    traps          cpu\n r   s   avm     fre  flt  re  pi  po  fr  sr wd0 cd0  int   sys   cs us sy id\n 0  12   120M    512M  100   0   0   0   0   0  10   0   50  1000  500  5 10 85\n";
        let cpu = parse_vmstat_cpu(vm).unwrap();
        assert_eq!(cpu.user_pct, 5.0);
        assert_eq!(cpu.sys_pct, 10.0);
        assert_eq!(cpu.idle_pct, 85.0);
        assert_eq!(cpu.busy_pct(), 15.0);
        assert!(parse_vmstat_cpu("bad input").is_none());
    }

    #[test]
    fn parses_df_root_row() {
        let df = "Filesystem     Size    Used   Avail Capacity  Mounted on\n/dev/wd0a      986M    246M    690M    27%    /\n";
        let info = parse_df_root(df).unwrap();
        assert_eq!(info.mount, "/");
        assert_eq!(info.size, "986M");
        assert_eq!(info.used, "246M");
        assert_eq!(info.avail, "690M");
        assert_eq!(info.percent, 27.0);
        assert!(parse_df_root("Filesystem Size Used Avail Capacity Mounted on\n").is_none());
    }

    #[test]
    fn parses_vmstat_memory() {
        let vm = " procs    memory       page                    disks    traps          cpu\n r   s   avm     fre  flt  re  pi  po  fr  sr wd0 cd0  int   sys   cs us sy id\n 0  12   120M    512M  100   0   0   0   0   0  10   0   50  1000  500  5 10 85\n";
        assert_eq!(parse_vmstat_memory_mb(vm), Some((120.0, 512.0)));
        assert_eq!(parse_vmstat_memory_mb("bad"), None);
    }
}
