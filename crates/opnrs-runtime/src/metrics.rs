//! Persistent, non-RRD time-series store.
//!
//! Samples are appended as JSON lines to one file per UTC day
//! (`<root>/YYYY-MM-DD.jsonl`). Files are opened with `O_APPEND` and mode
//! `0600`, one sample per line, so concurrent appenders do not interleave
//! partial lines under normal filesystem semantics.
//!
//! Queries read only the day files overlapping the requested range, filter by
//! metric name, labels and timestamp, sort by timestamp and downsample by
//! averaging into time buckets per label series when more than `max_points`
//! samples match. The Prometheus renderer emits a gauge per series using the
//! last sample in the requested window.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};

use crate::{Result, RuntimeError};

const MAX_NAME_LEN: usize = 200;
const MAX_LABEL_KEY_LEN: usize = 128;
const MAX_LABEL_VALUE_LEN: usize = 1024;
const MAX_LABELS: usize = 64;
const MAX_DAY_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_METRIC_LINE_BYTES: usize = 256 * 1024;
const MAX_DAY_FILE_LINES: usize = 250_000;
const MAX_QUERY_POINTS: usize = 500_000;

/// A single metric sample.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricPoint {
    /// Unix timestamp in seconds.
    pub timestamp: u64,
    /// Metric name. Restricted to `[A-Za-z_][A-Za-z0-9_.:-]*` up to 200 chars.
    pub name: String,
    /// Label set. Keys match `[A-Za-z_][A-Za-z0-9_]*`; values are printable
    /// UTF-8 without control characters.
    pub labels: BTreeMap<String, String>,
    /// Sample value. Must be finite.
    pub value: f64,
}

/// File-backed metric store rooted at a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricsStore {
    /// Directory containing the `YYYY-MM-DD.jsonl` day files.
    pub root: PathBuf,
}

impl MetricsStore {
    /// Create a store handle rooted at `root`. The directory is created
    /// lazily on the first append.
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
        }
    }

    /// Root directory of this store.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn ensure_root(&self) -> Result<()> {
        match fs::symlink_metadata(&self.root) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(RuntimeError::invalid(
                        "metrics root must be a real directory, not a symlink",
                    ));
                }
                enforce_private_dir_mode(&self.root)?;
                Ok(())
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                builder.recursive(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                builder.create(&self.root).map_err(RuntimeError::Io)?;
                let meta = fs::symlink_metadata(&self.root).map_err(RuntimeError::Io)?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(RuntimeError::invalid(
                        "metrics root must be a real directory, not a symlink",
                    ));
                }
                enforce_private_dir_mode(&self.root)?;
                Ok(())
            }
            Err(e) => Err(RuntimeError::Io(e)),
        }
    }

    /// Append one sample to the day file for its UTC timestamp.
    ///
    /// Rejects non-finite values, invalid metric names, invalid label keys or
    /// values, and timestamps outside the representable UTC date range.
    pub fn append(&self, point: &MetricPoint) -> Result<()> {
        validate_point(point)?;
        let day = day_string(point.timestamp)?;
        self.ensure_root()?;
        let path = self.root.join(format!("{day}.jsonl"));
        let mut line = serde_json::to_vec(point)?;
        line.push(b'\n');

        let mut file = open_append_0600(&path)?;
        file.write_all(&line).map_err(RuntimeError::Io)?;
        tracing::trace!(metric = %point.name, day = %day, "appended metric sample");
        Ok(())
    }

    fn day_files(&self) -> Result<Vec<(NaiveDate, PathBuf)>> {
        match fs::symlink_metadata(&self.root) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(RuntimeError::invalid(
                        "metrics root must be a real directory, not a symlink",
                    ));
                }
                enforce_private_dir_mode(&self.root)?;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(RuntimeError::Io(e)),
        }
        let entries = fs::read_dir(&self.root).map_err(RuntimeError::Io)?;
        let mut files = Vec::new();
        for entry in entries {
            let entry = entry.map_err(RuntimeError::Io)?;
            let file_name = entry.file_name();
            let Some(file_name) = file_name.to_str() else {
                continue;
            };
            let Some(stem) = file_name.strip_suffix(".jsonl") else {
                continue;
            };
            let Ok(date) = NaiveDate::parse_from_str(stem, "%Y-%m-%d") else {
                continue;
            };
            if date.format("%Y-%m-%d").to_string() != stem {
                continue;
            }
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(RuntimeError::Io(e)),
            };
            if meta.file_type().is_symlink() {
                return Err(RuntimeError::invalid(
                    "metrics day file must be a regular file, not a symlink",
                ));
            }
            if !meta.file_type().is_file() {
                continue;
            }
            files.push((date, path));
        }
        files.sort_by_key(|a| a.0);
        Ok(files)
    }

    fn scan_points(
        &self,
        name: Option<&str>,
        from: u64,
        to: u64,
        label_filter: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<MetricPoint>> {
        if from > to {
            return Ok(Vec::new());
        }
        let max_representable = i64::MAX as u64;
        if from > max_representable {
            return Ok(Vec::new());
        }
        let from_date = date_of(from)?;
        let to_date = date_of(to.min(max_representable))?;
        let mut points = Vec::new();
        let mut skipped_total = 0usize;
        for (date, path) in self.day_files()? {
            if date < from_date || date > to_date {
                continue;
            }
            let (day_points, skipped) = read_day_points(&path)?;
            for point in day_points {
                if point.timestamp < from || point.timestamp > to {
                    continue;
                }
                if let Some(expected) = name {
                    if point.name != expected {
                        continue;
                    }
                }
                if let Some(filter) = label_filter {
                    if !filter.iter().all(|(k, v)| point.labels.get(k) == Some(v)) {
                        continue;
                    }
                }
                if points.len() >= MAX_QUERY_POINTS {
                    return Err(limit_error(
                        "metric query matched too many samples; narrow the time range",
                    ));
                }
                points.push(point);
            }
            if skipped > 0 {
                skipped_total += skipped;
                tracing::warn!(
                    file = %path.display(),
                    skipped_lines = skipped,
                    "skipped malformed metric lines"
                );
            }
        }
        if skipped_total > 0 {
            tracing::debug!(
                skipped_lines = skipped_total,
                "metric query skipped malformed lines"
            );
        }
        points.sort_by_key(|p| p.timestamp);
        Ok(points)
    }

    /// Query samples for `name` with `from <= timestamp <= to`.
    ///
    /// `label_filter` requires every given label to match exactly. Results are
    /// sorted by timestamp. When more than `max_points` samples match, each
    /// label series is averaged into time buckets so the total returned count
    /// does not exceed `max_points` (unless `max_points` is smaller than the
    /// number of matching series, in which case one last sample per series is
    /// returned for at most `max_points` series). `max_points` must be >= 1.
    pub fn query(
        &self,
        name: &str,
        from: u64,
        to: u64,
        label_filter: Option<&BTreeMap<String, String>>,
        max_points: usize,
    ) -> Result<Vec<MetricPoint>> {
        if max_points == 0 {
            return Err(RuntimeError::invalid("max_points must be at least 1"));
        }
        validate_metric_name(name)?;
        if let Some(filter) = label_filter {
            validate_label_filter(filter)?;
        }
        let points = self.scan_points(Some(name), from, to, label_filter)?;
        Ok(downsample(points, max_points))
    }

    /// Return the newest sample for `name` matching `label_filter`.
    pub fn latest(
        &self,
        name: &str,
        label_filter: Option<&BTreeMap<String, String>>,
    ) -> Result<Option<MetricPoint>> {
        validate_metric_name(name)?;
        if let Some(filter) = label_filter {
            validate_label_filter(filter)?;
        }
        let mut best: Option<MetricPoint> = None;
        let mut skipped_total = 0usize;
        for (date, path) in self.day_files()? {
            let (day_points, skipped) = read_day_points(&path)?;
            for point in day_points {
                if point.name != name {
                    continue;
                }
                if let Some(filter) = label_filter {
                    if !filter.iter().all(|(k, v)| point.labels.get(k) == Some(v)) {
                        continue;
                    }
                }
                let replace = match &best {
                    None => true,
                    Some(prev) => point.timestamp >= prev.timestamp,
                };
                if replace {
                    best = Some(point);
                }
            }
            if skipped > 0 {
                skipped_total += skipped;
                tracing::warn!(
                    day = %date,
                    skipped_lines = skipped,
                    "skipped malformed metric lines while reading latest"
                );
            }
        }
        if skipped_total > 0 {
            tracing::debug!(
                skipped_lines = skipped_total,
                "latest metric scan skipped lines"
            );
        }
        Ok(best)
    }

    /// Delete day files whose entire UTC day lies before `cutoff`.
    ///
    /// A file for day `D` is removed when the start of day `D + 1` is less than
    /// or equal to `cutoff`; the file containing `cutoff` itself is kept.
    /// Returns the number of removed files.
    pub fn purge_before(&self, cutoff: u64) -> Result<usize> {
        let mut removed = 0usize;
        for (date, path) in self.day_files()? {
            let next_day_start = date
                .succ_opt()
                .and_then(|d| d.and_hms_opt(0, 0, 0))
                .map(|dt| dt.and_utc().timestamp())
                .unwrap_or(i64::MAX);
            let next_day_start = next_day_start.max(0) as u64;
            if next_day_start <= cutoff {
                match fs::remove_file(&path) {
                    Ok(()) => {
                        removed += 1;
                        tracing::debug!(day = %date, "removed expired metric day file");
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => return Err(RuntimeError::Io(e)),
                }
            }
        }
        if removed > 0 {
            tracing::info!(removed, cutoff, "purged expired metric day files");
        }
        Ok(removed)
    }

    /// Render a window as Prometheus text exposition format (gauges).
    ///
    /// One line per series using the last sample whose timestamp is within
    /// `[from, to]`. Metric names are sanitized to `[a-zA-Z_:][a-zA-Z0-9_:]*`
    /// and label values have backslash, double quote and newline escaped.
    /// Each metric has a single `# HELP` and `# TYPE ... gauge` pair.
    pub fn render_prometheus(&self, from: u64, to: u64) -> Result<String> {
        let points = self.scan_points(None, from, to, None)?;
        // Group by sanitized metric name, then by labels, keeping the last
        // sample per series in the window.
        let mut grouped: BTreeMap<String, BTreeMap<BTreeMap<String, String>, f64>> =
            BTreeMap::new();
        let mut last_ts: HashMap<(String, BTreeMap<String, String>), u64> = HashMap::new();
        for point in points {
            let sanitized = sanitize_prometheus_name(&point.name);
            let key = (sanitized.clone(), point.labels.clone());
            match last_ts.get(&key) {
                Some(prev) if *prev > point.timestamp => continue,
                _ => {
                    last_ts.insert(key, point.timestamp);
                    grouped
                        .entry(sanitized)
                        .or_default()
                        .insert(point.labels, point.value);
                }
            }
        }

        let mut out = String::new();
        for (metric, series) in grouped {
            out.push_str(&format!(
                "# HELP {metric} OPNrs metric {metric}\n# TYPE {metric} gauge\n"
            ));
            for (labels, value) in series {
                if !value.is_finite() {
                    continue;
                }
                out.push_str(&metric);
                if !labels.is_empty() {
                    out.push('{');
                    for (i, (k, v)) in labels.iter().enumerate() {
                        if i > 0 {
                            out.push(',');
                        }
                        out.push_str(k);
                        out.push_str("=\"");
                        out.push_str(&escape_label_value(v));
                        out.push('"');
                    }
                    out.push('}');
                }
                out.push(' ');
                out.push_str(&format_value(value));
                out.push('\n');
            }
        }
        Ok(out)
    }

    /// Convenience helper: current Unix time in seconds, or an error if the
    /// system clock is before the epoch.
    pub fn now_unix() -> Result<u64> {
        UNIX_EPOCH
            .elapsed()
            .map(|d| d.as_secs())
            .map_err(|_| RuntimeError::invalid("system clock is before the Unix epoch"))
    }
}

fn limit_error(message: &str) -> RuntimeError {
    RuntimeError::Io(io::Error::new(ErrorKind::InvalidData, message.to_string()))
}

fn enforce_private_dir_mode(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(path).map_err(RuntimeError::Io)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(RuntimeError::invalid(
                "metrics root must be a real directory, not a symlink",
            ));
        }
        if meta.permissions().mode() & 0o777 != 0o700 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .map_err(RuntimeError::Io)?;
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn enforce_private_file_mode(file: &File, path: &Path) -> Result<()> {
    let _ = path;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = file.metadata().map_err(RuntimeError::Io)?;
        if !meta.file_type().is_file() {
            return Err(RuntimeError::invalid(
                "metrics day file must be a regular file",
            ));
        }
        if meta.permissions().mode() & 0o777 != 0o600 {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(RuntimeError::Io)?;
        }
    }
    #[cfg(not(unix))]
    let _ = file;
    Ok(())
}

#[cfg(unix)]
fn verify_same_file(file: &File, before: &fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let after = file.metadata().map_err(RuntimeError::Io)?;
    if after.dev() != before.dev() || after.ino() != before.ino() {
        return Err(limit_error("metric day file changed while opening"));
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_same_file(_file: &File, _before: &fs::Metadata) -> Result<()> {
    Ok(())
}

fn open_append_0600(path: &Path) -> Result<File> {
    let mut create = OpenOptions::new();
    create.append(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        create.mode(0o600);
    }
    match create.open(path) {
        Ok(file) => {
            enforce_private_file_mode(&file, path)?;
            Ok(file)
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(path).map_err(RuntimeError::Io)?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(RuntimeError::invalid(
                    "metrics day file must be a regular file, not a symlink",
                ));
            }
            let mut append = OpenOptions::new();
            append.append(true);
            let file = append.open(path).map_err(RuntimeError::Io)?;
            verify_same_file(&file, &meta)?;
            enforce_private_file_mode(&file, path)?;
            Ok(file)
        }
        Err(e) => Err(RuntimeError::Io(e)),
    }
}

fn open_read_private(path: &Path) -> Result<File> {
    let meta = fs::symlink_metadata(path).map_err(RuntimeError::Io)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(RuntimeError::invalid(
            "metrics day file must be a regular file, not a symlink",
        ));
    }
    if meta.len() > MAX_DAY_FILE_BYTES {
        return Err(limit_error("metric day file exceeds size limit"));
    }
    let file = File::open(path).map_err(RuntimeError::Io)?;
    verify_same_file(&file, &meta)?;
    let opened_meta = file.metadata().map_err(RuntimeError::Io)?;
    if !opened_meta.file_type().is_file() {
        return Err(RuntimeError::invalid(
            "metrics day file must be a regular file",
        ));
    }
    if opened_meta.len() > MAX_DAY_FILE_BYTES {
        return Err(limit_error("metric day file exceeds size limit"));
    }
    enforce_private_file_mode(&file, path)?;
    Ok(file)
}

fn read_day_points(path: &Path) -> Result<(Vec<MetricPoint>, usize)> {
    let file = open_read_private(path)?;
    let mut reader = BufReader::new(file);
    let mut points = Vec::new();
    let mut skipped = 0usize;
    let mut line = Vec::new();
    let mut bytes_read: u64 = 0;
    let mut line_count: usize = 0;

    loop {
        line.clear();
        let n = {
            let mut limited = (&mut reader).take((MAX_METRIC_LINE_BYTES + 1) as u64);
            limited
                .read_until(b'\n', &mut line)
                .map_err(RuntimeError::Io)?
        };
        if n == 0 {
            break;
        }
        bytes_read = bytes_read.saturating_add(n as u64);
        if bytes_read > MAX_DAY_FILE_BYTES {
            return Err(limit_error("metric day file exceeds size limit"));
        }
        line_count = line_count.saturating_add(1);
        if line_count > MAX_DAY_FILE_LINES {
            return Err(limit_error("metric day file exceeds line limit"));
        }
        if n > MAX_METRIC_LINE_BYTES {
            if !line.ends_with(b"\n") {
                loop {
                    line.clear();
                    let m = {
                        let mut limited = (&mut reader).take((MAX_METRIC_LINE_BYTES + 1) as u64);
                        limited
                            .read_until(b'\n', &mut line)
                            .map_err(RuntimeError::Io)?
                    };
                    if m == 0 {
                        break;
                    }
                    bytes_read = bytes_read.saturating_add(m as u64);
                    if bytes_read > MAX_DAY_FILE_BYTES {
                        return Err(limit_error("metric day file exceeds size limit"));
                    }
                    if line.ends_with(b"\n") {
                        break;
                    }
                }
            }
            skipped += 1;
            continue;
        }
        let text = match std::str::from_utf8(&line) {
            Ok(text) => text,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<MetricPoint>(trimmed) {
            Ok(point) => {
                if validate_point(&point).is_err() {
                    skipped += 1;
                    continue;
                }
                points.push(point);
            }
            Err(_) => skipped += 1,
        }
    }
    Ok((points, skipped))
}

fn validate_metric_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(RuntimeError::invalid(
            "metric name must be between 1 and 200 characters",
        ));
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return Err(RuntimeError::invalid(
            "metric name must start with an ASCII letter or underscore",
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.' | b'-'))
    {
        return Err(RuntimeError::invalid(
            "metric name contains unsupported characters",
        ));
    }
    Ok(())
}

fn validate_label_key(key: &str) -> Result<()> {
    if key.is_empty() || key.len() > MAX_LABEL_KEY_LEN {
        return Err(RuntimeError::invalid(
            "metric label key must be between 1 and 128 characters",
        ));
    }
    let bytes = key.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return Err(RuntimeError::invalid(
            "metric label key must start with an ASCII letter or underscore",
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(RuntimeError::invalid(
            "metric label key contains unsupported characters",
        ));
    }
    Ok(())
}

fn validate_label_value(value: &str) -> Result<()> {
    if value.len() > MAX_LABEL_VALUE_LEN {
        return Err(RuntimeError::invalid(
            "metric label value exceeds 1024 bytes",
        ));
    }
    if value.chars().any(|c| c.is_control()) {
        return Err(RuntimeError::invalid(
            "metric label value contains control characters",
        ));
    }
    Ok(())
}

fn validate_label_filter(filter: &BTreeMap<String, String>) -> Result<()> {
    if filter.len() > MAX_LABELS {
        return Err(RuntimeError::invalid("too many metric label filters"));
    }
    for (k, v) in filter {
        validate_label_key(k)?;
        validate_label_value(v)?;
    }
    Ok(())
}

fn validate_point(point: &MetricPoint) -> Result<()> {
    validate_metric_name(&point.name)?;
    if !point.value.is_finite() {
        return Err(RuntimeError::invalid("metric value must be finite"));
    }
    if point.labels.len() > MAX_LABELS {
        return Err(RuntimeError::invalid("too many metric labels"));
    }
    for (k, v) in &point.labels {
        validate_label_key(k)?;
        validate_label_value(v)?;
    }
    // Ensure the timestamp maps to a valid UTC date.
    let _ = day_string(point.timestamp)?;
    Ok(())
}

fn day_string(timestamp: u64) -> Result<String> {
    if timestamp > i64::MAX as u64 {
        return Err(RuntimeError::invalid(
            "metric timestamp is outside the supported range",
        ));
    }
    let dt = DateTime::<Utc>::from_timestamp(timestamp as i64, 0)
        .ok_or_else(|| RuntimeError::invalid("metric timestamp is outside the supported range"))?;
    Ok(dt.format("%Y-%m-%d").to_string())
}

fn date_of(timestamp: u64) -> Result<NaiveDate> {
    // Large upper bounds in queries (for example `u64::MAX` for "all time")
    // clamp to the last representable date; stored samples can never be
    // beyond it because `append` validates the timestamp with `day_string`.
    if timestamp > i64::MAX as u64 {
        return Ok(NaiveDate::MAX);
    }
    match DateTime::<Utc>::from_timestamp(timestamp as i64, 0) {
        Some(dt) => Ok(dt.date_naive()),
        None => Ok(NaiveDate::MAX),
    }
}

fn downsample(points: Vec<MetricPoint>, max_points: usize) -> Vec<MetricPoint> {
    if points.len() <= max_points {
        return points;
    }
    let mut order: Vec<BTreeMap<String, String>> = Vec::new();
    let mut groups: HashMap<BTreeMap<String, String>, Vec<MetricPoint>> = HashMap::new();
    for point in points {
        let labels = point.labels.clone();
        if !groups.contains_key(&labels) {
            order.push(labels.clone());
        }
        groups.entry(labels).or_default().push(point);
    }

    let series_count = order.len();
    let mut out = Vec::new();
    if series_count >= max_points {
        for labels in order.into_iter().take(max_points) {
            if let Some(pts) = groups.remove(&labels) {
                if let Some(last) = pts.into_iter().last() {
                    out.push(last);
                }
            }
        }
        out.sort_by_key(|p| p.timestamp);
        return out;
    }

    let base = max_points / series_count;
    let extra = max_points % series_count;
    for (i, labels) in order.into_iter().enumerate() {
        let budget = base + if i < extra { 1 } else { 0 };
        if let Some(pts) = groups.remove(&labels) {
            if pts.is_empty() {
                continue;
            }
            let name = pts[0].name.clone();
            if pts.len() <= budget {
                out.extend(pts);
                continue;
            }
            let min_ts = pts.first().map(|p| p.timestamp).unwrap_or(0);
            let max_ts = pts.last().map(|p| p.timestamp).unwrap_or(min_ts);
            let span = (max_ts as u128) - (min_ts as u128) + 1;
            let width = span.div_ceil(budget as u128).max(1);
            let mut iter = pts.into_iter().peekable();
            while let Some(first) = iter.next() {
                let bucket = ((first.timestamp - min_ts) as u128) / width;
                let mut count: u64 = 1;
                let mut mean = first.value;
                let mut ts_sum: u128 = first.timestamp as u128;
                while let Some(next) = iter.peek() {
                    let next_bucket = ((next.timestamp - min_ts) as u128) / width;
                    if next_bucket != bucket {
                        break;
                    }
                    let next = iter.next().expect("peeked");
                    count += 1;
                    // Overflow-safe incremental mean.
                    mean = mean * ((count - 1) as f64 / count as f64) + next.value / count as f64;
                    ts_sum += next.timestamp as u128;
                }
                out.push(MetricPoint {
                    timestamp: (ts_sum / count as u128) as u64,
                    name: name.clone(),
                    labels: labels.clone(),
                    value: mean,
                });
            }
        }
    }
    out.sort_by_key(|p| p.timestamp);
    out
}

fn sanitize_prometheus_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 1);
    for (i, ch) in name.chars().enumerate() {
        let valid = if i == 0 {
            ch.is_ascii_alphabetic() || ch == '_' || ch == ':'
        } else {
            ch.is_ascii_alphanumeric() || ch == '_' || ch == ':'
        };
        if valid {
            out.push(ch);
        } else if i == 0 {
            out.push('_');
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == ':' {
                out.push(ch);
            }
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push('_');
    }
    out
}

fn escape_label_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

fn format_value(value: f64) -> String {
    if value == 0.0 {
        "0".to_string()
    } else {
        format!("{value}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn point(ts: u64, name: &str, labels: BTreeMap<String, String>, value: f64) -> MetricPoint {
        MetricPoint {
            timestamp: ts,
            name: name.to_string(),
            labels,
            value,
        }
    }

    // 2026-01-01T00:00:00Z
    const DAY1: u64 = 1_767_225_600;
    const DAY: u64 = 86_400;

    #[test]
    fn append_and_query_roundtrip_with_filter() {
        let dir = tempdir().expect("tempdir");
        let store = MetricsStore::new(dir.path());
        let p1 = point(100, "cpu.usage", labels(&[("host", "fw1")]), 10.0);
        let p2 = point(200, "cpu.usage", labels(&[("host", "fw1")]), 20.0);
        let p3 = point(150, "cpu.usage", labels(&[("host", "fw2")]), 30.0);
        let p4 = point(250, "mem.usage", labels(&[("host", "fw1")]), 40.0);
        for p in [&p1, &p2, &p3, &p4] {
            store.append(p).expect("append");
        }
        let all = store.query("cpu.usage", 0, 1000, None, 100).expect("query");
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].timestamp, 100);
        assert_eq!(all[1].timestamp, 150);
        assert_eq!(all[2].timestamp, 200);

        let filtered = store
            .query("cpu.usage", 0, 1000, Some(&labels(&[("host", "fw1")])), 100)
            .expect("query");
        assert_eq!(filtered, vec![p1.clone(), p2.clone()]);

        let range = store
            .query("cpu.usage", 150, 200, None, 100)
            .expect("query");
        assert_eq!(range.len(), 2);
        assert_eq!(range[0].timestamp, 150);

        let none = store
            .query(
                "cpu.usage",
                0,
                1000,
                Some(&labels(&[("host", "nope")])),
                100,
            )
            .expect("query");
        assert!(none.is_empty());

        let empty_range = store.query("cpu.usage", 500, 100, None, 10).expect("query");
        assert!(empty_range.is_empty());

        let missing = store.query("disk.usage", 0, 1000, None, 10).expect("query");
        assert!(missing.is_empty());
    }

    #[test]
    fn day_files_are_created_with_0600_and_append() {
        let dir = tempdir().expect("tempdir");
        let store = MetricsStore::new(dir.path().join("metrics"));
        assert!(!store.root().exists());
        let p = point(DAY1 + 3600, "if.octets", labels(&[("if", "em0")]), 1.5);
        store.append(&p).expect("append");
        let file = store.root().join("2026-01-01.jsonl");
        assert!(file.exists());
        let mode = fs::metadata(&file).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        store.append(&p).expect("append again");
        let content = fs::read_to_string(&file).expect("read");
        assert_eq!(content.lines().count(), 2);
        let parsed: MetricPoint = serde_json::from_str(content.lines().next().unwrap()).unwrap();
        assert_eq!(parsed, p);

        // Timestamp range before epoch is rejected.
        let mut bad = p.clone();
        bad.timestamp = u64::MAX;
        let before = store.day_files().expect("files").len();
        assert!(store.append(&bad).is_err());
        assert_eq!(store.day_files().expect("files").len(), before);
    }

    #[test]
    fn appending_out_of_order_across_days_sorts_and_spans_days() {
        let dir = tempdir().expect("tempdir");
        let store = MetricsStore::new(dir.path());
        let p_day2 = point(DAY1 + DAY + 5, "m", BTreeMap::new(), 2.0);
        let p_day1_late = point(DAY1 + 100, "m", BTreeMap::new(), 1.5);
        let p_day1_early = point(DAY1 + 10, "m", BTreeMap::new(), 1.0);
        let p_day3 = point(DAY1 + 2 * DAY + 1, "m", BTreeMap::new(), 3.0);
        for p in [&p_day2, &p_day1_late, &p_day1_early, &p_day3] {
            store.append(p).expect("append");
        }
        let res = store
            .query("m", DAY1, DAY1 + 3 * DAY, None, 100)
            .expect("q");
        let ts: Vec<u64> = res.iter().map(|p| p.timestamp).collect();
        assert_eq!(
            ts,
            vec![
                p_day1_early.timestamp,
                p_day1_late.timestamp,
                p_day2.timestamp,
                p_day3.timestamp
            ]
        );
        let only_day2 = store
            .query("m", DAY1 + DAY, DAY1 + 2 * DAY - 1, None, 100)
            .expect("q");
        assert_eq!(only_day2, vec![p_day2]);
    }

    #[test]
    fn bad_input_is_rejected() {
        let dir = tempdir().expect("tempdir");
        let store = MetricsStore::new(dir.path());
        let good_labels = labels(&[("host", "fw1")]);
        for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let p = point(1, "ok_name", good_labels.clone(), value);
            assert!(matches!(
                store.append(&p),
                Err(RuntimeError::InvalidInput(_))
            ));
        }
        for name in ["", "1bad", "bad name", "bad/name", "bad\nname", "bad\"name"] {
            let p = point(1, name, good_labels.clone(), 1.0);
            assert!(
                store.append(&p).is_err(),
                "name should be rejected: {name:?}"
            );
        }
        let long_name = "a".repeat(MAX_NAME_LEN + 1);
        assert!(store
            .append(&point(1, &long_name, good_labels.clone(), 1.0))
            .is_err());

        for key in ["", "9bad", "bad-key", "bad key", "bad.key"] {
            let p = point(1, "ok_name", labels(&[(key, "v")]), 1.0);
            assert!(store.append(&p).is_err(), "key should be rejected: {key:?}");
        }
        for value in ["line\nbreak", "tab\there", "nul\0here", "cr\rhere"] {
            let p = point(1, "ok_name", labels(&[("host", value)]), 1.0);
            assert!(
                store.append(&p).is_err(),
                "value should be rejected: {value:?}"
            );
        }
        let long_value = "v".repeat(MAX_LABEL_VALUE_LEN + 1);
        assert!(store
            .append(&point(1, "ok_name", labels(&[("host", &long_value)]), 1.0))
            .is_err());

        assert!(store.query("bad name", 0, 10, None, 10).is_err());
        assert!(store.query("ok_name", 0, 10, None, 0).is_err());
        assert!(store
            .query("ok_name", 0, 10, Some(&labels(&[("bad-key", "v")])), 10)
            .is_err());
        assert!(store.latest("bad name", None).is_err());
        assert!(store
            .latest("ok_name", Some(&labels(&[("bad-key", "v")])))
            .is_err());

        // No files were created by rejected appends.
        assert!(store.day_files().expect("files").is_empty());
    }

    #[test]
    fn downsample_single_series_averages_buckets() {
        let dir = tempdir().expect("tempdir");
        let store = MetricsStore::new(dir.path());
        for i in 0..100u64 {
            store
                .append(&point(
                    1000 + i,
                    "load",
                    labels(&[("host", "fw1")]),
                    i as f64,
                ))
                .expect("append");
        }
        let res = store.query("load", 0, 10_000, None, 10).expect("query");
        assert_eq!(res.len(), 10);
        assert_eq!(res[0].value, 4.5);
        assert_eq!(res[0].timestamp, 1004);
        assert_eq!(res[9].value, 94.5);
        assert_eq!(res[9].timestamp, 1094);
        // Sorted and within bounds.
        for w in res.windows(2) {
            assert!(w[0].timestamp <= w[1].timestamp);
        }
        // Fewer than max_points returns everything unchanged.
        let full = store.query("load", 0, 10_000, None, 500).expect("query");
        assert_eq!(full.len(), 100);
        assert_eq!(full[0].value, 0.0);
    }

    #[test]
    fn downsample_keeps_series_separate_and_respects_total_cap() {
        let dir = tempdir().expect("tempdir");
        let store = MetricsStore::new(dir.path());
        for i in 0..20u64 {
            store
                .append(&point(
                    100 + i,
                    "temp",
                    labels(&[("sensor", "a")]),
                    i as f64,
                ))
                .expect("append");
            store
                .append(&point(
                    100 + i,
                    "temp",
                    labels(&[("sensor", "b")]),
                    (i as f64) + 100.0,
                ))
                .expect("append");
        }
        let res = store.query("temp", 0, 10_000, None, 10).expect("query");
        assert!(res.len() <= 10);
        assert_eq!(res.len(), 10);
        let a: Vec<_> = res
            .iter()
            .filter(|p| p.labels.get("sensor").map(String::as_str) == Some("a"))
            .collect();
        let b: Vec<_> = res
            .iter()
            .filter(|p| p.labels.get("sensor").map(String::as_str) == Some("b"))
            .collect();
        assert_eq!(a.len(), 5);
        assert_eq!(b.len(), 5);
        // Averages stay within each series' value range (never mixed).
        assert!(a.iter().all(|p| p.value >= 0.0 && p.value < 20.0));
        assert!(b.iter().all(|p| p.value >= 100.0 && p.value < 120.0));
        assert_eq!(a[0].value, 1.5);
        assert_eq!(b[0].value, 101.5);

        // More series than max_points: returns one sample per series up to cap.
        for i in 0..5u64 {
            store
                .append(&point(
                    1,
                    "many",
                    labels(&[("id", &i.to_string())]),
                    i as f64,
                ))
                .expect("append");
        }
        let res = store.query("many", 0, 10, None, 3).expect("query");
        assert_eq!(res.len(), 3);
        let mut ids: Vec<_> = res
            .iter()
            .map(|p| p.labels.get("id").cloned().unwrap_or_default())
            .collect();
        ids.sort();
        assert_eq!(ids, vec!["0", "1", "2"]);
    }

    #[test]
    fn downsample_extreme_values_stay_finite() {
        let dir = tempdir().expect("tempdir");
        let store = MetricsStore::new(dir.path());
        for (i, v) in [f64::MAX, f64::MAX, -f64::MAX, 1.0].iter().enumerate() {
            store
                .append(&point(1000 + i as u64, "extreme", BTreeMap::new(), *v))
                .expect("append");
        }
        let res = store.query("extreme", 0, 2000, None, 2).expect("query");
        assert_eq!(res.len(), 2);
        assert!(res.iter().all(|p| p.value.is_finite()));
    }

    #[test]
    fn latest_returns_newest_matching_sample() {
        let dir = tempdir().expect("tempdir");
        let store = MetricsStore::new(dir.path());
        assert_eq!(store.latest("m", None).expect("latest"), None);
        store
            .append(&point(DAY1 + 10, "m", labels(&[("h", "a")]), 1.0))
            .expect("a");
        store
            .append(&point(DAY1 + DAY + 20, "m", labels(&[("h", "a")]), 3.0))
            .expect("a");
        store
            .append(&point(DAY1 + DAY + 5, "m", labels(&[("h", "b")]), 2.0))
            .expect("b");
        store
            .append(&point(DAY1 + 50, "other", labels(&[("h", "a")]), 9.0))
            .expect("o");

        let latest = store.latest("m", None).expect("latest").expect("some");
        assert_eq!(latest.timestamp, DAY1 + DAY + 20);
        assert_eq!(latest.value, 3.0);
        let latest_a = store
            .latest("m", Some(&labels(&[("h", "a")])))
            .expect("latest")
            .expect("some");
        assert_eq!(latest_a.value, 3.0);
        let latest_b = store
            .latest("m", Some(&labels(&[("h", "b")])))
            .expect("latest")
            .expect("some");
        assert_eq!(latest_b.value, 2.0);
        assert_eq!(
            store
                .latest("m", Some(&labels(&[("h", "zzz")])))
                .expect("latest"),
            None
        );
    }

    #[test]
    fn purge_before_deletes_only_fully_expired_days() {
        let dir = tempdir().expect("tempdir");
        let store = MetricsStore::new(dir.path());
        for d in 0..3u64 {
            store
                .append(&point(DAY1 + d * DAY + 500, "m", BTreeMap::new(), d as f64))
                .expect("append");
        }
        // Cutoff in the middle of day 2: day 1 is removed, day 2 and 3 stay.
        let removed = store.purge_before(DAY1 + DAY + 100).expect("purge");
        assert_eq!(removed, 1);
        assert!(!dir.path().join("2026-01-01.jsonl").exists());
        assert!(dir.path().join("2026-01-02.jsonl").exists());
        assert!(dir.path().join("2026-01-03.jsonl").exists());

        // Cutoff exactly at start of day 3: day 2's end equals cutoff, so removed.
        let removed = store.purge_before(DAY1 + 2 * DAY).expect("purge");
        assert_eq!(removed, 1);
        assert!(!dir.path().join("2026-01-02.jsonl").exists());
        assert!(dir.path().join("2026-01-03.jsonl").exists());

        // Unrelated files are untouched by purge.
        fs::write(dir.path().join("notes.txt"), b"keep").expect("write");
        let removed = store.purge_before(u64::MAX).expect("purge");
        assert_eq!(removed, 1);
        assert!(dir.path().join("notes.txt").exists());

        assert_eq!(store.purge_before(u64::MAX).expect("purge"), 0);
        let missing = MetricsStore::new(dir.path().join("does-not-exist"));
        assert_eq!(missing.purge_before(100).expect("purge"), 0);
    }

    #[test]
    fn prometheus_rendering_uses_last_value_and_escapes() {
        let dir = tempdir().expect("tempdir");
        let store = MetricsStore::new(dir.path());
        store
            .append(&point(
                DAY1 + 10,
                "net.if-in",
                labels(&[("iface", "em0"), ("path", r#"a\b"c"#)]),
                10.0,
            ))
            .expect("append");
        store
            .append(&point(
                DAY1 + 20,
                "net.if-in",
                labels(&[("iface", "em0"), ("path", r#"a\b"c"#)]),
                42.5,
            ))
            .expect("append");
        store
            .append(&point(
                DAY1 + 20,
                "net.if-in",
                labels(&[("iface", "em1")]),
                7.0,
            ))
            .expect("append");
        store
            .append(&point(
                DAY1 + 30,
                "net.if-in",
                labels(&[("iface", "em0"), ("path", r#"a\b"c"#)]),
                99.0,
            ))
            .expect("append");
        store
            .append(&point(DAY1 + 5, "cpu_load", BTreeMap::new(), 0.5))
            .expect("append");

        let text = store.render_prometheus(DAY1, DAY1 + 25).expect("render");
        assert!(text.contains("# HELP net_if_in OPNrs metric net_if_in\n"));
        assert!(text.contains("# TYPE net_if_in gauge\n"));
        assert_eq!(text.matches("# TYPE net_if_in gauge").count(), 1);
        assert!(text.contains("net_if_in{iface=\"em0\",path=\"a\\\\b\\\"c\"} 42.5\n"));
        assert!(text.contains("net_if_in{iface=\"em1\"} 7\n"));
        assert!(text.contains("cpu_load 0.5\n"));
        assert!(!text.contains("99"));
        // Metric names/HELP are sorted.
        let cpu_pos = text.find("cpu_load").unwrap();
        let net_pos = text.find("net_if_in").unwrap();
        assert!(cpu_pos < net_pos);

        // Empty window and empty store render empty strings.
        assert_eq!(store.render_prometheus(0, 1).expect("render"), "");
        let empty = MetricsStore::new(dir.path().join("empty"));
        assert_eq!(empty.render_prometheus(0, u64::MAX).expect("render"), "");
    }

    #[test]
    fn prometheus_colliding_sanitized_names_emit_one_header() {
        let dir = tempdir().expect("tempdir");
        let store = MetricsStore::new(dir.path());
        store
            .append(&point(100, "a-b", labels(&[("x", "1")]), 1.0))
            .expect("append");
        store
            .append(&point(100, "a.b", labels(&[("x", "2")]), 2.0))
            .expect("append");
        store
            .append(&point(100, "a_b", labels(&[("x", "3")]), 3.0))
            .expect("append");
        let text = store.render_prometheus(0, 1000).expect("render");
        assert_eq!(text.matches("# HELP a_b ").count(), 1);
        assert_eq!(text.matches("# TYPE a_b gauge").count(), 1);
        assert!(text.contains("a_b{x=\"1\"} 1\n"));
        assert!(text.contains("a_b{x=\"2\"} 2\n"));
        assert!(text.contains("a_b{x=\"3\"} 3\n"));
    }

    #[test]
    fn malformed_lines_are_skipped_without_losing_valid_samples() {
        let dir = tempdir().expect("tempdir");
        let store = MetricsStore::new(dir.path());
        store
            .append(&point(100, "m", BTreeMap::new(), 1.0))
            .expect("append");
        let file = dir.path().join("1970-01-01.jsonl");
        let mut content = fs::read_to_string(&file).expect("read");
        content.push_str(
            "not json\n\n{\"timestamp\":100,\"name\":\"m\",\"labels\":{},\"value\":\"NaN\"}\n",
        );
        content.push_str("{\"timestamp\":101,\"name\":\"m\",\"labels\":{},\"value\":2.0}\n");
        fs::write(&file, content).expect("write");
        let res = store.query("m", 0, 1000, None, 10).expect("query");
        assert_eq!(res.len(), 2);
        assert_eq!(res[0].value, 1.0);
        assert_eq!(res[1].value, 2.0);
        assert_eq!(store.latest("m", None).expect("latest").unwrap().value, 2.0);
    }

    #[test]
    fn unix_mode_helper_and_values() {
        assert_eq!(format_value(0.0), "0");
        assert_eq!(format_value(42.5), "42.5");
        assert_eq!(sanitize_prometheus_name("net.if-in"), "net_if_in");
        assert_eq!(sanitize_prometheus_name("ok_name:total"), "ok_name:total");
        assert_eq!(sanitize_prometheus_name("1abc"), "_1abc");
        assert_eq!(escape_label_value("a\\b\"c\nd"), "a\\\\b\\\"c\\nd");
    }

    #[test]
    fn enforces_private_modes_and_rejects_symlinks() {
        let dir = tempdir().expect("tempdir");
        let root = dir.path().join("metrics");
        fs::create_dir(&root).expect("mkdir");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).expect("chmod root");
        let store = MetricsStore::new(&root);
        store
            .append(&point(DAY1 + 10, "m", BTreeMap::new(), 1.0))
            .expect("append");
        let day = root.join("2026-01-01.jsonl");
        assert_eq!(
            fs::metadata(&root).expect("meta").permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&day).expect("meta").permissions().mode() & 0o777,
            0o600
        );

        // Existing directories and files are tightened on read/append.
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).expect("chmod root");
        fs::set_permissions(&day, fs::Permissions::from_mode(0o644)).expect("chmod file");
        let res = store.query("m", 0, u64::MAX, None, 10).expect("query");
        assert_eq!(res.len(), 1);
        assert_eq!(
            fs::metadata(&root).expect("meta").permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&day).expect("meta").permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&day, fs::Permissions::from_mode(0o644)).expect("chmod file");
        store
            .append(&point(DAY1 + 20, "m", BTreeMap::new(), 2.0))
            .expect("append existing");
        assert_eq!(
            fs::metadata(&day).expect("meta").permissions().mode() & 0o777,
            0o600
        );

        // Symlinked root directories are rejected for reads and writes.
        let link_root = dir.path().join("metrics-link");
        std::os::unix::fs::symlink(&root, &link_root).expect("symlink root");
        let link_store = MetricsStore::new(&link_root);
        assert!(link_store.query("m", 0, u64::MAX, None, 10).is_err());
        assert!(link_store
            .append(&point(DAY1 + 30, "m", BTreeMap::new(), 3.0))
            .is_err());

        // Symlinked day files are skipped on read and rejected on append.
        let other_root = dir.path().join("other-metrics");
        fs::create_dir(&other_root).expect("mkdir other");
        let outside = dir.path().join("outside-metrics.jsonl");
        let outside_line =
            serde_json::to_string(&point(DAY1 + 5, "m", BTreeMap::new(), 99.0)).expect("json");
        fs::write(&outside, format!("{outside_line}\n")).expect("write outside");
        let symlink_day = other_root.join("2026-01-01.jsonl");
        std::os::unix::fs::symlink(&outside, &symlink_day).expect("symlink day");
        let other_store = MetricsStore::new(&other_root);
        assert!(other_store.query("m", 0, u64::MAX, None, 10).is_err());
        assert!(other_store.latest("m", None).is_err());
        assert!(other_store
            .append(&point(DAY1 + 40, "m", BTreeMap::new(), 4.0))
            .is_err());
        assert!(fs::read_to_string(&outside)
            .expect("outside")
            .contains("99"));
    }

    #[test]
    fn oversized_day_files_and_overlong_lines_are_bounded() {
        let dir = tempdir().expect("tempdir");
        let store = MetricsStore::new(dir.path());
        let day = dir.path().join("2026-01-01.jsonl");
        let file = File::create(&day).expect("create");
        file.set_len(MAX_DAY_FILE_BYTES + 1).expect("set len");
        drop(file);
        assert!(store.query("m", DAY1, DAY1 + DAY, None, 10).is_err());
        assert!(store.latest("m", None).is_err());
        assert!(store.render_prometheus(DAY1, DAY1 + DAY).is_err());

        // Overlong lines are skipped without reading them into an unbounded buffer.
        let mut content = vec![b'x'; MAX_METRIC_LINE_BYTES + 10];
        content.push(b'\n');
        let valid = point(DAY1 + 5, "m", BTreeMap::new(), 1.0);
        content.extend_from_slice(serde_json::to_string(&valid).expect("json").as_bytes());
        content.push(b'\n');
        fs::write(&day, content).expect("write");
        let res = store
            .query("m", DAY1, DAY1 + DAY, None, 10)
            .expect("query skips overlong line");
        assert_eq!(res, vec![valid]);
    }

    #[test]
    fn excessive_day_file_line_count_is_rejected() {
        let dir = tempdir().expect("tempdir");
        let store = MetricsStore::new(dir.path());
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
        let day = dir.path().join("2026-01-01.jsonl");
        let content = vec![b'\n'; MAX_DAY_FILE_LINES + 1];
        fs::write(&day, content).expect("write");
        let err = store
            .query("m", DAY1, DAY1 + DAY, None, 10)
            .expect_err("line limit");
        assert!(err.to_string().contains("line limit"));
    }
}
