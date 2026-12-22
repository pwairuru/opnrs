//! Centralized logging setup and startup banner helpers for OPNrs.
//!
//! The crate builds a `tracing` subscriber from [`LoggingOptions`]. Output can
//! go to stderr, to an append-only log file, or to both at the same time.
//! Console output always uses stderr so command output on stdout stays clean
//! for scripts and JSON responses. Text and JSON line formats are available,
//! and ANSI color is limited to console text output.
//!
//! Environment variable names used by callers when assembling options:
//!
//! * [`ENV_FILTER`] (`OPNRS_LOG`) holds filter directives.
//! * [`ENV_FORMAT`] (`OPNRS_LOG_FORMAT`) holds `text`, `plain`, or `json`.
//! * [`ENV_FILE`] (`OPNRS_LOG_FILE`) holds an optional log file path.
//! * [`ENV_COLOR`] (`OPNRS_LOG_COLOR`) holds `auto`, `always`, or `never`.
//!
//! The banner helpers in this crate produce a plain ASCII startup summary.
//! [`redact_argv`] and [`redact_env`] hide common secret values, and
//! [`log_banner`] sends the rendered text through `tracing` as a single info
//! event.
//!
//! ```
//! use opnrs_logging::{LogFormat, LoggingOptions};
//!
//! let options = LoggingOptions::default()
//!     .with_filter("info,opnrs::banner=info")
//!     .with_format(LogFormat::Text)
//!     .with_console(true);
//! assert!(options.file.is_none());
//! ```
//!
//! Installing a subscriber is normally done once at process startup:
//!
//! ```no_run
//! use opnrs_logging::{init, LoggingOptions};
//!
//! let guard = init(&LoggingOptions::default())?;
//! println!("logging to {:?} with filter {}", guard.log_file(), guard.filter());
//! # Ok::<(), opnrs_logging::LoggingError>(())
//! ```

#![deny(unsafe_code)]
#![warn(missing_docs)]

mod banner;
mod options;

use std::fs::{self, File, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use tracing_subscriber::fmt;
use tracing_subscriber::layer::{Layer, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Registry};

pub use banner::{log_banner, redact_argv, redact_env, render_banner, BannerInfo};
pub use options::{LogColor, LogFormat, LoggingError, LoggingOptions};

/// Environment variable name for log filter directives.
pub const ENV_FILTER: &str = "OPNRS_LOG";
/// Environment variable name for the output format (`text`, `plain`, `json`).
pub const ENV_FORMAT: &str = "OPNRS_LOG_FORMAT";
/// Environment variable name for an optional log file path.
pub const ENV_FILE: &str = "OPNRS_LOG_FILE";
/// Environment variable name for the console color mode (`auto`, `always`, `never`).
pub const ENV_COLOR: &str = "OPNRS_LOG_COLOR";
/// Filter used when no filter is configured or the filter value is empty.
pub const DEFAULT_FILTER: &str = "info";
/// Text shown in place of redacted secret values and arguments.
pub const REDACTED: &str = "<redacted>";
/// Text shown for an environment variable that has no value.
pub const UNSET: &str = "<unset>";

/// Information about an initialized logging setup.
///
/// The guard is returned by [`init`]. It does not remove the global subscriber
/// when dropped because the subscriber stays installed for the process
/// lifetime. Keeping the guard value is optional but useful for reporting the
/// active file path, filter, and related settings.
#[derive(Debug)]
pub struct LoggingGuard {
    log_file: Option<PathBuf>,
    filter: String,
    format: LogFormat,
    color: LogColor,
    console: bool,
}

impl LoggingGuard {
    /// Path of the active log file, or `None` when file logging is disabled.
    pub fn log_file(&self) -> Option<&Path> {
        self.log_file.as_deref()
    }

    /// Effective filter directives used to build the subscriber.
    ///
    /// When the supplied filter was empty, this returns [`DEFAULT_FILTER`].
    pub fn filter(&self) -> &str {
        &self.filter
    }

    /// Output format used by the installed layers.
    pub fn format(&self) -> LogFormat {
        self.format
    }

    /// Configured console color policy.
    pub fn color(&self) -> LogColor {
        self.color
    }

    /// Whether console logging to stderr is enabled.
    pub fn console(&self) -> bool {
        self.console
    }
}

type BoxedLayer = Box<dyn Layer<Registry> + Send + Sync + 'static>;

/// Shared blocking file writer used by the file layer.
#[derive(Debug)]
struct SharedFile(Arc<Mutex<File>>);

/// Writer guard that flushes after each event so the file is up to date.
struct SharedFileGuard<'a>(MutexGuard<'a, File>);

impl Write for SharedFileGuard<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.0.write_all(buf)?;
        self.0.flush()
    }
}

impl<'a> fmt::MakeWriter<'a> for SharedFile {
    type Writer = SharedFileGuard<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        let guard = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        SharedFileGuard(guard)
    }
}

fn color_enabled(color: LogColor) -> bool {
    match color {
        LogColor::Always => true,
        LogColor::Never => false,
        LogColor::Auto => {
            let no_color = std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty());
            !no_color && io::stderr().is_terminal()
        }
    }
}

fn console_layer(format: LogFormat, color: LogColor) -> BoxedLayer {
    match format {
        LogFormat::Text => Box::new(
            fmt::layer()
                .with_writer(io::stderr)
                .with_ansi(color_enabled(color))
                .with_target(true)
                .with_level(true),
        ),
        LogFormat::Json => Box::new(
            fmt::layer()
                .json()
                .with_writer(io::stderr)
                .with_target(true)
                .with_level(true),
        ),
    }
}

fn file_layer(format: LogFormat, writer: SharedFile) -> BoxedLayer {
    match format {
        LogFormat::Text => Box::new(
            fmt::layer()
                .with_writer(writer)
                .with_ansi(false)
                .with_target(true)
                .with_level(true),
        ),
        LogFormat::Json => Box::new(
            fmt::layer()
                .json()
                .with_writer(writer)
                .with_ansi(false)
                .with_target(true)
                .with_level(true),
        ),
    }
}

fn create_dir_error(path: &Path, source: io::Error) -> LoggingError {
    LoggingError::CreateLogDir {
        path: path.to_path_buf(),
        source,
    }
}

fn open_file_error(path: &Path, source: io::Error) -> LoggingError {
    LoggingError::OpenLogFile {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no pointers and has no failure mode.
    unsafe { libc::geteuid() }
}

#[cfg(unix)]
fn enforce_private_log_dir(path: &Path) -> Result<(), LoggingError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::symlink_metadata(path).map_err(|source| create_dir_error(path, source))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(create_dir_error(
            path,
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "log directory path is not a real directory",
            ),
        ));
    }
    let mode = meta.permissions().mode();
    if mode & 0o777 != 0o700 && mode & 0o1000 == 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|source| create_dir_error(path, source))?;
    }
    Ok(())
}

#[cfg(unix)]
fn create_dir_all_private(path: &Path) -> Result<(), LoggingError> {
    use std::os::unix::fs::DirBuilderExt;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(create_dir_error(
                    path,
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "log directory path is not a real directory",
                    ),
                ));
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    create_dir_all_private(parent)?;
                }
            }
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(path) {
                Ok(()) => enforce_private_log_dir(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    enforce_private_log_dir(path)
                }
                Err(source) => Err(create_dir_error(path, source)),
            }
        }
        Err(source) => Err(create_dir_error(path, source)),
    }
}

fn ensure_parent_dir(parent: &Path) -> Result<(), LoggingError> {
    #[cfg(unix)]
    {
        create_dir_all_private(parent)?;
        enforce_private_log_dir(parent)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(parent).map_err(|source| create_dir_error(parent, source))
    }
}

#[cfg(unix)]
fn verify_and_tighten_log_file(file: &File, path: &Path) -> Result<(), LoggingError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = file
        .metadata()
        .map_err(|source| open_file_error(path, source))?;
    if !meta.file_type().is_file() {
        return Err(open_file_error(
            path,
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "log path is not a regular file",
            ),
        ));
    }
    let uid = effective_uid();
    if meta.uid() != uid {
        return Err(open_file_error(
            path,
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "log file is owned by uid {}, expected uid {}",
                    meta.uid(),
                    uid
                ),
            ),
        ));
    }
    if meta.permissions().mode() & 0o777 != 0o600 {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|source| open_file_error(path, source))?;
    }
    Ok(())
}

#[cfg(unix)]
fn open_log_file_unix(path: &Path) -> Result<File, LoggingError> {
    use std::os::unix::fs::OpenOptionsExt;
    let no_follow_flags = libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;

    let mut create = OpenOptions::new();
    create
        .append(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(no_follow_flags);
    match create.open(path) {
        Ok(file) => {
            verify_and_tighten_log_file(&file, path)?;
            Ok(file)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let mut existing = OpenOptions::new();
            existing
                .append(true)
                .create(true)
                .mode(0o600)
                .custom_flags(no_follow_flags);
            let file = existing
                .open(path)
                .map_err(|source| open_file_error(path, source))?;
            verify_and_tighten_log_file(&file, path)?;
            Ok(file)
        }
        Err(source) => Err(open_file_error(path, source)),
    }
}

fn open_log_file(path: &Path) -> Result<SharedFile, LoggingError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_parent_dir(parent)?;
        }
    }

    #[cfg(unix)]
    let file = open_log_file_unix(path)?;

    #[cfg(not(unix))]
    let file = {
        let mut options = OpenOptions::new();
        options.append(true).create(true);
        let file = options
            .open(path)
            .map_err(|source| open_file_error(path, source))?;
        file
    };

    Ok(SharedFile(Arc::new(Mutex::new(file))))
}

/// Build the logging subscriber described by `options` and install it globally.
///
/// Validation happens before the global subscriber is touched:
///
/// * The filter is parsed with `EnvFilter`. An empty or whitespace-only filter
///   falls back to [`DEFAULT_FILTER`]. Invalid directives return
///   [`LoggingError::InvalidFilter`].
/// * When `console` is false and `file` is `None`, [`LoggingError::NoSink`] is
///   returned.
/// * When a file path is set, missing parent directories are created with mode
///   `0700` on Unix and the immediate parent directory is forced to `0700`.
///   The file is opened in append mode with `O_NOFOLLOW`, checked to be a
///   regular file owned by the current effective user, and forced to mode
///   `0600`. Directory or file errors are reported as
///   [`LoggingError::CreateLogDir`] or [`LoggingError::OpenLogFile`].
/// * The subscriber is installed with `try_init`. If another global subscriber
///   is already active, [`LoggingError::InstallSubscriber`] is returned.
///
/// Console output goes to stderr. Text output uses ANSI only when
/// [`LogColor::Always`] is set, or when [`LogColor::Auto`] sees a terminal on
/// stderr with `NO_COLOR` unset or empty. JSON output and all file output
/// never include ANSI escapes. The file layer shares a mutex-protected `File`
/// and flushes each record as it is written.
///
/// Console and file output can be enabled together and use the same format.
pub fn init(options: &LoggingOptions) -> Result<LoggingGuard, LoggingError> {
    let filter_text = if options.filter.trim().is_empty() {
        DEFAULT_FILTER.to_string()
    } else {
        options.filter.clone()
    };
    let env_filter = EnvFilter::try_new(&filter_text)
        .map_err(|source| LoggingError::InvalidFilter(format!("{filter_text:?}: {source}")))?;

    if !options.console && options.file.is_none() {
        return Err(LoggingError::NoSink);
    }

    let mut layers: Vec<BoxedLayer> = Vec::new();
    if options.console {
        layers.push(console_layer(options.format, options.color));
    }
    if let Some(path) = &options.file {
        let writer = open_log_file(path)?;
        layers.push(file_layer(options.format, writer));
    }

    let subscriber = tracing_subscriber::registry().with(layers).with(env_filter);
    subscriber
        .try_init()
        .map_err(|source| LoggingError::InstallSubscriber(source.to_string()))?;

    Ok(LoggingGuard {
        log_file: options.file.clone(),
        filter: filter_text,
        format: options.format,
        color: options.color,
        console: options.console,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).expect("metadata").permissions().mode() & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn open_log_file_creates_private_dirs_and_tightens_existing_file() {
        let dir = tempdir().expect("tempdir");
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).expect("chmod");
        let log_dir = dir.path().join("logs");
        fs::create_dir(&log_dir).expect("mkdir");
        fs::set_permissions(&log_dir, fs::Permissions::from_mode(0o755)).expect("chmod log dir");
        let log_path = log_dir.join("opnrs.log");
        fs::write(&log_path, b"existing\n").expect("write");
        fs::set_permissions(&log_path, fs::Permissions::from_mode(0o644)).expect("chmod log");

        let _guard = open_log_file(&log_path).expect("open");
        assert_eq!(mode(&log_dir), 0o700);
        assert_eq!(mode(&log_path), 0o600);
        assert_eq!(fs::read_to_string(&log_path).expect("read"), "existing\n");
    }

    #[cfg(unix)]
    #[test]
    fn open_log_file_creates_nested_private_dirs() {
        let dir = tempdir().expect("tempdir");
        let nested = dir.path().join("var").join("log").join("opnrs");
        let log_path = nested.join("opnrsd.log");
        let _guard = open_log_file(&log_path).expect("open");
        assert_eq!(mode(&dir.path().join("var")), 0o700);
        assert_eq!(mode(&dir.path().join("var").join("log")), 0o700);
        assert_eq!(mode(&nested), 0o700);
        assert_eq!(mode(&log_path), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn open_log_file_rejects_symlinks_and_non_regular_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().expect("tempdir");
        let log_dir = dir.path().join("logs");
        fs::create_dir(&log_dir).expect("mkdir");
        let target = dir.path().join("target.txt");
        fs::write(&target, b"target").expect("write");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).expect("chmod");
        let link = log_dir.join("opnrs.log");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let err = open_log_file(&link).expect_err("symlink file must be rejected");
        assert!(matches!(err, LoggingError::OpenLogFile { .. }));
        assert_eq!(fs::read_to_string(&target).expect("read"), "target");
        assert_eq!(mode(&target), 0o644);

        let dir_link = dir.path().join("logs-link");
        std::os::unix::fs::symlink(&log_dir, &dir_link).expect("symlink dir");
        let err = open_log_file(&dir_link.join("x.log")).expect_err("symlink dir must fail");
        assert!(matches!(err, LoggingError::CreateLogDir { .. }));

        let err = open_log_file(&log_dir).expect_err("directory path must fail");
        assert!(matches!(err, LoggingError::OpenLogFile { .. }));
    }
}
