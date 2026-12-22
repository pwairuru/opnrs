//! Startup banner assembly for `opnrsd`.
//!
//! The banner is built from resolved serve settings and a snapshot of process
//! environment variables. It is emitted once after logging is initialized and
//! before configuration is loaded so that configuration failures still appear
//! after the banner.

use std::collections::BTreeMap;
use std::path::PathBuf;

use chrono::{SecondsFormat, Utc};
use opnrs_logging::{redact_argv, redact_env, BannerInfo, LogColor, LogFormat, REDACTED, UNSET};

/// Relative path of the default serve log file below the deployment root.
pub const DEFAULT_LOG_SUBPATH: &str = "var/log/opnrs/opnrsd.log";

/// Environment variable names always listed in the banner, in display order.
pub const RECOGNIZED_ENV: [&str; 6] = [
    "OPNRS_LOG",
    "OPNRS_LOG_FORMAT",
    "OPNRS_LOG_COLOR",
    "OPNRS_LOG_FILE",
    "OPNRS_ADMIN_PASSWORD",
    "NO_COLOR",
];

/// Prefix used to discover additional OPNrs environment variables.
const OPNRS_ENV_PREFIX: &str = "OPNRS_";

/// Return the current UTC time as an RFC 3339 string with second precision.
pub fn utc_now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Collect and redact environment entries for the startup banner.
///
/// Names from [`RECOGNIZED_ENV`] always appear first in fixed order. Any
/// other set variable whose name starts with `OPNRS_` follows in sorted order
/// without duplicates. Each value goes through [`opnrs_logging::redact_env`]
/// so unset variables show `<unset>` and sensitive values show `<redacted>`.
/// Unrelated variables such as `PATH` or `HOME` are ignored.
pub fn collect_environment<I, K, V>(vars: I) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut values = BTreeMap::new();
    for (name, value) in vars {
        values.insert(name.as_ref().to_string(), value.as_ref().to_string());
    }

    let mut entries = Vec::new();
    for name in RECOGNIZED_ENV {
        entries.push((
            name.to_string(),
            redact_env(name, values.get(name).map(String::as_str)),
        ));
    }
    for (name, value) in &values {
        if name.starts_with(OPNRS_ENV_PREFIX) && !RECOGNIZED_ENV.contains(&name.as_str()) {
            entries.push((name.clone(), redact_env(name, Some(value))));
        }
    }
    entries
}

/// Return the current process command line as lossy UTF-8 strings.
///
/// Values are redacted later by [`build_banner`] and again when the banner is
/// rendered.
pub fn process_invocation() -> Vec<String> {
    std::env::args_os()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect()
}

/// Snapshot the current process environment for banner display.
pub fn process_environment_entries() -> Vec<(String, String)> {
    collect_environment(std::env::vars_os().map(|(name, value)| {
        (
            name.to_string_lossy().into_owned(),
            value.to_string_lossy().into_owned(),
        )
    }))
}

/// Effective serve settings shown in the startup banner.
#[derive(Debug, Clone)]
pub struct BannerFields {
    /// Command label such as `serve` or `serve (default)`.
    pub command: String,
    /// Deployment root.
    pub root: PathBuf,
    /// Effective configuration file path.
    pub config: PathBuf,
    /// Listen address passed on the command line, if any.
    pub listen: Option<String>,
    /// TLS certificate path passed on the command line, if any.
    pub tls_cert: Option<PathBuf>,
    /// TLS key path passed on the command line, if any.
    pub tls_key: Option<PathBuf>,
    /// Administrator username used when creating the initial account.
    pub admin_user: String,
    /// Whether a non-empty administrator password was supplied.
    pub admin_password_set: bool,
    /// Whether the OpenBSD sandbox was disabled with a flag.
    pub no_sandbox: bool,
    /// Whether simulation mode was enabled.
    pub simulate: bool,
    /// Effective filter directives.
    pub log_filter: String,
    /// Effective log format.
    pub log_format: LogFormat,
    /// Effective console color policy.
    pub log_color: LogColor,
    /// Effective log file path, or `None` when the file sink is off.
    pub log_file: Option<PathBuf>,
    /// Whether console logging to stderr is enabled.
    pub log_console: bool,
    /// Command line arguments before redaction.
    pub invocation: Vec<String>,
    /// Environment entries already passed through [`collect_environment`].
    pub environment: Vec<(String, String)>,
}

fn from_config() -> String {
    "<from config>".to_string()
}

fn path_or_config(path: Option<&PathBuf>) -> String {
    path.map(|path| path.display().to_string())
        .unwrap_or_else(from_config)
}

/// Assemble banner information from resolved startup fields and a timestamp.
///
/// The invocation is passed through [`opnrs_logging::redact_argv`]. The
/// administrator password value is never part of the banner; only its
/// presence is shown as `<redacted>` or `<unset>`.
pub fn build_banner(fields: &BannerFields, timestamp: String) -> BannerInfo {
    let arguments = vec![
        ("command".to_string(), fields.command.clone()),
        ("root".to_string(), fields.root.display().to_string()),
        ("config".to_string(), fields.config.display().to_string()),
        (
            "listen".to_string(),
            fields.listen.clone().unwrap_or_else(from_config),
        ),
        (
            "tls_cert".to_string(),
            path_or_config(fields.tls_cert.as_ref()),
        ),
        (
            "tls_key".to_string(),
            path_or_config(fields.tls_key.as_ref()),
        ),
        ("admin_user".to_string(), fields.admin_user.clone()),
        (
            "admin_password".to_string(),
            if fields.admin_password_set {
                REDACTED.to_string()
            } else {
                UNSET.to_string()
            },
        ),
        ("no_sandbox".to_string(), fields.no_sandbox.to_string()),
        ("simulate".to_string(), fields.simulate.to_string()),
        ("log_level".to_string(), fields.log_filter.clone()),
        ("log_format".to_string(), fields.log_format.to_string()),
        ("log_color".to_string(), fields.log_color.to_string()),
        (
            "log_file".to_string(),
            fields
                .log_file
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "<disabled>".to_string()),
        ),
        (
            "log_console".to_string(),
            if fields.log_console { "on" } else { "off" }.to_string(),
        ),
    ];

    let logging = vec![
        (
            "console".to_string(),
            if fields.log_console {
                "on (stderr)"
            } else {
                "off"
            }
            .to_string(),
        ),
        (
            "file".to_string(),
            fields
                .log_file
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "off".to_string()),
        ),
        ("format".to_string(), fields.log_format.to_string()),
        ("color".to_string(), fields.log_color.to_string()),
        ("filter".to_string(), fields.log_filter.clone()),
    ];

    BannerInfo {
        title: "OPNrs".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        platform: format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
        pid: std::process::id(),
        timestamp,
        invocation: redact_argv(fields.invocation.iter().map(String::as_str)),
        arguments,
        environment: fields.environment.clone(),
        logging,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_fields() -> BannerFields {
        BannerFields {
            command: "serve".to_string(),
            root: PathBuf::from("/tmp/opnrs-root"),
            config: PathBuf::from("/tmp/opnrs-root/etc/opnrs/config.toml"),
            listen: Some("127.0.0.1:8443".to_string()),
            tls_cert: None,
            tls_key: None,
            admin_user: "admin".to_string(),
            admin_password_set: true,
            no_sandbox: true,
            simulate: false,
            log_filter: "info".to_string(),
            log_format: LogFormat::Text,
            log_color: LogColor::Never,
            log_file: Some(PathBuf::from("/tmp/opnrs-root/var/log/opnrs/opnrsd.log")),
            log_console: true,
            invocation: vec![
                "opnrsd".to_string(),
                "serve".to_string(),
                "--admin-password".to_string(),
                "hunter2".to_string(),
                "--api-token=abc123".to_string(),
                "--admin-password=other".to_string(),
            ],
            environment: collect_environment([
                ("OPNRS_LOG", "debug"),
                ("OPNRS_ADMIN_PASSWORD", "hunter2"),
                ("NO_COLOR", "1"),
                ("PATH", "/usr/bin"),
                ("OPNRS_CUSTOM_SECRET", "s3cret"),
                ("OPNRS_EXTRA", "extra"),
            ]),
        }
    }

    #[test]
    fn collect_environment_keeps_recognized_order_and_discovers_extra_vars() {
        let entries = collect_environment([
            ("OPNRS_LOG", "debug"),
            ("OPNRS_ADMIN_PASSWORD", "hunter2"),
            ("NO_COLOR", "1"),
            ("PATH", "/usr/bin"),
            ("HOME", "/root"),
            ("OPNRS_TOKEN", "tok"),
            ("OPNRS_EXTRA", "extra"),
            ("OPNRS_ALPHA", "alpha"),
        ]);

        let names: Vec<&str> = entries.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "OPNRS_LOG",
                "OPNRS_LOG_FORMAT",
                "OPNRS_LOG_COLOR",
                "OPNRS_LOG_FILE",
                "OPNRS_ADMIN_PASSWORD",
                "NO_COLOR",
                "OPNRS_ALPHA",
                "OPNRS_EXTRA",
                "OPNRS_TOKEN",
            ]
        );

        let value = |name: &str| {
            entries
                .iter()
                .find(|(entry, _)| entry == name)
                .map(|(_, value)| value.as_str())
                .unwrap()
        };
        assert_eq!(value("OPNRS_LOG"), "debug");
        assert_eq!(value("OPNRS_LOG_FORMAT"), UNSET);
        assert_eq!(value("OPNRS_LOG_COLOR"), UNSET);
        assert_eq!(value("OPNRS_LOG_FILE"), UNSET);
        assert_eq!(value("OPNRS_ADMIN_PASSWORD"), REDACTED);
        assert_eq!(value("NO_COLOR"), "1");
        assert_eq!(value("OPNRS_ALPHA"), "alpha");
        assert_eq!(value("OPNRS_EXTRA"), "extra");
        assert_eq!(value("OPNRS_TOKEN"), REDACTED);
        assert!(!names.contains(&"PATH"));
        assert!(!names.contains(&"HOME"));
    }

    #[test]
    fn collect_environment_handles_unset_and_empty_sensitive_values() {
        let entries = collect_environment([("OPNRS_ADMIN_PASSWORD", "")]);
        let value = |name: &str| {
            entries
                .iter()
                .find(|(entry, _)| entry == name)
                .map(|(_, value)| value.as_str())
                .unwrap()
        };
        assert_eq!(value("OPNRS_LOG"), UNSET);
        assert_eq!(value("OPNRS_ADMIN_PASSWORD"), "<empty>");
    }

    #[test]
    fn build_banner_includes_effective_fields_and_redacts_secrets() {
        let fields = sample_fields();
        let banner = build_banner(&fields, "2026-12-15T10:42:07Z".to_string());
        let rendered = banner.render();

        assert_eq!(banner.title, "OPNrs");
        assert_eq!(banner.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(
            banner.platform,
            format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH)
        );
        assert_eq!(banner.pid, std::process::id());
        assert_eq!(banner.timestamp, "2026-12-15T10:42:07Z");

        for expected in [
            format!("OPNrs {}", env!("CARGO_PKG_VERSION")),
            "Platform: ".to_string(),
            "PID: ".to_string(),
            "Timestamp: 2026-12-15T10:42:07Z".to_string(),
            "Invocation: opnrsd serve --admin-password <redacted> --api-token=<redacted> --admin-password=<redacted>".to_string(),
            "Startup arguments:".to_string(),
            "command = serve".to_string(),
            "root = /tmp/opnrs-root".to_string(),
            "config = /tmp/opnrs-root/etc/opnrs/config.toml".to_string(),
            "listen = 127.0.0.1:8443".to_string(),
            "tls_cert = <from config>".to_string(),
            "tls_key = <from config>".to_string(),
            "admin_user = admin".to_string(),
            "admin_password = <redacted>".to_string(),
            "no_sandbox = true".to_string(),
            "simulate = false".to_string(),
            "log_level = info".to_string(),
            "log_format = text".to_string(),
            "log_color = never".to_string(),
            "log_file = /tmp/opnrs-root/var/log/opnrs/opnrsd.log".to_string(),
            "log_console = on".to_string(),
            "Environment:".to_string(),
            "OPNRS_LOG = debug".to_string(),
            "OPNRS_LOG_FORMAT = <unset>".to_string(),
            "OPNRS_ADMIN_PASSWORD = <redacted>".to_string(),
            "NO_COLOR = 1".to_string(),
            "OPNRS_CUSTOM_SECRET = <redacted>".to_string(),
            "OPNRS_EXTRA = extra".to_string(),
            "Logging:".to_string(),
            "console = on (stderr)".to_string(),
            "file = /tmp/opnrs-root/var/log/opnrs/opnrsd.log".to_string(),
            "format = text".to_string(),
            "color = never".to_string(),
            "filter = info".to_string(),
        ] {
            assert!(rendered.contains(&expected), "banner missing {expected:?}\n{rendered}");
        }

        for secret in ["hunter2", "abc123", "other", "s3cret", "PATH"] {
            assert!(
                !rendered.contains(secret),
                "banner leaked {secret:?}\n{rendered}"
            );
        }
    }

    #[test]
    fn build_banner_shows_unset_password_and_disabled_file() {
        let mut fields = sample_fields();
        fields.command = "serve (default)".to_string();
        fields.listen = None;
        fields.admin_password_set = false;
        fields.no_sandbox = false;
        fields.log_file = None;
        fields.log_console = false;
        fields.log_format = LogFormat::Json;
        fields.log_color = LogColor::Auto;

        let banner = build_banner(&fields, "now".to_string());
        let rendered = banner.render();
        for expected in [
            "command = serve (default)",
            "listen = <from config>",
            "admin_password = <unset>",
            "no_sandbox = false",
            "log_format = json",
            "log_color = auto",
            "log_file = <disabled>",
            "log_console = off",
            "console = off",
            "file = off",
            "format = json",
            "color = auto",
        ] {
            assert!(
                rendered.contains(expected),
                "missing {expected:?}\n{rendered}"
            );
        }
    }

    #[test]
    fn utc_timestamp_has_second_precision_and_z_suffix() {
        let timestamp = utc_now_rfc3339();
        assert_eq!(timestamp.len(), 20, "timestamp: {timestamp}");
        assert!(timestamp.ends_with('Z'), "timestamp: {timestamp}");
        assert_eq!(timestamp.matches(':').count(), 2, "timestamp: {timestamp}");
        assert!(timestamp.is_ascii());
    }
}
