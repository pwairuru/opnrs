//! System and web UI settings.
//!
//! Validation methods return findings in a `ValidationReport`; failure and
//! warning summaries are logged by [`crate::Config::validate`].

use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

fn default_hostname() -> String {
    "opnrs".into()
}

fn default_domain() -> String {
    "lan".into()
}

fn default_timezone() -> String {
    "UTC".into()
}

fn default_listen() -> String {
    // Safe default: local-only HTTP. Configure a LAN address together with TLS
    // (web.tls.cert_path / key_path) to expose the UI to the network.
    "127.0.0.1:8080".into()
}

fn default_idle() -> u64 {
    1800
}

fn default_absolute() -> u64 {
    43_200
}

fn default_max_attempts() -> u32 {
    5
}

fn default_lockout() -> u64 {
    900
}

/// UI colour theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Theme {
    #[default]
    Opnsense,
    OpnsenseDark,
}

impl Theme {
    pub fn as_str(&self) -> &'static str {
        match self {
            Theme::Opnsense => "opnsense",
            Theme::OpnsenseDark => "opnsense-dark",
        }
    }
}

/// General system identity settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemConfig {
    pub hostname: String,
    pub domain: String,
    pub timezone: String,
    pub dns_servers: Vec<IpAddr>,
}

impl Default for SystemConfig {
    fn default() -> Self {
        SystemConfig {
            hostname: default_hostname(),
            domain: default_domain(),
            timezone: default_timezone(),
            dns_servers: Vec::new(),
        }
    }
}

impl SystemConfig {
    /// Fully qualified host name (`hostname.domain`).
    pub fn fqdn(&self) -> String {
        format!("{}.{}", self.hostname, self.domain)
    }

    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();
        if !valid_hostname_label(&self.hostname) {
            report.error(
                "hostname",
                "invalid_hostname",
                "hostname must be 1-63 lowercase letters, digits or hyphens and not start/end with a hyphen",
            );
        }
        if !valid_dns_name(&self.domain) {
            report.error(
                "domain",
                "invalid_domain",
                "domain must be a valid DNS name (labels 1-63 chars, total <= 253, no trailing dot)",
            );
        }
        if !valid_timezone(&self.timezone) {
            report.error(
                "timezone",
                "invalid_timezone",
                "timezone must be a relative path like Europe/Berlin using letters, digits, '/', '_', '+', '-'",
            );
        }
        let mut seen = std::collections::HashSet::new();
        for (i, ip) in self.dns_servers.iter().enumerate() {
            if ip.is_unspecified() || ip.is_multicast() {
                report.error(
                    format!("dns_servers[{i}]"),
                    "invalid_dns_server",
                    "DNS server must be a unicast IP address",
                );
            }
            if !seen.insert(*ip) {
                report.error(
                    format!("dns_servers[{i}]"),
                    "duplicate_dns_server",
                    "DNS server is listed more than once",
                );
            }
        }
        report
    }
}

/// TLS certificate/key paths and client certificate authentication for the admin web UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TlsConfig {
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    /// Trusted client CA bundle for mTLS. Setting it enables client certificate requests.
    pub client_ca_path: Option<String>,
    /// Require a client certificate; only meaningful when `client_ca_path` is set.
    pub require_client_cert: bool,
}

impl TlsConfig {
    pub fn is_enabled(&self) -> bool {
        self.cert_path.is_some() && self.key_path.is_some()
    }
}

/// Web interface settings (network listener, sessions, login throttling, theme).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebConfig {
    pub listen: String,
    pub tls: TlsConfig,
    pub session_idle_timeout_secs: u64,
    pub session_absolute_timeout_secs: u64,
    pub login_max_attempts: u32,
    pub login_lockout_secs: u64,
    pub theme: Theme,
    /// Serve `Secure` cookies (defaults to true; automatically required when TLS is on).
    pub secure_cookies: bool,
    /// Tokio worker threads (1-256). `None` uses `--threads`, `OPNRS_THREADS`,
    /// or the available CPU count.
    pub worker_threads: Option<u16>,
    /// Maximum Tokio blocking pool threads (1-1024). `None` uses
    /// `--blocking-threads`, `OPNRS_BLOCKING_THREADS`, or a bounded default
    /// derived from the worker thread count.
    pub blocking_threads: Option<u16>,
}

impl Default for WebConfig {
    fn default() -> Self {
        WebConfig {
            listen: default_listen(),
            tls: TlsConfig::default(),
            session_idle_timeout_secs: default_idle(),
            session_absolute_timeout_secs: default_absolute(),
            login_max_attempts: default_max_attempts(),
            login_lockout_secs: default_lockout(),
            theme: Theme::default(),
            // Force `Secure` cookies even behind a TLS-terminating reverse proxy.
            // When TLS is enabled in `web.tls` cookies are always Secure.
            secure_cookies: false,
            worker_threads: None,
            blocking_threads: None,
        }
    }
}

impl WebConfig {
    pub fn listen_addr(&self) -> Option<SocketAddr> {
        self.listen.parse().ok()
    }

    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();
        match self.listen_addr() {
            None => report.error(
                "listen",
                "invalid_listen",
                "listen must be a socket address such as 0.0.0.0:8443 or 127.0.0.1:8080",
            ),
            Some(addr) => {
                if addr.port() == 0 {
                    report.error("listen", "invalid_port", "listen port must not be 0");
                }
                if !addr.ip().is_loopback()
                    && !self.tls.is_enabled()
                    && self.tls.cert_path.is_none()
                    && self.tls.key_path.is_none()
                {
                    report.warning(
                        "tls",
                        "tls_not_configured",
                        "web UI listens on a non-loopback address without TLS; configure tls.cert_path and tls.key_path",
                    );
                }
            }
        }
        match (&self.tls.cert_path, &self.tls.key_path) {
            (Some(cert), Some(key)) => {
                if !valid_absolute_path(cert) {
                    report.error(
                        "tls.cert_path",
                        "invalid_path",
                        "certificate path must be an absolute path without control characters",
                    );
                }
                if !valid_absolute_path(key) {
                    report.error(
                        "tls.key_path",
                        "invalid_path",
                        "key path must be an absolute path without control characters",
                    );
                }
                if cert == key {
                    report.error(
                        "tls.key_path",
                        "same_path",
                        "certificate and key must be different files",
                    );
                }
            }
            (None, None) => {}
            _ => report.error(
                "tls",
                "incomplete_tls",
                "both tls.cert_path and tls.key_path must be set together",
            ),
        }
        let client_ca_configured = self
            .tls
            .client_ca_path
            .as_deref()
            .is_some_and(|path| !path.is_empty());
        if let Some(ca_path) = &self.tls.client_ca_path {
            if !valid_absolute_path(ca_path) {
                report.error(
                    "tls.client_ca_path",
                    "invalid_path",
                    "client CA path must be an absolute path without control characters",
                );
            }
        }
        if self.tls.require_client_cert && !client_ca_configured {
            report.error(
                "tls.client_ca_path",
                "client_ca_required",
                "require_client_cert needs tls.client_ca_path",
            );
        }
        if client_ca_configured && !self.tls.is_enabled() {
            report.error(
                "tls",
                "client_ca_without_tls",
                "tls.client_ca_path requires tls.cert_path and tls.key_path",
            );
        }
        if self.session_idle_timeout_secs == 0 {
            report.error(
                "session_idle_timeout_secs",
                "zero",
                "idle timeout must be > 0",
            );
        }
        if self.session_absolute_timeout_secs == 0 {
            report.error(
                "session_absolute_timeout_secs",
                "zero",
                "absolute timeout must be > 0",
            );
        }
        if self.session_idle_timeout_secs > self.session_absolute_timeout_secs {
            report.error(
                "session_idle_timeout_secs",
                "idle_exceeds_absolute",
                "idle timeout must not exceed the absolute timeout",
            );
        }
        if self.login_max_attempts == 0 || self.login_max_attempts > 1000 {
            report.error(
                "login_max_attempts",
                "out_of_range",
                "login max attempts must be between 1 and 1000",
            );
        }
        if self.login_lockout_secs == 0 {
            report.error("login_lockout_secs", "zero", "lockout duration must be > 0");
        }
        if let Some(worker_threads) = self.worker_threads {
            if !(1..=256).contains(&worker_threads) {
                report.error(
                    "worker_threads",
                    "out_of_range",
                    "worker_threads must be between 1 and 256",
                );
            }
        }
        if let Some(blocking_threads) = self.blocking_threads {
            if !(1..=1024).contains(&blocking_threads) {
                report.error(
                    "blocking_threads",
                    "out_of_range",
                    "blocking_threads must be between 1 and 1024",
                );
            }
        }
        if let (Some(worker_threads), Some(blocking_threads)) =
            (self.worker_threads, self.blocking_threads)
        {
            if (1..=256).contains(&worker_threads)
                && (1..=1024).contains(&blocking_threads)
                && blocking_threads < worker_threads
            {
                report.warning(
                    "blocking_threads",
                    "below_worker_threads",
                    "blocking_threads is smaller than worker_threads; blocking tasks may queue under load",
                );
            }
        }
        report
    }
}

/// Lowercase RFC 1123 single label as used for hostnames.
pub fn valid_hostname_label(label: &str) -> bool {
    if label.is_empty() || label.len() > 63 {
        return false;
    }
    if label.starts_with('-') || label.ends_with('-') {
        return false;
    }
    label
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// DNS name with one or more labels (no trailing dot, total <= 253).
pub fn valid_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 || name.ends_with('.') {
        return false;
    }
    name.split('.').all(valid_hostname_label)
}

fn valid_timezone(tz: &str) -> bool {
    if tz.is_empty() || tz.len() > 64 || tz.starts_with('/') || tz.ends_with('/') {
        return false;
    }
    if tz
        .split('/')
        .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return false;
    }
    tz.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '+' | '-'))
}

fn valid_absolute_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 1024
        && !path.ends_with('/')
        && !path.contains("//")
        && path
            .split('/')
            .skip(1)
            .all(|p| !p.is_empty() && p != "." && p != "..")
        && !path.chars().any(|c| c.is_control())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_web_config_is_valid() {
        assert!(WebConfig::default().validate().is_valid());
    }

    #[test]
    fn fqdn_joins_hostname_and_domain() {
        let s = SystemConfig::default();
        assert_eq!(s.fqdn(), "opnrs.lan");
    }

    #[test]
    fn loopback_http_has_no_tls_warning() {
        let w = WebConfig::default();
        assert_eq!(w.listen, "127.0.0.1:8080");
        assert_eq!(w.worker_threads, None);
        assert_eq!(w.blocking_threads, None);
        assert_eq!(w.validate().error_count(), 0);
        assert_eq!(w.validate().warning_count(), 0);
    }

    #[test]
    fn thread_settings_toml_and_json_roundtrip() {
        let w = WebConfig {
            worker_threads: Some(2),
            blocking_threads: Some(8),
            ..WebConfig::default()
        };
        let toml_text = toml::to_string(&w).unwrap();
        let from_toml: WebConfig = toml::from_str(&toml_text).unwrap();
        assert_eq!(from_toml, w);
        let json_text = serde_json::to_string(&w).unwrap();
        let from_json: WebConfig = serde_json::from_str(&json_text).unwrap();
        assert_eq!(from_json, w);

        // Partial documents keep serde defaults for the missing fields.
        let partial_toml: WebConfig =
            toml::from_str("worker_threads = 1\nblocking_threads = 4").unwrap();
        assert_eq!(partial_toml.worker_threads, Some(1));
        assert_eq!(partial_toml.blocking_threads, Some(4));
        assert_eq!(partial_toml.listen, "127.0.0.1:8080");
        let partial_json: WebConfig =
            serde_json::from_str(r#"{"worker_threads":3,"blocking_threads":12}"#).unwrap();
        assert_eq!(partial_json.worker_threads, Some(3));
        assert_eq!(partial_json.blocking_threads, Some(12));
        assert_eq!(partial_json.listen, "127.0.0.1:8080");
    }

    #[test]
    fn thread_settings_validation_boundaries() {
        let worker = |n: u16| WebConfig {
            worker_threads: Some(n),
            ..WebConfig::default()
        };
        for invalid in [0, 257] {
            let report = worker(invalid).validate();
            assert!(
                report
                    .errors()
                    .any(|i| i.path == "worker_threads" && i.code == "out_of_range"),
                "worker_threads={invalid}: {:?}",
                report.issues()
            );
        }
        for valid in [1, 256] {
            let report = worker(valid).validate();
            assert_eq!(report.error_count(), 0, "worker_threads={valid}");
            assert_eq!(report.warning_count(), 0, "worker_threads={valid}");
        }

        let blocking = |n: u16| WebConfig {
            blocking_threads: Some(n),
            ..WebConfig::default()
        };
        for invalid in [0, 1025] {
            let report = blocking(invalid).validate();
            assert!(
                report
                    .errors()
                    .any(|i| i.path == "blocking_threads" && i.code == "out_of_range"),
                "blocking_threads={invalid}: {:?}",
                report.issues()
            );
        }
        for valid in [1, 1024] {
            let report = blocking(valid).validate();
            assert_eq!(report.error_count(), 0, "blocking_threads={valid}");
            assert_eq!(report.warning_count(), 0, "blocking_threads={valid}");
        }
    }

    #[test]
    fn blocking_below_worker_threads_warns() {
        let w = WebConfig {
            worker_threads: Some(8),
            blocking_threads: Some(4),
            ..WebConfig::default()
        };
        let report = w.validate();
        assert!(report.is_valid());
        assert!(report
            .warnings()
            .any(|i| i.path == "blocking_threads" && i.code == "below_worker_threads"));
    }

    #[test]
    fn non_loopback_without_tls_warns() {
        let w = WebConfig {
            listen: "0.0.0.0:8443".into(),
            ..WebConfig::default()
        };
        let r = w.validate();
        assert!(r.is_valid());
        assert_eq!(r.warning_count(), 1);
    }

    #[test]
    fn valid_absolute_paths_cover_common_cases() {
        assert!(valid_absolute_path("/etc/ssl/opnrs.pem"));
        assert!(!valid_absolute_path("etc/ssl/opnrs.pem"));
        assert!(!valid_absolute_path("/etc/../key.pem"));
        assert!(!valid_absolute_path("/etc//key.pem"));
        assert!(!valid_absolute_path("/etc/key\n.pem"));
    }

    #[test]
    fn timezone_accepts_common_values() {
        for tz in [
            "UTC",
            "Europe/Berlin",
            "America/Argentina/Buenos_Aires",
            "Etc/GMT+5",
        ] {
            assert!(valid_timezone(tz), "{tz}");
        }
        for tz in [
            "",
            "/UTC",
            "Europe//Berlin",
            "../etc/passwd",
            "Bad Zone",
            "UTC/",
        ] {
            assert!(!valid_timezone(tz), "{tz}");
        }
    }

    #[test]
    fn dns_name_rules() {
        assert!(valid_dns_name("lan"));
        assert!(valid_dns_name("home.example.com"));
        assert!(!valid_dns_name("home..example"));
        assert!(!valid_dns_name("home.example."));
        assert!(!valid_dns_name("Home.example"));
    }

    #[test]
    fn hostname_label_rules() {
        assert!(valid_hostname_label("fw-01"));
        assert!(!valid_hostname_label("-fw"));
        assert!(!valid_hostname_label("fw-"));
        assert!(!valid_hostname_label("fw.example"));
        assert!(!valid_hostname_label(""));
        assert!(!valid_hostname_label(&"a".repeat(64)));
    }

    fn web_with_tls(tls: TlsConfig) -> WebConfig {
        WebConfig {
            listen: "127.0.0.1:8443".into(),
            tls,
            ..WebConfig::default()
        }
    }

    fn tls_with(path: Option<&str>, require: bool) -> TlsConfig {
        TlsConfig {
            cert_path: Some("/etc/ssl/opnrs/cert.pem".into()),
            key_path: Some("/etc/ssl/opnrs/key.pem".into()),
            client_ca_path: path.map(str::to_string),
            require_client_cert: require,
        }
    }

    #[test]
    fn tls_defaults_disable_client_auth() {
        let tls = TlsConfig::default();
        assert_eq!(tls.client_ca_path, None);
        assert!(!tls.require_client_cert);
    }

    #[test]
    fn tls_client_ca_missing_fields_deserialize_to_defaults() {
        let tls: TlsConfig = serde_json::from_str(
            r#"{"cert_path":"/etc/ssl/cert.pem","key_path":"/etc/ssl/key.pem"}"#,
        )
        .unwrap();
        assert_eq!(tls.client_ca_path, None);
        assert!(!tls.require_client_cert);
    }

    #[test]
    fn tls_client_ca_valid_required_and_optional_configs_pass() {
        let required = web_with_tls(tls_with(Some("/etc/ssl/clients-ca.pem"), true));
        assert!(required.validate().is_valid());
        let optional = web_with_tls(tls_with(Some("/etc/ssl/clients-ca.pem"), false));
        assert!(optional.validate().is_valid());
    }

    #[test]
    fn tls_client_ca_invalid_paths_are_rejected() {
        for bad in ["", "etc/ssl/ca.pem", "/etc/../ca.pem", "/etc/ca\n.pem"] {
            let w = web_with_tls(tls_with(Some(bad), false));
            let report = w.validate();
            assert!(
                report
                    .errors()
                    .any(|i| i.path == "tls.client_ca_path" && i.code == "invalid_path"),
                "path {bad:?} issues: {:?}",
                report.issues()
            );
        }
    }

    #[test]
    fn tls_require_client_cert_without_ca_is_rejected() {
        let w = web_with_tls(tls_with(None, true));
        let report = w.validate();
        assert!(report
            .errors()
            .any(|i| i.path == "tls.client_ca_path" && i.code == "client_ca_required"));
    }

    #[test]
    fn tls_client_ca_without_tls_is_rejected() {
        let w = web_with_tls(TlsConfig {
            client_ca_path: Some("/etc/ssl/clients-ca.pem".into()),
            ..TlsConfig::default()
        });
        let report = w.validate();
        assert!(report
            .errors()
            .any(|i| i.path == "tls" && i.code == "client_ca_without_tls"));
    }
}
