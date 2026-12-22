//! Runtime support helpers shared by the daemon and web layer.
//!
//! This crate is deliberately synchronous and shell-free. It provides:
//!
//! * [`http`] - a minimal HTTP/1.1 client with optional TLS (rustls).
//! * [`metrics`] - a persistent, non-RRD time-series store with Prometheus text output.
//! * [`backup`] - passphrase-encrypted configuration backups (Argon2id + ChaCha20-Poly1305).
//! * [`ddns`] - RFC 2136 DNS UPDATE packet builder with TSIG and HTTP DDNS URL templates.
//! * [`notify`] - webhook and SMTP notification helpers with TLS/STARTTLS.
//! * [`probe`] - TCP reachability probe.
//!
//! All helpers log through the `tracing` facade. Passwords, keys, tokens, request
//! bodies, email bodies and decrypted backups are never logged; log records
//! carry status codes, host names, counts and error categories only.

mod net;

pub mod backup;
pub mod ddns;
pub mod http;
pub mod metrics;
pub mod notify;
pub mod probe;

use std::fmt;

pub use backup::{decrypt_backup, encrypt_backup, BACKUP_MAGIC};
pub use ddns::{
    build_rfc2136_update, expand_http_update_url, RecordType, Rfc2136Update, TsigAlgorithm,
};
pub use http::{request, HttpRequest, HttpResponse};
pub use metrics::{MetricPoint, MetricsStore};
pub use notify::{send_email, send_webhook, SmtpConfig};
pub use probe::tcp_probe;

/// Error type returned by runtime helpers.
///
/// Error messages never contain secrets (passwords, keys, tokens or bodies).
/// They may include host names, paths, status codes and error categories.
#[derive(Debug)]
pub enum RuntimeError {
    /// Underlying I/O failure.
    Io(std::io::Error),
    /// Network operation exceeded its deadline.
    Timeout(String),
    /// Caller-supplied input failed validation.
    InvalidInput(String),
    /// HTTP protocol or transport failure.
    Http(String),
    /// Non-HTTP protocol failure (for example SMTP).
    Protocol(String),
    /// TLS configuration, handshake or certificate failure.
    Tls(String),
    /// Cryptographic failure. Details are intentionally generic.
    Crypto(String),
    /// JSON serialization or deserialization failure.
    Serialization(String),
}

impl RuntimeError {
    /// Stable machine-readable code for callers and the REST API.
    pub fn code(&self) -> &'static str {
        match self {
            RuntimeError::Io(_) => "io_error",
            RuntimeError::Timeout(_) => "timeout",
            RuntimeError::InvalidInput(_) => "invalid_input",
            RuntimeError::Http(_) => "http_error",
            RuntimeError::Protocol(_) => "protocol_error",
            RuntimeError::Tls(_) => "tls_error",
            RuntimeError::Crypto(_) => "crypto_error",
            RuntimeError::Serialization(_) => "serialization_error",
        }
    }

    /// Convenience constructor for validation errors.
    pub fn invalid(msg: impl Into<String>) -> Self {
        RuntimeError::InvalidInput(msg.into())
    }

    /// Convenience constructor for cryptographic errors.
    pub fn crypto(msg: impl Into<String>) -> Self {
        RuntimeError::Crypto(msg.into())
    }

    /// Convenience constructor for HTTP errors.
    pub fn http(msg: impl Into<String>) -> Self {
        RuntimeError::Http(msg.into())
    }

    /// Convenience constructor for TLS errors.
    pub fn tls(msg: impl Into<String>) -> Self {
        RuntimeError::Tls(msg.into())
    }

    /// Convenience constructor for non-HTTP protocol errors.
    pub fn protocol(msg: impl Into<String>) -> Self {
        RuntimeError::Protocol(msg.into())
    }

    /// Convenience constructor for timeout errors.
    pub fn timeout(msg: impl Into<String>) -> Self {
        RuntimeError::Timeout(msg.into())
    }
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuntimeError::Io(e) => write!(f, "io error: {e}"),
            RuntimeError::Timeout(msg) => write!(f, "timeout: {msg}"),
            RuntimeError::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            RuntimeError::Http(msg) => write!(f, "http error: {msg}"),
            RuntimeError::Protocol(msg) => write!(f, "protocol error: {msg}"),
            RuntimeError::Tls(msg) => write!(f, "tls error: {msg}"),
            RuntimeError::Crypto(msg) => write!(f, "crypto error: {msg}"),
            RuntimeError::Serialization(msg) => write!(f, "serialization error: {msg}"),
        }
    }
}

impl std::error::Error for RuntimeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RuntimeError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for RuntimeError {
    fn from(e: std::io::Error) -> Self {
        RuntimeError::Io(e)
    }
}

impl From<serde_json::Error> for RuntimeError {
    fn from(e: serde_json::Error) -> Self {
        RuntimeError::Serialization(e.to_string())
    }
}

impl From<RuntimeError> for opnrs_core::Error {
    fn from(e: RuntimeError) -> Self {
        opnrs_core::Error::Internal(e.to_string())
    }
}

/// Result alias used by this crate.
pub type Result<T> = std::result::Result<T, RuntimeError>;
