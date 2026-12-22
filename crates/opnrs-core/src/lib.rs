//! Core primitives shared by all OPNrs crates.
//!
//! This crate deliberately contains no feature-specific configuration models.
//! It provides the building blocks every subsystem uses:
//!
//! * [`error::Error`] — the common error type
//! * [`id::Id`] — validated identifiers used for rules, aliases, users, …
//! * [`validation`] — structured validation reports
//! * [`exec`] — shell-less command execution with redaction and dry-run mocks
//! * [`fs`] — atomic, permission-aware file writes
//! * [`artifact`] — declarative files and commands produced by plugins
//! * [`crypto`] — hashing, HMAC and secure random tokens
//! * [`audit`] — append-only audit trail
//!
//! Logging goes through the `tracing` facade. Command starts and failures use
//! [`exec::CommandSpec::redacted`], and cryptographic material or file contents
//! are never emitted in log events.

pub mod artifact;
pub mod audit;
pub mod crypto;
pub mod error;
pub mod exec;
pub mod fs;
pub mod id;
pub mod testing;
pub mod validation;

pub use artifact::{Artifact, MenuEntry, RenderOutput};
pub use audit::{AuditEvent, AuditOutcome, AuditSink, JsonlAuditLog, MemoryAuditLog};
pub use error::{Error, Result};
pub use exec::{run_checked, CommandExecutor, CommandOutput, CommandSpec, SystemExecutor};
pub use id::Id;
pub use validation::{Severity, ValidationIssue, ValidationReport};
