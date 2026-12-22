//! Structured validation reports shared by every configuration model.
//!
//! [`ValidationReport::into_result`] logs failing reports at debug level with
//! the error and warning counts and the issue codes. Issue messages are kept
//! in the returned error only.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
}

/// A single validation finding with a dotted path into the configuration tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    pub path: String,
    pub code: String,
    pub message: String,
    pub severity: Severity,
}

impl ValidationIssue {
    pub fn error(
        path: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        ValidationIssue {
            path: path.into(),
            code: code.into(),
            message: message.into(),
            severity: Severity::Error,
        }
    }

    pub fn warning(
        path: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        ValidationIssue {
            path: path.into(),
            code: code.into(),
            message: message.into(),
            severity: Severity::Warning,
        }
    }
}

/// Accumulates validation findings from multiple subsystems.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    issues: Vec<ValidationIssue>,
}

impl ValidationReport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, issue: ValidationIssue) {
        self.issues.push(issue);
    }

    pub fn error(
        &mut self,
        path: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.push(ValidationIssue::error(path, code, message));
    }

    pub fn warning(
        &mut self,
        path: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.push(ValidationIssue::warning(path, code, message));
    }

    pub fn extend(&mut self, other: ValidationReport) {
        self.issues.extend(other.issues);
    }

    /// Merge another report, prefixing every non-empty issue path with `prefix`.
    pub fn extend_prefixed(&mut self, prefix: &str, other: ValidationReport) {
        for mut issue in other.issues {
            issue.path = if issue.path.is_empty() {
                prefix.to_string()
            } else if prefix.is_empty() {
                issue.path
            } else {
                format!("{prefix}.{}", issue.path)
            };
            self.issues.push(issue);
        }
    }

    pub fn is_valid(&self) -> bool {
        !self.has_errors()
    }

    pub fn has_errors(&self) -> bool {
        self.issues.iter().any(|i| i.severity == Severity::Error)
    }

    pub fn issues(&self) -> &[ValidationIssue] {
        &self.issues
    }

    pub fn errors(&self) -> impl Iterator<Item = &ValidationIssue> {
        self.issues.iter().filter(|i| i.severity == Severity::Error)
    }

    pub fn warnings(&self) -> impl Iterator<Item = &ValidationIssue> {
        self.issues
            .iter()
            .filter(|i| i.severity == Severity::Warning)
    }

    pub fn error_count(&self) -> usize {
        self.errors().count()
    }

    pub fn warning_count(&self) -> usize {
        self.warnings().count()
    }

    /// Convert to a `Result`, formatting all errors into `Error::Validation`.
    ///
    /// A report with errors logs a debug summary containing the error count,
    /// warning count and issue codes before returning the error.
    pub fn into_result(self) -> Result<()> {
        if !self.has_errors() {
            return Ok(());
        }
        let errors = self.error_count();
        let warnings = self.warning_count();
        let codes: Vec<&str> = self.errors().map(|issue| issue.code.as_str()).collect();
        tracing::debug!(
            event = "validation.report_failed",
            errors = errors,
            warnings = warnings,
            codes = ?codes,
            "validation report contains errors"
        );
        let mut msg = String::new();
        for (i, issue) in self.errors().enumerate() {
            if i > 0 {
                msg.push_str("; ");
            }
            let _ = write!(msg, "{} [{}]: {}", issue.path, issue.code, issue.message);
        }
        Err(Error::Validation(msg))
    }

    pub fn into_vec(self) -> Vec<ValidationIssue> {
        self.issues
    }
}

impl From<Vec<ValidationIssue>> for ValidationReport {
    fn from(issues: Vec<ValidationIssue>) -> Self {
        ValidationReport { issues }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_many_preserves_order() {
        let mut r = ValidationReport::new();
        r.push(ValidationIssue::error("a", "c", "m"));
        r.push(ValidationIssue::warning("b", "c", "m"));
        let codes: Vec<_> = r.into_vec().into_iter().map(|i| i.path).collect();
        assert_eq!(codes, vec!["a", "b"]);
    }

    #[test]
    fn from_vec_and_serde() {
        let report: ValidationReport = vec![ValidationIssue::warning("p", "c", "m")].into();
        let json = serde_json::to_string(&report).unwrap();
        let back: ValidationReport = serde_json::from_str(&json).unwrap();
        assert_eq!(report, back);
    }

    #[test]
    fn empty_prefix_keeps_paths() {
        let mut inner = ValidationReport::new();
        inner.error("x.y", "c", "m");
        let mut outer = ValidationReport::new();
        outer.extend_prefixed("", inner);
        assert_eq!(outer.issues()[0].path, "x.y");
    }

    #[test]
    fn multiple_errors_joined_in_message() {
        let mut r = ValidationReport::new();
        r.error("a", "c1", "m1");
        r.error("b", "c2", "m2");
        let msg = r.into_result().unwrap_err().to_string();
        assert!(msg.contains("a [c1]") && msg.contains("b [c2]"));
    }
}
