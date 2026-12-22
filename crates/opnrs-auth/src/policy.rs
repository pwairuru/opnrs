//! Password policy evaluation.

use opnrs_core::{Error, Result};

/// Configurable password policy.
///
/// The default policy enforces a 12-character minimum, a 128-character
/// maximum, and rejects passwords containing the username. Character-class
/// requirements are opt-in; use [`PasswordPolicy::strict`] to require all of
/// them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordPolicy {
    pub min_length: usize,
    pub max_length: usize,
    pub require_uppercase: bool,
    pub require_lowercase: bool,
    pub require_digit: bool,
    pub require_symbol: bool,
    pub reject_username: bool,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            min_length: 12,
            max_length: 128,
            require_uppercase: false,
            require_lowercase: false,
            require_digit: false,
            require_symbol: false,
            reject_username: true,
        }
    }
}

impl PasswordPolicy {
    /// Strict policy: 14-character minimum, all character classes required,
    /// username rejected.
    pub fn strict() -> Self {
        Self {
            min_length: 14,
            max_length: 128,
            require_uppercase: true,
            require_lowercase: true,
            require_digit: true,
            require_symbol: true,
            reject_username: true,
        }
    }

    /// Evaluate the password and return every violated rule as a short code.
    ///
    /// Codes are returned in a stable order: `too_short`, `too_long`,
    /// `missing_uppercase`, `missing_lowercase`, `missing_digit`,
    /// `missing_symbol`, `contains_username`.
    pub fn violations(&self, username: &str, password: &str) -> Vec<String> {
        let mut violations = Vec::new();
        let char_count = password.chars().count();

        // An empty password is always too short, even if min_length is 0.
        if password.is_empty() || char_count < self.min_length {
            violations.push("too_short".to_string());
        }
        // Both the character count and the byte length must fit max_length.
        if char_count > self.max_length || password.len() > self.max_length {
            violations.push("too_long".to_string());
        }

        if self.require_uppercase && !password.chars().any(char::is_uppercase) {
            violations.push("missing_uppercase".to_string());
        }
        if self.require_lowercase && !password.chars().any(char::is_lowercase) {
            violations.push("missing_lowercase".to_string());
        }
        if self.require_digit && !password.chars().any(|c| c.is_ascii_digit()) {
            violations.push("missing_digit".to_string());
        }
        if self.require_symbol
            && !password
                .chars()
                .any(|c| !c.is_alphanumeric() && !c.is_whitespace() && !c.is_control())
        {
            violations.push("missing_symbol".to_string());
        }

        if self.reject_username && !username.is_empty() {
            let lower_username = username.to_lowercase();
            if password.to_lowercase().contains(&lower_username) {
                violations.push("contains_username".to_string());
            }
        }

        violations
    }

    /// Validate `password` for `username`, reporting all violations at once.
    /// Rejections are logged at `debug` with the username and violation codes;
    /// the password itself is never logged.
    pub fn validate(&self, username: &str, password: &str) -> Result<()> {
        let violations = self.violations(username, password);
        if violations.is_empty() {
            Ok(())
        } else {
            tracing::debug!(
                username = %username,
                violations = %violations.join(", "),
                "password policy rejected candidate password"
            );
            Err(Error::Validation(format!(
                "password does not meet policy: {}",
                violations.join(", ")
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_accepts_long_password() {
        let policy = PasswordPolicy::default();
        assert!(policy.validate("alice", "a long enough passphrase").is_ok());
    }

    #[test]
    fn violations_are_reported_together() {
        let policy = PasswordPolicy::strict();
        let violations = policy.violations("alice", "ALICE");
        assert_eq!(
            violations,
            vec![
                "too_short",
                "missing_lowercase",
                "missing_digit",
                "missing_symbol",
                "contains_username",
            ]
        );
        let err = policy.validate("alice", "ALICE").unwrap_err();
        assert!(matches!(err, Error::Validation(_)));
    }
}
