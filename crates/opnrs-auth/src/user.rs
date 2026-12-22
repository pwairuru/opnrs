//! Users and roles.

use std::fmt;
use std::str::FromStr;

use opnrs_core::validation::ValidationReport;
use opnrs_core::{Error, Id, Result};
use serde::{Deserialize, Serialize};

pub const MIN_USERNAME_LEN: usize = 2;
pub const MAX_USERNAME_LEN: usize = 32;
pub const MAX_DESCRIPTION_LEN: usize = 128;

/// Authorization role. Defaults to the least-privileged [`Role::Viewer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    Operator,
    #[default]
    Viewer,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Operator => "operator",
            Role::Viewer => "viewer",
        }
    }

    /// Every role may read state.
    pub fn can_view(&self) -> bool {
        true
    }

    /// Admins and operators may modify configuration.
    pub fn can_write(&self) -> bool {
        matches!(self, Role::Admin | Role::Operator)
    }

    /// Admins and operators may apply configuration changes.
    pub fn can_apply(&self) -> bool {
        matches!(self, Role::Admin | Role::Operator)
    }

    /// Only admins may manage users.
    pub fn can_manage_users(&self) -> bool {
        matches!(self, Role::Admin)
    }

    /// Only admins may manage plugins.
    pub fn can_manage_plugins(&self) -> bool {
        matches!(self, Role::Admin)
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Role {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        if s.eq_ignore_ascii_case("admin") {
            Ok(Role::Admin)
        } else if s.eq_ignore_ascii_case("operator") {
            Ok(Role::Operator)
        } else if s.eq_ignore_ascii_case("viewer") {
            Ok(Role::Viewer)
        } else {
            Err(Error::InvalidInput(format!("unknown role `{s}`")))
        }
    }
}

/// Named UI/API sections that may be granted individually. An empty
/// `User::permissions` list keeps the role's default full access.
pub const USER_SECTIONS: &[&str] = &[
    "system",
    "interfaces",
    "firewall",
    "services",
    "vpn",
    "routing",
    "status",
    "diagnostics",
];

/// True when `section` is a known per-page permission identifier.
pub fn valid_user_section(section: &str) -> bool {
    USER_SECTIONS.contains(&section)
}

/// A local OPNrs user account.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: Id,
    pub username: String,
    pub password_hash: String,
    pub role: Role,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub disabled: bool,
    /// Base32-encoded TOTP shared secret. Present while TOTP is being
    /// enrolled or after enrollment; never log this value.
    #[serde(default)]
    pub totp_secret: Option<String>,
    /// Whether TOTP is required for this user at login.
    #[serde(default)]
    pub totp_enabled: bool,
    /// Optional per-section page restrictions (`system`, `interfaces`,
    /// `firewall`, `services`, `vpn`, `routing`, `status`, `diagnostics`).
    /// Empty means follow the role's full default. Administrators always keep
    /// system administration access so the appliance cannot lock itself out.
    #[serde(default)]
    pub permissions: Vec<String>,
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("password_hash", &"<redacted>")
            .field("role", &self.role)
            .field("description", &self.description)
            .field("disabled", &self.disabled)
            .field(
                "totp_secret",
                &self.totp_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("totp_enabled", &self.totp_enabled)
            .field("permissions", &self.permissions)
            .finish()
    }
}

impl User {
    /// Check username, password hash shape and description constraints.
    /// Failed validation is logged at `warn` with error counts and issue
    /// paths/codes; usernames and password hashes are never logged.
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if let Err(err) = validate_username(&self.username) {
            report.error("username", "invalid_username", err.to_string());
        }

        if !valid_password_hash(&self.password_hash) {
            report.error(
                "password_hash",
                "invalid_password_hash",
                "password_hash must be an Argon2 PHC string ($argon2id$, $argon2i$ or $argon2d$) longer than 20 characters",
            );
        }

        let description_len = self.description.chars().count();
        if description_len > MAX_DESCRIPTION_LEN {
            report.error(
                "description",
                "description_too_long",
                format!(
                    "description must be at most {MAX_DESCRIPTION_LEN} characters (got {description_len})"
                ),
            );
        }
        if self.description.chars().any(char::is_control) {
            report.error(
                "description",
                "description_control_chars",
                "description must not contain control characters",
            );
        }

        if let Some(secret) = &self.totp_secret {
            match crate::totp::base32_decode(secret) {
                Ok(bytes) if !bytes.is_empty() => {}
                Ok(_) => report.error(
                    "totp_secret",
                    "invalid_totp_secret",
                    "totp_secret must be a non-empty base32 secret",
                ),
                Err(_) => report.error(
                    "totp_secret",
                    "invalid_totp_secret",
                    "totp_secret must be a valid base32 secret",
                ),
            }
        }
        if self.totp_enabled && self.totp_secret.is_none() {
            report.error(
                "totp_secret",
                "missing_totp_secret",
                "totp_secret is required when totp_enabled is true",
            );
        }

        let mut seen_permissions = std::collections::HashSet::new();
        for (i, permission) in self.permissions.iter().enumerate() {
            if !valid_user_section(permission) {
                report.error(
                    format!("permissions[{i}]"),
                    "invalid_permission",
                    format!("unknown user section permission: {permission:?}"),
                );
            } else if !seen_permissions.insert(permission.as_str()) {
                report.error(
                    format!("permissions[{i}]"),
                    "duplicate_permission",
                    format!("duplicate user section permission: {permission:?}"),
                );
            }
        }

        if report.has_errors() {
            let summary = report
                .errors()
                .map(|issue| format!("{} [{}]", issue.path, issue.code))
                .collect::<Vec<_>>()
                .join(", ");
            tracing::warn!(
                errors = report.error_count(),
                issues = %summary,
                "user validation failed"
            );
        }

        report
    }
}

/// Usernames are 2–32 characters: start with a lowercase ASCII letter or
/// digit, continue with lowercase ASCII letters, digits, `.`, `_` or `-`,
/// and never end with `.` or `-`.
pub fn valid_username(username: &str) -> bool {
    let bytes = username.as_bytes();
    if bytes.len() < MIN_USERNAME_LEN || bytes.len() > MAX_USERNAME_LEN {
        return false;
    }
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'_' | b'-'))
    {
        return false;
    }
    let Some(&last) = bytes.last() else {
        return false;
    };
    !matches!(last, b'.' | b'-')
}

/// Return `Ok(())` if `username` satisfies [`valid_username`], otherwise an
/// [`Error::InvalidInput`] describing the constraint.
pub fn validate_username(username: &str) -> Result<()> {
    if valid_username(username) {
        Ok(())
    } else {
        Err(Error::InvalidInput(format!(
            "invalid username `{username}`: must be {MIN_USERNAME_LEN}-{MAX_USERNAME_LEN} characters, start with a lowercase ASCII letter or digit, contain only lowercase ASCII letters, digits, '.', '_' or '-', and not end with '.' or '-'"
        )))
    }
}

fn valid_password_hash(hash: &str) -> bool {
    hash.len() > 20
        && ["$argon2id$", "$argon2i$", "$argon2d$"]
            .iter()
            .any(|prefix| hash.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_roundtrips_through_strings() {
        for role in [Role::Admin, Role::Operator, Role::Viewer] {
            assert_eq!(role.as_str().parse::<Role>().unwrap(), role);
            assert_eq!(role.to_string(), role.as_str());
        }
    }

    #[test]
    fn username_rules() {
        assert!(valid_username("admin"));
        assert!(valid_username("host-1.example_2"));
        assert!(!valid_username("Admin"));
        assert!(!valid_username("ab."));
        assert!(!valid_username("ab-"));
        assert!(!valid_username("a"));
        assert!(validate_username("admin").is_ok());
        assert!(matches!(
            validate_username("Admin"),
            Err(Error::InvalidInput(_))
        ));
    }

    #[test]
    fn user_validate_collects_issues() {
        let user = User {
            id: Id::parse("alice").unwrap(),
            username: "Bad".into(),
            password_hash: "not-a-hash".into(),
            role: Role::Viewer,
            description: "line\nbreak".into(),
            disabled: false,
            totp_secret: None,
            totp_enabled: false,
            permissions: Vec::new(),
        };
        let report = user.validate();
        assert!(!report.is_valid());
        assert_eq!(report.error_count(), 3);
    }
}
