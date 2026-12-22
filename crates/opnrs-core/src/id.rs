//! Validated identifiers.
//!
//! [`Id`] is generated as a random UUID v4 for new objects, but also accepts
//! readable slugs (e.g. `lan-rule`) so hand-written configuration and tests
//! stay legible. Accepted values are 1–64 ASCII alphanumerics, `-` or `_`,
//! starting with an alphanumeric. This makes identifiers safe to embed in URL
//! paths, file names and shell-free command arguments.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

pub const MAX_ID_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Id(String);

impl Id {
    /// Generate a fresh random UUID v4 identifier.
    pub fn new() -> Self {
        Id(uuid::Uuid::new_v4().to_string())
    }

    /// Alias for [`Id::new`] kept for readability at call sites.
    pub fn generate() -> Self {
        Self::new()
    }

    /// Validate and construct an identifier. Prefer [`FromStr`] in application code.
    pub fn parse(value: &str) -> Result<Self> {
        validate_id(value)?;
        Ok(Id(value.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl Default for Id {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Id {
    type Err = Error;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for Id {
    type Error = Error;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<Id> for String {
    fn from(id: Id) -> Self {
        id.0
    }
}

impl AsRef<str> for Id {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

fn validate_id(value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(Error::InvalidInput("id must not be empty".into()));
    }
    if value.len() > MAX_ID_LEN {
        return Err(Error::InvalidInput(format!(
            "id must be at most {MAX_ID_LEN} characters"
        )));
    }
    let first = value.chars().next().unwrap();
    if !first.is_ascii_alphanumeric() {
        return Err(Error::InvalidInput(
            "id must start with an ASCII letter or digit".into(),
        ));
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(Error::InvalidInput(
            "id may only contain ASCII letters, digits, '-' and '_'".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_id_is_valid() {
        let id = Id::default();
        assert!(Id::parse(id.as_str()).is_ok());
    }

    #[test]
    fn into_string_roundtrip() {
        let id = Id::parse("abc-123").unwrap();
        assert_eq!(id.clone().into_string(), "abc-123");
        assert_eq!(id.as_ref(), "abc-123");
    }

    #[test]
    fn error_is_invalid_input() {
        let err = Id::parse("bad id").unwrap_err();
        assert!(matches!(err, Error::InvalidInput(_)));
    }
}
