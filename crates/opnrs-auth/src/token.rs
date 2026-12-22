//! API tokens: generated once, stored only as SHA-256 hashes.

use opnrs_core::crypto::{constant_time_eq, random_token, sha256_hex};
use opnrs_core::{Error, Id, Result};
use serde::{Deserialize, Serialize};

use crate::user::Role;

const TOKEN_PREFIX: &str = "opnrs_";
const TOKEN_SECRET_BYTES: usize = 32;
const MAX_TOKEN_NAME_LEN: usize = 48;

/// A stored API token record. `token_hash` is the SHA-256 hex digest of the
/// raw token; the raw token is never persisted.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiToken {
    pub id: Id,
    pub name: String,
    pub token_hash: String,
    pub role: Role,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub created_at: u64,
}

impl std::fmt::Debug for ApiToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiToken")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("token_hash", &"<redacted>")
            .field("role", &self.role)
            .field("description", &self.description)
            .field("disabled", &self.disabled)
            .field("expires_at", &self.expires_at)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// SHA-256 hex digest of a raw API token.
pub fn hash_api_token(raw: &str) -> String {
    sha256_hex(raw.as_bytes())
}

/// Generate a new API token and its record. Returns `(record, raw_token)`;
/// the raw token is `opnrs_<id>_<43 base64url chars>` and is only available
/// here.
///
/// The name is trimmed, must be 1–48 characters, start with an ASCII letter or
/// digit, and contain only ASCII letters, digits, spaces, `_`, `.` or `-`.
/// If `expires_at` is `Some`, it must be strictly greater than `now_unix`.
///
/// Invalid input logs a warning without the raw name value. Successful
/// creation logs the token id, name, role and expiry at `debug`; the raw token
/// and its hash are never logged.
pub fn generate_api_token(
    name: &str,
    role: Role,
    now_unix: u64,
    expires_at: Option<u64>,
) -> Result<(ApiToken, String)> {
    let name = name.trim();
    if !valid_token_name(name) {
        tracing::warn!("API token creation rejected: invalid name");
        return Err(Error::InvalidInput(
            "invalid API token name: must be 1-48 characters, start with an ASCII letter or digit, and contain only ASCII letters, digits, spaces, '_', '.' or '-'".into(),
        ));
    }
    if let Some(expiry) = expires_at {
        if expiry <= now_unix {
            tracing::warn!(
                now_unix = now_unix,
                expires_at = expiry,
                "API token creation rejected: expiry must be in the future"
            );
            return Err(Error::InvalidInput(
                "API token expires_at must be greater than now_unix".into(),
            ));
        }
    }

    let id = Id::new();
    let raw = format!("{TOKEN_PREFIX}{id}_{}", random_token(TOKEN_SECRET_BYTES));
    let token = ApiToken {
        id,
        name: name.to_string(),
        token_hash: hash_api_token(&raw),
        role,
        description: String::new(),
        disabled: false,
        expires_at,
        created_at: now_unix,
    };
    tracing::debug!(
        token_id = %token.id,
        name = %token.name,
        role = %role,
        expires_at = ?expires_at,
        "API token created"
    );
    Ok((token, raw))
}

/// Verify a raw API token against stored records.
///
/// Raw values that do not start with `opnrs_` are rejected immediately. The
/// remaining candidates are compared by hash in constant time, skipping
/// disabled tokens and tokens whose `expires_at <= now_unix`. Verification
/// outcomes are logged at `debug` with reason counts or the matched token id;
/// raw tokens, hashes and secrets are never logged.
pub fn verify_api_token<'a>(
    raw: &str,
    tokens: &'a [ApiToken],
    now_unix: u64,
) -> Option<&'a ApiToken> {
    if !raw.starts_with(TOKEN_PREFIX) {
        tracing::debug!(
            reason = "invalid_prefix",
            candidates = tokens.len(),
            "API token verification failed"
        );
        return None;
    }
    let candidate_hash = hash_api_token(raw);
    let mut disabled = 0usize;
    let mut expired = 0usize;
    for token in tokens {
        if token.disabled {
            disabled += 1;
            continue;
        }
        if matches!(token.expires_at, Some(expiry) if expiry <= now_unix) {
            expired += 1;
            continue;
        }
        if constant_time_eq(token.token_hash.as_bytes(), candidate_hash.as_bytes()) {
            tracing::debug!(token_id = %token.id, "API token verified");
            return Some(token);
        }
    }
    tracing::debug!(
        reason = "no_active_match",
        candidates = tokens.len(),
        disabled = disabled,
        expired = expired,
        "API token verification failed"
    );
    None
}

fn valid_token_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    if name.len() > MAX_TOKEN_NAME_LEN {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '.' | '-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_token_verifies_and_hash_is_not_raw() {
        let (token, raw) = generate_api_token("unit test", Role::Admin, 100, None).unwrap();
        assert!(raw.starts_with(&format!("opnrs_{}_", token.id)));
        assert_ne!(token.token_hash, raw);
        assert_eq!(hash_api_token(&raw), token.token_hash);
        let found = verify_api_token(&raw, std::slice::from_ref(&token), 100).unwrap();
        assert_eq!(found.id, token.id);
    }

    #[test]
    fn token_name_rules() {
        assert!(valid_token_name("a"));
        assert!(valid_token_name("ops bot 1"));
        assert!(valid_token_name(&"x".repeat(48)));
        assert!(!valid_token_name(""));
        assert!(!valid_token_name("-bad"));
        assert!(!valid_token_name("bad!"));
        assert!(!valid_token_name(&"x".repeat(49)));
    }
}
