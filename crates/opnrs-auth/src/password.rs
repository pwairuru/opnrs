//! Argon2id password hashing and verification.

use argon2::password_hash::SaltString;
use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher as _, PasswordVerifier as _, Version,
};
use opnrs_core::{Error, Result};
use rand::rngs::OsRng;

/// Passwords longer than this many UTF-8 bytes are rejected for hashing and
/// treated as non-matching during verification.
pub const MAX_PASSWORD_BYTES: usize = 1024;

const OUTPUT_LEN: usize = 32;

/// Argon2id (v19) password hasher with configurable cost parameters.
#[derive(Debug, Clone)]
pub struct PasswordHasher {
    params: Params,
}

impl PasswordHasher {
    /// Recommended production parameters: m_cost = 19456 KiB, t_cost = 2,
    /// p_cost = 1, 32-byte output.
    pub fn production() -> Self {
        match Self::with_params(19_456, 2, 1) {
            Ok(hasher) => hasher,
            // The production constants are valid; this fallback only avoids a
            // panicking path in library code.
            Err(_) => Self {
                params: Params::DEFAULT,
            },
        }
    }

    /// Fast parameters for tests: m_cost = 4096 KiB, t_cost = 1, p_cost = 1.
    /// Still produces standard `$argon2id$v=19$m=4096,t=1,p=1$...` hashes.
    pub fn testing() -> Self {
        match Self::with_params(4096, 1, 1) {
            Ok(hasher) => hasher,
            Err(_) => Self::production(),
        }
    }

    /// Build a hasher with explicit Argon2id cost parameters and a 32-byte
    /// output. Rejects parameters that Argon2 considers invalid (for example
    /// `m_cost_kib < 8 * p_cost`, zero costs, or too-small memory).
    pub fn with_params(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<Self> {
        Params::new(m_cost_kib, t_cost, p_cost, Some(OUTPUT_LEN))
            .map(|params| Self { params })
            .map_err(|e| {
                tracing::warn!(
                    m_cost_kib = m_cost_kib,
                    t_cost = t_cost,
                    p_cost = p_cost,
                    error = %e,
                    "rejecting invalid Argon2id parameters"
                );
                Error::InvalidInput(format!(
                    "invalid argon2 parameters (m_cost={m_cost_kib}, t_cost={t_cost}, p_cost={p_cost}): {e}"
                ))
            })
    }

    fn argon2(&self) -> Argon2<'static> {
        Argon2::new(Algorithm::Argon2id, Version::V0x13, self.params.clone())
    }

    /// Hash `password` with a fresh random 16-byte salt and return the PHC
    /// string. Empty passwords are allowed; passwords over
    /// [`MAX_PASSWORD_BYTES`] return [`Error::InvalidInput`].
    ///
    /// Length rejections and hashing failures are logged at `warn` without
    /// logging the password or the resulting hash.
    pub fn hash(&self, password: &str) -> Result<String> {
        if password.len() > MAX_PASSWORD_BYTES {
            tracing::warn!(
                password_bytes = password.len(),
                max_bytes = MAX_PASSWORD_BYTES,
                "password hashing rejected: password exceeds maximum byte length"
            );
            return Err(Error::InvalidInput(format!(
                "password must be at most {MAX_PASSWORD_BYTES} bytes"
            )));
        }
        let salt = SaltString::generate(&mut OsRng);
        match self.argon2().hash_password(password.as_bytes(), &salt) {
            Ok(hash) => Ok(hash.to_string()),
            Err(e) => {
                tracing::warn!(error = %e, "password hashing failed");
                Err(Error::Crypto(format!("password hashing failed: {e}")))
            }
        }
    }

    /// Verify `password` against an Argon2 PHC string. Returns `Ok(false)` for
    /// a well-formed hash that does not match (including passwords over
    /// [`MAX_PASSWORD_BYTES`]) and [`Error::Crypto`] for malformed or
    /// unsupported hashes.
    ///
    /// Malformed or unsupported hashes and verification errors are logged at
    /// `warn`; non-matching passwords are logged at `debug`. Neither the
    /// password nor the hash is ever logged.
    pub fn verify(&self, password: &str, hash: &str) -> Result<bool> {
        if password.len() > MAX_PASSWORD_BYTES {
            tracing::debug!("password verification failed: password exceeds maximum byte length");
            return Ok(false);
        }
        let parsed = PasswordHash::new(hash).map_err(|e| {
            tracing::warn!(error = %e, "password hash could not be parsed");
            Error::Crypto(format!("invalid password hash: {e}"))
        })?;
        if !matches!(
            parsed.algorithm.as_str(),
            "argon2id" | "argon2i" | "argon2d"
        ) {
            tracing::warn!("password verification rejected: unsupported hash algorithm");
            return Err(Error::Crypto(format!(
                "unsupported password hash algorithm: {}",
                parsed.algorithm
            )));
        }
        if parsed.salt.is_none() || parsed.hash.is_none() {
            tracing::warn!("password verification rejected: hash is missing a salt or digest");
            return Err(Error::Crypto(
                "password hash is missing a salt or digest".into(),
            ));
        }
        match self.argon2().verify_password(password.as_bytes(), &parsed) {
            Ok(()) => Ok(true),
            Err(argon2::password_hash::Error::Password) => {
                tracing::debug!("password verification did not match");
                Ok(false)
            }
            Err(e) => {
                tracing::warn!(error = %e, "password verification failed");
                Err(Error::Crypto(format!("password verification failed: {e}")))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn testing_hasher_roundtrips() {
        let hasher = PasswordHasher::testing();
        let hash = hasher.hash("unit-test-password").unwrap();
        assert!(hash.starts_with("$argon2id$v=19$m=4096,t=1,p=1$"));
        assert!(hasher.verify("unit-test-password", &hash).unwrap());
        assert!(!hasher.verify("other", &hash).unwrap());
    }

    #[test]
    fn malformed_hash_is_crypto_error() {
        let hasher = PasswordHasher::testing();
        assert!(matches!(
            hasher.verify("pw", "garbage"),
            Err(Error::Crypto(_))
        ));
    }
}
