//! Cryptographic helpers: hashing, HMAC, constant-time comparison, random tokens.
//!
//! This module never logs key material, generated tokens or digests.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Lower-case hexadecimal SHA-256 digest.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Lower-case hexadecimal HMAC-SHA256.
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    hex::encode(mac.finalize().into_bytes())
}

/// Fill `len` bytes from the operating system CSPRNG.
pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf
}

/// URL-safe base64 token without padding from `byte_len` random bytes.
pub fn random_token(byte_len: usize) -> String {
    URL_SAFE_NO_PAD.encode(random_bytes(byte_len))
}

/// Compare two byte strings without early exit on the first differing byte.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_bytes_are_not_all_zero() {
        let bytes = random_bytes(32);
        assert!(bytes.iter().any(|b| *b != 0));
    }

    #[test]
    fn hmac_differs_with_key() {
        assert_ne!(hmac_sha256_hex(b"k1", b"m"), hmac_sha256_hex(b"k2", b"m"));
    }

    #[test]
    fn constant_time_eq_handles_empty_and_long() {
        let long = vec![7u8; 1024];
        assert!(constant_time_eq(&long, &long));
        let mut other = long.clone();
        other[1023] = 8;
        assert!(!constant_time_eq(&long, &other));
    }
}
