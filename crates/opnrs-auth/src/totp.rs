//! RFC 4648 base32 and RFC 6238 TOTP (HMAC-SHA1/SHA256/SHA512).
//!
//! Secrets, generated codes and raw HMAC values are never logged. Error
//! messages avoid echoing secret material.

use hmac::{Hmac, Mac};
use opnrs_core::crypto::constant_time_eq;
use opnrs_core::{Error, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

use crate::user::User;

pub const DEFAULT_TOTP_STEP_SECS: u64 = 30;
pub const DEFAULT_TOTP_DIGITS: u32 = 6;
pub const TOTP_SECRET_BYTES: usize = 20;

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Hash algorithm used by TOTP. RFC 6238 recommends SHA-1 for compatibility;
/// SHA-256 and SHA-512 are supported when authenticator apps are configured
/// for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    /// Upper-case algorithm name used in `otpauth://` URIs.
    pub fn as_otpauth_name(self) -> &'static str {
        match self {
            TotpAlgorithm::Sha1 => "SHA1",
            TotpAlgorithm::Sha256 => "SHA256",
            TotpAlgorithm::Sha512 => "SHA512",
        }
    }

    /// Parse `SHA1`/`SHA256`/`SHA512` (case-insensitive).
    pub fn parse(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("sha1") {
            Some(TotpAlgorithm::Sha1)
        } else if name.eq_ignore_ascii_case("sha256") {
            Some(TotpAlgorithm::Sha256)
        } else if name.eq_ignore_ascii_case("sha512") {
            Some(TotpAlgorithm::Sha512)
        } else {
            None
        }
    }
}

/// Encode bytes as RFC 4648 base32 with `=` padding (upper-case).
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32_ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
        buffer &= (1u32 << bits).wrapping_sub(1);
    }
    if bits > 0 {
        out.push(BASE32_ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    while out.len() & 7 != 0 {
        out.push('=');
    }
    out
}

/// Decode RFC 4648 base32. Accepts upper- or lower-case input, optional
/// surrounding/internal ASCII whitespace and optional correct padding. Padding
/// bits must be zero and invalid lengths or characters are rejected.
pub fn base32_decode(input: &str) -> Result<Vec<u8>> {
    let cleaned: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }

    let unpadded = cleaned.trim_end_matches('=');
    let padding = cleaned.len() - unpadded.len();
    if unpadded.contains('=') {
        return Err(Error::InvalidInput(
            "invalid base32 input: padding is only allowed at the end".into(),
        ));
    }
    if padding > 6 {
        return Err(Error::InvalidInput(
            "invalid base32 input: too much padding".into(),
        ));
    }
    let remainder = unpadded.len() % 8;
    let required_padding = match remainder {
        0 => 0,
        2 => 6,
        4 => 4,
        5 => 3,
        7 => 1,
        _ => return Err(Error::InvalidInput("invalid base32 input length".into())),
    };
    if padding > 0 && (cleaned.len() & 7 != 0 || padding != required_padding) {
        return Err(Error::InvalidInput(
            "invalid base32 input: incorrect padding".into(),
        ));
    }

    let mut out = Vec::with_capacity(unpadded.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for c in unpadded.chars() {
        let value = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32,
            '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => {
                return Err(Error::InvalidInput(
                    "invalid base32 input: unsupported character".into(),
                ))
            }
        };
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
            buffer &= (1u32 << bits).wrapping_sub(1);
        }
    }
    if buffer != 0 {
        return Err(Error::InvalidInput(
            "invalid base32 input: non-zero trailing bits".into(),
        ));
    }
    Ok(out)
}

/// Generate a fresh 160-bit TOTP secret encoded as 32 base32 characters.
pub fn generate_totp_secret() -> String {
    let mut bytes = [0u8; TOTP_SECRET_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    base32_encode(&bytes)
}

fn validate_totp_params(step: u64, digits: u32) -> Result<()> {
    if step == 0 {
        return Err(Error::InvalidInput(
            "TOTP step must be greater than zero".into(),
        ));
    }
    if !(6..=8).contains(&digits) {
        return Err(Error::InvalidInput(
            "TOTP digits must be between 6 and 8".into(),
        ));
    }
    Ok(())
}

fn code_for_counter(
    secret: &[u8],
    counter: u64,
    digits: u32,
    algo: TotpAlgorithm,
) -> Result<String> {
    let message = counter.to_be_bytes();
    let digest: Vec<u8> = match algo {
        TotpAlgorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(secret)
                .map_err(|_| Error::InvalidInput("invalid TOTP HMAC key".into()))?;
            mac.update(&message);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(secret)
                .map_err(|_| Error::InvalidInput("invalid TOTP HMAC key".into()))?;
            mac.update(&message);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(secret)
                .map_err(|_| Error::InvalidInput("invalid TOTP HMAC key".into()))?;
            mac.update(&message);
            mac.finalize().into_bytes().to_vec()
        }
    };

    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    // SHA-1 digests are 20 bytes; offset <= 15 so all four bytes are in range.
    if offset + 4 > digest.len() {
        return Err(Error::InvalidInput("invalid TOTP digest".into()));
    }
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let modulus = 10u64.pow(digits);
    let code = u64::from(binary) % modulus;
    Ok(format!("{:0width$}", code, width = digits as usize))
}

/// Compute the TOTP code for `secret_base32` at UNIX `timestamp` seconds.
pub fn totp_code(
    secret_base32: &str,
    timestamp: u64,
    step: u64,
    digits: u32,
    algo: TotpAlgorithm,
) -> Result<String> {
    validate_totp_params(step, digits)?;
    let secret = base32_decode(secret_base32)?;
    if secret.is_empty() {
        return Err(Error::InvalidInput("TOTP secret must not be empty".into()));
    }
    let counter = timestamp / step;
    code_for_counter(&secret, counter, digits, algo)
}

/// Verify a 6-digit SHA-1 TOTP code with 30 second steps against
/// `timestamp`, accepting +/- `window` steps to tolerate clock skew.
pub fn verify_totp(secret: &str, code: &str, timestamp: u64, window: u8) -> bool {
    verify_totp_with(
        secret,
        code,
        timestamp,
        DEFAULT_TOTP_STEP_SECS,
        DEFAULT_TOTP_DIGITS,
        TotpAlgorithm::Sha1,
        window,
    )
}

/// Verify a TOTP code with explicit algorithm parameters and return the
/// matched time step counter. Comparison is constant-time and invalid inputs
/// return `None`.
#[allow(clippy::too_many_arguments)]
pub fn verify_totp_step_with(
    secret_base32: &str,
    code: &str,
    timestamp: u64,
    step: u64,
    digits: u32,
    algo: TotpAlgorithm,
    window: u8,
) -> Option<u64> {
    if validate_totp_params(step, digits).is_err() {
        return None;
    }
    if code.len() != digits as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secret = match base32_decode(secret_base32) {
        Ok(secret) if !secret.is_empty() => secret,
        _ => return None,
    };
    let base_counter = timestamp / step;
    let window = i64::from(window);
    let mut matched = None;
    for delta in -window..=window {
        let counter = (base_counter as i128) + i128::from(delta);
        if counter < 0 || counter > i128::from(u64::MAX) {
            continue;
        }
        if let Ok(expected) = code_for_counter(&secret, counter as u64, digits, algo) {
            if constant_time_eq(expected.as_bytes(), code.as_bytes()) {
                matched = Some(counter as u64);
            }
        }
    }
    matched
}

/// Verify a TOTP code with explicit algorithm parameters. Comparison is
/// constant-time and invalid inputs return `false`.
#[allow(clippy::too_many_arguments)]
pub fn verify_totp_with(
    secret_base32: &str,
    code: &str,
    timestamp: u64,
    step: u64,
    digits: u32,
    algo: TotpAlgorithm,
    window: u8,
) -> bool {
    verify_totp_step_with(secret_base32, code, timestamp, step, digits, algo, window).is_some()
}

/// Verify a 6-digit SHA-1 TOTP code and return the matched step counter.
pub fn verify_totp_step(secret: &str, code: &str, timestamp: u64, window: u8) -> Option<u64> {
    verify_totp_step_with(
        secret,
        code,
        timestamp,
        DEFAULT_TOTP_STEP_SECS,
        DEFAULT_TOTP_DIGITS,
        TotpAlgorithm::Sha1,
        window,
    )
}

fn encode_uri_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Build an `otpauth://totp/...` URI for provisioning authenticator apps.
pub fn otpauth_uri(
    issuer: &str,
    account: &str,
    secret: &str,
    digits: u32,
    step: u64,
    algo: TotpAlgorithm,
) -> String {
    let label = if issuer.is_empty() {
        encode_uri_component(account)
    } else {
        format!(
            "{}:{}",
            encode_uri_component(issuer),
            encode_uri_component(account)
        )
    };
    let mut uri = format!(
        "otpauth://totp/{label}?secret={}",
        encode_uri_component(secret)
    );
    if !issuer.is_empty() {
        uri.push_str(&format!("&issuer={}", encode_uri_component(issuer)));
    }
    uri.push_str(&format!(
        "&algorithm={}&digits={}&period={}",
        algo.as_otpauth_name(),
        digits,
        step
    ));
    uri
}

/// Verify a TOTP code for a local user. Disabled TOTP always fails. Enabled
/// TOTP requires a stored secret and accepts a window of one step either way.
pub fn verify_user_totp(user: &User, code: &str, now: u64) -> bool {
    verify_user_totp_step(user, code, now).is_some()
}

/// Verify a local user's TOTP code and return the matched step counter for
/// replay tracking.
pub fn verify_user_totp_step(user: &User, code: &str, now: u64) -> Option<u64> {
    if !user.totp_enabled {
        return None;
    }
    let secret = user.totp_secret.as_deref()?;
    verify_totp_step(secret, code, now, 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::user::{Role, User};
    use opnrs_core::Id;

    #[test]
    fn base32_rfc4648_vectors() {
        let vectors = [
            ("", ""),
            ("f", "MY======"),
            ("fo", "MZXQ===="),
            ("foo", "MZXW6==="),
            ("foob", "MZXW6YQ="),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI======"),
        ];
        for (plain, encoded) in vectors {
            assert_eq!(base32_encode(plain.as_bytes()), encoded, "encode {plain:?}");
            assert_eq!(
                base32_decode(encoded).unwrap(),
                plain.as_bytes(),
                "decode {encoded:?}"
            );
            // Unpadded and lower-case forms are accepted too.
            let unpadded = encoded.trim_end_matches('=');
            assert_eq!(base32_decode(unpadded).unwrap(), plain.as_bytes());
            assert_eq!(
                base32_decode(&encoded.to_ascii_lowercase()).unwrap(),
                plain.as_bytes()
            );
        }
    }

    #[test]
    fn base32_whitespace_and_roundtrips() {
        assert_eq!(base32_decode(" MZXW 6===\n").unwrap(), b"foo".to_vec());
        assert_eq!(base32_decode("").unwrap(), Vec::<u8>::new());
        assert_eq!(base32_decode("   ").unwrap(), Vec::<u8>::new());
        for len in 0..64usize {
            let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(37)).collect();
            let encoded = base32_encode(&data);
            assert_eq!(encoded.len() % 8, 0);
            assert_eq!(base32_decode(&encoded).unwrap(), data);
        }
    }

    #[test]
    fn base32_rejects_invalid_input() {
        assert!(base32_decode("A").is_err()); // length mod 8 == 1
        assert!(base32_decode("ABC").is_err()); // length mod 8 == 3
        assert!(base32_decode("ABCDEF").is_err()); // length mod 8 == 6
        assert!(base32_decode("1").is_err()); // not in alphabet
        assert!(base32_decode("0").is_err());
        assert!(base32_decode("8").is_err());
        assert!(base32_decode("MZXW6-==").is_err());
        assert!(base32_decode("M=Z=====").is_err());
        assert!(base32_decode("MZXW6====").is_err()); // length 9
        assert!(base32_decode("MY=====").is_err()); // padding not multiple of 8
        assert!(base32_decode("MY======").is_ok());
        assert!(base32_decode("MZXW6==").is_err());
        assert!(base32_decode("MZXW6===").is_ok());
        assert!(base32_decode("MZXW6====").is_err());
        assert!(base32_decode("A=======").is_err()); // invalid unpadded length
        assert!(base32_decode("AAA=====").is_err());
        assert!(base32_decode("MZXW6YTBOI========").is_err()); // too much padding
        assert_eq!(base32_decode("MZXW6===").unwrap(), b"foo".to_vec());
        assert_eq!(
            base32_decode("MZXW6YTBOI======").unwrap(),
            b"foobar".to_vec()
        );
        // Non-zero trailing bits: "MZ" decodes to 'f' plus a non-zero pad bit pattern.
        assert!(base32_decode("MZ").is_err());
        assert_eq!(base32_decode("MY").unwrap(), b"f".to_vec());
    }

    fn rfc_secret(ascii: &[u8]) -> String {
        base32_encode(ascii)
    }

    #[test]
    fn totp_rfc6238_sha1_vectors() {
        let secret = rfc_secret(b"12345678901234567890");
        assert_eq!(secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        let vectors = [
            (59u64, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ];
        for (timestamp, expected) in vectors {
            assert_eq!(
                totp_code(&secret, timestamp, 30, 8, TotpAlgorithm::Sha1).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn totp_rfc6238_sha256_vectors() {
        let secret = rfc_secret(b"12345678901234567890123456789012");
        let vectors = [
            (59u64, "46119246"),
            (1_111_111_109, "68084774"),
            (1_111_111_111, "67062674"),
            (1_234_567_890, "91819424"),
            (2_000_000_000, "90698825"),
            (20_000_000_000, "77737706"),
        ];
        for (timestamp, expected) in vectors {
            assert_eq!(
                totp_code(&secret, timestamp, 30, 8, TotpAlgorithm::Sha256).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn totp_rfc6238_sha512_vectors() {
        let secret =
            rfc_secret(b"1234567890123456789012345678901234567890123456789012345678901234");
        let vectors = [
            (59u64, "90693936"),
            (1_111_111_109, "25091201"),
            (1_111_111_111, "99943326"),
            (1_234_567_890, "93441116"),
            (2_000_000_000, "38618901"),
            (20_000_000_000, "47863826"),
        ];
        for (timestamp, expected) in vectors {
            assert_eq!(
                totp_code(&secret, timestamp, 30, 8, TotpAlgorithm::Sha512).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn totp_default_six_digits() {
        let secret = rfc_secret(b"12345678901234567890");
        assert_eq!(
            totp_code(&secret, 59, 30, 6, TotpAlgorithm::Sha1).unwrap(),
            "287082"
        );
        assert!(verify_totp(&secret, "287082", 59, 0));
        assert_eq!(TotpAlgorithm::default(), TotpAlgorithm::Sha1);
        assert_eq!(TotpAlgorithm::parse("sha256"), Some(TotpAlgorithm::Sha256));
        assert_eq!(TotpAlgorithm::parse("SHA512"), Some(TotpAlgorithm::Sha512));
        assert_eq!(TotpAlgorithm::parse("md5"), None);
    }

    #[test]
    fn totp_verify_clock_skew_window() {
        let secret = generate_totp_secret();
        let now = 1_700_000_000u64;
        let code_now = totp_code(&secret, now, 30, 6, TotpAlgorithm::Sha1).unwrap();
        let code_next = totp_code(&secret, now + 30, 30, 6, TotpAlgorithm::Sha1).unwrap();
        let code_prev = totp_code(&secret, now - 30, 30, 6, TotpAlgorithm::Sha1).unwrap();
        let code_two_prev = totp_code(&secret, now - 60, 30, 6, TotpAlgorithm::Sha1).unwrap();
        let code_two_next = totp_code(&secret, now + 60, 30, 6, TotpAlgorithm::Sha1).unwrap();

        assert!(verify_totp(&secret, &code_now, now, 0));
        assert!(!verify_totp(&secret, &code_prev, now, 0));
        assert!(!verify_totp(&secret, &code_next, now, 0));
        assert!(verify_totp(&secret, &code_prev, now, 1));
        assert!(verify_totp(&secret, &code_next, now, 1));
        assert!(!verify_totp(&secret, &code_two_prev, now, 1));
        assert!(!verify_totp(&secret, &code_two_next, now, 1));
        assert!(verify_totp(&secret, &code_two_prev, now, 2));
        assert!(verify_totp(&secret, &code_two_next, now, 2));
        assert!(!verify_totp(&secret, &code_now, now + 300, 1));
        assert!(verify_totp(&secret, &code_now, now, 255));
    }

    #[test]
    fn totp_verify_rejects_invalid_codes_and_secrets() {
        let secret = generate_totp_secret();
        let now = 1_700_000_000u64;
        let code = totp_code(&secret, now, 30, 6, TotpAlgorithm::Sha1).unwrap();
        assert!(!verify_totp(&secret, "", now, 1));
        assert!(!verify_totp(&secret, "12345", now, 1));
        assert!(!verify_totp(&secret, "1234567", now, 1));
        assert!(!verify_totp(&secret, "abcdef", now, 1));
        assert!(!verify_totp(&secret, "12345a", now, 1));
        assert!(!verify_totp("not base32!", &code, now, 1));
        assert!(!verify_totp("", &code, now, 1));
        assert!(!verify_totp("MZXW6===", &code, now, 1));
        // A mutating code must fail.
        let mut wrong = code.clone().into_bytes();
        wrong[0] = if wrong[0] == b'0' { b'1' } else { b'0' };
        assert!(!verify_totp(
            &secret,
            std::str::from_utf8(&wrong).unwrap(),
            now,
            1
        ));
    }

    #[test]
    fn totp_code_rejects_bad_parameters() {
        let secret = generate_totp_secret();
        assert!(totp_code(&secret, 0, 0, 6, TotpAlgorithm::Sha1).is_err());
        assert!(totp_code(&secret, 0, 30, 5, TotpAlgorithm::Sha1).is_err());
        assert!(totp_code(&secret, 0, 30, 9, TotpAlgorithm::Sha1).is_err());
        assert!(totp_code("", 0, 30, 6, TotpAlgorithm::Sha1).is_err());
        assert!(totp_code("invalid", 0, 30, 6, TotpAlgorithm::Sha1).is_err());
        let err = totp_code("invalid-secret-value", 0, 30, 6, TotpAlgorithm::Sha1)
            .unwrap_err()
            .to_string();
        assert!(!err.contains("invalid-secret-value"));
    }

    #[test]
    fn generate_secret_is_base32_and_random() {
        let a = generate_totp_secret();
        let b = generate_totp_secret();
        assert_ne!(a, b);
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| matches!(c, 'A'..='Z' | '2'..='7')));
        assert_eq!(base32_decode(&a).unwrap().len(), TOTP_SECRET_BYTES);
        let now = 1_700_000_000u64;
        let code = totp_code(&a, now, 30, 6, TotpAlgorithm::Sha1).unwrap();
        assert!(verify_totp(&a, &code, now, 1));
    }

    #[test]
    fn totp_sha256_verify_with_helper() {
        let secret = generate_totp_secret();
        let now = 1_700_000_000u64;
        let code = totp_code(&secret, now, 30, 8, TotpAlgorithm::Sha256).unwrap();
        assert!(verify_totp_with(
            &secret,
            &code,
            now,
            30,
            8,
            TotpAlgorithm::Sha256,
            1
        ));
        assert!(!verify_totp(&secret, &code, now, 1));
        assert!(!verify_totp_with(
            &secret,
            &code,
            now,
            30,
            8,
            TotpAlgorithm::Sha512,
            1
        ));
    }

    #[test]
    fn otpauth_uri_formatting() {
        let uri = otpauth_uri(
            "OPNrs",
            "alice@example.com",
            "JBSWY3DPEHPK3PXP",
            6,
            30,
            TotpAlgorithm::Sha1,
        );
        assert_eq!(
            uri,
            "otpauth://totp/OPNrs:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=OPNrs&algorithm=SHA1&digits=6&period=30"
        );
        let uri2 = otpauth_uri(
            "My Firewall",
            "bob smith",
            "ABC234",
            8,
            60,
            TotpAlgorithm::Sha512,
        );
        assert_eq!(
            uri2,
            "otpauth://totp/My%20Firewall:bob%20smith?secret=ABC234&issuer=My%20Firewall&algorithm=SHA512&digits=8&period=60"
        );
        let no_issuer = otpauth_uri("", "alice", "ABC234", 6, 30, TotpAlgorithm::Sha256);
        assert_eq!(
            no_issuer,
            "otpauth://totp/alice?secret=ABC234&algorithm=SHA256&digits=6&period=30"
        );
    }

    fn user_with_totp(secret: Option<&str>, enabled: bool) -> User {
        User {
            id: Id::parse("alice").unwrap(),
            username: "alice".into(),
            password_hash:
                "$argon2id$v=19$m=4096,t=1,p=1$c29tZXNhbHRzYWx0c2FsdA$abcdefghijklmnopqrstuv".into(),
            role: Role::Viewer,
            description: String::new(),
            disabled: false,
            totp_secret: secret.map(str::to_string),
            totp_enabled: enabled,
            permissions: Vec::new(),
        }
    }

    #[test]
    fn verify_user_totp_respects_enabled_flag_and_window() {
        let secret = generate_totp_secret();
        let now = 1_700_000_000u64;
        let code = totp_code(&secret, now, 30, 6, TotpAlgorithm::Sha1).unwrap();
        let enabled = user_with_totp(Some(&secret), true);
        assert!(verify_user_totp(&enabled, &code, now));
        assert!(verify_user_totp(&enabled, &code, now + 30));
        assert!(!verify_user_totp(&enabled, &code, now + 60));

        let disabled = user_with_totp(Some(&secret), false);
        assert!(!verify_user_totp(&disabled, &code, now));

        let missing_secret = user_with_totp(None, true);
        assert!(!verify_user_totp(&missing_secret, &code, now));
        assert!(!verify_user_totp(&missing_secret, "", now));
    }
}
