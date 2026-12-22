//! Passphrase-encrypted configuration backups.
//!
//! Wire format (all integers big-endian are not used; fields are fixed size):
//!
//! ```text
//! magic      9 bytes   b"OPNRSBAK1"
//! version    1 byte    format version (1)
//! salt      16 bytes   random Argon2id salt
//! nonce     12 bytes   random ChaCha20-Poly1305 nonce
//! ciphertext variable  ChaCha20-Poly1305 ciphertext followed by 16-byte tag
//! ```
//!
//! The key is 32 bytes derived with `argon2::Argon2::default()` (Argon2id,
//! v0x13, default parameters) from the UTF-8 passphrase and the salt. The
//! entire header (magic, version, salt, nonce) is authenticated as AEAD
//! associated data, so tampering with any byte, truncation and a wrong
//! passphrase all fail with the same generic decryption error. Secrets and
//! key material are never logged.

use argon2::Argon2;
use rand::RngCore;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};

use crate::{Result, RuntimeError};

/// File magic prefix for encrypted backups.
pub const BACKUP_MAGIC: &[u8] = b"OPNRSBAK1";

const FORMAT_VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = BACKUP_MAGIC.len() + 1 + SALT_LEN + NONCE_LEN;

fn derive_key(passphrase: &str, salt: &[u8]) -> Result<[u8; KEY_LEN]> {
    let mut key = [0u8; KEY_LEN];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|_| RuntimeError::crypto("backup key derivation failed"))?;
    Ok(key)
}

fn make_aead_key(key: &[u8; KEY_LEN]) -> Result<LessSafeKey> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key[..])
        .map_err(|_| RuntimeError::crypto("backup cipher initialization failed"))?;
    Ok(LessSafeKey::new(unbound))
}

fn wipe_key(key: &mut [u8; KEY_LEN]) {
    for b in key.iter_mut() {
        *b = 0;
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Encrypt `plaintext` with a passphrase.
///
/// A fresh random 16-byte salt and 12-byte nonce are generated for every call.
/// Rejects an empty passphrase. The returned buffer starts with
/// [`BACKUP_MAGIC`].
pub fn encrypt_backup(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    if passphrase.is_empty() {
        return Err(RuntimeError::invalid("backup passphrase must not be empty"));
    }
    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    let mut rng = rand::rngs::OsRng;
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce_bytes);

    let mut key = derive_key(passphrase, &salt)?;
    let aead = make_aead_key(&key)?;
    wipe_key(&mut key);

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(BACKUP_MAGIC);
    header.push(FORMAT_VERSION);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce_bytes);

    let mut body = plaintext.to_vec();
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    aead.seal_in_place_append_tag(nonce, Aad::from(&header[..]), &mut body)
        .map_err(|_| RuntimeError::crypto("backup encryption failed"))?;
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&body);
    debug_assert_eq!(out.len(), HEADER_LEN + plaintext.len() + TAG_LEN);
    Ok(out)
}

/// Decrypt a backup produced by [`encrypt_backup`].
///
/// Fails with the same generic [`RuntimeError::Crypto`] error for tampering,
/// truncation and an incorrect passphrase; an empty passphrase is rejected as
/// invalid input. No secret material is included in any error message.
pub fn decrypt_backup(data: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    if passphrase.is_empty() {
        return Err(RuntimeError::invalid("backup passphrase must not be empty"));
    }
    const GENERIC: &str = "backup decryption failed";
    if data.len() < HEADER_LEN + TAG_LEN {
        return Err(RuntimeError::crypto(GENERIC));
    }
    if &data[..BACKUP_MAGIC.len()] != BACKUP_MAGIC {
        return Err(RuntimeError::crypto(GENERIC));
    }
    if data[BACKUP_MAGIC.len()] != FORMAT_VERSION {
        return Err(RuntimeError::crypto(GENERIC));
    }
    let salt_start = BACKUP_MAGIC.len() + 1;
    let nonce_start = salt_start + SALT_LEN;
    let header_end = nonce_start + NONCE_LEN;
    debug_assert_eq!(header_end, HEADER_LEN);
    let salt = &data[salt_start..nonce_start];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&data[nonce_start..header_end]);

    let mut key = derive_key(passphrase, salt)?;
    let aead = make_aead_key(&key)?;
    wipe_key(&mut key);

    let mut ciphertext = data[header_end..].to_vec();
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let plaintext_len = {
        let opened = aead
            .open_in_place(nonce, Aad::from(&data[..header_end]), &mut ciphertext)
            .map_err(|_| RuntimeError::crypto(GENERIC))?;
        opened.len()
    };
    ciphertext.truncate(plaintext_len);
    Ok(ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &str = "correct horse battery staple";

    #[test]
    fn roundtrip_small_and_format_header() {
        let plaintext = b"interface em0\n  address 192.0.2.1/24\n";
        let encrypted = encrypt_backup(plaintext, PASS).expect("encrypt");
        assert!(encrypted.starts_with(BACKUP_MAGIC));
        assert_eq!(encrypted[BACKUP_MAGIC.len()], FORMAT_VERSION);
        assert_eq!(encrypted.len(), HEADER_LEN + plaintext.len() + TAG_LEN);
        // Plaintext must not appear verbatim in the ciphertext.
        assert!(!encrypted
            .windows(b"interface em0".len())
            .any(|w| w == b"interface em0"));
        let decrypted = decrypt_backup(&encrypted, PASS).expect("decrypt");
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn roundtrip_empty_plaintext() {
        let encrypted = encrypt_backup(b"", PASS).expect("encrypt");
        assert_eq!(encrypted.len(), HEADER_LEN + TAG_LEN);
        let decrypted = decrypt_backup(&encrypted, PASS).expect("decrypt");
        assert!(decrypted.is_empty());
    }

    #[test]
    fn roundtrip_large_data() {
        let mut plaintext = Vec::with_capacity(1024 * 1024 + 17);
        for i in 0..(1024usize * 1024 + 17) {
            plaintext.push((i.wrapping_mul(31) & 0xff) as u8);
        }
        let encrypted = encrypt_backup(&plaintext, PASS).expect("encrypt");
        assert_eq!(encrypted.len(), HEADER_LEN + plaintext.len() + TAG_LEN);
        let decrypted = decrypt_backup(&encrypted, PASS).expect("decrypt");
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn fresh_salt_and_nonce_each_time() {
        let a = encrypt_backup(b"same", PASS).expect("encrypt");
        let b = encrypt_backup(b"same", PASS).expect("encrypt");
        assert_eq!(&a[..BACKUP_MAGIC.len() + 1], &b[..BACKUP_MAGIC.len() + 1]);
        assert_ne!(a, b);
        let salt_a = &a[BACKUP_MAGIC.len() + 1..BACKUP_MAGIC.len() + 1 + SALT_LEN];
        let salt_b = &b[BACKUP_MAGIC.len() + 1..BACKUP_MAGIC.len() + 1 + SALT_LEN];
        assert_ne!(salt_a, salt_b);
    }

    #[test]
    fn empty_passphrase_is_rejected() {
        assert!(matches!(
            encrypt_backup(b"data", ""),
            Err(RuntimeError::InvalidInput(_))
        ));
        let encrypted = encrypt_backup(b"data", PASS).expect("encrypt");
        assert!(matches!(
            decrypt_backup(&encrypted, ""),
            Err(RuntimeError::InvalidInput(_))
        ));
    }

    #[test]
    fn wrong_passphrase_fails_generically() {
        let secret_plaintext = b"wireguard-private-key-marker";
        let encrypted = encrypt_backup(secret_plaintext, PASS).expect("encrypt");
        let wrong = "definitely the wrong passphrase";
        let err = decrypt_backup(&encrypted, wrong).expect_err("must fail");
        assert!(matches!(err, RuntimeError::Crypto(_)));
        let msg = err.to_string();
        assert_eq!(msg, "crypto error: backup decryption failed");
        assert!(!msg.contains(wrong));
        assert!(!msg.contains(PASS));
        assert!(!msg.contains("wireguard"));
    }

    #[test]
    fn tampering_any_region_fails() {
        let encrypted = encrypt_backup(b"config payload", PASS).expect("encrypt");
        // Flip a bit in magic, version, salt, nonce, ciphertext and tag.
        let positions = [
            0,
            BACKUP_MAGIC.len(),                // version
            BACKUP_MAGIC.len() + 1 + 3,        // salt
            BACKUP_MAGIC.len() + 1 + SALT_LEN, // nonce
            HEADER_LEN,                        // first ciphertext byte
            encrypted.len() - 1,               // tag
            encrypted.len() / 2,
        ];
        for pos in positions {
            let mut tampered = encrypted.clone();
            tampered[pos] ^= 0x01;
            let err = decrypt_backup(&tampered, PASS).expect_err("tamper must fail");
            assert!(matches!(err, RuntimeError::Crypto(_)), "pos {pos}");
            assert_eq!(err.to_string(), "crypto error: backup decryption failed");
        }
    }

    #[test]
    fn truncation_and_trailing_bytes_behaviour() {
        let encrypted = encrypt_backup(b"payload", PASS).expect("encrypt");
        for len in [
            0usize,
            1,
            HEADER_LEN - 1,
            HEADER_LEN,
            HEADER_LEN + 5,
            encrypted.len() - 1,
        ] {
            assert!(
                decrypt_backup(&encrypted[..len], PASS).is_err(),
                "truncated to {len} should fail"
            );
        }
        // Wrong magic.
        let mut bad_magic = encrypted.clone();
        bad_magic[0] = b'X';
        assert!(decrypt_backup(&bad_magic, PASS).is_err());
        // Wrong version.
        let mut bad_version = encrypted.clone();
        bad_version[BACKUP_MAGIC.len()] = 2;
        assert!(decrypt_backup(&bad_version, PASS).is_err());
        // Appending bytes to the ciphertext invalidates the tag.
        let mut extended = encrypted.clone();
        extended.push(0);
        assert!(decrypt_backup(&extended, PASS).is_err());
    }
}
