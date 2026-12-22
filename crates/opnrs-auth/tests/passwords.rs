use opnrs_auth::PasswordHasher;
use opnrs_core::Error;

#[test]
fn testing_hash_has_expected_phc_prefix() {
    let hasher = PasswordHasher::testing();
    let hash = hasher.hash("correct horse battery staple").unwrap();
    assert!(
        hash.starts_with("$argon2id$v=19$m=4096,t=1,p=1$"),
        "unexpected hash format: {hash}"
    );
    assert!(hasher
        .verify("correct horse battery staple", &hash)
        .unwrap());
}

#[test]
fn production_hash_has_expected_phc_prefix() {
    let hasher = PasswordHasher::production();
    let hash = hasher.hash("correct horse battery staple").unwrap();
    assert!(
        hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
        "unexpected hash format: {hash}"
    );
    assert!(hasher
        .verify("correct horse battery staple", &hash)
        .unwrap());
}

#[test]
fn hash_uses_random_salt() {
    let hasher = PasswordHasher::testing();
    let a = hasher.hash("same-password").unwrap();
    let b = hasher.hash("same-password").unwrap();
    assert_ne!(a, b);
    assert!(hasher.verify("same-password", &a).unwrap());
    assert!(hasher.verify("same-password", &b).unwrap());
}

#[test]
fn verify_accepts_only_the_original_password() {
    let hasher = PasswordHasher::testing();
    let hash = hasher.hash("s3cret-Password!").unwrap();
    assert!(hasher.verify("s3cret-Password!", &hash).unwrap());
    assert!(!hasher.verify("wrong", &hash).unwrap());
    assert!(!hasher.verify("S3cret-Password!", &hash).unwrap());
    assert!(!hasher.verify("s3cret-Password! ", &hash).unwrap());
    assert!(!hasher.verify("", &hash).unwrap());
}

#[test]
fn verify_handles_empty_password() {
    let hasher = PasswordHasher::testing();
    let hash = hasher.hash("").unwrap();
    assert!(hash.starts_with("$argon2id$v=19$m=4096,t=1,p=1$"));
    assert!(hasher.verify("", &hash).unwrap());
    assert!(!hasher.verify("x", &hash).unwrap());
}

#[test]
fn verify_malformed_hash_is_crypto_error() {
    let hasher = PasswordHasher::testing();
    for bad in [
        "",
        "not-a-phc-string",
        "$argon2id$",
        "$argon2id$v=19$m=4096,t=1,p=1$notbase64!!$notbase64!!",
        "$2b$12$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ012345",
        "$scrypt$ln=16,r=8,p=1$c2FsdHNhbHRzYWx0c2FsdA$abcdefghijklmnopqrstuv",
    ] {
        let err = hasher.verify("password", bad).unwrap_err();
        assert!(
            matches!(err, Error::Crypto(_)),
            "hash {bad:?} produced {err:?}"
        );
    }
}

#[test]
fn verify_tampered_digest_returns_false() {
    let hasher = PasswordHasher::testing();
    let hash = hasher.hash("password").unwrap();
    let mut bytes = hash.clone().into_bytes();
    let digest_start = hash.rfind('$').unwrap() + 1;
    let idx = digest_start + 5;
    bytes[idx] = if bytes[idx] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(bytes).unwrap();
    assert_ne!(tampered, hash);
    assert!(!hasher.verify("password", &tampered).unwrap());
}

#[test]
fn hash_rejects_passwords_over_1024_bytes() {
    let hasher = PasswordHasher::testing();
    let too_long = "a".repeat(1025);
    let err = hasher.hash(&too_long).unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)));

    // Multi-byte characters count by byte length (513 * 2 = 1026 bytes).
    let err = hasher.hash(&"é".repeat(513)).unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)));

    // Exactly 1024 bytes is accepted.
    let max = "a".repeat(1024);
    let hash = hasher.hash(&max).unwrap();
    assert!(hasher.verify(&max, &hash).unwrap());
}

#[test]
fn verify_overlong_password_returns_false() {
    let hasher = PasswordHasher::testing();
    let hash = hasher.hash("password").unwrap();
    let too_long = "a".repeat(1025);
    assert!(!hasher.verify(&too_long, &hash).unwrap());
    assert!(hasher.verify("password", &hash).unwrap());
}

#[test]
fn with_params_uses_custom_cost() {
    let hasher = PasswordHasher::with_params(8192, 2, 1).unwrap();
    let hash = hasher.hash("password").unwrap();
    assert!(
        hash.starts_with("$argon2id$v=19$m=8192,t=2,p=1$"),
        "unexpected hash format: {hash}"
    );
    assert!(hasher.verify("password", &hash).unwrap());
}

#[test]
fn with_params_rejects_invalid_parameters() {
    // m_cost < 8 * p_cost
    assert!(matches!(
        PasswordHasher::with_params(16, 1, 3),
        Err(Error::InvalidInput(_))
    ));
    // zero values
    assert!(matches!(
        PasswordHasher::with_params(0, 1, 1),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        PasswordHasher::with_params(4096, 0, 1),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        PasswordHasher::with_params(4096, 1, 0),
        Err(Error::InvalidInput(_))
    ));
    // m_cost == 8 * p_cost is the documented minimum and is accepted.
    assert!(PasswordHasher::with_params(64, 1, 8).is_ok());
}
