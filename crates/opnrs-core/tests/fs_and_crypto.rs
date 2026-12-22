use opnrs_core::crypto::{
    constant_time_eq, hmac_sha256_hex, random_bytes, random_token, sha256_hex,
};
use opnrs_core::fs::{atomic_write, atomic_write_text};
use std::os::unix::fs::PermissionsExt;

#[test]
fn atomic_write_creates_parent_directories_and_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nested/deep/conf.txt");
    atomic_write_text(&path, "hello\n", 0o644).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "hello\n");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644);
}

#[test]
fn atomic_write_overwrites_and_sets_requested_mode() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secret.key");
    atomic_write(&path, b"old", 0o644).unwrap();
    atomic_write(&path, b"\x00\x01new\xff", 0o600).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"\x00\x01new\xff");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn atomic_write_leaves_no_temporary_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.conf");
    for i in 0..5 {
        atomic_write_text(&path, &format!("run {i}"), 0o640).unwrap();
    }
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["a.conf".to_string()]);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "run 4");
}

#[test]
fn atomic_write_rejects_invalid_modes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bad");
    assert!(atomic_write(&path, b"x", 0o7777).is_err());
    assert!(atomic_write(&path, b"x", 0o002).is_err());
    assert!(!path.exists());
}

#[test]
fn sha256_known_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn hmac_sha256_rfc4231_vectors() {
    assert_eq!(
        hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    let key = [0x0bu8; 20];
    assert_eq!(
        hmac_sha256_hex(&key, b"Hi There"),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
}

#[test]
fn random_tokens_are_unique_and_url_safe() {
    let a = random_token(32);
    let b = random_token(32);
    assert_ne!(a, b);
    assert_eq!(
        a.len(),
        43,
        "32 bytes base64url without padding is 43 chars"
    );
    assert!(a
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    assert_eq!(random_bytes(16).len(), 16);
    assert!(random_token(0).is_empty());
}

#[test]
fn constant_time_eq_compares_bytes() {
    assert!(constant_time_eq(b"abc", b"abc"));
    assert!(!constant_time_eq(b"abc", b"abd"));
    assert!(!constant_time_eq(b"abc", b"ab"));
    assert!(constant_time_eq(b"", b""));
}
