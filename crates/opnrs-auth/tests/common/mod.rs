#![allow(dead_code)]

use opnrs_auth::{Role, User};
use opnrs_core::Id;

/// A syntactically valid Argon2id PHC string (not a real password hash).
pub const TEST_PASSWORD_HASH: &str =
    "$argon2id$v=19$m=4096,t=1,p=1$c29tZXNhbHRzYWx0c2FsdA$abcdefghijklmnopqrstuv";

pub fn test_user(username: &str) -> User {
    test_user_with_role(username, Role::Viewer)
}

pub fn test_user_with_role(username: &str, role: Role) -> User {
    User {
        id: Id::parse(username).unwrap(),
        username: username.to_string(),
        password_hash: TEST_PASSWORD_HASH.to_string(),
        role,
        description: String::new(),
        disabled: false,
        totp_secret: None,
        totp_enabled: false,
        permissions: Vec::new(),
    }
}
