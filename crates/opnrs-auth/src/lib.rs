//! Authentication and authorization primitives for OPNrs.
//!
//! This crate contains the security core used by the web layer and daemon:
//!
//! * [`user`] — users, roles and username validation
//! * [`password`] — Argon2id password hashing and verification
//! * [`policy`] — password policy evaluation
//! * [`session`] — server-side sessions with hashed bearer tokens and CSRF checks
//! * [`token`] — API tokens stored as SHA-256 hashes
//! * [`limiter`] — brute-force login limiter
//! * [`clock`] — injectable system/manual clocks
//! * [`totp`] — RFC 4648 base32 and RFC 6238 TOTP
//! * [`aaa`] — admin AAA configuration, validation, redaction and orchestration
//! * [`ldap`] — native LDAPv3 BER client (simple bind and subtree search)
//! * [`radius`] — native RADIUS client (PAP, response authenticator, Class)
//!
//! There is no HTTP handling here; `opnrs-web` composes these primitives.
//!
//! Logging uses the `tracing` facade and never records secrets: passwords,
//! password hashes, raw session or API tokens, CSRF values, TOTP secrets and
//! codes, LDAP bind passwords, RADIUS shared secrets and authorization
//! headers stay out of log fields and messages. Usernames, user ids, token
//! ids, session metadata, lockout timings, authentication backends and policy
//! violation codes are logged where they help operators diagnose events.

pub mod aaa;
pub mod clock;
pub mod ldap;
pub mod limiter;
pub mod md5;
pub mod password;
pub mod policy;
pub mod radius;
pub mod session;
#[cfg(test)]
mod test_support;
pub mod token;
pub mod totp;
pub mod user;

pub use aaa::{
    authenticate_external, group_matches_pattern, map_role_from_groups, preserve_auth_secrets,
    redact_auth, AuthBackend, AuthBackendError, AuthConfig, ExternalAuthResult, GroupRoleMapping,
    LdapConfig, RadiusConfig, REDACTED,
};
pub use clock::{Clock, ManualClock, SystemClock};
pub use ldap::{authenticate_ldap, escape_ldap_filter_value, LdapAuthOutcome, LdapError};
pub use limiter::{LoginLimiter, LoginLimiterConfig};
pub use password::PasswordHasher;
pub use policy::PasswordPolicy;
pub use radius::{
    authenticate_radius, build_accounting_request, send_radius_accounting, AccountingEvent,
    AccountingStatus, RadiusAuthOutcome, RadiusError,
};
pub use session::{
    external_user_id, verify_csrf, CreatedSession, Session, SessionConfig, SessionStore,
    MAX_EXTERNAL_USERNAME_LEN,
};
pub use token::{generate_api_token, hash_api_token, verify_api_token, ApiToken};
pub use totp::{
    base32_decode, base32_encode, generate_totp_secret, otpauth_uri, totp_code, verify_totp,
    verify_totp_step, verify_totp_step_with, verify_totp_with, verify_user_totp,
    verify_user_totp_step, TotpAlgorithm, DEFAULT_TOTP_DIGITS, DEFAULT_TOTP_STEP_SECS,
    TOTP_SECRET_BYTES,
};
pub use user::{valid_user_section, valid_username, validate_username, Role, User, USER_SECTIONS};
