//! SNMP agent (`snmpd(8)`) configuration model and renderer.

use crate::util::{escape_quoted, valid_usable_ip};
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fmt::Write as _;
use std::net::IpAddr;

fn default_listen_address() -> IpAddr {
    IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
}

fn default_listen_port() -> u16 {
    161
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SnmpSecLevel {
    None,
    #[default]
    Auth,
    Enc,
}

impl SnmpSecLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            SnmpSecLevel::None => "none",
            SnmpSecLevel::Auth => "auth",
            SnmpSecLevel::Enc => "enc",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SnmpAuthProtocol {
    Md5,
    Sha1,
    Sha224,
    #[default]
    Sha256,
    Sha384,
    Sha512,
}

impl SnmpAuthProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            SnmpAuthProtocol::Md5 => "hmac-md5",
            SnmpAuthProtocol::Sha1 => "hmac-sha1",
            SnmpAuthProtocol::Sha224 => "hmac-sha224",
            SnmpAuthProtocol::Sha256 => "hmac-sha256",
            SnmpAuthProtocol::Sha384 => "hmac-sha384",
            SnmpAuthProtocol::Sha512 => "hmac-sha512",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SnmpEncCipher {
    Des,
    #[default]
    Aes,
}

impl SnmpEncCipher {
    pub fn as_str(self) -> &'static str {
        match self {
            SnmpEncCipher::Des => "des",
            SnmpEncCipher::Aes => "aes",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnmpUser {
    pub name: String,
    #[serde(default)]
    pub auth_key: Option<String>,
    #[serde(default)]
    pub auth_protocol: SnmpAuthProtocol,
    #[serde(default)]
    pub enc_key: Option<String>,
    #[serde(default)]
    pub enc_cipher: SnmpEncCipher,
}

impl fmt::Debug for SnmpUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnmpUser")
            .field("name", &self.name)
            .field("auth_key", &self.auth_key.as_ref().map(|_| "<redacted>"))
            .field("auth_protocol", &self.auth_protocol)
            .field("enc_key", &self.enc_key.as_ref().map(|_| "<redacted>"))
            .field("enc_cipher", &self.enc_cipher)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SnmpOidType {
    #[default]
    String,
    Integer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnmpOid {
    pub oid: String,
    pub name: String,
    #[serde(default)]
    pub read_write: bool,
    #[serde(default)]
    pub value_type: SnmpOidType,
    pub value: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnmpdConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_listen_address")]
    pub listen_address: IpAddr,
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    #[serde(default)]
    pub read_only_community: Option<String>,
    #[serde(default)]
    pub seclevel: SnmpSecLevel,
    #[serde(default)]
    pub system_contact: Option<String>,
    #[serde(default)]
    pub system_location: Option<String>,
    #[serde(default)]
    pub system_name: Option<String>,
    #[serde(default)]
    pub users: Vec<SnmpUser>,
    #[serde(default)]
    pub oids: Vec<SnmpOid>,
}

impl Default for SnmpdConfig {
    fn default() -> Self {
        SnmpdConfig {
            enabled: false,
            listen_address: default_listen_address(),
            listen_port: default_listen_port(),
            read_only_community: None,
            seclevel: SnmpSecLevel::default(),
            system_contact: None,
            system_location: None,
            system_name: None,
            users: Vec::new(),
            oids: Vec::new(),
        }
    }
}

impl fmt::Debug for SnmpdConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnmpdConfig")
            .field("enabled", &self.enabled)
            .field("listen_address", &self.listen_address)
            .field("listen_port", &self.listen_port)
            .field(
                "read_only_community",
                &self.read_only_community.as_ref().map(|_| "<redacted>"),
            )
            .field("seclevel", &self.seclevel)
            .field("system_contact", &self.system_contact)
            .field("system_location", &self.system_location)
            .field("system_name", &self.system_name)
            .field("users", &self.users)
            .field("oids", &self.oids)
            .finish()
    }
}

/// Printable secret/key: 8..=128 ASCII graphic characters without quotes.
fn valid_secret(value: &str) -> bool {
    (8..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\')
}

fn valid_system_text(value: &str) -> bool {
    value.len() <= 128
        && !value
            .chars()
            .any(|c| c.is_control() || c == '"' || c == '\\')
}

fn valid_snmp_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn valid_oid(oid: &str) -> bool {
    let parts: Vec<&str> = oid.split('.').collect();
    if parts.len() < 2 || oid.len() > 128 {
        return false;
    }
    let numeric = parts
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    if !numeric {
        return false;
    }
    !oid.starts_with('.') && !oid.ends_with('.')
}

impl SnmpdConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if !valid_usable_ip(self.listen_address) {
            report.error(
                "listen_address",
                "invalid_listen_address",
                format!(
                    "{} is not a usable SNMP listen address",
                    self.listen_address
                ),
            );
        }
        if self.listen_port == 0 {
            report.error(
                "listen_port",
                "invalid_port",
                "SNMP listen port must not be 0",
            );
        }
        if let Some(community) = &self.read_only_community {
            if community.is_empty()
                || community.len() > 64
                || community
                    .bytes()
                    .any(|b| !(0x21..=0x7e).contains(&b) || matches!(b, b'"' | b'\\'))
            {
                report.error(
                    "read_only_community",
                    "invalid_community",
                    "community must be 1-64 printable ASCII characters without quotes or spaces",
                );
            }
        }
        for (field, value) in [
            ("system_contact", &self.system_contact),
            ("system_location", &self.system_location),
            ("system_name", &self.system_name),
        ] {
            if let Some(text) = value {
                if !valid_system_text(text) {
                    report.error(
                        field,
                        "invalid_system_text",
                        format!("{field} must be at most 128 printable characters without quotes"),
                    );
                }
            }
        }
        if self.enabled && self.read_only_community.is_none() && self.users.is_empty() {
            report.error(
                "read_only_community",
                "access_required",
                "configure a read-only community or at least one SNMPv3 user",
            );
        }

        let mut names = HashSet::new();
        for (i, user) in self.users.iter().enumerate() {
            let base = format!("users[{i}]");
            if !valid_snmp_name(&user.name) {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    format!("invalid SNMPv3 user name: {:?}", user.name),
                );
            }
            if !names.insert(user.name.clone()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    format!("duplicate SNMPv3 user: {:?}", user.name),
                );
            }
            if let Some(key) = &user.auth_key {
                if !valid_secret(key) {
                    report.error(
                        format!("{base}.auth_key"),
                        "invalid_key",
                        "authentication key must be 8-128 printable characters without quotes",
                    );
                }
            }
            if let Some(key) = &user.enc_key {
                if user.auth_key.is_none() {
                    report.error(
                        format!("{base}.enc_key"),
                        "auth_required",
                        "encryption requires an authentication key",
                    );
                }
                if !valid_secret(key) {
                    report.error(
                        format!("{base}.enc_key"),
                        "invalid_key",
                        "encryption key must be 8-128 printable characters without quotes",
                    );
                }
            }
            match self.seclevel {
                // `seclevel none` is the minimum accepted level: users may
                // still configure stronger auth/enc keys.
                SnmpSecLevel::None => {}
                SnmpSecLevel::Auth => {
                    if user.auth_key.is_none() {
                        report.error(
                            format!("{base}.auth_key"),
                            "auth_key_required",
                            "seclevel auth requires an authentication key for every user",
                        );
                    }
                }
                SnmpSecLevel::Enc => {
                    if user.auth_key.is_none() {
                        report.error(
                            format!("{base}.auth_key"),
                            "auth_key_required",
                            "seclevel enc requires an authentication key for every user",
                        );
                    }
                    if user.enc_key.is_none() {
                        report.error(
                            format!("{base}.enc_key"),
                            "enc_key_required",
                            "seclevel enc requires an encryption key for every user",
                        );
                    }
                }
            }
        }

        let mut oid_seen = HashSet::new();
        let mut oid_names = HashSet::new();
        for (i, oid) in self.oids.iter().enumerate() {
            let base = format!("oids[{i}]");
            if !valid_oid(&oid.oid) {
                report.error(
                    format!("{base}.oid"),
                    "invalid_oid",
                    format!("invalid numeric OID: {:?}", oid.oid),
                );
            }
            if !oid_seen.insert(oid.oid.clone()) {
                report.error(
                    format!("{base}.oid"),
                    "duplicate_oid",
                    format!("duplicate OID: {:?}", oid.oid),
                );
            }
            if !valid_snmp_name(&oid.name) {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    format!("invalid OID name: {:?}", oid.name),
                );
            }
            if !oid_names.insert(oid.name.clone()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    format!("duplicate OID name: {:?}", oid.name),
                );
            }
            if oid.value_type == SnmpOidType::Integer && oid.value.parse::<i64>().is_err() {
                report.error(
                    format!("{base}.value"),
                    "invalid_integer",
                    "integer OID values must be a signed 64-bit integer",
                );
            }
            if oid.value_type == SnmpOidType::String
                && (oid.value.len() > 255
                    || oid
                        .value
                        .chars()
                        .any(|c| c.is_control() || c == '"' || c == '\\'))
            {
                report.error(
                    format!("{base}.value"),
                    "invalid_string",
                    "string OID value must be at most 255 printable characters without quotes",
                );
            }
        }

        crate::util::log_validation("snmpd", &report);
        report
    }

    pub fn render(&self) -> String {
        render_snmpd_conf(self)
    }

    pub fn render_snmpd_conf(&self) -> String {
        render_snmpd_conf(self)
    }
}

/// Render an OpenBSD `snmpd.conf(5)` file. May contain communities and USM
/// keys, so callers must install it as a private 0600 artifact.
pub fn render_snmpd_conf(config: &SnmpdConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    if !config.users.is_empty() {
        let _ = writeln!(out, "seclevel {}", config.seclevel.as_str());
    }
    // Specifying any subsystem flag replaces the default (snmpv3 only), so
    // explicitly enable snmpv3 alongside snmpv2c whenever a community is set.
    let subsystems = if config.read_only_community.is_some() {
        " snmpv2c snmpv3"
    } else {
        " snmpv3"
    };
    let _ = writeln!(
        out,
        "listen on {} port {}{}",
        config.listen_address, config.listen_port, subsystems
    );
    if let Some(community) = &config.read_only_community {
        let _ = writeln!(out, "read-only community \"{}\"", escape_quoted(community));
    }
    if let Some(v) = &config.system_contact {
        let _ = writeln!(out, "system contact \"{}\"", escape_quoted(v));
    }
    if let Some(v) = &config.system_location {
        let _ = writeln!(out, "system location \"{}\"", escape_quoted(v));
    }
    if let Some(v) = &config.system_name {
        let _ = writeln!(out, "system name \"{}\"", escape_quoted(v));
    }
    for user in &config.users {
        let _ = write!(out, "user \"{}\"", escape_quoted(&user.name));
        if let Some(key) = &user.auth_key {
            let _ = write!(
                out,
                " auth {} authkey \"{}\"",
                user.auth_protocol.as_str(),
                escape_quoted(key)
            );
            if let Some(ekey) = &user.enc_key {
                let _ = write!(
                    out,
                    " enc {} enckey \"{}\"",
                    user.enc_cipher.as_str(),
                    escape_quoted(ekey)
                );
            }
        }
        out.push('\n');
    }
    for oid in &config.oids {
        let _ = write!(
            out,
            "oid {} name {} {} ",
            oid.oid,
            oid.name,
            if oid.read_write {
                "read-write"
            } else {
                "read-only"
            }
        );
        match oid.value_type {
            SnmpOidType::String => {
                let _ = writeln!(out, "string \"{}\"", escape_quoted(&oid.value));
            }
            SnmpOidType::Integer => {
                let _ = writeln!(out, "integer {}", oid.value);
            }
        }
    }
    tracing::debug!(
        artifact = "snmpd.conf",
        users = config.users.len(),
        oids = config.oids.len(),
        bytes = out.len(),
        "rendered snmpd configuration"
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_community_users_and_oids() {
        let cfg = SnmpdConfig {
            enabled: true,
            listen_address: "127.0.0.1".parse().unwrap(),
            listen_port: 10161,
            read_only_community: Some("LiveCommunity".into()),
            seclevel: SnmpSecLevel::Auth,
            system_contact: Some("ops@example.test".into()),
            system_location: Some("Lab Rack 1".into()),
            system_name: Some("fw01.example.test".into()),
            users: vec![SnmpUser {
                name: "monitor".into(),
                auth_key: Some("AuthKey-2026".into()),
                auth_protocol: SnmpAuthProtocol::Sha256,
                enc_key: Some("EncKey-2026X".into()),
                enc_cipher: SnmpEncCipher::Aes,
            }],
            oids: vec![SnmpOid {
                oid: "1.3.6.1.4.1.30155.42.1".into(),
                name: "opnrsLive".into(),
                read_write: false,
                value_type: SnmpOidType::String,
                value: "ok".into(),
            }],
        };
        assert!(
            cfg.validate().is_valid(),
            "{:?}",
            cfg.validate().errors().collect::<Vec<_>>()
        );
        let text = render_snmpd_conf(&cfg);
        assert!(text.contains("seclevel auth\n"));
        assert!(text.contains("listen on 127.0.0.1 port 10161 snmpv2c snmpv3\n"));
        assert!(text.contains("read-only community \"LiveCommunity\"\n"));
        assert!(text.contains(
            "user \"monitor\" auth hmac-sha256 authkey \"AuthKey-2026\" enc aes enckey \"EncKey-2026X\"\n"
        ));
        assert!(
            text.contains("oid 1.3.6.1.4.1.30155.42.1 name opnrsLive read-only string \"ok\"\n")
        );
    }

    #[test]
    fn requires_access_method_when_enabled() {
        let cfg = SnmpdConfig {
            enabled: true,
            ..Default::default()
        };
        assert!(cfg.validate().errors().any(|i| i.code == "access_required"));
    }

    fn user_with_keys(auth: Option<&str>, enc: Option<&str>) -> SnmpUser {
        SnmpUser {
            name: "monitor".into(),
            auth_key: auth.map(str::to_string),
            auth_protocol: SnmpAuthProtocol::Sha256,
            enc_key: enc.map(str::to_string),
            enc_cipher: SnmpEncCipher::Aes,
        }
    }

    fn codes(cfg: &SnmpdConfig) -> Vec<(String, String)> {
        cfg.validate()
            .errors()
            .map(|issue| (issue.path.clone(), issue.code.clone()))
            .collect()
    }

    fn has(cfg: &SnmpdConfig, path: &str, code: &str) -> bool {
        codes(cfg).iter().any(|(p, c)| p == path && c == code)
    }

    #[test]
    fn seclevel_enforces_user_keys() {
        // none: minimum accepted level, so both noAuthNoPriv and stronger
        // authPriv users are valid.
        let cfg = SnmpdConfig {
            seclevel: SnmpSecLevel::None,
            users: vec![user_with_keys(Some("AuthKey-2026"), Some("EncKey-2026X"))],
            ..Default::default()
        };
        assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
        let cfg = SnmpdConfig {
            seclevel: SnmpSecLevel::None,
            users: vec![user_with_keys(None, None)],
            ..Default::default()
        };
        assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));

        // auth: authNoPriv requires an auth key.
        let cfg = SnmpdConfig {
            seclevel: SnmpSecLevel::Auth,
            users: vec![user_with_keys(None, None)],
            ..Default::default()
        };
        assert!(has(&cfg, "users[0].auth_key", "auth_key_required"));
        let cfg = SnmpdConfig {
            seclevel: SnmpSecLevel::Auth,
            users: vec![user_with_keys(Some("AuthKey-2026"), None)],
            ..Default::default()
        };
        assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));

        // enc: authPriv requires both auth and enc keys.
        let cfg = SnmpdConfig {
            seclevel: SnmpSecLevel::Enc,
            users: vec![user_with_keys(Some("AuthKey-2026"), None)],
            ..Default::default()
        };
        assert!(has(&cfg, "users[0].enc_key", "enc_key_required"));
        let cfg = SnmpdConfig {
            seclevel: SnmpSecLevel::Enc,
            users: vec![user_with_keys(None, Some("EncKey-2026X"))],
            ..Default::default()
        };
        assert!(has(&cfg, "users[0].auth_key", "auth_key_required"));
        let cfg = SnmpdConfig {
            seclevel: SnmpSecLevel::Enc,
            users: vec![user_with_keys(Some("AuthKey-2026"), Some("EncKey-2026X"))],
            ..Default::default()
        };
        assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
    }

    #[test]
    fn debug_redacts_community_and_user_keys() {
        let cfg = SnmpdConfig {
            enabled: true,
            read_only_community: Some("Community-Secret-2026".into()),
            seclevel: SnmpSecLevel::Enc,
            users: vec![user_with_keys(Some("AuthKey-2026"), Some("EncKey-2026X"))],
            ..Default::default()
        };
        let rendered = format!("{cfg:?}");
        for secret in ["Community-Secret-2026", "AuthKey-2026", "EncKey-2026X"] {
            assert!(!rendered.contains(secret), "Debug leaked {secret}");
        }
        assert!(rendered.contains("<redacted>"));
        let user = format!("{:?}", cfg.users[0]);
        assert!(!user.contains("AuthKey-2026"));
        assert!(!user.contains("EncKey-2026X"));
    }
}
