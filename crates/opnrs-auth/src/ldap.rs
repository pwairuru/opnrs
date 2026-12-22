//! Native synchronous LDAPv3 client (RFC 4511) with simple bind and subtree
//! search over TLS (`ldaps://`). Plain `ldap://` and disabled certificate
//! verification are rejected because they would expose credentials or allow
//! trivial interception.
//!
//! The client is deliberately small: BER encoding/decoding for the messages
//! needed by admin authentication (BindRequest/Response, SearchRequest,
//! SearchResultEntry/Done) and an RFC 4515 filter parser. Passwords and
//! service bind secrets are only placed in bind request packets; they are
//! never logged and never included in error values.

use std::fmt;
use std::io::{self, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;

use crate::aaa::{
    group_matches_pattern, map_role_from_groups, parse_ldap_url, sanitize_log_value,
    GroupRoleMapping, LdapConfig, LdapUrl,
};
use crate::user::Role;

const MAX_LDAP_MESSAGE_BYTES: usize = 8 * 1024 * 1024;
const SYSTEM_CA_PATH: &str = "/etc/ssl/cert.pem";

/// LDAP authentication failures, kept distinct so callers can tell
/// unreachable directories from rejected credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LdapError {
    Connection(String),
    Timeout,
    Tls(String),
    Protocol(String),
    InvalidCredentials,
    NoSuchUser,
    InvalidConfig(String),
}

impl fmt::Display for LdapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LdapError::Connection(msg) => write!(f, "LDAP connection error: {msg}"),
            LdapError::Timeout => f.write_str("LDAP request timed out"),
            LdapError::Tls(msg) => write!(f, "LDAP TLS error: {msg}"),
            LdapError::Protocol(msg) => write!(f, "LDAP protocol error: {msg}"),
            LdapError::InvalidCredentials => f.write_str("LDAP credentials rejected"),
            LdapError::NoSuchUser => f.write_str("LDAP user not found"),
            LdapError::InvalidConfig(msg) => write!(f, "LDAP configuration error: {msg}"),
        }
    }
}

impl std::error::Error for LdapError {}

/// Result of an LDAP authentication attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdapAuthOutcome {
    pub authenticated: bool,
    pub username: String,
    pub dn: Option<String>,
    pub groups: Vec<String>,
    pub role: Option<Role>,
}

// ---------------------------------------------------------------------------
// BER encoding / decoding
// ---------------------------------------------------------------------------

fn encode_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        let significant = &bytes[first..];
        out.push(0x80 | significant.len() as u8);
        out.extend_from_slice(significant);
    }
}

fn encode_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    encode_length(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

fn encode_integer(tag: u8, value: i64) -> Vec<u8> {
    let content: Vec<u8> = if value == 0 {
        vec![0]
    } else if value > 0 {
        let bytes = value.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        let mut out = Vec::new();
        if bytes[first] & 0x80 != 0 {
            out.push(0);
        }
        out.extend_from_slice(&bytes[first..]);
        out
    } else {
        let bytes = value.to_be_bytes();
        let mut first = 0;
        while first < 7
            && ((bytes[first] == 0xff && bytes[first + 1] & 0x80 != 0)
                || (bytes[first] == 0x00 && bytes[first + 1] & 0x80 == 0))
        {
            first += 1;
        }
        bytes[first..].to_vec()
    };
    encode_tlv(tag, &content)
}

fn encode_enum(value: i64) -> Vec<u8> {
    encode_integer(0x0a, value)
}

fn encode_octet_string(tag: u8, bytes: &[u8]) -> Vec<u8> {
    encode_tlv(tag, bytes)
}

fn encode_message(message_id: i32, protocol_op: Vec<u8>) -> Vec<u8> {
    let mut seq = encode_integer(0x02, i64::from(message_id));
    seq.extend_from_slice(&protocol_op);
    encode_tlv(0x30, &seq)
}

struct BerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BerReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_tlv(&mut self) -> Result<(u8, &'a [u8]), LdapError> {
        if self.pos >= self.data.len() {
            return Err(LdapError::Protocol("truncated BER element".into()));
        }
        let tag = self.data[self.pos];
        self.pos += 1;
        if self.pos >= self.data.len() {
            return Err(LdapError::Protocol("truncated BER length".into()));
        }
        let first = self.data[self.pos];
        self.pos += 1;
        let len = if first & 0x80 == 0 {
            usize::from(first)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 {
                return Err(LdapError::Protocol("invalid BER length".into()));
            }
            if self.pos + count > self.data.len() {
                return Err(LdapError::Protocol("truncated BER length".into()));
            }
            let mut len = 0usize;
            for &byte in &self.data[self.pos..self.pos + count] {
                len = (len << 8) | usize::from(byte);
            }
            self.pos += count;
            len
        };
        if len > self.remaining() {
            return Err(LdapError::Protocol("truncated BER content".into()));
        }
        let content = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok((tag, content))
    }

    fn read_expected(&mut self, expected_tag: u8) -> Result<&'a [u8], LdapError> {
        let (tag, content) = self.read_tlv()?;
        if tag != expected_tag {
            return Err(LdapError::Protocol(format!(
                "unexpected BER tag 0x{tag:02x} (expected 0x{expected_tag:02x})"
            )));
        }
        Ok(content)
    }

    fn read_integer(&mut self, expected_tag: u8) -> Result<i64, LdapError> {
        let content = self.read_expected(expected_tag)?;
        decode_integer(content)
    }

    fn read_octet_string(&mut self) -> Result<&'a [u8], LdapError> {
        self.read_expected(0x04)
    }
}

fn decode_integer(content: &[u8]) -> Result<i64, LdapError> {
    if content.is_empty() || content.len() > 8 {
        return Err(LdapError::Protocol("invalid BER integer length".into()));
    }
    let mut value: u64 = if content[0] & 0x80 != 0 { u64::MAX } else { 0 };
    for &byte in content {
        value = (value << 8) | u64::from(byte);
    }
    Ok(value as i64)
}

// ---------------------------------------------------------------------------
// RFC 4515 filter handling
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LdapFilter {
    And(Vec<LdapFilter>),
    Or(Vec<LdapFilter>),
    Not(Box<LdapFilter>),
    Equality {
        attr: String,
        value: Vec<u8>,
    },
    Substrings {
        attr: String,
        initial: Option<Vec<u8>>,
        any: Vec<Vec<u8>>,
        final_part: Option<Vec<u8>>,
    },
    GreaterOrEqual {
        attr: String,
        value: Vec<u8>,
    },
    LessOrEqual {
        attr: String,
        value: Vec<u8>,
    },
    Approx {
        attr: String,
        value: Vec<u8>,
    },
    Present {
        attr: String,
    },
}

/// Escape a value for use inside an LDAP search filter (RFC 4515).
/// Escapes NUL, parentheses, `*`, `\` and control characters as `\xx`.
pub fn escape_ldap_filter_value(value: &str) -> String {
    let mut out = Vec::with_capacity(value.len());
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &byte in value.as_bytes() {
        if matches!(byte, 0 | b'(' | b')' | b'*' | b'\\') || byte < 0x20 || byte == 0x7f {
            out.push(b'\\');
            out.push(HEX[(byte >> 4) as usize]);
            out.push(HEX[(byte & 0x0f) as usize]);
        } else {
            out.push(byte);
        }
    }
    String::from_utf8(out).expect("escaping preserves UTF-8")
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn unescape_filter_value(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let byte = raw[i];
        if byte == b'\\' {
            if i + 2 >= raw.len() {
                return Err("truncated escape sequence in LDAP filter value".into());
            }
            let hi = hex_digit(raw[i + 1])
                .ok_or_else(|| "invalid escape sequence in LDAP filter value".to_string())?;
            let lo = hex_digit(raw[i + 2])
                .ok_or_else(|| "invalid escape sequence in LDAP filter value".to_string())?;
            out.push((hi << 4) | lo);
            i += 3;
        } else if matches!(byte, 0 | b'(' | b')' | b'*') {
            return Err("unescaped reserved character in LDAP filter value".into());
        } else {
            out.push(byte);
            i += 1;
        }
    }
    Ok(out)
}

struct FilterParser<'a> {
    input: &'a [u8],
    pos: usize,
}

fn is_filter_attr_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b';' | b'_')
}

impl<'a> FilterParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn expect(&mut self, expected: u8) -> Result<(), String> {
        if self.peek() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err("malformed LDAP filter".into())
        }
    }

    fn parse_filter(&mut self) -> Result<LdapFilter, String> {
        self.expect(b'(')?;
        let kind = self
            .peek()
            .ok_or_else(|| "unexpected end of LDAP filter".to_string())?;
        let filter = match kind {
            b'&' => {
                self.pos += 1;
                let mut subs = Vec::new();
                while self.peek() == Some(b'(') {
                    subs.push(self.parse_filter()?);
                }
                if subs.is_empty() {
                    return Err("AND LDAP filter requires at least one child".into());
                }
                LdapFilter::And(subs)
            }
            b'|' => {
                self.pos += 1;
                let mut subs = Vec::new();
                while self.peek() == Some(b'(') {
                    subs.push(self.parse_filter()?);
                }
                if subs.is_empty() {
                    return Err("OR LDAP filter requires at least one child".into());
                }
                LdapFilter::Or(subs)
            }
            b'!' => {
                self.pos += 1;
                LdapFilter::Not(Box::new(self.parse_filter()?))
            }
            _ => self.parse_item()?,
        };
        self.expect(b')')?;
        Ok(filter)
    }

    fn parse_item(&mut self) -> Result<LdapFilter, String> {
        let attr_start = self.pos;
        while self.peek().is_some_and(is_filter_attr_char) {
            self.pos += 1;
        }
        if self.pos == attr_start {
            return Err("LDAP filter item is missing an attribute name".into());
        }
        let attr_bytes = &self.input[attr_start..self.pos];
        let valid_attr = if attr_bytes[0].is_ascii_alphabetic() {
            true
        } else {
            // Numeric OIDs consist only of digits and dots.
            attr_bytes[0].is_ascii_digit()
                && attr_bytes.iter().all(|b| b.is_ascii_digit() || *b == b'.')
        };
        if !valid_attr {
            return Err("invalid LDAP filter attribute name".into());
        }
        let attr = String::from_utf8_lossy(attr_bytes).into_owned();

        #[derive(Clone, Copy)]
        enum Op {
            Eq,
            Ge,
            Le,
            Approx,
        }
        let rest = &self.input[self.pos..];
        let op = if rest.starts_with(b">=") {
            self.pos += 2;
            Op::Ge
        } else if rest.starts_with(b"<=") {
            self.pos += 2;
            Op::Le
        } else if rest.starts_with(b"~=") {
            self.pos += 2;
            Op::Approx
        } else if rest.first() == Some(&b'=') {
            self.pos += 1;
            Op::Eq
        } else if rest.first() == Some(&b':') {
            return Err("extensible LDAP filters are not supported".into());
        } else {
            return Err("invalid LDAP filter operator".into());
        };

        let value_start = self.pos;
        while let Some(byte) = self.peek() {
            if byte == b')' {
                break;
            }
            self.pos += 1;
        }
        let raw = &self.input[value_start..self.pos];

        match op {
            Op::Eq => {
                if raw == b"*" {
                    return Ok(LdapFilter::Present { attr });
                }
                if raw.contains(&b'*') {
                    let parts: Vec<&[u8]> = raw.split(|b| *b == b'*').collect();
                    if parts.len() >= 3 && parts[1..parts.len() - 1].iter().any(|p| p.is_empty()) {
                        return Err("LDAP substring filter contains an empty component".into());
                    }
                    let mut initial = None;
                    let mut any = Vec::new();
                    let mut final_part = None;
                    let last = parts.len() - 1;
                    if !parts[0].is_empty() {
                        initial = Some(unescape_filter_value(parts[0])?);
                    }
                    for part in &parts[1..last] {
                        any.push(unescape_filter_value(part)?);
                    }
                    if !parts[last].is_empty() {
                        final_part = Some(unescape_filter_value(parts[last])?);
                    }
                    if initial.is_none() && any.is_empty() && final_part.is_none() {
                        return Err("LDAP substring filter has no value".into());
                    }
                    Ok(LdapFilter::Substrings {
                        attr,
                        initial,
                        any,
                        final_part,
                    })
                } else {
                    Ok(LdapFilter::Equality {
                        attr,
                        value: unescape_filter_value(raw)?,
                    })
                }
            }
            Op::Ge => Ok(LdapFilter::GreaterOrEqual {
                attr,
                value: unescape_filter_value(raw)?,
            }),
            Op::Le => Ok(LdapFilter::LessOrEqual {
                attr,
                value: unescape_filter_value(raw)?,
            }),
            Op::Approx => Ok(LdapFilter::Approx {
                attr,
                value: unescape_filter_value(raw)?,
            }),
        }
    }
}

pub(crate) fn parse_filter_str(input: &str) -> Result<LdapFilter, String> {
    let mut parser = FilterParser {
        input: input.as_bytes(),
        pos: 0,
    };
    let filter = parser.parse_filter()?;
    if parser.pos != input.len() {
        return Err("trailing characters after LDAP filter".into());
    }
    Ok(filter)
}

pub(crate) fn encode_filter(filter: &LdapFilter) -> Vec<u8> {
    match filter {
        LdapFilter::And(subs) => {
            let mut body = Vec::new();
            for sub in subs {
                body.extend_from_slice(&encode_filter(sub));
            }
            encode_tlv(0xa0, &body)
        }
        LdapFilter::Or(subs) => {
            let mut body = Vec::new();
            for sub in subs {
                body.extend_from_slice(&encode_filter(sub));
            }
            encode_tlv(0xa1, &body)
        }
        LdapFilter::Not(sub) => encode_tlv(0xa2, &encode_filter(sub)),
        LdapFilter::Equality { attr, value } => {
            let mut body = encode_octet_string(0x04, attr.as_bytes());
            body.extend_from_slice(&encode_octet_string(0x04, value));
            encode_tlv(0xa3, &body)
        }
        LdapFilter::Substrings {
            attr,
            initial,
            any,
            final_part,
        } => {
            let mut seq = Vec::new();
            if let Some(value) = initial {
                seq.extend_from_slice(&encode_tlv(0x80, value));
            }
            for value in any {
                seq.extend_from_slice(&encode_tlv(0x81, value));
            }
            if let Some(value) = final_part {
                seq.extend_from_slice(&encode_tlv(0x82, value));
            }
            let mut body = encode_octet_string(0x04, attr.as_bytes());
            body.extend_from_slice(&encode_tlv(0x30, &seq));
            encode_tlv(0xa4, &body)
        }
        LdapFilter::GreaterOrEqual { attr, value } => {
            let mut body = encode_octet_string(0x04, attr.as_bytes());
            body.extend_from_slice(&encode_octet_string(0x04, value));
            encode_tlv(0xa5, &body)
        }
        LdapFilter::LessOrEqual { attr, value } => {
            let mut body = encode_octet_string(0x04, attr.as_bytes());
            body.extend_from_slice(&encode_octet_string(0x04, value));
            encode_tlv(0xa6, &body)
        }
        LdapFilter::Approx { attr, value } => {
            let mut body = encode_octet_string(0x04, attr.as_bytes());
            body.extend_from_slice(&encode_octet_string(0x04, value));
            encode_tlv(0xa8, &body)
        }
        LdapFilter::Present { attr } => encode_tlv(0x87, attr.as_bytes()),
    }
}

// ---------------------------------------------------------------------------
// LDAP message parsing
// ---------------------------------------------------------------------------

type LdapAttributes = Vec<(String, Vec<Vec<u8>>)>;

#[allow(dead_code)]
#[derive(Debug)]
enum LdapMessage {
    Bind {
        message_id: i32,
        result_code: i64,
        diagnostic: String,
    },
    SearchEntry {
        message_id: i32,
        dn: String,
        attributes: LdapAttributes,
    },
    SearchDone {
        message_id: i32,
        result_code: i64,
        diagnostic: String,
    },
    Other {
        message_id: i32,
        tag: u8,
    },
}

fn parse_ldap_result_body(body: &[u8]) -> Result<(i64, String), LdapError> {
    let mut reader = BerReader::new(body);
    let code = reader.read_integer(0x0a)?;
    if !(0..=255).contains(&code) {
        return Err(LdapError::Protocol("LDAP result code out of range".into()));
    }
    let _matched_dn = reader.read_octet_string()?;
    let diagnostic = String::from_utf8_lossy(reader.read_octet_string()?).into_owned();
    Ok((code, diagnostic))
}

fn parse_search_entry_body(body: &[u8]) -> Result<(String, LdapAttributes), LdapError> {
    let mut reader = BerReader::new(body);
    let dn = String::from_utf8_lossy(reader.read_octet_string()?).into_owned();
    let attrs_content = reader.read_expected(0x30)?;
    if reader.remaining() != 0 {
        return Err(LdapError::Protocol(
            "trailing bytes in LDAP search entry".into(),
        ));
    }
    let mut attrs_reader = BerReader::new(attrs_content);
    let mut attributes = Vec::new();
    while attrs_reader.remaining() > 0 {
        let attr_content = attrs_reader.read_expected(0x30)?;
        let mut attr_reader = BerReader::new(attr_content);
        let name = String::from_utf8_lossy(attr_reader.read_octet_string()?).into_owned();
        let values_content = attr_reader.read_expected(0x31)?;
        if attr_reader.remaining() != 0 {
            return Err(LdapError::Protocol(
                "trailing bytes in LDAP partial attribute".into(),
            ));
        }
        let mut values_reader = BerReader::new(values_content);
        let mut values = Vec::new();
        while values_reader.remaining() > 0 {
            values.push(values_reader.read_octet_string()?.to_vec());
        }
        attributes.push((name, values));
    }
    Ok((dn, attributes))
}

fn parse_ldap_message(frame: &[u8]) -> Result<LdapMessage, LdapError> {
    let mut outer = BerReader::new(frame);
    let (tag, body) = outer.read_tlv()?;
    if tag != 0x30 || outer.remaining() != 0 {
        return Err(LdapError::Protocol("invalid LDAP message envelope".into()));
    }
    let mut seq = BerReader::new(body);
    let message_id = seq.read_integer(0x02)?;
    if !(0..=i64::from(i32::MAX)).contains(&message_id) {
        return Err(LdapError::Protocol("invalid LDAP message id".into()));
    }
    let message_id = message_id as i32;
    let (op_tag, op_body) = seq.read_tlv()?;
    if seq.remaining() != 0 {
        // LDAPv3 allows an optional controls element after the protocol op.
        let (controls_tag, controls_body) = seq.read_tlv()?;
        if controls_tag != 0xa0 || seq.remaining() != 0 {
            return Err(LdapError::Protocol("trailing bytes in LDAP message".into()));
        }
        // Parse the controls SEQUENCE OF Control to reject malformed data.
        let mut controls = BerReader::new(controls_body);
        while controls.remaining() > 0 {
            let control = controls.read_expected(0x30)?;
            let mut control_reader = BerReader::new(control);
            let _oid = control_reader.read_octet_string()?;
            if control_reader.remaining() > 0 {
                let (tag, _) = control_reader.read_tlv()?;
                match tag {
                    0x01 => {
                        if control_reader.remaining() > 0 {
                            let _value = control_reader.read_octet_string()?;
                        }
                    }
                    0x04 => {}
                    _ => return Err(LdapError::Protocol("malformed LDAP control".into())),
                }
            }
            if control_reader.remaining() != 0 {
                return Err(LdapError::Protocol("malformed LDAP control".into()));
            }
        }
    }
    match op_tag {
        0x61 => {
            let (result_code, diagnostic) = parse_ldap_result_body(op_body)?;
            Ok(LdapMessage::Bind {
                message_id,
                result_code,
                diagnostic,
            })
        }
        0x64 => {
            let (dn, attributes) = parse_search_entry_body(op_body)?;
            Ok(LdapMessage::SearchEntry {
                message_id,
                dn,
                attributes,
            })
        }
        0x65 => {
            let (result_code, diagnostic) = parse_ldap_result_body(op_body)?;
            Ok(LdapMessage::SearchDone {
                message_id,
                result_code,
                diagnostic,
            })
        }
        other => Ok(LdapMessage::Other {
            message_id,
            tag: other,
        }),
    }
}

// ---------------------------------------------------------------------------
// Connection handling (TCP and TLS)
// ---------------------------------------------------------------------------

#[allow(deprecated)]
fn ldap_tls_client_config(config: &LdapConfig) -> Result<rustls::ClientConfig, LdapError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| LdapError::Tls(format!("TLS configuration failed: {err}")))?;
    if !config.verify_tls {
        return Err(LdapError::InvalidConfig(
            "LDAP requires TLS certificate verification; verify_tls=false is not allowed".into(),
        ));
    }
    let ca_path = config.tls_ca_path.as_deref().unwrap_or(SYSTEM_CA_PATH);
    let pem = std::fs::read(ca_path)
        .map_err(|err| LdapError::Tls(format!("failed to read CA file `{ca_path}`: {err}")))?;
    let mut reader = BufReader::new(pem.as_slice());
    let mut roots = rustls::RootCertStore::empty();
    let mut count = 0usize;
    for cert in rustls_pemfile::certs(&mut reader) {
        let cert = cert
            .map_err(|err| LdapError::Tls(format!("failed to parse CA file `{ca_path}`: {err}")))?;
        roots.add(cert).map_err(|err| {
            LdapError::Tls(format!("invalid CA certificate in `{ca_path}`: {err}"))
        })?;
        count += 1;
    }
    if count == 0 {
        return Err(LdapError::Tls(format!(
            "no CA certificates found in `{ca_path}`"
        )));
    }
    Ok(builder.with_root_certificates(roots).with_no_client_auth())
}

fn map_plain_io(err: io::Error) -> LdapError {
    match err.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => LdapError::Timeout,
        io::ErrorKind::UnexpectedEof => {
            LdapError::Connection("LDAP connection closed by server".into())
        }
        _ => LdapError::Connection(format!("LDAP I/O error: {err}")),
    }
}

fn map_tls_io(err: io::Error) -> LdapError {
    match err.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => LdapError::Timeout,
        _ => LdapError::Tls(format!("TLS transport error: {err}")),
    }
}

struct LdapConn(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>);

impl LdapConn {
    fn write_all(&mut self, data: &[u8]) -> Result<(), LdapError> {
        self.0.write_all(data).map_err(map_tls_io)
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), LdapError> {
        self.0.read_exact(buf).map_err(map_tls_io)
    }

    fn read_ber_message(&mut self) -> Result<Vec<u8>, LdapError> {
        let mut tag = [0u8; 1];
        self.read_exact(&mut tag)?;
        if tag[0] != 0x30 {
            return Err(LdapError::Protocol(format!(
                "unexpected BER tag 0x{:02x} in LDAP response",
                tag[0]
            )));
        }
        let mut first = [0u8; 1];
        self.read_exact(&mut first)?;
        let len = if first[0] & 0x80 == 0 {
            usize::from(first[0])
        } else {
            let count = usize::from(first[0] & 0x7f);
            if count == 0 || count > 4 {
                return Err(LdapError::Protocol(
                    "invalid BER length in LDAP response".into(),
                ));
            }
            let mut len_bytes = [0u8; 4];
            self.read_exact(&mut len_bytes[..count])?;
            let mut len = 0usize;
            for &byte in &len_bytes[..count] {
                len = (len << 8) | usize::from(byte);
            }
            len
        };
        if len > MAX_LDAP_MESSAGE_BYTES {
            return Err(LdapError::Protocol(
                "LDAP response exceeds maximum message size".into(),
            ));
        }
        let mut body = vec![0u8; len];
        self.read_exact(&mut body)?;
        Ok(encode_tlv(0x30, &body))
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn connect_tcp(config: &LdapConfig, url: &LdapUrl) -> Result<TcpStream, LdapError> {
    let timeout = Duration::from_secs(u64::from(config.timeout_secs.max(1)));
    let endpoint = format_host_port(&url.host, url.port);
    let addresses: Vec<SocketAddr> = endpoint
        .to_socket_addrs()
        .map_err(|err| LdapError::Connection(format!("failed to resolve LDAP host: {err}")))?
        .collect();
    if addresses.is_empty() {
        return Err(LdapError::Connection(
            "LDAP host resolved to no addresses".into(),
        ));
    }
    let mut last_error = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => {
                stream
                    .set_read_timeout(Some(timeout))
                    .map_err(map_plain_io)?;
                stream
                    .set_write_timeout(Some(timeout))
                    .map_err(map_plain_io)?;
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(err) if err.kind() == io::ErrorKind::TimedOut => {
                last_error = Some(LdapError::Timeout);
            }
            Err(err) => {
                last_error = Some(LdapError::Connection(format!(
                    "failed to connect to LDAP server {endpoint}: {err}"
                )));
            }
        }
    }
    Err(last_error.unwrap_or_else(|| LdapError::Connection("LDAP connection failed".into())))
}

fn open_connection(config: &LdapConfig, url: &LdapUrl) -> Result<LdapConn, LdapError> {
    if !url.tls {
        return Err(LdapError::InvalidConfig(
            "LDAP requires an ldaps:// URL; plain ldap:// is not allowed".into(),
        ));
    }
    // Build/validate TLS configuration before connecting so missing or bad CA
    // files fail cleanly as Tls errors.
    let tls_config = ldap_tls_client_config(config)?;
    let mut tcp = connect_tcp(config, url)?;
    let server_name = ServerName::try_from(url.host.clone())
        .map_err(|_| LdapError::Tls("invalid TLS server name".into()))?;
    let mut connection = rustls::ClientConnection::new(Arc::new(tls_config), server_name)
        .map_err(|err| LdapError::Tls(format!("TLS setup failed: {err}")))?;
    while connection.is_handshaking() {
        connection.complete_io(&mut tcp).map_err(map_tls_io)?;
    }
    Ok(LdapConn(Box::new(rustls::StreamOwned::new(
        connection, tcp,
    ))))
}

// ---------------------------------------------------------------------------
// LDAP operations
// ---------------------------------------------------------------------------

fn format_diagnostic(diagnostic: &str) -> String {
    if diagnostic.trim().is_empty() {
        String::new()
    } else {
        format!(": {}", sanitize_log_value(diagnostic))
    }
}

fn bind_simple(
    connection: &mut LdapConn,
    message_id: i32,
    dn: &str,
    password: &[u8],
) -> Result<(), LdapError> {
    let mut body = encode_integer(0x02, 3);
    body.extend_from_slice(&encode_octet_string(0x04, dn.as_bytes()));
    body.extend_from_slice(&encode_tlv(0x80, password));
    let request = encode_message(message_id, encode_tlv(0x60, &body));
    connection.write_all(&request)?;

    let frame = connection.read_ber_message()?;
    match parse_ldap_message(&frame)? {
        LdapMessage::Bind {
            message_id: response_id,
            result_code,
            diagnostic,
        } => {
            if response_id != message_id {
                return Err(LdapError::Protocol(
                    "LDAP bind response id did not match request".into(),
                ));
            }
            match result_code {
                0 => Ok(()),
                49 => Err(LdapError::InvalidCredentials),
                other => Err(LdapError::Protocol(format!(
                    "LDAP bind failed with result code {other}{}",
                    format_diagnostic(&diagnostic)
                ))),
            }
        }
        _ => Err(LdapError::Protocol(
            "unexpected LDAP response to bind request".into(),
        )),
    }
}

fn search_request(message_id: i32, config: &LdapConfig, filter: &LdapFilter) -> Vec<u8> {
    let mut body = encode_octet_string(0x04, config.base_dn.as_bytes());
    body.extend_from_slice(&encode_enum(2)); // wholeSubtree
    body.extend_from_slice(&encode_enum(0)); // neverDerefAliases
    body.extend_from_slice(&encode_integer(0x02, 2)); // sizeLimit (detect duplicates)
    body.extend_from_slice(&encode_integer(0x02, i64::from(config.timeout_secs.max(1)))); // timeLimit
    body.extend_from_slice(&[0x01, 0x01, 0x00]); // typesOnly FALSE
    body.extend_from_slice(&encode_filter(filter));
    let attributes = encode_octet_string(0x04, config.group_attribute.as_bytes());
    body.extend_from_slice(&encode_tlv(0x30, &attributes));
    encode_message(message_id, encode_tlv(0x63, &body))
}

fn search_user(
    connection: &mut LdapConn,
    message_id: i32,
    config: &LdapConfig,
    filter: &LdapFilter,
) -> Result<(String, Vec<String>), LdapError> {
    let request = search_request(message_id, config, filter);
    connection.write_all(&request)?;

    let mut entries: Vec<(String, LdapAttributes)> = Vec::new();
    loop {
        let frame = connection.read_ber_message()?;
        match parse_ldap_message(&frame)? {
            LdapMessage::SearchEntry {
                message_id: response_id,
                dn,
                attributes,
            } => {
                if response_id != message_id {
                    return Err(LdapError::Protocol(
                        "LDAP search entry id did not match request".into(),
                    ));
                }
                entries.push((dn, attributes));
                if entries.len() > 1 {
                    return Err(LdapError::Protocol(
                        "LDAP search returned more than one entry".into(),
                    ));
                }
            }
            LdapMessage::SearchDone {
                message_id: response_id,
                result_code,
                diagnostic,
            } => {
                if response_id != message_id {
                    return Err(LdapError::Protocol(
                        "LDAP search response id did not match request".into(),
                    ));
                }
                match result_code {
                    0 => break,
                    32 => return Err(LdapError::NoSuchUser),
                    other => {
                        return Err(LdapError::Protocol(format!(
                            "LDAP search failed with result code {other}{}",
                            format_diagnostic(&diagnostic)
                        )))
                    }
                }
            }
            LdapMessage::Bind { .. } | LdapMessage::Other { .. } => {
                return Err(LdapError::Protocol(
                    "unexpected LDAP response during search".into(),
                ))
            }
        }
    }

    if entries.is_empty() {
        return Err(LdapError::NoSuchUser);
    }
    let (dn, attributes) = entries.remove(0);
    let groups = attributes
        .into_iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(&config.group_attribute))
        .flat_map(|(_, values)| {
            values
                .into_iter()
                .map(|value| String::from_utf8_lossy(&value).into_owned())
        })
        .collect();
    Ok((dn, groups))
}

/// Authenticate `username`/`password` against LDAP.
///
/// Flow: connect, bind as `bind_dn`/`bind_password` (or anonymously when
/// neither is set), search `base_dn` with `user_filter` (`{username}` is
/// replaced with an RFC 4515 escaped value), then bind as the found user DN
/// with the supplied password on a fresh connection. Groups come from
/// `group_attribute` and are mapped through `mappings` with
/// [`map_role_from_groups`]; `default_external_role` is applied by
/// [`crate::authenticate_external`] when `role` is `None`.
pub fn authenticate_ldap(
    config: &LdapConfig,
    mappings: &[GroupRoleMapping],
    username: &str,
    password: &str,
) -> Result<LdapAuthOutcome, LdapError> {
    if username.is_empty() || password.is_empty() {
        tracing::debug!(
            username = %sanitize_log_value(username),
            "LDAP authentication rejected: empty username or password"
        );
        return Err(LdapError::InvalidCredentials);
    }
    let url = parse_ldap_url(&config.url).map_err(LdapError::InvalidConfig)?;
    if config.base_dn.trim().is_empty() {
        return Err(LdapError::InvalidConfig("base_dn must not be empty".into()));
    }
    if config.user_filter.matches("{username}").count() != 1 {
        return Err(LdapError::InvalidConfig(
            "user_filter must contain {username} exactly once".into(),
        ));
    }
    if config.group_attribute.trim().is_empty() {
        return Err(LdapError::InvalidConfig(
            "group_attribute must not be empty".into(),
        ));
    }
    let (service_dn, service_password) = match (&config.bind_dn, &config.bind_password) {
        (Some(dn), Some(password)) if !dn.is_empty() && !password.is_empty() => {
            (dn.as_str(), password.as_str())
        }
        (None, None) => ("", ""),
        _ => {
            return Err(LdapError::InvalidConfig(
                "bind_dn and bind_password must be set together".into(),
            ))
        }
    };

    let escaped_username = escape_ldap_filter_value(username);
    let substituted = config.user_filter.replace("{username}", &escaped_username);
    let filter = parse_filter_str(&substituted)
        .map_err(|err| LdapError::InvalidConfig(format!("invalid user_filter: {err}")))?;

    let log_user = sanitize_log_value(username);
    let mut connection = open_connection(config, &url)?;
    if let Err(err) = bind_simple(&mut connection, 1, service_dn, service_password.as_bytes()) {
        tracing::debug!(
            username = %log_user,
            error = %err,
            "LDAP service bind failed"
        );
        return Err(err);
    }
    let (dn, groups) = search_user(&mut connection, 2, config, &filter).inspect_err(|err| {
        tracing::debug!(
            username = %log_user,
            error = %err,
            "LDAP user search failed"
        );
    })?;
    drop(connection);
    if dn.trim().is_empty() {
        return Err(LdapError::Protocol(
            "LDAP search returned an entry with an empty DN".into(),
        ));
    }

    let mut user_connection = open_connection(config, &url)?;
    bind_simple(&mut user_connection, 1, &dn, password.as_bytes()).inspect_err(|err| {
        tracing::debug!(
            username = %log_user,
            error = %err,
            "LDAP user bind failed"
        );
    })?;
    drop(user_connection);

    let role = map_role_from_groups(mappings, &groups);
    tracing::info!(
        username = %log_user,
        dn = %sanitize_log_value(&dn),
        groups = groups.len(),
        matched_role = ?role,
        "LDAP authentication succeeded"
    );
    Ok(LdapAuthOutcome {
        authenticated: true,
        username: username.to_string(),
        dn: Some(dn),
        groups,
        role,
    })
}

/// Convenience helper for matching a single LDAP group value against a
/// configured mapping pattern.
pub fn ldap_group_matches(group: &str, configured: &str) -> bool {
    group_matches_pattern(group, configured)
}

#[cfg(test)]
#[path = "ldap_tests.rs"]
mod tests;
