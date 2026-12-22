//! Native synchronous RADIUS client (RFC 2865) for admin authentication.
//!
//! Sends Access-Request over UDP with PAP-encrypted User-Password, verifies
//! the Response Authenticator in constant time, parses Access-Accept,
//! Access-Reject and Access-Challenge responses, and extracts group values
//! from the configured attribute (Class, type 25, by default) for role
//! mapping. Shared secrets and passwords are never logged and never included
//! in error values.
//!
//! Message-Authenticator (attribute 80, HMAC-MD5) is included in every
//! Access-Request and required on every Access response to mitigate
//! BlastRADIUS-style credential attacks.

use std::fmt;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::Duration;

use opnrs_core::crypto::constant_time_eq;
use rand::RngCore;

use crate::aaa::{
    is_valid_host, map_role_from_groups, sanitize_log_value, GroupRoleMapping, RadiusConfig,
    MAX_AUTH_TIMEOUT_SECS, MAX_RADIUS_RETRIES, MIN_AUTH_TIMEOUT_SECS,
};
use crate::md5::md5;
use crate::user::Role;

const CODE_ACCESS_REQUEST: u8 = 1;
const CODE_ACCESS_ACCEPT: u8 = 2;
const CODE_ACCESS_REJECT: u8 = 3;
const CODE_ACCESS_CHALLENGE: u8 = 11;

const ATTR_USER_NAME: u8 = 1;
const ATTR_USER_PASSWORD: u8 = 2;
const ATTR_NAS_IDENTIFIER: u8 = 32;
const ATTR_MESSAGE_AUTHENTICATOR: u8 = 80;

const HEADER_LEN: usize = 20;
const MAX_PACKET_LEN: usize = 4096;
const MAX_ATTRIBUTE_VALUE_LEN: usize = 253;
const MAX_USER_PASSWORD_LEN: usize = 128;

/// RADIUS authentication failures, kept distinct for callers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RadiusError {
    Connection(String),
    Timeout,
    /// Access-Reject from the server (valid response authenticator).
    Rejected,
    /// Access-Challenge is not supported for plain password authentication.
    Challenge,
    InvalidResponse(String),
    BadAuthenticator,
    InvalidConfig(String),
}

impl fmt::Display for RadiusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RadiusError::Connection(msg) => write!(f, "RADIUS connection error: {msg}"),
            RadiusError::Timeout => f.write_str("RADIUS request timed out"),
            RadiusError::Rejected => f.write_str("RADIUS credentials rejected"),
            RadiusError::Challenge => f.write_str("RADIUS Access-Challenge is not supported"),
            RadiusError::InvalidResponse(msg) => write!(f, "invalid RADIUS response: {msg}"),
            RadiusError::BadAuthenticator => {
                f.write_str("RADIUS response authenticator did not verify")
            }
            RadiusError::InvalidConfig(msg) => write!(f, "RADIUS configuration error: {msg}"),
        }
    }
}

impl std::error::Error for RadiusError {}

/// Result of a successful RADIUS authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadiusAuthOutcome {
    pub authenticated: bool,
    pub username: String,
    pub classes: Vec<String>,
    pub role: Option<Role>,
}

fn format_endpoint(server: &str, port: u16) -> String {
    if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    }
}

/// PAP encryption of User-Password (RFC 2865 section 5.2).
fn encrypt_user_password(
    password: &[u8],
    secret: &[u8],
    request_authenticator: &[u8; 16],
) -> Result<Vec<u8>, RadiusError> {
    if password.is_empty() {
        return Err(RadiusError::InvalidConfig(
            "password must not be empty".into(),
        ));
    }
    if password.len() > MAX_USER_PASSWORD_LEN {
        return Err(RadiusError::InvalidConfig(
            "password exceeds the 128-octet RADIUS User-Password limit".into(),
        ));
    }
    if secret.is_empty() {
        return Err(RadiusError::InvalidConfig(
            "RADIUS secret must not be empty".into(),
        ));
    }
    let padded_len = password.len().div_ceil(16) * 16;
    let mut padded = vec![0u8; padded_len];
    padded[..password.len()].copy_from_slice(password);

    let mut out = Vec::with_capacity(padded_len);
    let mut previous: Vec<u8> = request_authenticator.to_vec();
    for chunk_start in (0..padded.len()).step_by(16) {
        let chunk = &padded[chunk_start..chunk_start + 16];
        let mut input = Vec::with_capacity(secret.len() + 16);
        input.extend_from_slice(secret);
        input.extend_from_slice(&previous);
        let digest = md5(&input);
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ digest[i];
        }
        out.extend_from_slice(&block);
        previous = block.to_vec();
    }
    Ok(out)
}

fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut block = [0u8; 64];
    let key_bytes: Vec<u8> = if key.len() > 64 {
        md5(key).to_vec()
    } else {
        key.to_vec()
    };
    block[..key_bytes.len()].copy_from_slice(&key_bytes);
    let mut inner = Vec::with_capacity(64 + data.len());
    for byte in block {
        inner.push(byte ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_digest = md5(&inner);
    let mut outer = Vec::with_capacity(64 + 16);
    for byte in block {
        outer.push(byte ^ 0x5c);
    }
    outer.extend_from_slice(&inner_digest);
    md5(&outer)
}

fn push_attribute(
    packet: &mut Vec<u8>,
    attribute_type: u8,
    value: &[u8],
) -> Result<(), RadiusError> {
    if value.len() > MAX_ATTRIBUTE_VALUE_LEN {
        return Err(RadiusError::InvalidConfig(format!(
            "RADIUS attribute {attribute_type} exceeds 253 octets"
        )));
    }
    packet.push(attribute_type);
    packet.push((value.len() + 2) as u8);
    packet.extend_from_slice(value);
    Ok(())
}

fn build_access_request(
    config: &RadiusConfig,
    username: &str,
    password: &str,
    identifier: u8,
    request_authenticator: &[u8; 16],
) -> Result<Vec<u8>, RadiusError> {
    if username.is_empty() {
        return Err(RadiusError::InvalidConfig(
            "username must not be empty".into(),
        ));
    }
    if username.len() > MAX_ATTRIBUTE_VALUE_LEN {
        return Err(RadiusError::InvalidConfig(
            "username exceeds the 253-octet RADIUS User-Name limit".into(),
        ));
    }
    let mut packet = vec![CODE_ACCESS_REQUEST, identifier, 0, 0];
    packet.extend_from_slice(request_authenticator);
    push_attribute(&mut packet, ATTR_USER_NAME, username.as_bytes())?;
    let encrypted = encrypt_user_password(
        password.as_bytes(),
        config.secret.as_bytes(),
        request_authenticator,
    )?;
    push_attribute(&mut packet, ATTR_USER_PASSWORD, &encrypted)?;
    if let Some(nas_identifier) = &config.nas_identifier {
        push_attribute(&mut packet, ATTR_NAS_IDENTIFIER, nas_identifier.as_bytes())?;
    }
    let msg_auth_offset = packet.len() + 2;
    push_attribute(&mut packet, ATTR_MESSAGE_AUTHENTICATOR, &[0u8; 16])?;
    if packet.len() > MAX_PACKET_LEN {
        return Err(RadiusError::InvalidConfig(
            "RADIUS Access-Request exceeds 4096 octets".into(),
        ));
    }
    let len = packet.len() as u16;
    packet[2..4].copy_from_slice(&len.to_be_bytes());
    let authenticator = hmac_md5(config.secret.as_bytes(), &packet);
    packet[msg_auth_offset..msg_auth_offset + 16].copy_from_slice(&authenticator);
    Ok(packet)
}

fn response_authenticator_matches(
    response: &[u8],
    declared_len: usize,
    request_authenticator: &[u8; 16],
    secret: &[u8],
) -> bool {
    let mut input = Vec::with_capacity(4 + 16 + (declared_len - HEADER_LEN) + secret.len());
    input.extend_from_slice(&response[..4]);
    input.extend_from_slice(request_authenticator);
    input.extend_from_slice(&response[HEADER_LEN..declared_len]);
    input.extend_from_slice(secret);
    let expected = md5(&input);
    constant_time_eq(&expected, &response[4..20])
}

struct ParsedAttributes {
    classes: Vec<String>,
    message_authenticator: Option<(usize, Vec<u8>)>,
}

fn parse_attributes(
    attributes: &[u8],
    group_attribute: Option<u8>,
) -> Result<ParsedAttributes, RadiusError> {
    let mut classes = Vec::new();
    let mut message_authenticator = None;
    let mut pos = 0usize;
    while pos < attributes.len() {
        if pos + 2 > attributes.len() {
            return Err(RadiusError::InvalidResponse(
                "truncated RADIUS attribute header".into(),
            ));
        }
        let attribute_type = attributes[pos];
        let attribute_len = usize::from(attributes[pos + 1]);
        if attribute_len < 2 || pos + attribute_len > attributes.len() {
            return Err(RadiusError::InvalidResponse(
                "malformed RADIUS attribute length".into(),
            ));
        }
        let value = &attributes[pos + 2..pos + attribute_len];
        if group_attribute == Some(attribute_type) {
            classes.push(String::from_utf8_lossy(value).into_owned());
        }
        if attribute_type == ATTR_MESSAGE_AUTHENTICATOR {
            if value.len() != 16 {
                return Err(RadiusError::InvalidResponse(
                    "RADIUS Message-Authenticator must be 16 octets".into(),
                ));
            }
            message_authenticator = Some((pos + 2, value.to_vec()));
        }
        pos += attribute_len;
    }
    Ok(ParsedAttributes {
        classes,
        message_authenticator,
    })
}

fn validate_runtime_config(config: &RadiusConfig) -> Result<(), RadiusError> {
    if config.server.is_empty()
        || config.server != config.server.trim()
        || !is_valid_host(&config.server)
    {
        return Err(RadiusError::InvalidConfig(
            "server must be a hostname, IPv4 address or unbracketed IPv6 address".into(),
        ));
    }
    if config.port == 0 {
        return Err(RadiusError::InvalidConfig(
            "port must be between 1 and 65535".into(),
        ));
    }
    if config.secret.is_empty() {
        return Err(RadiusError::InvalidConfig(
            "secret must not be empty".into(),
        ));
    }
    if config.secret.len() < 16 {
        return Err(RadiusError::InvalidConfig(
            "RADIUS shared secret must be at least 16 characters".into(),
        ));
    }
    if !(MIN_AUTH_TIMEOUT_SECS..=MAX_AUTH_TIMEOUT_SECS).contains(&config.timeout_secs) {
        return Err(RadiusError::InvalidConfig(format!(
            "timeout_secs must be between {MIN_AUTH_TIMEOUT_SECS} and {MAX_AUTH_TIMEOUT_SECS}"
        )));
    }
    if config.retries > MAX_RADIUS_RETRIES {
        return Err(RadiusError::InvalidConfig(format!(
            "retries must be between 0 and {MAX_RADIUS_RETRIES}"
        )));
    }
    if config.group_attribute == Some(0) {
        return Err(RadiusError::InvalidConfig(
            "group_attribute must be between 1 and 255".into(),
        ));
    }
    if let Some(nas) = &config.nas_identifier {
        if nas.len() > MAX_ATTRIBUTE_VALUE_LEN {
            return Err(RadiusError::InvalidConfig(
                "nas_identifier exceeds 253 octets".into(),
            ));
        }
    }
    Ok(())
}

fn bind_udp_socket(address: SocketAddr, timeout: Duration) -> Result<UdpSocket, RadiusError> {
    let bind_address = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind_address)
        .map_err(|err| RadiusError::Connection(format!("failed to bind UDP socket: {err}")))?;
    socket
        .connect(address)
        .map_err(|err| RadiusError::Connection(format!("failed to connect UDP socket: {err}")))?;
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|err| RadiusError::Connection(format!("failed to set UDP timeout: {err}")))?;
    socket
        .set_write_timeout(Some(timeout))
        .map_err(|err| RadiusError::Connection(format!("failed to set UDP timeout: {err}")))?;
    Ok(socket)
}

/// Authenticate `username`/`password` against a RADIUS server.
///
/// Sends an Access-Request with User-Name (1), PAP User-Password (2) and
/// optional NAS-Identifier (32), retransmitting the same packet up to
/// `config.retries` times after the first attempt. Every response is checked
/// against the Response Authenticator before its code or attributes are
/// trusted. Values of the configured `group_attribute` (Class, 25, by
/// default) are returned as `classes` and mapped through `mappings` with
/// [`map_role_from_groups`].
pub fn authenticate_radius(
    config: &RadiusConfig,
    mappings: &[GroupRoleMapping],
    username: &str,
    password: &str,
) -> Result<RadiusAuthOutcome, RadiusError> {
    let log_user = sanitize_log_value(username);
    if username.is_empty() || password.is_empty() {
        tracing::debug!(
            username = %log_user,
            "RADIUS authentication rejected: empty username or password"
        );
        return Err(RadiusError::Rejected);
    }
    validate_runtime_config(config)?;

    let endpoint = format_endpoint(&config.server, config.port);
    let addresses: Vec<SocketAddr> = endpoint
        .to_socket_addrs()
        .map_err(|err| RadiusError::Connection(format!("failed to resolve RADIUS server: {err}")))?
        .collect();
    let address = *addresses
        .first()
        .ok_or_else(|| RadiusError::Connection("RADIUS server resolved to no addresses".into()))?;
    let timeout = Duration::from_secs(u64::from(config.timeout_secs));
    let socket = bind_udp_socket(address, timeout)?;

    let mut random = [0u8; 17];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let identifier = random[0];
    let mut request_authenticator = [0u8; 16];
    request_authenticator.copy_from_slice(&random[1..17]);
    let request = build_access_request(
        config,
        username,
        password,
        identifier,
        &request_authenticator,
    )?;

    let attempts = usize::from(config.retries) + 1;
    let mut buffer = [0u8; MAX_PACKET_LEN + 64];
    for attempt in 0..attempts {
        if let Err(err) = socket.send(&request) {
            match err.kind() {
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock if attempt + 1 < attempts => {
                    continue;
                }
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                    return Err(RadiusError::Timeout)
                }
                _ => {
                    return Err(RadiusError::Connection(format!(
                        "failed to send RADIUS request: {err}"
                    )))
                }
            }
        }

        let received = match socket.recv(&mut buffer) {
            Ok(received) => received,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(err) => {
                return Err(RadiusError::Connection(format!(
                    "failed to receive RADIUS response: {err}"
                )))
            }
        };

        if received < HEADER_LEN {
            return Err(RadiusError::InvalidResponse(
                "RADIUS response shorter than 20 bytes".into(),
            ));
        }
        let response = &buffer[..received];
        let declared_len = usize::from(u16::from_be_bytes([response[2], response[3]]));
        if declared_len < HEADER_LEN {
            return Err(RadiusError::InvalidResponse(
                "RADIUS response length field is smaller than the header".into(),
            ));
        }
        if declared_len > received || declared_len > MAX_PACKET_LEN {
            return Err(RadiusError::InvalidResponse(
                "RADIUS response length field is larger than the datagram".into(),
            ));
        }
        if response[1] != identifier {
            return Err(RadiusError::InvalidResponse(
                "RADIUS response identifier did not match request".into(),
            ));
        }
        if !response_authenticator_matches(
            response,
            declared_len,
            &request_authenticator,
            config.secret.as_bytes(),
        ) {
            tracing::warn!(
                username = %log_user,
                server = %config.server,
                "RADIUS response authenticator did not verify"
            );
            return Err(RadiusError::BadAuthenticator);
        }

        let parsed = parse_attributes(&response[HEADER_LEN..declared_len], config.group_attribute)?;
        let Some((msg_auth_offset, msg_auth_value)) = parsed.message_authenticator else {
            tracing::warn!(
                username = %log_user,
                server = %config.server,
                "RADIUS response did not include a Message-Authenticator"
            );
            return Err(RadiusError::BadAuthenticator);
        };
        let absolute_offset = HEADER_LEN + msg_auth_offset;
        let mut msg_auth_input = response[..declared_len].to_vec();
        // RFC 3579 section 3.2: for Access-Accept/Reject/Challenge the
        // Message-Authenticator is calculated with the Request Authenticator
        // from the corresponding Access-Request in the Authenticator field.
        msg_auth_input[4..20].copy_from_slice(&request_authenticator);
        msg_auth_input[absolute_offset..absolute_offset + 16].fill(0);
        let expected_msg_auth = hmac_md5(config.secret.as_bytes(), &msg_auth_input);
        if !constant_time_eq(&expected_msg_auth, &msg_auth_value) {
            tracing::warn!(
                username = %log_user,
                server = %config.server,
                "RADIUS response Message-Authenticator did not verify"
            );
            return Err(RadiusError::BadAuthenticator);
        }
        let classes = parsed.classes;
        match response[0] {
            CODE_ACCESS_ACCEPT => {
                let role = map_role_from_groups(mappings, &classes);
                tracing::info!(
                    username = %log_user,
                    server = %config.server,
                    classes = classes.len(),
                    matched_role = ?role,
                    "RADIUS authentication succeeded"
                );
                return Ok(RadiusAuthOutcome {
                    authenticated: true,
                    username: username.to_string(),
                    classes,
                    role,
                });
            }
            CODE_ACCESS_REJECT => {
                tracing::debug!(
                    username = %log_user,
                    server = %config.server,
                    "RADIUS credentials rejected"
                );
                return Err(RadiusError::Rejected);
            }
            CODE_ACCESS_CHALLENGE => {
                tracing::debug!(
                    username = %log_user,
                    server = %config.server,
                    "RADIUS Access-Challenge received"
                );
                return Err(RadiusError::Challenge);
            }
            other => {
                return Err(RadiusError::InvalidResponse(format!(
                    "unexpected RADIUS response code {other}"
                )))
            }
        }
    }

    tracing::debug!(
        username = %log_user,
        server = %config.server,
        attempts = attempts,
        "RADIUS request timed out"
    );
    Err(RadiusError::Timeout)
}

/// RFC 2866 Acct-Status-Type values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountingStatus {
    Start = 1,
    Stop = 2,
    InterimUpdate = 3,
}

/// One accounting event sent with an Accounting-Request (code 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountingEvent {
    pub username: String,
    pub session_id: String,
    pub status: AccountingStatus,
    pub session_time_secs: u32,
    pub calling_station_id: Option<String>,
    pub framed_ip: Option<std::net::IpAddr>,
}

const CODE_ACCOUNTING_REQUEST: u8 = 4;
const CODE_ACCOUNTING_RESPONSE: u8 = 5;
const ATTR_ACCT_STATUS_TYPE: u8 = 40;
const ATTR_ACCT_SESSION_ID: u8 = 44;
const ATTR_ACCT_SESSION_TIME: u8 = 46;
const ATTR_FRAMED_IP_ADDRESS: u8 = 8;
const ATTR_CALLING_STATION_ID: u8 = 31;

/// Build an Accounting-Request packet. The Request Authenticator is MD5 of
/// the packet (with a zero authenticator field) plus the shared secret per
/// RFC 2866 section 3.
pub fn build_accounting_request(
    config: &RadiusConfig,
    event: &AccountingEvent,
    identifier: u8,
) -> Result<Vec<u8>, RadiusError> {
    validate_runtime_config(config)?;
    if config.secret.is_empty() {
        return Err(RadiusError::InvalidConfig(
            "secret must not be empty".into(),
        ));
    }
    if event.username.is_empty() || event.session_id.is_empty() {
        return Err(RadiusError::InvalidConfig(
            "accounting username and session_id must not be empty".into(),
        ));
    }
    let mut packet = vec![CODE_ACCOUNTING_REQUEST, identifier, 0, 0];
    packet.extend_from_slice(&[0u8; 16]);
    push_attribute(&mut packet, ATTR_USER_NAME, event.username.as_bytes())?;
    push_attribute(
        &mut packet,
        ATTR_ACCT_STATUS_TYPE,
        &(event.status as u32).to_be_bytes(),
    )?;
    push_attribute(
        &mut packet,
        ATTR_ACCT_SESSION_ID,
        event.session_id.as_bytes(),
    )?;
    push_attribute(
        &mut packet,
        ATTR_ACCT_SESSION_TIME,
        &event.session_time_secs.to_be_bytes(),
    )?;
    if let Some(nas) = &config.nas_identifier {
        push_attribute(&mut packet, ATTR_NAS_IDENTIFIER, nas.as_bytes())?;
    }
    if let Some(station) = &event.calling_station_id {
        push_attribute(&mut packet, ATTR_CALLING_STATION_ID, station.as_bytes())?;
    }
    if let Some(std::net::IpAddr::V4(v4)) = event.framed_ip {
        push_attribute(&mut packet, ATTR_FRAMED_IP_ADDRESS, &v4.octets())?;
    }
    if packet.len() > MAX_PACKET_LEN {
        return Err(RadiusError::InvalidConfig(
            "RADIUS Accounting-Request exceeds 4096 octets".into(),
        ));
    }
    let len = packet.len() as u16;
    packet[2..4].copy_from_slice(&len.to_be_bytes());
    let mut digest_input = Vec::with_capacity(packet.len() + config.secret.len());
    digest_input.extend_from_slice(&packet);
    digest_input.extend_from_slice(config.secret.as_bytes());
    let digest = md5(&digest_input);
    packet[4..20].copy_from_slice(&digest);
    Ok(packet)
}

/// Send a RADIUS Accounting-Request and wait for a valid Accounting-Response
/// when the server replies. A missing reply is not treated as fatal because
/// RFC 2866 accounting is best-effort; invalid responses are reported.
pub fn send_radius_accounting(
    config: &RadiusConfig,
    event: &AccountingEvent,
) -> Result<(), RadiusError> {
    if !config.enabled || !config.accounting_enabled {
        return Ok(());
    }
    let log_user = sanitize_log_value(&event.username);
    let endpoint = format_endpoint(&config.server, config.accounting_port);
    let addresses: Vec<SocketAddr> = endpoint
        .to_socket_addrs()
        .map_err(|err| RadiusError::Connection(format!("failed to resolve RADIUS server: {err}")))?
        .collect();
    let address = *addresses
        .first()
        .ok_or_else(|| RadiusError::Connection("RADIUS server resolved to no addresses".into()))?;
    let timeout = Duration::from_secs(u64::from(config.timeout_secs));
    let socket = bind_udp_socket(address, timeout)?;
    let mut random = [0u8; 17];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let identifier = random[0];
    let request = build_accounting_request(config, event, identifier)?;
    socket
        .send(&request)
        .map_err(|err| RadiusError::Connection(format!("failed to send accounting: {err}")))?;
    let mut buffer = [0u8; MAX_PACKET_LEN + 64];
    match socket.recv(&mut buffer) {
        Ok(received) if received >= HEADER_LEN => {
            let response = &buffer[..received];
            if response[0] != CODE_ACCOUNTING_RESPONSE || response[1] != identifier {
                return Err(RadiusError::InvalidResponse(
                    "unexpected RADIUS accounting response".into(),
                ));
            }
            let declared_len = usize::from(u16::from_be_bytes([response[2], response[3]]));
            if declared_len < HEADER_LEN || declared_len > received || declared_len > MAX_PACKET_LEN
            {
                return Err(RadiusError::InvalidResponse(
                    "RADIUS accounting response length field is invalid".into(),
                ));
            }
            let mut request_authenticator = [0u8; 16];
            request_authenticator.copy_from_slice(&request[4..20]);
            if !response_authenticator_matches(
                response,
                declared_len,
                &request_authenticator,
                config.secret.as_bytes(),
            ) {
                return Err(RadiusError::BadAuthenticator);
            }
        }
        Ok(_) => {
            return Err(RadiusError::InvalidResponse(
                "RADIUS accounting response shorter than 20 bytes".into(),
            ))
        }
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) =>
        {
            tracing::debug!(
                username = %log_user,
                server = %config.server,
                "RADIUS accounting sent without a reply"
            );
        }
        Err(err) => {
            return Err(RadiusError::Connection(format!(
                "failed to receive accounting response: {err}"
            )))
        }
    }
    tracing::info!(
        username = %log_user,
        server = %config.server,
        status = ?event.status,
        "RADIUS accounting sent"
    );
    Ok(())
}

#[cfg(test)]
#[path = "radius_tests.rs"]
mod tests;
