//! Notification helpers: JSON webhooks and SMTP email.
//!
//! * [`send_webhook`] posts a JSON payload with `Content-Type: application/json`
//!   through [`crate::http::request`]. Redirects are not followed and non-2xx
//!   responses are returned to the caller (a warning is logged for 4xx/5xx).
//! * [`send_email`] talks to an SMTP relay. Implicit TLS is used on port 465
//!   (SMTPS); other ports connect in plaintext and upgrade with `STARTTLS`
//!   whenever the server advertises it. `AUTH PLAIN` is only sent after TLS is
//!   established, and authenticated sends fail if TLS cannot be negotiated.
//!   Unauthenticated relays may still be used over plaintext when the server
//!   does not advertise `STARTTLS`.
//!
//! The SMTP conversation is `220` greeting, `EHLO`, optional `STARTTLS` and a
//! second `EHLO`, optional `AUTH PLAIN`, `MAIL FROM`, `RCPT TO` for each
//! recipient, `DATA` with CRLF normalization and dot-stuffing, then `QUIT`.
//!
//! Header CR/LF injection is rejected in subjects and addresses before any
//! connection is opened. Passwords, AUTH payloads, message bodies, subjects
//! and webhook URLs are never logged or included in error messages; errors
//! carry only the failing stage, numeric SMTP reply code or a generic TLS
//! failure.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Instant;

use base64::Engine as _;
use rand::RngCore;
use rustls::{ClientConnection, StreamOwned};
use serde::{Deserialize, Serialize};

use crate::http::{self, build_tls_client_config, tls_server_name, HttpRequest, HttpResponse};
use crate::net::{
    apply_timeout, connect_with_deadline, effective_timeout, is_timeout_kind, map_io_error,
    remaining,
};
use crate::{Result, RuntimeError};

const MAX_SMTP_LINE: usize = 4096;
const MAX_SMTP_REPLY_LINES: usize = 100;
const MAX_SUBJECT_LEN: usize = 4096;
const IMPLICIT_TLS_PORT: u16 = 465;

/// POST `payload` as JSON to `url` and return the HTTP response.
///
/// `timeout_secs` of `0` uses the default 30 second deadline. Non-2xx
/// responses are still `Ok`; callers decide whether a status is acceptable.
pub fn send_webhook(
    url: &str,
    payload: &serde_json::Value,
    timeout_secs: u64,
) -> Result<HttpResponse> {
    send_webhook_with_allow_private(url, payload, timeout_secs, false)
}

fn send_webhook_with_allow_private(
    url: &str,
    payload: &serde_json::Value,
    timeout_secs: u64,
    allow_private: bool,
) -> Result<HttpResponse> {
    let body = serde_json::to_vec(payload)?;
    let req = HttpRequest {
        method: "POST".to_string(),
        url: url.to_string(),
        headers: vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Accept".to_string(), "application/json".to_string()),
            (
                "User-Agent".to_string(),
                format!("opnrs-runtime/{}", env!("CARGO_PKG_VERSION")),
            ),
        ],
        body: Some(body),
        timeout_secs,
        insecure_skip_tls_verify: false,
        allow_private,
    };
    let response = http::request(&req)?;
    if response.status >= 400 {
        tracing::warn!(
            status = response.status,
            body_bytes = response.body.len(),
            "webhook endpoint returned an error status"
        );
    } else {
        tracing::debug!(
            status = response.status,
            body_bytes = response.body.len(),
            "webhook delivered"
        );
    }
    Ok(response)
}

/// Plain SMTP relay configuration.
///
/// `from` and each entry in `to` must be bare addresses (`user@domain`) with
/// no display names, whitespace or control characters. Credentials are only
/// sent when `username` is set, in which case `password` is required.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpConfig {
    /// Relay host name or IP literal (IPv6 may be unbracketed or bracketed).
    pub host: String,
    /// Relay TCP port.
    pub port: u16,
    /// Optional SMTP AUTH username (enables `AUTH PLAIN`).
    #[serde(default)]
    pub username: Option<String>,
    /// SMTP AUTH password, required when `username` is set.
    #[serde(default)]
    pub password: Option<String>,
    /// Envelope sender and `From:` address.
    pub from: String,
    /// Envelope recipients and `To:` addresses.
    pub to: Vec<String>,
}

impl fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("from", &self.from)
            .field("to", &self.to)
            .finish()
    }
}

#[derive(Debug)]
struct SmtpReply {
    code: u16,
    lines: Vec<String>,
}

impl SmtpReply {
    fn has_capability(&self, name: &str) -> bool {
        self.lines.iter().any(|line| {
            line.split_whitespace()
                .next()
                .is_some_and(|token| token.eq_ignore_ascii_case(name))
        })
    }
}

enum SmtpTransport {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl SmtpTransport {
    fn tcp(&self) -> &TcpStream {
        match self {
            SmtpTransport::Plain(stream) => stream,
            SmtpTransport::Tls(stream) => &stream.sock,
        }
    }
}

impl Read for SmtpTransport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            SmtpTransport::Plain(stream) => stream.read(buf),
            SmtpTransport::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for SmtpTransport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            SmtpTransport::Plain(stream) => stream.write(buf),
            SmtpTransport::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            SmtpTransport::Plain(stream) => stream.flush(),
            SmtpTransport::Tls(stream) => stream.flush(),
        }
    }
}

struct SmtpSession {
    transport: Option<SmtpTransport>,
    deadline: Instant,
    buffer: Vec<u8>,
    position: usize,
    tls_active: bool,
}

impl SmtpSession {
    fn new(transport: SmtpTransport, deadline: Instant, tls_active: bool) -> Self {
        Self {
            transport: Some(transport),
            deadline,
            buffer: Vec::new(),
            position: 0,
            tls_active,
        }
    }

    fn transport(&self) -> &SmtpTransport {
        self.transport
            .as_ref()
            .expect("SMTP session transport is present")
    }

    fn transport_mut(&mut self) -> &mut SmtpTransport {
        self.transport
            .as_mut()
            .expect("SMTP session transport is present")
    }

    fn apply_timeout(&self) -> Result<()> {
        apply_timeout(self.transport().tcp(), self.deadline, "SMTP session")
    }

    fn read_some(&mut self, buf: &mut [u8]) -> Result<usize> {
        loop {
            self.apply_timeout()?;
            let result = self.transport_mut().read(buf);
            match result {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(map_io_error("SMTP session", e)),
            }
        }
    }

    fn compact(&mut self) {
        if self.position >= self.buffer.len() {
            self.buffer.clear();
            self.position = 0;
        } else if self.position > 4096 {
            self.buffer.drain(..self.position);
            self.position = 0;
        }
    }

    fn read_line(&mut self, max: usize) -> Result<String> {
        loop {
            if let Some(rel) = self.buffer[self.position..]
                .iter()
                .position(|byte| *byte == b'\n')
            {
                let end = self.position + rel + 1;
                if end - self.position > max {
                    return Err(RuntimeError::protocol(
                        "SMTP reply line is unterminated or too long",
                    ));
                }
                let mut line = self.buffer[self.position..end].to_vec();
                self.position = end;
                self.compact();
                while line.last() == Some(&b'\n') || line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(String::from_utf8_lossy(&line).into_owned());
            }
            if self.buffer.len() - self.position > max {
                return Err(RuntimeError::protocol(
                    "SMTP reply line is unterminated or too long",
                ));
            }
            let mut tmp = [0u8; 1024];
            let n = self.read_some(&mut tmp)?;
            if n == 0 {
                return Err(RuntimeError::protocol(
                    "SMTP connection closed before a reply was received",
                ));
            }
            if self.position >= self.buffer.len() {
                self.buffer.clear();
                self.position = 0;
            }
            self.buffer.extend_from_slice(&tmp[..n]);
        }
    }

    fn read_reply(&mut self) -> Result<SmtpReply> {
        let mut code: Option<u16> = None;
        let mut lines_vec: Vec<String> = Vec::new();
        let mut lines = 0usize;
        loop {
            let line = self.read_line(MAX_SMTP_LINE)?;
            if line.len() < 3 || !line.as_bytes()[..3].iter().all(|b| b.is_ascii_digit()) {
                return Err(RuntimeError::protocol("malformed SMTP reply"));
            }
            let this_code: u16 = line[..3]
                .parse()
                .map_err(|_| RuntimeError::protocol("malformed SMTP reply code"))?;
            if let Some(prev) = code {
                if prev != this_code {
                    return Err(RuntimeError::protocol(
                        "inconsistent SMTP multiline reply codes",
                    ));
                }
            } else {
                code = Some(this_code);
            }
            let rest = &line.as_bytes()[3..];
            let more = rest.first() == Some(&b'-');
            if !rest.is_empty() && !more && rest[0] != b' ' {
                return Err(RuntimeError::protocol("malformed SMTP reply separator"));
            }
            let text = if line.len() > 4 {
                line[4..].trim_end().to_string()
            } else {
                String::new()
            };
            lines_vec.push(text);
            lines += 1;
            if lines > MAX_SMTP_REPLY_LINES {
                return Err(RuntimeError::protocol("too many SMTP reply lines"));
            }
            if !more {
                break;
            }
        }
        Ok(SmtpReply {
            code: code.unwrap_or(0),
            lines: lines_vec,
        })
    }

    fn check_reply(&self, reply: &SmtpReply, stage: &str, allowed: &[u16]) -> Result<()> {
        if allowed.contains(&reply.code) {
            return Ok(());
        }
        tracing::warn!(stage, code = reply.code, "SMTP server rejected command");
        Err(RuntimeError::protocol(format!(
            "SMTP {stage} failed with status {}",
            reply.code
        )))
    }

    fn expect(&mut self, stage: &str, allowed: &[u16]) -> Result<()> {
        let reply = self.read_reply()?;
        self.check_reply(&reply, stage, allowed)
    }

    fn write_all(&mut self, data: &[u8]) -> Result<()> {
        self.apply_timeout()?;
        {
            let transport = self.transport_mut();
            transport
                .write_all(data)
                .map_err(|e| map_io_error("SMTP session", e))?;
        }
        self.apply_timeout()?;
        self.transport_mut()
            .flush()
            .map_err(|e| map_io_error("SMTP session", e))
    }

    fn send_command(&mut self, line: &str) -> Result<()> {
        debug_assert!(!line.contains('\r') && !line.contains('\n'));
        let mut bytes = Vec::with_capacity(line.len() + 2);
        bytes.extend_from_slice(line.as_bytes());
        bytes.extend_from_slice(b"\r\n");
        self.write_all(&bytes)
    }

    fn upgrade_tls(&mut self, host: &str, config: Arc<rustls::ClientConfig>) -> Result<()> {
        if self.tls_active {
            return Err(RuntimeError::protocol("SMTP TLS is already active"));
        }
        if self.buffer.len() != self.position {
            return Err(RuntimeError::protocol(
                "unexpected data received before SMTP TLS handshake",
            ));
        }
        self.buffer.clear();
        self.position = 0;
        let transport = self
            .transport
            .take()
            .ok_or_else(|| RuntimeError::protocol("SMTP session is closed"))?;
        let mut tcp = match transport {
            SmtpTransport::Plain(stream) => stream,
            SmtpTransport::Tls(_) => {
                return Err(RuntimeError::protocol("SMTP TLS is already active"));
            }
        };
        let server_name = tls_server_name(host)?;
        let mut connection = ClientConnection::new(config, server_name)
            .map_err(|e| RuntimeError::tls(format!("failed to start SMTP TLS session: {e}")))?;
        loop {
            apply_timeout(&tcp, self.deadline, "SMTP session")?;
            match connection.complete_io(&mut tcp) {
                Ok((0, 0)) if connection.is_handshaking() => {
                    return Err(RuntimeError::tls("SMTP TLS handshake made no progress"));
                }
                Ok(_) => {}
                Err(e) => {
                    if is_timeout_kind(e.kind()) {
                        return Err(RuntimeError::Timeout("SMTP session timed out".to_string()));
                    }
                    return Err(RuntimeError::tls(format!("SMTP TLS handshake failed: {e}")));
                }
            }
            if !connection.is_handshaking() {
                break;
            }
            let _ = remaining(self.deadline, "SMTP session")?;
        }
        self.transport = Some(SmtpTransport::Tls(Box::new(StreamOwned::new(
            connection, tcp,
        ))));
        self.tls_active = true;
        Ok(())
    }
}

fn validate_subject(subject: &str) -> Result<()> {
    if subject.len() > MAX_SUBJECT_LEN {
        return Err(RuntimeError::invalid("email subject is too long"));
    }
    if subject
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == b'\0' || (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(RuntimeError::invalid(
            "email subject contains a forbidden control character",
        ));
    }
    Ok(())
}

fn normalize_address(raw: &str, what: &str) -> Result<String> {
    let addr = raw.trim();
    if addr.is_empty() || addr.len() > 320 {
        return Err(RuntimeError::invalid(format!(
            "SMTP {what} address must be between 1 and 320 characters"
        )));
    }
    if addr.chars().any(|c| {
        c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | ',' | ';' | '"' | '\\')
    }) {
        return Err(RuntimeError::invalid(format!(
            "SMTP {what} address contains forbidden characters"
        )));
    }
    let mut parts = addr.split('@');
    let local = parts.next().unwrap_or("");
    let domain = parts.next().unwrap_or("");
    if parts.next().is_some() || local.is_empty() || domain.is_empty() {
        return Err(RuntimeError::invalid(format!(
            "SMTP {what} address must be a bare address like user@example.com"
        )));
    }
    Ok(addr.to_string())
}

fn validate_smtp_host(host: &str) -> Result<String> {
    if host.is_empty() || host.len() > 260 {
        return Err(RuntimeError::invalid("SMTP host must not be empty"));
    }
    if host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(RuntimeError::invalid(
            "SMTP host contains whitespace or control characters",
        ));
    }
    let stripped = if let Some(inner) = host.strip_prefix('[') {
        inner
            .strip_suffix(']')
            .ok_or_else(|| RuntimeError::invalid("unbalanced brackets in SMTP host"))?
    } else {
        host
    };
    if stripped.is_empty() {
        return Err(RuntimeError::invalid("SMTP host must not be empty"));
    }
    if stripped.parse::<std::net::IpAddr>().is_ok() {
        return Ok(stripped.to_string());
    }
    if host.starts_with('[') || host.ends_with(']') {
        return Err(RuntimeError::invalid("invalid bracketed SMTP host literal"));
    }
    if stripped.len() > 253 {
        return Err(RuntimeError::invalid("SMTP host name is too long"));
    }
    for label in stripped.strip_suffix('.').unwrap_or(stripped).split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(RuntimeError::invalid("invalid SMTP host name"));
        }
    }
    Ok(stripped.strip_suffix('.').unwrap_or(stripped).to_string())
}

struct ValidatedEmail {
    host: String,
    from: String,
    to: Vec<String>,
}

fn validate_email_config(cfg: &SmtpConfig, subject: &str) -> Result<ValidatedEmail> {
    let host = validate_smtp_host(&cfg.host)?;
    if cfg.port == 0 {
        return Err(RuntimeError::invalid(
            "SMTP port must be between 1 and 65535",
        ));
    }
    validate_subject(subject)?;
    let from = normalize_address(&cfg.from, "sender")?;
    if cfg.to.is_empty() {
        return Err(RuntimeError::invalid(
            "SMTP requires at least one recipient",
        ));
    }
    if cfg.to.len() > 100 {
        return Err(RuntimeError::invalid("SMTP recipient list is too long"));
    }
    let mut to = Vec::with_capacity(cfg.to.len());
    for raw in &cfg.to {
        to.push(normalize_address(raw, "recipient")?);
    }
    if let Some(username) = &cfg.username {
        if username.is_empty() {
            return Err(RuntimeError::invalid("SMTP username must not be empty"));
        }
        if username.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(RuntimeError::invalid(
                "SMTP username contains a forbidden control character",
            ));
        }
        if cfg.password.is_none() {
            return Err(RuntimeError::invalid(
                "SMTP password is required when a username is configured",
            ));
        }
    }
    Ok(ValidatedEmail { host, from, to })
}

fn normalize_crlf(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push_str("\r\n");
            }
            '\n' => out.push_str("\r\n"),
            other => out.push(other),
        }
    }
    out
}

fn encode_subject(subject: &str) -> String {
    if subject.is_ascii() {
        subject.to_string()
    } else {
        format!(
            "=?UTF-8?B?{}?=",
            base64::engine::general_purpose::STANDARD.encode(subject.as_bytes())
        )
    }
}

fn dot_stuff_body(normalized: &str, out: &mut String) {
    let mut at_line_start = true;
    for ch in normalized.chars() {
        if at_line_start && ch == '.' {
            out.push('.');
        }
        at_line_start = false;
        out.push(ch);
        if ch == '\n' {
            at_line_start = true;
        }
    }
    if !normalized.is_empty() && !normalized.ends_with("\r\n") {
        out.push_str("\r\n");
    }
}

fn build_data(
    from: &str,
    to: &[String],
    subject: &str,
    body: &str,
    message_id: &str,
    date: &str,
) -> Vec<u8> {
    let mut data = String::new();
    data.push_str("From: ");
    data.push_str(from);
    data.push_str("\r\nTo: ");
    data.push_str(&to.join(", "));
    data.push_str("\r\nSubject: ");
    data.push_str(&encode_subject(subject));
    data.push_str("\r\nDate: ");
    data.push_str(date);
    data.push_str("\r\nMessage-ID: <");
    data.push_str(message_id);
    data.push_str("@opnrs.local>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n");
    let normalized = normalize_crlf(body);
    dot_stuff_body(&normalized, &mut data);
    data.push_str(".\r\n");
    data.into_bytes()
}

fn random_message_id() -> String {
    let mut bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

#[derive(Default)]
struct SendEmailOptions<'a> {
    tls_config: Option<&'a Arc<rustls::ClientConfig>>,
    force_implicit_tls: Option<bool>,
}

fn implicit_tls_for_port(port: u16) -> bool {
    port == IMPLICIT_TLS_PORT
}

fn client_tls_config(
    override_config: Option<&Arc<rustls::ClientConfig>>,
) -> Result<Arc<rustls::ClientConfig>> {
    match override_config {
        Some(config) => Ok(config.clone()),
        None => Ok(Arc::new(build_tls_client_config(false)?)),
    }
}

/// Send a plain-text email through an SMTP relay.
///
/// Implicit TLS is used when `cfg.port` is 465 (SMTPS). On other ports the
/// connection starts in plaintext and is upgraded with `STARTTLS` whenever the
/// server advertises it. `AUTH PLAIN` is sent only after TLS is active; if
/// `cfg.username` is set and TLS cannot be negotiated, the send fails before
/// any credentials are transmitted. Unauthenticated mail can still go through
/// a plaintext relay that does not advertise `STARTTLS`.
///
/// Header injection via CR/LF in `subject`, `from` or `to` is rejected before
/// connecting. `timeout_secs` of `0` uses 30 seconds. Password, subject, body
/// and AUTH payload are never logged and never placed in error messages;
/// errors carry the stage and numeric reply code (or a generic TLS failure).
pub fn send_email(cfg: &SmtpConfig, subject: &str, body: &str, timeout_secs: u64) -> Result<()> {
    send_email_with_options(
        cfg,
        subject,
        body,
        timeout_secs,
        SendEmailOptions::default(),
    )
}

fn send_email_with_options(
    cfg: &SmtpConfig,
    subject: &str,
    body: &str,
    timeout_secs: u64,
    options: SendEmailOptions<'_>,
) -> Result<()> {
    let validated = validate_email_config(cfg, subject)?;
    let timeout = effective_timeout(timeout_secs);
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| RuntimeError::invalid("timeout is too large"))?;
    let implicit_tls = options
        .force_implicit_tls
        .unwrap_or_else(|| implicit_tls_for_port(cfg.port));

    let stream =
        connect_with_deadline(&validated.host, cfg.port, deadline, "SMTP connection", true)?;
    let mut session = if implicit_tls {
        let config = client_tls_config(options.tls_config)?;
        let mut session = SmtpSession::new(SmtpTransport::Plain(stream), deadline, false);
        session.upgrade_tls(&validated.host, config)?;
        session
    } else {
        SmtpSession::new(SmtpTransport::Plain(stream), deadline, false)
    };

    session.expect("greeting", &[220])?;
    session.send_command("EHLO opnrs.localdomain")?;
    let ehlo = session.read_reply()?;
    session.check_reply(&ehlo, "EHLO", &[250])?;
    let starttls_advertised = ehlo.has_capability("STARTTLS");

    if !session.tls_active && starttls_advertised {
        session.send_command("STARTTLS")?;
        session.expect("STARTTLS", &[220])?;
        let config = client_tls_config(options.tls_config)?;
        session.upgrade_tls(&validated.host, config)?;
        session.send_command("EHLO opnrs.localdomain")?;
        session.expect("EHLO after STARTTLS", &[250])?;
        tracing::debug!(
            host = %cfg.host,
            port = cfg.port,
            "SMTP STARTTLS established"
        );
    }

    if let Some(username) = &cfg.username {
        if !session.tls_active {
            return Err(RuntimeError::tls(
                "SMTP authentication requires TLS, but the server did not negotiate STARTTLS",
            ));
        }
        let password = cfg.password.as_deref().unwrap_or("");
        let mut plain = Vec::with_capacity(username.len() + password.len() + 2);
        plain.push(0);
        plain.extend_from_slice(username.as_bytes());
        plain.push(0);
        plain.extend_from_slice(password.as_bytes());
        let encoded = base64::engine::general_purpose::STANDARD.encode(&plain);
        plain.fill(0);
        session.send_command(&format!("AUTH PLAIN {encoded}"))?;
        let reply = session.read_reply()?;
        if reply.code == 235 {
            // Authenticated with the initial response.
        } else if reply.code == 334 {
            session.send_command(&encoded)?;
            session.expect("AUTH PLAIN", &[235])?;
        } else {
            return session.check_reply(&reply, "AUTH PLAIN", &[235]);
        }
        tracing::debug!(host = %cfg.host, port = cfg.port, "SMTP AUTH PLAIN completed");
    }

    session.send_command(&format!("MAIL FROM:<{}>", validated.from))?;
    session.expect("MAIL FROM", &[250])?;

    for recipient in &validated.to {
        session.send_command(&format!("RCPT TO:<{recipient}>"))?;
        session.expect("RCPT TO", &[250, 251, 252])?;
    }

    session.send_command("DATA")?;
    session.expect("DATA", &[354])?;
    let message_id = random_message_id();
    let date = chrono::Utc::now().to_rfc2822();
    let data = build_data(
        &validated.from,
        &validated.to,
        subject,
        body,
        &message_id,
        &date,
    );
    session.write_all(&data)?;
    session.expect("DATA completion", &[250])?;

    match session
        .send_command("QUIT")
        .and_then(|_| session.read_reply())
    {
        Ok(reply) if reply.code == 221 => {}
        Ok(reply) => {
            tracing::debug!(code = reply.code, "SMTP server returned non-221 to QUIT");
        }
        Err(_) => {
            tracing::debug!("SMTP QUIT failed after message was accepted");
        }
    }

    tracing::debug!(
        host = %cfg.host,
        port = cfg.port,
        recipients = validated.to.len(),
        body_bytes = body.len(),
        "email submitted to SMTP relay"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use rustls::{ServerConfig, ServerConnection};

    const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBlzCCAT2gAwIBAgIUK1T7sM2ZygBdudRNmh3EDgvonh0wCgYIKoZIzj0EAwIw
GDEWMBQGA1UEAwwNT1BOcnMgVGVzdCBDQTAgFw0yNjEyMTcyMjEzMTZaGA8yMTI2
MTEyMzIyMTMxNlowGDEWMBQGA1UEAwwNT1BOcnMgVGVzdCBDQTBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABPQ/+cGpb4/USUzdeHf9I8wpyRl6izQ9Qrl94wCpFW/j
rW2snuMKfqkO4ELgLyI8a90kdE121OUn/ZHI3QzjUP+jYzBhMB0GA1UdDgQWBBTE
RQmmgYvLOOcwe6ELbcxuTyXUjzAfBgNVHSMEGDAWgBTERQmmgYvLOOcwe6ELbcxu
TyXUjzAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQD
AgNIADBFAiEAvvSQxB5+rNxobDKVYpICjGZvRgBhpavkvrrn1e/3owYCICqCukbt
AH/64VlayImY1PM3JSIn2NrEExLhM1OBoVbH
-----END CERTIFICATE-----
";

    const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBxDCCAWmgAwIBAgIUemx5/ZCCdJbBVTVrTjZ2IUivPfcwCgYIKoZIzj0EAwIw
GDEWMBQGA1UEAwwNT1BOcnMgVGVzdCBDQTAgFw0yNjEyMTcyMjEzMTZaGA8yMTI2
MTEyMzIyMTMxNlowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAE5EBUh5YSA9IGs5zv+qav6sVclb4oaFZpvw/HHlO4RI7DzSkz
yXzO2/FfsRf9pVt/Hus31serUdFOMyg6fXq+nKOBkjCBjzAMBgNVHRMBAf8EAjAA
MA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAaBgNVHREEEzAR
gglsb2NhbGhvc3SHBH8AAAEwHQYDVR0OBBYEFGR7w8jK0R2FGE3rGCQsCUE60qvl
MB8GA1UdIwQYMBaAFMRFCaaBi8s45zB7oQttzG5PJdSPMAoGCCqGSM49BAMCA0kA
MEYCIQCwuwZYkD0Skp1ElvUCf045VHiXSWRZCxRJ5v/Hv7uDhQIhAN7jgrPyg2Kv
PpbEts8IRbML5Asf7s7Aa/7tPCtGQWqO
-----END CERTIFICATE-----
";

    const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgE51FRdZNYKYKl47H
YfpVJ2bL4fle0xuvBGzgxxtHzu+hRANCAATkQFSHlhID0gaznO/6pq/qxVyVviho
Vmm/D8ceU7hEjsPNKTPJfM7b8V+xF/2lW38e6zfWx6tR0U4zKDp9er6c
-----END PRIVATE KEY-----
";

    #[allow(deprecated)]
    fn test_server_config() -> Arc<ServerConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cert_reader = TEST_CERT_PEM.as_bytes();
        let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
            .collect::<std::result::Result<_, _>>()
            .expect("parse cert");
        let mut key_reader = TEST_KEY_PEM.as_bytes();
        let key = rustls_pemfile::private_key(&mut key_reader)
            .expect("parse key")
            .expect("key present");
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server cert");
        Arc::new(config)
    }

    fn test_client_config() -> Arc<rustls::ClientConfig> {
        Arc::new(
            crate::http::build_tls_client_config_from_pem(TEST_CA_PEM.as_bytes(), false)
                .expect("client config"),
        )
    }

    enum MockTransport {
        Plain(TcpStream),
        Tls(Box<StreamOwned<ServerConnection, TcpStream>>),
    }

    impl Read for MockTransport {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self {
                MockTransport::Plain(stream) => stream.read(buf),
                MockTransport::Tls(stream) => stream.read(buf),
            }
        }
    }

    impl Write for MockTransport {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            match self {
                MockTransport::Plain(stream) => stream.write(buf),
                MockTransport::Tls(stream) => stream.write(buf),
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            match self {
                MockTransport::Plain(stream) => stream.flush(),
                MockTransport::Tls(stream) => stream.flush(),
            }
        }
    }

    fn accept_tls(
        stream: TcpStream,
        config: Arc<ServerConfig>,
    ) -> io::Result<StreamOwned<ServerConnection, TcpStream>> {
        let connection = ServerConnection::new(config).map_err(io::Error::other)?;
        Ok(StreamOwned::new(connection, stream))
    }

    fn send_mock(reader: &mut BufReader<MockTransport>, data: &str) {
        let _ = reader.get_mut().write_all(data.as_bytes());
        let _ = reader.get_mut().flush();
    }

    #[derive(Default)]
    struct MockOptions {
        auth: Option<(String, String)>,
        force_334: bool,
        reject: Option<&'static str>,
        delay_greeting: Option<Duration>,
        starttls: bool,
        implicit_tls: bool,
        reject_starttls: bool,
        tls_config: Option<Arc<ServerConfig>>,
    }

    fn spawn_smtp_mock(
        opts: MockOptions,
    ) -> (u16, mpsc::Receiver<Vec<String>>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            let mut tls_active = opts.implicit_tls;
            let transport = if opts.implicit_tls {
                let Some(config) = opts.tls_config.clone() else {
                    return;
                };
                match accept_tls(stream, config) {
                    Ok(tls) => MockTransport::Tls(Box::new(tls)),
                    Err(_) => return,
                }
            } else {
                MockTransport::Plain(stream)
            };
            let mut reader = Some(BufReader::new(transport));
            let mut transcript: Vec<String> = Vec::new();
            if let Some(d) = opts.delay_greeting {
                thread::sleep(d);
            }
            send_mock(
                reader.as_mut().expect("reader"),
                "220 mock.example ESMTP\r\n",
            );
            let mut expecting_auth_response = false;
            let mut in_data = false;
            loop {
                let mut line = String::new();
                let read_res = reader.as_mut().expect("reader").read_line(&mut line);
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
                if in_data {
                    transcript.push(trimmed.clone());
                    if trimmed == "." {
                        in_data = false;
                        send_mock(reader.as_mut().expect("reader"), "250 2.0.0 queued\r\n");
                    }
                    continue;
                }
                transcript.push(trimmed.clone());
                if expecting_auth_response {
                    expecting_auth_response = false;
                    send_mock(
                        reader.as_mut().expect("reader"),
                        "235 2.7.0 authenticated\r\n",
                    );
                    continue;
                }
                let upper = trimmed.to_ascii_uppercase();
                if upper.starts_with("EHLO") {
                    if opts.starttls && !tls_active {
                        send_mock(
                            reader.as_mut().expect("reader"),
                            "250-mock.example\r\n250-STARTTLS\r\n250 SIZE 1024000\r\n",
                        );
                    } else {
                        send_mock(
                            reader.as_mut().expect("reader"),
                            "250-mock.example\r\n250-AUTH PLAIN\r\n250 SIZE 1024000\r\n",
                        );
                    }
                } else if upper == "STARTTLS" {
                    if !opts.starttls || opts.reject_starttls || tls_active {
                        send_mock(
                            reader.as_mut().expect("reader"),
                            "454 4.7.0 TLS not available\r\n",
                        );
                        continue;
                    }
                    let Some(config) = opts.tls_config.clone() else {
                        send_mock(
                            reader.as_mut().expect("reader"),
                            "454 4.7.0 TLS not available\r\n",
                        );
                        continue;
                    };
                    send_mock(
                        reader.as_mut().expect("reader"),
                        "220 2.0.0 Ready to start TLS\r\n",
                    );
                    let old_reader = reader.take().expect("reader");
                    let inner = old_reader.into_inner();
                    let tcp = match inner {
                        MockTransport::Plain(stream) => stream,
                        MockTransport::Tls(_) => break,
                    };
                    match accept_tls(tcp, config) {
                        Ok(tls) => {
                            reader = Some(BufReader::new(MockTransport::Tls(Box::new(tls))));
                            tls_active = true;
                        }
                        Err(_) => break,
                    }
                } else if let Some(rest) = trimmed.strip_prefix("AUTH PLAIN ") {
                    if opts.force_334 {
                        send_mock(reader.as_mut().expect("reader"), "334 \r\n");
                        expecting_auth_response = true;
                        continue;
                    }
                    let ok = match &opts.auth {
                        Some((u, p)) => {
                            let decoded = base64::engine::general_purpose::STANDARD
                                .decode(rest.trim())
                                .unwrap_or_default();
                            let expected =
                                [b"\0".as_slice(), u.as_bytes(), b"\0", p.as_bytes()].concat();
                            decoded == expected
                        }
                        None => true,
                    };
                    if ok {
                        send_mock(
                            reader.as_mut().expect("reader"),
                            "235 2.7.0 authenticated\r\n",
                        );
                    } else {
                        send_mock(
                            reader.as_mut().expect("reader"),
                            "535 5.7.8 authentication failed\r\n",
                        );
                    }
                } else if upper.starts_with("MAIL FROM:") {
                    if opts.reject == Some("mail") {
                        send_mock(
                            reader.as_mut().expect("reader"),
                            "550 5.1.0 sender rejected\r\n",
                        );
                    } else {
                        send_mock(reader.as_mut().expect("reader"), "250 2.1.0 ok\r\n");
                    }
                } else if upper.starts_with("RCPT TO:") {
                    if opts.reject == Some("rcpt") {
                        send_mock(
                            reader.as_mut().expect("reader"),
                            "550 5.1.1 recipient rejected\r\n",
                        );
                    } else {
                        send_mock(reader.as_mut().expect("reader"), "250 2.1.5 ok\r\n");
                    }
                } else if upper == "DATA" {
                    in_data = true;
                    send_mock(reader.as_mut().expect("reader"), "354 go ahead\r\n");
                } else if upper == "QUIT" {
                    send_mock(reader.as_mut().expect("reader"), "221 2.0.0 bye\r\n");
                    break;
                } else {
                    send_mock(
                        reader.as_mut().expect("reader"),
                        "500 5.5.1 unrecognized\r\n",
                    );
                }
            }
            let _ = tx.send(transcript);
        });
        (port, rx, handle)
    }

    fn base_config(port: u16) -> SmtpConfig {
        SmtpConfig {
            host: "127.0.0.1".into(),
            port,
            username: None,
            password: None,
            from: "opnrs@example.test".into(),
            to: vec!["admin@example.test".into()],
        }
    }

    fn tls_options(config: &Arc<rustls::ClientConfig>) -> SendEmailOptions<'_> {
        SendEmailOptions {
            tls_config: Some(config),
            force_implicit_tls: None,
        }
    }

    #[test]
    fn webhook_posts_json_to_local_server() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                let n = stream.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
                    let cl = head
                        .lines()
                        .find_map(|l| {
                            l.strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if buf.len() >= pos + 4 + cl {
                        break;
                    }
                }
            }
            let _ = tx.send(buf);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        });
        let payload = serde_json::json!({"event": "test", "n": 1});
        let resp =
            send_webhook_with_allow_private(&format!("http://{addr}/hook"), &payload, 5, true)
                .expect("webhook");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"ok");
        let raw = rx.recv().expect("request");
        let text = String::from_utf8(raw).expect("utf8");
        assert!(text.starts_with("POST /hook HTTP/1.1\r\n"));
        assert!(text
            .to_ascii_lowercase()
            .contains("content-type: application/json\r\n"));
        assert!(text.contains("Accept: application/json\r\n"));
        assert!(text.contains("User-Agent: opnrs-runtime/"));
        assert!(text.ends_with("\r\n\r\n{\"event\":\"test\",\"n\":1}"));
        handle.join().expect("join");
    }

    #[test]
    fn webhook_returns_non_2xx_response_and_rejects_bad_url() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\noops");
        });
        let resp = send_webhook_with_allow_private(
            &format!("http://{addr}/fail"),
            &serde_json::json!({"x": true}),
            5,
            true,
        )
        .expect("response");
        assert_eq!(resp.status, 500);
        assert_eq!(resp.body, b"oops");
        handle.join().expect("join");
        assert!(send_webhook("ftp://example.test/hook", &serde_json::json!({}), 2).is_err());
        assert!(send_webhook("http://127.0.0.1:1/", &serde_json::json!({}), 2).is_err());
    }

    #[test]
    fn smtp_with_auth_sends_dot_stuffed_message() {
        let (port, rx, handle) = spawn_smtp_mock(MockOptions {
            auth: Some(("alice".into(), "s3cr3t".into())),
            starttls: true,
            tls_config: Some(test_server_config()),
            ..Default::default()
        });
        let client_config = test_client_config();
        let mut cfg = base_config(port);
        cfg.username = Some("alice".into());
        cfg.password = Some("s3cr3t".into());
        cfg.to = vec!["a@example.test".into(), "b@example.test".into()];
        let body = "line one\n.leading dot\r\nsecond\r\n.\r\nend";
        send_email_with_options(&cfg, "Alert: test", body, 5, tls_options(&client_config))
            .expect("send");
        let transcript = rx.recv().expect("transcript");
        handle.join().expect("join");

        assert!(transcript.contains(&"STARTTLS".to_string()));
        assert_eq!(
            transcript
                .iter()
                .filter(|line| line.as_str() == "EHLO opnrs.localdomain")
                .count(),
            2
        );
        let auth_line = transcript
            .iter()
            .find(|l| l.starts_with("AUTH PLAIN "))
            .expect("AUTH PLAIN line");
        let encoded = auth_line.strip_prefix("AUTH PLAIN ").unwrap();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .expect("b64");
        assert_eq!(decoded, b"\0alice\0s3cr3t");
        assert!(transcript.contains(&"MAIL FROM:<opnrs@example.test>".to_string()));
        assert!(transcript.contains(&"RCPT TO:<a@example.test>".to_string()));
        assert!(transcript.contains(&"RCPT TO:<b@example.test>".to_string()));
        let data_pos = transcript.iter().position(|l| l == "DATA").expect("DATA");
        assert!(transcript[data_pos + 1].starts_with("From: opnrs@example.test"));
        assert!(transcript.contains(&"To: a@example.test, b@example.test".to_string()));
        assert!(transcript.contains(&"Subject: Alert: test".to_string()));
        assert!(transcript.contains(&"line one".to_string()));
        assert!(transcript.contains(&"..leading dot".to_string()));
        assert!(transcript.contains(&"second".to_string()));
        assert!(transcript.contains(&"..".to_string()));
        assert!(transcript.contains(&"end".to_string()));
        assert_eq!(transcript.last().map(String::as_str), Some("QUIT"));
        // Dot-stuffed body ends with terminator line.
        let terminator_pos = transcript
            .iter()
            .position(|l| l == ".")
            .expect("terminator");
        let end_pos = transcript.iter().position(|l| l == "end").unwrap();
        assert!(end_pos < terminator_pos);
    }

    #[test]
    fn smtp_without_auth_and_two_step_auth() {
        let (port, rx, handle) = spawn_smtp_mock(MockOptions::default());
        let cfg = base_config(port);
        send_email(&cfg, "Hello", "plain body\n", 5).expect("send");
        let transcript = rx.recv().expect("transcript");
        handle.join().expect("join");
        assert!(!transcript.iter().any(|l| l.starts_with("AUTH")));
        assert!(transcript.iter().any(|l| l == "Subject: Hello"));
        assert!(transcript.iter().any(|l| l == "plain body"));

        let (port, rx, handle) = spawn_smtp_mock(MockOptions {
            auth: Some(("bob".into(), "pw".into())),
            force_334: true,
            starttls: true,
            tls_config: Some(test_server_config()),
            ..Default::default()
        });
        let client_config = test_client_config();
        let mut cfg = base_config(port);
        cfg.username = Some("bob".into());
        cfg.password = Some("pw".into());
        send_email_with_options(&cfg, "Two step", "body", 5, tls_options(&client_config))
            .expect("send two-step");
        let transcript = rx.recv().expect("transcript");
        handle.join().expect("join");
        let auth_idx = transcript
            .iter()
            .position(|l| l.starts_with("AUTH PLAIN "))
            .expect("auth");
        // Next client line is the base64 credential sent after the 334 challenge.
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&transcript[auth_idx + 1])
            .expect("b64");
        assert_eq!(decoded, b"\0bob\0pw");
    }

    #[test]
    fn smtp_requires_tls_before_auth_and_does_not_downgrade() {
        // A server that advertises AUTH but not STARTTLS must not receive credentials.
        let (port, rx, handle) = spawn_smtp_mock(MockOptions {
            auth: Some(("alice".into(), "super-secret-password".into())),
            ..Default::default()
        });
        let mut cfg = base_config(port);
        cfg.username = Some("alice".into());
        cfg.password = Some("super-secret-password".into());
        let err = send_email(&cfg, "s", "b", 5).expect_err("plaintext auth must fail");
        assert!(matches!(err, RuntimeError::Tls(_)), "unexpected: {err}");
        assert!(!err.to_string().contains("super-secret-password"));
        let transcript = rx.recv().expect("transcript");
        handle.join().expect("join");
        assert!(!transcript.iter().any(|l| l.starts_with("AUTH")));

        // A server advertising STARTTLS but rejecting the command must not fall back.
        let (port, rx, handle) = spawn_smtp_mock(MockOptions {
            auth: Some(("alice".into(), "super-secret-password".into())),
            starttls: true,
            reject_starttls: true,
            tls_config: Some(test_server_config()),
            ..Default::default()
        });
        let mut cfg = base_config(port);
        cfg.username = Some("alice".into());
        cfg.password = Some("super-secret-password".into());
        let err = send_email(&cfg, "s", "b", 5).expect_err("STARTTLS rejection must fail");
        assert!(
            matches!(err, RuntimeError::Protocol(_)),
            "unexpected: {err}"
        );
        assert!(err.to_string().contains("454"));
        let transcript = rx.recv().expect("transcript");
        handle.join().expect("join");
        assert!(transcript.contains(&"STARTTLS".to_string()));
        assert!(!transcript.iter().any(|l| l.starts_with("AUTH")));
    }

    #[test]
    fn smtp_implicit_tls_handshake_and_authentication() {
        assert!(implicit_tls_for_port(465));
        assert!(!implicit_tls_for_port(587));
        assert!(!implicit_tls_for_port(25));
        let (port, rx, handle) = spawn_smtp_mock(MockOptions {
            auth: Some(("carol".into(), "pw".into())),
            implicit_tls: true,
            tls_config: Some(test_server_config()),
            ..Default::default()
        });
        let client_config = test_client_config();
        let mut cfg = base_config(port);
        cfg.username = Some("carol".into());
        cfg.password = Some("pw".into());
        let options = SendEmailOptions {
            tls_config: Some(&client_config),
            force_implicit_tls: Some(true),
        };
        send_email_with_options(&cfg, "Implicit TLS", "body", 5, options).expect("send");
        let transcript = rx.recv().expect("transcript");
        handle.join().expect("join");
        assert!(transcript.iter().any(|l| l.starts_with("AUTH PLAIN ")));
        assert!(!transcript.iter().any(|l| l == "STARTTLS"));
    }

    #[test]
    fn smtp_tls_verification_failure_does_not_send_auth() {
        let (port, rx, handle) = spawn_smtp_mock(MockOptions {
            auth: Some(("alice".into(), "secret".into())),
            starttls: true,
            tls_config: Some(test_server_config()),
            ..Default::default()
        });
        let mut cfg = base_config(port);
        cfg.username = Some("alice".into());
        cfg.password = Some("secret".into());
        let err = send_email(&cfg, "s", "b", 5).expect_err("untrusted cert must fail");
        assert!(matches!(err, RuntimeError::Tls(_)), "unexpected: {err}");
        assert!(!err.to_string().contains("secret"));
        let transcript = rx.recv().expect("transcript");
        handle.join().expect("join");
        assert!(transcript.contains(&"STARTTLS".to_string()));
        assert!(!transcript.iter().any(|l| l.starts_with("AUTH")));
    }

    #[test]
    fn smtp_header_injection_and_bad_inputs_rejected_before_connect() {
        let mut cfg = base_config(1);
        // Subject injection.
        assert!(matches!(
            send_email(&cfg, "hi\r\nBcc: evil@example.test", "body", 2),
            Err(RuntimeError::InvalidInput(_))
        ));
        assert!(matches!(
            send_email(&cfg, "hi\nBcc: evil@example.test", "body", 2),
            Err(RuntimeError::InvalidInput(_))
        ));
        assert!(matches!(
            send_email(&cfg, "hi\0", "body", 2),
            Err(RuntimeError::InvalidInput(_))
        ));
        // From injection.
        cfg.from = "opnrs@example.test\r\nBcc: evil@example.test".into();
        assert!(matches!(
            send_email(&cfg, "ok", "body", 2),
            Err(RuntimeError::InvalidInput(_))
        ));
        cfg.from = "opnrs@example.test".into();
        // To injection.
        cfg.to = vec!["admin@example.test\nBcc: evil@example.test".into()];
        assert!(matches!(
            send_email(&cfg, "ok", "body", 2),
            Err(RuntimeError::InvalidInput(_))
        ));
        cfg.to = vec!["admin@example.test".into()];
        // Other invalid configs.
        cfg.port = 0;
        assert!(matches!(
            send_email(&cfg, "ok", "body", 2),
            Err(RuntimeError::InvalidInput(_))
        ));
        cfg.port = 1;
        cfg.to.clear();
        assert!(matches!(
            send_email(&cfg, "ok", "body", 2),
            Err(RuntimeError::InvalidInput(_))
        ));
        cfg.to = vec!["not-an-address".into()];
        assert!(matches!(
            send_email(&cfg, "ok", "body", 2),
            Err(RuntimeError::InvalidInput(_))
        ));
        cfg.to = vec!["admin@example.test".into()];
        cfg.username = Some("user".into());
        cfg.password = None;
        assert!(matches!(
            send_email(&cfg, "ok", "body", 2),
            Err(RuntimeError::InvalidInput(_))
        ));
        cfg.host = "bad host".into();
        cfg.password = Some("pw".into());
        assert!(matches!(
            send_email(&cfg, "ok", "body", 2),
            Err(RuntimeError::InvalidInput(_))
        ));
    }

    #[test]
    fn smtp_errors_do_not_leak_password() {
        let (port, rx, handle) = spawn_smtp_mock(MockOptions {
            auth: Some(("alice".into(), "right-password".into())),
            starttls: true,
            tls_config: Some(test_server_config()),
            ..Default::default()
        });
        let client_config = test_client_config();
        let mut cfg = base_config(port);
        cfg.username = Some("alice".into());
        cfg.password = Some("super-secret-wrong-password".into());
        let err = send_email_with_options(&cfg, "s", "b", 5, tls_options(&client_config))
            .expect_err("auth should fail");
        assert!(matches!(err, RuntimeError::Protocol(_)));
        let msg = err.to_string();
        assert!(!msg.contains("super-secret-wrong-password"));
        assert!(!msg.contains("right-password"));
        assert!(msg.contains("535"));
        let _ = rx.recv();
        handle.join().expect("join");

        let (port, rx, handle) = spawn_smtp_mock(MockOptions {
            reject: Some("rcpt"),
            ..Default::default()
        });
        let cfg = base_config(port);
        let err = send_email(&cfg, "s", "b", 5).expect_err("rcpt should fail");
        assert!(matches!(err, RuntimeError::Protocol(_)));
        assert!(err.to_string().contains("550"));
        assert!(err.to_string().contains("RCPT TO"));
        let _ = rx.recv();
        handle.join().expect("join");
    }

    #[test]
    fn smtp_debug_redacts_password() {
        let mut cfg = base_config(25);
        cfg.username = Some("u".into());
        cfg.password = Some("top-secret-password".into());
        let debug = format!("{cfg:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("top-secret-password"));
    }

    #[test]
    fn smtp_timeout_on_greeting() {
        let (port, rx, handle) = spawn_smtp_mock(MockOptions {
            delay_greeting: Some(Duration::from_millis(1500)),
            ..Default::default()
        });
        let cfg = base_config(port);
        let err = send_email(&cfg, "s", "b", 1).expect_err("timeout");
        assert!(matches!(err, RuntimeError::Timeout(_)), "unexpected: {err}");
        let _ = rx.recv_timeout(Duration::from_secs(4));
        handle.join().expect("join");
    }

    #[test]
    fn smtp_multiline_and_unusual_reply_parsing() {
        // Direct session-level checks for reply parsing and helpers.
        assert_eq!(normalize_crlf("a\nb\r\nc\rd"), "a\r\nb\r\nc\r\nd");
        assert_eq!(encode_subject("plain"), "plain");
        assert_eq!(
            encode_subject("héllo"),
            format!(
                "=?UTF-8?B?{}?=",
                base64::engine::general_purpose::STANDARD.encode("héllo")
            )
        );
        let mut out = String::new();
        dot_stuff_body(".a\r\n..b\r\nc", &mut out);
        assert_eq!(out, "..a\r\n...b\r\nc\r\n");
        // IPv6 bracketed host normalization.
        assert_eq!(validate_smtp_host("[::1]").expect("v6"), "::1");
        assert!(validate_smtp_host("[::1").is_err());
        assert!(validate_smtp_host("host name").is_err());
        let reply = SmtpReply {
            code: 250,
            lines: vec![
                "mock.example".to_string(),
                "starttls".to_string(),
                "AUTH PLAIN".to_string(),
            ],
        };
        assert!(reply.has_capability("STARTTLS"));
        assert!(reply.has_capability("auth"));
        assert!(!reply.has_capability("SIZE"));
    }
}
