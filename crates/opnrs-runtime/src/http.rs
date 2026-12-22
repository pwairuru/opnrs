//! Minimal synchronous HTTP/1.1 client.
//!
//! Supports `http://` and `https://` URLs, TLS via rustls with the ring
//! provider, IPv4/IPv6 literals, hostnames, explicit ports, request bodies and
//! response bodies framed by `Content-Length`, chunked transfer encoding or
//! connection close. Redirects are never followed automatically and no proxy
//! is used.
//!
//! Security properties:
//!
//! * Certificate verification is on by default. The CA bundle is read from
//!   `SSL_CERT_FILE` when set, otherwise `/etc/ssl/cert.pem` (OpenBSD) or
//!   `/etc/ssl/certs/ca-certificates.crt` (Linux fallback).
//! * `insecure_skip_tls_verify` installs a custom verifier and logs a warning.
//! * Loopback, private, link-local, unspecified and multicast targets are
//!   rejected by default, including after DNS resolution. Callers must set
//!   `allow_private` for local tests or explicitly trusted local endpoints.
//! * DNS resolution, connect and every read/write are bounded by the request
//!   deadline.
//! * Control characters (including CR/LF) are rejected in URLs, methods and
//!   header names/values, so callers cannot inject extra request lines. A
//!   caller-supplied `Host` header is ignored and replaced with the parsed URL
//!   authority.
//! * Interim 1xx responses are skipped until the final response arrives.
//! * Response headers are capped at 64 KiB and response bodies at 8 MiB.
//! * URLs, headers, request bodies and response bodies are never logged.

use std::io::{self, BufReader, Read, Write};
use std::net::{IpAddr, Ipv6Addr, TcpStream};
use std::sync::Arc;
use std::time::Instant;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use serde::{Deserialize, Serialize};

use crate::net::{apply_timeout, connect_with_deadline, effective_timeout, remaining};
use crate::{Result, RuntimeError};

/// Maximum accepted response header block size in bytes.
pub const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Maximum accepted response body size in bytes (8 MiB).
pub const MAX_RESPONSE_BODY: usize = 8 * 1024 * 1024;
/// Environment variable overriding the system CA bundle path.
pub const SSL_CERT_FILE_ENV: &str = "SSL_CERT_FILE";

const MAX_HEADERS: usize = 256;
const MAX_URL_LEN: usize = 8192;
const DEFAULT_CA_FILE: &str = "/etc/ssl/cert.pem";
const FALLBACK_CA_FILE: &str = "/etc/ssl/certs/ca-certificates.crt";

fn default_timeout_secs() -> u64 {
    crate::net::DEFAULT_TIMEOUT_SECS
}

/// An HTTP request description.
///
/// `timeout_secs` of `0` uses the default of 30 seconds. `headers` must not
/// contain CR/LF; `Host`, `Connection` and `Content-Length` supplied by the
/// caller are ignored and replaced with safe values, `Transfer-Encoding` and
/// `Expect` are rejected. Loopback, private, link-local, unspecified and
/// multicast targets are rejected unless `allow_private` is set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequest {
    /// HTTP method token, for example `GET` or `POST`.
    pub method: String,
    /// Absolute `http://` or `https://` URL.
    pub url: String,
    /// Additional request headers as `(name, value)` pairs.
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    /// Optional request body.
    #[serde(default)]
    pub body: Option<Vec<u8>>,
    /// Total deadline for DNS resolution, connect, write, TLS handshake and response read.
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// Skip TLS certificate verification (logs a warning; testing only).
    #[serde(default)]
    pub insecure_skip_tls_verify: bool,
    /// Allow loopback, private, link-local, unspecified and multicast addresses
    /// (testing or explicitly trusted local endpoints only).
    #[serde(default)]
    pub allow_private: bool,
}

impl Default for HttpRequest {
    fn default() -> Self {
        Self {
            method: "GET".to_string(),
            url: String::new(),
            headers: Vec::new(),
            body: None,
            timeout_secs: default_timeout_secs(),
            insecure_skip_tls_verify: false,
            allow_private: false,
        }
    }
}

impl HttpRequest {
    /// Build a request with default timeout and no extra headers or body.
    pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            url: url.into(),
            ..Self::default()
        }
    }

    /// Set whether private and loopback targets are allowed for this request.
    pub fn with_allow_private(mut self, allow_private: bool) -> Self {
        self.allow_private = allow_private;
        self
    }
}

/// A parsed HTTP response. Redirects are returned as-is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResponse {
    /// Numeric status code.
    pub status: u16,
    /// Response headers in wire order, with original casing and trimmed values.
    pub headers: Vec<(String, String)>,
    /// Response body bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Return the first header value matching `name` case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Return the body interpreted as UTF-8, replacing invalid sequences.
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Http,
    Https,
}

impl Scheme {
    fn default_port(self) -> u16 {
        match self {
            Scheme::Http => 80,
            Scheme::Https => 443,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUrl {
    scheme: Scheme,
    host: String,
    port: u16,
    host_header: String,
    path: String,
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn parse_port(raw: &str) -> Result<u16> {
    if raw.is_empty() || raw.len() > 5 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RuntimeError::invalid("invalid port in URL"));
    }
    let port: u16 = raw
        .parse()
        .map_err(|_| RuntimeError::invalid("invalid port in URL"))?;
    if port == 0 {
        return Err(RuntimeError::invalid("port 0 is not valid in a URL"));
    }
    Ok(port)
}

fn percent_encode_non_ascii(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii() && !ch.is_ascii_control() && ch != ' ' {
            out.push(ch);
        } else {
            let mut buf = [0u8; 4];
            for b in ch.encode_utf8(&mut buf).as_bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

fn validate_host(host: &str) -> Result<String> {
    if host.is_empty() {
        return Err(RuntimeError::invalid("URL host is empty"));
    }
    if host.len() > 253 {
        return Err(RuntimeError::invalid("URL host is too long"));
    }
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() {
        return Err(RuntimeError::invalid("URL host is empty"));
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(RuntimeError::invalid("invalid host label in URL"));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(RuntimeError::invalid("invalid character in URL host"));
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn parse_url(url: &str) -> Result<ParsedUrl> {
    if url.is_empty() {
        return Err(RuntimeError::invalid("URL is empty"));
    }
    if url.len() > MAX_URL_LEN {
        return Err(RuntimeError::invalid("URL is too long"));
    }
    if let Some(bad) = url
        .chars()
        .find(|c| c.is_control() || c.is_whitespace() || *c == '\u{7f}')
    {
        return Err(RuntimeError::invalid(format!(
            "URL contains forbidden whitespace or control character U+{:04X}",
            bad as u32
        )));
    }
    let (scheme_raw, rest) = url.split_once("://").ok_or_else(|| {
        RuntimeError::invalid("URL is missing a scheme (expected http:// or https://)")
    })?;
    let scheme = match scheme_raw.to_ascii_lowercase().as_str() {
        "http" => Scheme::Http,
        "https" => Scheme::Https,
        _ => {
            return Err(RuntimeError::invalid(
                "unsupported URL scheme (only http and https)",
            ))
        }
    };
    let rest = rest.split('#').next().unwrap_or("");
    if rest.is_empty() {
        return Err(RuntimeError::invalid("URL is missing a host"));
    }

    let (authority, path_raw) = match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'/' => (&rest[..idx], &rest[idx..]),
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(RuntimeError::invalid("URL is missing a host"));
    }
    if authority.contains('@') {
        return Err(RuntimeError::invalid("userinfo in URLs is not supported"));
    }
    if authority.contains('\\') {
        return Err(RuntimeError::invalid(
            "backslash is not allowed in URL authority",
        ));
    }

    let (host, port, bracketed) = if let Some(after_open) = authority.strip_prefix('[') {
        let end = after_open
            .find(']')
            .ok_or_else(|| RuntimeError::invalid("unterminated IPv6 literal in URL"))?;
        let ip: Ipv6Addr = after_open[..end]
            .parse()
            .map_err(|_| RuntimeError::invalid("invalid IPv6 literal in URL"))?;
        let tail = &after_open[end + 1..];
        let port = if tail.is_empty() {
            scheme.default_port()
        } else if let Some(p) = tail.strip_prefix(':') {
            parse_port(p)?
        } else {
            return Err(RuntimeError::invalid(
                "invalid characters after IPv6 literal in URL",
            ));
        };
        (ip.to_string(), port, true)
    } else {
        match authority.matches(':').count() {
            0 => (validate_host(authority)?, scheme.default_port(), false),
            1 => {
                let (h, p) = authority.split_once(':').unwrap_or((authority, ""));
                (validate_host(h)?, parse_port(p)?, false)
            }
            _ => {
                return Err(RuntimeError::invalid(
                    "IPv6 literals must be enclosed in brackets in a URL",
                ))
            }
        }
    };

    let path = if path_raw.is_empty() {
        "/".to_string()
    } else if path_raw.starts_with('?') {
        format!("/{}", percent_encode_non_ascii(path_raw))
    } else {
        percent_encode_non_ascii(path_raw)
    };
    if !path.starts_with('/') {
        return Err(RuntimeError::invalid("URL path must start with '/'"));
    }

    let mut host_header = if bracketed {
        format!("[{host}]")
    } else {
        host.clone()
    };
    if port != scheme.default_port() {
        host_header.push_str(&format!(":{port}"));
    }

    Ok(ParsedUrl {
        scheme,
        host,
        port,
        host_header,
        path,
    })
}

fn validate_header(name: &str, value: &str) -> Result<()> {
    if name.is_empty() || name.len() > 256 || !name.bytes().all(is_token_byte) {
        return Err(RuntimeError::invalid("invalid HTTP header name"));
    }
    if value.len() > 16 * 1024 {
        return Err(RuntimeError::invalid(format!(
            "HTTP header `{name}` value is too long"
        )));
    }
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == b'\0' || b == 0x7f || (b < 0x20 && b != b'\t'))
    {
        return Err(RuntimeError::invalid(format!(
            "HTTP header `{name}` contains a forbidden control character"
        )));
    }
    Ok(())
}

fn build_request(req: &HttpRequest, parsed: &ParsedUrl) -> Result<Vec<u8>> {
    if req.method.is_empty() || req.method.len() > 32 || !req.method.bytes().all(is_token_byte) {
        return Err(RuntimeError::invalid("invalid HTTP method token"));
    }
    for (name, value) in &req.headers {
        validate_header(name, value)?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(RuntimeError::invalid(
                "Transfer-Encoding request header is not supported",
            ));
        }
        if name.eq_ignore_ascii_case("expect") {
            return Err(RuntimeError::invalid(
                "Expect request header is not supported",
            ));
        }
    }

    let body = req.body.as_deref().unwrap_or(&[]);
    let send_content_length = req.body.is_some()
        || matches!(
            req.method.to_ascii_uppercase().as_str(),
            "POST" | "PUT" | "PATCH"
        );

    let mut out = Vec::with_capacity(256 + body.len());
    out.extend_from_slice(req.method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(parsed.path.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");
    out.extend_from_slice(b"Host: ");
    out.extend_from_slice(parsed.host_header.as_bytes());
    out.extend_from_slice(b"\r\n");
    for (name, value) in &req.headers {
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n");
    if send_content_length {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    Ok(out)
}

enum ConnInner {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

struct Conn {
    inner: ConnInner,
    deadline: Instant,
    context: &'static str,
}

impl Conn {
    fn tcp(&self) -> &TcpStream {
        match &self.inner {
            ConnInner::Plain(s) => s,
            ConnInner::Tls(s) => &s.sock,
        }
    }

    fn apply_timeout(&self) -> Result<()> {
        apply_timeout(self.tcp(), self.deadline, self.context)
    }

    fn read_some(&mut self, buf: &mut [u8]) -> Result<usize> {
        loop {
            self.apply_timeout()?;
            let res = match &mut self.inner {
                ConnInner::Plain(s) => s.read(buf),
                ConnInner::Tls(s) => s.read(buf),
            };
            match res {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                Err(e) => {
                    return Err(crate::net::map_io_error(self.context, e));
                }
            }
        }
    }

    fn write_all(&mut self, data: &[u8]) -> Result<()> {
        let mut offset = 0;
        while offset < data.len() {
            self.apply_timeout()?;
            let res = match &mut self.inner {
                ConnInner::Plain(s) => s.write(&data[offset..]),
                ConnInner::Tls(s) => s.write(&data[offset..]),
            };
            match res {
                Ok(0) => {
                    return Err(RuntimeError::http(
                        "failed to write request: connection closed",
                    ))
                }
                Ok(n) => offset += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(crate::net::map_io_error(self.context, e)),
            }
        }
        self.apply_timeout()?;
        let flush = match &mut self.inner {
            ConnInner::Plain(s) => s.flush(),
            ConnInner::Tls(s) => s.flush(),
        };
        flush.map_err(|e| crate::net::map_io_error(self.context, e))
    }
}

type HeaderList = Vec<(String, String)>;

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_response_head(head: &[u8]) -> Result<(u16, HeaderList)> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| RuntimeError::http("missing HTTP status line"))?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(RuntimeError::http("unsupported HTTP response version"));
    }
    let code = parts
        .next()
        .ok_or_else(|| RuntimeError::http("missing HTTP status code"))?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RuntimeError::http("invalid HTTP status code"));
    }
    let status: u16 = code
        .parse()
        .map_err(|_| RuntimeError::http("invalid HTTP status code"))?;
    if !(100..=599).contains(&status) {
        return Err(RuntimeError::http("HTTP status code out of range"));
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            return Err(RuntimeError::http(
                "unexpected empty line in response headers",
            ));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(RuntimeError::http(
                "folded HTTP response headers are not supported",
            ));
        }
        if line
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == b'\0' || b == 0x7f)
        {
            return Err(RuntimeError::http(
                "invalid control character in HTTP response header",
            ));
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| RuntimeError::http("malformed HTTP response header"))?;
        if name.is_empty() || !name.bytes().all(is_token_byte) {
            return Err(RuntimeError::http("invalid HTTP response header name"));
        }
        let value = value.trim_matches(|c| c == ' ' || c == '\t');
        if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(RuntimeError::http(
                "invalid control character in HTTP response header value",
            ));
        }
        headers.push((name.to_string(), value.to_string()));
        if headers.len() > MAX_HEADERS {
            return Err(RuntimeError::http("too many HTTP response headers"));
        }
    }
    Ok((status, headers))
}

fn read_response_head(conn: &mut Conn, initial: Vec<u8>) -> Result<(u16, HeaderList, Vec<u8>)> {
    let mut buf: Vec<u8> = initial;
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            if pos > MAX_HEADER_BYTES {
                return Err(RuntimeError::http(
                    "HTTP response headers exceed size limit",
                ));
            }
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(RuntimeError::http(
                "HTTP response headers exceed size limit",
            ));
        }
        let n = conn.read_some(&mut tmp)?;
        if n == 0 {
            return Err(RuntimeError::http(
                "connection closed before HTTP response headers were complete",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let (status, headers) = parse_response_head(&buf[..header_end])?;
    let leftover = buf[header_end + 4..].to_vec();
    Ok((status, headers, leftover))
}

struct BodyBuf<'a> {
    buf: Vec<u8>,
    pos: usize,
    conn: &'a mut Conn,
}

impl<'a> BodyBuf<'a> {
    fn new(initial: Vec<u8>, conn: &'a mut Conn) -> Self {
        Self {
            buf: initial,
            pos: 0,
            conn,
        }
    }

    fn compact(&mut self) {
        if self.pos > 0 {
            if self.pos >= self.buf.len() {
                self.buf.clear();
            } else {
                self.buf.drain(..self.pos);
            }
            self.pos = 0;
        }
    }

    fn fill(&mut self) -> Result<bool> {
        self.compact();
        let mut tmp = [0u8; 8192];
        let n = self.conn.read_some(&mut tmp)?;
        if n == 0 {
            return Ok(false);
        }
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(true)
    }

    fn read_exact_into(&mut self, len: usize, out: &mut Vec<u8>, limit: usize) -> Result<()> {
        let mut remaining_bytes = len;
        while remaining_bytes > 0 {
            if self.pos == self.buf.len() && !self.fill()? {
                return Err(RuntimeError::http(
                    "unexpected EOF in chunked response body",
                ));
            }
            let avail = self.buf.len() - self.pos;
            let take = remaining_bytes.min(avail);
            if out.len().saturating_add(take) > limit {
                return Err(RuntimeError::http("HTTP response body exceeds size limit"));
            }
            out.extend_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            remaining_bytes -= take;
        }
        Ok(())
    }

    fn read_line(&mut self, max: usize) -> Result<Option<Vec<u8>>> {
        loop {
            let (found, len) = {
                let slice = &self.buf[self.pos..];
                (slice.windows(2).position(|w| w == b"\r\n"), slice.len())
            };
            if let Some(idx) = found {
                if idx > max {
                    return Err(RuntimeError::http("chunked line exceeds size limit"));
                }
                let line = self.buf[self.pos..self.pos + idx].to_vec();
                self.pos += idx + 2;
                return Ok(Some(line));
            }
            if len > max {
                return Err(RuntimeError::http("chunked line exceeds size limit"));
            }
            if !self.fill()? {
                return Ok(None);
            }
        }
    }
}

fn read_chunked(conn: &mut Conn, leftover: Vec<u8>) -> Result<Vec<u8>> {
    let mut src = BodyBuf::new(leftover, conn);
    let mut body = Vec::new();
    loop {
        let line = src
            .read_line(1024)?
            .ok_or_else(|| RuntimeError::http("unexpected EOF in chunked response body"))?;
        let line_str = std::str::from_utf8(&line)
            .map_err(|_| RuntimeError::http("invalid chunk size line in response"))?;
        let size_part = line_str.split(';').next().unwrap_or("").trim();
        if size_part.is_empty()
            || size_part.len() > 16
            || !size_part.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(RuntimeError::http("invalid chunk size in response"));
        }
        let size = usize::from_str_radix(size_part, 16)
            .map_err(|_| RuntimeError::http("invalid chunk size in response"))?;
        if size == 0 {
            let mut trailer_bytes = 0usize;
            let mut count = 0usize;
            loop {
                let trailer = src
                    .read_line(MAX_HEADER_BYTES)?
                    .ok_or_else(|| RuntimeError::http("unexpected EOF in chunked trailers"))?;
                trailer_bytes += trailer.len() + 2;
                if trailer_bytes > MAX_HEADER_BYTES {
                    return Err(RuntimeError::http("chunked trailers exceed size limit"));
                }
                count += 1;
                if count > MAX_HEADERS {
                    return Err(RuntimeError::http("too many chunked trailers"));
                }
                if trailer.is_empty() {
                    break;
                }
            }
            break;
        }
        match body.len().checked_add(size) {
            Some(total) if total <= MAX_RESPONSE_BODY => {}
            _ => return Err(RuntimeError::http("HTTP response body exceeds size limit")),
        }
        src.read_exact_into(size, &mut body, MAX_RESPONSE_BODY)?;
        let terminator = src
            .read_line(16)?
            .ok_or_else(|| RuntimeError::http("unexpected EOF after chunk data"))?;
        if !terminator.is_empty() {
            return Err(RuntimeError::http("malformed chunk terminator in response"));
        }
    }
    Ok(body)
}

fn parse_content_length(headers: &[(String, String)]) -> Result<Option<u64>> {
    let mut seen: Option<u64> = None;
    let mut found = false;
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        for part in value.split(',') {
            let part = part.trim();
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(RuntimeError::http("invalid Content-Length in response"));
            }
            let len: u64 = part
                .parse()
                .map_err(|_| RuntimeError::http("invalid Content-Length in response"))?;
            if let Some(prev) = seen {
                if prev != len {
                    return Err(RuntimeError::http(
                        "conflicting Content-Length headers in response",
                    ));
                }
            } else {
                seen = Some(len);
            }
            found = true;
        }
    }
    Ok(if found { seen } else { None })
}

fn read_until_eof(conn: &mut Conn, mut body: Vec<u8>) -> Result<Vec<u8>> {
    if body.len() > MAX_RESPONSE_BODY {
        return Err(RuntimeError::http("HTTP response body exceeds size limit"));
    }
    let mut tmp = [0u8; 8192];
    loop {
        let n = conn.read_some(&mut tmp)?;
        if n == 0 {
            break;
        }
        if body.len() + n > MAX_RESPONSE_BODY {
            return Err(RuntimeError::http("HTTP response body exceeds size limit"));
        }
        body.extend_from_slice(&tmp[..n]);
    }
    Ok(body)
}

fn read_response_body(
    req: &HttpRequest,
    conn: &mut Conn,
    status: u16,
    headers: &[(String, String)],
    leftover: Vec<u8>,
) -> Result<Vec<u8>> {
    let no_body = req.method.eq_ignore_ascii_case("HEAD")
        || status == 204
        || status == 304
        || (100..200).contains(&status);
    if no_body {
        return Ok(Vec::new());
    }

    let te_values: Vec<&str> = headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("transfer-encoding"))
        .map(|(_, v)| v.as_str())
        .collect();
    let codings: Vec<String> = te_values
        .iter()
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if !codings.is_empty() {
        let mut chunked = false;
        for (i, coding) in codings.iter().enumerate() {
            match coding.as_str() {
                "chunked" => {
                    if i + 1 != codings.len() {
                        return Err(RuntimeError::http(
                            "chunked transfer coding must be last in response",
                        ));
                    }
                    chunked = true;
                }
                "identity" => {}
                _ => {
                    return Err(RuntimeError::http(
                        "unsupported Transfer-Encoding in response",
                    ))
                }
            }
        }
        if chunked {
            return read_chunked(conn, leftover);
        }
    }

    if let Some(len) = parse_content_length(headers)? {
        if len > MAX_RESPONSE_BODY as u64 {
            return Err(RuntimeError::http("HTTP response body exceeds size limit"));
        }
        let len = len as usize;
        if leftover.len() >= len {
            return Ok(leftover[..len].to_vec());
        }
        let mut body = leftover;
        let mut tmp = [0u8; 8192];
        while body.len() < len {
            let n = conn.read_some(&mut tmp)?;
            if n == 0 {
                return Err(RuntimeError::http(
                    "unexpected EOF while reading HTTP response body",
                ));
            }
            let want = len - body.len();
            let take = want.min(n);
            body.extend_from_slice(&tmp[..take]);
        }
        return Ok(body);
    }

    read_until_eof(conn, leftover)
}

/// Custom certificate verifier used only when `insecure_skip_tls_verify` is set.
#[derive(Debug)]
struct NoCertificateVerification {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)] // rustls 0.23.48 deprecates the ring-only provider in favour of PQ hybrids.
fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub(crate) fn build_tls_client_config_from_pem(
    pem: &[u8],
    insecure: bool,
) -> Result<rustls::ClientConfig> {
    let provider = ring_provider();
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| RuntimeError::tls(format!("TLS protocol configuration failed: {e}")))?;
    if insecure {
        return Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification { provider }))
            .with_no_client_auth());
    }

    let mut roots = rustls::RootCertStore::empty();
    let mut reader = BufReader::new(pem);
    let mut count = 0usize;
    for cert in rustls_pemfile::certs(&mut reader) {
        let cert = cert.map_err(|_| RuntimeError::tls("failed to parse CA certificate PEM"))?;
        roots
            .add(cert)
            .map_err(|_| RuntimeError::tls("invalid CA certificate in PEM bundle"))?;
        count += 1;
    }
    if count == 0 {
        return Err(RuntimeError::tls("no CA certificates found in PEM bundle"));
    }
    Ok(builder.with_root_certificates(roots).with_no_client_auth())
}

fn ca_pem_path_and_bytes() -> Result<(String, Vec<u8>)> {
    if let Some(path) = std::env::var_os(SSL_CERT_FILE_ENV) {
        if !path.is_empty() {
            let path_string = path.to_string_lossy().into_owned();
            let bytes = std::fs::read(&path).map_err(|e| {
                RuntimeError::tls(format!("failed to read CA bundle `{path_string}`: {e}"))
            })?;
            return Ok((path_string, bytes));
        }
    }
    for candidate in [DEFAULT_CA_FILE, FALLBACK_CA_FILE] {
        match std::fs::read(candidate) {
            Ok(bytes) => return Ok((candidate.to_string(), bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(RuntimeError::tls(format!(
                    "failed to read CA bundle `{candidate}`: {e}"
                )))
            }
        }
    }
    Err(RuntimeError::tls(
        "no system CA bundle found (checked SSL_CERT_FILE, /etc/ssl/cert.pem and /etc/ssl/certs/ca-certificates.crt)",
    ))
}

/// Build a rustls client configuration with the ring provider.
///
/// When `insecure_skip_tls_verify` is false, the CA bundle comes from
/// `SSL_CERT_FILE`, `/etc/ssl/cert.pem`, or `/etc/ssl/certs/ca-certificates.crt`.
/// When true, certificate and handshake signature verification are disabled and
/// a warning is logged.
pub fn build_tls_client_config(insecure_skip_tls_verify: bool) -> Result<rustls::ClientConfig> {
    if insecure_skip_tls_verify {
        tracing::warn!("TLS certificate verification disabled by insecure_skip_tls_verify");
        return build_tls_client_config_from_pem(&[], true);
    }
    let (path, pem) = ca_pem_path_and_bytes()?;
    build_tls_client_config_from_pem(&pem, false)
        .map_err(|e| RuntimeError::tls(format!("{e} (CA bundle `{path}`)")))
}

pub(crate) fn tls_server_name(host: &str) -> Result<ServerName<'static>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(host.to_string()).map_err(|_| RuntimeError::tls("invalid TLS server name"))
}

/// Perform a single HTTP/1.1 request.
///
/// The response is returned as-is; redirects are not followed. Errors never
/// include the URL query, headers, request body or response body.
pub fn request(req: &HttpRequest) -> Result<HttpResponse> {
    let parsed = parse_url(&req.url)?;
    let timeout = effective_timeout(req.timeout_secs);
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| RuntimeError::invalid("timeout is too large"))?;
    let request_bytes = build_request(req, &parsed)?;

    let tcp = connect_with_deadline(
        &parsed.host,
        parsed.port,
        deadline,
        "HTTP request",
        req.allow_private,
    )?;
    let inner = match parsed.scheme {
        Scheme::Http => ConnInner::Plain(tcp),
        Scheme::Https => {
            if req.insecure_skip_tls_verify {
                tracing::warn!(
                    host = %parsed.host,
                    "HTTPS request has certificate verification disabled"
                );
            }
            let config = build_tls_client_config(req.insecure_skip_tls_verify)?;
            let server_name = tls_server_name(&parsed.host)?;
            let conn = rustls::ClientConnection::new(Arc::new(config), server_name)
                .map_err(|e| RuntimeError::tls(format!("failed to start TLS session: {e}")))?;
            ConnInner::Tls(Box::new(rustls::StreamOwned::new(conn, tcp)))
        }
    };
    let mut conn = Conn {
        inner,
        deadline,
        context: "HTTP request",
    };

    // Remaining time is checked before each read and write; fail early if the
    // deadline already passed while setting up TLS.
    let _ = remaining(deadline, "HTTP request")?;
    conn.write_all(&request_bytes)?;

    let mut pending = Vec::new();
    let mut interim_count = 0usize;
    let (status, headers, leftover) = loop {
        let (status, headers, leftover) =
            read_response_head(&mut conn, std::mem::take(&mut pending))?;
        if (100..=199).contains(&status) {
            if status == 101 {
                return Err(RuntimeError::http(
                    "unexpected 101 Switching Protocols response",
                ));
            }
            interim_count += 1;
            if interim_count > 8 {
                return Err(RuntimeError::http("too many interim HTTP responses"));
            }
            pending = leftover;
            continue;
        }
        break (status, headers, leftover);
    };
    let body = read_response_body(req, &mut conn, status, &headers, leftover)?;
    tracing::debug!(
        method = %req.method,
        scheme = ?parsed.scheme,
        host = %parsed.host,
        port = parsed.port,
        status,
        body_bytes = body.len(),
        "HTTP response received"
    );
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{SocketAddr, TcpListener};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    fn find_header_end_pub(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|w| w == b"\r\n\r\n")
    }

    fn read_request(stream: &mut TcpStream) -> Vec<u8> {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = match stream.read(&mut tmp) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = find_header_end_pub(&buf) {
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
        buf
    }

    fn local_request(method: &str, url: impl Into<String>) -> HttpRequest {
        HttpRequest::new(method, url).with_allow_private(true)
    }

    fn spawn_once(
        handler: impl FnOnce(TcpStream) + Send + 'static,
    ) -> (SocketAddr, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                handler(stream);
            }
        });
        (addr, handle)
    }

    fn spawn_responder(response: Vec<u8>) -> (SocketAddr, mpsc::Receiver<Vec<u8>>) {
        let (tx, rx) = mpsc::channel();
        let (addr, handle) = spawn_once(move |mut stream| {
            let req = read_request(&mut stream);
            let _ = tx.send(req);
            let _ = stream.write_all(&response);
            let _ = stream.flush();
        });
        // Detach join handle; channel receive synchronizes the test.
        drop(handle);
        (addr, rx)
    }

    #[test]
    fn get_parses_status_headers_and_body() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Test: yes\r\nContent-Length: 5\r\n\r\nhello".to_vec();
        let (addr, rx) = spawn_responder(response);
        let req = HttpRequest {
            method: "GET".into(),
            url: format!("http://{addr}/path?x=1"),
            headers: vec![("X-Custom".into(), "abc".into())],
            body: None,
            timeout_secs: 5,
            insecure_skip_tls_verify: false,
            allow_private: true,
        };
        let resp = request(&req).expect("request");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.header("content-type"), Some("text/plain"));
        assert_eq!(resp.header("X-Test"), Some("yes"));
        assert_eq!(resp.body, b"hello");
        let raw = rx.recv().expect("request captured");
        let text = String::from_utf8(raw).expect("utf8");
        assert!(text.starts_with("GET /path?x=1 HTTP/1.1\r\n"));
        assert!(text.contains(&format!("Host: {addr}\r\n")));
        assert!(text.contains("X-Custom: abc\r\n"));
        assert!(text.contains("Connection: close\r\n"));
    }

    #[test]
    fn post_sends_body_and_content_length() {
        let response = b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok".to_vec();
        let (addr, rx) = spawn_responder(response);
        let req = HttpRequest {
            method: "POST".into(),
            url: format!("http://{addr}/submit"),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: Some(br#"{"a":1}"#.to_vec()),
            timeout_secs: 5,
            insecure_skip_tls_verify: false,
            allow_private: true,
        };
        let resp = request(&req).expect("request");
        assert_eq!(resp.status, 201);
        assert_eq!(resp.body, b"ok");
        let raw = rx.recv().expect("request captured");
        let text = String::from_utf8(raw.clone()).expect("utf8");
        assert!(text.starts_with("POST /submit HTTP/1.1\r\n"));
        assert!(text.contains("Content-Length: 7\r\n"));
        assert!(text.ends_with("\r\n\r\n{\"a\":1}"));
        assert_eq!(text.matches("Content-Length:").count(), 1);
    }

    #[test]
    fn read_until_eof_without_content_length() {
        let (addr, _rx) = spawn_responder(
            b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nbody until close".to_vec(),
        );
        let req = local_request("GET", format!("http://{addr}/"));
        let resp = request(&req).expect("request");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"body until close");
    }

    #[test]
    fn chunked_response_is_decoded() {
        let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n".to_vec();
        let (addr, _rx) = spawn_responder(response);
        let resp = request(&local_request("GET", format!("http://{addr}/"))).expect("request");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello world");
    }

    #[test]
    fn redirect_is_not_followed() {
        let response = b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/elsewhere\r\nContent-Length: 0\r\n\r\n".to_vec();
        let (addr, _rx) = spawn_responder(response);
        let resp = request(&local_request("GET", format!("http://{addr}/start"))).expect("request");
        assert_eq!(resp.status, 302);
        assert_eq!(
            resp.header("location"),
            Some("http://127.0.0.1:1/elsewhere")
        );
        assert!(resp.body.is_empty());
    }

    #[test]
    fn head_and_204_have_no_body() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n".to_vec();
        let (addr, _rx) = spawn_responder(response);
        let req = local_request("HEAD", format!("http://{addr}/"));
        let resp = request(&req).expect("request");
        assert_eq!(resp.status, 200);
        assert!(resp.body.is_empty());

        let (addr, _rx) =
            spawn_responder(b"HTTP/1.1 204 No Content\r\nContent-Length: 10\r\n\r\n".to_vec());
        let resp = request(&local_request("DELETE", format!("http://{addr}/"))).expect("request");
        assert_eq!(resp.status, 204);
        assert!(resp.body.is_empty());
    }

    #[test]
    fn non_2xx_status_is_returned_not_errored() {
        let (addr, _rx) = spawn_responder(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy".to_vec(),
        );
        let resp = request(&local_request("GET", format!("http://{addr}/"))).expect("request");
        assert_eq!(resp.status, 503);
        assert_eq!(resp.body, b"busy");
    }

    #[test]
    fn timeout_while_waiting_for_response() {
        let (addr, handle) = spawn_once(|stream| {
            thread::sleep(Duration::from_millis(1500));
            drop(stream);
        });
        let req = HttpRequest {
            timeout_secs: 1,
            ..local_request("GET", format!("http://{addr}/slow"))
        };
        let err = request(&req).expect_err("should time out");
        assert!(
            matches!(err, RuntimeError::Timeout(_)),
            "unexpected error: {err}"
        );
        handle.join().expect("join");
    }

    #[test]
    fn timeout_mid_body() {
        let (addr, handle) = spawn_once(|mut stream| {
            let _ = read_request(&mut stream);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc");
            let _ = stream.flush();
            thread::sleep(Duration::from_millis(1500));
        });
        let req = HttpRequest {
            timeout_secs: 1,
            ..local_request("GET", format!("http://{addr}/slow-body"))
        };
        let err = request(&req).expect_err("should time out");
        assert!(
            matches!(err, RuntimeError::Timeout(_)),
            "unexpected error: {err}"
        );
        handle.join().expect("join");
    }

    #[test]
    fn connection_refused_is_error() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        let req = HttpRequest {
            timeout_secs: 2,
            ..local_request("GET", format!("http://{addr}/"))
        };
        assert!(request(&req).is_err());
    }

    #[test]
    fn url_parse_errors_are_rejected() {
        let bad = [
            "",
            "example.com/path",
            "ftp://example.com/file",
            "http://",
            "http:///path",
            "http://example.com:abc/",
            "http://example.com:0/",
            "http://example.com:99999/",
            "http://[::1/",
            "http://[not-an-ip]/",
            "http://::1/",
            "http://user:pass@example.com/",
            "http://exa mple.com/",
            "http://example.com/pa\r\nth",
            "http://example.com/pa\nth",
            "http://example.com/\x00",
            "http://example.com\\@evil/",
            "http://exa!mple.com/",
            "http://example..com/",
            "http://./",
            &format!("http://example.com/{}", "a".repeat(MAX_URL_LEN)),
        ];
        for url in bad {
            let req = HttpRequest::new("GET", url);
            let res = request(&req);
            assert!(res.is_err(), "URL should be rejected: {url:?}");
        }
    }

    #[test]
    fn url_parser_handles_ports_ipv6_and_defaults() {
        let p = parse_url("http://example.com/a/b?c=d").expect("parse");
        assert_eq!(p.scheme, Scheme::Http);
        assert_eq!(p.host, "example.com");
        assert_eq!(p.port, 80);
        assert_eq!(p.host_header, "example.com");
        assert_eq!(p.path, "/a/b?c=d");

        let p = parse_url("https://Example.COM:8443/x").expect("parse");
        assert_eq!(p.scheme, Scheme::Https);
        assert_eq!(p.host, "example.com");
        assert_eq!(p.port, 8443);
        assert_eq!(p.host_header, "example.com:8443");

        let p = parse_url("https://example.com").expect("parse");
        assert_eq!(p.port, 443);
        assert_eq!(p.host_header, "example.com");
        assert_eq!(p.path, "/");

        let p = parse_url("http://[::1]:8080/x").expect("parse");
        assert_eq!(p.host, "::1");
        assert_eq!(p.port, 8080);
        assert_eq!(p.host_header, "[::1]:8080");
        assert_eq!(p.path, "/x");

        let p = parse_url("http://[2001:db8::1]/").expect("parse");
        assert_eq!(p.host, "2001:db8::1");
        assert_eq!(p.port, 80);
        assert_eq!(p.host_header, "[2001:db8::1]");

        let p = parse_url("http://example.com?q=1").expect("parse");
        assert_eq!(p.path, "/?q=1");

        let p = parse_url("http://example.com/a#frag").expect("parse");
        assert_eq!(p.path, "/a");
    }

    #[test]
    fn crlf_injection_in_headers_and_method_is_rejected() {
        let base = "http://127.0.0.1:1/";
        let cases: Vec<HttpRequest> = vec![
            HttpRequest {
                headers: vec![("X-Test\r\nEvil: 1".into(), "ok".into())],
                ..local_request("GET", base)
            },
            HttpRequest {
                headers: vec![("X-Test".into(), "ok\r\nEvil: 1".into())],
                ..local_request("GET", base)
            },
            HttpRequest {
                headers: vec![("X-Test".into(), "ok\nEvil: 1".into())],
                ..local_request("GET", base)
            },
            HttpRequest {
                headers: vec![("X-Test".into(), "ok\0bad".into())],
                ..local_request("GET", base)
            },
            HttpRequest {
                headers: vec![("Bad Name".into(), "v".into())],
                ..local_request("GET", base)
            },
            HttpRequest {
                headers: vec![("X-Test: injected".into(), "v".into())],
                ..local_request("GET", base)
            },
            HttpRequest {
                headers: vec![("Transfer-Encoding".into(), "chunked".into())],
                ..local_request("POST", base)
            },
            HttpRequest {
                headers: vec![("Expect".into(), "100-continue".into())],
                ..local_request("POST", base)
            },
            local_request("GET HTTP/1.1\r\nEvil: x", base),
            local_request("", base),
        ];
        for req in cases {
            let err = request(&req).expect_err("must reject");
            assert!(
                matches!(err, RuntimeError::InvalidInput(_)),
                "unexpected: {err}"
            );
        }
    }

    #[test]
    fn caller_host_and_content_length_cannot_smuggle() {
        let parsed = parse_url("http://example.com/x").expect("parse");
        let req = HttpRequest {
            headers: vec![
                ("Host".into(), "attacker.example".into()),
                ("Content-Length".into(), "999".into()),
                ("Connection".into(), "keep-alive".into()),
            ],
            body: Some(b"abc".to_vec()),
            ..HttpRequest::new("POST", "http://example.com/x")
        };
        let bytes = build_request(&req, &parsed).expect("build");
        let text = String::from_utf8(bytes).expect("utf8");
        assert_eq!(text.matches("Host:").count(), 1);
        assert!(text.contains("Host: example.com\r\n"));
        assert!(!text.contains("attacker.example"));
        assert!(text.contains("Content-Length: 3\r\n"));
        assert!(!text.contains("999"));
        assert!(text.contains("Connection: close\r\n"));
        assert!(!text.contains("keep-alive"));
    }

    #[test]
    fn unsupported_chunked_or_bad_headers_in_response() {
        let cases: Vec<Vec<u8>> = vec![
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n".to_vec(),
            b"HTTP/2 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 20 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nBad Header: x\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n".to_vec(),
        ];
        for response in cases {
            let (addr, _rx) = spawn_responder(response);
            let res = request(&local_request("GET", format!("http://{addr}/")));
            assert!(
                res.is_err(),
                "response should fail: {:?}",
                String::from_utf8_lossy(&res.unwrap_err().to_string().into_bytes())
            );
        }
    }

    #[test]
    fn oversized_response_headers_and_body_are_rejected() {
        let (addr, handle) = spawn_once(|mut stream| {
            let _ = read_request(&mut stream);
            let mut resp = b"HTTP/1.1 200 OK\r\nX-Big: ".to_vec();
            resp.resize(resp.len() + MAX_HEADER_BYTES + 16, b'a');
            resp.extend_from_slice(b"\r\n\r\n");
            let _ = stream.write_all(&resp);
        });
        let res = request(&local_request("GET", format!("http://{addr}/")));
        assert!(res.is_err());

        let (addr, _rx) = spawn_responder(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                MAX_RESPONSE_BODY + 1
            )
            .into_bytes(),
        );
        let res = request(&local_request("GET", format!("http://{addr}/")));
        assert!(res.is_err());
        let _ = handle.join();
    }

    #[test]
    fn ipv6_literal_request_works_when_loopback_available() {
        let Ok(listener) = TcpListener::bind("[::1]:0") else {
            return;
        };
        let addr = listener.local_addr().expect("addr");
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let req = read_request(&mut stream);
                let text = String::from_utf8_lossy(&req);
                assert!(text.contains(&format!("Host: [::1]:{}\r\n", addr.port())));
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nv6");
            }
        });
        let resp = request(&local_request(
            "GET",
            format!("http://[::1]:{}/", addr.port()),
        ))
        .expect("ipv6 request");
        assert_eq!(resp.body, b"v6");
        handle.join().expect("join");
    }

    #[test]
    fn tls_config_builds_with_system_roots_or_fails_cleanly() {
        // Insecure configuration never touches the CA bundle.
        let _cfg = build_tls_client_config(true).expect("insecure config");

        // PEM parsing errors are rejected.
        assert!(build_tls_client_config_from_pem(b"not a pem", false).is_err());
        assert!(build_tls_client_config_from_pem(b"", false).is_err());

        // If a system CA bundle exists, verified configuration must build.
        let has_bundle = std::path::Path::new(DEFAULT_CA_FILE).exists()
            || std::path::Path::new(FALLBACK_CA_FILE).exists()
            || std::env::var_os(SSL_CERT_FILE_ENV)
                .map(|p| !p.is_empty() && std::path::Path::new(&p).exists())
                .unwrap_or(false);
        if has_bundle {
            build_tls_client_config(false).expect("verified config from system roots");
        }
    }

    #[test]
    fn insecure_verifier_accepts_assertions() {
        let provider = ring_provider();
        let verifier = NoCertificateVerification { provider };
        assert!(!verifier.supported_verify_schemes().is_empty());
        let name = ServerName::try_from("example.com".to_string()).expect("name");
        let now = UnixTime::since_unix_epoch(Duration::from_secs(0));
        assert!(verifier
            .verify_server_cert(&CertificateDer::from(vec![1u8, 2, 3]), &[], &name, &[], now)
            .is_ok());
    }

    #[test]
    fn tls_server_name_handles_dns_and_ip() {
        assert!(matches!(
            tls_server_name("example.com").expect("dns"),
            ServerName::DnsName(_)
        ));
        assert!(matches!(
            tls_server_name("127.0.0.1").expect("ipv4"),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            tls_server_name("::1").expect("ipv6"),
            ServerName::IpAddress(_)
        ));
        assert!(tls_server_name("bad name").is_err());
    }

    #[test]
    fn body_limit_is_enforced_while_reading_until_eof() {
        // A small custom limit is exercised through MAX_RESPONSE_BODY constant;
        // verify the check function logic with a reader that would exceed it.
        let (addr, handle) = spawn_once(|mut stream| {
            let _ = read_request(&mut stream);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
            let chunk = vec![b'x'; 64 * 1024];
            for _ in 0..140 {
                if stream.write_all(&chunk).is_err() {
                    break;
                }
            }
        });
        let res = request(&local_request("GET", format!("http://{addr}/")));
        assert!(matches!(res, Err(RuntimeError::Http(_))));
        let _ = handle.join();
    }

    #[test]
    fn private_loopback_link_local_and_metadata_targets_are_blocked_by_default() {
        for url in [
            "http://127.0.0.1:1/",
            "http://[::1]:1/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://0.0.0.0/",
            "http://224.0.0.1/",
            "http://[fc00::1]/",
            "http://[fe80::1]/",
            "http://[::ffff:127.0.0.1]/",
        ] {
            let req = HttpRequest {
                timeout_secs: 1,
                ..HttpRequest::new("GET", url)
            };
            let err = request(&req).expect_err("target must be rejected");
            assert!(
                matches!(err, RuntimeError::InvalidInput(_)),
                "unexpected error for {url}: {err}"
            );
        }
    }

    #[test]
    fn interim_1xx_responses_are_skipped_until_final_response() {
        let response = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec();
        let (addr, _rx) = spawn_responder(response);
        let resp =
            request(&local_request("GET", format!("http://{addr}/"))).expect("final response");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"ok");
        assert!(resp.header("link").is_none());

        // Interim head and final response can arrive in separate writes.
        let (addr, handle) = spawn_once(|mut stream| {
            let _ = read_request(&mut stream);
            let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            let _ = stream.flush();
            thread::sleep(Duration::from_millis(50));
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nyes");
            let _ = stream.flush();
        });
        let resp = request(&local_request("GET", format!("http://{addr}/")))
            .expect("final response after pause");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"yes");
        handle.join().expect("join");
    }

    #[test]
    fn too_many_interim_responses_and_101_are_rejected() {
        let mut response = Vec::new();
        for _ in 0..12 {
            response.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        response.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let (addr, _rx) = spawn_responder(response);
        let err =
            request(&local_request("GET", format!("http://{addr}/"))).expect_err("too many 1xx");
        assert!(matches!(err, RuntimeError::Http(_)));

        let (addr, _rx) = spawn_responder(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n".to_vec(),
        );
        let err = request(&local_request("GET", format!("http://{addr}/")))
            .expect_err("101 must not be returned as final");
        assert!(matches!(err, RuntimeError::Http(_)));
    }
}
