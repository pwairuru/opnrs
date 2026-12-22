//! Dynamic DNS update helpers.
//!
//! Two providers are supported:
//!
//! * RFC 2136 DNS UPDATE packets signed with TSIG (HMAC-SHA256 or
//!   HMAC-SHA512), built by [`build_rfc2136_update`]. Names are encoded in
//!   canonical lower-case wire form without compression. The MAC covers the
//!   DNS message without the TSIG RR (additional count excluding TSIG) followed
//!   by the RFC 2845 TSIG variables (key name, class ANY, TTL 0, algorithm
//!   name, 48-bit time signed, fudge, error, other length).
//! * HTTP update URLs built from a template by [`expand_http_update_url`]
//!   with `{hostname}`, `{address}`, `{username}` and `{password}`
//!   placeholders. Values are percent-encoded before substitution.
//!
//! TSIG secrets are never logged and are redacted from the `Debug` output of
//! [`Rfc2136Update`].

use std::fmt;
use std::net::IpAddr;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha512};

use crate::{Result, RuntimeError};

type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_SOA: u16 = 6;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_TYPE_TSIG: u16 = 250;
const DNS_CLASS_IN: u16 = 1;
const DNS_CLASS_ANY: u16 = 255;
const TSIG_FUDGE: u16 = 300;
const DNS_OPCODE_UPDATE: u16 = 5;

/// TSIG HMAC algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum TsigAlgorithm {
    /// HMAC-SHA256 (`hmac-sha256.`).
    #[default]
    #[serde(rename = "hmac-sha256", alias = "hmac_sha256", alias = "HMAC-SHA256")]
    HmacSha256,
    /// HMAC-SHA512 (`hmac-sha512.`).
    #[serde(rename = "hmac-sha512", alias = "hmac_sha512", alias = "HMAC-SHA512")]
    HmacSha512,
}

impl TsigAlgorithm {
    /// Canonical DNS algorithm name in presentation form.
    pub fn wire_name(self) -> &'static str {
        match self {
            TsigAlgorithm::HmacSha256 => "hmac-sha256.",
            TsigAlgorithm::HmacSha512 => "hmac-sha512.",
        }
    }
}

/// Record type for an RFC 2136 update.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum RecordType {
    /// IPv4 address record (TYPE 1).
    #[default]
    #[serde(rename = "A")]
    A,
    /// IPv6 address record (TYPE 28).
    #[serde(rename = "AAAA", alias = "Aaaa", alias = "aaaa")]
    Aaaa,
}

impl RecordType {
    fn dns_type(self) -> u16 {
        match self {
            RecordType::A => DNS_TYPE_A,
            RecordType::Aaaa => DNS_TYPE_AAAA,
        }
    }
}

/// Parameters for one RFC 2136 DNS UPDATE.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rfc2136Update {
    /// Zone name, for example `example.com` or `example.com.`.
    pub zone: String,
    /// Record owner name to update, for example `host.example.com`.
    pub record: String,
    /// Record type; defaults to [`RecordType::A`].
    #[serde(default)]
    pub record_type: RecordType,
    /// New address; its family must match `record_type`.
    pub address: IpAddr,
    /// Record TTL in seconds.
    pub ttl: u32,
    /// TSIG key name, for example `opnrs-key.`.
    pub key_name: String,
    /// Base64-encoded TSIG shared secret.
    pub key_secret_base64: String,
    /// TSIG HMAC algorithm.
    #[serde(default)]
    pub algorithm: TsigAlgorithm,
}

impl fmt::Debug for Rfc2136Update {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rfc2136Update")
            .field("zone", &self.zone)
            .field("record", &self.record)
            .field("record_type", &self.record_type)
            .field("address", &self.address)
            .field("ttl", &self.ttl)
            .field("key_name", &self.key_name)
            .field("key_secret_base64", &"<redacted>")
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

/// Encode a DNS name into canonical lower-case wire format without compression.
///
/// A single trailing dot is accepted and ignored; labels are 1 to 63 bytes of
/// ASCII letters, digits, hyphen or underscore, and the total wire length must
/// not exceed 255 bytes.
fn encode_name(name: &str, what: &str) -> Result<Vec<u8>> {
    if name.is_empty() || name.len() > 253 {
        return Err(RuntimeError::invalid(format!(
            "{what} must be between 1 and 253 characters"
        )));
    }
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() {
        return Err(RuntimeError::invalid(format!(
            "{what} must not be the root label"
        )));
    }
    let mut out = Vec::with_capacity(trimmed.len() + 2);
    for label in trimmed.split('.') {
        if label.is_empty() {
            return Err(RuntimeError::invalid(format!(
                "{what} contains an empty label"
            )));
        }
        if label.len() > 63 {
            return Err(RuntimeError::invalid(format!(
                "{what} contains a label longer than 63 bytes"
            )));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(RuntimeError::invalid(format!(
                "{what} contains an unsupported character"
            )));
        }
        out.push(label.len() as u8);
        out.extend(label.bytes().map(|b| b.to_ascii_lowercase()));
    }
    out.push(0);
    if out.len() > 255 {
        return Err(RuntimeError::invalid(format!(
            "{what} exceeds 255 bytes in wire format"
        )));
    }
    Ok(out)
}

fn decode_secret(encoded: &str) -> Result<Vec<u8>> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Err(RuntimeError::invalid("TSIG key secret must not be empty"));
    }
    let secret = STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .map_err(|_| RuntimeError::invalid("TSIG key secret is not valid base64"))?;
    if secret.is_empty() {
        return Err(RuntimeError::invalid("TSIG key secret must not be empty"));
    }
    Ok(secret)
}

fn compute_mac(algorithm: TsigAlgorithm, secret: &[u8], signed_data: &[u8]) -> Result<Vec<u8>> {
    match algorithm {
        TsigAlgorithm::HmacSha256 => {
            let mut mac = HmacSha256::new_from_slice(secret)
                .map_err(|_| RuntimeError::crypto("TSIG MAC initialization failed"))?;
            mac.update(signed_data);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        TsigAlgorithm::HmacSha512 => {
            let mut mac = HmacSha512::new_from_slice(secret)
                .map_err(|_| RuntimeError::crypto("TSIG MAC initialization failed"))?;
            mac.update(signed_data);
            Ok(mac.finalize().into_bytes().to_vec())
        }
    }
}

/// Build an RFC 2136 DNS UPDATE packet with a TSIG RR.
///
/// `msg_id` is the DNS transaction ID (also recorded as the TSIG original ID)
/// and `now_unix` is the signing time truncated to 48 bits.
///
/// Packet layout:
///
/// * Header: opcode UPDATE (5), QDCOUNT=1 (zone), ANCOUNT=0 (prerequisites),
///   NSCOUNT=1 (update), ARCOUNT=1 (TSIG).
/// * Zone section: `zone SOA IN`.
/// * Update section: `record A|AAAA IN ttl rdata`.
/// * Additional section: TSIG RR with algorithm name, time signed, fudge 300,
///   MAC, original ID, error 0 and empty other data.
pub fn build_rfc2136_update(update: &Rfc2136Update, msg_id: u16, now_unix: u64) -> Result<Vec<u8>> {
    let zone_wire = encode_name(&update.zone, "zone name")?;
    let record_wire = encode_name(&update.record, "record name")?;
    let key_wire = encode_name(&update.key_name, "TSIG key name")?;
    let alg_wire = encode_name(update.algorithm.wire_name(), "TSIG algorithm name")?;
    let secret = decode_secret(&update.key_secret_base64)?;

    let rdata: Vec<u8> = match (update.record_type, update.address) {
        (RecordType::A, IpAddr::V4(v4)) => v4.octets().to_vec(),
        (RecordType::Aaaa, IpAddr::V6(v6)) => v6.octets().to_vec(),
        _ => {
            return Err(RuntimeError::invalid(
                "DDNS record type does not match the address family",
            ))
        }
    };

    // Update RR.
    let mut update_rr = Vec::with_capacity(record_wire.len() + 10 + rdata.len());
    update_rr.extend_from_slice(&record_wire);
    update_rr.extend_from_slice(&update.record_type.dns_type().to_be_bytes());
    update_rr.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    update_rr.extend_from_slice(&update.ttl.to_be_bytes());
    update_rr.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    update_rr.extend_from_slice(&rdata);

    // Message without TSIG. ARCOUNT excludes the TSIG RR for MAC computation.
    let mut message = Vec::new();
    message.extend_from_slice(&msg_id.to_be_bytes());
    let flags: u16 = DNS_OPCODE_UPDATE << 11;
    message.extend_from_slice(&flags.to_be_bytes());
    message.extend_from_slice(&1u16.to_be_bytes()); // ZOCOUNT
    message.extend_from_slice(&0u16.to_be_bytes()); // PRCOUNT
    message.extend_from_slice(&1u16.to_be_bytes()); // UPCOUNT
    message.extend_from_slice(&0u16.to_be_bytes()); // ADCOUNT (without TSIG)
    message.extend_from_slice(&zone_wire);
    message.extend_from_slice(&DNS_TYPE_SOA.to_be_bytes());
    message.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    message.extend_from_slice(&update_rr);

    let time48 = now_unix & 0x0000_FFFF_FFFF_FFFF;
    let time_bytes = time48.to_be_bytes();
    let time_wire = &time_bytes[2..];

    // RFC 2845 TSIG variables (everything except the MAC itself).
    let mut variables = Vec::with_capacity(key_wire.len() + alg_wire.len() + 20);
    variables.extend_from_slice(&key_wire);
    variables.extend_from_slice(&DNS_CLASS_ANY.to_be_bytes());
    variables.extend_from_slice(&0u32.to_be_bytes()); // TTL
    variables.extend_from_slice(&alg_wire);
    variables.extend_from_slice(time_wire);
    variables.extend_from_slice(&TSIG_FUDGE.to_be_bytes());
    variables.extend_from_slice(&0u16.to_be_bytes()); // Error
    variables.extend_from_slice(&0u16.to_be_bytes()); // Other Len

    let mut signed_data = Vec::with_capacity(message.len() + variables.len());
    signed_data.extend_from_slice(&message);
    signed_data.extend_from_slice(&variables);
    let mac = compute_mac(update.algorithm, &secret, &signed_data)?;

    // TSIG RDATA.
    let mut tsig_rdata = Vec::with_capacity(alg_wire.len() + 6 + 2 + 2 + mac.len() + 6);
    tsig_rdata.extend_from_slice(&alg_wire);
    tsig_rdata.extend_from_slice(time_wire);
    tsig_rdata.extend_from_slice(&TSIG_FUDGE.to_be_bytes());
    tsig_rdata.extend_from_slice(&(mac.len() as u16).to_be_bytes());
    tsig_rdata.extend_from_slice(&mac);
    tsig_rdata.extend_from_slice(&msg_id.to_be_bytes()); // Original ID
    tsig_rdata.extend_from_slice(&0u16.to_be_bytes()); // Error
    tsig_rdata.extend_from_slice(&0u16.to_be_bytes()); // Other Len

    // Final header counts TSIG in ARCOUNT.
    let arcount_offset = 10;
    message[arcount_offset..arcount_offset + 2].copy_from_slice(&1u16.to_be_bytes());

    let mut packet = message;
    packet.extend_from_slice(&key_wire);
    packet.extend_from_slice(&DNS_TYPE_TSIG.to_be_bytes());
    packet.extend_from_slice(&DNS_CLASS_ANY.to_be_bytes());
    packet.extend_from_slice(&0u32.to_be_bytes()); // TTL
    packet.extend_from_slice(&(tsig_rdata.len() as u16).to_be_bytes());
    packet.extend_from_slice(&tsig_rdata);
    debug_assert!(packet.len() <= 65535);
    Ok(packet)
}

fn percent_encode_component(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn validate_expanded_url(url: &str, original_template_ok: bool) -> Result<()> {
    if !original_template_ok {
        return Err(RuntimeError::invalid("invalid DDNS URL template"));
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(RuntimeError::invalid(
            "expanded DDNS URL contains whitespace or control characters",
        ));
    }
    let lower = url.to_ascii_lowercase();
    let rest = if lower.starts_with("https://") {
        &url["https://".len()..]
    } else if lower.starts_with("http://") {
        &url["http://".len()..]
    } else {
        return Err(RuntimeError::invalid(
            "DDNS URL must use the http or https scheme",
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(RuntimeError::invalid("DDNS URL is missing a host"));
    }
    Ok(())
}

/// Expand an HTTP DDNS URL template.
///
/// Supported placeholders are `{hostname}`, `{address}`, `{username}` and
/// `{password}`. Each substituted value is percent-encoded (RFC 3986
/// unreserved characters are kept, everything else becomes `%XX`). Missing
/// username or password values substitute as an empty string. The template
/// must begin with `http://` or `https://`, contain no whitespace or control
/// characters, and use only known placeholders; unknown or unterminated
/// placeholders are rejected.
pub fn expand_http_update_url(
    template: &str,
    hostname: &str,
    address: &str,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<String> {
    if template.is_empty() {
        return Err(RuntimeError::invalid("DDNS URL template is empty"));
    }
    if template.len() > 8192 {
        return Err(RuntimeError::invalid("DDNS URL template is too long"));
    }
    if template
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(RuntimeError::invalid(
            "DDNS URL template contains whitespace or control characters",
        ));
    }
    let lower = template.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(RuntimeError::invalid(
            "DDNS URL template must start with http:// or https://",
        ));
    }

    let mut out = String::with_capacity(template.len() + 64);
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let Some(close_rel) = rest[open + 1..].find('}') else {
            return Err(RuntimeError::invalid(
                "unterminated placeholder in DDNS URL template",
            ));
        };
        let close = open + 1 + close_rel;
        let prefix = &rest[..open];
        if prefix.contains('}') {
            return Err(RuntimeError::invalid("unmatched '}' in DDNS URL template"));
        }
        out.push_str(prefix);
        let key = &rest[open + 1..close];
        let value = match key {
            "hostname" => hostname,
            "address" => address,
            "username" => username.unwrap_or(""),
            "password" => password.unwrap_or(""),
            _ => {
                return Err(RuntimeError::invalid(
                    "unknown placeholder in DDNS URL template (allowed: hostname, address, username, password)",
                ))
            }
        };
        out.push_str(&percent_encode_component(value));
        rest = &rest[close + 1..];
    }
    if rest.contains('}') {
        return Err(RuntimeError::invalid("unmatched '}' in DDNS URL template"));
    }
    out.push_str(rest);
    validate_expanded_url(&out, true)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const SECRET_B64: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="; // 32 bytes

    struct DecodedTsig {
        owner: String,
        rrtype: u16,
        class: u16,
        ttl: u32,
        algorithm: String,
        time_signed: u64,
        fudge: u16,
        mac: Vec<u8>,
        original_id: u16,
        error: u16,
        other_len: u16,
        tsig_rr_start: usize,
        end: usize,
    }

    struct DecodedUpdate {
        id: u16,
        flags: u16,
        qdcount: u16,
        ancount: u16,
        nscount: u16,
        arcount: u16,
        zone: String,
        zone_type: u16,
        zone_class: u16,
        owner: String,
        rrtype: u16,
        class: u16,
        ttl: u32,
        rdata: Vec<u8>,
        tsig: DecodedTsig,
    }

    fn read_name(buf: &[u8], pos: &mut usize) -> String {
        let mut labels = Vec::new();
        loop {
            let len = buf[*pos] as usize;
            *pos += 1;
            if len == 0 {
                break;
            }
            labels.push(String::from_utf8_lossy(&buf[*pos..*pos + len]).into_owned());
            *pos += len;
        }
        if labels.is_empty() {
            ".".to_string()
        } else {
            format!("{}.", labels.join("."))
        }
    }

    fn be16(buf: &[u8], pos: &mut usize) -> u16 {
        let v = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
        *pos += 2;
        v
    }

    fn be32(buf: &[u8], pos: &mut usize) -> u32 {
        let v = u32::from_be_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]);
        *pos += 4;
        v
    }

    fn decode(buf: &[u8]) -> DecodedUpdate {
        let mut pos = 0usize;
        let id = be16(buf, &mut pos);
        let flags = be16(buf, &mut pos);
        let qdcount = be16(buf, &mut pos);
        let ancount = be16(buf, &mut pos);
        let nscount = be16(buf, &mut pos);
        let arcount = be16(buf, &mut pos);

        let zone = read_name(buf, &mut pos);
        let zone_type = be16(buf, &mut pos);
        let zone_class = be16(buf, &mut pos);

        let owner = read_name(buf, &mut pos);
        let rrtype = be16(buf, &mut pos);
        let class = be16(buf, &mut pos);
        let ttl = be32(buf, &mut pos);
        let rdlen = be16(buf, &mut pos) as usize;
        let rdata = buf[pos..pos + rdlen].to_vec();
        pos += rdlen;

        let tsig_rr_start = pos;
        let tsig_owner = read_name(buf, &mut pos);
        let tsig_type = be16(buf, &mut pos);
        let tsig_class = be16(buf, &mut pos);
        let tsig_ttl = be32(buf, &mut pos);
        let tsig_rdlen = be16(buf, &mut pos) as usize;
        let rdata_end = pos + tsig_rdlen;
        let algorithm = read_name(buf, &mut pos);
        let mut time_bytes = [0u8; 8];
        time_bytes[2..].copy_from_slice(&buf[pos..pos + 6]);
        pos += 6;
        let time_signed = u64::from_be_bytes(time_bytes);
        let fudge = be16(buf, &mut pos);
        let mac_size = be16(buf, &mut pos) as usize;
        let mac = buf[pos..pos + mac_size].to_vec();
        pos += mac_size;
        let original_id = be16(buf, &mut pos);
        let error = be16(buf, &mut pos);
        let other_len = be16(buf, &mut pos);
        assert_eq!(pos, rdata_end, "TSIG RDLENGTH must match parsed fields");
        assert_eq!(buf.len(), rdata_end, "no trailing bytes allowed");

        DecodedUpdate {
            id,
            flags,
            qdcount,
            ancount,
            nscount,
            arcount,
            zone,
            zone_type,
            zone_class,
            owner,
            rrtype,
            class,
            ttl,
            rdata,
            tsig: DecodedTsig {
                owner: tsig_owner,
                rrtype: tsig_type,
                class: tsig_class,
                ttl: tsig_ttl,
                algorithm,
                time_signed,
                fudge,
                mac,
                original_id,
                error,
                other_len,
                tsig_rr_start,
                end: rdata_end,
            },
        }
    }

    fn recompute_mac(
        decoded: &DecodedUpdate,
        packet: &[u8],
        secret: &[u8],
        alg: TsigAlgorithm,
    ) -> Vec<u8> {
        let mut msg = packet[..decoded.tsig.tsig_rr_start].to_vec();
        // Signed message excludes TSIG from ARCOUNT.
        msg[10..12].copy_from_slice(&(decoded.arcount - 1).to_be_bytes());
        let mut data = msg;
        // key name, class, ttl
        data.extend_from_slice(&encode_name(&decoded.tsig.owner, "k").unwrap());
        data.extend_from_slice(&decoded.tsig.class.to_be_bytes());
        data.extend_from_slice(&decoded.tsig.ttl.to_be_bytes());
        data.extend_from_slice(&encode_name(&decoded.tsig.algorithm, "a").unwrap());
        data.extend_from_slice(&decoded.tsig.time_signed.to_be_bytes()[2..]);
        data.extend_from_slice(&decoded.tsig.fudge.to_be_bytes());
        data.extend_from_slice(&decoded.tsig.error.to_be_bytes());
        data.extend_from_slice(&decoded.tsig.other_len.to_be_bytes());
        compute_mac(alg, secret, &data).expect("mac")
    }

    fn sample_update() -> Rfc2136Update {
        Rfc2136Update {
            zone: "example.com.".to_string(),
            record: "host.example.com.".to_string(),
            record_type: RecordType::A,
            address: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
            ttl: 300,
            key_name: "opnrs-key.".to_string(),
            key_secret_base64: SECRET_B64.to_string(),
            algorithm: TsigAlgorithm::HmacSha256,
        }
    }

    #[test]
    fn a_record_packet_structure_and_mac() {
        let update = sample_update();
        let packet = build_rfc2136_update(&update, 0x1234, 1_700_000_000).expect("build");
        let d = decode(&packet);
        assert_eq!(d.id, 0x1234);
        assert_eq!(d.flags, 0x2800, "QR=0, opcode UPDATE=5");
        assert_eq!((d.qdcount, d.ancount, d.nscount, d.arcount), (1, 0, 1, 1));
        assert_eq!(d.zone, "example.com.");
        assert_eq!(d.zone_type, DNS_TYPE_SOA);
        assert_eq!(d.zone_class, DNS_CLASS_IN);
        assert_eq!(d.owner, "host.example.com.");
        assert_eq!(d.rrtype, DNS_TYPE_A);
        assert_eq!(d.class, DNS_CLASS_IN);
        assert_eq!(d.ttl, 300);
        assert_eq!(d.rdata, vec![203, 0, 113, 7]);

        let t = &d.tsig;
        assert_eq!(t.owner, "opnrs-key.");
        assert_eq!(t.rrtype, 250);
        assert_eq!(t.class, 255);
        assert_eq!(t.ttl, 0);
        assert_eq!(t.algorithm, "hmac-sha256.");
        assert_eq!(t.time_signed, 1_700_000_000);
        assert_eq!(t.fudge, 300);
        assert_eq!(t.mac.len(), 32);
        assert_eq!(t.original_id, 0x1234);
        assert_eq!(t.error, 0);
        assert_eq!(t.other_len, 0);

        let secret = decode_secret(SECRET_B64).expect("secret");
        let expected = recompute_mac(&d, &packet, &secret, TsigAlgorithm::HmacSha256);
        assert_eq!(t.mac, expected);
        assert_eq!(t.end, packet.len());
    }

    #[test]
    fn hmac_is_deterministic_for_fixed_id_and_time() {
        let update = sample_update();
        let a = build_rfc2136_update(&update, 42, 1_700_000_000).expect("a");
        let b = build_rfc2136_update(&update, 42, 1_700_000_000).expect("b");
        assert_eq!(a, b);

        let other_id = build_rfc2136_update(&update, 43, 1_700_000_000).expect("id");
        assert_ne!(a, other_id);
        let other_time = build_rfc2136_update(&update, 42, 1_700_000_001).expect("time");
        assert_ne!(a, other_time);
        let mut other_secret = update.clone();
        other_secret.key_secret_base64 =
            base64::engine::general_purpose::STANDARD.encode(b"another-secret-key-0123456789ab");
        let c = build_rfc2136_update(&other_secret, 42, 1_700_000_000).expect("secret");
        assert_ne!(a, c);
        // MAC differs when secret changes.
        assert_ne!(decode(&a).tsig.mac, decode(&c).tsig.mac);
    }

    #[test]
    fn aaaa_record_with_hmac_sha512() {
        let update = Rfc2136Update {
            zone: "example.org".into(),
            record: "v6.example.org".into(),
            record_type: RecordType::Aaaa,
            address: IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
            ttl: 600,
            key_name: "key.example.org.".into(),
            key_secret_base64: SECRET_B64.into(),
            algorithm: TsigAlgorithm::HmacSha512,
        };
        let packet = build_rfc2136_update(&update, 0xbeef, 1_800_000_000).expect("build");
        let d = decode(&packet);
        assert_eq!(d.zone, "example.org.");
        assert_eq!(d.owner, "v6.example.org.");
        assert_eq!(d.rrtype, 28);
        assert_eq!(d.ttl, 600);
        let expected_addr: Vec<u8> = "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets().to_vec();
        assert_eq!(d.rdata, expected_addr);
        assert_eq!(d.tsig.algorithm, "hmac-sha512.");
        assert_eq!(d.tsig.mac.len(), 64);
        let secret = decode_secret(SECRET_B64).expect("secret");
        assert_eq!(
            d.tsig.mac,
            recompute_mac(&d, &packet, &secret, TsigAlgorithm::HmacSha512)
        );
        // A different algorithm must not produce the same MAC.
        let sha256_update = Rfc2136Update {
            algorithm: TsigAlgorithm::HmacSha256,
            ..update
        };
        let p256 = build_rfc2136_update(&sha256_update, 0xbeef, 1_800_000_000).expect("build");
        assert_ne!(decode(&p256).tsig.mac, d.tsig.mac);
    }

    #[test]
    fn defaults_and_name_canonicalization() {
        assert_eq!(RecordType::default(), RecordType::A);
        assert_eq!(TsigAlgorithm::default(), TsigAlgorithm::HmacSha256);
        let mut update = sample_update();
        update.zone = "EXAMPLE.CoM".into();
        update.record = "HOST.Example.Com".into();
        update.key_name = "OPNRS-Key".into();
        let packet = build_rfc2136_update(&update, 1, 10).expect("build");
        let d = decode(&packet);
        assert_eq!(d.zone, "example.com.");
        assert_eq!(d.owner, "host.example.com.");
        assert_eq!(d.tsig.owner, "opnrs-key.");

        // Unpadded base64 is accepted.
        let unpadded = SECRET_B64.trim_end_matches('=');
        let mut u2 = sample_update();
        u2.key_secret_base64 = unpadded.to_string();
        assert_eq!(
            build_rfc2136_update(&u2, 1, 10).expect("unpadded"),
            packet_with(update.clone())
        );
    }

    fn packet_with(update: Rfc2136Update) -> Vec<u8> {
        build_rfc2136_update(&update, 1, 10).expect("build")
    }

    #[test]
    fn time_signed_is_truncated_to_48_bits() {
        let packet = build_rfc2136_update(&sample_update(), 7, u64::MAX).expect("build");
        let d = decode(&packet);
        assert_eq!(d.tsig.time_signed, 0x0000_FFFF_FFFF_FFFF);
    }

    #[test]
    fn invalid_names_and_secrets_are_rejected() {
        let mut bad_names = vec![
            "".to_string(),
            ".".to_string(),
            ".example.com".to_string(),
            "example..com".to_string(),
            "bad label.example.com".to_string(),
            "bad!name.example.com".to_string(),
            "éxample.com".to_string(),
            format!("{}.com", "a".repeat(64)),
        ];
        // 255 characters including dots: exceeds the 253 character name limit.
        bad_names.push(format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63)
        ));
        for name in bad_names {
            for field in 0..4 {
                let mut u = sample_update();
                match field {
                    0 => u.zone = name.clone(),
                    1 => u.record = name.clone(),
                    2 => u.key_name = name.clone(),
                    _ => u.zone = name.clone(),
                }
                assert!(
                    matches!(
                        build_rfc2136_update(&u, 1, 1),
                        Err(RuntimeError::InvalidInput(_))
                    ),
                    "name {name:?} field {field} should be rejected"
                );
            }
        }

        for secret in ["", "   ", "!!!!", "a", "===="] {
            let mut u = sample_update();
            u.key_secret_base64 = secret.to_string();
            let err = build_rfc2136_update(&u, 1, 1).expect_err("bad base64");
            assert!(matches!(err, RuntimeError::InvalidInput(_)));
            let msg = err.to_string();
            assert!(!msg.contains("MDEyMzQ1"));
        }

        // Address family mismatch.
        let mut u = sample_update();
        u.address = IpAddr::V6("2001:db8::1".parse().unwrap());
        assert!(matches!(
            build_rfc2136_update(&u, 1, 1),
            Err(RuntimeError::InvalidInput(_))
        ));
        let mut u = sample_update();
        u.record_type = RecordType::Aaaa;
        assert!(matches!(
            build_rfc2136_update(&u, 1, 1),
            Err(RuntimeError::InvalidInput(_))
        ));
    }

    #[test]
    fn debug_output_redacts_secret() {
        let update = sample_update();
        let text = format!("{update:?}");
        assert!(text.contains("<redacted>"));
        assert!(!text.contains(SECRET_B64));
        assert!(!text.contains("MDEyMzQ1"));
    }

    #[test]
    fn http_update_url_expansion_and_encoding() {
        let url = expand_http_update_url(
            "https://dns.example/nic/update?hostname={hostname}&myip={address}",
            "host.example.com",
            "2001:db8::1",
            None,
            None,
        )
        .expect("expand");
        assert_eq!(
            url,
            "https://dns.example/nic/update?hostname=host.example.com&myip=2001%3Adb8%3A%3A1"
        );

        let url = expand_http_update_url(
            "https://{username}:{password}@dns.example/update?host={hostname}&ip={address}",
            "fw.example.com",
            "203.0.113.9",
            Some("user@example.com"),
            Some("p@ss w:rd/&?=#"),
        )
        .expect("expand");
        assert_eq!(
            url,
            "https://user%40example.com:p%40ss%20w%3Ard%2F%26%3F%3D%23@dns.example/update?host=fw.example.com&ip=203.0.113.9"
        );

        // Missing credentials become empty strings.
        let url = expand_http_update_url(
            "https://{username}:{password}@dns.example/u?h={hostname}",
            "h.example",
            "192.0.2.1",
            None,
            None,
        )
        .expect("expand");
        assert_eq!(url, "https://:@dns.example/u?h=h.example");

        // Uppercase scheme is accepted.
        let url = expand_http_update_url(
            "HTTP://dns.example/update?h={hostname}",
            "h.example",
            "192.0.2.1",
            None,
            None,
        )
        .expect("expand");
        assert_eq!(url, "HTTP://dns.example/update?h=h.example");

        // Values with UTF-8 are percent-encoded per byte.
        let url = expand_http_update_url(
            "https://dns.example/u?h={hostname}",
            "héllo",
            "192.0.2.1",
            None,
            None,
        )
        .expect("expand");
        assert_eq!(url, "https://dns.example/u?h=h%C3%A9llo");
    }

    #[test]
    fn http_update_url_rejects_bad_templates() {
        let bad = [
            "",
            "ftp://dns.example/update?h={hostname}",
            "dns.example/update?h={hostname}",
            "https://",
            "https://dns.example/update?h={hostname",
            "https://dns.example/update?h={unknown}",
            "https://dns.example/update?h=}x{",
            "https://dns.example/up date?h={hostname}",
            "https://dns.example/update?h={hostname}\r\nX: 1",
            "https://dns.example/update?h={hostname}\n",
        ];
        for template in bad {
            let res = expand_http_update_url(template, "h.example", "192.0.2.1", None, None);
            assert!(res.is_err(), "template should be rejected: {template:?}");
        }
    }
}
