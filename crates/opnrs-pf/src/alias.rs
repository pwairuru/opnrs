//! Alias and schedule naming rules, entry validation helpers and lookup
//! helpers shared by validation and rendering.
//!
//! Alias names are restricted to `[A-Za-z][A-Za-z0-9_]{0,30}` and may not be
//! pf reserved words (checked case-insensitively). Interface names follow the
//! OpenBSD ifname grammar `[a-z][a-z0-9_]{0,14}`.

use crate::model::{Alias, AliasKind};
use ipnet::IpNet;
use std::net::IpAddr;

/// pf(4) keywords that must not be used as alias names.
const RESERVED_WORDS: &[&str] = &[
    "all",
    "any",
    "pass",
    "block",
    "match",
    "in",
    "out",
    "on",
    "proto",
    "from",
    "to",
    "port",
    "flags",
    "state",
    "keep",
    "quick",
    "log",
    "no-route",
    "self",
    "urpf-failed",
    "route",
    "rtable",
    "label",
    "nat",
    "rdr",
    "binat",
    "anchor",
    "table",
    // Additional pf keywords that would be ambiguous in generated files.
    "set",
    "load",
    "include",
    "scrub",
    "queue",
    "altq",
    "tag",
    "tagged",
    "tos",
    "once",
    "probability",
    "allow-opts",
    "no-df",
    "random-id",
    "max-mss",
    "min-ttl",
    "reassemble",
    "fragment",
    "synproxy",
    "modulate",
    "return",
    "drop",
    "inet",
    "inet6",
    "tcp",
    "udp",
    "icmp",
    "icmp6",
    "ip",
    "icmp-type",
    "divert",
    "divert-to",
    "divert-reply",
    "nat-to",
    "rdr-to",
    "route-to",
    "reply-to",
    "dup-to",
    "af-to",
    "binat-to",
    "max-pkt-rate",
    "egress",
    "received-on",
];

/// Whether `word` is a pf reserved word (case-insensitive).
pub fn is_pf_reserved_word(word: &str) -> bool {
    RESERVED_WORDS.iter().any(|w| w.eq_ignore_ascii_case(word))
}

/// Whether `name` matches `^[A-Za-z][A-Za-z0-9_]{0,30}$`.
pub fn is_valid_alias_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 31 {
        return false;
    }
    bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Whether `name` matches `^[A-Za-z][A-Za-z0-9_]{0,31}$`.
pub fn is_valid_schedule_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Whether `name` is a safe limiter name token for
/// `state limiter "name"` / `source limiter "name"`:
/// `^[A-Za-z][A-Za-z0-9_-]{0,30}$`.
pub fn is_valid_limiter_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 31 {
        return false;
    }
    bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
}

/// Whether `name` matches the OpenBSD interface name grammar
/// `^[a-z][a-z0-9_]{0,14}$`.
pub fn is_valid_interface_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 15 {
        return false;
    }
    bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

/// Parse a CIDR network. A `/prefix` is required; a bare IP address is
/// rejected.
pub(crate) fn parse_cidr(value: &str) -> Option<IpNet> {
    if !value.contains('/') {
        return None;
    }
    value.parse::<IpNet>().ok()
}

/// Validate a host alias entry: an IPv4/IPv6 literal or an RFC 1123 DNS name
/// (labels 1..=63 chars, total length <= 253, no whitespace, all-numeric final
/// label rejected).
pub fn is_valid_host_entry(entry: &str) -> bool {
    if entry.parse::<IpAddr>().is_ok() {
        return true;
    }
    is_valid_dns_name(entry)
}

fn is_valid_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return false;
    }
    let mut labels = name.split('.').peekable();
    while let Some(label) = labels.next() {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if labels.peek().is_none() && bytes.iter().all(u8::is_ascii_digit) {
            return false;
        }
    }
    true
}

/// Validate a network alias entry: valid IPv4/IPv6 CIDR.
pub fn is_valid_network_entry(entry: &str) -> bool {
    parse_cidr(entry).is_some()
}

/// Validate a port alias entry: a single port `1..=65535` or an inclusive
/// range `start:end` with `1 <= start <= end <= 65535`.
pub fn is_valid_port_entry(entry: &str) -> bool {
    if entry.is_empty() {
        return false;
    }
    match entry.split_once(':') {
        Some((start, end)) => {
            if end.contains(':') {
                return false;
            }
            match (parse_port_number(start), parse_port_number(end)) {
                (Some(s), Some(e)) => s >= 1 && e <= 65_535 && s <= e,
                _ => false,
            }
        }
        None => matches!(parse_port_number(entry), Some(p) if (1..=65_535).contains(&p)),
    }
}

fn parse_port_number(value: &str) -> Option<u32> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<u32>().ok()
}

/// Validate a URL alias entry: `http://` or `https://`, at most 512
/// characters, ASCII printable characters only, no whitespace, quotes, angle
/// brackets, backslash or backtick.
pub fn is_valid_url_entry(entry: &str) -> bool {
    if entry.len() > 512 {
        return false;
    }
    let rest = entry
        .strip_prefix("http://")
        .or_else(|| entry.strip_prefix("https://"));
    let Some(rest) = rest else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    entry.bytes().all(|b| {
        (0x21..=0x7e).contains(&b) && !matches!(b, b'"' | b'\'' | b'<' | b'>' | b'\\' | b'`')
    })
}

/// Find an alias by name using exact case, matching PF's case-sensitive table
/// names and validation.
pub(crate) fn find_alias<'a>(aliases: &'a [Alias], name: &str) -> Option<&'a Alias> {
    aliases.iter().find(|a| a.name == name)
}

/// Expand a port alias to the comma-separated entry list used inline in
/// rules (`{ 80, 443 }`). Returns `None` when the alias is missing, disabled
/// or not a port alias.
pub(crate) fn expand_port_alias(aliases: &[Alias], name: &str) -> Option<String> {
    let alias = find_alias(aliases, name)?;
    if !alias.enabled || alias.kind != AliasKind::Port {
        return None;
    }
    Some(alias.content.join(", "))
}

/// Render the `table` line for an alias, or `None` if the alias is disabled
/// or a port alias (ports are expanded inline and never become tables).
///
/// * Host/network aliases: `table <NAME> persist { a, b }` (empty content
///   falls back to a persist-only table).
/// * URL aliases: `table <NAME> persist` (content is consumed by an external
///   updater).
pub(crate) fn alias_table_line(alias: &Alias) -> Option<String> {
    if !alias.enabled || alias.kind == AliasKind::Port {
        return None;
    }
    match alias.kind {
        AliasKind::Url | AliasKind::GeoIp => Some(format!("table <{}> persist", alias.name)),
        AliasKind::Host | AliasKind::Network => {
            if alias.content.is_empty() {
                Some(format!("table <{}> persist", alias.name))
            } else {
                Some(format!(
                    "table <{}> persist {{ {} }}",
                    alias.name,
                    alias.content.join(", ")
                ))
            }
        }
        AliasKind::Port => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_name_grammar() {
        assert!(is_valid_limiter_name("web"));
        assert!(is_valid_limiter_name("dns-server"));
        assert!(is_valid_limiter_name("A_b-1"));
        assert!(!is_valid_limiter_name(""));
        assert!(!is_valid_limiter_name("1web"));
        assert!(!is_valid_limiter_name("web limiter"));
        assert!(!is_valid_limiter_name("web\"x"));
        assert!(!is_valid_limiter_name(&format!("a{}", "b".repeat(31))));
    }

    #[test]
    fn interface_name_grammar() {
        assert!(is_valid_interface_name("em0"));
        assert!(is_valid_interface_name("a"));
        assert!(is_valid_interface_name("abcdefghijklmno"));
        assert!(!is_valid_interface_name("abcdefghijklmnop"));
        assert!(!is_valid_interface_name("Em0"));
        assert!(!is_valid_interface_name("em-0"));
        assert!(!is_valid_interface_name(""));
        assert!(!is_valid_interface_name("0em"));
    }

    #[test]
    fn alias_name_grammar_and_reserved_words() {
        assert!(is_valid_alias_name("A"));
        assert!(is_valid_alias_name("LAN_NET"));
        assert!(!is_valid_alias_name("1abc"));
        assert!(!is_valid_alias_name("a-b"));
        assert!(is_pf_reserved_word("pass"));
        assert!(is_pf_reserved_word("PaSs"));
        assert!(!is_pf_reserved_word("passwd"));
    }

    #[test]
    fn cidr_parser_requires_slash() {
        assert!(parse_cidr("10.0.0.0/24").is_some());
        assert!(parse_cidr("10.0.0.1").is_none());
        assert!(parse_cidr("10.0.0.0/33").is_none());
    }

    #[test]
    fn alias_table_line_respects_enabled_and_kind() {
        let mut a = Alias {
            name: "LAN_NET".into(),
            kind: AliasKind::Network,
            content: vec!["10.0.0.0/24".into()],
            ..Alias::default()
        };
        assert_eq!(
            alias_table_line(&a).as_deref(),
            Some("table <LAN_NET> persist { 10.0.0.0/24 }")
        );
        a.enabled = false;
        assert!(alias_table_line(&a).is_none());
        let ports = Alias {
            name: "P".into(),
            kind: AliasKind::Port,
            content: vec!["80".into()],
            ..Alias::default()
        };
        assert!(alias_table_line(&ports).is_none());
        let urls = Alias {
            name: "U".into(),
            kind: AliasKind::Url,
            content: vec!["https://example.com/x".into()],
            ..Alias::default()
        };
        assert_eq!(
            alias_table_line(&urls).as_deref(),
            Some("table <U> persist")
        );
    }
}
