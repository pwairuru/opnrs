//! Shared validation and formatting helpers used by the service models.

use ipnet::IpNet;
use opnrs_core::validation::ValidationReport;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// OpenBSD interface name: `^[a-z][a-z0-9_]{0,14}$`.
pub(crate) fn valid_ifname(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 15 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

/// Single RFC 1123 DNS label: 1..=63 chars, alphanumeric/hyphen,
/// not starting or ending with a hyphen.
pub(crate) fn valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

/// DNS name made of dot-separated RFC 1123 labels, 1..=253 chars,
/// no leading or trailing dot.
pub(crate) fn valid_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    name.split('.').all(valid_dns_label)
}

/// Routable/usable IPv4 for gateways, DNS servers and NTP servers:
/// rejects unspecified, loopback, link-local, multicast and broadcast.
pub(crate) fn valid_unicast_ipv4(addr: Ipv4Addr) -> bool {
    !(addr.is_unspecified()
        || addr.is_loopback()
        || addr.is_link_local()
        || addr.is_multicast()
        || addr.is_broadcast())
}

/// Router ID / BGP-style unicast IPv4: loopback is allowed, but
/// unspecified, multicast and broadcast are rejected.
pub(crate) fn valid_router_id(addr: Ipv4Addr) -> bool {
    !(addr.is_unspecified() || addr.is_multicast() || addr.is_broadcast())
}

/// Unicast IP address usable as a listener/forwarder/resolver server:
/// loopback is allowed, unspecified and multicast are rejected.
pub(crate) fn valid_usable_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => !(v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()),
        IpAddr::V6(v6) => valid_usable_ipv6(v6),
    }
}

/// Unicast IPv6 usable for DNS/RDNSS servers: rejects `::` and `ff00::/8`.
pub(crate) fn valid_usable_ipv6(addr: Ipv6Addr) -> bool {
    !(addr.is_unspecified() || addr.is_multicast())
}

/// IPv4 address usable as an A record value: rejects unspecified, multicast
/// and broadcast.
pub(crate) fn valid_a_record(addr: Ipv4Addr) -> bool {
    !(addr.is_unspecified() || addr.is_multicast() || addr.is_broadcast())
}

/// Description fields: at most 128 characters and no control characters.
pub(crate) fn valid_description(desc: &str) -> bool {
    desc.chars().count() <= 128 && !desc.chars().any(|c| c.is_control())
}

/// Secret token safe to emit inside a double-quoted daemon config or command
/// argument: 1..=128 visible ASCII characters without whitespace, control
/// characters, quotes, backslash, comment markers or semicolons.
pub(crate) fn valid_secret_token(value: &str) -> bool {
    let len = value.chars().count();
    (1..=128).contains(&len)
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'\\' | b'#' | b';'))
}

/// Shared secret/token with a minimum length of 16 characters. Used for HA
/// peer tokens, CARP passphrases and IPsec RADIUS secrets; shorter values are
/// too easy to brute-force.
pub(crate) fn valid_shared_secret(value: &str) -> bool {
    value.chars().count() >= 16 && valid_secret_token(value)
}

/// Safe identifier used for handles, authority names and profiles:
/// `^[A-Za-z0-9][A-Za-z0-9._-]*$` capped at `max_len` characters.
pub(crate) fn valid_safe_identifier(value: &str, max_len: usize) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= max_len
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Safe absolute path: starts with `/`, 2..=255 characters, no control or
/// whitespace, no quotes/comment/shell metacharacters, no `.`/`..` components
/// and no `..` substring. Renderers still escape paths when quoting them.
pub(crate) fn valid_abs_path(path: &str) -> bool {
    if !path.starts_with('/') || path.len() < 2 || path.len() > 255 || path.ends_with('/') {
        return false;
    }
    if path.contains("..") {
        return false;
    }
    if path.bytes().any(|b| {
        !(0x21..=0x7e).contains(&b)
            || matches!(
                b,
                b'"' | b'\'' | b'\\' | b'#' | b';' | b'{' | b'}' | b'`' | b'|' | b'<' | b'>'
            )
    }) {
        return false;
    }
    path.split('/')
        .skip(1)
        .all(|component| !component.is_empty() && component != "." && component != "..")
}

/// Return true when `path` is a safe absolute path located at or below one of
/// the managed `roots` (for example `/etc/opnrs`). Root boundaries are exact,
/// so `/etc/opnrs-evil` is not accepted for `/etc/opnrs`.
pub(crate) fn valid_managed_path(path: &str, roots: &[&str]) -> bool {
    if !valid_abs_path(path) {
        return false;
    }
    roots.iter().any(|root| {
        let root = root.trim_end_matches('/');
        !root.is_empty() && (path == root || path.starts_with(&format!("{root}/")))
    })
}

fn valid_port_digits(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && matches!(port.parse::<u16>(), Ok(p) if p != 0)
}

/// Safe `http://` or `https://` URL: ASCII graphic characters without quotes,
/// whitespace or shell metacharacters, plus a syntactically valid host and
/// optional port. Used for API URLs, update URLs, webhook URLs and redirects.
pub(crate) fn valid_url_http(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    if rest.is_empty() || url.len() > 512 {
        return false;
    }
    if url.bytes().any(|b| {
        !(0x21..=0x7e).contains(&b)
            || matches!(
                b,
                b'"' | b'\'' | b'\\' | b'<' | b'>' | b'`' | b'^' | b'{' | b'|' | b'}'
            )
    }) {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return false;
    }
    let host_port = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    if host_port.is_empty() {
        return false;
    }
    if let Some(after_bracket) = host_port.strip_prefix('[') {
        let Some((inner, tail)) = after_bracket.split_once(']') else {
            return false;
        };
        if inner.parse::<Ipv6Addr>().is_err() {
            return false;
        }
        if tail.is_empty() {
            return true;
        }
        let Some(port_str) = tail.strip_prefix(':') else {
            return false;
        };
        return valid_port_digits(port_str);
    }
    match host_port.rsplit_once(':') {
        Some((host, port_str)) => {
            if host.contains(':') {
                return false;
            }
            valid_port_digits(port_str)
                && (host.parse::<Ipv4Addr>().is_ok() || valid_dns_name(host))
        }
        None => host_port.parse::<Ipv4Addr>().is_ok() || valid_dns_name(host_port),
    }
}

/// Validate an OpenBSD pseudo-device name such as `pfsync0`, `carp1` or
/// `pflow0`: exact prefix followed by one or more ASCII digits.
pub(crate) fn valid_prefixed_device(name: &str, prefix: &str) -> bool {
    match name.strip_prefix(prefix) {
        Some(digits) => !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

/// Escape a value for inclusion inside a double-quoted config string.
pub(crate) fn escape_quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

/// IPv4 netmask for a prefix length (never panics for bits > 32 or 0).
pub(crate) fn ipv4_mask(bits: u8) -> Ipv4Addr {
    let raw = if bits == 0 {
        0
    } else if bits >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - bits)
    };
    Ipv4Addr::from(raw)
}

/// Network and broadcast addresses for `subnet`/`bits`.
pub(crate) fn subnet_bounds(subnet: Ipv4Addr, bits: u8) -> (Ipv4Addr, Ipv4Addr) {
    let mask = u32::from(ipv4_mask(bits));
    let raw = u32::from(subnet);
    let network = raw & mask;
    let broadcast = network | !mask;
    (Ipv4Addr::from(network), Ipv4Addr::from(broadcast))
}

/// CIDR string preserving the stored address (e.g. `10.0.0.1/24`).
pub(crate) fn cidr_with_addr(net: &IpNet) -> String {
    format!("{}/{}", net.addr(), net.prefix_len())
}

/// CIDR string using the network address (host bits cleared).
pub(crate) fn cidr_network(net: &IpNet) -> String {
    let truncated = net.trunc();
    format!("{}/{}", truncated.addr(), truncated.prefix_len())
}

/// Log a compact summary of a service validation report.
///
/// Clean reports emit nothing. When errors or warnings are present this emits
/// one `warn` event with the service name, error and warning counts, and up
/// to eight dotted issue paths paired with their codes. Issue messages are
/// omitted because they can contain user-supplied configuration values, and
/// the configuration itself is never logged.
pub(crate) fn log_validation(service: &str, report: &ValidationReport) {
    let errors = report.error_count();
    let warnings = report.warning_count();
    if errors == 0 && warnings == 0 {
        return;
    }

    const MAX_ISSUES: usize = 8;
    let mut summary = String::new();
    for (index, issue) in report.issues().iter().take(MAX_ISSUES).enumerate() {
        if index > 0 {
            summary.push_str(", ");
        }
        let _ = write!(summary, "{} [{}]", issue.path, issue.code);
    }
    let remaining = report.issues().len().saturating_sub(MAX_ISSUES);
    if remaining > 0 {
        let _ = write!(summary, ", +{remaining} more");
    }

    if errors > 0 {
        tracing::warn!(
            service = service,
            errors = errors,
            warnings = warnings,
            issues = %summary,
            "service configuration validation failed"
        );
    } else {
        tracing::warn!(
            service = service,
            warnings = warnings,
            issues = %summary,
            "service configuration validation produced warnings"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ifname_rules() {
        assert!(valid_ifname("em0"));
        assert!(valid_ifname("wg0"));
        assert!(valid_ifname("a"));
        assert!(valid_ifname("a23456789012345"));
        assert!(!valid_ifname("a234567890123456"));
        assert!(!valid_ifname(""));
        assert!(!valid_ifname("Em0"));
        assert!(!valid_ifname("0em0"));
        assert!(!valid_ifname("em-0"));
        assert!(!valid_ifname("em0.10"));
    }

    #[test]
    fn dns_name_rules() {
        assert!(valid_dns_name("example.org"));
        assert!(valid_dns_name("a.b-c.d1"));
        assert!(!valid_dns_name(""));
        assert!(!valid_dns_name(".example.org"));
        assert!(!valid_dns_name("example.org."));
        assert!(!valid_dns_name("a..b"));
        assert!(!valid_dns_name("-a.b"));
        assert!(!valid_dns_label("a_b"));
        let long_label = "a".repeat(64);
        assert!(!valid_dns_name(&long_label));
        let max_name = format!("{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63));
        assert!(max_name.len() <= 253);
        assert!(valid_dns_name(&max_name));
    }

    #[test]
    fn ip_helpers() {
        assert!(valid_unicast_ipv4(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!valid_unicast_ipv4(Ipv4Addr::UNSPECIFIED));
        assert!(!valid_unicast_ipv4(Ipv4Addr::LOCALHOST));
        assert!(!valid_unicast_ipv4(Ipv4Addr::new(169, 254, 0, 1)));
        assert!(!valid_unicast_ipv4(Ipv4Addr::new(224, 0, 0, 1)));
        assert!(!valid_unicast_ipv4(Ipv4Addr::BROADCAST));
        assert!(valid_router_id(Ipv4Addr::LOCALHOST));
        assert!(valid_router_id(Ipv4Addr::new(192, 0, 2, 1)));
        assert!(!valid_router_id(Ipv4Addr::UNSPECIFIED));
        assert!(!valid_router_id(Ipv4Addr::BROADCAST));
        assert!(valid_usable_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(valid_usable_ip("::1".parse().unwrap()));
        assert!(!valid_usable_ip("::".parse().unwrap()));
        assert!(!valid_usable_ip("ff02::1".parse().unwrap()));
        assert!(!valid_usable_ipv6("::".parse().unwrap()));
        assert!(valid_a_record(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!valid_a_record(Ipv4Addr::BROADCAST));
    }

    #[test]
    fn description_and_masks() {
        assert!(valid_description(""));
        assert!(valid_description(&"x".repeat(128)));
        assert!(!valid_description(&"x".repeat(129)));
        assert!(!valid_description("a\tb"));
        assert_eq!(ipv4_mask(0), Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(ipv4_mask(24), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(ipv4_mask(32), Ipv4Addr::new(255, 255, 255, 255));
        assert_eq!(ipv4_mask(200), Ipv4Addr::new(255, 255, 255, 255));
        assert_eq!(
            subnet_bounds(Ipv4Addr::new(192, 168, 1, 0), 24),
            (
                Ipv4Addr::new(192, 168, 1, 0),
                Ipv4Addr::new(192, 168, 1, 255)
            )
        );
        assert_eq!(escape_quoted("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }

    #[test]
    fn cidr_formatting() {
        let net: IpNet = "10.0.0.1/24".parse().unwrap();
        assert_eq!(cidr_with_addr(&net), "10.0.0.1/24");
        assert_eq!(cidr_network(&net), "10.0.0.0/24");
        let v6: IpNet = "2001:db8::1/64".parse().unwrap();
        assert_eq!(cidr_with_addr(&v6), "2001:db8::1/64");
        assert_eq!(cidr_network(&v6), "2001:db8::/64");
    }

    #[test]
    fn new_shared_validators() {
        assert!(valid_secret_token("s3cret-Token_2026!"));
        assert!(valid_shared_secret("shared-secret-2026"));
        assert!(!valid_shared_secret("short-secret"));
        assert!(!valid_shared_secret(""));
        assert!(!valid_secret_token(""));
        assert!(!valid_secret_token("has space"));
        assert!(!valid_secret_token("line\nbreak"));
        assert!(!valid_secret_token("quote\""));
        assert!(!valid_secret_token("semi;colon"));

        assert!(valid_safe_identifier("example.com-ecdsa", 64));
        assert!(!valid_safe_identifier("", 64));
        assert!(!valid_safe_identifier("-bad", 64));
        assert!(!valid_safe_identifier("bad/name", 64));
        assert!(!valid_safe_identifier(&"a".repeat(65), 64));

        assert!(valid_abs_path("/etc/ssl/private/example.com.key"));
        assert!(valid_abs_path("/var/www/acme"));
        assert!(!valid_abs_path("/"));
        assert!(!valid_abs_path("relative/path"));
        assert!(!valid_abs_path("/etc/../key"));
        assert!(!valid_abs_path("/etc//key"));
        assert!(!valid_abs_path("/etc/key/"));
        assert!(!valid_abs_path("/etc/bad path"));
        assert!(!valid_abs_path("/etc/key\n"));

        assert!(valid_url_http(
            "https://acme-v02.api.letsencrypt.org/directory"
        ));
        assert!(valid_url_http("http://127.0.0.1:14000/dir"));
        assert!(valid_url_http("https://[2001:db8::1]:8443/acme?x=1"));
        assert!(!valid_url_http("ftp://example.test/dir"));
        assert!(!valid_url_http("https://"));
        assert!(!valid_url_http("https://example.test:0/"));
        assert!(!valid_url_http("https://bad host/"));
        assert!(!valid_url_http("https://example.test/bad\"quote"));

        assert!(valid_managed_path(
            "/etc/opnrs/acme/key.pem",
            &["/etc/opnrs"]
        ));
        assert!(valid_managed_path("/etc/opnrs", &["/etc/opnrs"]));
        assert!(valid_managed_path("/var/www/acme", &["/var/www/acme"]));
        assert!(!valid_managed_path(
            "/etc/opnrs-evil/key.pem",
            &["/etc/opnrs"]
        ));
        assert!(!valid_managed_path(
            "/etc/passwd",
            &["/etc/opnrs", "/etc/acme"]
        ));
        assert!(!valid_managed_path("relative/key", &["/etc/opnrs"]));
        assert!(!valid_managed_path("/etc/opnrs/../passwd", &["/etc/opnrs"]));

        assert!(valid_prefixed_device("pfsync0", "pfsync"));
        assert!(valid_prefixed_device("carp12", "carp"));
        assert!(!valid_prefixed_device("carp", "carp"));
        assert!(!valid_prefixed_device("carpX", "carp"));
    }
}
