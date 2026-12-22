//! Shared TCP connection and deadline helpers used by the HTTP and SMTP clients.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::{Result, RuntimeError};

/// Timeout used when a caller passes `0` seconds.
pub(crate) const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// Resolve a caller supplied timeout, mapping `0` to the default.
pub(crate) fn effective_timeout(secs: u64) -> Duration {
    Duration::from_secs(if secs == 0 {
        DEFAULT_TIMEOUT_SECS
    } else {
        secs
    })
}

pub(crate) fn is_timeout_kind(kind: ErrorKind) -> bool {
    matches!(kind, ErrorKind::TimedOut | ErrorKind::WouldBlock)
}

/// Map an I/O error to a runtime error, collapsing timeout kinds.
pub(crate) fn map_io_error(context: &str, err: std::io::Error) -> RuntimeError {
    if is_timeout_kind(err.kind()) {
        RuntimeError::Timeout(format!("{context} timed out"))
    } else {
        RuntimeError::Io(err)
    }
}

/// Remaining time before `deadline`, or a timeout error when it has passed.
pub(crate) fn remaining(deadline: Instant, context: &str) -> Result<Duration> {
    let now = Instant::now();
    if now >= deadline {
        return Err(RuntimeError::Timeout(format!("{context} timed out")));
    }
    Ok(deadline - now)
}

fn is_ipv4_disallowed(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || octets[0] == 0
        || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
}

fn is_ipv6_link_local(ip: std::net::Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

fn is_ipv6_unique_local(ip: std::net::Ipv6Addr) -> bool {
    (ip.octets()[0] & 0xfe) == 0xfc
}

fn is_ipv6_disallowed(ip: std::net::Ipv6Addr) -> bool {
    let segments = ip.segments();
    if segments[..6] == [0, 0, 0, 0, 0, 0xffff] || segments[..6] == [0, 0, 0, 0, 0, 0] {
        let octets = ip.octets();
        return is_ipv4_disallowed(Ipv4Addr::new(
            octets[12], octets[13], octets[14], octets[15],
        ));
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_ipv6_link_local(ip)
        || is_ipv6_unique_local(ip)
}

/// Return true when `ip` is loopback, private, link-local, unspecified,
/// multicast or otherwise unsuitable for an outbound request by default.
pub(crate) fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_ipv4_disallowed(v4),
        IpAddr::V6(v6) => is_ipv6_disallowed(v6),
    }
}

/// Resolve `host:port` without exceeding `deadline`.
///
/// The blocking system resolver is run on a helper thread and awaited with the
/// remaining request budget, so a slow DNS lookup cannot outlive the deadline.
fn resolve_with_deadline(
    host: &str,
    port: u16,
    deadline: Instant,
    context: &str,
) -> Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let (tx, rx) = mpsc::channel();
    let host_owned = host.to_string();
    thread::Builder::new()
        .name("opnrs-dns".to_string())
        .spawn(move || {
            let result = (host_owned.as_str(), port)
                .to_socket_addrs()
                .map(|addrs| addrs.collect::<Vec<_>>());
            let _ = tx.send(result);
        })
        .map_err(|e| RuntimeError::Http(format!("failed to start host resolver: {e}")))?;

    let left = remaining(deadline, context)?;
    match rx.recv_timeout(left) {
        Ok(Ok(addrs)) => Ok(addrs),
        Ok(Err(e)) => Err(RuntimeError::Http(format!(
            "failed to resolve host `{host}`: {e}"
        ))),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            Err(RuntimeError::Timeout(format!("{context} timed out")))
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(RuntimeError::Http(format!(
            "failed to resolve host `{host}`"
        ))),
    }
}

/// Resolve `host:port` and connect to the first reachable address before `deadline`.
///
/// When `allow_private` is false, loopback, private, link-local, unspecified and
/// multicast addresses are rejected after resolution and before connecting.
/// `context` is used in timeout messages and must not contain secrets.
pub(crate) fn connect_with_deadline(
    host: &str,
    port: u16,
    deadline: Instant,
    context: &str,
    allow_private: bool,
) -> Result<TcpStream> {
    let addrs = resolve_with_deadline(host, port, deadline, context)?;
    if addrs.is_empty() {
        return Err(RuntimeError::Http(format!(
            "no addresses found for host `{host}`"
        )));
    }
    if !allow_private {
        if let Some(addr) = addrs.iter().find(|addr| is_disallowed_ip(addr.ip())) {
            return Err(RuntimeError::invalid(format!(
                "refusing to connect to disallowed address {}",
                addr.ip()
            )));
        }
    }

    let mut last_err: Option<std::io::Error> = None;
    for addr in addrs {
        let left = remaining(deadline, context)?;
        match TcpStream::connect_timeout(&addr, left) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(e) => {
                if is_timeout_kind(e.kind()) {
                    return Err(RuntimeError::Timeout(format!("{context} timed out")));
                }
                last_err = Some(e);
            }
        }
    }
    Err(RuntimeError::Io(last_err.unwrap_or_else(|| {
        std::io::Error::other("connection failed")
    })))
}

/// Apply the remaining time before `deadline` as the socket read/write timeout.
pub(crate) fn apply_timeout(stream: &TcpStream, deadline: Instant, context: &str) -> Result<()> {
    let left = remaining(deadline, context)?;
    stream
        .set_read_timeout(Some(left))
        .map_err(|e| map_io_error(context, e))?;
    stream
        .set_write_timeout(Some(left))
        .map_err(|e| map_io_error(context, e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn disallowed_ip_classification() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "100.64.0.1",
            "::1",
            "::",
            "ff02::1",
            "fe80::1",
            "fc00::1",
            "fd12::1",
            "::ffff:127.0.0.1",
            "::ffff:10.1.2.3",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(is_disallowed_ip(ip), "should reject {ip}");
        }
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(!is_disallowed_ip(ip), "should allow {ip}");
        }
        assert!(!is_disallowed_ip(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888
        ))));
    }

    #[test]
    fn expired_deadline_fails_before_dns_or_connect() {
        let deadline = Instant::now();
        let err = resolve_with_deadline("example.com", 80, deadline, "HTTP request")
            .expect_err("expired resolve");
        assert!(matches!(err, RuntimeError::Timeout(_)), "unexpected: {err}");

        let deadline = Instant::now();
        let err = connect_with_deadline("127.0.0.1", 80, deadline, "HTTP request", true)
            .expect_err("expired connect");
        assert!(matches!(err, RuntimeError::Timeout(_)), "unexpected: {err}");
    }

    #[test]
    fn private_targets_are_rejected_without_opt_in() {
        let deadline = Instant::now() + Duration::from_secs(2);
        let err = connect_with_deadline("127.0.0.1", 1, deadline, "HTTP request", false)
            .expect_err("loopback should be blocked");
        assert!(
            matches!(err, RuntimeError::InvalidInput(_)),
            "unexpected: {err}"
        );
    }
}
