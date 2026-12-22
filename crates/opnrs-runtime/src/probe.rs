//! Lightweight reachability probes.
//!
//! Only TCP is provided here. ICMP and DNS checks are intentionally left to the
//! daemon so that this crate stays free of raw sockets and platform-specific
//! privileges.

use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// Attempt a TCP connection to `addr`, returning `true` only if it succeeds
/// before `timeout` elapses.
///
/// A zero timeout returns `false` immediately. The probe performs no reads or
/// writes and drops the connection right after the handshake. Failures are
/// logged at debug level with the address and error kind only.
pub fn tcp_probe(addr: SocketAddr, timeout: Duration) -> bool {
    if timeout.is_zero() {
        tracing::debug!(%addr, "tcp probe skipped: zero timeout");
        return false;
    }
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(stream) => {
            let _ = stream.set_nodelay(true);
            tracing::debug!(%addr, "tcp probe succeeded");
            true
        }
        Err(err) => {
            tracing::debug!(%addr, error_kind = ?err.kind(), "tcp probe failed");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn probe_succeeds_against_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = std::thread::spawn(move || {
            let _ = listener.accept();
        });
        assert!(tcp_probe(addr, Duration::from_secs(2)));
        handle.join().expect("join");
    }

    #[test]
    fn probe_fails_against_closed_port() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        assert!(!tcp_probe(addr, Duration::from_millis(500)));
    }

    #[test]
    fn zero_timeout_returns_false() {
        let addr: SocketAddr = "127.0.0.1:9".parse().expect("addr");
        assert!(!tcp_probe(addr, Duration::ZERO));
    }

    #[test]
    fn probe_works_with_ipv6_loopback_when_available() {
        let Ok(listener) = TcpListener::bind("[::1]:0") else {
            return;
        };
        let addr = listener.local_addr().expect("addr");
        let handle = std::thread::spawn(move || {
            let _ = listener.accept();
        });
        assert!(tcp_probe(addr, Duration::from_secs(2)));
        handle.join().expect("join");
    }
}
