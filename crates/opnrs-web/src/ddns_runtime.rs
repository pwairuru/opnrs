//! Dynamic DNS update runner (DynDNS2, HTTP templates and RFC 2136 + TSIG).

use crate::state::AppState;
use base64::Engine;
use opnrs_core::AuditOutcome;
use opnrs_runtime::{HttpRequest, Rfc2136Update};
use opnrs_services::ddns::{DdnsConfig, DdnsProvider, DdnsService, HttpMethod, TsigAlgorithm};
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

/// Default HTTP endpoint used to discover the WAN address when no explicit
/// address is supplied.
pub const DEFAULT_IP_URL: &str = "https://api.ipify.org";

fn basic_auth(user: &str, pass: &str) -> String {
    let raw = format!("{user}:{pass}");
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(raw.as_bytes())
    )
}

/// Discover the current public/WAN address using a plain-text HTTP echo URL.
pub fn detect_public_ip(url: &str) -> Result<IpAddr, String> {
    let req = HttpRequest {
        method: "GET".into(),
        url: url.to_string(),
        headers: vec![("User-Agent".into(), "opnrs-ddns/1".into())],
        body: None,
        timeout_secs: 10,
        insecure_skip_tls_verify: false,
        allow_private: false,
    };
    let resp = opnrs_runtime::request(&req).map_err(|e| format!("IP discovery failed: {e}"))?;
    if !(200..300).contains(&resp.status) {
        return Err(format!("IP discovery returned HTTP {}", resp.status));
    }
    let text = String::from_utf8_lossy(&resp.body);
    text.trim()
        .parse::<IpAddr>()
        .map_err(|_| "IP discovery response is not an IP address".to_string())
}

fn update_http(
    service: &DdnsService,
    provider: &DdnsProvider,
    ip: IpAddr,
    allow_private: bool,
) -> Result<String, String> {
    match provider {
        DdnsProvider::DynDns2 {
            server,
            hostname,
            username,
            password,
        } => {
            let base = if server.starts_with("http://") || server.starts_with("https://") {
                server.trim_end_matches('/').to_string()
            } else {
                format!("https://{}", server.trim_end_matches('/'))
            };
            let endpoint = if base.ends_with("/nic/update") {
                base
            } else {
                format!("{base}/nic/update")
            };
            let url = format!(
                "{}?hostname={}&myip={}",
                endpoint,
                urlencoding_encode(hostname),
                urlencoding_encode(&ip.to_string())
            );
            let req = HttpRequest {
                method: "GET".into(),
                url,
                headers: vec![
                    ("Authorization".into(), basic_auth(username, password)),
                    ("User-Agent".into(), "opnrs-ddns/1".into()),
                ],
                body: None,
                timeout_secs: 15,
                insecure_skip_tls_verify: false,
                allow_private,
            };
            let resp =
                opnrs_runtime::request(&req).map_err(|e| format!("HTTP update failed: {e}"))?;
            let body = String::from_utf8_lossy(&resp.body).trim().to_string();
            if (200..300).contains(&resp.status)
                && (body.starts_with("good") || body.starts_with("nochg"))
            {
                Ok(body)
            } else {
                Err(format!(
                    "DynDNS provider returned HTTP {}: {}",
                    resp.status,
                    body.chars().take(80).collect::<String>()
                ))
            }
        }
        DdnsProvider::Http {
            update_url,
            method,
            username,
            password,
        } => {
            let url = opnrs_runtime::expand_http_update_url(
                update_url,
                &service.name,
                &ip.to_string(),
                username.as_deref(),
                password.as_deref(),
            )
            .map_err(|e| format!("invalid update URL: {e}"))?;
            let mut headers = vec![("User-Agent".into(), "opnrs-ddns/1".into())];
            if let (Some(u), Some(p)) = (username, password) {
                if !u.is_empty() {
                    headers.push(("Authorization".into(), basic_auth(u, p)));
                }
            }
            let req = HttpRequest {
                method: match method {
                    HttpMethod::Get => "GET".into(),
                    HttpMethod::Post => "POST".into(),
                },
                url,
                headers,
                body: None,
                timeout_secs: 15,
                insecure_skip_tls_verify: false,
                allow_private,
            };
            let resp =
                opnrs_runtime::request(&req).map_err(|e| format!("HTTP update failed: {e}"))?;
            if (200..300).contains(&resp.status) {
                Ok(format!("HTTP {}", resp.status))
            } else {
                Err(format!("HTTP update returned status {}", resp.status))
            }
        }
        DdnsProvider::Rfc2136 {
            server,
            port,
            zone,
            record,
            ttl,
            key_name,
            key_secret,
            key_algorithm,
        } => {
            let record_type = if ip.is_ipv6() {
                opnrs_runtime::RecordType::Aaaa
            } else {
                opnrs_runtime::RecordType::A
            };
            let update = Rfc2136Update {
                zone: zone.clone(),
                record: record.clone(),
                record_type,
                address: ip,
                ttl: *ttl,
                key_name: key_name.clone(),
                key_secret_base64: key_secret.clone(),
                algorithm: match key_algorithm {
                    TsigAlgorithm::HmacSha256 => opnrs_runtime::TsigAlgorithm::HmacSha256,
                    TsigAlgorithm::HmacSha512 => opnrs_runtime::TsigAlgorithm::HmacSha512,
                },
            };
            let msg_id = (opnrs_runtime::MetricsStore::now_unix().unwrap_or(1) & 0xffff) as u16;
            let now = opnrs_runtime::MetricsStore::now_unix().unwrap_or(0);
            let packet = opnrs_runtime::build_rfc2136_update(&update, msg_id, now)
                .map_err(|e| format!("cannot build DNS update: {e}"))?;
            let bind_addr = if server.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let socket = UdpSocket::bind(bind_addr).map_err(|e| format!("UDP bind failed: {e}"))?;
            let timeout = Duration::from_secs(5);
            socket.set_read_timeout(Some(timeout)).ok();
            socket.set_write_timeout(Some(timeout)).ok();
            let target = SocketAddr::new(*server, if *port == 0 { 53 } else { *port });
            socket
                .send_to(&packet, target)
                .map_err(|e| format!("DNS update send failed: {e}"))?;
            let mut buf = [0u8; 512];
            let (n, _) = socket
                .recv_from(&mut buf)
                .map_err(|_| "DNS update timed out".to_string())?;
            if n < 12 {
                return Err("DNS update response too short".into());
            }
            let resp_id = u16::from_be_bytes([buf[0], buf[1]]);
            let flags = u16::from_be_bytes([buf[2], buf[3]]);
            let rcode = flags & 0x000f;
            if resp_id != msg_id {
                return Err("DNS update response ID mismatch".into());
            }
            if rcode != 0 {
                return Err(format!("DNS update refused (rcode {rcode})"));
            }
            Ok(format!("RFC 2136 update accepted for {record}"))
        }
    }
}

fn urlencoding_encode(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// Execute one DDNS service update against a public target.
pub fn update_service(service: &DdnsService, ip: IpAddr) -> Result<String, String> {
    update_http(service, &service.provider, ip, false)
}

fn update_service_with_allow_private(
    service: &DdnsService,
    ip: IpAddr,
    allow_private: bool,
) -> Result<String, String> {
    update_http(service, &service.provider, ip, allow_private)
}

/// Run updates for all enabled services, optionally using a supplied IP. When
/// omitted, the WAN address is discovered once via `DEFAULT_IP_URL`.
pub async fn update_all(state: &Arc<AppState>, override_ip: Option<IpAddr>) -> Vec<Value> {
    let cfg: DdnsConfig = state.applied_config().ddns;
    let ip = match override_ip {
        Some(ip) => Ok(ip),
        None => {
            let url = DEFAULT_IP_URL.to_string();
            tokio::task::spawn_blocking(move || detect_public_ip(&url))
                .await
                .unwrap_or_else(|_| Err("IP discovery task failed".into()))
        }
    };
    let now = opnrs_auth::Clock::now_unix(state.clock.as_ref());
    let allow_private = state.private_http_allowed();
    let mut results = Vec::new();
    for service in cfg.services.iter().filter(|s| s.enabled) {
        let result = match &ip {
            Ok(ip) => {
                let svc = service.clone();
                let addr = *ip;
                tokio::task::spawn_blocking(move || {
                    update_service_with_allow_private(&svc, addr, allow_private)
                })
                .await
                .unwrap_or_else(|_| Err("DDNS update task failed".into()))
            }
            Err(e) => Err(e.clone()),
        };
        let (ok, message) = match result {
            Ok(m) => {
                state.audit_event(
                    "system",
                    "ddns.update",
                    &service.name,
                    AuditOutcome::Success,
                );
                tracing::info!(service = %service.name, "dynamic DNS update succeeded");
                (true, m)
            }
            Err(e) => {
                state.audit_event(
                    "system",
                    "ddns.update",
                    &service.name,
                    AuditOutcome::Failure,
                );
                tracing::warn!(service = %service.name, error = %e, "dynamic DNS update failed");
                (false, e)
            }
        };
        results.push(json!({
            "id": service.id.to_string(),
            "name": service.name,
            "ok": ok,
            "address": ip.as_ref().ok().map(|a| a.to_string()),
            "message": message,
            "updated_at": now,
        }));
    }
    if let Ok(mut guard) = state.ddns_status.lock() {
        for r in &results {
            if let Some(id) = r["id"].as_str() {
                guard.retain(|old| old["id"].as_str() != Some(id));
                guard.push(r.clone());
            }
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use opnrs_core::Id;

    #[test]
    fn url_encoding_and_basic_auth() {
        assert_eq!(urlencoding_encode("host.example.com"), "host.example.com");
        assert_eq!(urlencoding_encode("a b/c"), "a%20b%2Fc");
        assert_eq!(
            basic_auth("user", "pass"),
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode("user:pass")
            )
        );
    }

    #[test]
    fn http_update_hits_local_mock_server() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\ngood 192.0.2.5",
            );
        });
        let service = DdnsService {
            id: Id::parse("ddns-test").unwrap(),
            name: "host.example.com".into(),
            enabled: true,
            description: String::new(),
            provider: DdnsProvider::Http {
                update_url: format!("http://{}/update?host={{hostname}}&ip={{address}}", addr),
                method: HttpMethod::Get,
                username: None,
                password: None,
            },
        };
        let msg = update_service_with_allow_private(&service, "192.0.2.5".parse().unwrap(), true)
            .unwrap();
        handle.join().unwrap();
        assert!(msg.contains("200"));

        // Production policy rejects loopback targets unless explicitly opted in.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut blocked = service.clone();
        blocked.provider = DdnsProvider::Http {
            update_url: format!("http://{addr}/update?host={{hostname}}&ip={{address}}"),
            method: HttpMethod::Get,
            username: None,
            password: None,
        };
        let err = update_service(&blocked, "192.0.2.5".parse().unwrap()).unwrap_err();
        assert!(err.contains("disallowed address"), "{err}");
    }
    #[tokio::test]
    async fn saved_unapplied_ddns_service_is_not_contacted() {
        let root = tempfile::tempdir().unwrap();
        let hasher = opnrs_auth::PasswordHasher::testing();
        let state = Arc::new(
            crate::state::AppState::new(
                crate::state::test_admin_config(&hasher),
                crate::state::AppPaths::under(root.path()),
                Arc::new(opnrs_plugins::PluginRegistry::with_builtins()),
                Arc::new(opnrs_core::testing::MockExecutor::new()),
                hasher,
                Arc::new(opnrs_auth::ManualClock::new(1_700_000_000)),
            )
            .unwrap(),
        );
        state.allow_private_http_for_tests(true);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        state
            .mutate_config("admin", "test.ddns", "ddns", None, move |cfg| {
                if !cfg.plugins.enabled.iter().any(|p| p == "ddns") {
                    cfg.plugins.enabled.push("ddns".into());
                }
                cfg.ddns.enabled = true;
                cfg.ddns.services.push(DdnsService {
                    id: Id::parse("saved-only").unwrap(),
                    name: "saved.example.test".into(),
                    enabled: true,
                    description: String::new(),
                    provider: DdnsProvider::Http {
                        update_url: format!("http://{addr}/update?ip={{address}}"),
                        method: HttpMethod::Get,
                        username: None,
                        password: None,
                    },
                });
                Ok(())
            })
            .unwrap();
        let results = update_all(&state, Some("192.0.2.5".parse().unwrap())).await;
        assert!(
            results.is_empty(),
            "unapplied DDNS config was executed: {results:?}"
        );
        assert!(
            listener.accept().is_err(),
            "unapplied endpoint received a request"
        );
    }
}
