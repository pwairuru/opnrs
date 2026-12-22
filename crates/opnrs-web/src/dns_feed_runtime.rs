//! DNS blocklist subscription and threat feed synchronization runtime.
//!
//! Feed documents are fetched through the synchronous HTTP client on a blocking
//! worker, parsed into normalized domains, and cached in the DNS configuration.
//! URLs, response bodies and query strings are never logged.

use crate::error::ApiError;
use crate::state::AppState;
use opnrs_runtime::http::{self, HttpRequest};
use opnrs_services::dns::{parse_dns_feed, DnsBlocklistSubscription, DnsFeedFormat};
use std::sync::Arc;

/// Total timeout budget for one remote feed fetch.
pub const FEED_FETCH_TIMEOUT_SECS: u64 = 20;

const MAX_ERROR_STATUS_CHARS: usize = 160;
const SYNC_ACTOR: &str = "system";
const SYNC_ACTION: &str = "dns.feed.sync";

fn sanitize_feed_error(raw: &str) -> String {
    let mut out = String::new();
    for c in raw.chars().take(MAX_ERROR_STATUS_CHARS) {
        if c.is_control() {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        "feed sync failed".to_string()
    } else {
        trimmed.to_string()
    }
}

type FeedLoader = fn(&str, DnsFeedFormat) -> Result<Vec<String>, String>;

/// Fetch and parse a feed document synchronously. The HTTP client enforces the
/// 8 MiB response body limit and refuses redirects. Error messages never include
/// the URL, query string or response body.
pub fn fetch_feed_domains(url: &str, format: DnsFeedFormat) -> Result<Vec<String>, String> {
    fetch_feed_domains_for(url, format, false)
}

fn fetch_feed_domains_for(
    url: &str,
    format: DnsFeedFormat,
    allow_private: bool,
) -> Result<Vec<String>, String> {
    let mut request = HttpRequest::new("GET", url);
    request.timeout_secs = FEED_FETCH_TIMEOUT_SECS;
    request.allow_private = allow_private;
    request
        .headers
        .push(("User-Agent".to_string(), "opnrs-dns-feed/1".to_string()));
    let response = http::request(&request).map_err(|e| format!("feed fetch failed: {e}"))?;
    if !(200..=299).contains(&response.status) {
        return Err(format!("feed returned HTTP {}", response.status));
    }
    let body_text = response.body_text();
    let domains = parse_dns_feed(format, &body_text);
    if domains.is_empty() {
        return Err("feed returned no valid domains".to_string());
    }
    Ok(domains)
}

/// Fetch one subscription, update its cached domains and sync metadata, and
/// persist the change through `mutate_config` (which records an audit event).
pub async fn sync_subscription(
    state: &Arc<AppState>,
    id: &str,
) -> Result<DnsBlocklistSubscription, String> {
    sync_subscription_with(state, id, fetch_feed_domains).await
}

async fn sync_subscription_with(
    state: &Arc<AppState>,
    id: &str,
    loader: FeedLoader,
) -> Result<DnsBlocklistSubscription, String> {
    let (url, format) = {
        let config = state.applied_config();
        if !config.plugins.enabled.iter().any(|p| p == "dns") || !config.dns.enabled {
            return Err("DNS service is disabled".to_string());
        }
        let subscription = config
            .dns
            .subscriptions
            .iter()
            .find(|s| s.id.as_str() == id)
            .ok_or_else(|| "DNS subscription not found".to_string())?;
        if !subscription.enabled {
            return Err("DNS subscription is disabled".to_string());
        }
        (subscription.url.clone(), subscription.format)
    };

    let fetch_result = tokio::task::spawn_blocking(move || loader(&url, format))
        .await
        .unwrap_or_else(|_| Err("feed fetch task failed".to_string()));
    let now = opnrs_auth::Clock::now_unix(state.clock.as_ref());

    match fetch_result {
        Ok(domains) => {
            let count = domains.len();
            let status = format!("ok: {count} domains");
            let id_owned = id.to_string();
            let result = state.mutate_config(SYNC_ACTOR, SYNC_ACTION, id, None, move |cfg| {
                let subscription = cfg
                    .dns
                    .subscriptions
                    .iter_mut()
                    .find(|s| s.id.as_str() == id_owned)
                    .ok_or_else(|| ApiError::not_found("DNS subscription not found"))?;
                subscription.domains = domains;
                subscription.last_synced_at = Some(now);
                subscription.last_status = Some(status);
                subscription.last_count = count;
                Ok(())
            });
            match result {
                Ok((config, _)) => {
                    let updated = config
                        .dns
                        .subscriptions
                        .into_iter()
                        .find(|s| s.id.as_str() == id)
                        .ok_or_else(|| "DNS subscription not found".to_string())?;
                    state.update_applied_dns_subscription_runtime(
                        id,
                        Some(&updated.domains),
                        updated.last_count,
                        updated.last_synced_at.unwrap_or(now),
                        updated.last_status.as_deref().unwrap_or(""),
                    );
                    tracing::info!(
                        subscription = %id,
                        domains = updated.last_count,
                        "DNS blocklist subscription synced"
                    );
                    Ok(updated)
                }
                Err(e) => Err(e.message),
            }
        }
        Err(raw_err) => {
            let safe_err = sanitize_feed_error(&raw_err);
            let status = format!("error: {safe_err}");
            let id_owned = id.to_string();
            let persist = state.mutate_config(SYNC_ACTOR, SYNC_ACTION, id, None, move |cfg| {
                let subscription = cfg
                    .dns
                    .subscriptions
                    .iter_mut()
                    .find(|s| s.id.as_str() == id_owned)
                    .ok_or_else(|| ApiError::not_found("DNS subscription not found"))?;
                let cached_count = subscription.domains.len();
                subscription.last_synced_at = Some(now);
                subscription.last_status = Some(status);
                subscription.last_count = cached_count;
                Ok(())
            });
            match persist {
                Ok((config, _)) => {
                    if let Some(updated) = config
                        .dns
                        .subscriptions
                        .iter()
                        .find(|s| s.id.as_str() == id)
                    {
                        state.update_applied_dns_subscription_runtime(
                            id,
                            None,
                            updated.last_count,
                            updated.last_synced_at.unwrap_or(now),
                            updated.last_status.as_deref().unwrap_or(""),
                        );
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        subscription = %id,
                        code = %e.code,
                        "failed to persist DNS subscription sync error status"
                    );
                }
            }
            tracing::warn!(
                subscription = %id,
                error = %safe_err,
                "DNS blocklist subscription sync failed"
            );
            Err(safe_err)
        }
    }
}

/// Sync every enabled subscription whose cache is missing or older than its
/// refresh interval. Requires both the `dns` plugin and the resolver to be
/// enabled. Returns the number of subscriptions successfully synced.
pub async fn sync_due_subscriptions(state: &Arc<AppState>) -> usize {
    sync_due_subscriptions_with(state, fetch_feed_domains).await
}

async fn sync_due_subscriptions_with(state: &Arc<AppState>, loader: FeedLoader) -> usize {
    let config = state.applied_config();
    if !config.plugins.enabled.iter().any(|p| p == "dns") || !config.dns.enabled {
        return 0;
    }
    let now = opnrs_auth::Clock::now_unix(state.clock.as_ref());
    let due: Vec<String> = config
        .dns
        .subscriptions
        .iter()
        .filter(|subscription| subscription.enabled)
        .filter(|subscription| match subscription.last_synced_at {
            Some(last) => now.saturating_sub(last) >= u64::from(subscription.refresh_interval_secs),
            None => true,
        })
        .map(|subscription| subscription.id.to_string())
        .collect();

    let mut synced = 0usize;
    for id in due {
        match sync_subscription_with(state, &id, loader).await {
            Ok(subscription) => {
                synced += 1;
                tracing::debug!(
                    subscription = %subscription.id,
                    domains = subscription.last_count,
                    "DNS blocklist subscription due sync completed"
                );
            }
            Err(err) => {
                tracing::warn!(
                    subscription = %id,
                    error = %sanitize_feed_error(&err),
                    "DNS blocklist subscription due sync failed"
                );
            }
        }
    }
    synced
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    fn serve_once(response: String) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let addr = listener.local_addr().expect("server addr");
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept request");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        });
        (format!("http://{addr}/feed.txt?token=top-secret"), handle)
    }

    fn http_response(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn fetch_parses_local_http_feed() {
        let (url, handle) = serve_once(http_response(
            "200 OK",
            "0.0.0.0 Ads.Example\n||tracker.example^\nplain.example\n",
        ));
        let domains = fetch_feed_domains_for(&url, DnsFeedFormat::Auto, true).expect("feed fetch");
        handle.join().expect("server thread");
        assert_eq!(
            domains,
            vec!["ads.example", "tracker.example", "plain.example"]
        );
    }

    #[test]
    fn fetch_rejects_http_error_and_empty_feed_without_leaking_url() {
        let (url, handle) = serve_once(http_response("404 Not Found", "missing"));
        let err =
            fetch_feed_domains_for(&url, DnsFeedFormat::Auto, true).expect_err("404 rejected");
        handle.join().expect("server thread");
        assert!(err.contains("HTTP 404"), "{err}");
        assert!(!err.contains("top-secret"), "{err}");
        assert!(!err.contains("feed.txt"), "{err}");

        let (url, handle) = serve_once(http_response("200 OK", "# comments only\nlocalhost\n"));
        let err =
            fetch_feed_domains_for(&url, DnsFeedFormat::Auto, true).expect_err("empty rejected");
        handle.join().expect("server thread");
        assert_eq!(err, "feed returned no valid domains");
        assert!(!err.contains("top-secret"), "{err}");
    }

    #[test]
    fn error_status_sanitization_caps_length_and_control_chars() {
        let raw = format!("bad\n{}", "x".repeat(300));
        let clean = sanitize_feed_error(&raw);
        assert!(!clean.contains('\n'));
        assert!(clean.chars().count() <= MAX_ERROR_STATUS_CHARS);
        assert_eq!(sanitize_feed_error("\n\t"), "feed sync failed");
    }

    fn feed_test_state() -> (
        Arc<AppState>,
        Arc<opnrs_auth::ManualClock>,
        tempfile::TempDir,
    ) {
        let hasher = opnrs_auth::PasswordHasher::testing();
        let mut cfg = opnrs_config::Config::default();
        cfg.dns.enabled = true;
        cfg.users.push(opnrs_auth::User {
            id: opnrs_core::Id::parse("admin-id").unwrap(),
            username: "admin".into(),
            password_hash: hasher.hash("Admin-Password-2026").unwrap(),
            role: opnrs_auth::Role::Admin,
            description: String::new(),
            disabled: false,
            totp_secret: None,
            totp_enabled: false,
            permissions: Vec::new(),
        });
        let registry = Arc::new(opnrs_plugins::PluginRegistry::with_builtins());
        let executor: Arc<dyn opnrs_core::exec::CommandExecutor> =
            Arc::new(opnrs_core::testing::MockExecutor::new());
        let clock = Arc::new(opnrs_auth::ManualClock::new(1_700_000_000));
        let root = tempfile::tempdir().expect("temp root");
        let state = AppState::new(
            cfg,
            crate::state::AppPaths::under(root.path()),
            registry,
            executor,
            hasher,
            clock.clone(),
        )
        .expect("test state");
        (state, clock, root)
    }

    fn add_subscription(state: &Arc<AppState>, id: &str, enabled: bool) {
        let entry = DnsBlocklistSubscription {
            id: opnrs_core::Id::parse(id).unwrap(),
            name: format!("Feed {id}"),
            url: "https://feeds.example.test/list.txt?token=top-secret".into(),
            format: DnsFeedFormat::Auto,
            enabled,
            refresh_interval_secs: 300,
            domains: Vec::new(),
            last_synced_at: None,
            last_status: None,
            last_count: 0,
            description: String::new(),
        };
        state
            .mutate_config("test", "test.feed.add", id, None, move |cfg| {
                cfg.dns.subscriptions.push(entry);
                Ok(())
            })
            .unwrap();
        state.apply_config("test", false, None).unwrap();
    }

    fn fake_domains(_url: &str, _format: DnsFeedFormat) -> Result<Vec<String>, String> {
        Ok(vec!["ads.example".into(), "tracker.example".into()])
    }

    fn fake_fresh(_url: &str, _format: DnsFeedFormat) -> Result<Vec<String>, String> {
        Ok(vec!["fresh.example".into()])
    }

    fn fake_http_error(_url: &str, _format: DnsFeedFormat) -> Result<Vec<String>, String> {
        Err("feed returned HTTP 404".into())
    }

    #[tokio::test]
    async fn sync_subscription_caches_domains_and_due_resync_updates() {
        let (state, clock, _root) = feed_test_state();
        add_subscription(&state, "sub1", true);

        let updated = sync_subscription_with(&state, "sub1", fake_domains)
            .await
            .expect("sync succeeds");
        assert_eq!(updated.domains, vec!["ads.example", "tracker.example"]);
        assert_eq!(updated.last_count, 2);
        assert_eq!(updated.last_status.as_deref(), Some("ok: 2 domains"));
        assert_eq!(updated.last_synced_at, Some(1_700_000_000));
        let stored = state.config().dns.subscriptions[0].clone();
        assert_eq!(stored.domains, updated.domains);
        assert!(state
            .audit
            .read_events()
            .unwrap()
            .iter()
            .any(|e| e.action == "dns.feed.sync"));

        assert_eq!(sync_due_subscriptions_with(&state, fake_domains).await, 0);
        clock.advance(300);
        assert_eq!(sync_due_subscriptions_with(&state, fake_fresh).await, 1);
        let stored = state.config().dns.subscriptions[0].clone();
        assert_eq!(stored.domains, vec!["fresh.example"]);
        assert_eq!(stored.last_count, 1);
        assert_eq!(stored.last_status.as_deref(), Some("ok: 1 domains"));
        assert_eq!(stored.last_synced_at, Some(1_700_000_300));
    }

    #[tokio::test]
    async fn sync_subscription_persists_errors_without_immediate_retry_and_enforces_gates() {
        let (state, _clock, _root) = feed_test_state();
        add_subscription(&state, "sub1", true);
        add_subscription(&state, "sub2", false);

        let err = sync_subscription_with(&state, "sub2", fake_domains)
            .await
            .expect_err("disabled subscription rejected");
        assert_eq!(err, "DNS subscription is disabled");

        let err = sync_subscription_with(&state, "sub1", fake_http_error)
            .await
            .expect_err("HTTP 404 reported");
        assert_eq!(err, "feed returned HTTP 404");
        let stored = state.config().dns.subscriptions[0].clone();
        assert!(stored.domains.is_empty());
        assert_eq!(stored.last_synced_at, Some(1_700_000_000));
        assert_eq!(
            stored.last_status.as_deref(),
            Some("error: feed returned HTTP 404")
        );
        let fresh = sync_due_subscriptions_with(&state, fake_domains).await;
        assert_eq!(fresh, 0, "failed subscription is not retried immediately");

        state
            .mutate_config("test", "test.dns.disable", "dns", None, |cfg| {
                cfg.dns.enabled = false;
                Ok(())
            })
            .unwrap();
        state.apply_config("test", false, None).unwrap();
        let err = sync_subscription_with(&state, "sub1", fake_domains)
            .await
            .expect_err("disabled service rejected");
        assert_eq!(err, "DNS service is disabled");
    }
}
