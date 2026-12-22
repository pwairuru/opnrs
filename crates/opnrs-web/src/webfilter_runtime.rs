//! Web filter category source synchronization and antivirus capability probes.
//!
//! Category source documents are fetched through the synchronous HTTP client on
//! a blocking worker, parsed into normalized domains and cached in the web
//! filter configuration. URLs, query strings and response bodies are never
//! logged or included in error messages.

use crate::error::ApiError;
use crate::state::AppState;
use opnrs_core::exec::CommandSpec;
use opnrs_runtime::http::{self, HttpRequest};
use opnrs_services::webfilter::{
    parse_category_domains, sanity_accept, CategorySourceFormat, WebFilterConfig,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Total timeout budget for one remote category source fetch.
pub const CATEGORY_FETCH_TIMEOUT_SECS: u64 = 20;

const MAX_ERROR_STATUS_CHARS: usize = 160;
const SYNC_ACTOR: &str = "system";
const SYNC_ACTION: &str = "webfilter.source.sync";
const CATEGORY_SOURCE_NOT_FOUND: &str = "category source not found";

fn sanitize_source_error(raw: &str) -> String {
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
        "category source sync failed".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Fetch and parse a category source document synchronously. The HTTP client
/// enforces the 8 MiB response body limit and refuses redirects. Error messages
/// never include the URL, query string or response body.
pub fn fetch_category_source(
    url: &str,
    format: CategorySourceFormat,
    sha256: Option<&str>,
    allow_private: bool,
) -> Result<Vec<String>, String> {
    let mut request = HttpRequest::new("GET", url);
    request.timeout_secs = CATEGORY_FETCH_TIMEOUT_SECS;
    request.allow_private = allow_private;
    request
        .headers
        .push(("User-Agent".to_string(), "opnrs-webfilter/1".to_string()));
    let response =
        http::request(&request).map_err(|e| format!("category source fetch failed: {e}"))?;
    if !(200..=299).contains(&response.status) {
        return Err(format!("category source returned HTTP {}", response.status));
    }
    if let Some(expected) = sha256 {
        let digest = Sha256::digest(&response.body);
        let actual: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        if !actual.eq_ignore_ascii_case(expected.trim()) {
            return Err("category source checksum mismatch".to_string());
        }
    }
    let text = std::str::from_utf8(&response.body)
        .map_err(|_| "category source is not valid UTF-8".to_string())?;
    let domains = parse_category_domains(format, text);
    if domains.is_empty() {
        return Err("category source returned no valid domains".to_string());
    }
    Ok(domains)
}

fn record_source_error(state: &AppState, name: &str, now: u64, raw_err: &str) -> String {
    let safe_err = sanitize_source_error(raw_err);
    let status = format!("error: {safe_err}");
    let name_owned = name.to_string();
    let persist = state.mutate_config(SYNC_ACTOR, SYNC_ACTION, name, None, move |cfg| {
        let source = cfg
            .webfilter
            .sources
            .iter_mut()
            .find(|s| s.name == name_owned)
            .ok_or_else(|| ApiError::not_found(CATEGORY_SOURCE_NOT_FOUND))?;
        let cached_count = source.domains.len() as u32;
        source.last_updated_at = Some(now);
        source.last_status = Some(status);
        source.last_count = cached_count;
        Ok(())
    });
    match persist {
        Ok((config, _)) => {
            if let Some(source) = config.webfilter.sources.iter().find(|s| s.name == name) {
                state.update_applied_webfilter_source_runtime(
                    name,
                    None,
                    source.last_count,
                    source.last_updated_at.unwrap_or(now),
                    source.last_status.as_deref().unwrap_or(""),
                );
            }
        }
        Err(e) => {
            tracing::warn!(
                source = %name,
                code = %e.code,
                "failed to persist web filter category source sync error status"
            );
        }
    }
    tracing::warn!(
        source = %name,
        error = %safe_err,
        "web filter category source sync failed"
    );
    safe_err
}

/// Fetch one category source, update its cached domains and sync metadata, and
/// persist the change through `mutate_config` (which records an audit event).
pub async fn sync_source(state: &Arc<AppState>, name: &str) -> Result<WebFilterConfig, String> {
    let (url, format, sha256, previous_count) = {
        let config = state.applied_config();
        if !config.plugins.enabled.iter().any(|p| p == "webfilter") || !config.webfilter.enabled {
            return Err("web filter is disabled".to_string());
        }
        let source = config
            .webfilter
            .sources
            .iter()
            .find(|s| s.name == name)
            .ok_or_else(|| CATEGORY_SOURCE_NOT_FOUND.to_string())?;
        if !source.enabled {
            return Err("category source is disabled".to_string());
        }
        (
            source.url.clone(),
            source.format,
            source.sha256.clone(),
            source.domains.len(),
        )
    };

    let allow_private = state.allow_private_http();
    let fetch_result = tokio::task::spawn_blocking(move || {
        fetch_category_source(&url, format, sha256.as_deref(), allow_private)
    })
    .await
    .unwrap_or_else(|_| Err("category source fetch task failed".to_string()));
    let now = opnrs_auth::Clock::now_unix(state.clock.as_ref());

    match fetch_result {
        Ok(domains) => {
            if !sanity_accept(previous_count, domains.len()) {
                return Err(record_source_error(
                    state,
                    name,
                    now,
                    "category source sanity check failed",
                ));
            }
            let count = domains.len();
            let status = format!("ok: {count} domains");
            let name_owned = name.to_string();
            let result = state.mutate_config(SYNC_ACTOR, SYNC_ACTION, name, None, move |cfg| {
                let source = cfg
                    .webfilter
                    .sources
                    .iter_mut()
                    .find(|s| s.name == name_owned)
                    .ok_or_else(|| ApiError::not_found(CATEGORY_SOURCE_NOT_FOUND))?;
                source.domains = domains;
                source.last_updated_at = Some(now);
                source.last_status = Some(status);
                source.last_count = count as u32;
                Ok(())
            });
            match result {
                Ok((config, _)) => {
                    let updated = config
                        .webfilter
                        .sources
                        .iter()
                        .find(|s| s.name == name)
                        .cloned()
                        .ok_or_else(|| CATEGORY_SOURCE_NOT_FOUND.to_string())?;
                    state.update_applied_webfilter_source_runtime(
                        name,
                        Some(&updated.domains),
                        updated.last_count,
                        updated.last_updated_at.unwrap_or(now),
                        updated.last_status.as_deref().unwrap_or(""),
                    );
                    tracing::info!(
                        source = %name,
                        domains = updated.last_count,
                        "web filter category source synced"
                    );
                    Ok(config.webfilter)
                }
                Err(e) => Err(e.message),
            }
        }
        Err(raw_err) => Err(record_source_error(state, name, now, &raw_err)),
    }
}

/// Sync every enabled category source whose cache is missing or older than its
/// update interval. Requires both the `webfilter` plugin and web filtering to be
/// enabled. Returns the number of sources successfully synced.
pub async fn sync_due_sources(state: &Arc<AppState>) -> usize {
    let now = opnrs_auth::Clock::now_unix(state.clock.as_ref());
    let due: Vec<String> = {
        let config = state.applied_config();
        if !config.plugins.enabled.iter().any(|p| p == "webfilter") || !config.webfilter.enabled {
            return 0;
        }
        config
            .webfilter
            .sources
            .iter()
            .filter(|source| source.enabled)
            .filter(|source| match source.last_updated_at {
                Some(last) => now.saturating_sub(last) >= u64::from(source.update_interval_secs),
                None => true,
            })
            .map(|source| source.name.clone())
            .collect()
    };

    let mut synced = 0usize;
    for name in due {
        match sync_source(state, &name).await {
            Ok(_) => {
                synced += 1;
                tracing::debug!(
                    source = %name,
                    "web filter category source due sync completed"
                );
            }
            Err(err) => {
                tracing::warn!(
                    source = %name,
                    error = %sanitize_source_error(&err),
                    "web filter category source due sync failed"
                );
            }
        }
    }
    synced
}

/// Probe host capabilities required by the optional antivirus stack: ClamAV and
/// c-icap packages and physical memory against the configured minimum. Command
/// stdout is parsed in memory and never logged.
pub async fn antivirus_status(state: &Arc<AppState>) -> Value {
    let cfg = state.config().antivirus;
    let st = state.clone();
    let probe = tokio::task::spawn_blocking(move || {
        let success = |program: &str, args: &[&str]| -> bool {
            st.executor
                .execute(&CommandSpec::new(program).args(args.iter().copied()))
                .map(|out| out.success())
                .unwrap_or(false)
        };
        let clamd_installed = success("pkg_info", &["-e", "clamav-*"]);
        let c_icap_installed = success("pkg_info", &["-e", "c-icap-*"]);
        let memory_bytes = st
            .executor
            .execute(&CommandSpec::new("sysctl").args(["-n", "hw.physmem"]))
            .ok()
            .filter(|out| out.success())
            .and_then(|out| out.stdout.trim().parse::<u64>().ok());
        (clamd_installed, c_icap_installed, memory_bytes)
    })
    .await
    .unwrap_or((false, false, None));

    let (clamd_installed, c_icap_installed, memory_bytes) = probe;
    let memory_mb = memory_bytes.map(|bytes| bytes / 1_048_576);
    let memory_ok = memory_mb
        .map(|mb| mb >= u64::from(cfg.min_memory_mb))
        .unwrap_or(false);
    let ready = cfg.enabled && clamd_installed && c_icap_installed && memory_ok;
    json!({
        "enabled": cfg.enabled,
        "min_memory_mb": cfg.min_memory_mb,
        "fail_open": cfg.fail_open,
        "clamd_installed": clamd_installed,
        "c_icap_installed": c_icap_installed,
        "memory_mb": memory_mb,
        "memory_ok": memory_ok,
        "ready": ready,
        "icap_host": cfg.icap_host.to_string(),
        "icap_port": cfg.icap_port,
        "clamd_socket": cfg.clamd_socket,
    })
}
