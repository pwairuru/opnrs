//! Scheduled automatic encrypted configuration backups.

use crate::state::AppState;
use base64::Engine;
use serde_json::json;
use std::sync::Arc;

/// Run one automatic backup cycle. Returns the local backup filename when a
/// backup was created. Errors never contain the passphrase.
pub async fn run_auto_backup(state: Arc<AppState>) -> Result<Option<String>, String> {
    let cfg = state.applied_config();
    if !cfg.plugins.enabled.iter().any(|p| p == "backup") || !cfg.backup.enabled {
        return Ok(None);
    }
    let Some(passphrase) = cfg.backup.passphrase.clone().filter(|p| !p.is_empty()) else {
        return Err("automatic backup is enabled without a passphrase".into());
    };
    let plaintext = serde_json::to_vec_pretty(&cfg)
        .map_err(|_| "cannot serialize configuration".to_string())?;
    let now = opnrs_auth::Clock::now_unix(state.clock.as_ref());
    let encrypted = tokio::task::spawn_blocking(move || {
        opnrs_runtime::backup::encrypt_backup(&plaintext, &passphrase)
    })
    .await
    .map_err(|e| format!("backup task failed: {e}"))?
    .map_err(|e| format!("backup encryption failed: {e}"))?;

    let dir = state.paths.root.join("var/db/opnrs/backups/auto");
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|e| format!("cannot create backup directory: {e}"))?;
    let name = format!("backup-{now}.opnrsbak");
    let target = dir.join(&name);
    opnrs_core::fs::atomic_write(&target, &encrypted, 0o600)
        .map_err(|e| format!("cannot write backup file: {e}"))?;

    // Prune old automatic backups, keeping the newest `keep` files.
    let keep = cfg.backup.keep.max(1) as usize;
    let mut files: Vec<(String, std::path::PathBuf)> = Vec::new();
    if let Ok(mut entries) = tokio::fs::read_dir(&dir).await {
        while let Ok(Some(entry)) = entries.next_entry().await {
            if let Some(fname) = entry.file_name().to_str() {
                if fname.ends_with(".opnrsbak") {
                    files.push((fname.to_string(), entry.path()));
                }
            }
        }
    }
    files.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, path) in files.into_iter().skip(keep) {
        let _ = tokio::fs::remove_file(path).await;
    }

    if let Some(url) = cfg.backup.remote_url.clone().filter(|u| !u.is_empty()) {
        let body = json!({
            "format": "opnrs-backup-v1",
            "created_at": now,
            "hostname": cfg.system.hostname,
            "data": base64::engine::general_purpose::STANDARD.encode(&encrypted),
        });
        let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        if let Some(token) = cfg.backup.remote_token.clone().filter(|t| !t.is_empty()) {
            headers.push(("Authorization".to_string(), format!("Bearer {token}")));
        }
        let req = opnrs_runtime::HttpRequest {
            method: "POST".into(),
            url,
            headers,
            body: Some(
                serde_json::to_vec(&body).map_err(|_| "cannot encode remote backup".to_string())?,
            ),
            timeout_secs: 20,
            insecure_skip_tls_verify: false,
            // Remote backup targets are configured by administrators only.
            allow_private: true,
        };
        let response = tokio::task::spawn_blocking(move || opnrs_runtime::request(&req))
            .await
            .map_err(|e| format!("remote backup task failed: {e}"))?
            .map_err(|e| format!("remote backup upload failed: {e}"))?;
        if !(200..300).contains(&response.status) {
            return Err(format!(
                "remote backup endpoint returned HTTP {}",
                response.status
            ));
        }
    }
    state.audit_event(
        "system",
        "config.backup.auto",
        &name,
        opnrs_core::AuditOutcome::Success,
    );
    tracing::info!(backup = %name, bytes = encrypted.len(), "automatic encrypted backup created");
    Ok(Some(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AppPaths;
    use opnrs_core::testing::MockExecutor;

    #[tokio::test]
    async fn saved_unapplied_backup_settings_do_not_trigger_upload() {
        let root = tempfile::tempdir().unwrap();
        let hasher = opnrs_auth::PasswordHasher::testing();
        let state = crate::state::AppState::new(
            crate::state::test_admin_config(&hasher),
            AppPaths::under(root.path()),
            Arc::new(opnrs_plugins::PluginRegistry::with_builtins()),
            Arc::new(MockExecutor::new()),
            hasher,
            Arc::new(opnrs_auth::ManualClock::new(1_700_000_000)),
        )
        .unwrap();
        state
            .mutate_config("admin", "test.backup", "backup", None, |cfg| {
                if !cfg.plugins.enabled.iter().any(|p| p == "backup") {
                    cfg.plugins.enabled.push("backup".into());
                }
                cfg.backup.enabled = true;
                cfg.backup.passphrase = Some("Backup-Passphrase-2026".into());
                cfg.backup.remote_url = Some("https://backup.example.test/upload".into());
                Ok(())
            })
            .unwrap();
        // The applied snapshot still has backups disabled, so no backup file or
        // upload is produced from the saved edit.
        assert_eq!(run_auto_backup(state).await.unwrap(), None);
        assert!(!root.path().join("var/db/opnrs/backups/auto").exists());
    }
}
