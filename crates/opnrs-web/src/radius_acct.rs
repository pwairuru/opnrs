//! RADIUS accounting hooks for administrator sessions and portal logins.

use crate::state::AppState;
use opnrs_auth::{AccountingEvent, AccountingStatus, RadiusConfig};

async fn send(radius: RadiusConfig, event: AccountingEvent) {
    let username = event.username.clone();
    let status = format!("{:?}", event.status);
    let result =
        tokio::task::spawn_blocking(move || opnrs_auth::send_radius_accounting(&radius, &event))
            .await;
    match result {
        Ok(Ok(())) => {
            tracing::debug!(username = %username, status = %status, "RADIUS accounting sent")
        }
        Ok(Err(e)) => {
            tracing::warn!(username = %username, status = %status, error = %e, "RADIUS accounting failed")
        }
        Err(e) => {
            tracing::warn!(username = %username, status = %status, error = %e, "RADIUS accounting task failed")
        }
    }
}

fn radius_for_accounting(state: &AppState) -> Option<RadiusConfig> {
    let cfg = state.applied_config();
    if !cfg.plugins.enabled.iter().any(|p| p == "aaa") {
        return None;
    }
    let radius = cfg.aaa.radius?;
    if cfg.aaa.enabled && radius.enabled && radius.accounting_enabled {
        Some(radius)
    } else {
        None
    }
}

fn radius_for_portal(state: &AppState) -> Option<RadiusConfig> {
    let cfg = state.applied_config();
    if !cfg.plugins.enabled.iter().any(|p| p == "captiveportal") || !cfg.captiveportal.enabled {
        return None;
    }
    let portal = cfg.captiveportal;
    let radius_method = portal
        .effective_auth_methods()
        .contains(&opnrs_services::PortalAuthMode::Radius);
    let radius = portal.radius?;
    if radius_method && radius.enabled && radius.accounting_enabled {
        Some(radius)
    } else {
        None
    }
}

/// Send Accounting-Start for a local or external administrator login.
pub async fn admin_start(state: &AppState, username: &str, session_id: &str) {
    if let Some(radius) = radius_for_accounting(state) {
        send(
            radius,
            AccountingEvent {
                username: username.to_string(),
                session_id: session_id.to_string(),
                status: AccountingStatus::Start,
                session_time_secs: 0,
                calling_station_id: None,
                framed_ip: None,
            },
        )
        .await;
    }
}

/// Send Accounting-Stop for an administrator session.
pub async fn admin_stop(state: &AppState, username: &str, session_id: &str, seconds: u32) {
    if let Some(radius) = radius_for_accounting(state) {
        send(
            radius,
            AccountingEvent {
                username: username.to_string(),
                session_id: session_id.to_string(),
                status: AccountingStatus::Stop,
                session_time_secs: seconds,
                calling_station_id: None,
                framed_ip: None,
            },
        )
        .await;
    }
}

/// Send Accounting-Start for a captive portal client.
pub async fn portal_start(
    state: &AppState,
    username: &str,
    session_id: &str,
    client_ip: std::net::IpAddr,
) {
    if let Some(radius) = radius_for_portal(state) {
        send(
            radius,
            AccountingEvent {
                username: username.to_string(),
                session_id: session_id.to_string(),
                status: AccountingStatus::Start,
                session_time_secs: 0,
                calling_station_id: Some(client_ip.to_string()),
                framed_ip: Some(client_ip),
            },
        )
        .await;
    }
}

/// Send Accounting-Stop for a captive portal client.
pub async fn portal_stop(
    state: &AppState,
    username: &str,
    session_id: &str,
    client_ip: std::net::IpAddr,
    seconds: u32,
) {
    if let Some(radius) = radius_for_portal(state) {
        send(
            radius,
            AccountingEvent {
                username: username.to_string(),
                session_id: session_id.to_string(),
                status: AccountingStatus::Stop,
                session_time_secs: seconds,
                calling_station_id: Some(client_ip.to_string()),
                framed_ip: Some(client_ip),
            },
        )
        .await;
    }
}
