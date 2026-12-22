//! Secret redaction and placeholder-preservation helpers for typed service
//! configuration sections that contain secrets (IPsec, NPPPD).

use crate::error::ApiError;
use crate::state::REDACTED;
use opnrs_services::ipsec::IpsecConfig;
use opnrs_services::npppd::NpppdConfig;
use opnrs_services::snmpd::SnmpdConfig;

fn is_placeholder(value: &str) -> bool {
    value == REDACTED
}

pub fn redact_ipsec(cfg: &mut IpsecConfig) {
    for tunnel in &mut cfg.tunnels {
        if let Some(psk) = &mut tunnel.psk {
            if !psk.is_empty() {
                *psk = REDACTED.to_string();
            }
        }
    }
    if let Some(key) = &mut cfg.sasyncd_sharedkey {
        if !key.is_empty() {
            *key = REDACTED.to_string();
        }
    }
    if let Some(radius) = &mut cfg.radius {
        if !radius.secret.is_empty() {
            radius.secret = REDACTED.to_string();
        }
    }
}

fn same_ipsec_tunnel_destination(
    a: &opnrs_services::ipsec::IpsecTunnel,
    b: &opnrs_services::ipsec::IpsecTunnel,
) -> bool {
    a.version == b.version
        && a.mode == b.mode
        && a.local_gateway == b.local_gateway
        && a.remote_gateway == b.remote_gateway
        && a.auth == b.auth
        && a.local_cert_path == b.local_cert_path
        && a.local_key_path == b.local_key_path
        && a.ca_path == b.ca_path
        && a.srcid == b.srcid
        && a.dstid == b.dstid
        && a.ikeauth == b.ikeauth
}

/// Restore stored secrets when a PUT sends back `[redacted]` placeholders.
/// Rejects placeholders for newly-added secrets/objects so the literal
/// placeholder can never become an active credential, and rejects reusing a
/// stored secret after changing the tunnel/RADIUS/sasyncd destination.
pub fn preserve_ipsec_secrets(
    incoming: &mut IpsecConfig,
    existing: &IpsecConfig,
) -> Result<(), ApiError> {
    for tunnel in &mut incoming.tunnels {
        if tunnel.psk.as_deref().map(is_placeholder).unwrap_or(false) {
            match existing.tunnels.iter().find(|t| t.name == tunnel.name) {
                Some(old) if same_ipsec_tunnel_destination(tunnel, old) => {
                    match old.psk.clone() {
                        Some(psk) if !psk.is_empty() => tunnel.psk = Some(psk),
                        _ => {
                            return Err(ApiError::bad_request(format!(
                                "cannot use {} placeholder as a new IPsec SA key for `{}`; supply the PSK",
                                REDACTED, tunnel.name
                            )))
                        }
                    }
                }
                Some(_) => {
                    return Err(ApiError::bad_request(format!(
                        "cannot reuse {} IPsec SA key for `{}` after changing the tunnel endpoints or trust settings; supply the PSK",
                        REDACTED, tunnel.name
                    )))
                }
                None => {
                    return Err(ApiError::bad_request(format!(
                        "cannot use {} placeholder for new IPsec tunnel `{}`; supply a PSK",
                        REDACTED, tunnel.name
                    )))
                }
            }
        }
    }
    if let Some(radius) = &mut incoming.radius {
        if is_placeholder(&radius.secret) {
            match existing.radius.as_ref() {
                Some(old)
                    if old.server == radius.server
                        && old.port == radius.port
                        && old.nas_id == radius.nas_id
                        && !old.secret.is_empty() =>
                {
                    radius.secret = old.secret.clone();
                }
                Some(_) => {
                    return Err(ApiError::bad_request(format!(
                        "cannot reuse {} IPsec RADIUS secret after changing the server, port or NAS identifier; supply the secret",
                        REDACTED
                    )))
                }
                None => {
                    return Err(ApiError::bad_request(format!(
                        "cannot use {} placeholder as a new IPsec RADIUS secret",
                        REDACTED
                    )))
                }
            }
        }
    }
    if incoming
        .sasyncd_sharedkey
        .as_deref()
        .map(is_placeholder)
        .unwrap_or(false)
    {
        match &existing.sasyncd_sharedkey {
            Some(key)
                if !key.is_empty()
                    && existing.sasyncd_peers == incoming.sasyncd_peers
                    && existing.sasyncd_interface == incoming.sasyncd_interface
                    && existing.sasyncd_control == incoming.sasyncd_control =>
            {
                incoming.sasyncd_sharedkey = Some(key.clone());
            }
            Some(_) => {
                return Err(ApiError::bad_request(format!(
                    "cannot reuse {} sasyncd shared key after changing peers, interface or control mode; supply the key",
                    REDACTED
                )))
            }
            None => {
                return Err(ApiError::bad_request(format!(
                    "cannot use {} placeholder as a new sasyncd shared key",
                    REDACTED
                )))
            }
        }
    }
    Ok(())
}

pub fn redact_npppd(cfg: &mut NpppdConfig) {
    for user in &mut cfg.users {
        if !user.password.is_empty() {
            user.password = REDACTED.to_string();
        }
    }
}

pub fn preserve_npppd_secrets(
    incoming: &mut NpppdConfig,
    existing: &NpppdConfig,
) -> Result<(), ApiError> {
    for user in &mut incoming.users {
        if is_placeholder(&user.password) {
            let old = existing
                .users
                .iter()
                .find(|u| u.name == user.name)
                .map(|u| u.password.clone());
            match old {
                Some(password) => user.password = password,
                None => {
                    return Err(ApiError::bad_request(format!(
                        "cannot use {} placeholder for new NPPPD user `{}`; supply a password",
                        REDACTED, user.name
                    )))
                }
            }
        }
    }
    Ok(())
}

pub fn redact_snmpd(cfg: &mut SnmpdConfig) {
    if let Some(community) = &mut cfg.read_only_community {
        if !community.is_empty() {
            *community = REDACTED.to_string();
        }
    }
    for user in &mut cfg.users {
        if let Some(key) = &mut user.auth_key {
            if !key.is_empty() {
                *key = REDACTED.to_string();
            }
        }
        if let Some(key) = &mut user.enc_key {
            if !key.is_empty() {
                *key = REDACTED.to_string();
            }
        }
    }
}

pub fn preserve_snmpd_secrets(
    incoming: &mut SnmpdConfig,
    existing: &SnmpdConfig,
) -> Result<(), ApiError> {
    if incoming
        .read_only_community
        .as_deref()
        .map(is_placeholder)
        .unwrap_or(false)
    {
        match existing.read_only_community.clone() {
            Some(community) => incoming.read_only_community = Some(community),
            None => {
                return Err(ApiError::bad_request(format!(
                    "cannot use {} placeholder as a new SNMP community; supply a community",
                    REDACTED
                )))
            }
        }
    }
    for user in &mut incoming.users {
        let old = existing.users.iter().find(|u| u.name == user.name);
        if user
            .auth_key
            .as_deref()
            .map(is_placeholder)
            .unwrap_or(false)
        {
            match old.and_then(|u| u.auth_key.clone()) {
                Some(key) => user.auth_key = Some(key),
                None => {
                    return Err(ApiError::bad_request(format!(
                        "cannot use {} placeholder as a new SNMPv3 auth key for `{}`",
                        REDACTED, user.name
                    )))
                }
            }
        }
        if user.enc_key.as_deref().map(is_placeholder).unwrap_or(false) {
            match old.and_then(|u| u.enc_key.clone()) {
                Some(key) => user.enc_key = Some(key),
                None => {
                    return Err(ApiError::bad_request(format!(
                        "cannot use {} placeholder as a new SNMPv3 encryption key for `{}`",
                        REDACTED, user.name
                    )))
                }
            }
        }
    }
    Ok(())
}

/// Redact credentials, userinfo, path, query string and fragment from a URL
/// for display. The full URL remains stored for editing and backend updates.
///
/// Webhook and DDNS endpoints commonly embed tokens in the path or query, so
/// only the scheme and host/port are retained.
pub fn redact_url_for_display(url: &str) -> String {
    let trimmed = url.trim();
    let Some(scheme_idx) = trimmed.find("://") else {
        return if trimmed.is_empty() {
            String::new()
        } else {
            REDACTED.to_string()
        };
    };
    let scheme = &trimmed[..scheme_idx + 3];
    let rest = &trimmed[scheme_idx + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host = match authority.rfind('@') {
        Some(at) => &authority[at + 1..],
        None => authority,
    };
    let tail = &rest[authority_end..];
    let mut out = format!("{scheme}{host}");
    if !tail.is_empty() && tail != "/" {
        out.push_str("/[redacted]");
    }
    out
}

/// True when `input` is the redacted display form of `existing` (or the
/// generic placeholder), meaning a round-tripped payload did not change URL.
pub fn is_redacted_url_input(input: &str, existing: &str) -> bool {
    input == REDACTED || input == redact_url_for_display(existing)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_display_redaction_hides_credentials_and_secret_paths() {
        assert_eq!(
            redact_url_for_display(
                "https://user:pass@hooks.example.test/services/T/B/SECRET?token=x#frag"
            ),
            "https://hooks.example.test/[redacted]"
        );
        assert_eq!(
            redact_url_for_display("https://hooks.example.test"),
            "https://hooks.example.test"
        );
        assert!(is_redacted_url_input(
            &redact_url_for_display("https://x.test/path?token=1"),
            "https://x.test/path?token=1"
        ));
        assert!(!is_redacted_url_input(
            "https://x.test/other",
            "https://x.test/path?token=1"
        ));
    }
}
