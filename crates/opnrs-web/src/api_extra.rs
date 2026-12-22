//! REST API singleton endpoints for the additional native OpenBSD daemons
//! (routing extensions, IPsec, relayd, npppd, nsd, inetd, ifstated).

use crate::auth::AuthActor;
use crate::error::{ok_json, ApiError};
use crate::redaction::{
    preserve_ipsec_secrets, preserve_npppd_secrets, preserve_snmpd_secrets, redact_ipsec,
    redact_npppd, redact_snmpd,
};
use crate::state::AppState;
use axum::extract::State;
use axum::routing::get;
use axum::{Extension, Json, Router};
use opnrs_services::{
    dhcpclient::DhcpClientConfig,
    dhcrelay::DhcpRelayConfig,
    dvmrp::DvmrpConfig,
    eigrp::EigrpConfig,
    httpd::HttpdConfig,
    ifstated::IfstatedConfig,
    inetd::InetdConfig,
    ipsec::IpsecConfig,
    ldp::{preserve_ldp_secrets, redact_ldp, LdpConfig},
    lldpd::LldpdConfig,
    mrouted::MroutedConfig,
    npppd::NpppdConfig,
    nsd::NsdConfig,
    proxies::ProxiesConfig,
    relayd::RelaydConfig,
    rip::RipConfig,
    smtpd::SmtpdConfig,
    snmpd::SnmpdConfig,
    unwind::UnwindConfig,
};
use serde_json::Value;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/rip", get(get_rip).put(put_rip))
        .route("/dvmrp", get(get_dvmrp).put(put_dvmrp))
        .route("/ldp", get(get_ldp).put(put_ldp))
        .route("/mrouted", get(get_mrouted).put(put_mrouted))
        .route("/eigrp", get(get_eigrp).put(put_eigrp))
        .route("/ipsec", get(get_ipsec).put(put_ipsec))
        .route("/relayd", get(get_relayd).put(put_relayd))
        .route("/npppd", get(get_npppd).put(put_npppd))
        .route("/nsd", get(get_nsd).put(put_nsd))
        .route("/inetd", get(get_inetd).put(put_inetd))
        .route("/ifstated", get(get_ifstated).put(put_ifstated))
        .route("/dhcpclient", get(get_dhcpclient).put(put_dhcpclient))
        .route("/dhcrelay", get(get_dhcrelay).put(put_dhcrelay))
        .route("/httpd", get(get_httpd).put(put_httpd))
        .route("/unwind", get(get_unwind).put(put_unwind))
        .route("/snmpd", get(get_snmpd).put(put_snmpd))
        .route("/lldpd", get(get_lldpd).put(put_lldpd))
        .route("/smtpd", get(get_smtpd).put(put_smtpd))
        .route("/proxies", get(get_proxies).put(put_proxies))
}

macro_rules! plain_singleton {
    ($get:ident, $put:ident, $ty:ty, $field:ident, $label:expr) => {
        pub async fn $get(
            State(st): State<Arc<AppState>>,
            Extension(_actor): Extension<AuthActor>,
        ) -> Result<Json<Value>, ApiError> {
            let cfg = st.config();
            Ok(ok_json(cfg.$field.clone()))
        }

        pub async fn $put(
            State(st): State<Arc<AppState>>,
            Extension(actor): Extension<AuthActor>,
            Json(payload): Json<$ty>,
        ) -> Result<Json<Value>, ApiError> {
            actor.require_write()?;
            st.mutate_config(
                actor.actor_name(),
                concat!($label, ".update"),
                $label,
                None,
                |cfg| {
                    cfg.$field = payload.clone();
                    Ok(())
                },
            )?;
            let cfg = st.config();
            Ok(ok_json(cfg.$field.clone()))
        }
    };
}

plain_singleton!(get_rip, put_rip, RipConfig, rip, "rip");
plain_singleton!(get_dvmrp, put_dvmrp, DvmrpConfig, dvmrp, "dvmrp");
plain_singleton!(get_mrouted, put_mrouted, MroutedConfig, mrouted, "mrouted");
plain_singleton!(get_eigrp, put_eigrp, EigrpConfig, eigrp, "eigrp");
plain_singleton!(get_relayd, put_relayd, RelaydConfig, relayd, "relayd");
plain_singleton!(get_nsd, put_nsd, NsdConfig, nsd, "nsd");
plain_singleton!(get_inetd, put_inetd, InetdConfig, inetd, "inetd");
pub async fn get_ifstated(
    State(st): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let cfg = st.config();
    Ok(ok_json(cfg.ifstated.clone()))
}

/// ifstated configuration includes root-executed `run` commands, so only
/// administrators may change it.
pub async fn put_ifstated(
    State(st): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(payload): Json<IfstatedConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    st.mutate_config(
        actor.actor_name(),
        "ifstated.update",
        "ifstated",
        None,
        |cfg| {
            cfg.ifstated = payload.clone();
            Ok(())
        },
    )?;
    let cfg = st.config();
    Ok(ok_json(cfg.ifstated.clone()))
}
plain_singleton!(
    get_dhcpclient,
    put_dhcpclient,
    DhcpClientConfig,
    dhcpclient,
    "dhcpclient"
);
plain_singleton!(
    get_dhcrelay,
    put_dhcrelay,
    DhcpRelayConfig,
    dhcrelay,
    "dhcrelay"
);
plain_singleton!(get_httpd, put_httpd, HttpdConfig, httpd, "httpd");
plain_singleton!(get_unwind, put_unwind, UnwindConfig, unwind, "unwind");
plain_singleton!(get_lldpd, put_lldpd, LldpdConfig, lldpd, "lldpd");
plain_singleton!(get_smtpd, put_smtpd, SmtpdConfig, smtpd, "smtpd");
plain_singleton!(get_proxies, put_proxies, ProxiesConfig, proxies, "proxies");

/// LDP configuration contains TCP MD5 signature secrets, so reads are always
/// redacted. `[redacted]` placeholders in writes are restored from the stored
/// configuration before validation and persistence.
pub async fn get_ldp(
    State(st): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let mut cfg = st.config().ldp;
    redact_ldp(&mut cfg);
    Ok(ok_json(cfg))
}

pub async fn put_ldp(
    State(st): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(mut payload): Json<LdpConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let existing = st.config().ldp;
    preserve_ldp_secrets(&mut payload, &existing).map_err(ApiError::bad_request)?;
    let value = payload.clone();
    st.mutate_config(actor.actor_name(), "ldp.update", "ldp", None, |cfg| {
        cfg.ldp = value.clone();
        Ok(())
    })?;
    let mut out = st.config().ldp;
    redact_ldp(&mut out);
    Ok(ok_json(out))
}

pub async fn get_ipsec(
    State(st): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let mut cfg = st.config().ipsec;
    redact_ipsec(&mut cfg);
    Ok(ok_json(cfg))
}

pub async fn put_ipsec(
    State(st): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(mut payload): Json<IpsecConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_admin()?;
    let existing = st.config().ipsec;
    preserve_ipsec_secrets(&mut payload, &existing)?;
    let value = payload.clone();
    st.mutate_config(actor.actor_name(), "ipsec.update", "ipsec", None, |cfg| {
        cfg.ipsec = value.clone();
        Ok(())
    })?;
    let mut out = st.config().ipsec;
    redact_ipsec(&mut out);
    Ok(ok_json(out))
}

pub async fn get_npppd(
    State(st): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let mut cfg = st.config().npppd;
    redact_npppd(&mut cfg);
    Ok(ok_json(cfg))
}

pub async fn put_npppd(
    State(st): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(mut payload): Json<NpppdConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let existing = st.config().npppd;
    preserve_npppd_secrets(&mut payload, &existing)?;
    let value = payload.clone();
    st.mutate_config(actor.actor_name(), "npppd.update", "npppd", None, |cfg| {
        cfg.npppd = value.clone();
        Ok(())
    })?;
    let mut out = st.config().npppd;
    redact_npppd(&mut out);
    Ok(ok_json(out))
}

pub async fn get_snmpd(
    State(st): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
) -> Result<Json<Value>, ApiError> {
    let mut cfg = st.config().snmpd;
    redact_snmpd(&mut cfg);
    Ok(ok_json(cfg))
}

pub async fn put_snmpd(
    State(st): State<Arc<AppState>>,
    Extension(actor): Extension<AuthActor>,
    Json(mut payload): Json<SnmpdConfig>,
) -> Result<Json<Value>, ApiError> {
    actor.require_write()?;
    let existing = st.config().snmpd;
    preserve_snmpd_secrets(&mut payload, &existing)?;
    let value = payload.clone();
    st.mutate_config(actor.actor_name(), "snmpd.update", "snmpd", None, |cfg| {
        cfg.snmpd = value.clone();
        Ok(())
    })?;
    let mut out = st.config().snmpd;
    redact_snmpd(&mut out);
    Ok(ok_json(out))
}
