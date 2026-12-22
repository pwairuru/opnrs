//! IPsec configuration: IKEv2 via `iked(8)`, legacy IKEv1 via
//! `isakmpd(8)`, and CARP failover synchronization via `sasyncd(8)`.
//!
//! # Secrets
//!
//! [`IpsecTunnel::psk`] and [`IpsecConfig::sasyncd_sharedkey`] are secret
//! material. They remain ordinary model fields so callers can redact them in
//! API/UI responses, while the render functions emit them into the generated
//! configuration files. Artifacts produced from these renderers must be
//! written with private permissions (0600).
//!
//! # IKEv1 address-family scope
//!
//! OpenBSD's `isakmpd.conf(5)` documents `IPV6_ADDR_SUBNET` ID types, but the
//! IPv6 netmask encoding accepted by `isakmpd(8)` could not be verified with a
//! configtest (the daemon has none). To avoid emitting a configuration that
//! might fail only when `isakmpd` starts, IKEv1 tunnel networks are validated
//! as IPv4 only (`IPV4_ADDR_SUBNET`). Use IKEv2 (`iked(8)`) for IPv6 traffic
//! selectors. Gateways may still be either IPv4 or IPv6 because IKEv2 keeps
//! endpoint and traffic-selector address families independent, and
//! `isakmpd.conf(5)` documents IPv6 peer addresses.

use crate::util::{
    cidr_network, escape_quoted, valid_abs_path, valid_ifname, valid_shared_secret, valid_usable_ip,
};
use ipnet::IpNet;
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fmt::Write as _;
use std::net::IpAddr;

const MAX_PSK_LEN: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum IpsecIkeVersion {
    #[default]
    Ikev2,
    Ikev1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum IpsecMode {
    #[default]
    Active,
    Passive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum IpsecAuth {
    #[default]
    #[serde(alias = "Psk")]
    Psk,
    #[serde(alias = "Certificate")]
    Certificate,
}

/// Optional `iked.conf(5)` authentication override. OpenBSD 8.0 emits these
/// as bare policy keywords (`ecdsa256`, `rsa`, `eap "mschap-v2"`,
/// `eap "radius"`), not after an `ikeauth` keyword (`iked -n` rejects
/// `ikeauth ...`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpsecAuthMethod {
    #[serde(alias = "ecdsa-256", alias = "Ecdsa256")]
    Ecdsa256,
    #[serde(alias = "ecdsa-384", alias = "Ecdsa384")]
    Ecdsa384,
    #[serde(alias = "ecdsa-521", alias = "Ecdsa521")]
    Ecdsa521,
    Rsa,
    #[serde(alias = "eap-radius", alias = "EapRadius")]
    EapRadius,
    #[serde(
        alias = "eap-mschapv2",
        alias = "eap-mschap-v2",
        alias = "eap_mschapv2",
        alias = "EapMschapV2"
    )]
    EapMschapV2,
}

impl IpsecAuthMethod {
    /// Keyword fragment rendered in an `iked.conf` policy.
    pub fn keyword(self) -> &'static str {
        match self {
            IpsecAuthMethod::Ecdsa256 => "ecdsa256",
            IpsecAuthMethod::Ecdsa384 => "ecdsa384",
            IpsecAuthMethod::Ecdsa521 => "ecdsa521",
            IpsecAuthMethod::Rsa => "rsa",
            IpsecAuthMethod::EapRadius => "eap \"radius\"",
            IpsecAuthMethod::EapMschapV2 => "eap \"mschap-v2\"",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpsecTunnel {
    pub name: String,
    pub version: IpsecIkeVersion,
    #[serde(default)]
    pub mode: IpsecMode,
    pub local_gateway: IpAddr,
    pub remote_gateway: IpAddr,
    pub local_network: IpNet,
    pub remote_network: IpNet,
    #[serde(default)]
    pub psk: Option<String>,
    #[serde(default)]
    pub auth: IpsecAuth,
    #[serde(default)]
    pub local_cert_path: Option<String>,
    #[serde(default)]
    pub local_key_path: Option<String>,
    #[serde(default)]
    pub ca_path: Option<String>,
    #[serde(default)]
    pub srcid: Option<String>,
    #[serde(default)]
    pub dstid: Option<String>,
    #[serde(default)]
    pub config_pool: Option<IpNet>,
    #[serde(default)]
    pub request_address: bool,
    #[serde(default)]
    pub dns_servers: Vec<IpAddr>,
    #[serde(default)]
    pub ikeauth: Option<IpsecAuthMethod>,
}

impl fmt::Debug for IpsecTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpsecTunnel")
            .field("name", &self.name)
            .field("version", &self.version)
            .field("mode", &self.mode)
            .field("local_gateway", &self.local_gateway)
            .field("remote_gateway", &self.remote_gateway)
            .field("local_network", &self.local_network)
            .field("remote_network", &self.remote_network)
            .field("psk", &self.psk.as_ref().map(|_| "<redacted>"))
            .field("auth", &self.auth)
            .field("local_cert_path", &self.local_cert_path)
            .field("local_key_path", &self.local_key_path)
            .field("ca_path", &self.ca_path)
            .field("srcid", &self.srcid)
            .field("dstid", &self.dstid)
            .field("config_pool", &self.config_pool)
            .field("request_address", &self.request_address)
            .field("dns_servers", &self.dns_servers)
            .field("ikeauth", &self.ikeauth)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpsecRadiusConfig {
    pub server: IpAddr,
    #[serde(default)]
    pub port: Option<u16>,
    pub secret: String,
    #[serde(default)]
    pub nas_id: Option<String>,
}

impl fmt::Debug for IpsecRadiusConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpsecRadiusConfig")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("secret", &"<redacted>")
            .field("nas_id", &self.nas_id)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SasyncdControl {
    #[default]
    Iked,
    Isakmpd,
    All,
    None,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpsecConfig {
    pub enabled: bool,
    pub tunnels: Vec<IpsecTunnel>,
    pub sasyncd_enabled: bool,
    pub sasyncd_peers: Vec<IpAddr>,
    pub sasyncd_interface: Option<String>,
    pub sasyncd_sharedkey: Option<String>,
    pub sasyncd_control: SasyncdControl,
    pub radius: Option<IpsecRadiusConfig>,
}

impl Default for IpsecConfig {
    fn default() -> Self {
        IpsecConfig {
            enabled: false,
            tunnels: Vec::new(),
            sasyncd_enabled: false,
            sasyncd_peers: Vec::new(),
            sasyncd_interface: None,
            sasyncd_sharedkey: None,
            sasyncd_control: SasyncdControl::Iked,
            radius: None,
        }
    }
}

impl fmt::Debug for IpsecConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpsecConfig")
            .field("enabled", &self.enabled)
            .field("tunnels", &self.tunnels)
            .field("sasyncd_enabled", &self.sasyncd_enabled)
            .field("sasyncd_peers", &self.sasyncd_peers)
            .field("sasyncd_interface", &self.sasyncd_interface)
            .field(
                "sasyncd_sharedkey",
                &self.sasyncd_sharedkey.as_ref().map(|_| "<redacted>"),
            )
            .field("sasyncd_control", &self.sasyncd_control)
            .field("radius", &self.radius)
            .finish()
    }
}

/// Tunnel name: `^[a-z][a-z0-9_-]{0,31}$`. The name is used as part of
/// `iked.conf` policy names and `isakmpd.conf` section names, so only a small
/// shell/section-safe alphabet is accepted.
fn valid_tunnel_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

/// Pre-shared keys must be safe in both `iked.conf` double-quoted strings and
/// `isakmpd.conf` INI values: 1..=128 visible ASCII characters, no whitespace
/// or control characters, and none of `"`, `'`, `\`, `#` or `;`.
fn valid_psk(psk: &str) -> bool {
    let len = psk.chars().count();
    (1..=MAX_PSK_LEN).contains(&len)
        && psk
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'\\' | b'#' | b';'))
}

/// Identity token used for `srcid`/`dstid` and RADIUS NAS identifiers:
/// printable ASCII without whitespace, control characters, quotes, backslash
/// or comment/semicolon characters.
fn valid_identity_token(value: &str) -> bool {
    (1..=256).contains(&value.chars().count())
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'\\' | b'#' | b';'))
}

/// A tunnel traffic selector must be a non-default unicast network: prefix
/// length greater than zero, and the network address must not be unspecified,
/// multicast or (for IPv4) broadcast.
fn valid_tunnel_network(net: &IpNet) -> bool {
    if net.prefix_len() == 0 {
        return false;
    }
    match net.trunc() {
        IpNet::V4(v4) => {
            let addr = v4.network();
            !(addr.is_unspecified() || addr.is_multicast() || addr.is_broadcast())
        }
        IpNet::V6(v6) => {
            let addr = v6.network();
            !(addr.is_unspecified() || addr.is_multicast())
        }
    }
}

/// `sasyncd.conf(5)` sharedkey: optional `0x` prefix followed by 32, 48 or 64
/// hex digits (16, 24 or 32 bytes for AES-128, AES-192 or AES-256).
fn valid_sharedkey(key: &str) -> bool {
    let hex = key.strip_prefix("0x").unwrap_or(key);
    matches!(hex.len(), 32 | 48 | 64) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

impl IpsecConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if self.enabled && self.tunnels.is_empty() && !self.sasyncd_enabled {
            report.error(
                "tunnels",
                "tunnels_required",
                "at least one IPsec tunnel is required when enabled without sasyncd",
            );
        }

        let mut seen_names: HashSet<&str> = HashSet::new();
        let mut seen_ikev1_remote_gateways: HashSet<IpAddr> = HashSet::new();

        for (i, tunnel) in self.tunnels.iter().enumerate() {
            let base = format!("tunnels[{i}]");

            if !valid_tunnel_name(&tunnel.name) {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    format!(
                        "tunnel name must match ^[a-z][a-z0-9_-]{{0,31}}$: {:?}",
                        tunnel.name
                    ),
                );
            }
            if !seen_names.insert(tunnel.name.as_str()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    format!("duplicate tunnel name: {:?}", tunnel.name),
                );
            }

            if !valid_usable_ip(tunnel.local_gateway) {
                report.error(
                    format!("{base}.local_gateway"),
                    "invalid_gateway",
                    format!(
                        "{} is not a usable unicast gateway address",
                        tunnel.local_gateway
                    ),
                );
            }
            if !valid_usable_ip(tunnel.remote_gateway) {
                report.error(
                    format!("{base}.remote_gateway"),
                    "invalid_gateway",
                    format!(
                        "{} is not a usable unicast gateway address",
                        tunnel.remote_gateway
                    ),
                );
            }
            if tunnel.local_gateway == tunnel.remote_gateway {
                report.error(
                    format!("{base}.remote_gateway"),
                    "same_gateway",
                    "local and remote gateway must be different addresses",
                );
            }

            for (field, network) in [
                ("local_network", &tunnel.local_network),
                ("remote_network", &tunnel.remote_network),
            ] {
                if network.prefix_len() == 0 {
                    report.error(
                        format!("{base}.{field}"),
                        "default_route_not_allowed",
                        "default routes (prefix length 0) must not be used as tunnel networks",
                    );
                } else if !valid_tunnel_network(network) {
                    report.error(
                        format!("{base}.{field}"),
                        "invalid_network",
                        "tunnel network must be a unicast network address",
                    );
                }
                if tunnel.version == IpsecIkeVersion::Ikev1 && matches!(network, IpNet::V6(_)) {
                    report.error(
                        format!("{base}.{field}"),
                        "ikev1_ipv4_required",
                        "IKEv1 (isakmpd) tunnel networks must be IPv4; use IKEv2 for IPv6 selectors",
                    );
                }
            }

            if tunnel.version == IpsecIkeVersion::Ikev1 {
                if tunnel.auth == IpsecAuth::Certificate {
                    report.error(
                        format!("{base}.auth"),
                        "certificate_not_supported_for_ikev1",
                        "IKEv1 (isakmpd) does not support certificate authentication; use IKEv2",
                    );
                }
                if tunnel.auth != IpsecAuth::Certificate && tunnel.psk.is_none() {
                    report.error(
                        format!("{base}.psk"),
                        "psk_required",
                        "IKEv1 (isakmpd) requires a pre-shared key",
                    );
                }
                if !seen_ikev1_remote_gateways.insert(tunnel.remote_gateway) {
                    report.error(
                        format!("{base}.remote_gateway"),
                        "duplicate_remote_gateway",
                        format!(
                            "remote gateway {} is used by more than one IKEv1 tunnel; isakmpd keys [Phase 1] by remote address",
                            tunnel.remote_gateway
                        ),
                    );
                }
            }

            if tunnel.version == IpsecIkeVersion::Ikev2
                && tunnel.auth == IpsecAuth::Psk
                && tunnel.ikeauth.is_none()
                && tunnel.psk.is_none()
            {
                report.error(
                    format!("{base}.psk"),
                    "psk_required",
                    "IKEv2 PSK authentication requires a pre-shared key",
                );
            }

            if let Some(psk) = &tunnel.psk {
                if !valid_psk(psk) {
                    report.error(
                        format!("{base}.psk"),
                        "invalid_psk",
                        "PSK must be 1..=128 visible ASCII characters without whitespace, control characters, quotes, backslash, '#' or ';'",
                    );
                }
            }

            for (field, path) in [
                ("local_cert_path", &tunnel.local_cert_path),
                ("local_key_path", &tunnel.local_key_path),
                ("ca_path", &tunnel.ca_path),
            ] {
                if let Some(path) = path {
                    if !valid_abs_path(path) {
                        report.error(
                            format!("{base}.{field}"),
                            "invalid_path",
                            format!("{field} must be an absolute safe path: {path:?}"),
                        );
                    }
                }
            }
            if tunnel.auth == IpsecAuth::Certificate {
                if tunnel.local_cert_path.is_none() {
                    report.error(
                        format!("{base}.local_cert_path"),
                        "cert_required",
                        "certificate authentication requires a local certificate path",
                    );
                }
                if tunnel.local_key_path.is_none() {
                    report.error(
                        format!("{base}.local_key_path"),
                        "key_required",
                        "certificate authentication requires a local private key path",
                    );
                }
            }
            if let Some(srcid) = &tunnel.srcid {
                if !valid_identity_token(srcid) {
                    report.error(
                        format!("{base}.srcid"),
                        "invalid_srcid",
                        "srcid must be a non-empty safe identity token",
                    );
                }
            }
            if let Some(dstid) = &tunnel.dstid {
                if !valid_identity_token(dstid) {
                    report.error(
                        format!("{base}.dstid"),
                        "invalid_dstid",
                        "dstid must be a non-empty safe identity token",
                    );
                }
            }
            let mobile = tunnel.config_pool.is_some()
                || tunnel.request_address
                || !tunnel.dns_servers.is_empty();
            if let Some(pool) = &tunnel.config_pool {
                if pool.prefix_len() == 0 || !valid_tunnel_network(pool) {
                    report.error(
                        format!("{base}.config_pool"),
                        "invalid_pool",
                        "config pool must be a non-default unicast network prefix",
                    );
                }
            }
            if tunnel.request_address && tunnel.config_pool.is_none() {
                report.error(
                    format!("{base}.config_pool"),
                    "config_pool_required",
                    "request_address requires a config_pool prefix",
                );
            }
            if mobile && tunnel.version == IpsecIkeVersion::Ikev1 {
                report.error(
                    format!("{base}.config_pool"),
                    "mobile_not_supported_for_ikev1",
                    "mobile configuration payload options require IKEv2 (iked)",
                );
            }
            for (j, server) in tunnel.dns_servers.iter().enumerate() {
                if !valid_usable_ip(*server) {
                    report.error(
                        format!("{base}.dns_servers[{j}]"),
                        "invalid_ip",
                        format!("{server} is not a usable unicast DNS server address"),
                    );
                }
            }
            if matches!(tunnel.ikeauth, Some(IpsecAuthMethod::EapRadius)) && self.radius.is_none() {
                report.error(
                    format!("{base}.ikeauth"),
                    "radius_required",
                    "EAP RADIUS authentication requires a radius configuration",
                );
            }
            if mobile
                && tunnel.version == IpsecIkeVersion::Ikev2
                && tunnel.auth != IpsecAuth::Certificate
                && tunnel.ikeauth.is_none()
                && tunnel.psk.is_some()
            {
                report.error(
                    format!("{base}.ikeauth"),
                    "mobile_auth_required",
                    "mobile tunnels require certificate authentication or an EAP/ikeauth method",
                );
            }
        }

        let mut seen_peers: HashSet<IpAddr> = HashSet::new();
        for (i, peer) in self.sasyncd_peers.iter().enumerate() {
            let base = format!("sasyncd_peers[{i}]");
            if !valid_usable_ip(*peer) {
                report.error(
                    base.clone(),
                    "invalid_peer",
                    format!("{peer} is not a usable unicast sasyncd peer address"),
                );
            }
            if !seen_peers.insert(*peer) {
                report.error(
                    base,
                    "duplicate_peer",
                    format!("duplicate sasyncd peer address: {peer}"),
                );
            }
        }

        if let Some(interface) = &self.sasyncd_interface {
            if !valid_ifname(interface) {
                report.error(
                    "sasyncd_interface",
                    "invalid_interface",
                    format!(
                        "invalid OpenBSD interface name for sasyncd (expected e.g. carp1): {interface:?}"
                    ),
                );
            }
        }
        if let Some(sharedkey) = &self.sasyncd_sharedkey {
            if !valid_sharedkey(sharedkey) {
                report.error(
                    "sasyncd_sharedkey",
                    "invalid_sharedkey",
                    "sasyncd sharedkey must be 32, 48 or 64 hex characters, optionally prefixed with 0x (16, 24 or 32 bytes)",
                );
            }
        }

        if self.sasyncd_enabled {
            if self.sasyncd_peers.is_empty() {
                report.error(
                    "sasyncd_peers",
                    "peers_required",
                    "at least one sasyncd peer is required when sasyncd is enabled",
                );
            }
            if self.sasyncd_interface.is_none() {
                report.error(
                    "sasyncd_interface",
                    "interface_required",
                    "a carp interface is required when sasyncd is enabled",
                );
            }
            if self.sasyncd_sharedkey.is_none() {
                report.error(
                    "sasyncd_sharedkey",
                    "sharedkey_required",
                    "a sharedkey is required when sasyncd is enabled",
                );
            }
        }

        if let Some(radius) = &self.radius {
            if !valid_usable_ip(radius.server) {
                report.error(
                    "radius.server",
                    "invalid_server",
                    format!(
                        "{} is not a usable unicast RADIUS server address",
                        radius.server
                    ),
                );
            }
            if radius.port == Some(0) {
                report.error("radius.port", "invalid_port", "RADIUS port must not be 0");
            }
            if !valid_shared_secret(&radius.secret) {
                report.error(
                    "radius.secret",
                    "invalid_secret",
                    "RADIUS secret must be 16..=128 visible ASCII characters without whitespace, control characters or quotes",
                );
            }
            if let Some(nas_id) = &radius.nas_id {
                if !valid_identity_token(nas_id) {
                    report.error(
                        "radius.nas_id",
                        "invalid_nas_id",
                        "RADIUS NAS identifier must be a non-empty safe identity token",
                    );
                }
            }
        }

        crate::util::log_validation("ipsec", &report);
        report
    }

    pub fn has_ikev2(&self) -> bool {
        self.tunnels
            .iter()
            .any(|tunnel| tunnel.version == IpsecIkeVersion::Ikev2)
    }

    pub fn has_ikev1(&self) -> bool {
        self.tunnels
            .iter()
            .any(|tunnel| tunnel.version == IpsecIkeVersion::Ikev1)
    }

    pub fn render_iked_conf(&self) -> String {
        render_iked_conf(self)
    }

    pub fn render_isakmpd_conf(&self) -> String {
        render_isakmpd_conf(self)
    }

    pub fn render_sasyncd_conf(&self) -> String {
        render_sasyncd_conf(self)
    }

    /// Resolve the `sasyncd` control target from the configured IKE versions.
    /// The default `iked` control automatically targets `isakmpd` for
    /// IKEv1-only deployments and `all` when both daemons are in use.
    pub fn effective_sasyncd_control(&self) -> SasyncdControl {
        match self.sasyncd_control {
            SasyncdControl::Iked if self.has_ikev1() && !self.has_ikev2() => {
                SasyncdControl::Isakmpd
            }
            SasyncdControl::Iked if self.has_ikev1() && self.has_ikev2() => SasyncdControl::All,
            other => other,
        }
    }
}

/// Render an OpenBSD `iked.conf(5)` file for the IKEv2 tunnels.
///
/// The output starts with the managed-file header even when there are no
/// IKEv2 tunnels (comment-only configurations are accepted by `iked -n`).
/// PSK and RADIUS secrets are emitted inside double quotes; validate the
/// configuration before rendering and store derived artifacts as 0600.
/// Certificate/key/CA paths are metadata for installing PKI files under
/// `/etc/iked/`; `iked.conf` has no path directives. RADIUS `nas_id` is
/// validated but not rendered because OpenBSD 8.0 `iked` rejects a `nasid`
/// option (`iked -n` syntax error). Logs tunnel count and output size at
/// `debug`; secrets are never logged.
pub fn render_iked_conf(config: &IpsecConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    if let Some(radius) = &config.radius {
        let _ = write!(out, "radius server {}", radius.server);
        if let Some(port) = radius.port {
            let _ = write!(out, " port {port}");
        }
        let _ = writeln!(out, " secret \"{}\"", escape_quoted(&radius.secret));
    }
    let mut tunnels = 0usize;
    for tunnel in config
        .tunnels
        .iter()
        .filter(|tunnel| tunnel.version == IpsecIkeVersion::Ikev2)
    {
        tunnels += 1;
        let mode = match tunnel.mode {
            IpsecMode::Active => "active",
            IpsecMode::Passive => "passive",
        };
        let mut line = format!(
            "ikev2 \"{}\" {} esp \\\n    from {} to {} \\\n    local {} peer {}",
            escape_quoted(&tunnel.name),
            mode,
            cidr_network(&tunnel.local_network),
            cidr_network(&tunnel.remote_network),
            tunnel.local_gateway,
            tunnel.remote_gateway
        );
        if let Some(psk) = &tunnel.psk {
            let _ = write!(line, " \\\n    psk \"{}\"", escape_quoted(psk));
        }
        let mut identity = Vec::new();
        if let Some(srcid) = &tunnel.srcid {
            identity.push(format!("srcid {srcid}"));
        }
        if let Some(dstid) = &tunnel.dstid {
            identity.push(format!("dstid {dstid}"));
        }
        if !identity.is_empty() {
            let _ = write!(line, " \\\n    {}", identity.join(" "));
        }
        if let Some(method) = tunnel.ikeauth {
            let _ = write!(line, " \\\n    {}", method.keyword());
        }
        if let Some(pool) = &tunnel.config_pool {
            let keyword = if tunnel.request_address {
                "request"
            } else {
                "config"
            };
            let _ = write!(line, " \\\n    {keyword} address {}", cidr_network(pool));
        }
        for server in &tunnel.dns_servers {
            let _ = write!(line, " \\\n    config name-server {server}");
        }
        out.push_str(&line);
        out.push('\n');
    }
    tracing::debug!(
        artifact = "iked.conf",
        tunnels = tunnels,
        has_radius = config.radius.is_some(),
        bytes = out.len(),
        "rendered iked configuration"
    );
    out
}

/// Format an IPv4 network/mask pair for an `isakmpd.conf` ID section. The
/// renderer must never panic on an invalid configuration, so IPv6 networks
/// (rejected by validation for IKEv1) fall back to the network address and
/// prefix length.
fn subnet_parts(net: &IpNet) -> (String, String) {
    match net {
        IpNet::V4(v4) => (v4.network().to_string(), v4.netmask().to_string()),
        IpNet::V6(v6) => (v6.network().to_string(), v6.prefix_len().to_string()),
    }
}

/// Render an OpenBSD `isakmpd.conf(5)` file for the IKEv1 tunnels.
///
/// `Use-Keynote=no` is always emitted in `[General]` so the generated
/// configuration does not depend on a KeyNote policy file. When no IKEv1
/// tunnel is configured, the result is only the managed header and that
/// minimal `[General]` section. PSKs are emitted as `Authentication=` values;
/// validate before rendering and store derived artifacts as 0600. Logs
/// tunnel count and output size at `debug`; PSKs are never logged.
pub fn render_isakmpd_conf(config: &IpsecConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n[General]\nUse-Keynote=no\n");

    let tunnels: Vec<&IpsecTunnel> = config
        .tunnels
        .iter()
        .filter(|tunnel| tunnel.version == IpsecIkeVersion::Ikev1)
        .collect();
    if tunnels.is_empty() {
        tracing::debug!(
            artifact = "isakmpd.conf",
            tunnels = 0usize,
            bytes = out.len(),
            "rendered isakmpd configuration"
        );
        return out;
    }

    out.push('\n');
    out.push_str("[Phase 1]\n");
    for tunnel in &tunnels {
        let _ = writeln!(
            out,
            "{}= ISAKMP-peer-{}",
            tunnel.remote_gateway, tunnel.name
        );
    }

    out.push('\n');
    out.push_str("[Phase 2]\n");
    let connections: Vec<String> = tunnels
        .iter()
        .map(|tunnel| format!("IPsec-{}", tunnel.name))
        .collect();
    let _ = writeln!(out, "Connections= {}", connections.join(","));

    for tunnel in &tunnels {
        let _ = writeln!(out);
        let _ = writeln!(out, "[ISAKMP-peer-{}]", tunnel.name);
        out.push_str("Phase= 1\n");
        let _ = writeln!(out, "Local-address= {}", tunnel.local_gateway);
        let _ = writeln!(out, "Address= {}", tunnel.remote_gateway);
        out.push_str("Configuration= Phase1-psk\n");
        if let Some(psk) = &tunnel.psk {
            let _ = writeln!(out, "Authentication= {psk}");
        }

        let (local_net, local_mask) = subnet_parts(&tunnel.local_network);
        let (remote_net, remote_mask) = subnet_parts(&tunnel.remote_network);

        let _ = writeln!(out);
        let _ = writeln!(out, "[IPsec-{}]", tunnel.name);
        out.push_str("Phase= 2\n");
        let _ = writeln!(out, "ISAKMP-peer= ISAKMP-peer-{}", tunnel.name);
        out.push_str("Configuration= Default-quick-mode\n");
        let _ = writeln!(out, "Local-ID= Net-{}-local", tunnel.name);
        let _ = writeln!(out, "Remote-ID= Net-{}-remote", tunnel.name);

        let _ = writeln!(out);
        let _ = writeln!(out, "[Net-{}-local]", tunnel.name);
        out.push_str("ID-type= IPV4_ADDR_SUBNET\n");
        let _ = writeln!(out, "Network= {local_net}");
        let _ = writeln!(out, "Netmask= {local_mask}");

        let _ = writeln!(out);
        let _ = writeln!(out, "[Net-{}-remote]", tunnel.name);
        out.push_str("ID-type= IPV4_ADDR_SUBNET\n");
        let _ = writeln!(out, "Network= {remote_net}");
        let _ = writeln!(out, "Netmask= {remote_mask}");
    }

    out.push('\n');
    out.push_str("[Default-quick-mode]\n");
    out.push_str("EXCHANGE_TYPE= QUICK_MODE\n");
    out.push_str("Suites= QM-ESP-AES-256-SHA2-256-PFS-GRP14-SUITE\n");
    // isakmpd's built-in Default-phase-1-configuration only offers RSA
    // signature authentication. Render an explicit pre-shared-key Phase 1
    // configuration with strong SHA-2 and MODP-2048 defaults so PSK peers
    // negotiate Main Mode with PRE_SHARED.
    out.push('\n');
    out.push_str("[Phase1-psk]\n");
    out.push_str("EXCHANGE_TYPE= ID_PROT\n");
    out.push_str("Transforms= Phase1-psk-xf\n");
    out.push('\n');
    out.push_str("[Phase1-psk-xf]\n");
    out.push_str("ENCRYPTION_ALGORITHM= AES_CBC\n");
    out.push_str("KEY_LENGTH= 256,256:256\n");
    out.push_str("HASH_ALGORITHM= SHA2_256\n");
    out.push_str("AUTHENTICATION_METHOD= PRE_SHARED\n");
    out.push_str("GROUP_DESCRIPTION= MODP_2048\n");
    out.push_str("Life= LIFE_MAIN_MODE\n");
    tracing::debug!(
        artifact = "isakmpd.conf",
        tunnels = tunnels.len(),
        bytes = out.len(),
        "rendered isakmpd configuration"
    );
    out
}

/// Render an OpenBSD `sasyncd.conf(5)` file.
///
/// When `sasyncd_enabled` is false only the managed header is returned. The
/// shared key is rendered with a `0x` prefix (added when absent) and is
/// secret material; store derived artifacts as 0600 and redact it in API/UI
/// output. Logs peer count and output size at `debug`; the shared key is
/// never logged.
pub fn render_sasyncd_conf(config: &IpsecConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    if !config.sasyncd_enabled {
        tracing::debug!(
            artifact = "sasyncd.conf",
            peers = 0usize,
            bytes = out.len(),
            "rendered sasyncd configuration"
        );
        return out;
    }

    for peer in &config.sasyncd_peers {
        let _ = writeln!(out, "peer {peer}");
    }
    if let Some(interface) = &config.sasyncd_interface {
        let _ = writeln!(out, "interface {interface}");
    }
    if let Some(sharedkey) = &config.sasyncd_sharedkey {
        if sharedkey.starts_with("0x") {
            let _ = writeln!(out, "sharedkey {sharedkey}");
        } else {
            let _ = writeln!(out, "sharedkey 0x{sharedkey}");
        }
    }
    let control = match config.effective_sasyncd_control() {
        SasyncdControl::Iked => "iked",
        SasyncdControl::Isakmpd => "isakmpd",
        SasyncdControl::All => "all",
        SasyncdControl::None => "none",
    };
    let _ = writeln!(out, "control {control}");
    tracing::debug!(
        artifact = "sasyncd.conf",
        peers = config.sasyncd_peers.len(),
        bytes = out.len(),
        "rendered sasyncd configuration"
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_rules() {
        assert!(valid_tunnel_name("lan"));
        assert!(valid_tunnel_name("branch-office_1"));
        assert!(!valid_tunnel_name("1lan"));
        assert!(!valid_tunnel_name("LAN"));
        assert!(!valid_tunnel_name("lan\n"));
        assert!(!valid_tunnel_name(&"a".repeat(33)));

        assert!(valid_psk("SuperSecretPSK2026"));
        assert!(valid_psk(&"x".repeat(128)));
        assert!(!valid_psk(""));
        assert!(!valid_psk(&"x".repeat(129)));
        assert!(!valid_psk("has space"));
        assert!(!valid_psk("line\nbreak"));
        assert!(!valid_psk("quote\""));
        assert!(!valid_psk("back\\slash"));
        assert!(!valid_psk("hash#mark"));
        assert!(!valid_psk("semi;colon"));

        let key32 = "0123456789abcdef0123456789abcdef";
        let key48 = "0123456789abcdef0123456789abcdef0123456789abcdef";
        let key64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(valid_sharedkey(key32));
        assert!(valid_sharedkey(&format!("0x{key48}")));
        assert!(valid_sharedkey(key64));
        assert!(!valid_sharedkey("0123456789abcdef"));
        assert!(!valid_sharedkey(&format!("0x{}", &key64[..63])));
        assert!(!valid_sharedkey(&format!("0X{key32}")));
        assert!(!valid_sharedkey(&format!("0x{}g", &key32[..31])));
    }
}
