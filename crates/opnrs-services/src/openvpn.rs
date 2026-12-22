//! OpenVPN instance model and configuration renderer.
//!
//! OpenVPN is an optional OpenBSD package. Each enabled instance gets a
//! private configuration file below `/etc/opnrs/openvpn/` and a generated
//! rc.d wrapper so multiple server/client instances can run side by side.

use crate::util::{
    valid_abs_path, valid_description, valid_ifname, valid_secret_token, valid_usable_ip,
};
use ipnet::IpNet;
use opnrs_core::validation::ValidationReport;
use opnrs_core::Id;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fmt::Write as _;
use std::net::IpAddr;

pub const OPENVPN_DIR: &str = "etc/opnrs/openvpn";
pub const OPENVPN_RC_PREFIX: &str = "opnrs_openvpn_";

fn default_openvpn_proto() -> OpenVpnProto {
    OpenVpnProto::Udp
}

fn default_openvpn_port() -> u16 {
    1194
}

fn default_dev() -> String {
    "tun".to_string()
}

fn default_cipher() -> String {
    "AES-256-GCM".to_string()
}

fn default_auth() -> String {
    "SHA256".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OpenVpnRole {
    #[default]
    Server,
    Client,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OpenVpnProto {
    #[default]
    Udp,
    Tcp,
}

impl OpenVpnProto {
    pub fn as_str(self) -> &'static str {
        match self {
            OpenVpnProto::Udp => "udp",
            OpenVpnProto::Tcp => "tcp",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenVpnInstance {
    pub id: Id,
    pub name: String,
    pub enabled: bool,
    pub role: OpenVpnRole,
    pub proto: OpenVpnProto,
    pub port: u16,
    pub dev: String,
    /// Local tunnel network for server mode (for example 10.8.0.0/24).
    pub server_network: Option<IpNet>,
    /// Remote host for client mode.
    pub remote_host: Option<String>,
    pub remote_port: Option<u16>,
    pub ca_path: String,
    pub cert_path: String,
    pub key_path: String,
    /// Optional tls-crypt or tls-auth key file.
    pub tls_key_path: Option<String>,
    /// Client username for `auth-user-pass` (server mode may ignore it).
    pub auth_user: Option<String>,
    /// Client password for `auth-user-pass` (secret, stored 0600).
    pub auth_password: Option<String>,
    pub cipher: String,
    pub auth: String,
    pub client_to_client: bool,
    pub redirect_gateway: bool,
    pub push_routes: Vec<IpNet>,
    pub push_dns: Vec<IpAddr>,
    pub keepalive_interval: u32,
    pub keepalive_timeout: u32,
    pub description: String,
}

impl Default for OpenVpnInstance {
    fn default() -> Self {
        OpenVpnInstance {
            id: Id::default(),
            name: String::new(),
            enabled: true,
            role: OpenVpnRole::Server,
            proto: default_openvpn_proto(),
            port: default_openvpn_port(),
            dev: default_dev(),
            server_network: None,
            remote_host: None,
            remote_port: None,
            ca_path: String::new(),
            cert_path: String::new(),
            key_path: String::new(),
            tls_key_path: None,
            auth_user: None,
            auth_password: None,
            cipher: default_cipher(),
            auth: default_auth(),
            client_to_client: false,
            redirect_gateway: false,
            push_routes: Vec::new(),
            push_dns: Vec::new(),
            keepalive_interval: 10,
            keepalive_timeout: 120,
            description: String::new(),
        }
    }
}

impl fmt::Debug for OpenVpnInstance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenVpnInstance")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("enabled", &self.enabled)
            .field("role", &self.role)
            .field("proto", &self.proto)
            .field("port", &self.port)
            .field("dev", &self.dev)
            .field("server_network", &self.server_network)
            .field("remote_host", &self.remote_host)
            .field("remote_port", &self.remote_port)
            .field("ca_path", &self.ca_path)
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .field("tls_key_path", &self.tls_key_path)
            .field("auth_user", &self.auth_user)
            .field(
                "auth_password",
                &self.auth_password.as_ref().map(|_| "<redacted>"),
            )
            .field("cipher", &self.cipher)
            .field("auth", &self.auth)
            .field("client_to_client", &self.client_to_client)
            .field("redirect_gateway", &self.redirect_gateway)
            .field("push_routes", &self.push_routes)
            .field("push_dns", &self.push_dns)
            .field("keepalive_interval", &self.keepalive_interval)
            .field("keepalive_timeout", &self.keepalive_timeout)
            .field("description", &self.description)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct OpenVpnConfig {
    pub enabled: bool,
    pub instances: Vec<OpenVpnInstance>,
}

impl fmt::Debug for OpenVpnConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenVpnConfig")
            .field("enabled", &self.enabled)
            .field("instances", &self.instances)
            .finish()
    }
}

fn valid_cipher(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_remote_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.chars().any(|c| c.is_whitespace() || c.is_control())
        && !host.contains('/')
        && (host.parse::<IpAddr>().is_ok()
            || host.split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
}

/// OpenVPN instance name must produce a valid rc.d service name
/// (`opnrs_openvpn_<name>`, max 32 chars, lowercase letters/digits/underscore).
pub fn valid_openvpn_instance_name(name: &str) -> bool {
    const MAX_NAME_LEN: usize = 32 - OPENVPN_RC_PREFIX.len();
    let bytes = name.as_bytes();
    (1..=MAX_NAME_LEN).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

impl OpenVpnInstance {
    pub fn rc_service_name(&self) -> String {
        format!("{OPENVPN_RC_PREFIX}{}", self.name)
    }

    pub fn has_secret(&self) -> bool {
        self.auth_password.as_deref().is_some_and(|p| !p.is_empty())
    }
}

impl OpenVpnConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();
        if self.enabled && !self.instances.iter().any(|i| i.enabled) {
            report.error(
                "instances",
                "instances_required",
                "at least one enabled OpenVPN instance is required when OpenVPN is enabled",
            );
        }
        let mut seen_names = HashSet::new();
        let mut seen_ids = HashSet::new();
        for (i, inst) in self.instances.iter().enumerate() {
            let base = format!("instances[{i}]");
            if !seen_ids.insert(&inst.id) {
                report.error(
                    format!("{base}.id"),
                    "duplicate_id",
                    "duplicate OpenVPN instance id",
                );
            }
            if !valid_openvpn_instance_name(&inst.name) {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    "instance name must be 1..=18 lowercase ASCII letters, digits or underscores so the generated rc.d service name is valid",
                );
            } else if !seen_names.insert(inst.name.as_str()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    format!("duplicate OpenVPN instance name: {:?}", inst.name),
                );
            }
            if inst.port == 0 {
                report.error(
                    format!("{base}.port"),
                    "invalid_port",
                    "port must be 1..=65535",
                );
            }
            if !valid_ifname(&inst.dev) {
                report.error(
                    format!("{base}.dev"),
                    "invalid_dev",
                    format!("device must be a tun/device name: {:?}", inst.dev),
                );
            }
            for (field, value) in [
                ("ca_path", &inst.ca_path),
                ("cert_path", &inst.cert_path),
                ("key_path", &inst.key_path),
            ] {
                if value.is_empty() || !valid_abs_path(value) {
                    report.error(
                        format!("{base}.{field}"),
                        "invalid_path",
                        format!("{field} must be a safe absolute path"),
                    );
                }
            }
            if let Some(path) = &inst.tls_key_path {
                if !valid_abs_path(path) {
                    report.error(
                        format!("{base}.tls_key_path"),
                        "invalid_path",
                        "tls key path must be a safe absolute path",
                    );
                }
            }
            if let Some(user) = &inst.auth_user {
                if user.is_empty() || !valid_secret_token(user) {
                    report.error(
                        format!("{base}.auth_user"),
                        "invalid_user",
                        "auth user must be a safe token",
                    );
                }
                if inst.auth_password.as_deref().unwrap_or("").is_empty() {
                    report.error(
                        format!("{base}.auth_password"),
                        "password_required",
                        "auth_user requires auth_password",
                    );
                }
            }
            if let Some(pw) = &inst.auth_password {
                if pw.chars().any(|c| c.is_control()) || pw.len() > 256 {
                    report.error(
                        format!("{base}.auth_password"),
                        "invalid_password",
                        "auth password must not contain control characters",
                    );
                }
            }
            match inst.role {
                OpenVpnRole::Server => {
                    if inst.server_network.is_none() {
                        report.error(
                            format!("{base}.server_network"),
                            "server_network_required",
                            "server mode requires a tunnel network",
                        );
                    }
                }
                OpenVpnRole::Client => match &inst.remote_host {
                    None => report.error(
                        format!("{base}.remote_host"),
                        "remote_required",
                        "client mode requires a remote host",
                    ),
                    Some(host) => {
                        if !valid_remote_host(host) {
                            report.error(
                                format!("{base}.remote_host"),
                                "invalid_remote_host",
                                "remote host is invalid",
                            );
                        }
                    }
                },
            }
            if let Some(port) = inst.remote_port {
                if port == 0 {
                    report.error(
                        format!("{base}.remote_port"),
                        "invalid_port",
                        "remote port must be 1..=65535",
                    );
                }
            }
            if !valid_cipher(&inst.cipher) {
                report.error(
                    format!("{base}.cipher"),
                    "invalid_cipher",
                    "cipher must be a safe OpenVPN cipher name",
                );
            }
            if !valid_cipher(&inst.auth) {
                report.error(
                    format!("{base}.auth"),
                    "invalid_auth",
                    "auth must be a safe OpenVPN digest name",
                );
            }
            for (j, dns) in inst.push_dns.iter().enumerate() {
                if !valid_usable_ip(*dns) {
                    report.error(
                        format!("{base}.push_dns[{j}]"),
                        "invalid_ip",
                        format!("{dns} is not a usable DNS server"),
                    );
                }
            }
            if inst.keepalive_interval == 0
                || inst.keepalive_timeout == 0
                || inst.keepalive_interval >= inst.keepalive_timeout
            {
                report.error(
                    format!("{base}.keepalive_interval"),
                    "invalid_keepalive",
                    "keepalive interval must be > 0 and less than timeout",
                );
            }
            if !valid_description(&inst.description) {
                report.error(
                    format!("{base}.description"),
                    "invalid_description",
                    "description must be at most 128 characters without control characters",
                );
            }
        }
        crate::util::log_validation("openvpn", &report);
        report
    }

    pub fn enabled_instances(&self) -> impl Iterator<Item = &OpenVpnInstance> {
        self.instances.iter().filter(|i| i.enabled)
    }
}

/// Render the `.conf` file for one OpenVPN instance.
pub fn render_instance_conf(inst: &OpenVpnInstance) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    match inst.role {
        OpenVpnRole::Server => out.push_str("mode server\n"),
        OpenVpnRole::Client => out.push_str("client\n"),
    }
    let _ = writeln!(out, "proto {}", inst.proto.as_str());
    let _ = writeln!(out, "port {}", inst.port);
    let _ = writeln!(out, "dev {}", inst.dev);
    let _ = writeln!(out, "ca {}", inst.ca_path);
    let _ = writeln!(out, "cert {}", inst.cert_path);
    let _ = writeln!(out, "key {}", inst.key_path);
    if let Some(tls) = &inst.tls_key_path {
        let _ = writeln!(out, "tls-crypt {tls}");
    }
    let _ = writeln!(out, "cipher {}", inst.cipher);
    let _ = writeln!(out, "auth {}", inst.auth);
    out.push_str("persist-key\npersist-tun\nverb 3\n");
    let _ = writeln!(
        out,
        "keepalive {} {}",
        inst.keepalive_interval, inst.keepalive_timeout
    );
    match inst.role {
        OpenVpnRole::Server => {
            if let Some(net) = inst.server_network {
                let _ = writeln!(out, "server {} {}", net.network(), net.netmask());
            }
            out.push_str("tls-server\n");
            if inst.client_to_client {
                out.push_str("client-to-client\n");
            }
            for route in &inst.push_routes {
                let _ = writeln!(
                    out,
                    "push \"route {} {}\"",
                    route.network(),
                    route.netmask()
                );
            }
            for dns in &inst.push_dns {
                let _ = writeln!(out, "push \"dhcp-option DNS {dns}\"");
            }
        }
        OpenVpnRole::Client => {
            if let Some(host) = &inst.remote_host {
                let _ = writeln!(
                    out,
                    "remote {} {}",
                    host,
                    inst.remote_port.unwrap_or(inst.port)
                );
            }
            out.push_str("tls-client\nremote-cert-tls server\n");
            if inst.redirect_gateway {
                out.push_str("redirect-gateway def1\n");
            }
            for route in &inst.push_routes {
                let _ = writeln!(out, "route {} {}", route.network(), route.netmask());
            }
            if inst.auth_user.is_some() {
                let _ = writeln!(out, "auth-user-pass {OPENVPN_DIR}/{}.auth", inst.name);
            }
        }
    }
    out
}

/// Render the auth-user-pass file for one instance (username and password on
/// separate lines). Must be installed with mode 0600.
pub fn render_instance_auth(inst: &OpenVpnInstance) -> Option<String> {
    let user = inst.auth_user.as_deref()?;
    let password = inst.auth_password.as_deref().unwrap_or("");
    Some(format!("{user}\n{password}\n"))
}

/// Render an rc.d script that starts one OpenVPN instance under its own
/// service name, so several instances can be managed independently.
pub fn render_rc_script(inst: &OpenVpnInstance) -> String {
    // OpenBSD rc.d requires ksh. OpenVPN opens a tun(4) device, which needs
    // root privileges; the package's own rc.d script also runs as root. Use
    // --daemon so rc.subr can match the daemonized process and return.
    format!(
        "#!/bin/ksh\n# Managed by opnrs - do not edit\n# service: {OPENVPN_RC_PREFIX}{}\ndaemon=\"/usr/local/sbin/openvpn\"\ndaemon_flags=\"--daemon --config /{OPENVPN_DIR}/{}.conf\"\n. /etc/rc.d/rc.subr\nrc_cmd $1\n",
        inst.name,
        inst.name
    )
}

/// Redact secrets before returning configuration to a UI/API caller.
pub fn redact_openvpn(config: &mut OpenVpnConfig) {
    for inst in &mut config.instances {
        if let Some(pw) = &mut inst.auth_password {
            if !pw.is_empty() {
                *pw = "[redacted]".into();
            }
        }
    }
}

fn same_transport_and_trust(a: &OpenVpnInstance, b: &OpenVpnInstance) -> bool {
    a.proto == b.proto
        && a.role == b.role
        && a.port == b.port
        && a.dev == b.dev
        && a.server_network == b.server_network
        && a.remote_host == b.remote_host
        && a.remote_port == b.remote_port
        && a.ca_path == b.ca_path
        && a.cert_path == b.cert_path
        && a.key_path == b.key_path
        && a.tls_key_path == b.tls_key_path
        && a.auth_user == b.auth_user
        && a.cipher == b.cipher
        && a.auth == b.auth
}

/// Restore redacted secrets from the previous stored configuration. Instances
/// are matched by id only, and the stored password is restored only when the
/// endpoint and trust settings are unchanged. Reusing a placeholder after
/// changing `remote_host`, `remote_port`, `ca_path`, cert/key paths, role or
/// other transport settings is rejected so a stored credential can never be
/// redirected to a new server.
pub fn preserve_openvpn_secrets(
    config: &mut OpenVpnConfig,
    existing: &OpenVpnConfig,
) -> Result<(), String> {
    for inst in &mut config.instances {
        if inst.auth_password.as_deref() == Some("[redacted]") {
            match existing.instances.iter().find(|o| o.id == inst.id) {
                Some(old) if same_transport_and_trust(inst, old) => {
                    match &old.auth_password {
                        Some(password) => inst.auth_password = Some(password.clone()),
                        None => {
                            return Err(format!(
                                "cannot use [redacted] as a new OpenVPN auth password for `{}`",
                                inst.name
                            ))
                        }
                    }
                }
                Some(_) => {
                    return Err(format!(
                        "cannot reuse [redacted] OpenVPN auth password for `{}` after changing the endpoint or trust settings; supply the password",
                        inst.name
                    ))
                }
                None => {
                    return Err(format!(
                        "cannot use [redacted] as a new OpenVPN auth password for `{}`",
                        inst.name
                    ))
                }
            }
        }
    }
    Ok(())
}
