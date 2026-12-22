//! Internet super-server (`inetd(8)`) configuration model and renderer.

use crate::util::valid_usable_ip;
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InetdSocketType {
    Stream,
    Dgram,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InetdProtocol {
    Tcp,
    Udp,
    Tcp6,
    Udp6,
}

fn default_inetd_user() -> String {
    "nobody".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InetdService {
    pub service: String,
    #[serde(default)]
    pub bind_address: Option<IpAddr>,
    pub socket_type: InetdSocketType,
    pub protocol: InetdProtocol,
    #[serde(default)]
    pub wait: bool,
    #[serde(default)]
    pub max_instances: Option<u8>,
    #[serde(default = "default_inetd_user")]
    pub user: String,
    #[serde(default)]
    pub internal: bool,
    #[serde(default)]
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct InetdConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub services: Vec<InetdService>,
}

const INTERNAL_SERVICES: [&str; 5] = ["echo", "discard", "chargen", "daytime", "time"];

fn valid_service_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
}

fn valid_user(user: &str) -> bool {
    let bytes = user.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0] == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

fn valid_program_path(path: &str) -> bool {
    if !path.starts_with('/') || path.len() < 2 || path.len() > 255 {
        return false;
    }
    path.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'+' | b'-'))
}

fn valid_arg(arg: &str) -> bool {
    !arg.is_empty()
        && arg.len() <= 255
        && arg
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'"' | b'\'' | b'\\' | b';'))
}

fn protocol_is_v6(protocol: InetdProtocol) -> bool {
    matches!(protocol, InetdProtocol::Tcp6 | InetdProtocol::Udp6)
}

fn protocol_is_dgram(protocol: InetdProtocol) -> bool {
    matches!(protocol, InetdProtocol::Udp | InetdProtocol::Udp6)
}

fn socket_type_str(socket_type: InetdSocketType) -> &'static str {
    match socket_type {
        InetdSocketType::Stream => "stream",
        InetdSocketType::Dgram => "dgram",
    }
}

fn protocol_str(protocol: InetdProtocol) -> &'static str {
    match protocol {
        InetdProtocol::Tcp => "tcp",
        InetdProtocol::Udp => "udp",
        InetdProtocol::Tcp6 => "tcp6",
        InetdProtocol::Udp6 => "udp6",
    }
}

impl InetdConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if self.enabled && self.services.is_empty() {
            report.error(
                "services",
                "services_required",
                "at least one inetd service is required when inetd is enabled",
            );
        }

        type ServiceKey = (Option<IpAddr>, String, InetdSocketType, InetdProtocol);
        let mut seen: HashSet<ServiceKey> = HashSet::new();

        for (i, svc) in self.services.iter().enumerate() {
            let base = format!("services[{i}]");

            if !valid_service_name(&svc.service) {
                report.error(
                    format!("{base}.service"),
                    "invalid_service",
                    format!(
                        "service name must match ^[A-Za-z0-9][A-Za-z0-9_-]*$ (max 32 chars): {:?}",
                        svc.service
                    ),
                );
            } else if svc.internal && !INTERNAL_SERVICES.contains(&svc.service.as_str()) {
                report.error(
                    format!("{base}.service"),
                    "invalid_internal_service",
                    format!(
                        "internal service must be one of echo, discard, chargen, daytime, time: {:?}",
                        svc.service
                    ),
                );
            }

            let key: ServiceKey = (
                svc.bind_address,
                svc.service.to_ascii_lowercase(),
                svc.socket_type,
                svc.protocol,
            );
            if !seen.insert(key) {
                report.error(
                    base.clone(),
                    "duplicate_service",
                    format!(
                        "duplicate inetd service entry for {:?} (bind {:?}, {:?}, {:?})",
                        svc.service, svc.bind_address, svc.socket_type, svc.protocol
                    ),
                );
            }

            match svc.bind_address {
                None => report.error(
                    format!("{base}.bind_address"),
                    "bind_address_required",
                    "an explicit unicast bind address is required; wildcard binds are not allowed",
                ),
                Some(addr) => {
                    if !valid_usable_ip(addr) {
                        report.error(
                            format!("{base}.bind_address"),
                            "invalid_bind_address",
                            format!("{addr} is not a usable unicast bind address"),
                        );
                    }
                    if (addr.is_ipv6() != protocol_is_v6(svc.protocol)) && valid_usable_ip(addr) {
                        report.error(
                            format!("{base}.bind_address"),
                            "incompatible_address_family",
                            format!(
                                "bind address {addr} is incompatible with protocol {}",
                                protocol_str(svc.protocol)
                            ),
                        );
                    }
                }
            }

            let dgram = protocol_is_dgram(svc.protocol);
            let compatible = match svc.socket_type {
                InetdSocketType::Stream => !dgram,
                InetdSocketType::Dgram => dgram,
            };
            if !compatible {
                report.error(
                    format!("{base}.protocol"),
                    "incompatible_protocol",
                    format!(
                        "socket type {:?} is incompatible with protocol {}",
                        svc.socket_type,
                        protocol_str(svc.protocol)
                    ),
                );
            }

            if svc.max_instances == Some(0) {
                report.error(
                    format!("{base}.max_instances"),
                    "invalid_max_instances",
                    "max_instances must be between 1 and 255",
                );
            }

            if !valid_user(&svc.user) {
                report.error(
                    format!("{base}.user"),
                    "invalid_user",
                    format!(
                        "user must match ^[a-z_][a-z0-9_-]*$ (max 32 chars): {:?}",
                        svc.user
                    ),
                );
            } else if svc.user == "root" {
                report.error(
                    format!("{base}.user"),
                    "root_user_forbidden",
                    "inetd services must run as a non-root user (for example nobody)",
                );
            }

            if svc.internal {
                if !svc.program.is_empty() {
                    report.error(
                        format!("{base}.program"),
                        "unexpected_program",
                        "internal services must not specify a program",
                    );
                }
                if !svc.args.is_empty() {
                    report.error(
                        format!("{base}.args"),
                        "unexpected_args",
                        "internal services must not specify arguments",
                    );
                }
            } else {
                if svc.program.is_empty() {
                    report.error(
                        format!("{base}.program"),
                        "program_required",
                        "external services require an absolute program path",
                    );
                } else if !valid_program_path(&svc.program) {
                    report.error(
                        format!("{base}.program"),
                        "invalid_program",
                        format!(
                            "program must be an absolute path with safe characters: {:?}",
                            svc.program
                        ),
                    );
                }
                for (j, arg) in svc.args.iter().enumerate() {
                    if !valid_arg(arg) {
                        report.error(
                            format!("{base}.args[{j}]"),
                            "invalid_arg",
                            format!(
                                "argument must be non-empty without whitespace, control characters or quotes: {arg:?}"
                            ),
                        );
                    }
                }
            }
        }

        crate::util::log_validation("inetd", &report);
        report
    }

    pub fn render(&self) -> String {
        render_inetd_conf(self)
    }

    /// Alias for [`InetdConfig::render`] mirroring the free function name.
    pub fn render_inetd_conf(&self) -> String {
        render_inetd_conf(self)
    }
}

/// Render an OpenBSD `inetd.conf(5)` file. Logs service counts and output
/// size at `debug`; program arguments are never logged.
pub fn render_inetd_conf(config: &InetdConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");

    for svc in &config.services {
        let first_field = match svc.bind_address {
            Some(IpAddr::V4(addr)) => format!("{addr}:{}", svc.service),
            Some(IpAddr::V6(addr)) => format!("[{addr}]:{}", svc.service),
            None => svc.service.clone(),
        };

        let mut fields: Vec<String> = Vec::new();
        fields.push(first_field);
        fields.push(socket_type_str(svc.socket_type).to_string());
        fields.push(protocol_str(svc.protocol).to_string());

        let mut wait_field = String::from(if svc.wait { "wait" } else { "nowait" });
        if let Some(max) = svc.max_instances {
            let _ = write!(wait_field, ".{max}");
        }
        fields.push(wait_field);
        fields.push(svc.user.clone());

        if svc.internal {
            fields.push("internal".to_string());
        } else {
            if !svc.program.is_empty() {
                fields.push(svc.program.clone());
            }
            fields.extend(svc.args.iter().cloned());
        }

        let _ = writeln!(out, "{}", fields.join(" "));
    }

    let internal = config.services.iter().filter(|svc| svc.internal).count();
    tracing::debug!(
        artifact = "inetd.conf",
        services = config.services.len(),
        internal_services = internal,
        bytes = out.len(),
        "rendered inetd configuration"
    );
    out
}
