//! IPFIX / pflow export via `pflow(4)` and `ifconfig(8)`.
//!
//! Command syntax follows the OpenBSD 8.0 `ifconfig(8)` PFLOW section:
//! `flowdst addr:port`, `flowsrc addr`, `pflowproto n` and the generic `mtu`
//! and `up` options.

use crate::util::{valid_prefixed_device, valid_usable_ip};
use opnrs_core::exec::CommandSpec;
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

fn default_pflow_device() -> String {
    "pflow0".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PflowProtocol {
    #[default]
    #[serde(alias = "V5")]
    V5,
    #[serde(alias = "Ipfix")]
    Ipfix,
}

impl PflowProtocol {
    /// Numeric `pflowproto` value accepted by `ifconfig(8)`: 5 (version 5)
    /// or 10 (IPFIX).
    pub fn pflowproto(self) -> u8 {
        match self {
            PflowProtocol::V5 => 5,
            PflowProtocol::Ipfix => 10,
        }
    }
}

/// Numeric `pflowproto` value for a protocol variant.
pub fn pflowproto_number(protocol: PflowProtocol) -> u8 {
    protocol.pflowproto()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PflowConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_pflow_device")]
    pub device: String,
    #[serde(default)]
    pub source: Option<IpAddr>,
    #[serde(default)]
    pub destination: Option<SocketAddr>,
    #[serde(default)]
    pub protocol: PflowProtocol,
    #[serde(default)]
    pub mtu: Option<u16>,
}

impl Default for PflowConfig {
    fn default() -> Self {
        PflowConfig {
            enabled: false,
            device: default_pflow_device(),
            source: None,
            destination: None,
            protocol: PflowProtocol::default(),
            mtu: None,
        }
    }
}

impl PflowConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if !valid_prefixed_device(&self.device, "pflow") {
            report.error(
                "device",
                "invalid_device",
                format!("pflow device must match ^pflow[0-9]+$: {:?}", self.device),
            );
        }
        if let Some(source) = self.source {
            if !valid_usable_ip(source) {
                report.error(
                    "source",
                    "invalid_source",
                    format!("{source} is not a usable unicast pflow source address"),
                );
            }
        }
        if let Some(destination) = self.destination {
            if !valid_usable_ip(destination.ip()) {
                report.error(
                    "destination",
                    "invalid_destination",
                    format!(
                        "{} is not a usable unicast pflow destination address",
                        destination.ip()
                    ),
                );
            }
            if destination.port() == 0 {
                report.error(
                    "destination",
                    "invalid_destination_port",
                    "pflow destination UDP port must not be 0",
                );
            }
        }
        if self.mtu == Some(0) {
            report.error("mtu", "invalid_mtu", "pflow MTU must not be 0");
        }
        if self.enabled {
            if self.source.is_none() {
                report.error(
                    "source",
                    "source_required",
                    "a source address is required when pflow is enabled",
                );
            }
            if self.destination.is_none() {
                report.error(
                    "destination",
                    "destination_required",
                    "a destination address is required when pflow is enabled",
                );
            }
        }

        crate::util::log_validation("pflow", &report);
        report
    }

    pub fn render_commands(&self) -> Vec<CommandSpec> {
        render_pflow_commands(self)
    }
}

/// Build the `ifconfig(8)` commands for pflow export. Disabled configs return
/// an empty list. An enabled config emits `ifconfig <dev> create` with
/// `allow_failure`, then the flow configuration and `up` command when both
/// source and destination are present. Logs counts at `debug`.
pub fn render_pflow_commands(config: &PflowConfig) -> Vec<CommandSpec> {
    if !config.enabled {
        return Vec::new();
    }
    let mut commands = Vec::new();
    commands.push(
        CommandSpec::new("ifconfig")
            .arg(&config.device)
            .arg("create")
            .allow_failure(),
    );

    if let (Some(source), Some(destination)) = (config.source, config.destination) {
        let mut cmd = CommandSpec::new("ifconfig")
            .arg(&config.device)
            .arg("flowsrc")
            .arg(source.to_string())
            .arg("flowdst")
            .arg(destination.to_string())
            .arg("pflowproto")
            .arg(config.protocol.pflowproto().to_string());
        if let Some(mtu) = config.mtu {
            cmd = cmd.arg("mtu").arg(mtu.to_string());
        }
        cmd = cmd.arg("up");
        commands.push(cmd);
    }

    tracing::debug!(
        commands = commands.len(),
        protocol = config.protocol.pflowproto(),
        "rendered pflow ifconfig commands"
    );
    commands
}
