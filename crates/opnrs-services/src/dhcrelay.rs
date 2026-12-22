//! DHCPv4 and DHCPv6 relay agents (`dhcrelay(8)`, `dhcrelay6(8)`).
//!
//! Both daemons take their complete configuration on the rc.d command line,
//! so this model renders the validated flag list used by the plugin's
//! `ServiceSpec` entries in `/etc/rc.conf.local`.

use crate::util::{valid_ifname, valid_usable_ip};
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv6Addr};

fn valid_relay_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'-'))
}

fn valid_v6_destination(dest: &str) -> bool {
    if valid_ifname(dest) {
        return true;
    }
    let (addr_part, iface_part) = match dest.split_once('%') {
        Some((addr, iface)) => (addr, Some(iface)),
        None => (dest, None),
    };
    let Ok(addr) = addr_part.parse::<Ipv6Addr>() else {
        return false;
    };
    if addr.is_unspecified() || addr.is_multicast() {
        return false;
    }
    // dhcrelay6 requires an output interface for unicast destinations.
    match iface_part {
        Some(iface) => valid_ifname(iface),
        None => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DhcpRelayV4 {
    pub listen_interface: String,
    pub servers: Vec<IpAddr>,
    #[serde(default)]
    pub add_agent_info: bool,
    #[serde(default)]
    pub replace_agent_info: bool,
    #[serde(default)]
    pub circuit_id: Option<String>,
    #[serde(default)]
    pub remote_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DhcpRelayV6 {
    pub listen_interface: String,
    pub destinations: Vec<String>,
    #[serde(default)]
    pub lightweight: bool,
    #[serde(default)]
    pub interface_id: Option<String>,
    #[serde(default)]
    pub remote_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DhcpRelayConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub ipv4: Option<DhcpRelayV4>,
    #[serde(default)]
    pub ipv6: Option<DhcpRelayV6>,
}

impl DhcpRelayConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if self.enabled && self.ipv4.is_none() && self.ipv6.is_none() {
            report.error(
                "ipv4",
                "relay_required",
                "configure at least one DHCPv4 or DHCPv6 relay when enabled",
            );
        }

        if let Some(v4) = &self.ipv4 {
            if !valid_ifname(&v4.listen_interface) {
                report.error(
                    "ipv4.listen_interface",
                    "invalid_ifname",
                    format!("invalid DHCPv4 relay interface: {:?}", v4.listen_interface),
                );
            }
            if v4.servers.is_empty() {
                report.error(
                    "ipv4.servers",
                    "servers_required",
                    "at least one DHCPv4 server address is required",
                );
            }
            if v4.servers.len() > 8 {
                report.error(
                    "ipv4.servers",
                    "too_many_servers",
                    "at most 8 DHCPv4 servers are supported",
                );
            }
            for (i, server) in v4.servers.iter().enumerate() {
                if !server.is_ipv4() || !valid_usable_ip(*server) {
                    report.error(
                        format!("ipv4.servers[{i}]"),
                        "invalid_server",
                        format!("{server} is not a usable unicast IPv4 DHCP server address"),
                    );
                }
            }
            if let Some(id) = &v4.circuit_id {
                if !valid_relay_id(id) {
                    report.error(
                        "ipv4.circuit_id",
                        "invalid_circuit_id",
                        "circuit_id must be 1-64 printable characters without quotes or spaces",
                    );
                }
            }
            if let Some(id) = &v4.remote_id {
                if !valid_relay_id(id) {
                    report.error(
                        "ipv4.remote_id",
                        "invalid_remote_id",
                        "remote_id must be 1-64 printable characters without quotes or spaces",
                    );
                }
            }
            if v4.replace_agent_info && !v4.add_agent_info {
                report.error(
                    "ipv4.replace_agent_info",
                    "agent_info_required",
                    "replace_agent_info requires add_agent_info",
                );
            }
        }

        if let Some(v6) = &self.ipv6 {
            if !valid_ifname(&v6.listen_interface) {
                report.error(
                    "ipv6.listen_interface",
                    "invalid_ifname",
                    format!("invalid DHCPv6 relay interface: {:?}", v6.listen_interface),
                );
            }
            if v6.destinations.is_empty() {
                report.error(
                    "ipv6.destinations",
                    "destinations_required",
                    "at least one DHCPv6 destination is required",
                );
            }
            if v6.destinations.len() > 8 {
                report.error(
                    "ipv6.destinations",
                    "too_many_destinations",
                    "at most 8 DHCPv6 destinations are supported",
                );
            }
            for (i, dest) in v6.destinations.iter().enumerate() {
                if !valid_v6_destination(dest) {
                    report.error(
                        format!("ipv6.destinations[{i}]"),
                        "invalid_destination",
                        format!(
                            "destination must be an IPv6 address, IPv6%interface or interface name: {dest:?}"
                        ),
                    );
                }
            }
            if let Some(id) = &v6.interface_id {
                if !valid_relay_id(id) {
                    report.error(
                        "ipv6.interface_id",
                        "invalid_interface_id",
                        "interface_id must be 1-64 printable characters without quotes or spaces",
                    );
                }
            }
            if let Some(id) = &v6.remote_id {
                if !valid_relay_id(id) {
                    report.error(
                        "ipv6.remote_id",
                        "invalid_remote_id",
                        "remote_id must be 1-64 printable characters without quotes or spaces",
                    );
                }
            }
        }

        crate::util::log_validation("dhcrelay", &report);
        report
    }

    pub fn v4_flags(&self) -> Option<Vec<String>> {
        let v4 = self.ipv4.as_ref()?;
        let mut flags = Vec::new();
        if v4.add_agent_info {
            flags.push("-o".to_string());
        }
        if v4.replace_agent_info {
            flags.push("-r".to_string());
        }
        if let Some(id) = &v4.circuit_id {
            flags.push("-C".to_string());
            flags.push(id.clone());
        }
        if let Some(id) = &v4.remote_id {
            flags.push("-R".to_string());
            flags.push(id.clone());
        }
        flags.push("-i".to_string());
        flags.push(v4.listen_interface.clone());
        for server in &v4.servers {
            flags.push(server.to_string());
        }
        Some(flags)
    }

    pub fn v6_flags(&self) -> Option<Vec<String>> {
        let v6 = self.ipv6.as_ref()?;
        let mut flags = Vec::new();
        if v6.lightweight {
            flags.push("-l".to_string());
        }
        if let Some(id) = &v6.interface_id {
            flags.push("-I".to_string());
            flags.push(id.clone());
        }
        if let Some(id) = &v6.remote_id {
            flags.push("-R".to_string());
            flags.push(id.clone());
        }
        flags.push("-i".to_string());
        flags.push(v6.listen_interface.clone());
        flags.extend(v6.destinations.iter().cloned());
        Some(flags)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_dual_stack_flags() {
        let cfg = DhcpRelayConfig {
            enabled: true,
            ipv4: Some(DhcpRelayV4 {
                listen_interface: "em1".into(),
                servers: vec!["192.0.2.10".parse().unwrap()],
                add_agent_info: true,
                replace_agent_info: true,
                circuit_id: Some("circuit-a".into()),
                remote_id: Some("remote-a".into()),
            }),
            ipv6: Some(DhcpRelayV6 {
                listen_interface: "em2".into(),
                destinations: vec!["2001:db8::10%em0".into(), "em0".into()],
                lightweight: true,
                interface_id: Some("ifid".into()),
                remote_id: Some("rem".into()),
            }),
        };
        assert!(
            cfg.validate().is_valid(),
            "{:?}",
            cfg.validate().errors().collect::<Vec<_>>()
        );
        assert_eq!(
            cfg.v4_flags().unwrap(),
            vec![
                "-o",
                "-r",
                "-C",
                "circuit-a",
                "-R",
                "remote-a",
                "-i",
                "em1",
                "192.0.2.10"
            ]
        );
        assert_eq!(
            cfg.v6_flags().unwrap(),
            vec![
                "-l",
                "-I",
                "ifid",
                "-R",
                "rem",
                "-i",
                "em2",
                "2001:db8::10%em0",
                "em0"
            ]
        );
    }

    #[test]
    fn rejects_shell_metacharacters_in_relay_ids() {
        for bad in [
            "$(touch /tmp/x)",
            "`id`",
            "id;reboot",
            "id | id",
            "id & id",
            "id>file",
            "id'quote",
            "id\"quote",
            "id\\slash",
            "id space",
        ] {
            let cfg = DhcpRelayConfig {
                enabled: true,
                ipv4: Some(DhcpRelayV4 {
                    listen_interface: "em1".into(),
                    servers: vec!["192.0.2.10".parse().unwrap()],
                    circuit_id: Some(bad.into()),
                    remote_id: Some(bad.into()),
                    ..Default::default()
                }),
                ipv6: Some(DhcpRelayV6 {
                    listen_interface: "em2".into(),
                    destinations: vec!["2001:db8::10%em0".into()],
                    interface_id: Some(bad.into()),
                    remote_id: Some(bad.into()),
                    ..Default::default()
                }),
            };
            let report = cfg.validate();
            assert!(
                report.issues().iter().any(|i| matches!(
                    i.code.as_str(),
                    "invalid_circuit_id" | "invalid_remote_id" | "invalid_interface_id"
                )),
                "relay id {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn rejects_v6_unicast_destination_without_output_interface() {
        let cfg = DhcpRelayConfig {
            enabled: true,
            ipv4: None,
            ipv6: Some(DhcpRelayV6 {
                listen_interface: "em2".into(),
                destinations: vec!["2001:db8::10".into()],
                ..Default::default()
            }),
        };
        assert!(cfg
            .validate()
            .errors()
            .any(|i| i.code == "invalid_destination"));
    }
}
