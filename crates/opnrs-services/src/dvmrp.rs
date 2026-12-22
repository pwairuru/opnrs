//! DVMRP multicast routing daemon (`dvmrpd(8)`) configuration model and renderer.

use crate::util::valid_ifname;
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::Write as _;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DvmrpInterface {
    pub name: String,
    #[serde(default)]
    pub passive: bool,
    #[serde(default)]
    pub metric: Option<u8>,
    #[serde(default)]
    pub igmp_version: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DvmrpConfig {
    pub enabled: bool,
    pub mfc_update: bool,
    pub robustness: Option<u8>,
    pub interfaces: Vec<DvmrpInterface>,
}

impl Default for DvmrpConfig {
    fn default() -> Self {
        DvmrpConfig {
            enabled: false,
            mfc_update: true,
            robustness: None,
            interfaces: Vec::new(),
        }
    }
}

impl DvmrpConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if self.enabled && self.interfaces.is_empty() {
            report.error(
                "interfaces",
                "interfaces_required",
                "at least one interface is required when DVMRP is enabled",
            );
        }
        if !self.mfc_update {
            // OpenBSD 8.0's dvmrpd parser rejects the documented mfc-update
            // directive (both yes and no) even though the man page lists it;
            // omitting it keeps the built-in default (yes).
            report.error(
                "mfc_update",
                "unsupported_mfc_update",
                "OpenBSD 8.0 dvmrpd rejects the mfc-update directive; keep mfc_update enabled (default yes)",
            );
        }

        if let Some(robustness) = self.robustness {
            if !(1..=4).contains(&robustness) {
                report.error(
                    "robustness",
                    "invalid_robustness",
                    format!("robustness must be between 1 and 4, got {robustness}"),
                );
            }
        }

        let mut seen_ifnames: HashSet<&str> = HashSet::new();
        for (i, iface) in self.interfaces.iter().enumerate() {
            let base = format!("interfaces[{i}]");

            if !valid_ifname(&iface.name) {
                report.error(
                    format!("{base}.name"),
                    "invalid_ifname",
                    format!("invalid OpenBSD interface name: {:?}", iface.name),
                );
            }
            if !seen_ifnames.insert(iface.name.as_str()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_interface",
                    format!("duplicate interface entry: {:?}", iface.name),
                );
            }
            if let Some(metric) = iface.metric {
                if !(1..=31).contains(&metric) {
                    report.error(
                        format!("{base}.metric"),
                        "invalid_metric",
                        format!("DVMRP metric must be between 1 and 31, got {metric}"),
                    );
                }
            }
            if let Some(version) = iface.igmp_version {
                if version != 1 && version != 2 {
                    report.error(
                        format!("{base}.igmp_version"),
                        "invalid_igmp_version",
                        format!("IGMP version must be 1 or 2, got {version}"),
                    );
                }
            }
        }

        crate::util::log_validation("dvmrp", &report);
        report
    }

    pub fn render(&self) -> String {
        render_dvmrpd_conf(self)
    }

    pub fn render_dvmrpd_conf(&self) -> String {
        render_dvmrpd_conf(self)
    }
}

/// Render an OpenBSD `dvmrpd.conf(5)` file. Logs interface count and output
/// size at `debug`.
pub fn render_dvmrpd_conf(config: &DvmrpConfig) -> String {
    // The mfc-update directive documented in dvmrpd.conf(5) is rejected by
    // the OpenBSD 8.0 parser; omitting it keeps mfc-update enabled by default.
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    out.push_str("group {\n");
    if let Some(robustness) = config.robustness {
        let _ = writeln!(out, "    robustness {robustness}");
    }
    for iface in &config.interfaces {
        let _ = writeln!(out, "    interface {} {{", iface.name);
        if iface.passive {
            out.push_str("        passive\n");
        }
        if let Some(metric) = iface.metric {
            let _ = writeln!(out, "        metric {metric}");
        }
        if let Some(version) = iface.igmp_version {
            let _ = writeln!(out, "        igmp-version {version}");
        }
        out.push_str("    }\n");
    }
    out.push_str("}\n");
    tracing::debug!(
        artifact = "dvmrpd.conf",
        interfaces = config.interfaces.len(),
        bytes = out.len(),
        "rendered dvmrpd configuration"
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_spec() {
        let cfg = DvmrpConfig::default();
        assert!(!cfg.enabled);
        assert!(cfg.mfc_update);
        assert_eq!(cfg.robustness, None);
        assert!(cfg.interfaces.is_empty());
        assert!(cfg.validate().is_valid());
    }
}
