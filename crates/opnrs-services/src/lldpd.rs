//! Link Layer Discovery Protocol daemon (`lldpd(8)`) configuration model.
//!
//! `lldpd` is configured entirely through its rc.d service; it monitors
//! Ethernet interfaces automatically and exposes discovered neighbours through
//! the `lldp(8)` control tool.

use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct LldpdConfig {
    #[serde(default)]
    pub enabled: bool,
}

impl LldpdConfig {
    pub fn validate(&self) -> ValidationReport {
        let report = ValidationReport::new();
        crate::util::log_validation("lldpd", &report);
        report
    }

    pub fn render(&self) -> String {
        String::new()
    }
}
