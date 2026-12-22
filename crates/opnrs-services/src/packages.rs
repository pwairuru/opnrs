//! OpenBSD package catalog for optional OPNrs features.
//!
//! Packages bundled on the appliance ISO are stored below
//! `/usr/local/share/opnrs/packages` with a `manifest.txt` listing the package
//! file and its dependency files. On a vanilla OpenBSD installation without a
//! bundle, OPNrs falls back to the normal online `pkg_add` path.

use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

/// Static metadata for one optional package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageSpec {
    /// OpenBSD package stem (for example `squid`).
    pub name: String,
    /// Human readable feature description.
    pub description: String,
    /// Main executable or daemon expected after installation.
    pub binary: String,
    /// rc.d service name, when the package provides one.
    pub service: String,
}

/// Optional package catalog shipped by OPNrs.
pub fn catalog() -> &'static [PackageSpec] {
    static CATALOG: OnceLock<Vec<PackageSpec>> = OnceLock::new();
    CATALOG.get_or_init(|| {
        vec![
            PackageSpec {
                name: "squid".into(),
                description: "Squid HTTP proxy and reverse proxy cache".into(),
                binary: "/usr/local/sbin/squid".into(),
                service: "squid".into(),
            },
            PackageSpec {
                name: "suricata".into(),
                description: "Suricata network intrusion detection and prevention".into(),
                binary: "/usr/local/bin/suricata".into(),
                service: "suricata".into(),
            },
            PackageSpec {
                name: "openvpn".into(),
                description: "OpenVPN TLS VPN client and server".into(),
                binary: "/usr/local/sbin/openvpn".into(),
                service: "openvpn".into(),
            },
        ]
    })
}

pub fn find(name: &str) -> Option<&'static PackageSpec> {
    catalog().iter().find(|p| p.name == name)
}

/// One line of the offline bundle manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleEntry {
    pub name: String,
    pub file: String,
    #[serde(default)]
    pub dependencies: Vec<String>,
}

/// Parse the simple line-oriented bundle manifest:
/// `name<TAB>file<TAB>dep,dep`. Blank lines and `#` comments are ignored.
pub fn parse_bundle_manifest(text: &str) -> Vec<BundleEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split('\t');
        let Some(name) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(file) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        if file.contains('/') || file.contains("..") {
            continue;
        }
        let dependencies = parts
            .next()
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        out.push(BundleEntry {
            name: name.to_string(),
            file: file.to_string(),
            dependencies,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_contains_requested_packages() {
        for name in ["squid", "suricata", "openvpn"] {
            assert!(find(name).is_some(), "missing package {name}");
        }
    }

    #[test]
    fn manifest_round_trip_and_rejects_traversal() {
        let parsed = parse_bundle_manifest("squid\tsquid-6.10.tgz\tlibfoo-1.0.tgz\n");
        assert_eq!(
            parsed,
            vec![BundleEntry {
                name: "squid".into(),
                file: "squid-6.10.tgz".into(),
                dependencies: vec!["libfoo-1.0.tgz".into()],
            }]
        );
        assert!(parse_bundle_manifest("bad\t../evil.tgz\t").is_empty());
    }
}
