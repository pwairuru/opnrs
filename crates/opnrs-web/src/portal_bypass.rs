//! Captive portal MAC bypass table maintenance.
//!
//! OpenBSD `pf.conf` cannot match Ethernet source addresses directly, so MAC
//! bypass entries are resolved to their current IPv4/IPv6 addresses from the
//! ARP/NDP neighbor tables and published in the `opnrs_cp_bypass` pf table.
//! The captive portal anchor passes traffic from that table before the portal
//! redirect. Entries are refreshed periodically by the daemon.

use crate::state::AppState;
use crate::visibility::{arp_spec, ndp_spec, parse_neighbors, NeighborEntry};
use opnrs_auth::{Clock, SystemClock};
use opnrs_core::exec::CommandSpec;
use opnrs_services::captiveportal::{
    bypass_entry_active, BypassKind, PortalBypassEntry, CAPTIVE_BYPASS_TABLE,
};
use opnrs_services::dhcp::normalize_mac;
use std::collections::BTreeSet;
use std::net::IpAddr;

/// Maximum number of MAC entries resolved into one pf table update.
const MAX_TABLE_ADDRESSES: usize = 4096;

/// Resolve active MAC bypass entries to current neighbor addresses.
///
/// The neighbor list is normally produced by [`parse_neighbors`] from `arp -an`
/// and `ndp -an`. Duplicate addresses and duplicate MAC entries collapse into a
/// deterministic sorted list.
pub fn resolve_mac_bypass_addresses(
    entries: &[PortalBypassEntry],
    neighbors: &[NeighborEntry],
    now: u64,
) -> Vec<IpAddr> {
    let wanted: BTreeSet<String> = entries
        .iter()
        .filter(|entry| entry.kind == BypassKind::Mac && bypass_entry_active(entry, now))
        .filter_map(|entry| normalize_mac(&entry.value))
        .collect();
    if wanted.is_empty() {
        return Vec::new();
    }
    let mut out = BTreeSet::new();
    for row in neighbors {
        let Some(mac) = normalize_mac(&row.link_layer) else {
            continue;
        };
        if !wanted.contains(&mac) {
            continue;
        }
        if let Ok(ip) = row.address.parse::<IpAddr>() {
            out.insert(ip);
            if out.len() >= MAX_TABLE_ADDRESSES {
                break;
            }
        }
    }
    out.into_iter().collect()
}

/// Build the `pfctl` command that replaces or flushes the bypass table.
pub fn bypass_table_command(addresses: &[IpAddr]) -> CommandSpec {
    if addresses.is_empty() {
        return CommandSpec::new("pfctl").args(["-t", CAPTIVE_BYPASS_TABLE, "-T", "flush"]);
    }
    let mut args: Vec<String> = vec![
        "-t".into(),
        CAPTIVE_BYPASS_TABLE.into(),
        "-T".into(),
        "replace".into(),
    ];
    args.extend(addresses.iter().map(ToString::to_string));
    CommandSpec::new("pfctl").args(args)
}

/// Refresh `<opnrs_cp_bypass>` from the live neighbor tables.
///
/// Returns the number of addresses published. If the portal is disabled or has
/// no active MAC entries the function is a no-op and returns `Ok(0)`. Command
/// failures are returned as sanitized summary strings for debug logging.
pub fn refresh_bypass_table(state: &AppState) -> Result<usize, String> {
    let cfg = state.applied_config();
    if !cfg
        .plugins
        .enabled
        .iter()
        .any(|plugin| plugin == "captiveportal")
        || !cfg.captiveportal.enabled
        || cfg.captiveportal.interfaces.is_empty()
    {
        return Ok(0);
    }
    let now = SystemClock.now_unix();
    let has_active_mac = cfg
        .captiveportal
        .bypass_entries
        .iter()
        .any(|entry| entry.kind == BypassKind::Mac && bypass_entry_active(entry, now));
    if !has_active_mac {
        return Ok(0);
    }

    let mut neighbors = Vec::new();
    for spec in [arp_spec(), ndp_spec()] {
        match state.executor.execute(&spec) {
            Ok(out) if out.success() => neighbors.extend(parse_neighbors(&out.stdout)),
            Ok(_) => {}
            Err(_) => {}
        }
    }

    let addresses =
        resolve_mac_bypass_addresses(&cfg.captiveportal.bypass_entries, &neighbors, now);
    let spec = bypass_table_command(&addresses);
    let command = spec.redacted();
    match state.executor.execute(&spec) {
        Ok(out) if out.success() => {
            tracing::debug!(
                addresses = addresses.len(),
                command = %command,
                "refreshed captive portal bypass table"
            );
            Ok(addresses.len())
        }
        Ok(out) => Err(format!(
            "pfctl bypass table refresh exited with status {}",
            out.status
        )),
        Err(err) => Err(format!("pfctl bypass table refresh failed: {}", err.code())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opnrs_core::Id;

    fn neighbor(ip: &str, mac: &str) -> NeighborEntry {
        NeighborEntry {
            address: ip.into(),
            link_layer: mac.into(),
            interface: "em0".into(),
            expire: "permanent".into(),
            flags: String::new(),
        }
    }

    fn entry(id: &str, kind: BypassKind, value: &str) -> PortalBypassEntry {
        PortalBypassEntry {
            id: Id::parse(id).unwrap(),
            kind,
            value: value.into(),
            description: String::new(),
            enabled: true,
            expires_at: None,
            bandwidth_kbit: None,
        }
    }

    #[test]
    fn resolves_only_active_mac_entries() {
        let entries = vec![
            entry("b1", BypassKind::Mac, "AA:BB:CC:DD:EE:01"),
            entry("b2", BypassKind::Mac, "aa-bb-cc-dd-ee-02"),
            entry("b3", BypassKind::Mac, "aa:bb:cc:dd:ee:03"),
            entry("b4", BypassKind::Ipv4, "192.0.2.50"),
        ];
        let mut entries = entries;
        entries[2].enabled = false;
        let neighbors = vec![
            neighbor("192.0.2.1", "aa:bb:cc:dd:ee:01"),
            neighbor("2001:db8::2", "aa:bb:cc:dd:ee:02"),
            neighbor("192.0.2.3", "aa:bb:cc:dd:ee:03"),
            neighbor("192.0.2.4", "aa:bb:cc:dd:ee:04"),
        ];
        let addrs = resolve_mac_bypass_addresses(&entries, &neighbors, 100);
        assert_eq!(
            addrs,
            vec![
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "2001:db8::2".parse::<IpAddr>().unwrap()
            ]
        );
    }

    #[test]
    fn expired_entries_are_not_resolved() {
        let mut entries = vec![entry("b1", BypassKind::Mac, "aa:bb:cc:dd:ee:01")];
        entries[0].expires_at = Some(50);
        let neighbors = vec![neighbor("192.0.2.1", "aa:bb:cc:dd:ee:01")];
        assert!(resolve_mac_bypass_addresses(&entries, &neighbors, 50).is_empty());
        assert_eq!(
            resolve_mac_bypass_addresses(&entries, &neighbors, 49),
            vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn table_command_replaces_or_flushes() {
        let empty = bypass_table_command(&[]);
        assert_eq!(empty.program, "pfctl");
        assert_eq!(empty.args, vec!["-t", CAPTIVE_BYPASS_TABLE, "-T", "flush"]);
        let filled =
            bypass_table_command(&["192.0.2.1".parse().unwrap(), "2001:db8::2".parse().unwrap()]);
        assert_eq!(filled.program, "pfctl");
        assert_eq!(
            filled.args,
            vec![
                "-t",
                CAPTIVE_BYPASS_TABLE,
                "-T",
                "replace",
                "192.0.2.1",
                "2001:db8::2"
            ]
        );
    }

    #[test]
    fn parses_openbsd_neighbor_tables() {
        let arp = "\
Host                                 Ethernet Address    Netif Expire    Flags
192.168.100.140                      08:00:27:cc:9e:06     em0 permanent l
192.168.100.145                      4c:03:4f:b3:cd:88     em0 14m34s
";
        let neighbors = parse_neighbors(arp);
        let entries = vec![entry("b1", BypassKind::Mac, "4c:03:4f:b3:cd:88")];
        assert_eq!(
            resolve_mac_bypass_addresses(&entries, &neighbors, 100),
            vec!["192.168.100.145".parse::<IpAddr>().unwrap()]
        );
    }
}
