//! Mapping between UI/API routes and the built-in plugin that owns them.
//!
//! Disabled plugins must not expose navigation entries, pages or API
//! endpoints. Navigation is already filtered by `PluginRegistry::menu`; this
//! module supplies the route ownership used by the auth middlewares to hide
//! direct URLs and API calls while a plugin is disabled.

fn under(path: &str, base: &str) -> bool {
    path == base || path.starts_with(&format!("{base}/"))
}

/// Permission section for a UI path. Returns `None` for core pages that are
/// always accessible to authenticated users (dashboard, login, apply, logout).
pub fn section_for_ui_path(path: &str) -> Option<&'static str> {
    if path == "/system/password" {
        None
    } else if path.starts_with("/system") {
        Some("system")
    } else if path.starts_with("/interfaces") {
        Some("interfaces")
    } else if path.starts_with("/firewall") {
        Some("firewall")
    } else if path.starts_with("/services") {
        Some("services")
    } else if path.starts_with("/vpn") {
        Some("vpn")
    } else if path.starts_with("/routing") {
        Some("routing")
    } else if path.starts_with("/status") {
        Some("status")
    } else if path.starts_with("/diagnostics") {
        Some("diagnostics")
    } else {
        None
    }
}

/// Permission section for an API path relative to `/api/v1`.
pub fn section_for_api_path(path: &str) -> Option<&'static str> {
    if path.starts_with("/users")
        || path.starts_with("/tokens")
        || path.starts_with("/plugins")
        || path.starts_with("/packages")
        || path.starts_with("/firmware")
        || path.starts_with("/system")
        || path.starts_with("/web")
        || path.starts_with("/config")
        || path.starts_with("/revisions")
        || path.starts_with("/audit")
        || path.starts_with("/auth/aaa")
        || path.starts_with("/backup")
        || path.starts_with("/syslog")
    {
        Some("system")
    } else if path.starts_with("/interfaces")
        || path.starts_with("/vlans")
        || path.starts_with("/bridges")
        || path.starts_with("/trunks")
        || path.starts_with("/aggr")
        || path.starts_with("/rdomains")
        || path.starts_with("/mpls")
        || path.starts_with("/gateways")
        || path.starts_with("/static_routes")
        || path.starts_with("/ip_aliases")
        || path.starts_with("/pppoe")
        || path.starts_with("/tunnels")
        || path.starts_with("/wireless")
        || path.starts_with("/ha")
        || path.starts_with("/multiwan")
        || path.starts_with("/gateway_groups")
    {
        Some("interfaces")
    } else if path.starts_with("/firewall")
        || path.starts_with("/nat")
        || path.starts_with("/shaper")
        || path.starts_with("/geoip")
    {
        Some("firewall")
    } else if path.starts_with("/vpn")
        || path.starts_with("/ipsec")
        || path.starts_with("/wireguard")
        || path.starts_with("/openvpn")
        || path.starts_with("/npppd")
    {
        Some("vpn")
    } else if path.starts_with("/routing")
        || path.starts_with("/bgp")
        || path.starts_with("/ospf")
        || path.starts_with("/rip")
        || path.starts_with("/dvmrp")
        || path.starts_with("/ldp")
        || path.starts_with("/mrouted")
        || path.starts_with("/eigrp")
        || path.starts_with("/rtrd")
    {
        Some("routing")
    } else if path.starts_with("/status")
        || path.starts_with("/monitoring")
        || path.starts_with("/alerts")
    {
        Some("status")
    } else if path.starts_with("/diagnostics") {
        Some("diagnostics")
    } else if path.starts_with("/services")
        || path.starts_with("/dhcp")
        || path.starts_with("/dns")
        || path.starts_with("/rad")
        || path.starts_with("/ntp")
        || path.starts_with("/relayd")
        || path.starts_with("/nsd")
        || path.starts_with("/inetd")
        || path.starts_with("/ifstated")
        || path.starts_with("/httpd")
        || path.starts_with("/unwind")
        || path.starts_with("/snmpd")
        || path.starts_with("/lldpd")
        || path.starts_with("/smtpd")
        || path.starts_with("/proxies")
        || path.starts_with("/spamd")
        || path.starts_with("/radiusd")
        || path.starts_with("/tftpd")
        || path.starts_with("/ftpd")
        || path.starts_with("/rarpd")
        || path.starts_with("/webfilter")
        || path.starts_with("/antivirus")
        || path.starts_with("/bgplgd")
        || path.starts_with("/acme")
        || path.starts_with("/ddns")
        || path.starts_with("/captiveportal")
        || path.starts_with("/pflow")
        || path.starts_with("/squid")
        || path.starts_with("/suricata")
    {
        Some("services")
    } else {
        None
    }
}

/// Owning plugin for a protected UI path, if it belongs to a built-in plugin.
pub fn plugin_for_ui_path(path: &str) -> Option<&'static str> {
    const ROUTES: &[(&str, &str)] = &[
        ("/interfaces/wireless", "wireless"),
        ("/interfaces/ha", "ha"),
        ("/interfaces/multiwan", "multiwan"),
        ("/interfaces/virtual_ips", "network"),
        ("/interfaces/pppoe", "network"),
        ("/interfaces/tunnels", "network"),
        ("/interfaces/aggr", "network"),
        ("/interfaces/rdomains", "network"),
        ("/interfaces/mpls", "network"),
        ("/routing/rtrd", "rtrd"),
        ("/interfaces/gateway_groups", "multiwan"),
        ("/interfaces", "network"),
        ("/firewall/shaper", "shaper"),
        ("/squid", "squid"),
        ("/suricata", "suricata"),
        ("/openvpn", "openvpn"),
        ("/geoip", "geoip"),
        ("/wireless", "wireless"),
        ("/firewall/geoip", "geoip"),
        ("/firewall/nat", "nat"),
        ("/firewall/ddos", "firewall"),
        ("/firewall", "firewall"),
        ("/services/squid", "squid"),
        ("/services/suricata", "suricata"),
        ("/vpn/openvpn", "openvpn"),
        ("/services/dhcpclient", "dhcpclient"),
        ("/services/dhcrelay", "dhcrelay"),
        ("/services/dhcp", "dhcp"),
        ("/services/dns", "dns"),
        ("/services/rad", "rad"),
        ("/services/ntp", "ntp"),
        ("/services/relayd", "relayd"),
        ("/services/nsd", "nsd"),
        ("/services/inetd", "inetd"),
        ("/services/ifstated", "ifstated"),
        ("/services/httpd", "httpd"),
        ("/services/unwind", "unwind"),
        ("/services/snmpd", "snmpd"),
        ("/services/lldpd", "lldpd"),
        ("/services/smtpd", "smtpd"),
        ("/services/proxies", "proxies"),
        ("/services/spamd", "spamd"),
        ("/services/radiusd", "radiusd"),
        ("/services/tftpd", "tftpd"),
        ("/services/ftpd", "ftpd"),
        ("/services/rarpd", "rarpd"),
        ("/services/webfilter", "webfilter"),
        ("/services/antivirus", "antivirus"),
        ("/services/bgplgd", "bgplgd"),
        ("/services/acme", "acme"),
        ("/system/acme", "acme"),
        ("/services/ddns", "ddns"),
        ("/services/captiveportal", "captiveportal"),
        ("/services/pflow", "pflow"),
        ("/system/syslog", "syslog"),
        ("/status/monitoring", "monitoring"),
        ("/system/aaa", "aaa"),
        ("/system/backup/auto", "backup"),
        ("/vpn/wireguard", "wireguard"),
        ("/vpn/ipsec", "ipsec"),
        ("/vpn/npppd", "npppd"),
        ("/routing", "routing"),
        ("/diagnostics/firewall-log", "firewall"),
        ("/diagnostics/states", "firewall"),
        ("/diagnostics/tables", "firewall"),
        ("/diagnostics/capture", "firewall"),
        ("/diagnostics/neighbors", "firewall"),
        ("/diagnostics/logs", "syslog"),
    ];
    ROUTES
        .iter()
        .find(|(base, _)| under(path, base))
        .map(|(_, plugin)| *plugin)
}

/// Owning plugin for an API path (without the `/api/v1` prefix).
pub fn plugin_for_api_path(path: &str) -> Option<&'static str> {
    const ROUTES: &[(&str, &str)] = &[
        ("/interfaces", "network"),
        ("/vlans", "network"),
        ("/bridges", "network"),
        ("/trunks", "network"),
        ("/aggr", "network"),
        ("/rdomains", "network"),
        ("/mpls", "network"),
        ("/gateways", "network"),
        ("/static_routes", "network"),
        ("/squid", "squid"),
        ("/suricata", "suricata"),
        ("/openvpn", "openvpn"),
        ("/geoip", "geoip"),
        ("/wireless", "wireless"),
        ("/firewall/geoip", "geoip"),
        ("/firewall/nat", "nat"),
        ("/nat", "nat"),
        ("/firewall/shaper", "shaper"),
        ("/shaper", "shaper"),
        ("/firewall/settings", "firewall"),
        ("/firewall/rules", "firewall"),
        ("/firewall/aliases", "firewall"),
        ("/firewall/schedules", "firewall"),
        ("/firewall/log", "firewall"),
        ("/firewall/states", "firewall"),
        ("/firewall/tables", "firewall"),
        ("/firewall/neighbors", "firewall"),
        ("/dhcpclient", "dhcpclient"),
        ("/dhcrelay", "dhcrelay"),
        ("/dhcp", "dhcp"),
        ("/dns", "dns"),
        ("/rad", "rad"),
        ("/ntp", "ntp"),
        ("/wireguard", "wireguard"),
        ("/bgp", "routing"),
        ("/ospf", "routing"),
        ("/rip", "routing"),
        ("/dvmrp", "routing"),
        ("/ldp", "routing"),
        ("/mrouted", "routing"),
        ("/eigrp", "routing"),
        ("/rtrd", "rtrd"),
        ("/spamd", "spamd"),
        ("/radiusd", "radiusd"),
        ("/tftpd", "tftpd"),
        ("/ftpd", "ftpd"),
        ("/rarpd", "rarpd"),
        ("/webfilter", "webfilter"),
        ("/antivirus", "antivirus"),
        ("/bgplgd", "bgplgd"),
        ("/ipsec", "ipsec"),
        ("/relayd", "relayd"),
        ("/npppd", "npppd"),
        ("/nsd", "nsd"),
        ("/inetd", "inetd"),
        ("/ifstated", "ifstated"),
        ("/httpd", "httpd"),
        ("/unwind", "unwind"),
        ("/snmpd", "snmpd"),
        ("/lldpd", "lldpd"),
        ("/smtpd", "smtpd"),
        ("/proxies", "proxies"),
        ("/ha", "ha"),
        ("/multiwan", "multiwan"),
        ("/ip_aliases", "network"),
        ("/pppoe", "network"),
        ("/tunnels", "network"),
        ("/gateway_groups", "multiwan"),
        ("/acme", "acme"),
        ("/ddns", "ddns"),
        ("/captiveportal", "captiveportal"),
        ("/pflow", "pflow"),
        ("/syslog", "syslog"),
        ("/monitoring", "monitoring"),
        ("/alerts", "monitoring"),
        ("/auth/aaa", "aaa"),
        ("/backup", "backup"),
        ("/config/backup", "backup"),
        ("/system/logs", "syslog"),
        ("/config/sync", "ha"),
        ("/diagnostics/capture", "firewall"),
        ("/vpn/wireguard/status", "wireguard"),
        ("/vpn/ipsec/status", "ipsec"),
    ];
    ROUTES
        .iter()
        .find(|(base, _)| under(path, base))
        .map(|(_, plugin)| *plugin)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_is_matched_before_firewall() {
        assert_eq!(plugin_for_ui_path("/firewall/nat/outbound"), Some("nat"));
        assert_eq!(plugin_for_ui_path("/firewall/rules"), Some("firewall"));
        assert_eq!(plugin_for_ui_path("/firewall/ddos"), Some("firewall"));
        assert_eq!(
            plugin_for_api_path("/firewall/tables/LAN_NET/flush"),
            Some("firewall")
        );
        assert_eq!(
            plugin_for_api_path("/firewall/nat/port_forwards"),
            Some("nat")
        );
        assert_eq!(plugin_for_api_path("/firewall/settings"), Some("firewall"));
        assert_eq!(plugin_for_api_path("/system/logs"), Some("syslog"));
    }

    #[test]
    fn client_paths_do_not_collide_with_dhcpd() {
        assert_eq!(plugin_for_ui_path("/services/dhcp"), Some("dhcp"));
        assert_eq!(
            plugin_for_ui_path("/services/dhcpclient"),
            Some("dhcpclient")
        );
        assert_eq!(plugin_for_api_path("/dhcp"), Some("dhcp"));
        assert_eq!(plugin_for_api_path("/dhcpclient"), Some("dhcpclient"));
    }

    #[test]
    fn core_paths_are_not_plugin_owned() {
        for path in ["/", "/system/plugins", "/status/services", "/login"] {
            assert_eq!(plugin_for_ui_path(path), None, "{path}");
        }
        for path in [
            "/plugins",
            "/config/apply",
            "/services/pf/restart",
            "/status",
        ] {
            assert_eq!(plugin_for_api_path(path), None, "{path}");
        }
    }
}
