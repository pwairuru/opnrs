//! Models, validators and config renderers for OpenBSD base-daemon services.
//!
//! Each module models one service, validates its configuration into an
//! [`opnrs_core::validation::ValidationReport`] and renders native OpenBSD
//! daemon configuration syntax (or, for WireGuard, `ifconfig(8)` commands).
//!
//! Validation failures and warnings are logged at `warn` with issue counts
//! and paths. Renderers log a `debug` summary with counts and output size.
//! Logs never include full configuration dumps, WireGuard keys, passwords or
//! unredacted command arguments.

pub mod acme;
pub mod antivirus;
pub mod bgplgd;
pub mod captiveportal;
pub mod ddns;
pub mod dhcp;
pub mod dhcpclient;
pub mod dhcrelay;
pub mod dns;
pub mod dvmrp;
pub mod eigrp;
pub mod ftpd;
pub mod geoip;
pub mod ha;
pub mod httpd;
pub mod ifstated;
pub mod inetd;
pub mod ipsec;
pub mod ldp;
pub mod lldpd;
pub mod monitor;
pub mod mrouted;
pub mod npppd;
pub mod nsd;
pub mod ntp;
pub mod openvpn;
pub mod packages;
pub mod pflow;
pub mod proxies;
pub mod rad;
pub mod radiusd;
pub mod rarpd;
pub mod relayd;
pub mod rip;
pub mod routing;
pub mod rtrd;
pub mod smtpd;
pub mod snmpd;
pub mod spamd;
pub mod squid;
pub mod suricata;
pub mod syslog;
pub mod tftpd;
pub mod unwind;
pub mod webfilter;
pub mod wireguard;

pub(crate) mod util;

pub use acme::{render_acme_client_conf, AcmeAuthority, AcmeConfig, AcmeDomain};
pub use captiveportal::{
    render_captive_portal_anchor, CaptivePortalConfig, PortalAuthMode, PortalTemplateConfig,
    PortalVoucher, CAPTIVE_TABLE,
};
pub use ddns::{
    preserve_ddns_secrets, redact_ddns, DdnsConfig, DdnsProvider, DdnsService, HttpMethod,
    TsigAlgorithm, REDACTED,
};
pub use dhcp::{
    normalize_mac, parse_dhcpd_leases, render_dhcpd_conf, DhcpConfig, DhcpInterface, DhcpLease,
    DhcpReservation,
};
pub use dns::{
    render_unbound_blocklist, render_unbound_conf, render_unbound_leases,
    render_unbound_leases_for_domain, unbound_blocklist_needed, DnsBlocklist, DnsConfig,
    DnsForwarder, DnsRecordType, DomainOverride, HostOverride, DEFAULT_LEASE_LOCAL_DOMAIN,
};
pub use geoip::GeoIpConfig;
pub use ha::{
    ha_sysctl_entries, render_carp_hostname, render_carp_runtime_commands, render_pfsync_hostname,
    render_pfsync_runtime_commands, CarpInterface, HaConfig, HaConfigSync, PfsyncConfig,
};
pub use ipsec::{
    render_iked_conf, render_isakmpd_conf, render_sasyncd_conf, IpsecAuth, IpsecAuthMethod,
    IpsecConfig, IpsecIkeVersion, IpsecMode, IpsecRadiusConfig, IpsecTunnel, SasyncdControl,
};
pub use monitor::{
    AlertMetric, AlertRule, AlertSeverity, MonitorConfig, SmtpConfig, WebhookTarget,
};
pub use ntp::{render_ntpd_conf, NtpConfig};
pub use openvpn::{
    preserve_openvpn_secrets, redact_openvpn, render_instance_auth, render_instance_conf,
    render_rc_script, OpenVpnConfig, OpenVpnInstance, OpenVpnProto, OpenVpnRole,
};
pub use pflow::{pflowproto_number, render_pflow_commands, PflowConfig, PflowProtocol};
pub use rad::{render_rad_conf, RadConfig, RadInterface, RadPrefix};
pub use routing::{
    render_bgpd_conf, render_ospf6d_conf, render_ospfd_conf, BgpConfig, BgpNeighbor, OspfArea,
    OspfConfig, OspfInterface,
};
pub use squid::{render_squid_anchor, render_squid_conf, SquidConfig};
pub use suricata::{render_suricata_yaml, SuricataConfig, SuricataMode};
pub use syslog::{render_syslog_conf, SyslogConfig, SyslogProtocol, SyslogServer};
pub use wireguard::{
    decode_wg_key, parse_endpoint, render_wireguard_commands, WgInterface, WgPeer, WireGuardConfig,
};
