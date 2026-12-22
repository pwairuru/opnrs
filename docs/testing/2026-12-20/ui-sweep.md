# OPNrs web UI sweep (read-only)

- Target: http://192.168.100.140:8080 (opnrsd serve, real SystemExecutor, OpenBSD 8.0 VM, fw01.home.arpa)
- Date: 2026-12-20
- Tool: Playwright MCP (browser_navigate + browser_evaluate); session was already authenticated as admin
- Scope: GET only. No forms submitted, no plugin toggles, no "Apply changes" clicked.
- Pages visited: 86 unique URLs (all sidebar links across every section plus the requested direct URLs)
- Issues: 4 (1 template bug, 1 missing route, 2 very slow pages), plus 1 benign console warning

## Issue details

1. `/firewall/shaper`: the document `<title>` contains the escaped raw HTML of the whole page body instead of just "Traffic Shaping". The title begins `Traffic Shaping <div class="panel"> <div class="panel-heading">...` and includes form markup and a hidden `_csrf` input value (redacted here). The rendered page itself looks correct (h1 "Traffic Shaping", 5 forms), so this is a template block bug (body content leaking into the title block), not a functional failure.
2. `/system/settings`: 404. Page title `404 | OPNrs`, body text "The requested page was not found. Back to dashboard". The actual settings page is `/system/general` (`General Settings | OPNrs`).
3. `/system/packages`: intermittent timeout. The navigation exceeded the 60 s tool timeout on 3 attempts; on a later attempt it loaded (`Packages | OPNrs`, h1 "Packages", 970 chars of main content). Load time is roughly 60-90 s on this VM.
4. `/status/services`: loads but slower than the 60 s tool timeout. After the navigation timed out, the page finished loading about 25 s later (`Services | OPNrs`, h1 "Services", 1134 chars of main content).

Benign console warning (dashboard, first load): `The Cross-Origin-Opener-Policy header has been ignored, because the URL's origin was untrustworthy...` This is expected when the UI is served over plain HTTP without TLS; it matches the existing configuration warning about non-loopback HTTP. Not an app defect.

No 500s, no rendered template errors, no missing tables/forms, and no other console errors were observed.

## Page table

| URL | Page title | Status |
|---|---|---|
| / | Dashboard \| OPNrs | OK |
| /system/general | General Settings \| OPNrs | OK |
| /system/users | Users \| OPNrs | OK |
| /system/password | Change Password \| OPNrs | OK |
| /system/tokens | API Tokens \| OPNrs | OK |
| /system/plugins | Plugins \| OPNrs | OK |
| /system/packages | Packages \| OPNrs | ISSUE: intermittent >60 s load |
| /system/firmware | Firmware Update \| OPNrs | OK |
| /system/backup | Backups & Revisions \| OPNrs | OK |
| /system/audit | Audit Log \| OPNrs | OK |
| /system/aaa | Authentication (AAA) \| OPNrs | OK |
| /system/acme | ACME Certificates \| OPNrs | OK |
| /system/backup/auto | Automatic Backups \| OPNrs | OK |
| /system/syslog | System Logging \| OPNrs | OK |
| /system/settings | 404 \| OPNrs | ISSUE: 404, route does not exist |
| /interfaces/assignments | Interfaces \| OPNrs | OK |
| /interfaces/vlans | VLANs \| OPNrs | OK |
| /interfaces/bridges | Bridges \| OPNrs | OK |
| /interfaces/trunks | Trunks \| OPNrs | OK |
| /interfaces/aggr | Link Aggregation (LACP) \| OPNrs | OK |
| /interfaces/virtual_ips | Virtual IPs \| OPNrs | OK |
| /interfaces/pppoe | PPPoE Interfaces \| OPNrs | OK |
| /interfaces/mpls | MPLS \| OPNrs | OK |
| /interfaces/tunnels | Tunnels \| OPNrs | OK |
| /interfaces/rdomains | Routing Domains \| OPNrs | OK |
| /interfaces/gateways | Gateways \| OPNrs | OK |
| /interfaces/routes | Static Routes \| OPNrs | OK |
| /interfaces/ha | High Availability \| OPNrs | OK |
| /interfaces/multiwan | Multi-WAN \| OPNrs | OK |
| /interfaces/settings | Interface Settings \| OPNrs | OK |
| /firewall/rules | Rules \| OPNrs | OK |
| /firewall/rules/new | Add Firewall Rule \| OPNrs | OK |
| /firewall/aliases | Aliases \| OPNrs | OK |
| /firewall/schedules | Schedules \| OPNrs | OK |
| /firewall/shaper | Traffic Shaping + escaped HTML \| OPNrs | ISSUE: raw HTML in document title |
| /firewall/ddos | DDoS Protection \| OPNrs | OK |
| /firewall/nat/port_forward | Port Forward \| OPNrs | OK |
| /firewall/nat/outbound | Outbound NAT \| OPNrs | OK |
| /firewall/nat/settings | NAT Settings \| OPNrs | OK |
| /firewall/settings | Firewall Settings \| OPNrs | OK |
| /services/dhcp | DHCPv4 Server \| OPNrs | OK |
| /services/dhcpclient | DHCP/SLAAC Clients \| OPNrs | OK |
| /services/dhcrelay | DHCP Relay \| OPNrs | OK |
| /services/dns | Unbound DNS \| OPNrs | OK |
| /services/unwind | Unwind Resolver \| OPNrs | OK |
| /services/squid | Squid Proxy \| OPNrs | OK |
| /services/nsd | NSD \| OPNrs | OK |
| /services/suricata | Suricata IDS \| OPNrs | OK |
| /services/rad | Router Advertisements \| OPNrs | OK |
| /services/ntp | NTP \| OPNrs | OK |
| /services/relayd | relayd \| OPNrs | OK |
| /services/httpd | HTTP Server \| OPNrs | OK |
| /services/inetd | inetd \| OPNrs | OK |
| /services/ddns | Dynamic DNS \| OPNrs | OK |
| /services/ifstated | ifstated \| OPNrs | OK |
| /services/captiveportal | Captive Portal \| OPNrs | OK |
| /services/pflow | Flow Export (pflow) \| OPNrs | OK |
| /services/snmpd | SNMP Agent \| OPNrs | OK |
| /services/lldpd | LLDP \| OPNrs | OK |
| /services/smtpd | SMTP Server \| OPNrs | OK |
| /services/proxies | FTP/TFTP Proxies \| OPNrs | OK |
| /vpn/wireguard | WireGuard \| OPNrs | OK |
| /vpn/ipsec | IPsec \| OPNrs | OK |
| /vpn/openvpn | OpenVPN \| OPNrs | OK |
| /vpn/npppd | PPTP/L2TP (NPPPD) \| OPNrs | OK |
| /routing/bgp | BGP \| OPNrs | OK |
| /routing/ospf | OSPF \| OPNrs | OK |
| /routing/rip | RIP \| OPNrs | OK |
| /routing/eigrp | EIGRP \| OPNrs | OK |
| /routing/ldp | LDP \| OPNrs | OK |
| /routing/dvmrp | DVMRP \| OPNrs | OK |
| /routing/mrouted | mrouted \| OPNrs | OK |
| /status/interfaces | Interfaces \| OPNrs | OK |
| /status/routes | Routes \| OPNrs | OK |
| /status/services | Services \| OPNrs | ISSUE: loads in >60 s |
| /status/monitoring | Monitoring \| OPNrs | OK |
| /diagnostics/ping | Ping \| OPNrs | OK |
| /diagnostics/traceroute | Traceroute \| OPNrs | OK |
| /diagnostics/dns | DNS Lookup \| OPNrs | OK |
| /diagnostics/firewall-log | Firewall Log \| OPNrs | OK |
| /diagnostics/states | Firewall States \| OPNrs | OK |
| /diagnostics/tables | Firewall Tables \| OPNrs | OK |
| /diagnostics/capture | Packet Capture \| OPNrs | OK |
| /diagnostics/neighbors | ARP / NDP Neighbors \| OPNrs | OK |
| /diagnostics/activity | System Activity \| OPNrs | OK |
| /diagnostics/logs | System Logs \| OPNrs | OK |

## Notes

- Every URL returned a full application layout with a breadcrumb and a main region. The only page without an h1 was the 404 at `/system/settings`.
- `/services/dns` shows h1 "General" under the breadcrumb "Services / General" while the document title is "Unbound DNS"; this looks like the tabbed DNS layout, not an error.
- Sidebar link collection: all section links (System, Interfaces, Firewall, Services, VPN, Routing, Status, Diagnostics) were read from the rendered DOM; collapsing/expanding did not change the set.
