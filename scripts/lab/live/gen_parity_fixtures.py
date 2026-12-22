#!/usr/bin/env python3
"""Generate TOML fixtures for the single-host parity live acceptance tests.

Run on the workstation:
    python3 scripts/lab/live/gen_parity_fixtures.py

For a lab VM with a different management address or a separate fixture
directory (for example the 192.168.100.144 gateway copy):
    LAB_HOST_IP=192.168.100.144 LAB_FIXTURE_DIR=configs-144 \
        python3 scripts/lab/live/gen_parity_fixtures.py
"""

import os
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
OUT = pathlib.Path(os.environ.get("LAB_FIXTURE_DIR", str(HERE / "configs")))
if not OUT.is_absolute():
    OUT = HERE / OUT
LAB_HOST_IP = os.environ.get("LAB_HOST_IP", "192.168.100.140")

DEFAULT_PLUGINS = [
    "network",
    "firewall",
    "nat",
    "dhcp",
    "dns",
    "rad",
    "ntp",
    "wireguard",
    "routing",
    "ipsec",
    "relayd",
    "npppd",
    "nsd",
    "inetd",
    "ifstated",
    "dhcpclient",
    "dhcrelay",
    "httpd",
    "unwind",
    "snmpd",
    "lldpd",
    "smtpd",
    "proxies",
    "ha",
    "multiwan",
    "shaper",
    "acme",
    "ddns",
    "captiveportal",
    "pflow",
    "syslog",
    "monitoring",
    "aaa",
    "backup",
    "geoip",
    "wireless",
]

FIREWALL_BASE = """
# Baseline guard rules included in every fixture: preserve SSH on the lab LAN
# and allow outbound traffic; OPNrs appends the implicit default-deny last.
[[firewall.rules]]
id = "live-ssh"
enabled = true
action = "pass"
direction = "in"
interface = "em0"
family = "inet"
protocol = "tcp"
source = { address = { type = "any" }, port = { type = "any" } }
destination = { address = { type = "any" }, port = { type = "port", value = 22 } }
state = "keep"
log = true
quick = true
label = "live-ssh"
description = "keep lab SSH reachable"

[[firewall.rules]]
id = "live-out"
enabled = true
action = "pass"
direction = "out"
interface = "em0"
family = "any"
protocol = "any"
source = { address = { type = "any" }, port = { type = "any" } }
destination = { address = { type = "any" }, port = { type = "any" } }
state = "keep"
quick = true
label = "live-out"
description = "allow lab outbound traffic"
"""

NETWORK_EM0 = f"""
[[network.interfaces]]
name = "em0"
description = "Live lab management WAN not reloaded by apply"
enabled = true
ipv4 = {{ mode = "static", address = "{LAB_HOST_IP}", subnet_bits = 24 }}
ipv6 = {{ mode = "none" }}
"""

NETWORK_VETHER0 = """
[[network.interfaces]]
name = "vether0"
description = "OPNrs live test interface 0"
enabled = true
ipv4 = { mode = "static", address = "10.250.0.1", subnet_bits = 24 }
ipv6 = { mode = "static", address = "fd10:250::1", prefix_len = 64 }
"""


def plugins_section(extra=()):
    enabled = list(DEFAULT_PLUGINS)
    for name in extra:
        if name not in enabled:
            enabled.append(name)
    lines = ["", "[plugins]", "enabled = ["]
    lines.extend(f'  "{name}",' for name in enabled)
    lines.append("]")
    return "\n".join(lines) + "\n"


FIXTURES = {}

FIXTURES["parity_packages"] = (
    FIREWALL_BASE
    + NETWORK_EM0
    + plugins_section()
)

FIXTURES["parity_squid"] = (
    FIREWALL_BASE
    + NETWORK_EM0
    + plugins_section(["squid"])
    + """
[squid]
enabled = true
listen_port = 18128
allowed_networks = ["127.0.0.0/8", "192.168.100.0/24"]
blocked_domains = ["blocked.live.test"]
cache_enabled = false
cache_mem_mb = 64
cache_dir_mb = 256
max_object_mb = 32
transparent_interfaces = []
dns_nameservers = []
description = "Live Squid proxy test"
"""
)

FIXTURES["parity_suricata"] = (
    FIREWALL_BASE
    + NETWORK_EM0
    + NETWORK_VETHER0
    + plugins_section(["suricata"])
    + """
[suricata]
enabled = true
interfaces = ["vether0"]
mode = "ids"
home_net = ["192.168.100.0/24", "10.250.0.0/24"]
external_net = ["!$HOME_NET"]
rule_files = ["opnrs-live.rules"]
default_rule_path = "/var/db/opnrs/suricata/rules"
update_interval_hours = 24
eve_enabled = true
eve_path = "/var/db/opnrs/suricata/eve.json"
description = "Live Suricata IDS test"
"""
)

FIXTURES["parity_openvpn"] = (
    FIREWALL_BASE
    + NETWORK_EM0
    + plugins_section(["openvpn"])
    + """
[openvpn]
enabled = true

[[openvpn.instances]]
id = "vpn-live"
name = "livevpn"
enabled = true
role = "server"
proto = "udp"
port = 18194
dev = "tun"
server_network = "10.8.0.0/24"
ca_path = "/etc/ssl/opnrs/ca.crt"
cert_path = "/etc/ssl/opnrs/server.crt"
key_path = "/etc/ssl/opnrs/server.key"
tls_key_path = "/etc/ssl/opnrs/ta.key"
cipher = "AES-256-GCM"
auth = "SHA256"
client_to_client = true
redirect_gateway = false
push_routes = ["10.250.0.0/24"]
push_dns = ["10.250.0.1"]
keepalive_interval = 10
keepalive_timeout = 120
description = "Live OpenVPN server"
"""
)

FIXTURES["parity_dns_feeds"] = (
    FIREWALL_BASE
    + NETWORK_EM0
    + plugins_section()
    + """
[dns]
enabled = true
port = 15353
interfaces = ["127.0.0.1"]
access_control = ["127.0.0.0/8"]
dnssec = false

[[dns.host_overrides]]
id = "allowed-host"
hostname = "allowed"
domain = "live.test"
record_type = "a"
value = "10.250.0.1"
description = "Allowed DNS override for feed tests"
"""
)

FIXTURES["parity_geoip"] = (
    FIREWALL_BASE
    + NETWORK_EM0
    + plugins_section()
    + """
[geoip]
enabled = true
blocks_path = "/var/db/opnrs/geoip-src/GeoLite2-Country-Blocks-IPv4.csv"
locations_path = "/var/db/opnrs/geoip-src/GeoLite2-Country-Locations-en.csv"
description = "Live GeoIP test"

[[firewall.aliases]]
id = "geo-fr"
name = "GEO_FR"
kind = "geo_ip"
content = ["FR"]
description = "GeoIP France alias"
enabled = true
"""
)

FIXTURES["parity_wireless"] = (
    FIREWALL_BASE
    + NETWORK_EM0
    + plugins_section()
    + """
[wireless]
enabled = true

[[wireless.radios]]
id = "wlan-live"
interface = "wlan0"
parent = "iwm0"
description = "Live Hostap AP"
enabled = true
ssid = "OPNRS-Live-AP"
hidden = false
security = "wpa2_psk"
psk = "Wireless-Live-Pass-2026"
channel = 6
band = "g"
country = "US"
txpower = 14
ipv4 = { mode = "static", address = "10.250.50.1", subnet_bits = 24 }
ipv6 = { mode = "none" }
"""
)

FIXTURES["parity_captiveportal_advanced"] = (
    FIREWALL_BASE
    + NETWORK_EM0
    + NETWORK_VETHER0
    + plugins_section()
    + """
[captiveportal]
enabled = true
interfaces = ["vether0"]
portal_port = 18188
auth_mode = "click_through"
title = "OPNRS Live Captive Portal"
welcome_text = "Welcome to the live parity portal"
session_timeout_secs = 3600
idle_timeout_secs = 600
allowed_hosts = []
vouchers = []
"""
)


FIXTURES["parity_webfilter"] = (
    FIREWALL_BASE
    + NETWORK_EM0
    + plugins_section(["squid", "webfilter"])
    + """
[squid]
enabled = true
listen_address = "127.0.0.1"
listen_port = 18128
allowed_networks = ["127.0.0.0/8", "192.168.100.0/24"]
blocked_domains = []
cache_enabled = false
cache_mem_mb = 64
cache_dir_mb = 256
max_object_mb = 32
transparent_interfaces = []
dns_nameservers = []
auth_realm = "OPNrs Live Proxy"
auth_children = 2
description = "Live Squid web filter test"

[[squid.proxy_users]]
username = "alice"
password_hash = "$apr1$opnrsali$G9thltGryV6G0etmSTG5a0"
groups = ["staff"]
description = "Live staff proxy user"

[[squid.proxy_users]]
username = "bob"
password_hash = "$apr1$opnrsbob$qS47l/ANsTel8uZ6I.O8d0"
groups = ["guests"]
description = "Live guest proxy user"

[[squid.delay_pools]]
name = "web_per_user"
enabled = true
per_user = true
max_kbit = 256
restore_kbit = 128
scope = "authenticated"
description = "Per-user proxy bandwidth pool"

[webfilter]
enabled = true
default_action = "allow"
require_authentication = true
log_matches = true
description = "Live web filter test"

[[webfilter.categories]]
name = "blocked"
domains = ["blocked.live.test", ".tracker.live.test"]
description = "Blocked content category"

[[webfilter.sources]]
name = "updates"
enabled = true
category = "updates"
url = "http://192.0.2.10:18190/list.txt"
format = "domain_list"
update_interval_secs = 3600
domains = ["seed.live.test"]
description = "Local live domain feed"

[[webfilter.sources]]
name = "broken"
enabled = true
category = "broken"
url = "http://192.0.2.10:18190/badsha.txt"
format = "domain_list"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
domains = ["keep.live.test"]
update_interval_secs = 3600
description = "Checksum failure source keeps cached domains"

[[webfilter.block_pages]]
name = "default"
title = "OPNrs Live Blocked"
body_html = "<p>Blocked by OPNrs: {{reason}}</p><p>Policy: {{policy}}</p>"
description = "Live block page"

[[webfilter.policies]]
name = "blocked_category"
priority = 10
action = "deny"
categories = ["blocked"]
block_page = "default"
description = "Block category domains"

[[webfilter.policies]]
name = "deny_updates"
priority = 20
action = "deny"
categories = ["updates"]
block_page = "default"
description = "Block synced feed domains"

[[webfilter.policies]]
name = "deny_broken"
priority = 30
action = "deny"
categories = ["broken"]
block_page = "default"
description = "Block cached safe domains from failed feed"

[[webfilter.policies]]
name = "allow_exact"
priority = 1
action = "allow"
domains = ["allowed.ads-live.test"]
description = "Allow exact host inside blocked suffix"

[[webfilter.policies]]
name = "deny_suffix"
priority = 200
action = "deny"
domains = [".ads-live.test"]
block_page = "default"
description = "Block advertising suffix"
"""
)

FIXTURES["parity_antivirus"] = (
    FIREWALL_BASE
    + NETWORK_EM0
    + plugins_section(["squid", "antivirus"])
    + """
[squid]
enabled = true
listen_address = "127.0.0.1"
listen_port = 18128
allowed_networks = ["127.0.0.0/8", "192.168.100.0/24"]
blocked_domains = []
cache_enabled = false
cache_mem_mb = 64
cache_dir_mb = 256
max_object_mb = 32
transparent_interfaces = []
dns_nameservers = []
description = "Live Squid antivirus ICAP test"

[antivirus]
enabled = true
fail_open = true
scan_executables = true
scan_documents = true
scan_archives = true
block_encrypted_archives = false
max_file_size_mb = 16
max_archive_depth = 2
scan_timeout_secs = 10
signature_update_interval_secs = 3600
clamd_socket = "/var/run/clamd/clamd.sock"
icap_host = "127.0.0.1"
icap_port = 1344
icap_service = "squidclamav"
min_memory_mb = 1536
description = "Live optional antivirus configuration"
"""
)


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, body in sorted(FIXTURES.items()):
        path = OUT / f"{name}.toml"
        text = (
            "# Generated by scripts/lab/live/gen_parity_fixtures.py - do not edit by hand\n"
            + body.lstrip()
        )
        path.write_text(text)
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
