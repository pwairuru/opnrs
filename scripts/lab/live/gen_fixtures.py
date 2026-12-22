#!/usr/bin/env python3
"""Generate repeatable TOML fixtures for the live OpenBSD acceptance tests.

Fixtures intentionally contain no users (CLI apply only needs a valid config)
and no explicit [plugins] table so Config::default enables every built-in
plugin while only the tested service section is enabled.

Run on the workstation: python3 scripts/lab/live/gen_fixtures.py
The generated files under scripts/lab/live/configs/ are committed artifacts;
the OpenBSD VM does not need Python to run the tests.
"""

import base64
import os
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
LAB_HOST_IP = os.environ.get("LAB_HOST_IP", "192.168.100.140")
OUT = pathlib.Path(os.environ.get("LAB_FIXTURE_DIR", str(HERE / "configs"))).resolve()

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

NETWORK_EM0 = """
[[network.interfaces]]
name = "em0"
description = "Live lab management/WAN, not reloaded by apply"
enabled = true
ipv4 = { mode = "static", address = "@LAB_HOST_IP@", subnet_bits = 24 }
ipv6 = { mode = "none" }
"""

NETWORK_VETHER0 = """
[[network.interfaces]]
name = "vether0"
description = "OPNrs live test interface 0"
enabled = true
ipv4 = { mode = "static", address = "10.250.0.1", subnet_bits = 24 }
ipv6 = { mode = "static", address = "fd10:250::1", prefix_len = 64 }
"""

NETWORK_VETHER1 = """
[[network.interfaces]]
name = "vether1"
description = "OPNrs live test interface 1"
enabled = true
ipv4 = { mode = "static", address = "10.251.0.1", subnet_bits = 24 }
ipv6 = { mode = "static", address = "fd10:251::1", prefix_len = 64 }
"""


def b64_key(seed: int) -> str:
    return base64.b64encode(bytes(((seed + i) % 251) + 1 for i in range(32))).decode()


FIXTURES = {}

# ---------------------------------------------------------------- firewall/pf
FIXTURES["pf_allow"] = FIREWALL_BASE + """
[[firewall.rules]]
id = "live-allow-18081"
enabled = true
action = "pass"
direction = "in"
interface = "em0"
family = "inet"
protocol = "tcp"
source = { address = { type = "host", value = "192.168.100.139" }, port = { type = "any" } }
destination = { address = { type = "any" }, port = { type = "port", value = 18081 } }
state = "keep"
log = true
quick = true
label = "live-allow"
description = "live acceptance probe allow rule"
"""

FIXTURES["pf_deny"] = FIREWALL_BASE + """
[[firewall.rules]]
id = "live-allow-18081"
enabled = false
action = "pass"
direction = "in"
interface = "em0"
family = "inet"
protocol = "tcp"
source = { address = { type = "host", value = "192.168.100.139" }, port = { type = "any" } }
destination = { address = { type = "any" }, port = { type = "port", value = 18081 } }
state = "keep"
log = true
quick = true
label = "live-allow"
description = "disabled probe allow rule; default-deny blocks port 18081"
"""

# ---------------------------------------------------------------- DDoS protection
FIXTURES["ddos"] = FIREWALL_BASE + """
[firewall.settings]
syncookies = "adaptive"
limit_states = 50000
limit_src_nodes = 10000
limit_frags = 16384
limit_tables = 1000
limit_table_entries = 100000
limit_anchors = 512
limit_pktdelay_pkts = 10000
state_defaults = { pflow = false, no_sync = true }
reassemble = { enabled = true, no_df = true }

[[firewall.rules]]
id = "ddos-max-conn"
enabled = true
action = "pass"
direction = "in"
interface = "em0"
family = "inet"
protocol = "tcp"
source = { address = { type = "any" }, port = { type = "any" } }
destination = { address = { type = "any" }, port = { type = "port", value = 18082 } }
state = "keep"
log = false
quick = true
max_src_conn = 2
label = "ddos-max-conn"
description = "limit concurrent connections per source"

[[firewall.rules]]
id = "ddos-max-states"
enabled = true
action = "pass"
direction = "in"
interface = "em0"
family = "inet"
protocol = "tcp"
source = { address = { type = "any" }, port = { type = "any" } }
destination = { address = { type = "any" }, port = { type = "port", value = 18084 } }
state = "keep"
log = false
quick = true
max_src_states = 2
label = "ddos-max-states"
description = "limit states per source"

[[firewall.rules]]
id = "ddos-conn-rate"
enabled = true
action = "pass"
direction = "in"
interface = "em0"
family = "inet"
protocol = "tcp"
source = { address = { type = "any" }, port = { type = "any" } }
destination = { address = { type = "any" }, port = { type = "port", value = 18083 } }
state = "keep"
log = false
quick = true
max_src_conn_rate = { count = 3, seconds = 30 }
overload_table = "ddos_overloaded"
overload_flush = "global"
label = "ddos-conn-rate"
description = "limit connection rate and overload abusive sources"

[[firewall.rules]]
id = "ddos-source-global"
enabled = true
action = "pass"
direction = "in"
interface = "em0"
family = "inet"
protocol = "tcp"
source = { address = { type = "any" }, port = { type = "any" } }
destination = { address = { type = "any" }, port = { type = "port", value = 18086 } }
state = "keep"
log = false
quick = true
max_src_states = 10
source_track = "global"
label = "ddos-source-global"
description = "track source states globally"

[[firewall.rules]]
id = "ddos-synproxy"
enabled = true
action = "pass"
direction = "in"
interface = "em0"
family = "inet"
protocol = "tcp"
source = { address = { type = "any" }, port = { type = "any" } }
destination = { address = { type = "any" }, port = { type = "port", value = 18085 } }
state = "synproxy"
log = false
quick = true
no_sync = true
label = "ddos-synproxy"
description = "synproxy with no state sync"
"""

# ---------------------------------------------------------------- visibility
FIXTURES["visibility"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + """
[[firewall.aliases]]
id = "live-table"
name = "LIVE_TABLE"
kind = "host"
content = ["192.0.2.10"]
description = "live visibility table"
enabled = true
"""

# ---------------------------------------------------------------- schedules
FIXTURES["schedule"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + """
[[firewall.schedules]]
id = "sch-off"
name = "past_window"
days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
start_time = "00:00"
end_time = "00:01"
description = "inactive except first minute after midnight"

[[firewall.rules]]
id = "live-scheduled"
enabled = true
action = "pass"
direction = "in"
interface = "vether0"
family = "inet"
protocol = "tcp"
source = { address = { type = "any" }, port = { type = "any" } }
destination = { address = { type = "any" }, port = { type = "port", value = 18084 } }
state = "keep"
log = false
quick = true
schedule = "past_window"
label = "live-scheduled"
description = "scheduled rule"
"""

# ---------------------------------------------------------------- shaper
FIXTURES["shaper"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + """
[firewall.traffic_shaping]
enabled = true

[[firewall.traffic_shaping.state_limiters]]
name = "dns-limit"
id = 1
limit = 1000
rate = { count = 100, seconds = 10 }
description = "DNS state limit"

[[firewall.traffic_shaping.source_limiters]]
name = "src-limit"
id = 2
entries = 10000
limit = 1000
rate = { count = 100, seconds = 10 }
inet_mask = 32
inet6_mask = 64
description = "source limit"

[[firewall.rules]]
id = "live-shaped"
enabled = true
action = "pass"
direction = "in"
interface = "vether0"
family = "inet"
protocol = "tcp"
source = { address = { type = "any" }, port = { type = "any" } }
destination = { address = { type = "any" }, port = { type = "port", value = 18083 } }
state = "keep"
log = false
quick = true
delay_ms = 50
prio = 2
state_limiter = "dns-limit"
source_limiter = "src-limit"
label = "live-shaped"
description = "live shaping test"
"""

# ---------------------------------------------------------------- NAT completeness
FIXTURES["nat_full"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + NETWORK_VETHER1 + """
[nat]
mode = "manual"

[[nat.port_forwards]]
id = "pf-live"
enabled = true
interface = "em0"
family = "inet"
protocol = "tcp"
source = { type = "any" }
destination = { type = "host", value = "203.0.113.10" }
destination_port = 8080
redirect_target = "10.250.0.10"
redirect_port = 8080
nat_reflection = true
reflection_interfaces = ["vether1"]
description = "live port forward with reflection"

[[nat.one_to_one]]
id = "one-live"
enabled = true
source = { type = "host", value = "10.250.0.5" }
target = { type = "host", value = "203.0.113.5" }
description = "live 1:1 NAT"

[[nat.nptv6]]
id = "nptv6-live"
enabled = true
internal = { type = "network", value = "fd10:250::/64" }
external = { type = "network", value = "2001:db8:250::/64" }
description = "live NPTv6"

[[nat.outbound]]
id = "out-live"
enabled = true
interface = "em0"
family = "inet"
protocol = "any"
source = { address = { type = "network", value = "10.250.0.0/24" }, port = { type = "any" } }
destination = { address = { type = "any" }, port = { type = "any" } }
target = { interface_address = "em0" }
static_port = true
description = "live outbound NAT"
"""

# ---------------------------------------------------------------- HA (CARP/pfsync)
FIXTURES["ha"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + """
[ha]
enabled = true
preempt = true

[ha.pfsync]
enabled = true
device = "pfsync0"
syncdev = "vether0"
defer = false
description = "live pfsync"

[ha.config_sync]
enabled = false
peer_url = ""
auto_push = false
verify_tls = true
timeout_secs = 10

[[ha.carp]]
id = "carp-live"
device = "carp0"
parent = "vether0"
address = "10.250.0.2"
prefix_len = 24
vhid = 42
advbase = 1
advskew = 0
pass = "LiveCarp-Secret-2026"
description = "live carp VIP"
enabled = true
"""

# ---------------------------------------------------------------- HA config sync
FIXTURES["ha_sync"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0

# ---------------------------------------------------------------- WAN types
FIXTURES["wan_types"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + """
[[network.ip_aliases]]
id = "vip-live"
interface = "vether0"
address = "10.250.0.5"
description = "live IP alias"
enabled = true

[[network.pppoe_interfaces]]
id = "ppp-live"
device = "pppoe0"
parent = "em0"
description = "live PPPoE"
enabled = true
auth_proto = "pap"
auth_name = "liveuser"
auth_key = "livepppoepass"
mtu = 1492
add_default_route = false
ipv6_eui64 = false

[[network.tunnels]]
id = "gif-live"
device = "gif0"
kind = "gif"
description = "live gif"
enabled = true
local = "@LAB_HOST_IP@"
remote = "192.0.2.10"
ipv4 = { mode = "none" }
ipv6 = { mode = "none" }

[[network.tunnels]]
id = "vxlan-live"
device = "vxlan0"
kind = "vxlan"
description = "live vxlan"
enabled = true
local = "@LAB_HOST_IP@"
remote = "192.0.2.11"
remote_port = 4789
vnetid = 42
mtu = 1400
ipv4 = { mode = "none" }
ipv6 = { mode = "none" }
"""

# ---------------------------------------------------------------- ACME
FIXTURES["acme"] = FIREWALL_BASE + """
[acme]
enabled = true
challenge_dir = "/var/www/acme"

[[acme.authorities]]
id = "le"
name = "letsencrypt"
api_url = "https://acme-v02.api.letsencrypt.org/directory"
account_key_path = "/etc/acme/letsencrypt-privkey.pem"
contact = ["mailto:admin@example.test"]

[[acme.domains]]
id = "dom-live"
handle = "live.example"
domain = "live.example"
domain_key_path = "/etc/acme/live.example.key"
certificate_path = "/etc/acme/live.example.crt"
full_chain_path = "/etc/acme/live.example.fullchain.pem"
authority = "letsencrypt"
enabled = true
description = "live ACME domain"
"""

# ---------------------------------------------------------------- DDNS
FIXTURES["ddns_http"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + """
[ddns]
enabled = true
update_interval_secs = 300

[[ddns.services]]
id = "ddns-live"
name = "fw.live.example"
enabled = true
description = "live HTTP DDNS"

[ddns.services.provider]
type = "http"
update_url = "http://192.0.2.10:18090/update?host={hostname}&ip={address}"
method = "get"
"""

# ---------------------------------------------------------------- IPsec cert/mobile/RADIUS
FIXTURES["ipsec_native"] = FIREWALL_BASE + """
[ipsec]
enabled = true

[ipsec.radius]
server = "@LAB_HOST_IP@"
port = 1812
secret = "ipsec-radius-secret-2026"
nas_id = "fw-live"

[[ipsec.tunnels]]
name = "v2cert"
version = "ikev2"
mode = "active"
local_gateway = "@LAB_HOST_IP@"
remote_gateway = "192.168.100.141"
local_network = "10.250.0.0/24"
remote_network = "10.251.0.0/24"
auth = "certificate"
local_cert_path = "/etc/iked/certs/fw.live.example.crt"
local_key_path = "/etc/iked/private/local.key"
ca_path = "/etc/iked/ca/ca.crt"
srcid = "fw.live.example"
dstid = "peer.live.example"
config_pool = "10.250.9.0/24"
request_address = false
dns_servers = ["10.250.0.1"]
ikeauth = "eap_radius"
"""

# ---------------------------------------------------------------- captive portal
FIXTURES["captiveportal"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + """
[captiveportal]
enabled = true
interfaces = ["vether0"]
portal_port = 18088
auth_mode = "click_through"
title = "Live Captive Portal"
welcome_text = "Welcome to the live OPNrs portal"
session_timeout_secs = 3600
idle_timeout_secs = 600
allowed_hosts = []
vouchers = []
"""

# ---------------------------------------------------------------- pflow
FIXTURES["pflow"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + """
[pflow]
enabled = true
device = "pflow0"
source = "127.0.0.1"
destination = "127.0.0.1:9995"
protocol = "ipfix"
mtu = 1400

[[firewall.rules]]
id = "live-pflow"
enabled = true
action = "pass"
direction = "in"
interface = "vether0"
family = "inet"
protocol = "tcp"
source = { address = { type = "any" }, port = { type = "any" } }
destination = { address = { type = "any" }, port = { type = "port", value = 18085 } }
state = "keep"
log = false
quick = true
pflow = true
label = "live-pflow"
description = "live flow export rule"
"""

# ---------------------------------------------------------------- syslog
FIXTURES["syslog"] = FIREWALL_BASE + """
[syslog]
enabled = true
include_default = true

[[syslog.remote_servers]]
host = "127.0.0.1"
port = 514
protocol = "udp"
filter = "*.*"
"""

# ---------------------------------------------------------------- monitoring
FIXTURES["monitoring"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + """
[monitoring]
enabled = true
sample_interval_secs = 5
retention_days = 7
prometheus_enabled = true
prometheus_public = true
alert_rules = []
webhooks = []
"""

# ---------------------------------------------------------------- dhcpd
FIXTURES["dhcpd"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + """
[dhcp]
enabled = true
authoritative = true
default_lease_time = 3600
max_lease_time = 7200

[[dhcp.interfaces]]
interface = "vether0"
subnet = "10.250.0.0"
subnet_bits = 24
range_start = "10.250.0.100"
range_end = "10.250.0.200"
routers = ["10.250.0.1"]
dns_servers = ["10.250.0.1"]
domain = "live.example"
ntp_servers = ["10.250.0.1"]
description = "live DHCP pool"
"""

# ---------------------------------------------------------------- unbound
FIXTURES["unbound"] = FIREWALL_BASE + """
[dns]
enabled = true
port = 15353
interfaces = ["127.0.0.1"]
access_control = ["127.0.0.0/8"]
dnssec = false

[[dns.host_overrides]]
id = "live-host"
hostname = "livehost"
domain = "home.arpa"
record_type = "a"
value = "10.250.0.1"
description = "live DNS override"
"""

# ---------------------------------------------------------------- advanced DNS
FIXTURES["dns_advanced"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + """
[dns]
enabled = true
port = 15353
interfaces = ["127.0.0.1"]
access_control = ["127.0.0.0/8"]
dnssec = false
register_dhcp_leases = true
dns64_prefix = "64:ff9b::/96"

[[dns.blocklists]]
id = "bl-live"
name = "live blocklist"
enabled = true
domains = ["ads.live.test", "tracker.live.test"]
"""

# ---------------------------------------------------------------- advanced DHCP
FIXTURES["dhcpd_advanced"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + """
[dhcp]
enabled = true
authoritative = true
default_lease_time = 3600
max_lease_time = 7200

[[dhcp.interfaces]]
interface = "vether0"
subnet = "10.250.0.0"
subnet_bits = 24
range_start = "10.250.0.100"
range_end = "10.250.0.200"
routers = ["10.250.0.1"]
dns_servers = ["10.250.0.1"]
domain = "live.example"
ntp_servers = ["10.250.0.1"]
domain_search = ["corp.live", "lab.live"]
next_server = "10.250.0.5"
boot_file = "pxelinux.0"
tftp_server = "tftp.live"
description = "live advanced DHCP pool"
"""

# ---------------------------------------------------------------- rad
FIXTURES["rad"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + """
[rad]
enabled = true

[[rad.interfaces]]
interface = "vether0"
router_lifetime = 1800
managed = false
other = false
auto_prefix = false
rdnss = ["fd10:250::1"]
dnssl = ["live.example"]

[[rad.interfaces.prefixes]]
prefix = "fd10:250::/64"
autonomous = true
on_link = true
preferred_lifetime = 3600
valid_lifetime = 7200
"""

# ---------------------------------------------------------------- ntpd
FIXTURES["ntpd"] = FIREWALL_BASE + """
[ntp]
enabled = true
servers = ["0.pool.ntp.org"]
listen = ["127.0.0.1"]
constraints = []
"""

# ---------------------------------------------------------------- wireguard
FIXTURES["wireguard"] = FIREWALL_BASE + f"""
[wireguard]
enabled = true

[[wireguard.interfaces]]
id = "wg-live"
name = "wg0"
description = "live WireGuard tunnel"
private_key = "{b64_key(1)}"
listen_port = 51820
addresses = ["10.200.0.1/24"]
enabled = true

[[wireguard.interfaces.peers]]
id = "peer-live"
description = "live peer"
public_key = "{b64_key(2)}"
endpoint = "192.0.2.2:51820"
allowed_ips = ["10.200.0.2/32"]
persistent_keepalive = 25
enabled = true
"""

# ---------------------------------------------------------------- bgp
FIXTURES["bgp"] = FIREWALL_BASE + """
[bgp]
enabled = true
asn = 65001
router_id = "10.250.0.1"
log_updates = true
networks = ["10.250.0.0/24", "fd10:250::/64"]

[[bgp.neighbors]]
address = "10.250.0.2"
remote_as = 65002
description = "live peer"
enabled = true
password = "LiveBgpPassw0rd2026"

[[bgp.neighbors]]
address = "fd10:250::2"
remote_as = 65002
description = "live v6 peer"
enabled = true
"""

# ---------------------------------------------------------------- ospf v2+v3
FIXTURES["ospf"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + """
[ospf]
enabled = true
router_id = "10.250.0.1"
fib_update = true

[[ospf.areas]]
area_id = "0.0.0.0"

[[ospf.areas.interfaces]]
name = "vether0"
family = "inet"
passive = true
metric = 10

[[ospf.areas.interfaces]]
name = "vether0"
family = "inet6"
passive = true
metric = 10
"""

# ---------------------------------------------------------------- rip/route6d
FIXTURES["rip"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + """
[rip]
enabled = true
fib_update = true
redistribute_connected = true
split_horizon = true
ipv6_ignore_interfaces = ["vether0"]
ipv6_advertise_statics = true
ipv6_log_updates = true

[[rip.interfaces]]
name = "vether0"
family = "inet"
cost = 2

[[rip.interfaces]]
name = "vether0"
family = "inet6"
"""

# ---------------------------------------------------------------- dvmrp
FIXTURES["dvmrp"] = FIREWALL_BASE + NETWORK_EM0 + """
[dvmrp]
enabled = true
mfc_update = true
robustness = 4

[[dvmrp.interfaces]]
name = "em0"
passive = true
metric = 10
igmp_version = 2
"""

# ---------------------------------------------------------------- ldp dual-stack
FIXTURES["ldp"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + """
[ldp]
enabled = true
router_id = "10.250.0.1"
transport_preference = "ipv4"
ipv4_enabled = true
ipv4_interfaces = ["vether0"]
ipv4_targeted_neighbors = []
ipv6_enabled = true
ipv6_transport_address = "fd10:250::1"
ipv6_interfaces = ["vether0"]
ipv6_targeted_neighbors = []
"""

# ---------------------------------------------------------------- mrouted
FIXTURES["mrouted"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + NETWORK_VETHER1 + """
[mrouted]
enabled = true
cache_lifetime = 3600
pruning = true

[[mrouted.interfaces]]
name = "vether0"
metric = 1
threshold = 1

[[mrouted.interfaces]]
name = "vether1"
metric = 1
threshold = 1
"""

# ---------------------------------------------------------------- eigrp dual-stack
FIXTURES["eigrp"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + """
[eigrp]
enabled = true
router_id = "10.250.0.1"
ipv4_asn = 65001
ipv4_interfaces = ["vether0"]
ipv4_redistribute_connected = true
ipv6_asn = 65001
ipv6_interfaces = ["vether0"]
ipv6_redistribute_connected = true
"""

# ---------------------------------------------------------------- ipsec iked
FIXTURES["iked"] = FIREWALL_BASE + """
[ipsec]
enabled = true

[[ipsec.tunnels]]
name = "live-v2"
version = "ikev2"
mode = "active"
local_gateway = "@LAB_HOST_IP@"
remote_gateway = "192.168.100.141"
local_network = "10.250.0.0/24"
remote_network = "10.251.0.0/24"
psk = "LiveIpsecPSK2026"
"""

# ---------------------------------------------------------------- ipsec isakmpd
FIXTURES["isakmpd"] = FIREWALL_BASE + """
[ipsec]
enabled = true

[[ipsec.tunnels]]
name = "live-v1"
version = "ikev1"
mode = "active"
local_gateway = "@LAB_HOST_IP@"
remote_gateway = "192.168.100.141"
local_network = "10.250.0.0/24"
remote_network = "10.251.0.0/24"
psk = "LiveIpsecPSK2026"
"""

# ---------------------------------------------------------------- ipsec sasyncd
SASYNCD_KEY = "0x" + "ab" * 32
FIXTURES["sasyncd"] = FIREWALL_BASE + f"""
[ipsec]
enabled = true
sasyncd_enabled = true
sasyncd_peers = ["192.168.100.141"]
sasyncd_interface = "carp0"
sasyncd_sharedkey = "{SASYNCD_KEY}"
sasyncd_control = "iked"

[[ipsec.tunnels]]
name = "live-v2"
version = "ikev2"
mode = "passive"
local_gateway = "@LAB_HOST_IP@"
remote_gateway = "192.168.100.141"
local_network = "10.250.0.0/24"
remote_network = "10.251.0.0/24"
psk = "LiveIpsecPSK2026"
"""

# ---------------------------------------------------------------- relayd
FIXTURES["relayd"] = FIREWALL_BASE + """
[relayd]
enabled = true

[[relayd.relays]]
name = "liveweb"
listen_address = "127.0.0.1"
listen_port = 18082
protocol = "http"
check_path = "/"

[[relayd.relays.backends]]
address = "127.0.0.1"
port = 18083
"""

# ---------------------------------------------------------------- npppd
FIXTURES["npppd"] = FIREWALL_BASE + """
[npppd]
enabled = true
protocol = "l2tp"
listen = ["127.0.0.1"]
max_sessions = 10
pool_start = "10.249.0.2"
pool_end = "10.249.0.10"
local_address = "10.249.0.1"
dns_servers = ["127.0.0.1"]
pppx_interface = "pppx0"

[[npppd.users]]
name = "livetest"
password = "LiveUserPassw0rd1"
framed_ip = "10.249.0.5"
"""

# ---------------------------------------------------------------- nsd
FIXTURES["nsd"] = FIREWALL_BASE + """
[nsd]
enabled = true
listen = ["127.0.0.1"]
port = 15353

[[nsd.zones]]
name = "live.example"
default_ttl = 3600

[[nsd.zones.records]]
name = "fw"
record_type = "a"
value = "@LAB_HOST_IP@"

[[nsd.zones.records]]
name = "www"
record_type = "a"
value = "10.250.0.1"

[[nsd.zones.records]]
name = "v6"
record_type = "aaaa"
value = "fd10:250::1"
"""

# ---------------------------------------------------------------- inetd
FIXTURES["inetd"] = FIREWALL_BASE + """
[inetd]
enabled = true

[[inetd.services]]
service = "daytime"
bind_address = "127.0.0.1"
socket_type = "stream"
protocol = "tcp"
wait = false
user = "nobody"
internal = true
"""

# ---------------------------------------------------------------- ifstated
FIXTURES["ifstated"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + """
[ifstated]
enabled = true
init_state = "up"

[[ifstated.states]]
name = "up"
init_commands = ["logger -t opnrs-live ifstated entered up"]

[[ifstated.states.transitions]]
expression = "vether0.link.down"
set_state = "down"

[[ifstated.states]]
name = "down"
init_commands = ["logger -t opnrs-live ifstated entered down"]

[[ifstated.states.transitions]]
expression = "vether0.link.up"
set_state = "up"
"""


# ---------------------------------------------------------------- dhcpclient
FIXTURES["dhcpclient"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + NETWORK_VETHER1 + """
[dhcpclient]
enabled = true
rapid_commit = true
slaacd = true
resolvd = true

[[dhcpclient.v4_interfaces]]
name = "vether0"
ignore_dns = true
ignore_routes = true
prefer_ipv6 = true
send_hostname = "liveclient"
no_hostname = false
client_id = "01:aa:bb:cc:dd:ee:ff"
vendor_class_id = "opnrs"

[[dhcpclient.prefix_delegation]]
upstream_interface = "vether0"

[[dhcpclient.prefix_delegation.downstream_interfaces]]
interface = "vether1"
prefix_len = 64
"""

# ---------------------------------------------------------------- dhcrelay
FIXTURES["dhcrelay"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + NETWORK_VETHER1 + """
[dhcrelay]
enabled = true

[dhcrelay.ipv4]
listen_interface = "vether0"
servers = ["10.251.0.1"]
add_agent_info = true
replace_agent_info = false
circuit_id = "live-circuit"

[dhcrelay.ipv6]
listen_interface = "vether1"
destinations = ["fd10:250::2%vether0"]
lightweight = false
remote_id = "live-remote6"
"""

# ---------------------------------------------------------------- httpd
FIXTURES["httpd"] = FIREWALL_BASE + """
[httpd]
enabled = true
prefork = 2

[[httpd.servers]]
name = "opnrs.live"
listen_address = "127.0.0.1"
listen_port = 18084
root = "/opnrs"
index_content = "OPNRS_HTTPD_LIVE\\n"

[[httpd.servers.locations]]
path = "/old/*"
redirect = "https://example.test/new"
"""

# ---------------------------------------------------------------- unwind
FIXTURES["unwind"] = FIREWALL_BASE + """
[dns]
enabled = true
port = 15353
interfaces = ["127.0.0.1"]
access_control = ["127.0.0.0/8"]
dnssec = false

[[dns.host_overrides]]
id = "live-host"
hostname = "livehost"
domain = "home.arpa"
record_type = "a"
value = "10.250.0.1"
description = "live DNS override for unwind forwarder test"

[[dns.forwarders]]
address = "192.168.100.1"

[unwind]
enabled = true
log_blocked = true
blocklist = ["blocked.live"]

[[unwind.forwarders]]
address = "127.0.0.1"
port = 15353
tls = false

[[unwind.force]]
resolver = "forwarder"
domains = ["home.arpa"]
accept_bogus = true

[[unwind.force]]
resolver = "DoT"
domains = ["dot.live"]

[[unwind.force]]
resolver = "oDoT-forwarder"
domains = ["odotf.live"]

[[unwind.force]]
resolver = "recursor"
domains = ["recursor.live"]

[[unwind.force]]
resolver = "oDoT-autoconf"
domains = ["odota.live"]

[[unwind.force]]
resolver = "autoconf"
domains = ["autoconf.live"]

[[unwind.force]]
resolver = "stub"
domains = ["stub.live"]
"""

# ---------------------------------------------------------------- snmpd
FIXTURES["snmpd"] = FIREWALL_BASE + """
[snmpd]
enabled = true
listen_address = "127.0.0.1"
listen_port = 10161
read_only_community = "LiveSnmpCommunity"
seclevel = "auth"
system_contact = "ops@example.test"
system_location = "OPNrs Live Lab"
system_name = "fw01.live.example"

[[snmpd.users]]
name = "monitor"
auth_key = "LiveSnmpAuthKey1"
auth_protocol = "sha256"
enc_key = "LiveSnmpEncKey12"
enc_cipher = "aes"

[[snmpd.users]]
name = "legacy-md5"
auth_key = "LiveMd5AuthKey01"
auth_protocol = "md5"

[[snmpd.users]]
name = "legacy-sha1"
auth_key = "LiveSha1AuthKey1"
auth_protocol = "sha1"

[[snmpd.users]]
name = "sha224-user"
auth_key = "LiveSha224AuthKey"
auth_protocol = "sha224"

[[snmpd.users]]
name = "sha384-user"
auth_key = "LiveSha384AuthKey"
auth_protocol = "sha384"

[[snmpd.users]]
name = "sha512-user"
auth_key = "LiveSha512AuthKey"
auth_protocol = "sha512"

[[snmpd.users]]
name = "des-user"
auth_key = "LiveDesAuthKey01"
auth_protocol = "sha256"
enc_key = "LiveDesEncKey012"
enc_cipher = "des"

[[snmpd.oids]]
oid = "1.3.6.1.4.1.30155.42.1"
name = "opnrsLive"
read_write = false
value_type = "string"
value = "ok"

[[snmpd.oids]]
oid = "1.3.6.1.4.1.30155.42.2"
name = "opnrsCounter"
read_write = false
value_type = "integer"
value = "42"
"""

# ---------------------------------------------------------------- lldpd
FIXTURES["lldpd"] = FIREWALL_BASE + """
[lldpd]
enabled = true
"""

# ---------------------------------------------------------------- smtpd
FIXTURES["smtpd"] = FIREWALL_BASE + """
[smtpd]
enabled = true
listen_address = "127.0.0.1"
listen_port = 2525
hostname = "mail.live.example"
local_delivery = true
"""

# ---------------------------------------------------------------- proxies
FIXTURES["proxies"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + """
[proxies]
enabled = true

[proxies.ftp]
interface = "vether0"
listen_address = "127.0.0.1"
listen_port = 18021
ipv6 = false
anonymous_only = true
max_sessions = 50
tag = "ftp-proxy"

[proxies.tftp]
interface = "vether0"
listen_address = "127.0.0.1"
listen_port = 16969
ipv6 = false
transwait = 3
verbose = true
"""


# ---------------------------------------------------------------- ftpd
FIXTURES["ftpd"] = FIREWALL_BASE + NETWORK_EM0 + """
[ftpd]
enabled = true
standalone = true
no_anonymous = true
debug = true
log_sessions = 1
min_uid = 1000
max_timeout_secs = 3600
idle_timeout_secs = 300
passive_port_first = 49152
passive_port_last = 49160
allowed_networks = ["192.168.100.0/24"]
description = "Live FTP server test"
"""

# ---------------------------------------------------------------- rarpd
FIXTURES["rarpd"] = FIREWALL_BASE + NETWORK_EM0 + """
[rarpd]
enabled = true
all_interfaces = false
interfaces = ["em0"]
log_requests = true
check_tftp = false
debug = false
foreground = false
description = "Live reverse ARP test"

[[rarpd.entries]]
mac = "02:00:00:00:00:01"
hostname = "rarp-live.lab.test"
ip = "192.168.100.240"
description = "live diskless client"
"""

# ---------------------------------------------------------------- shaping queues/policies
FIXTURES["shaper_queues"] = FIREWALL_BASE + NETWORK_EM0 + NETWORK_VETHER0 + """
[firewall.traffic_shaping]
enabled = true

[[firewall.traffic_shaping.queues]]
name = "rootq"
interface = "em0"
bandwidth_kbit = 100000
max_kbit = 100000
description = "root egress queue"

[[firewall.traffic_shaping.queues]]
name = "std"
parent = "rootq"
bandwidth_kbit = 50000
default = true
description = "default queue"

[[firewall.traffic_shaping.queues]]
name = "bulk"
parent = "rootq"
bandwidth_kbit = 20000
max_kbit = 30000
burst_kbit = 40000
burst_ms = 100
flows = 256
qlimit = 100
description = "bulk flow queue"

[[firewall.traffic_shaping.policies]]
name = "alice"
enabled = true
scope = "user"
target = "alice"
sources = ["192.168.100.0/24"]
interface = "em0"
parent = "rootq"
bandwidth_kbit = 10000
min_kbit = 1000
max_kbit = 20000
burst_kbit = 20000
burst_ms = 100
priority = 4
delay_ms = 10
description = "live per-user shaping policy"

[[firewall.rules]]
id = "live-queued"
enabled = true
action = "pass"
direction = "out"
interface = "em0"
family = "inet"
protocol = "any"
source = { address = { type = "network", value = "192.168.100.0/24" }, port = { type = "any" } }
destination = { address = { type = "any" }, port = { type = "any" } }
state = "keep"
quick = true
queue = "bulk"
label = "live-queued"
description = "queued outbound rule"
"""


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, body in sorted(FIXTURES.items()):
        path = OUT / f"{name}.toml"
        text = (
            "# Generated by scripts/lab/live/gen_fixtures.py - do not edit by hand\n"
            + body.lstrip().replace("@LAB_HOST_IP@", LAB_HOST_IP)
        )
        path.write_text(text)
        print(f"wrote {path.relative_to(HERE)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
