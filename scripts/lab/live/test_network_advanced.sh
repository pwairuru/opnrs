#!/bin/sh
# Live coverage for routing domains/rtables, VLAN/svlan, all trunk
# protocols, aggr LACP, MPLS interfaces, full PPPoE options and GIF/GRE/VXLAN
# tunnel modes.
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
for i in 0 1 2 3 4 5 6 7 8 9 10 11 12 13; do
    create_vether "vether$i"
done
# pfctl -nf validates `rtable 1` before apply reloads interfaces; seed an
# interface in rdomain 1 so the kernel routing table exists at validation.
ifconfig vether3 rdomain 1 2>/dev/null || true
CLEANUP_IFACES="$CLEANUP_IFACES vlan100 svlan200 trunk0 trunk1 trunk2 trunk3 trunk4 aggr0 mpe0 mpw0 mpip0 pppoe0 gif0 gre0 mgre0 egre0 nvgre0 vxlan0 vxlan1 vxlan2"
apply_fixture network_advanced.toml

# Routing domain + rtable.
v3=$(ifconfig vether3 2>&1 || true)
assert_contains "$v3" 'rdomain 1' "vether3 is in rdomain 1"
route_out=$(route -T 1 -n show 2>&1 || true)
assert_contains "$route_out" '192.0.2/24' "static route installed in rtable 1"
assert_contains "$route_out" '10.99.0.254' "static route in rtable 1 uses guest gateway"
assert_contains "$(cat /etc/hostname.vether3)" 'rdomain 1' "hostname.vether3 has rdomain 1"
assert_contains "$(cat /etc/rc.conf.local)" 'unbound_rtable=1' "service_rtables rendered unbound_rtable=1"
filter_anchor=$(pfctl -a opnrs-filter -sr 2>&1 || true)
assert_contains "$filter_anchor" 'on rdomain 1' "pf filter rule matches on rdomain 1"
assert_contains "$filter_anchor" 'rtable 1' "pf filter rule uses rtable 1"

# VLAN / svlan options.
assert_contains "$(cat /etc/hostname.vlan100)" 'parent vether0 vnetid 100' "vlan100 modern parent/vnetid syntax"
assert_contains "$(cat /etc/hostname.vlan100)" 'rxprio packet' "vlan100 rxprio rendered"
assert_contains "$(cat /etc/hostname.vlan100)" 'txprio 2' "vlan100 txprio rendered"
assert_contains "$(cat /etc/hostname.vlan100)" 'rdomain 1' "vlan100 rdomain rendered"
assert_contains "$(cat /etc/hostname.svlan200)" 'parent vether0 vnetid 200' "svlan200 modern parent/vnetid syntax"
assert_contains "$(ifconfig svlan200 2>&1 || true)" 'svlan200:' "svlan200 interface exists"
assert_contains "$(ifconfig vlan100 2>&1 || true)" 'vlan100:' "vlan100 interface exists"

# Trunk protocols.
for spec in 'trunk0:failover' 'trunk1:loadbalance' 'trunk2:roundrobin' 'trunk3:broadcast' 'trunk4:none'; do
    dev=${spec%%:*}
    proto=${spec##*:}
    assert_contains "$(cat "/etc/hostname.$dev")" "trunkproto $proto" "$dev protocol $proto rendered"
    assert_contains "$(ifconfig "$dev" 2>&1 || true)" "$dev:" "$dev interface exists"
done

# aggr LACP.
aggr_out=$(ifconfig aggr0 2>&1 || true)
assert_contains "$aggr_out" 'aggr0:' "aggr0 interface exists"
assert_contains "$(cat /etc/hostname.aggr0)" 'lacpmode passive' "aggr0 lacpmode passive rendered"
assert_contains "$(cat /etc/hostname.aggr0)" 'lacptimeout fast' "aggr0 lacptimeout fast rendered"
assert_contains "$(cat /etc/hostname.aggr0)" 'trunkport vether12' "aggr0 member vether12"
assert_contains "$(cat /etc/hostname.aggr0)" 'trunkport vether13' "aggr0 member vether13"

# MPLS options.
assert_contains "$(cat /etc/hostname.vether0)" 'mpls' "vether0 MPLS enabled"
mpe_out=$(ifconfig mpe0 2>&1 || true)
assert_contains "$mpe_out" 'mpe0:' "mpe0 MPLS interface exists"
assert_contains "$(cat /etc/hostname.mpe0)" 'mplslabel 100' "mpe0 label rendered"
assert_contains "$(cat /etc/hostname.mpe0)" 'tunneldomain 1' "mpe0 tunneldomain rendered"
assert_contains "$(ifconfig mpw0 2>&1 || true)" 'mpw0:' "mpw0 pseudowire exists"
assert_contains "$(cat /etc/hostname.mpw0)" 'pweneighbor 201 192.0.2.1' "mpw0 pweneighbor rendered"
assert_contains "$(cat /etc/hostname.mpw0)" 'pwecw' "mpw0 pwecw rendered"
assert_contains "$(cat /etc/hostname.mpw0)" 'pwefat' "mpw0 pwefat rendered"
assert_contains "$(ifconfig mpip0 2>&1 || true)" 'mpip0:' "mpip0 pseudowire exists"
assert_contains "$(cat /etc/hostname.mpip0)" 'pweneighbor 202 2001:db8::1' "mpip0 IPv6 pweneighbor rendered"

# PPPoE full options.
ppp_out=$(ifconfig pppoe0 2>&1 || true)
assert_contains "$ppp_out" 'pppoe0:' "pppoe0 interface exists"
ppp_host=$(cat /etc/hostname.pppoe0)
assert_contains "$ppp_host" 'authname liveuser' "pppoe authname rendered"
assert_contains "$ppp_host" 'peerproto chap' "pppoe peerproto rendered"
assert_contains "$ppp_host" 'peername peeruser' "pppoe peername rendered"
assert_contains "$ppp_host" 'peerflag callin' "pppoe peerflag callin rendered"
assert_contains "$ppp_host" 'peerflag norechallenge' "pppoe peerflag norechallenge rendered"
assert_contains "$ppp_host" 'link1' "pppoe link1 dial-on-demand rendered"
assert_contains "$ppp_host" 'rdomain 1' "pppoe rdomain rendered"
mode=$(stat -f '%Lp' /etc/hostname.pppoe0 2>/dev/null || echo "")
assert_eq "$mode" "600" "hostname.pppoe0 mode 0600"

# Tunnel kinds and modes.
assert_contains "$(ifconfig gif0 2>&1 || true)" 'gif0:' "gif0 exists"
assert_contains "$(ifconfig gre0 2>&1 || true)" 'gre0:' "gre0 exists"
assert_contains "$(cat /etc/hostname.gre0)" 'keepalive 10 3' "gre0 keepalive rendered"
assert_contains "$(cat /etc/hostname.gre0)" 'tunnelttl 64' "gre0 ttl rendered"
assert_contains "$(cat /etc/hostname.gre0)" 'tunneldf' "gre0 tunneldf rendered"
assert_contains "$(cat /etc/hostname.gre0)" 'tunneldomain 1' "gre0 tunneldomain rendered"
assert_contains "$(cat /etc/hostname.gre0)" 'vnetid 7' "gre0 vnetid rendered"
assert_contains "$(ifconfig mgre0 2>&1 || true)" 'mgre0:' "mgre0 exists"
assert_contains "$(ifconfig egre0 2>&1 || true)" 'egre0:' "egre0 exists"
assert_contains "$(ifconfig nvgre0 2>&1 || true)" 'nvgre0:' "nvgre0 exists"
assert_contains "$(cat /etc/hostname.nvgre0)" 'parent vether0' "nvgre0 parent rendered"
assert_contains "$(ifconfig vxlan0 2>&1 || true)" 'vxlan0:' "vxlan0 p2p exists"
assert_contains "$(ifconfig vxlan1 2>&1 || true)" 'vxlan1:' "vxlan1 learning exists"
assert_contains "$(ifconfig vxlan2 2>&1 || true)" 'vxlan2:' "vxlan2 endpoint exists"
assert_contains "$(cat /etc/hostname.vxlan2)" 'tunneladdr ' "vxlan2 endpoint tunneladdr rendered"
assert_contains "$(cat /etc/hostname.vxlan2)" 'endpoint 192.0.2.60 02:00:00:00:00:60' "vxlan2 endpoint entry rendered"
gre_sysctl=$(sysctl -n net.inet.gre.allow 2>/dev/null || echo "")
ipip_sysctl=$(sysctl -n net.inet.ipip.allow 2>/dev/null || echo "")
assert_eq "$gre_sysctl" "1" "net.inet.gre.allow enabled for GRE tunnels"
assert_eq "$ipip_sysctl" "1" "net.inet.ipip.allow enabled for GIF tunnels"
pass "advanced network live test complete"
