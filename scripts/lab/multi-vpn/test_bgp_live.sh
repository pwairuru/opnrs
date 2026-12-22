#!/bin/sh
# Live multi-VM BGP test: gateway opnrsd apply (bgpd IPv4 + IPv6) and a
# native bgpd on opnrs-peer over transit 10.30.0.0/24.
. "$(dirname "$0")/lib-vpn.sh"
install_cleanup_traps

deploy_all
gw_backup
peer_backup

GW_CLEANUP_SERVICES="bgpd"
GW_CLEANUP_IFACES="vether0"
GW_CLEANUP_ALIASES="em3,inet6,fd10:30::1/64"
GW_CLEANUP_INET6_CLEAR="em3"
GW_CLEANUP_ROUTES="-inet,10.32.0.0/24 -inet6,fd10:32::/48"
PEER_CLEANUP_SERVICES="bgpd"
PEER_CLEANUP_IFACES="vether0"
PEER_CLEANUP_ROUTES="-inet,10.31.0.0/24 -inet6,fd10:31::/64"

gw_root ifconfig vether0 create up
gw_root ifconfig em3 inet6 fd10:30::1/64 alias
sleep 2
gw_apply bgp.toml
peer_phase bgp_peer.sh

assert_gw_running bgpd
assert_peer_running bgpd

if wait_grep_gw '^10\.30\.0\.2 .*[0-9]$' 45 'bgpctl -n show summary'; then
    pass "gateway BGP IPv4 session to 10.30.0.2 is Established"
else
    gw_root bgpctl -n show summary >&2 2>&1 || true
    fail "gateway BGP IPv4 session to 10.30.0.2 did not reach Established"
fi
if wait_grep_gw '^fd10:30::2 .*[0-9]$' 45 'bgpctl -n show summary'; then
    pass "gateway BGP IPv6 session to fd10:30::2 is Established"
else
    gw_root bgpctl -n show summary >&2 2>&1 || true
    fail "gateway BGP IPv6 session to fd10:30::2 did not reach Established"
fi
assert_wait_cmd_gw 30 "route -n show -inet | grep -F '10.32.0' | grep -F '10.30.0.2'" \
    "gateway kernel route table learned 10.32.0.0/24 via 10.30.0.2"
assert_wait_cmd_gw 30 "route -n show -inet6 | grep -F 'fd10:32::/48' | grep -F 'fd10:30::2'" \
    "gateway kernel route table learned fd10:32::/48 via fd10:30::2"
assert_wait_cmd_peer 30 "route -n show -inet | grep -F '10.31.0' | grep -F '10.30.0.1'" \
    "peer kernel route table learned 10.31.0.0/24 via 10.30.0.1"
assert_wait_cmd_peer 30 "route -n show -inet6 | grep -F 'fd10:31::/64' | grep -F 'fd10:30::1'" \
    "peer kernel route table learned fd10:31::/64 via fd10:30::1"
assert_contains "$(gw_root cat /etc/opnrs/bgpd.conf)" 'network prefix-set opnrs_networks' \
    "gateway rendered bgpd.conf announces prefix-set"
assert_contains "$(peer_root sh -c 'bgpctl show rib')" '10.31.0.0/24' \
    "peer BGP RIB contains gateway network"
pass "BGP live adjacency and route exchange complete"
