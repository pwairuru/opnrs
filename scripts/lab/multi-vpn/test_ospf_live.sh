#!/bin/sh
# Live multi-VM OSPFv2 + OSPFv3 test: gateway opnrsd apply (ospfd/ospf6d) and
# native peers on opnrs-peer over transit 10.30.0.0/24.
. "$(dirname "$0")/lib-vpn.sh"
install_cleanup_traps

deploy_all
gw_backup
peer_backup

GW_CLEANUP_SERVICES="ospfd ospf6d"
GW_CLEANUP_IFACES="vether0"
GW_CLEANUP_ALIASES="em3,inet6,fd10:30::1/64"
GW_CLEANUP_INET6_CLEAR="em3"
GW_CLEANUP_ROUTES="-inet,10.32.0.0/24 -inet6,fd10:32::/64"
PEER_CLEANUP_SERVICES="ospfd ospf6d"
PEER_CLEANUP_IFACES="vether0"
PEER_CLEANUP_ROUTES="-inet,10.31.0.0/24 -inet6,fd10:31::/64"

gw_root ifconfig vether0 create up
gw_root ifconfig vether0 inet 10.31.0.1/24
gw_root ifconfig vether0 inet6 fd10:31::1/64
gw_root ifconfig em3 inet6 fd10:30::1/64 alias
sleep 2
gw_apply ospf.toml
peer_phase ospf_peer.sh

assert_gw_running ospfd
assert_gw_running ospf6d
assert_peer_running ospfd
assert_peer_running ospf6d
assert_wait_cmd_gw 20 "ospfctl show interfaces | grep -F 'em3'" "ospfctl reports transit interface em3"
assert_wait_cmd_peer 20 "ospfctl show interfaces | grep -F 'em1'" "peer ospfctl reports transit interface em1"
assert_wait_cmd_gw 20 "ospf6ctl show interfaces | grep -F 'em3'" "ospf6ctl reports transit interface em3"
assert_wait_cmd_peer 20 "ospf6ctl show interfaces | grep -F 'em1'" "peer ospf6ctl reports transit interface em1"

if wait_cmd_gw 70 "ospfctl show neighbor | grep -F '10.30.0.2' | grep -iF 'full'"; then
    pass "gateway OSPFv2 neighbor 10.30.0.2 reached Full"
else
    gw_root ospfctl show neighbor >&2 2>&1 || true
    gw_root ospfctl show interface >&2 2>&1 || true
    fail "gateway OSPFv2 neighbor 10.30.0.2 reached Full"
fi
if wait_cmd_peer 70 "ospfctl show neighbor | grep -F '10.30.0.1' | grep -iF 'full'"; then
    pass "peer OSPFv2 neighbor 10.30.0.1 reached Full"
else
    peer_root ospfctl show neighbor >&2 2>&1 || true
    fail "peer OSPFv2 neighbor 10.30.0.1 reached Full"
fi
if wait_cmd_gw 45 "ospf6ctl show neighbor | grep -E '10\\.30\\.0\\.2|fd10:30::2' | grep -iF 'full'"; then
    pass "gateway OSPFv3 neighbor 10.30.0.2 reached Full"
else
    gw_root ospf6ctl show neighbor >&2 2>&1 || true
    fail "gateway OSPFv3 neighbor 10.30.0.2 reached Full"
fi
if wait_cmd_peer 45 "ospf6ctl show neighbor | grep -E '10\\.30\\.0\\.1|10\\.31\\.0\\.1|fd10:30::1' | grep -iF 'full'"; then
    pass "peer OSPFv3 neighbor 10.30.0.1 reached Full"
else
    peer_root ospf6ctl show neighbor >&2 2>&1 || true
    fail "peer OSPFv3 neighbor 10.30.0.1 reached Full"
fi

assert_wait_cmd_gw 30 "route -n show -inet | grep -F '10.32.0' | grep -F '10.30.0.2'" \
    "gateway kernel route table learned 10.32.0.0/24 via OSPFv2"
assert_wait_cmd_peer 30 "route -n show -inet | grep -F '10.31.0' | grep -F '10.30.0.1'" \
    "peer kernel route table learned 10.31.0.0/24 via OSPFv2"
assert_wait_cmd_gw 30 "route -n show -inet6 | grep -F 'fd10:32::/64' | grep -F 'em3'" \
    "gateway kernel route table learned fd10:32::/64 via OSPFv3"
assert_wait_cmd_peer 30 "route -n show -inet6 | grep -F 'fd10:31::/64' | grep -F 'em1'" \
    "peer kernel route table learned fd10:31::/64 via OSPFv3"
pass "OSPFv2/OSPFv3 live adjacency and route exchange complete"
