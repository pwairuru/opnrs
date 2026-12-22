#!/bin/sh
# Live multi-VM IKEv2 PSK test: gateway iked via opnrsd apply, peer iked
# responder, verify established SA and ping through the IPsec tunnel.
. "$(dirname "$0")/lib-vpn.sh"
install_cleanup_traps

deploy_all
gw_backup
peer_backup

GW_CLEANUP_SERVICES="iked"
GW_CLEANUP_ROUTES="-inet,10.31.0.0/24"
PEER_CLEANUP_SERVICES="iked"

peer_phase iked_peer.sh
assert_peer_running iked
gw_apply ipsec_ikev2.toml
assert_gw_running iked

assert_wait_cmd_gw 45 "ikectl show sa 2>&1 | grep -qi established" \
    "gateway ikectl show sa reports an established IKEv2 SA"
assert_wait_cmd_gw 30 "ipsecctl -s sa 2>&1 | grep -qi esp" \
    "gateway kernel SAD has an ESP security association"
assert_wait_cmd_peer 30 "ipsecctl -s sa 2>&1 | grep -qi esp" \
    "peer kernel SAD has an ESP security association"

gw_root route -q add -inet 10.31.0.0/24 10.30.0.2
assert_ping_gw 10.31.0.2 25 "gateway pings peer loopback 10.31.0.2 through IKEv2 tunnel"
if peer_root ping -c 1 -w 2 -I 10.31.0.2 10.30.0.1 >/dev/null 2>&1; then
    pass "peer pings gateway 10.30.0.1 from 10.31.0.2 through IKEv2 tunnel"
else
    peer_root ping -c 1 -w 2 -I 10.31.0.2 10.30.0.1 >&2 2>&1 || true
    fail "peer ping from 10.31.0.2 to 10.30.0.1 through IKEv2 tunnel failed"
fi
pass "IKEv2 IPsec live SA and tunnel ping complete"
