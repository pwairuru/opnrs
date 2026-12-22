#!/bin/sh
# Live multi-VM IKEv1 PSK test: gateway isakmpd via opnrsd apply, peer
# isakmpd responder, verify kernel SAs and ping through the IPsec tunnel.
. "$(dirname "$0")/lib-vpn.sh"
install_cleanup_traps

deploy_all
gw_backup
peer_backup

GW_CLEANUP_SERVICES="isakmpd"
GW_CLEANUP_ROUTES="-inet,10.31.0.0/24"
PEER_CLEANUP_SERVICES="isakmpd"

peer_phase isakmpd_peer.sh
assert_peer_running isakmpd
gw_apply ipsec_ikev1.toml
assert_gw_running isakmpd
assert_contains "$(gw_root stat -f '%Lp' /etc/isakmpd/isakmpd.conf)" '600' \
    "gateway rendered isakmpd.conf is private 0600"
assert_contains "$(gw_root cat /etc/isakmpd/isakmpd.conf)" 'AUTHENTICATION_METHOD= PRE_SHARED' \
    "gateway isakmpd.conf selects PRE_SHARED Phase 1 authentication"

# isakmpd negotiates Phase 2 on demand when matching traffic triggers an
# ACQUIRE (unlike iked active mode, which initiates on startup).
gw_root route -q add -inet 10.31.0.0/24 10.30.0.2
gw_root ping -c 1 -w 2 10.31.0.2 >/dev/null 2>&1 || true

assert_wait_cmd_gw 45 "ipsecctl -s sa 2>&1 | grep -qi esp" \
    "gateway kernel SAD has an IKEv1 ESP security association"
assert_wait_cmd_gw 45 "ipsecctl -s flow 2>&1 | grep -F '10.31.0.0/24'" \
    "gateway IPsec flow policy covers remote 10.31.0.0/24"
assert_wait_cmd_peer 45 "ipsecctl -s sa 2>&1 | grep -qi esp" \
    "peer kernel SAD has an IKEv1 ESP security association"

assert_ping_gw 10.31.0.2 25 "gateway pings peer loopback 10.31.0.2 through IKEv1 tunnel"
if peer_root ping -c 1 -w 2 -I 10.31.0.2 10.30.0.1 >/dev/null 2>&1; then
    pass "peer pings gateway 10.30.0.1 from 10.31.0.2 through IKEv1 tunnel"
else
    peer_root ping -c 1 -w 2 -I 10.31.0.2 10.30.0.1 >&2 2>&1 || true
    fail "peer ping from 10.31.0.2 to 10.30.0.1 through IKEv1 tunnel failed"
fi
pass "IKEv1 isakmpd live SA and tunnel ping complete"
