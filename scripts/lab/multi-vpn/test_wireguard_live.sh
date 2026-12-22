#!/bin/sh
# Live multi-VM WireGuard test: gateway wg0 via opnrsd apply, peer wg1 via
# ifconfig, real handshake and ping across 10.40.0.1/24 <-> 10.40.0.2/24.
. "$(dirname "$0")/lib-vpn.sh"
install_cleanup_traps

deploy_all
gw_backup
peer_backup

GW_CLEANUP_IFACES="wg0"
PEER_CLEANUP_IFACES="wg1"

gw_apply wireguard.toml
gw_wg=$(gw_root ifconfig wg0 2>&1)
assert_contains "$gw_wg" 'wgpeer' "gateway wg0 has configured WireGuard peer"
assert_contains "$gw_wg" 'wgport 51820' "gateway wg0 listens on UDP 51820"
assert_contains "$gw_wg" 'inet 10.40.0.1' "gateway wg0 has tunnel address 10.40.0.1"

peer_phase wireguard_peer.sh
peer_wg=$(peer_root ifconfig wg1 2>&1)
assert_contains "$peer_wg" 'wgpeer' "peer wg1 has configured WireGuard peer"
assert_contains "$peer_wg" 'wgport 51821' "peer wg1 listens on UDP 51821"
assert_contains "$peer_wg" 'inet 10.40.0.2' "peer wg1 has tunnel address 10.40.0.2"

assert_ping_gw 10.40.0.2 25 "gateway pings 10.40.0.2 through WireGuard tunnel"
assert_ping_peer 10.40.0.1 25 "peer pings 10.40.0.1 through WireGuard tunnel"
assert_contains "$(gw_root ifconfig wg0)" 'wgpeer' "gateway wg0 still reports configured peer after handshake"
pass "WireGuard live handshake and tunnel ping complete"
