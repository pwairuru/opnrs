#!/bin/sh
# Live IPsec certificate/mobile/EAP-RADIUS iked configuration and service.
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="iked"
mkdir -p /etc/iked/certs /etc/iked/private /etc/iked/ca
apply_fixture ipsec_native.toml
assert_running iked
[ -f /etc/opnrs/iked.conf ] || fail "iked.conf missing"
mode=$(stat -f %Lp /etc/opnrs/iked.conf 2>/dev/null || echo "")
assert_eq "$mode" "600" "iked.conf mode 0600 (contains RADIUS secret)"
conf=$(cat /etc/opnrs/iked.conf)
LAB_HOST_IP="${LAB_HOST_IP:-192.168.100.140}"
assert_contains "$conf" "radius server $LAB_HOST_IP port 1812 secret \"ipsec-radius-secret-2026\"" "iked.conf radius server"
assert_contains "$conf" 'srcid fw.live.example dstid peer.live.example' "iked.conf identities"
assert_contains "$conf" 'eap "radius"' "iked.conf EAP-RADIUS policy"
assert_contains "$conf" 'config address 10.250.9.0/24' "iked.conf config mode address pool"
assert_contains "$conf" 'config name-server 10.250.0.1' "iked.conf DNS server config payload"
iked -n -f /etc/opnrs/iked.conf >/dev/null 2>&1 && pass "iked -n accepts rendered cert/mobile config" || fail "iked -n rejected config"
pass "IPsec native cert/mobile/RADIUS live test complete"
