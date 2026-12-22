#!/bin/sh
# Multi-VM live test: OpenBSD 8.0 pf state/source limiters, delay/priority
# shaping, and a GeoIP country alias table loaded from local CSV, with a
# real shaped/GeoIP rule matching client traffic to the peer transit host.
. "$(dirname "$0")/lib.sh"

GATEWAY_BACKED_UP=0
CLIENT_BACKED_UP=0
PEER_BACKED_UP=0
GEO_CSV=/tmp/opnrs-multi/geoip-blocks.csv

cleanup() {
    if [ "$GATEWAY_BACKED_UP" = 1 ]; then
        restore_system >/dev/null 2>&1 || true
    fi
    rm -f "$GEO_CSV" 2>/dev/null || true
    if [ "$CLIENT_BACKED_UP" = 1 ]; then
        remote_sh "$MULTI_CLIENT" <<'EOF' >/dev/null 2>&1 || true
rm -f /tmp/opnrs-multi-curlish.out 2>/dev/null || true
EOF
        remote_restore "$MULTI_CLIENT" >/dev/null 2>&1 || true
    fi
    if [ "$PEER_BACKED_UP" = 1 ]; then
        remote_sh "$MULTI_PEER" <<'EOF' >/dev/null 2>&1 || true
route -qn delete -net 10.10.0.0/24 10.30.0.1 2>/dev/null || true
EOF
        remote_restore "$MULTI_PEER" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT INT TERM

need_root
backup_system
GATEWAY_BACKED_UP=1
CLEANUP_SERVICES="dhcpd"
CLEANUP_IFACES=""

mkdir -p "$STATE_DIR" /tmp/opnrs-multi
cat > "$GEO_CSV" <<'CSV'
network,country
10.30.0.0/24,FR
198.51.100.0/24,US
CSV

remote_backup "$MULTI_CLIENT"
CLIENT_BACKED_UP=1
remote_backup "$MULTI_PEER"
PEER_BACKED_UP=1

apply_fixture shaper_geoip_live.toml
assert_running dhcpd
assert_contains "$(cat /etc/pf.conf)" 'state limiter "multi-state" id 1 limit 1000 rate 100/10' "pf.conf defines state limiter multi-state"
assert_contains "$(cat /etc/pf.conf)" 'source limiter "multi-source" id 2 entries 10000 limit 1000 rate 100/10 inet mask 32 inet6 mask 64' "pf.conf defines source limiter multi-source"

rules=$(pfctl -a opnrs-filter -sr 2>&1)
assert_contains "$rules" 'label "multi-geo-shaped"' "PF filter anchor has shaped rule"
assert_contains "$rules" 'delay 50' "PF shaped rule renders set delay 50"
assert_contains "$rules" 'prio 2' "PF shaped rule renders set prio 2"
assert_contains "$rules" 'state limiter "multi-state"' "PF shaped rule references state limiter"
assert_contains "$rules" 'source limiter "multi-source"' "PF shaped rule references source limiter"
assert_contains "$rules" 'to <GEO_BLOCK> port = 18086' "PF shaped rule matches GeoIP alias table"

st=$(pfctl -s Stlimiter 2>&1 || true)
if printf '%s\n' "$st" | grep -Eq '^ +1 '; then
    pass "state limiter id 1 loaded in kernel"
else
    fail "state limiter id 1 not loaded: $st"
fi
src=$(pfctl -s Srclimiter 2>&1 || true)
if printf '%s\n' "$src" | grep -Eq '^ +2 '; then
    pass "source limiter id 2 loaded in kernel"
else
    fail "source limiter id 2 not loaded: $src"
fi

assert_contains "$(cat /var/db/opnrs/geoip/GEO_BLOCK.txt)" '10.30.0.0/24' "GeoIP table artifact includes FR network 10.30.0.0/24"
if grep -qF '198.51.100.0/24' /var/db/opnrs/geoip/GEO_BLOCK.txt; then
    fail "GeoIP table artifact for FR unexpectedly contains US network 198.51.100.0/24"
fi
pass "GeoIP table artifact excludes non-FR networks"
geo_table=$(pfctl -t GEO_BLOCK -T show 2>&1 || true)
assert_contains "$geo_table" '10.30.0.0/24' "pf kernel table GEO_BLOCK populated with 10.30.0.0/24"
assert_contains "$(pfctl -s Tables 2>&1)" 'GEO_BLOCK' "pf reports persistent GEO_BLOCK table"

# Start a peer HTTP listener on the transit IP and fetch it from the client
# LAN address so the rule matching <GEO_BLOCK> is exercised on the data path.
remote_sh "$MULTI_PEER" <<'EOF'
set -eu
. /tmp/opnrs-multi-remote.sh
route -qn delete -net 10.10.0.0/24 10.30.0.1 2>/dev/null || true
route -n add -net 10.10.0.0/24 10.30.0.1
start_bg http18086 'while true; do printf "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nOPNRS_MULTI_GEO_DMZ" | nc -N -l 18086 || true; done'
i=0
while [ "$i" -lt 40 ]; do
    if nc -z -w 1 127.0.0.1 18086 2>/dev/null; then exit 0; fi
    sleep 0.25
    i=$((i + 1))
done
exit 1
EOF
pass "peer HTTP listener running on 10.30.0.2:18086"

ensure_client_lan_lease

before_packets=$(pf_label_packets multi-geo-shaped || true)
before_packets="${before_packets:-0}"
client_out=$(remote_sh "$MULTI_CLIENT" <<'EOF' || true
set -eu
gw=$(route -n get 10.30.0.2 2>/dev/null | awk '/gateway:/ {print $2; exit}')
printf 'route-gw=%s\n' "$gw"
curl -sS -m 10 http://10.30.0.2:18086/ 2>&1 || true
EOF
)
assert_contains "$client_out" 'route-gw=10.10.0.1' "client routes 10.30.0.2 through gateway LAN address"
assert_contains "$client_out" 'OPNRS_MULTI_GEO_DMZ' "client request to <GEO_BLOCK> destination reached peer through shaped rule"

after_packets=$(pf_label_packets multi-geo-shaped || true)
after_packets="${after_packets:-0}"
if [ "$after_packets" -gt "$before_packets" ]; then
    pass "PF shaped/GeoIP rule label packet counter increased ($before_packets -> $after_packets)"
else
    fail "PF shaped/GeoIP rule label packet counter did not increase (before=$before_packets after=$after_packets)"
fi

pass "shaper and GeoIP multi-VM live test complete"
