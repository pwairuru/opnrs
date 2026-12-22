#!/bin/sh
# Multi-VM live DNS test: gateway Unbound (local override, AAAA override,
# blocklist NXDOMAIN) and authoritative NSD (A/AAAA, nsd-control) queried from
# the client VM across real LAN and DMZ links.
. "$(dirname "$0")/lib.sh"

GATEWAY_BACKED_UP=0
CLIENT_BACKED_UP=0

cleanup() {
    if [ "$GATEWAY_BACKED_UP" = 1 ]; then
        restore_system >/dev/null 2>&1 || true
    fi
    if [ "$CLIENT_BACKED_UP" = 1 ]; then
        remote_restore "$MULTI_CLIENT" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT INT TERM

need_root
need_cmd dig
backup_system
GATEWAY_BACKED_UP=1
CLEANUP_SERVICES="dhcpd unbound nsd"
CLEANUP_IFACES=""
remote_backup "$MULTI_CLIENT"
CLIENT_BACKED_UP=1

apply_fixture dns_live.toml
assert_running dhcpd
assert_running unbound
assert_running nsd

assert_contains "$(cat /etc/opnrs/unbound.conf)" 'interface: 10.10.0.1' "unbound config listens on gateway LAN address"
assert_contains "$(cat /etc/opnrs/unbound.conf)" 'port: 53' "unbound config listens on port 53"
assert_contains "$(cat /etc/opnrs/unbound.conf)" 'livehost.home.arpa. IN A 10.10.0.1' "unbound config has local A override"
assert_contains "$(cat /etc/opnrs/unbound-blocklist.conf)" 'ads.live.test' "unbound blocklist file contains blocked domain"
assert_contains "$(cat /var/nsd/opnrs/nsd.conf)" 'ip-address: 10.20.0.1' "NSD config listens on gateway DMZ address"
zone_file=/var/nsd/opnrs/zones/multi.test.zone
[ -f "$zone_file" ] || fail "NSD zone file not rendered at $zone_file"
assert_contains "$(cat "$zone_file")" 'www IN A 10.10.0.1' "NSD zone file has www A record"
assert_contains "$(cat "$zone_file")" 'v6 IN AAAA fd10:10::1' "NSD zone file has v6 AAAA record"

ensure_client_lan_lease

answer=""
i=0
while [ "$i" -lt 30 ]; do
    answer=$(remote_sh "$MULTI_CLIENT" <<'EOF' | tr -d '\r'
dig @10.10.0.1 +short +time=2 +tries=1 livehost.home.arpa A 2>&1 || true
EOF
)
    [ "$answer" = "10.10.0.1" ] && break
    sleep 0.5
    i=$((i + 1))
done
assert_eq "$answer" "10.10.0.1" "client resolved Unbound local override livehost.home.arpa from 10.10.0.1"

aaaa=""
i=0
while [ "$i" -lt 20 ]; do
    aaaa=$(remote_sh "$MULTI_CLIENT" <<'EOF' | tr -d '\r'
dig @10.10.0.1 +short +time=2 +tries=1 v6host.home.arpa AAAA 2>&1 || true
EOF
)
    [ "$aaaa" = "fd10:10::1" ] && break
    sleep 0.5
    i=$((i + 1))
done
assert_eq "$aaaa" "fd10:10::1" "client resolved Unbound local AAAA override v6host.home.arpa"

blocked=$(remote_sh "$MULTI_CLIENT" <<'EOF'
dig @10.10.0.1 +time=3 +tries=1 tracker.live.test A 2>&1 || true
EOF
)
assert_contains "$blocked" 'status: NXDOMAIN' "client query for blocklisted tracker.live.test returns NXDOMAIN"

nsd_www=""
i=0
while [ "$i" -lt 30 ]; do
    nsd_www=$(remote_sh "$MULTI_CLIENT" <<'EOF' | tr -d '\r'
dig @10.20.0.1 +short +time=2 +tries=1 www.multi.test A 2>&1 || true
EOF
)
    [ "$nsd_www" = "10.10.0.1" ] && break
    sleep 0.5
    i=$((i + 1))
done
assert_eq "$nsd_www" "10.10.0.1" "client resolved NSD authoritative A record from 10.20.0.1"

nsd_v6=""
i=0
while [ "$i" -lt 20 ]; do
    nsd_v6=$(remote_sh "$MULTI_CLIENT" <<'EOF' | tr -d '\r'
dig @10.20.0.1 +short +time=2 +tries=1 v6.multi.test AAAA 2>&1 || true
EOF
)
    [ "$nsd_v6" = "fd10:10::1" ] && break
    sleep 0.5
    i=$((i + 1))
done
assert_eq "$nsd_v6" "fd10:10::1" "client resolved NSD authoritative AAAA record from 10.20.0.1"

if nsd-control -c /var/nsd/opnrs/nsd.conf status >/dev/null 2>&1; then
    pass "nsd-control status responds"
else
    fail "nsd-control status failed"
fi
pass "DNS multi-VM live test complete"
