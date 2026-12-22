#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
LAB_HOST_IP="${LAB_HOST_IP:-192.168.100.140}"
backup_system
CLEANUP_SERVICES="nsd"
apply_fixture nsd.toml
assert_running nsd
assert_eq "$(stat -f '%Lp' /var/nsd/opnrs)" "755" "NSD config directory is traversable (0755)"
assert_eq "$(stat -f '%Lp' /var/nsd/opnrs/zones)" "755" "NSD zones directory is traversable (0755)"
for i in 1 2 3 4 5 6 7 8 9 10; do
    ans=$(dig @127.0.0.1 -p 15353 +short +time=2 +tries=1 fw.live.example A 2>/dev/null | tr -d '\r')
    [ "$ans" = "$LAB_HOST_IP" ] && break
    sleep 0.5
done
assert_eq "$ans" "$LAB_HOST_IP" "NSD authoritative A record answered"
ans6=$(dig @127.0.0.1 -p 15353 +short +time=2 +tries=1 v6.live.example AAAA 2>/dev/null | tr -d '\r')
assert_eq "$ans6" "fd10:250::1" "NSD authoritative AAAA record answered"
nsd-control -c /var/nsd/opnrs/nsd.conf status >/dev/null 2>&1 && pass "nsd-control status responds" || fail "nsd-control status failed"
pass "nsd live apply/query test complete"
