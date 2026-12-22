#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="unwind unbound"
apply_fixture unwind.toml
assert_running unbound
assert_running unwind
assert_contains "$(cat /etc/opnrs/unwind.conf)" 'forwarder { 127.0.0.1 port 15353 }' "unwind.conf generated forwarder"
assert_contains "$(cat /etc/opnrs/unwind.conf)" 'block list "/etc/opnrs/unwind-blocklist" log' "unwind.conf generated blocklist reference"
# Make sure the local unbound forwarder is answering its deterministic local
# override before probing unwind, then restart unwind once so its initial
# forwarder check sees a ready target.
ready=0
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
    if dig +short +time=2 +tries=1 @127.0.0.1 -p 15353 livehost.home.arpa A 2>/dev/null | grep -qx '10.250.0.1'; then
        ready=1
        break
    fi
    sleep 0.5
done
[ "$ready" = 1 ] || fail "unbound forwarder on 127.0.0.1:15353 not ready"
rcctl restart unwind || fail "rcctl restart unwind failed"
# Wait for unwind's forwarder probe to settle so the forced forwarder rule
# is usable and the answer comes from unbound (127.0.0.1:15353), not fallback.
status=""
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    status=$(unwindctl status 2>&1 || true)
    printf '%s' "$status" | grep -Eq 'forwarder[[:space:]]+(validating|resolving)' && break
    sleep 0.5
done
printf '%s' "$status" | grep -Eq 'forwarder[[:space:]]+(validating|resolving)' \
    || fail "unwindctl forwarder state not ready: $(printf '%s' "$status" | head -5)"
pass "unwindctl reports forwarder resolver ready"
assert_contains "$(cat /etc/opnrs/unwind.conf)" 'force accept bogus forwarder { home.arpa }' "unwind.conf generated forced forwarder rule"
for pair in "DoT dot.live" "oDoT-forwarder odotf.live" "recursor recursor.live" "oDoT-autoconf odota.live" "autoconf autoconf.live" "stub stub.live"; do
    rtype=${pair%% *}
    rdom=${pair#* }
    assert_contains "$(cat /etc/opnrs/unwind.conf)" "force $rtype { $rdom }" "unwind.conf generated $rtype resolver rule"
done
if unwind -n -f /etc/opnrs/unwind.conf > "$LOG_DIR/unwind-configtest.log" 2>&1; then
    pass "unwind accepted the generated config with every resolver type"
else
    fail "unwind rejected the generated config: $(cat "$LOG_DIR/unwind-configtest.log")"
fi
out=""
for i in 1 2 3 4 5 6 7 8 9 10; do
    out=$(dig +short +time=2 +tries=1 @127.0.0.1 livehost.home.arpa A 2>&1 || true)
    [ "$out" = "10.250.0.1" ] && break
    sleep 0.5
done
assert_eq "$out" "10.250.0.1" "unwind resolved local override through forced forwarder"
blocked=$(dig +time=2 +tries=1 @127.0.0.1 blocked.live A 2>&1 || true)
assert_contains "$blocked" 'REFUSED' "unwind refused blocklisted domain"
assert_contains "$(cat /etc/opnrs/unwind-blocklist)" 'blocked.live' "unwind blocklist artifact generated"
pass "unwind live apply/forward/blocklist test complete"
