#!/bin/sh
# Live service control API test: run opnrsd on a private port against a temp
# root, list managed services, reject actions on the special pf service, and
# restart another managed rc.d service through /api/v1/services.
. "$(dirname "$0")/lib.sh"
cleanup() {
    [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null || true
    rm -rf "${TMPROOT:-/tmp/opnrs-svc-live}"
    restore_system
}
trap cleanup EXIT INT TERM
backup_system
need_cmd curl
need_cmd perl
TMPROOT=/tmp/opnrs-svc-live
rm -rf "$TMPROOT"
"$OPNRSD" init --root "$TMPROOT" --hostname svc --domain live.example \
    --listen 127.0.0.1:18095 --admin-password 'SvcLive-Passw0rd#2026' >/dev/null
"$OPNRSD" serve --root "$TMPROOT" --no-sandbox --listen 127.0.0.1:18095 \
    > "$LOG_DIR/service-control.log" 2>&1 &
SPID=$!
wait_tcp_loopback 18095 60 || fail "opnrsd serve did not start"
login=$(curl -sS -m 15 -c "$TMPROOT/cookies" -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"SvcLive-Passw0rd#2026"}' \
    http://127.0.0.1:18095/api/v1/auth/login)
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$csrf" ] || fail "login failed: $login"

list=""
for i in 1 2 3 4 5 6 7 8 9 10; do
    list=$(curl -sS -m 15 -b "$TMPROOT/cookies" http://127.0.0.1:18095/api/v1/services || true)
    case "$list" in *'"name":"pf"'*) break;; esac
    sleep 0.5
done
assert_contains "$list" '"name":"pf"' "API lists managed service pf"
assert_contains "$list" '"managed":true' "API marks pf as managed service"

# pf is a special variable without an rc.d script: actions must be rejected
# with a clear message instead of failing inside rcctl.
pf_code=$(curl -sS -m 15 -o "$TMPROOT/pf-restart.json" -w '%{http_code}' \
    -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" -X POST \
    http://127.0.0.1:18095/api/v1/services/pf/restart)
assert_eq "$pf_code" "400" "API rejects actions on the special pf service"
assert_contains "$(cat "$TMPROOT/pf-restart.json")" 'controlled by the firewall configuration' \
    "pf rejection explains the apply-based control"

svc=$(printf '%s' "$list" | perl -0777 -ne 'while (/"name":"([^"]+)","managed":true/g) { print "$1\n" }' | grep -vx pf | head -1)
if [ -n "$svc" ]; then
    restart=$(curl -sS -m 30 -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" -X POST \
        "http://127.0.0.1:18095/api/v1/services/$svc/restart")
    log "restart response for $svc: $restart"
    assert_contains "$restart" "\"service\":\"$svc\"" "API restart response for $svc"
    assert_contains "$restart" '"action":"restart"' "API restart action for $svc"
    sleep 0.5
    rcctl check "$svc" >/dev/null 2>&1 \
        && pass "$svc still running after API restart" \
        || fail "$svc not running after restart"
else
    log "no non-pf managed service available; successful restart not exercised"
fi
pass "service control API live test complete"
