#!/bin/sh
# Live firewall visibility and diagnostics API test on real OpenBSD tools.
. "$(dirname "$0")/lib.sh"
cleanup() {
    [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null || true
    [ -n "${PINGPID:-}" ] && kill "$PINGPID" 2>/dev/null || true
    restore_system
}
trap cleanup EXIT INT TERM
backup_system
need_cmd curl
need_cmd tcpdump
CLEANUP_IFACES="vether0"
create_vether vether0
PASS='Visibility-Passw0rd#2026'
apply_fixture visibility.toml "$PASS"
rcctl start pflogd >/dev/null 2>&1 || true
"$OPNRSD" serve --root / --no-sandbox --listen 127.0.0.1:18096 \
    --admin-password "$PASS" > "$LOG_DIR/visibility-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback 18096 40 || fail "opnrsd serve did not start on 18096"
login=$(curl -sS -m 15 -c "$STATE_DIR/cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" \
    http://127.0.0.1:18096/api/v1/auth/login || true)
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$csrf" ] || fail "login failed: $login"
api_get() {
    curl -sS -m 15 -b "$STATE_DIR/cookies" "http://127.0.0.1:18096$1"
}
api_post() {
    curl -sS -m 25 -b "$STATE_DIR/cookies" -H "X-CSRF-Token: $csrf" \
        -H 'Content-Type: application/json' -d "$2" "http://127.0.0.1:18096$1"
}
tables=$(api_get /api/v1/firewall/tables)
assert_contains "$tables" '"LIVE_TABLE"' "API lists live pf table"
table=$(api_get /api/v1/firewall/tables/LIVE_TABLE)
assert_contains "$table" '"192.0.2.10"' "API shows table entries from kernel"
add=$(api_post /api/v1/firewall/tables/LIVE_TABLE/add '{"entry":"192.0.2.11"}')
assert_contains "$add" '"action":"add"' "API table add response"
live=$(pfctl -t LIVE_TABLE -T show 2>&1)
assert_contains "$live" '192.0.2.11' "kernel table contains added entry"
del=$(api_post /api/v1/firewall/tables/LIVE_TABLE/delete '{"entry":"192.0.2.11"}')
assert_contains "$del" '"action":"delete"' "API table delete response"
if pfctl -t LIVE_TABLE -T show 2>&1 | grep -qF '192.0.2.11'; then
    fail "kernel table still contains deleted entry"
fi
pass "pf table add/delete reached the kernel"

states=$(api_get /api/v1/firewall/states)
assert_contains "$states" '"data"' "API states response"
kill=$(api_post /api/v1/firewall/states/kill '{"address":"192.0.2.99","confirm":true}')
assert_contains "$kill" '"killed":true' "API state kill by address"
neighbors=$(api_get /api/v1/firewall/neighbors)
assert_contains "$neighbors" '"data"' "API neighbor response"
activity=$(api_get /api/v1/diagnostics/activity)
assert_contains "$activity" 'load averages' "API activity uses real uptime"

ping -c 30 -i 0.2 127.0.0.1 >/dev/null 2>&1 &
PINGPID=$!
cap=$(api_post /api/v1/diagnostics/capture '{"interface":"lo0","count":2,"filter":"icmp"}')
kill "$PINGPID" 2>/dev/null || true
PINGPID=""
assert_contains "$cap" '127.0.0.1' "API packet capture returns live packets"
flog=$(api_get '/api/v1/firewall/log?limit=10')
assert_contains "$flog" '"data"' "API firewall log read succeeds"
logs=$(api_get '/api/v1/system/logs?source=messages&lines=5')
assert_contains "$logs" '"source":"messages"' "API system log viewer reads whitelisted log"
pass "firewall visibility live test complete"
