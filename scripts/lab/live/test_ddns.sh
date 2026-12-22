#!/bin/sh
# Live DDNS HTTP provider update through the real opnrsd runtime HTTP client.
. "$(dirname "$0")/lib.sh"
cleanup() {
    [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null || true
    [ -n "${NCPID:-}" ] && kill "$NCPID" 2>/dev/null || true
    restore_system
}
trap cleanup EXIT INT TERM
backup_system
need_cmd curl
need_cmd nc
CLEANUP_IFACES="vether0"
create_vether vether0
PASS='Ddns-Passw0rd#2026'
apply_fixture ddns_http.toml "$PASS"
ifconfig vether0 alias 192.0.2.10/32 || fail "cannot add TEST-NET alias for DDNS mock"
"$OPNRSD" serve --root / --no-sandbox --listen 127.0.0.1:18091 --admin-password "$PASS" \
    > "$LOG_DIR/ddns-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback 18091 40 || fail "opnrsd serve did not start"
login=$(curl -sS -m 15 -c "$STATE_DIR/cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" http://127.0.0.1:18091/api/v1/auth/login)
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$csrf" ] || fail "admin login failed"
REQ="$LOG_DIR/ddns-request.txt"
: > "$REQ"
( printf 'HTTP/1.0 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok' | nc -l 192.0.2.10 18090 > "$REQ" 2>&1 || true ) &
NCPID=$!
sleep 0.5
upd=$(curl -sS -m 20 -b "$STATE_DIR/cookies" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -d '{"address":"192.0.2.77"}' http://127.0.0.1:18091/api/v1/ddns/update)
assert_contains "$upd" '"ok":true' "DDNS update reported ok"
assert_contains "$upd" '"address":"192.0.2.77"' "DDNS update used supplied address"
sleep 0.5
kill "$NCPID" 2>/dev/null || true
NCPID=""
req=$(cat "$REQ")
assert_contains "$req" 'GET /update?host=fw.live.example&ip=192.0.2.77' "native HTTP DDNS request hit mock endpoint"
st=$(curl -sS -m 10 -b "$STATE_DIR/cookies" http://127.0.0.1:18091/api/v1/ddns/status)
assert_contains "$st" '"ok":true' "DDNS status API recorded success"
pass "DDNS live test complete"
