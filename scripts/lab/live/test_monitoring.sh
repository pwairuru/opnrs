#!/bin/sh
# Live persistent monitoring, Prometheus endpoint and alert evaluation.
. "$(dirname "$0")/lib.sh"
cleanup() {
    [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null || true
    restore_system
}
trap cleanup EXIT INT TERM
backup_system
need_cmd curl
CLEANUP_IFACES="vether0"
create_vether vether0
PASS='Monitor-Passw0rd#2026'
apply_fixture monitoring.toml "$PASS"
"$OPNRSD" serve --root / --no-sandbox --listen 127.0.0.1:18098 --admin-password "$PASS" \
    > "$LOG_DIR/monitoring-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback 18098 40 || fail "opnrsd serve did not start"
i=0
metrics=""
while [ "$i" -lt 90 ]; do
    metrics=$(curl -sS -m 10 http://127.0.0.1:18098/metrics || true)
    if printf '%s' "$metrics" | grep -q 'opnrs_pf_states' \
        && printf '%s' "$metrics" | grep -q 'opnrs_load1' \
        && printf '%s' "$metrics" | grep -q 'opnrs_interface'; then
        break
    fi
    sleep 1
    i=$((i + 1))
done
met=$(ls /var/db/opnrs/metrics/*.jsonl 2>/dev/null | head -1 || true)
[ -n "$met" ] || fail "no persistent metric day file written"
printf '%s' "$metrics" > "$STATE_DIR/metrics.txt"
assert_contains "$metrics" 'opnrs_pf_states' "public Prometheus endpoint exposes pf states"
assert_contains "$metrics" 'opnrs_load1' "public Prometheus endpoint exposes load average"
assert_contains "$metrics" 'opnrs_interface' "public Prometheus endpoint exposes interface metrics"
login=$(curl -sS -m 15 -c "$STATE_DIR/cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" http://127.0.0.1:18098/api/v1/auth/login)
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$csrf" ] || fail "login failed"
series=$(curl -sS -m 10 -b "$STATE_DIR/cookies" 'http://127.0.0.1:18098/api/v1/monitoring/series?name=opnrs_pf_states&from=0&to=9999999999')
assert_contains "$series" '"name":"opnrs_pf_states"' "monitoring series API returns stored points"
pass "persistent monitoring live test complete"
