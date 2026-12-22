#!/bin/sh
# Live optional antivirus configuration, capability status, rendered ClamAV /
# c-icap / SquidClamAV files and Squid ICAP parse check. ClamAV packages are
# not part of the offline bundle, so this verifies the integration and reports
# capability readiness without installing packages.
. "$(dirname "$0")/lib.sh"
cleanup() {
    [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null || true
    rcctl stop squid >/dev/null 2>&1 || true
    restore_system
}
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="squid"
PASS='Antivirus-Live-Passw0rd#2026'
SERVE_PORT=18165
need_cmd curl
need_cmd pkg_info
apply_fixture parity_antivirus.toml "$PASS"
for f in clamd.conf c-icap.conf squidclamav.conf; do
    [ -s "/etc/opnrs/antivirus/$f" ] || fail "missing generated /etc/opnrs/antivirus/$f"
done
clamd=$(cat /etc/opnrs/antivirus/clamd.conf)
assert_contains "$clamd" 'LocalSocket /var/run/clamd/clamd.sock' "clamd.conf has local socket"
assert_contains "$clamd" 'MaxFileSize 16M' "clamd.conf has configured max file size"
icap=$(cat /etc/opnrs/antivirus/c-icap.conf)
assert_contains "$icap" 'Listen 127.0.0.1:1344' "c-icap.conf listens on loopback ICAP port"
squid_conf=$(cat /etc/opnrs/squid.conf)
assert_contains "$squid_conf" 'icap_enable on' "squid.conf enables ICAP"
assert_contains "$squid_conf" 'icap://127.0.0.1:1344/squidclamav' "squid.conf points at configured ICAP service"
assert_contains "$squid_conf" 'bypass=on' "fail_open renders ICAP bypass option"
/usr/local/sbin/squid -k parse -f /etc/opnrs/squid.conf > "$LOG_DIR/antivirus-squid-parse.log" 2>&1 \
    || fail "squid -k parse rejected ICAP configuration: $(cat "$LOG_DIR/antivirus-squid-parse.log")"
pass "squid -k parse accepted generated ICAP configuration"
"$OPNRSD" serve --root / --no-sandbox --listen "127.0.0.1:$SERVE_PORT" \
    --admin-password "$PASS" > "$LOG_DIR/antivirus-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback "$SERVE_PORT" 80 || fail "opnrsd serve did not start on $SERVE_PORT"
BASE="http://127.0.0.1:$SERVE_PORT"
login=$(curl -sS -m 20 -c "$STATE_DIR/antivirus-cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" "$BASE/api/v1/auth/login")
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$csrf" ] || fail "admin login failed: $login"
status=$(curl -sS -m 20 -b "$STATE_DIR/antivirus-cookies" "$BASE/api/v1/antivirus/status")
assert_contains "$status" '"enabled":true' "antivirus status reports enabled"
assert_contains "$status" '"clamd_installed":' "antivirus status reports ClamAV package capability"
assert_contains "$status" '"icap_port":1344' "antivirus status reports ICAP port"
page=$(curl -sS -m 20 -b "$STATE_DIR/antivirus-cookies" "$BASE/services/antivirus")
assert_contains "$page" 'Antivirus Capability Status' "antivirus page renders status panel"
assert_contains "$page" 'action="/services/antivirus/settings"' "antivirus page renders settings form"
bad_code=$(curl -sS -m 20 -o "$STATE_DIR/antivirus-bad.json" -w '%{http_code}' \
    -b "$STATE_DIR/antivirus-cookies" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -X PUT -d '{"enabled":true,"min_memory_mb":100}' "$BASE/api/v1/antivirus")
assert_eq "$bad_code" "422" "invalid antivirus memory rejected"
pass "antivirus live config/status/API test complete"
