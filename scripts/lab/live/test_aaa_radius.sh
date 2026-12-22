#!/bin/sh
# Live AAA RADIUS integration against the OpenBSD base radiusd(8) daemon.
. "$(dirname "$0")/lib.sh"
cleanup() {
    [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null || true
    [ -n "${RPID:-}" ] && kill "$RPID" 2>/dev/null || true
    rm -rf "${TMPROOT:-/tmp/opnrs-aaa-live}"
    restore_system
}
trap cleanup EXIT INT TERM
backup_system
need_cmd curl
need_cmd radiusd
need_cmd perl
TMPROOT=/tmp/opnrs-aaa-live
rm -rf "$TMPROOT"
mkdir -p "$TMPROOT"
cat > "$TMPROOT/users" <<'USERS'
radiususer:\
	:password=Radius-Pass-2026!:
USERS
cat > "$TMPROOT/radiusd.conf" <<'RCONF'
listen on 127.0.0.1 port 11812
client 127.0.0.1/32 {
    secret "live-radius-secret-2026"
    msgauth-required no
}
module file "/usr/libexec/radiusd/radiusd_file" {
    set path "/tmp/opnrs-aaa-live/users"
}
module standard
authenticate * by file decorate-by standard
account * to standard
RCONF
radiusd -n -f "$TMPROOT/radiusd.conf" > "$LOG_DIR/radiusd-check.log" 2>&1 \
    || fail "radiusd configtest failed: $(cat "$LOG_DIR/radiusd-check.log")"
radiusd -d -f "$TMPROOT/radiusd.conf" > "$LOG_DIR/radiusd.log" 2>&1 &
RPID=$!
sleep 1
"$OPNRSD" init --root "$TMPROOT/root" --hostname aaa --domain live.example \
    --listen 127.0.0.1:18094 --admin-password 'Radius-Login-Passw0rd#2026' >/dev/null
"$OPNRSD" serve --root "$TMPROOT/root" --no-sandbox --listen 127.0.0.1:18094 \
    > "$LOG_DIR/aaa-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback 18094 40 || fail "opnrsd serve did not start"
login=$(curl -sS -m 15 -c "$TMPROOT/cookies" -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"Radius-Login-Passw0rd#2026"}' http://127.0.0.1:18094/api/v1/auth/login)
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$csrf" ] || fail "admin login failed"
aaa_json='{"enabled":true,"ldap":null,"radius":{"enabled":true,"server":"127.0.0.1","port":11812,"secret":"live-radius-secret-2026","timeout_secs":3,"retries":1,"group_attribute":25,"description":"live radius"},"totp_required_default":false,"fallback_to_local":true,"default_external_role":"operator","group_role_mappings":[]}'
put=$(curl -sS -m 15 -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -X PUT -d "$aaa_json" http://127.0.0.1:18094/api/v1/auth/aaa)
assert_contains "$put" '"enabled":true' "AAA RADIUS config saved"
assert_contains "$put" '[redacted]' "AAA API redacts RADIUS secret"
if printf '%s' "$put" | grep -qF 'live-radius-secret-2026'; then fail "AAA API leaked RADIUS secret"; fi
ok=$(curl -sS -m 20 -c "$TMPROOT/rad-cookies" -o "$TMPROOT/rad-login.json" -w '%{http_code}' -H 'Content-Type: application/json' \
    -d '{"username":"radiususer","password":"Radius-Pass-2026!"}' http://127.0.0.1:18094/api/v1/auth/login)
assert_eq "$ok" "200" "external RADIUS login succeeded"
assert_contains "$(cat "$TMPROOT/rad-login.json")" '"role":"operator"' "RADIUS default role mapped"
bad=$(curl -sS -m 20 -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
    -d '{"username":"radiususer","password":"Wrong-Password-2026"}' http://127.0.0.1:18094/api/v1/auth/login)
assert_eq "$bad" "401" "wrong RADIUS password rejected"
testres=$(curl -sS -m 20 -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -d '{"username":"radiususer","password":"Radius-Pass-2026!"}' http://127.0.0.1:18094/api/v1/auth/aaa/test)
assert_contains "$testres" '"authenticated":true' "AAA test endpoint authenticated via radiusd"
assert_contains "$testres" '"backend":"radius"' "AAA test reports RADIUS backend"
# Local fallback still works with AAA enabled.
local_ok=$(curl -sS -m 15 -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"Radius-Login-Passw0rd#2026"}' http://127.0.0.1:18094/api/v1/auth/login)
assert_eq "$local_ok" "200" "local admin fallback still works"
pass "AAA RADIUS live test complete"
