#!/bin/sh
# Live captive portal: pf anchor/table, public HTTP portal, auth and kick.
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
PASS='Portal-Login-Passw0rd#2026'
apply_fixture captiveportal.toml "$PASS"
anchor=$(pfctl -a opnrs-plugin-captiveportal -sr 2>&1)
assert_contains "$anchor" 'rdr-to (vether0) port 18088' "captive portal redirect rule loaded"
assert_contains "$anchor" 'opnrs-captive-portal' "captive portal block label loaded"
tables=$(pfctl -s Tables 2>&1)
assert_contains "$tables" 'opnrs_cp_authed' "captive portal table defined in pf.conf"
"$OPNRSD" serve --root / --no-sandbox --listen 127.0.0.1:18097 --admin-password "$PASS" \
    > "$LOG_DIR/portal-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback 18097 40 || fail "opnrsd serve did not start on 18097"
portal_listener=0
i=0
while [ "$i" -lt 40 ]; do
    if nc -z -w 1 10.250.0.1 18088 2>/dev/null; then
        portal_listener=1
        break
    fi
    sleep 1
    i=$((i + 1))
done
[ "$portal_listener" = 1 ] || fail "captive portal listener did not start on 10.250.0.1:18088"
page=$(curl -sS -m 10 -c "$STATE_DIR/portal-cookies" http://10.250.0.1:18088/portal)
assert_contains "$page" 'Live Captive Portal' "portal page served publicly"
csrf=$(printf '%s' "$page" | sed -n 's/.*name="_csrf" value="\([^"]*\)".*/\1/p')
[ -n "$csrf" ] || fail "portal page missing csrf token"
authed=$(curl -sS -m 10 -b "$STATE_DIR/portal-cookies" -c "$STATE_DIR/portal-cookies" \
    -d "_csrf=$csrf" http://10.250.0.1:18088/portal/auth)
assert_contains "$authed" 'Connected as click-through' "portal click-through authorized"
table_out=$(pfctl -t opnrs_cp_authed -T show 2>&1)
assert_contains "$table_out" '10.250.0.1' "client IP added to pf portal table"
login=$(curl -sS -m 15 -c "$STATE_DIR/cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" http://127.0.0.1:18097/api/v1/auth/login)
csrf_api=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$csrf_api" ] || fail "admin login failed"
sessions=$(curl -sS -m 10 -b "$STATE_DIR/cookies" http://127.0.0.1:18097/api/v1/captiveportal/sessions)
assert_contains "$sessions" '"ip":"10.250.0.1"' "API lists active portal session"
sid=$(printf '%s' "$sessions" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p')
[ -n "$sid" ] || fail "could not extract portal session id"
kick=$(curl -sS -m 10 -b "$STATE_DIR/cookies" -H "X-CSRF-Token: $csrf_api" -X DELETE \
    "http://127.0.0.1:18097/api/v1/captiveportal/sessions/$sid")
assert_contains "$kick" '"deleted":true' "API kicked portal session"
if pfctl -t opnrs_cp_authed -T show 2>&1 | grep -qF '10.250.0.1'; then
    fail "portal table still contains kicked client"
fi
pass "portal click-through, session listing and kick verified"

# Bypass entries: API CRUD, anchor order/expiry filtering and runtime ARP/NDP
# resolution into the <opnrs_cp_bypass> pf table.
neighbor=$(arp -an 2>/dev/null | awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && $2 ~ /^[0-9a-fA-F][0-9a-fA-F]:/ {print $1, $2; exit}')
[ -n "$neighbor" ] || fail "no IPv4 ARP neighbor available for bypass table refresh test"
neighbor_ip=${neighbor% *}
neighbor_mac=${neighbor#* }
api_post_json() {
    curl -sS -m 20 -b "$STATE_DIR/cookies" -H "X-CSRF-Token: $csrf_api" \
        -H 'Content-Type: application/json' -d "$2" "http://127.0.0.1:18097$1"
}
resp=$(api_post_json /api/v1/captiveportal/bypass '{"kind":"ipv4","value":"10.250.0.2","description":"live ip bypass"}')
assert_contains "$resp" '"kind":"ipv4"' "bypass API created IPv4 entry"
resp=$(api_post_json /api/v1/captiveportal/bypass "{\"kind\":\"mac\",\"value\":\"$neighbor_mac\",\"description\":\"live mac bypass\"}")
assert_contains "$resp" '"kind":"mac"' "bypass API created MAC entry"
resp=$(api_post_json /api/v1/captiveportal/bypass '{"kind":"ipv4","value":"10.250.0.99","enabled":true,"expires_at":1}')
assert_contains "$resp" '"expires_at":1' "bypass API created expired entry"
applied=$(api_post_json /api/v1/config/apply '{}')
assert_contains "$applied" '"applied":true' "bypass configuration applied"
anchor=$(cat /etc/opnrs/pf/opnrs-plugin-captiveportal.anchor)
assert_contains "$anchor" 'from 10.250.0.2 to any keep state' "IPv4 bypass rule rendered in portal anchor"
assert_contains "$anchor" 'from <opnrs_cp_bypass> to any keep state' "MAC bypass rule uses bypass table"
if printf '%s' "$anchor" | grep -qF '10.250.0.99'; then
    fail "expired bypass entry leaked into portal anchor"
fi
assert_contains "$(pfctl -s Tables 2>&1)" 'opnrs_cp_bypass' "bypass table declared in pf.conf"
i=0
table_out=""
while [ "$i" -lt 45 ]; do
    table_out=$(pfctl -t opnrs_cp_bypass -T show 2>&1 || true)
    if printf '%s\n' "$table_out" | grep -qF "$neighbor_ip"; then
        break
    fi
    sleep 1
    i=$((i + 1))
done
[ "$i" -lt 45 ] || fail "bypass refresh did not publish ARP neighbor $neighbor_ip (table: $table_out)"
pass "captive portal bypass API/apply/runtime table refresh verified"
pass "captive portal live test complete"
