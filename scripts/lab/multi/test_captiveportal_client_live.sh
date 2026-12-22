#!/bin/sh
# Multi-VM live captive portal test: LAN client DHCP lease, pf redirect/block
# to the gateway portal, click-through/local-user/voucher auth from the client
# adding the client IP to <opnrs_cp_authed>, allowed peer traffic, and admin
# API session kick removing the table entry.
. "$(dirname "$0")/lib.sh"

GATEWAY_BACKED_UP=0
CLIENT_BACKED_UP=0
PEER_BACKED_UP=0
API_PORT=18100
ADMIN_PASS='OpnrsLab-Passw0rd#2026'

cleanup() {
    if [ -n "${SPID:-}" ]; then
        kill "$SPID" 2>/dev/null || true
        SPID=""
    fi
    if [ "$GATEWAY_BACKED_UP" = 1 ]; then
        pfctl -t opnrs_cp_authed -T flush >/dev/null 2>&1 || true
        restore_system >/dev/null 2>&1 || true
    fi
    if [ "$CLIENT_BACKED_UP" = 1 ]; then
        remote_sh "$MULTI_CLIENT" <<'EOF' >/dev/null 2>&1 || true
rm -f /tmp/opnrs-multi-cp-cookies /tmp/opnrs-multi-cp-page /tmp/opnrs-multi-cp-peer.out /tmp/opnrs-multi-cp-peer.err 2>/dev/null || true
EOF
        remote_restore "$MULTI_CLIENT" >/dev/null 2>&1 || true
    fi
    if [ "$PEER_BACKED_UP" = 1 ]; then
        remote_sh "$MULTI_PEER" <<'EOF' >/dev/null 2>&1 || true
route -qn delete -net 10.10.0.0/24 10.30.0.1 2>/dev/null || true
EOF
        remote_restore "$MULTI_PEER" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT INT TERM

check_peer_allowed() {
    _label="$1"
    _out=$(remote_sh "$MULTI_CLIENT" <<'EOF' || true
curl -sS -m 5 http://10.30.0.2:8080/ 2>&1 || true
EOF
)
    assert_contains "$_out" 'OPNRS_MULTI_CP_ALLOWED' "$_label"
}

check_peer_blocked() {
    _label="$1"
    _out=$(remote_sh "$MULTI_CLIENT" <<'EOF' || true
set -eu
if curl -sS -m 2 http://10.30.0.2:8080/ >/tmp/opnrs-multi-cp-peer.out 2>/tmp/opnrs-multi-cp-peer.err; then
    echo PEER_UNEXPECTEDLY_REACHABLE
else
    echo PEER_BLOCKED
fi
EOF
)
    assert_contains "$_out" 'PEER_BLOCKED' "$_label"
}

assert_table_has_client() {
    _label="$1"
    if pfctl -t opnrs_cp_authed -T show 2>&1 | awk '{print $1}' | grep -qxF "$CLIENT_LAN_IP"; then
        pass "$_label"
    else
        fail "$_label (pf table opnrs_cp_authed missing $CLIENT_LAN_IP)"
    fi
}

assert_table_lacks_client() {
    _label="$1"
    if pfctl -t opnrs_cp_authed -T show 2>&1 | awk '{print $1}' | grep -qxF "$CLIENT_LAN_IP"; then
        fail "$_label (pf table opnrs_cp_authed still contains $CLIENT_LAN_IP)"
    else
        pass "$_label"
    fi
}

kick_portal_session() {
    _label="$1"
    _sessions=$(curl -sS -m 10 -b "$STATE_DIR/cp-cookies" "http://127.0.0.1:$API_PORT/api/v1/captiveportal/sessions")
    _sid=$(printf '%s' "$_sessions" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p')
    [ -n "$_sid" ] || fail "could not extract portal session id from API response"
    _kick=$(curl -sS -m 10 -b "$STATE_DIR/cp-cookies" -H "X-CSRF-Token: $API_CSRF" -X DELETE \
        "http://127.0.0.1:$API_PORT/api/v1/captiveportal/sessions/$_sid")
    assert_contains "$_kick" '"deleted":true' "admin API kicked portal session ($_label)"
    assert_table_lacks_client "pf table opnrs_cp_authed no longer contains client after kick ($_label)"
}

need_root
need_cmd curl
need_cmd perl
backup_system
GATEWAY_BACKED_UP=1
CLEANUP_SERVICES="dhcpd"
CLEANUP_IFACES=""
remote_backup "$MULTI_CLIENT"
CLIENT_BACKED_UP=1
remote_backup "$MULTI_PEER"
PEER_BACKED_UP=1

pfctl -t opnrs_cp_authed -T flush >/dev/null 2>&1 || true
apply_fixture captiveportal_client_live.toml
pfctl -t opnrs_cp_authed -T flush >/dev/null 2>&1 || true
assert_running dhcpd
anchor=$(pfctl -a opnrs-plugin-captiveportal -sr 2>&1)
assert_contains "$anchor" 'rdr-to (em1) port 18088' "captive portal anchor redirects LAN port 80 to portal"
assert_contains "$anchor" 'label "opnrs-captive-portal"' "captive portal anchor has block rule"
assert_contains "$(pfctl -s Tables 2>&1)" 'opnrs_cp_authed' "pf.conf defines opnrs_cp_authed table"

"$OPNRSD" serve --root / --no-sandbox --listen "127.0.0.1:$API_PORT" --admin-password "$ADMIN_PASS" \
    > "$LOG_DIR/portal-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback "$API_PORT" 60 || fail "opnrsd serve did not start on $API_PORT"
portal_listener=0
i=0
while [ "$i" -lt 60 ]; do
    if nc -z -w 1 10.10.0.1 18088 2>/dev/null; then
        portal_listener=1
        break
    fi
    sleep 1
    i=$((i + 1))
done
[ "$portal_listener" = 1 ] || fail "captive portal listener did not start on 10.10.0.1:18088"
pass "opnrsd serve started admin API on $API_PORT and public portal listener on 18088"

login=$(curl -sS -m 15 -c "$STATE_DIR/cp-cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}" "http://127.0.0.1:$API_PORT/api/v1/auth/login")
API_CSRF=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$API_CSRF" ] || fail "admin API login failed"
pass "admin API login succeeded"

ensure_client_lan_lease

remote_sh "$MULTI_PEER" <<'EOF'
set -eu
. /tmp/opnrs-multi-remote.sh
route -qn delete -net 10.10.0.0/24 10.30.0.1 2>/dev/null || true
route -n add -net 10.10.0.0/24 10.30.0.1
start_bg http8080 'while true; do printf "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nOPNRS_MULTI_CP_ALLOWED" | nc -N -l 8080 || true; done'
i=0
while [ "$i" -lt 40 ]; do
    if nc -z -w 1 127.0.0.1 8080 2>/dev/null; then exit 0; fi
    sleep 0.25
    i=$((i + 1))
done
exit 1
EOF
pass "peer HTTP test service running on 10.30.0.2:8080"

assert_table_lacks_client "client is not authorized in pf table before portal login"
check_peer_blocked "unauthenticated client traffic to peer 10.30.0.2:8080 is blocked by captive portal"

page=$(remote_sh "$MULTI_CLIENT" <<'EOF' || true
set -eu
rm -f /tmp/opnrs-multi-cp-cookies
curl -sS -m 10 -c /tmp/opnrs-multi-cp-cookies http://10.30.0.2/portal 2>&1
EOF
)
assert_contains "$page" 'Multi Lab Captive Portal' "client fetched portal HTML through pf port 80 redirect"

click_out=$(remote_sh "$MULTI_CLIENT" <<'EOF' || true
set -eu
rm -f /tmp/opnrs-multi-cp-cookies
page=$(curl -sS -m 10 -c /tmp/opnrs-multi-cp-cookies http://10.30.0.2/portal)
csrf=$(printf '%s' "$page" | sed -n 's/.*name="_csrf" value="\([^"]*\)".*/\1/p' | head -1)
[ -n "$csrf" ] || { echo NO_CSRF; exit 1; }
auth_code=$(curl -sS -m 10 -o /tmp/opnrs-multi-cp-auth.out -w '%{http_code}' \
    -b /tmp/opnrs-multi-cp-cookies -c /tmp/opnrs-multi-cp-cookies \
    --data-urlencode "_csrf=$csrf" --data-urlencode "method=click_through" \
    http://10.30.0.2/portal/auth 2>&1 || true)
if ! grep -qF 'Connected as click-through' /tmp/opnrs-multi-cp-auth.out 2>/dev/null; then
    echo "AUTH_FAILED code=$auth_code csrf=$csrf"
    cat /tmp/opnrs-multi-cp-cookies 2>/dev/null
    head -40 /tmp/opnrs-multi-cp-auth.out 2>/dev/null
    exit 1
fi
echo CLICK_AUTH_OK
EOF
)
if ! printf '%s' "$click_out" | grep -qF -- 'CLICK_AUTH_OK'; then
    log "click-through output: $click_out"
fi
assert_contains "$click_out" 'CLICK_AUTH_OK' "client click-through authentication succeeded through redirected portal"
assert_table_has_client "client added to pf table opnrs_cp_authed after click-through auth"
check_peer_allowed "client allowed to reach peer 10.30.0.2:8080 after click-through auth"
sessions=$(curl -sS -m 10 -b "$STATE_DIR/cp-cookies" "http://127.0.0.1:$API_PORT/api/v1/captiveportal/sessions")
assert_contains "$sessions" "\"ip\":\"$CLIENT_LAN_IP\"" "API lists active captive portal session for client"
kick_portal_session "click-through"
check_peer_blocked "client traffic blocked again after click-through session kick"

local_out=$(remote_sh "$MULTI_CLIENT" <<'EOF' || true
set -eu
rm -f /tmp/opnrs-multi-cp-cookies
page=$(curl -sS -m 10 -c /tmp/opnrs-multi-cp-cookies http://10.30.0.2/portal)
csrf=$(printf '%s' "$page" | sed -n 's/.*name="_csrf" value="\([^"]*\)".*/\1/p' | head -1)
[ -n "$csrf" ] || { echo NO_CSRF; exit 1; }
authed=$(curl -sS -m 10 -b /tmp/opnrs-multi-cp-cookies -c /tmp/opnrs-multi-cp-cookies \
    --data-urlencode "_csrf=$csrf" --data-urlencode "method=local_users" \
    --data-urlencode "username=guest" --data-urlencode "password=WirelessLab-Passw0rd#2026" \
    http://10.30.0.2/portal/auth 2>&1)
printf '%s\n' "$authed" | grep -qF 'Connected as guest' || { echo "AUTH_FAILED"; exit 1; }
echo LOCAL_AUTH_OK
EOF
)
assert_contains "$local_out" 'LOCAL_AUTH_OK' "client local-user guest authentication succeeded"
assert_table_has_client "client added to pf table opnrs_cp_authed after local-user auth"
check_peer_allowed "client allowed to reach peer 10.30.0.2:8080 after local-user auth"
kick_portal_session "local-user"

voucher_out=$(remote_sh "$MULTI_CLIENT" <<'EOF' || true
set -eu
rm -f /tmp/opnrs-multi-cp-cookies
page=$(curl -sS -m 10 -c /tmp/opnrs-multi-cp-cookies http://10.30.0.2/portal)
csrf=$(printf '%s' "$page" | sed -n 's/.*name="_csrf" value="\([^"]*\)".*/\1/p' | head -1)
[ -n "$csrf" ] || { echo NO_CSRF; exit 1; }
authed=$(curl -sS -m 10 -b /tmp/opnrs-multi-cp-cookies -c /tmp/opnrs-multi-cp-cookies \
    --data-urlencode "_csrf=$csrf" --data-urlencode "method=voucher" \
    --data-urlencode "voucher=MULTI2026" \
    http://10.30.0.2/portal/auth 2>&1)
printf '%s\n' "$authed" | grep -qF 'Connected as voucher:' || { echo "AUTH_FAILED"; exit 1; }
echo VOUCHER_AUTH_OK
EOF
)
assert_contains "$voucher_out" 'VOUCHER_AUTH_OK' "client voucher authentication succeeded"
assert_table_has_client "client added to pf table opnrs_cp_authed after voucher auth"
check_peer_allowed "client allowed to reach peer 10.30.0.2:8080 after voucher auth"
sessions=$(curl -sS -m 10 -b "$STATE_DIR/cp-cookies" "http://127.0.0.1:$API_PORT/api/v1/captiveportal/sessions")
assert_contains "$sessions" '"voucher_present":true' "API portal session records voucher use"
kick_portal_session "voucher"
check_peer_blocked "client traffic blocked again after voucher session kick"

pass "captive portal client multi-VM live test complete"
