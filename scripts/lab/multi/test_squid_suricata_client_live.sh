#!/bin/sh
# Multi-VM package-backed services live test (depends on the offline package
# bundle at /usr/local/share/opnrs/packages with squid and suricata).
# Enables and installs squid and suricata via the opnrsd API, applies the
# rendered configs, makes the client use the Squid explicit proxy (allowed
# backend and blocked domain), verifies a Suricata EVE alert generated from
# client proxy traffic, then disables plugins and removes installed packages.
. "$(dirname "$0")/lib.sh"

if [ "${MULTI_SKIP_PACKAGES:-0}" = 1 ]; then
    printf 'SKIP: %s: MULTI_SKIP_PACKAGES=1\n' "$TEST_NAME"
    exit 0
fi
BUNDLE_MANIFEST=/usr/local/share/opnrs/packages/manifest.txt
if [ ! -f "$BUNDLE_MANIFEST" ]; then
    printf 'SKIP: %s: offline package bundle manifest not present at %s\n' "$TEST_NAME" "$BUNDLE_MANIFEST"
    exit 0
fi
if ! grep -Eq '^squid[[:space:]]' "$BUNDLE_MANIFEST" || ! grep -Eq '^suricata[[:space:]]' "$BUNDLE_MANIFEST"; then
    printf 'SKIP: %s: offline bundle manifest lacks squid or suricata entries\n' "$TEST_NAME"
    exit 0
fi

GATEWAY_BACKED_UP=0
CLIENT_BACKED_UP=0
SPID=""
API_PORT=18102
API_PASS='PackagesLab-Passw0rd#2026'
API_CSRF=""
RULE_FILE=/var/db/suricata/rules/opnrs-live.rules
EVE_DIR=/var/log/opnrs/suricata
EVE_FILE="$EVE_DIR/eve.json"
DB_DIR_PREEXISTED=0
RULE_PREEXISTED=0
EVE_DIR_PREEXISTED=0

cleanup() {
    if [ -n "${SPID:-}" ]; then
        kill "$SPID" 2>/dev/null || true
        SPID=""
    fi
    if [ "$GATEWAY_BACKED_UP" = 1 ]; then
        restore_system >/dev/null 2>&1 || true
    fi
    # Remove packages installed by this test (all packages absent before it).
    if [ -f "$STATE_DIR/pkgs-before" ]; then
        pkg_info -q 2>/dev/null | sort > "$STATE_DIR/pkgs-after" || true
        awk 'NR==FNR { seen[$0]=1; next } !seen[$0] { print }' \
            "$STATE_DIR/pkgs-before" "$STATE_DIR/pkgs-after" > "$STATE_DIR/pkgs-new" 2>/dev/null || true
        for _pass in 1 2 3 4; do
            [ -s "$STATE_DIR/pkgs-new" ] || break
            remaining=""
            while IFS= read -r pkg; do
                [ -n "$pkg" ] || continue
                if pkg_info -e "$pkg" >/dev/null 2>&1; then
                    pkg_delete "$pkg" >/dev/null 2>&1 || true
                    if pkg_info -e "$pkg" >/dev/null 2>&1; then
                        remaining="$remaining $pkg"
                    fi
                fi
            done < "$STATE_DIR/pkgs-new"
            [ -n "$remaining" ] || break
            for pkg in $remaining; do printf '%s\n' "$pkg"; done > "$STATE_DIR/pkgs-new"
        done
    fi
    if [ "$RULE_PREEXISTED" = 1 ] && [ -f "$STATE_DIR/suricata-rule.orig" ]; then
        cp -p "$STATE_DIR/suricata-rule.orig" "$RULE_FILE" 2>/dev/null || true
    else
        rm -f "$RULE_FILE" 2>/dev/null || true
    fi
    if [ "$DB_DIR_PREEXISTED" = 0 ] && [ -d /var/db/suricata ]; then
        rm -rf /var/db/suricata 2>/dev/null || true
    fi
    if [ "$EVE_DIR_PREEXISTED" = 0 ] && [ -d "$EVE_DIR" ]; then
        rm -rf "$EVE_DIR" 2>/dev/null || true
    fi
    if [ "$CLIENT_BACKED_UP" = 1 ]; then
        remote_sh "$MULTI_CLIENT" <<'EOF' >/dev/null 2>&1 || true
rm -f /tmp/opnrs-multi-pkg-* 2>/dev/null || true
EOF
        remote_restore "$MULTI_CLIENT" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT INT TERM

need_root
need_cmd curl
need_cmd perl
backup_system
GATEWAY_BACKED_UP=1
CLEANUP_SERVICES="squid suricata dhcpd unbound"
CLEANUP_IFACES=""
remote_backup "$MULTI_CLIENT"
CLIENT_BACKED_UP=1

pkg_info -q 2>/dev/null | sort > "$STATE_DIR/pkgs-before" || : > "$STATE_DIR/pkgs-before"

if [ -d /var/db/suricata ]; then DB_DIR_PREEXISTED=1; fi
if [ -f "$RULE_FILE" ]; then
    RULE_PREEXISTED=1
    cp -p "$RULE_FILE" "$STATE_DIR/suricata-rule.orig"
fi
if [ -d "$EVE_DIR" ]; then EVE_DIR_PREEXISTED=1; fi
mkdir -p "$(dirname "$RULE_FILE")" "$EVE_DIR"
cat > "$RULE_FILE" <<'RULE'
alert tcp any any -> 10.10.0.1 3128 (msg:"OPNRS_MULTI_SQUID_PROXY_TRAFFIC"; sid:2026121701; rev:1;)
RULE
chmod 644 "$RULE_FILE"

apply_fixture squid_suricata_live.toml "$API_PASS"
assert_running dhcpd

"$OPNRSD" serve --root / --no-sandbox --listen "127.0.0.1:$API_PORT" --admin-password "$API_PASS" \
    > "$LOG_DIR/package-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback "$API_PORT" 60 || fail "opnrsd serve API did not start on $API_PORT"
pass "opnrsd serve API started on $API_PORT for package plugin enablement"

login=$(curl -sS -m 15 -c "$STATE_DIR/pkg-cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$API_PASS\"}" "http://127.0.0.1:$API_PORT/api/v1/auth/login")
API_CSRF=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$API_CSRF" ] || fail "API admin login failed"
pass "API admin login succeeded"

packages=$(curl -sS -m 15 -b "$STATE_DIR/pkg-cookies" "http://127.0.0.1:$API_PORT/api/v1/packages")
assert_contains "$packages" '"name":"squid"' "packages API lists squid package"
assert_contains "$packages" '"name":"suricata"' "packages API lists suricata package"
assert_contains "$packages" '"bundled":true' "packages API marks offline bundle packages as bundled"

squid_enable=$(curl -sS -m 180 -b "$STATE_DIR/pkg-cookies" -H "X-CSRF-Token: $API_CSRF" -X POST \
    "http://127.0.0.1:$API_PORT/api/v1/plugins/squid/enable")
assert_contains "$squid_enable" '"enabled":true' "API enabled and installed squid plugin from offline bundle"
suricata_enable=$(curl -sS -m 300 -b "$STATE_DIR/pkg-cookies" -H "X-CSRF-Token: $API_CSRF" -X POST \
    "http://127.0.0.1:$API_PORT/api/v1/plugins/suricata/enable")
assert_contains "$suricata_enable" '"enabled":true' "API enabled and installed suricata plugin from offline bundle"

if PATH="/usr/local/sbin:/usr/local/bin:$PATH" "$OPNRSD" apply > "$LOG_DIR/$TEST_NAME.apply-pkgs.json" 2> "$LOG_DIR/$TEST_NAME.apply-pkgs.err"; then
    grep -q '"applied": true' "$LOG_DIR/$TEST_NAME.apply-pkgs.json" \
        || { cat "$LOG_DIR/$TEST_NAME.apply-pkgs.json" >&2; fail "apply after plugin enable did not report applied=true"; }
    pass "opnrsd apply rendered and activated Squid and Suricata configs"
else
    cat "$LOG_DIR/$TEST_NAME.apply-pkgs.err" >&2 || true
    cat "$LOG_DIR/$TEST_NAME.apply-pkgs.json" >&2 || true
    fail "opnrsd apply failed after enabling squid/suricata"
fi
wait_service_running squid 30
wait_service_running suricata 30
assert_contains "$(cat /etc/opnrs/squid.conf)" "http_port 10.10.0.1:3128" "squid.conf listens on port 3128"
assert_contains "$(cat /etc/opnrs/squid.conf)" 'acl blocked_domains dstdomain .blocked.lab.test' "squid.conf renders blocked domain ACL"
assert_contains "$(cat /etc/opnrs/squid.conf)" 'http_access deny blocked_domains' "squid.conf denies blocked domains"
assert_contains "$(cat /etc/opnrs/suricata.yaml)" '- interface: em1' "suricata.yaml captures LAN em1"
assert_contains "$(cat /etc/opnrs/suricata.yaml)" '- opnrs-live.rules' "suricata.yaml loads custom rule file"
assert_contains "$(cat /etc/opnrs/suricata.yaml)" 'eve.json' "suricata.yaml enables EVE JSON output"

ensure_client_lan_lease

remote_sh "$MULTI_CLIENT" <<'EOF'
set -eu
. /tmp/opnrs-multi-remote.sh
start_bg http80 'while true; do printf "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nOPNRS_MULTI_SQUID_ALLOWED" | nc -N -l 80 || true; done'
i=0
while [ "$i" -lt 40 ]; do
    if nc -z -w 1 127.0.0.1 80 2>/dev/null; then exit 0; fi
    sleep 0.25
    i=$((i + 1))
done
exit 1
EOF
pass "client DMZ HTTP backend running on 10.20.0.10:80"

proxy_out=$(remote_sh "$MULTI_CLIENT" <<'EOF' || true
set -eu
code=$(curl -sS -m 15 -x http://10.10.0.1:3128 -o /tmp/opnrs-multi-pkg-allowed.out -w '%{http_code}' http://10.20.0.10/ 2>/tmp/opnrs-multi-pkg-allowed.err || true)
printf 'code=%s\n' "$code"
cat /tmp/opnrs-multi-pkg-allowed.err 2>/dev/null || true
cat /tmp/opnrs-multi-pkg-allowed.out 2>/dev/null || true
EOF
)
if ! printf '%s' "$proxy_out" | grep -qF -- 'code=200'; then
    log "proxy output: $proxy_out"
fi
assert_contains "$proxy_out" 'code=200' "client explicit proxy request through Squid to DMZ backend returned HTTP 200"
assert_contains "$proxy_out" 'OPNRS_MULTI_SQUID_ALLOWED' "client received DMZ backend body through Squid proxy"

blocked_out=$(remote_sh "$MULTI_CLIENT" <<'EOF' || true
set -eu
code=$(curl -sS -m 15 -x http://10.10.0.1:3128 -o /tmp/opnrs-multi-pkg-blocked.out -w '%{http_code}' http://blocked.lab.test/ 2>/tmp/opnrs-multi-pkg-blocked.err || true)
printf 'code=%s\n' "$code"
head -c 200 /tmp/opnrs-multi-pkg-blocked.out 2>/dev/null || true
EOF
)
assert_contains "$blocked_out" 'code=403' "client request to blocked domain via Squid returned HTTP 403"

eve_alert=0
i=0
while [ "$i" -lt 120 ]; do
    if [ -f "$EVE_FILE" ] && grep -qF 'OPNRS_MULTI_SQUID_PROXY_TRAFFIC' "$EVE_FILE" 2>/dev/null; then
        eve_alert=1
        break
    fi
    sleep 0.25
    i=$((i + 1))
done
if [ "$eve_alert" = 1 ]; then
    pass "Suricata EVE JSON contains custom alert OPNRS_MULTI_SQUID_PROXY_TRAFFIC from client proxy traffic"
else
    if [ -f "$EVE_FILE" ]; then tail -20 "$EVE_FILE" >&2 || true; fi
    fail "Suricata EVE JSON did not contain custom alert OPNRS_MULTI_SQUID_PROXY_TRAFFIC"
fi

# Cleanup through the API: stop services, disable plugins and remove packages.
rcctl stop suricata >/dev/null 2>&1 || true
rcctl stop squid >/dev/null 2>&1 || true
disable_sur=$(curl -sS -m 180 -b "$STATE_DIR/pkg-cookies" -H "X-CSRF-Token: $API_CSRF" -X POST \
    "http://127.0.0.1:$API_PORT/api/v1/plugins/suricata/disable")
assert_contains "$disable_sur" '"enabled":false' "API disabled suricata plugin and removed package"
disable_squid=$(curl -sS -m 180 -b "$STATE_DIR/pkg-cookies" -H "X-CSRF-Token: $API_CSRF" -X POST \
    "http://127.0.0.1:$API_PORT/api/v1/plugins/squid/disable")
assert_contains "$disable_squid" '"enabled":false' "API disabled squid plugin and removed package"
if pkg_info -e suricata >/dev/null 2>&1; then
    fail "suricata package still installed after API plugin disable"
fi
if pkg_info -e squid >/dev/null 2>&1; then
    fail "squid package still installed after API plugin disable"
fi
pass "squid and suricata packages removed by plugin disable API"

pass "Squid and Suricata multi-VM package live test complete"
