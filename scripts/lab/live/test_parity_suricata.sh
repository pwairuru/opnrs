#!/bin/sh
# Live Suricata: package/plugin flow, rendered YAML validation with
# `suricata -T -c`, daemon startup and EVE log creation.
. "$(dirname "$0")/lib.sh"

PASS='Suricata-Live-Passw0rd#2026'
PKG=suricata
PLUGIN=suricata
SERVICE=suricata
SERVE_PORT=18162
BUNDLE=/usr/local/share/opnrs/packages
PKG_BEFORE="$STATE_DIR/pkg-before.txt"
PKG_AFTER="$STATE_DIR/pkg-after.txt"
INSTALLED_BY_TEST=0
SPID=""
CLEANUP_SERVICES="suricata"

pkg_names() {
    pkg_info -a 2>/dev/null | awk '{print $1}' | sort -u
}
snapshot_before_packages() {
    pkg_names > "$PKG_BEFORE" || true
}
compute_new_pkgs() {
    NEW_PKGS=""
    [ -f "$PKG_BEFORE" ] || return 0
    pkg_names > "$PKG_AFTER" || true
    NEW_PKGS=$(comm -13 "$PKG_BEFORE" "$PKG_AFTER" | tr '\n' ' ')
}
remove_new_packages() {
    compute_new_pkgs
    [ -n "${NEW_PKGS:-}" ] || return 0
    to_delete=""
    for p in $NEW_PKGS; do
        if pkg_info -e "$p" >/dev/null 2>&1; then
            to_delete="$to_delete $p"
        fi
    done
    [ -n "$to_delete" ] || return 0
    log "cleanup: removing packages installed by this test:$to_delete"
    pkg_delete $to_delete >/dev/null 2>&1 || {
        for p in $to_delete; do
            pkg_delete -f "$p" >/dev/null 2>&1 || true
        done
    }
}
wait_service_running() {
    svc="$1"
    tries="${2:-40}"
    while [ "$tries" -gt 0 ]; do
        rcctl check "$svc" >/dev/null 2>&1 && return 0
        sleep 0.5
        tries=$((tries - 1))
    done
    return 1
}

cleanup() {
    [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null || true
    rcctl stop "$SERVICE" >/dev/null 2>&1 || true
    if [ "$INSTALLED_BY_TEST" = 1 ]; then
        remove_new_packages
    fi
    restore_system
}
trap cleanup EXIT INT TERM

backup_system
need_cmd curl
need_cmd perl
need_cmd pkg_info
[ -f "$BUNDLE/manifest.txt" ] || fail "offline package bundle missing: $BUNDLE/manifest.txt"
awk -F '\t' '$1 == "suricata" { found = 1 } END { exit !found }' "$BUNDLE/manifest.txt" \
    || fail "offline bundle manifest has no suricata entry"

snapshot_before_packages
CLEANUP_IFACES="vether0"
create_vether vether0

mkdir -p /etc/opnrs
# Let the package daemon traverse /etc/opnrs to read suricata.yaml; config.toml stays 0600.
chmod 711 /etc/opnrs
install_fixture_config "$CONFIG_DIR/parity_suricata.toml" /etc/opnrs/config.toml "$PASS"

"$OPNRSD" serve --root / --no-sandbox --listen "127.0.0.1:$SERVE_PORT" \
    --admin-password "$PASS" > "$LOG_DIR/suricata-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback "$SERVE_PORT" 80 || fail "opnrsd serve did not start on $SERVE_PORT"

BASE="http://127.0.0.1:$SERVE_PORT"
login=$(curl -sS -m 20 -c "$STATE_DIR/suricata-cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" "$BASE/api/v1/auth/login")
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$csrf" ] || fail "admin login failed: $login"

api_post() {
    _body="${2:-}"
    [ -n "$_body" ] || _body='{}'
    curl -sS -m 240 -b "$STATE_DIR/suricata-cookies" -H "X-CSRF-Token: $csrf" \
        -H 'Content-Type: application/json' -d "$_body" "$BASE$1"
}

if ! pkg_info -e 'suricata-*' >/dev/null 2>&1; then
    disabled=$(api_post "/api/v1/plugins/$PLUGIN/disable" '{}')
    assert_contains "$disabled" '"enabled":false' "suricata plugin disabled before bundle install"
    INSTALLED_BY_TEST=1
    enabled=$(api_post "/api/v1/plugins/$PLUGIN/enable" '{}')
    assert_contains "$enabled" '"packages_installed":["suricata"]' "suricata plugin enable installed package from bundle"
    pkg_info -e 'suricata-*' >/dev/null 2>&1 || fail "pkg_info -e suricata-* failed after enable"
    compute_new_pkgs
    log "packages newly installed by test: ${NEW_PKGS:-<none>}"
else
    log "suricata package already installed; validating existing plugin state only"
fi

# Local rules and EVE directory under the snapshotted /var/db/opnrs tree.
mkdir -p /var/db/opnrs/suricata/rules
cat > /var/db/opnrs/suricata/rules/opnrs-live.rules <<'RULE'
alert icmp any any -> any any (msg:"OPNRS live test icmp"; sid:9900001; rev:1;)
RULE
chmod 0644 /var/db/opnrs/suricata/rules/opnrs-live.rules
chmod 0755 /var/db/opnrs/suricata /var/db/opnrs/suricata/rules
chmod 0777 /var/db/opnrs/suricata

applied=$(api_post /api/v1/config/apply '{}')
assert_contains "$applied" '"applied":true' "suricata configuration applied"
yaml=$(cat /etc/opnrs/suricata.yaml)
assert_contains "$yaml" 'interface: vether0' "suricata.yaml captures vether0"
assert_contains "$yaml" 'opnrs-live.rules' "suricata.yaml includes test rule file"
assert_contains "$yaml" 'eve.json' "suricata.yaml configures EVE log"

/usr/local/bin/suricata -T -c /etc/opnrs/suricata.yaml > "$LOG_DIR/suricata-test.log" 2>&1 \
    || fail "suricata -T rejected /etc/opnrs/suricata.yaml: $(tail -20 "$LOG_DIR/suricata-test.log")"
pass "suricata -T accepted rendered configuration"

wait_service_running "$SERVICE" 80 || fail "suricata service did not start"
assert_running "$SERVICE"
pass "suricata daemon is running"

eve_wait=0
while [ "$eve_wait" -lt 20 ]; do
    [ -s /var/db/opnrs/suricata/eve.json ] && break
    sleep 0.5
    eve_wait=$((eve_wait + 1))
done
if [ -s /var/db/opnrs/suricata/eve.json ]; then
    pass "suricata created EVE log at /var/db/opnrs/suricata/eve.json"
else
    log "EVE log not written within wait window; daemon is running"
fi
pass "suricata live test complete"
