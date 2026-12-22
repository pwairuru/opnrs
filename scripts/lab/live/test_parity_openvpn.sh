#!/bin/sh
# Live OpenVPN: package/plugin flow, rendered server config validation with
# `openvpn --config ... --test-crypto`, per-instance rc.d wrapper and daemon start.
. "$(dirname "$0")/lib.sh"

PASS='Openvpn-Live-Passw0rd#2026'
PKG=openvpn
PLUGIN=openvpn
SERVICE=opnrs_openvpn_livevpn
RCPATH=/etc/rc.d/opnrs_openvpn_livevpn
SERVE_PORT=18163
BUNDLE=/usr/local/share/opnrs/packages
PKG_BEFORE="$STATE_DIR/pkg-before.txt"
PKG_AFTER="$STATE_DIR/pkg-after.txt"
INSTALLED_BY_TEST=0
SPID=""
RC_EXISTED=0
CLEANUP_SERVICES="opnrs_openvpn_livevpn"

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
    if [ "$RC_EXISTED" = 1 ] && [ -f "$STATE_DIR/rc-openvpn.bak" ]; then
        cp -p "$STATE_DIR/rc-openvpn.bak" "$RCPATH" 2>/dev/null || true
    else
        rm -f "$RCPATH"
    fi
    restore_system
}
trap cleanup EXIT INT TERM

backup_system
need_cmd curl
need_cmd perl
need_cmd pkg_info
need_cmd openssl
[ -f "$BUNDLE/manifest.txt" ] || fail "offline package bundle missing: $BUNDLE/manifest.txt"
awk -F '\t' '$1 == "openvpn" { found = 1 } END { exit !found }' "$BUNDLE/manifest.txt" \
    || fail "offline bundle manifest has no openvpn entry"

snapshot_before_packages
if [ -e "$RCPATH" ]; then
    RC_EXISTED=1
    cp -p "$RCPATH" "$STATE_DIR/rc-openvpn.bak"
fi

# Self-signed test CA and server certificate for OpenVPN server startup.
mkdir -p /etc/ssl/opnrs
chmod 0755 /etc/ssl/opnrs
cat > "$STATE_DIR/openvpn-ca.cnf" <<'CNF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = OPNRS Live OpenVPN CA
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
CNF
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout /etc/ssl/opnrs/ca.key -out /etc/ssl/opnrs/ca.crt -days 2 \
    -config "$STATE_DIR/openvpn-ca.cnf" -extensions v3_ca \
    > "$LOG_DIR/openvpn-ca.log" 2>&1 \
    || fail "openssl CA generation failed: $(cat "$LOG_DIR/openvpn-ca.log")"

cat > "$STATE_DIR/openvpn-server.cnf" <<'CNF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = server1
CNF
openssl req -new -newkey rsa:2048 -nodes \
    -keyout /etc/ssl/opnrs/server.key -out "$STATE_DIR/server.csr" \
    -config "$STATE_DIR/openvpn-server.cnf" \
    > "$LOG_DIR/openvpn-csr.log" 2>&1 \
    || fail "openssl server CSR generation failed: $(cat "$LOG_DIR/openvpn-csr.log")"
cat > "$STATE_DIR/server.ext" <<'EXT'
basicConstraints = CA:FALSE
keyUsage = digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1
EXT
( cd "$STATE_DIR" && openssl x509 -req -in server.csr \
    -CA /etc/ssl/opnrs/ca.crt -CAkey /etc/ssl/opnrs/ca.key -CAcreateserial \
    -out /etc/ssl/opnrs/server.crt -days 2 -extfile server.ext ) \
    > "$LOG_DIR/openvpn-cert.log" 2>&1 \
    || fail "openssl server certificate signing failed: $(cat "$LOG_DIR/openvpn-cert.log")"
chmod 0644 /etc/ssl/opnrs/ca.crt /etc/ssl/opnrs/server.crt /etc/ssl/opnrs/server.key
/usr/local/sbin/openvpn --genkey secret /etc/ssl/opnrs/ta.key > "$LOG_DIR/openvpn-takey.log" 2>&1 \
    || fail "openvpn --genkey failed: $(cat "$LOG_DIR/openvpn-takey.log")"
chmod 0644 /etc/ssl/opnrs/ta.key

mkdir -p /etc/opnrs
chmod 711 /etc/opnrs
install_fixture_config "$CONFIG_DIR/parity_openvpn.toml" /etc/opnrs/config.toml "$PASS"

"$OPNRSD" serve --root / --no-sandbox --listen "127.0.0.1:$SERVE_PORT" \
    --admin-password "$PASS" > "$LOG_DIR/openvpn-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback "$SERVE_PORT" 80 || fail "opnrsd serve did not start on $SERVE_PORT"

BASE="http://127.0.0.1:$SERVE_PORT"
login=$(curl -sS -m 20 -c "$STATE_DIR/openvpn-cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" "$BASE/api/v1/auth/login")
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$csrf" ] || fail "admin login failed: $login"

api_post() {
    _body="${2:-}"
    [ -n "$_body" ] || _body='{}'
    curl -sS -m 240 -b "$STATE_DIR/openvpn-cookies" -H "X-CSRF-Token: $csrf" \
        -H 'Content-Type: application/json' -d "$_body" "$BASE$1"
}

if ! pkg_info -e 'openvpn-*' >/dev/null 2>&1; then
    disabled=$(api_post "/api/v1/plugins/$PLUGIN/disable" '{}')
    assert_contains "$disabled" '"enabled":false' "openvpn plugin disabled before bundle install"
    INSTALLED_BY_TEST=1
    enabled=$(api_post "/api/v1/plugins/$PLUGIN/enable" '{}')
    assert_contains "$enabled" '"packages_installed":["openvpn"]' "openvpn plugin enable installed package from bundle"
    pkg_info -e 'openvpn-*' >/dev/null 2>&1 || fail "pkg_info -e openvpn-* failed after enable"
    compute_new_pkgs
    log "packages newly installed by test: ${NEW_PKGS:-<none>}"
else
    log "openvpn package already installed; validating existing plugin state only"
fi

applied=$(api_post /api/v1/config/apply '{}')
assert_contains "$applied" '"applied":true' "openvpn configuration applied"
conf=$(cat /etc/opnrs/openvpn/livevpn.conf)
assert_contains "$conf" 'mode server' "openvpn.conf has server mode"
assert_contains "$conf" 'server 10.8.0.0 255.255.255.0' "openvpn.conf has tunnel network"
assert_contains "$conf" 'tls-server' "openvpn.conf has tls-server"
assert_contains "$conf" 'push "route 10.250.0.0 255.255.255.0"' "openvpn.conf pushes route"
assert_contains "$conf" 'push "dhcp-option DNS 10.250.0.1"' "openvpn.conf pushes DNS"
assert_contains "$conf" 'client-to-client' "openvpn.conf enables client-to-client"
assert_contains "$conf" 'tls-crypt /etc/ssl/opnrs/ta.key' "openvpn.conf renders tls_key_path as tls-crypt"

/usr/local/sbin/openvpn --config /etc/opnrs/openvpn/livevpn.conf --test-crypto \
    > "$LOG_DIR/openvpn-testcrypto.log" 2>&1 \
    || fail "openvpn --test-crypto rejected rendered config: $(cat "$LOG_DIR/openvpn-testcrypto.log")"
pass "openvpn --config ... --test-crypto accepted rendered server config"

[ -x "$RCPATH" ] || fail "generated rc.d wrapper is missing or not executable: $RCPATH"
rcscript=$(cat "$RCPATH")
assert_contains "$rcscript" 'opnrs_openvpn_livevpn' "rc.d wrapper names service"
assert_contains "$rcscript" 'daemon="/usr/local/sbin/openvpn"' "rc.d wrapper points at openvpn binary"
assert_contains "$rcscript" '--config /etc/opnrs/openvpn/livevpn.conf' "rc.d wrapper passes rendered config"
pass "per-instance OpenVPN rc.d wrapper generated"

wait_service_running "$SERVICE" 80 || fail "openvpn service wrapper did not start; see $LOG_DIR/openvpn-serve.log"
assert_running "$SERVICE"
pass "openvpn service wrapper is running"

if [ -f /var/run/opnrs_openvpn_livevpn.pid ]; then
    pass "openvpn rc.d wrapper wrote pidfile"
fi
pass "openvpn live test complete"
