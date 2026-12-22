#!/bin/sh
# Live Squid proxy: package/plugin flow, squid.conf validation, daemon start,
# HTTP request through proxy and blocked-domain ACL denial.
. "$(dirname "$0")/lib.sh"

PASS='Squid-Live-Passw0rd#2026'
PKG=squid
PLUGIN=squid
SERVICE=squid
PROXY_PORT=18128
BACKEND_PORT=18180
SERVE_PORT=18161
BUNDLE=/usr/local/share/opnrs/packages
PKG_BEFORE="$STATE_DIR/pkg-before.txt"
PKG_AFTER="$STATE_DIR/pkg-after.txt"
INSTALLED_BY_TEST=0
SPID=""
BACKPID=""
HAD_VAR_SQUID=0
HAD_LOG_SQUID=0
HAD_RUN_SQUID=0
CLEANUP_SERVICES="squid"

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
    [ -n "${BACKPID:-}" ] && kill "$BACKPID" 2>/dev/null || true
    [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null || true
    rcctl stop "$SERVICE" >/dev/null 2>&1 || true
    if [ "$INSTALLED_BY_TEST" = 1 ]; then
        remove_new_packages
        [ "$HAD_VAR_SQUID" = 0 ] && rm -rf /var/squid
        [ "$HAD_LOG_SQUID" = 0 ] && rm -rf /var/log/squid
        [ "$HAD_RUN_SQUID" = 0 ] && rm -rf /var/run/squid
    fi
    restore_system
}
trap cleanup EXIT INT TERM

backup_system
need_cmd curl
need_cmd perl
need_cmd pkg_info
need_cmd nc
[ -f "$BUNDLE/manifest.txt" ] || fail "offline package bundle missing: $BUNDLE/manifest.txt"
awk -F '\t' '$1 == "squid" { found = 1 } END { exit !found }' "$BUNDLE/manifest.txt" \
    || fail "offline bundle manifest has no squid entry"

snapshot_before_packages
[ -e /var/squid ] && HAD_VAR_SQUID=1
[ -e /var/log/squid ] && HAD_LOG_SQUID=1
[ -e /var/run/squid ] && HAD_RUN_SQUID=1

mkdir -p /etc/opnrs
# Let the package daemon traverse /etc/opnrs to read squid.conf; config.toml stays 0600.
chmod 711 /etc/opnrs
install_fixture_config "$CONFIG_DIR/parity_squid.toml" /etc/opnrs/config.toml "$PASS"

"$OPNRSD" serve --root / --no-sandbox --listen "127.0.0.1:$SERVE_PORT" \
    --admin-password "$PASS" > "$LOG_DIR/squid-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback "$SERVE_PORT" 80 || fail "opnrsd serve did not start on $SERVE_PORT"

BASE="http://127.0.0.1:$SERVE_PORT"
login=$(curl -sS -m 20 -c "$STATE_DIR/squid-cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" "$BASE/api/v1/auth/login")
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$csrf" ] || fail "admin login failed: $login"

api_post() {
    _body="${2:-}"
    [ -n "$_body" ] || _body='{}'
    curl -sS -m 240 -b "$STATE_DIR/squid-cookies" -H "X-CSRF-Token: $csrf" \
        -H 'Content-Type: application/json' -d "$_body" "$BASE$1"
}

if ! pkg_info -e 'squid-*' >/dev/null 2>&1; then
    # The fixture enables the plugin so the real apply plan is ready. Disable
    # it first (no package installed yet), then enable to exercise package
    # installation from the offline bundle.
    disabled=$(api_post "/api/v1/plugins/$PLUGIN/disable" '{}')
    assert_contains "$disabled" '"enabled":false' "squid plugin disabled before bundle install"
    INSTALLED_BY_TEST=1
    enabled=$(api_post "/api/v1/plugins/$PLUGIN/enable" '{}')
    assert_contains "$enabled" '"packages_installed":["squid"]' "squid plugin enable installed package from bundle"
    pkg_info -e 'squid-*' >/dev/null 2>&1 || fail "pkg_info -e squid-* failed after enable"
    compute_new_pkgs
    log "packages newly installed by test: ${NEW_PKGS:-<none>}"
else
    log "squid package already installed; validating existing plugin state only"
fi

mkdir -p /var/squid/cache /var/run/squid
if id _squid >/dev/null 2>&1; then
    chown -R _squid:_squid /var/squid /var/run/squid 2>/dev/null || true
fi

applied=$(api_post /api/v1/config/apply '{}')
assert_contains "$applied" '"applied":true' "squid configuration applied"
conf=$(cat /etc/opnrs/squid.conf)
assert_contains "$conf" "http_port 127.0.0.1:$PROXY_PORT" "squid.conf has configured listen port"
assert_contains "$conf" 'acl blocked_domains dstdomain .blocked.live.test' "squid.conf has blocked domain ACL"
assert_contains "$conf" 'http_access deny blocked_domains' "squid.conf denies blocked domain ACL"
assert_contains "$conf" 'acl allowed_networks src 127.0.0.0/8' "squid.conf has allowed client network"

/usr/local/sbin/squid -k parse -f /etc/opnrs/squid.conf > "$LOG_DIR/squid-parse.log" 2>&1 \
    || fail "squid -k parse rejected /etc/opnrs/squid.conf: $(cat "$LOG_DIR/squid-parse.log")"
pass "squid -k parse accepted rendered configuration"

wait_service_running "$SERVICE" 60 || fail "squid service did not stay running"
assert_running "$SERVICE"
wait_tcp_loopback "$PROXY_PORT" 80 || fail "squid did not listen on 127.0.0.1:$PROXY_PORT"
pass "squid is listening on port $PROXY_PORT"

cat > "$STATE_DIR/squid-backend.pl" <<'PL'
use strict; use warnings; use IO::Socket::INET;
my $port = shift @ARGV;
my $s = IO::Socket::INET->new(LocalAddr=>"127.0.0.1", LocalPort=>$port, Listen=>5, Reuse=>1)
    or die "cannot bind backend: $!\n";
$SIG{PIPE} = 'IGNORE';
my $body = "squid-ok\n";
while (my $c = $s->accept) {
    while (my $line = <$c>) { last if $line =~ /^\r?\n$/; }
    print $c "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: ".length($body)."\r\nConnection: close\r\n\r\n$body";
    close $c;
}
PL
perl "$STATE_DIR/squid-backend.pl" "$BACKEND_PORT" > "$LOG_DIR/squid-backend.log" 2>&1 &
BACKPID=$!
wait_tcp_loopback "$BACKEND_PORT" 60 || fail "local HTTP backend did not start on $BACKEND_PORT"

unset http_proxy HTTP_PROXY https_proxy HTTPS_PROXY no_proxy NO_PROXY || true
proxied=$(curl -sS -m 20 -x "http://127.0.0.1:$PROXY_PORT" \
    "http://127.0.0.1:$BACKEND_PORT/proxy-check" || true)
assert_contains "$proxied" 'squid-ok' "HTTP request through Squid proxy reached local backend"
pass "squid forwarded proxied request to the allowed network"

blocked_code=$(curl -sS -m 20 -x "http://127.0.0.1:$PROXY_PORT" -o /dev/null \
    -w '%{http_code}' "http://www.blocked.live.test/" || true)
assert_eq "$blocked_code" "403" "squid denied blocked domain through ACL"
pass "squid live test complete"
