#!/bin/sh
# Live web filtering stack: Squid proxy users, category files, block pages,
# policy tester, source sync with checksum/sanity handling, delay pools and
# real proxied HTTP requests with authentication.
. "$(dirname "$0")/lib.sh"

PASS='WebFilter-Live-Passw0rd#2026'
PROXY_PORT=18128
BACKEND_PORT=18180
FEED_PORT=18190
SERVE_PORT=18161
TMPROOT=/tmp/opnrs-parity-webfilter
SPID=""
FEEDPID=""
BACKPID=""
CLEANUP_SERVICES="squid"

cleanup() {
    [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null || true
    [ -n "${FEEDPID:-}" ] && kill "$FEEDPID" 2>/dev/null || true
    [ -n "${BACKPID:-}" ] && kill "$BACKPID" 2>/dev/null || true
    rm -rf "$TMPROOT"
    rcctl stop squid >/dev/null 2>&1 || true
    restore_system
}
trap cleanup EXIT INT TERM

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

backup_system
need_cmd curl
need_cmd perl
need_cmd nc
need_cmd pkg_info
pkg_info -e 'squid-*' >/dev/null 2>&1 || fail "squid package is required (run test_parity_squid.sh or install squid)"
mkdir -p "$TMPROOT"
CLEANUP_IFACES="vether0"
create_vether vether0
ifconfig vether0 alias 192.0.2.10/32 || fail "cannot add TEST-NET alias for feed server"

cat > "$TMPROOT/feed-server.pl" <<'PL'
use strict; use warnings; use IO::Socket::INET;
my $port = shift @ARGV;
my $s = IO::Socket::INET->new(LocalAddr=>"192.0.2.10", LocalPort=>$port, Listen=>10, Reuse=>1)
    or die "cannot bind feed server: $!\n";
$SIG{PIPE} = 'IGNORE';
while (my $c = $s->accept) {
    my $req = '';
    while (my $line = <$c>) {
        $req .= $line;
        last if $line =~ /^\r?\n$/;
    }
    my ($path) = ($req =~ m{^GET\s+(\S+)});
    $path = '/' unless defined $path;
    my $status = "200 OK";
    my $body;
    if ($path =~ m{^/list\.txt}) {
        $body = "# live category feed\nsynced.live.test\nfeed2.live.test\n";
    } elsif ($path =~ m{^/badsha\.txt}) {
        $body = "keep2.live.test\n";
    } else {
        $status = "404 Not Found";
        $body = "missing\n";
    }
    print $c "HTTP/1.1 $status\r\nContent-Type: text/plain\r\nContent-Length: ".length($body)."\r\nConnection: close\r\n\r\n$body";
    close $c;
}
PL
perl "$TMPROOT/feed-server.pl" "$FEED_PORT" > "$LOG_DIR/webfilter-feed.log" 2>&1 &
FEEDPID=$!
i=0
while [ "$i" -lt 80 ]; do
    nc -z -w 1 192.0.2.10 "$FEED_PORT" 2>/dev/null && break
    sleep 0.25
    i=$((i + 1))
done
[ "$i" -lt 80 ] || fail "local feed HTTP server did not start on 192.0.2.10:$FEED_PORT"

cat > "$TMPROOT/backend.pl" <<'PL'
use strict; use warnings; use IO::Socket::INET;
my $port = shift @ARGV;
my $s = IO::Socket::INET->new(LocalAddr=>"127.0.0.1", LocalPort=>$port, Listen=>10, Reuse=>1)
    or die "cannot bind backend: $!\n";
$SIG{PIPE} = 'IGNORE';
my $body = "webfilter-ok\n";
while (my $c = $s->accept) {
    while (my $line = <$c>) { last if $line =~ /^\r?\n$/; }
    print $c "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: ".length($body)."\r\nConnection: close\r\n\r\n$body";
    close $c;
}
PL
perl "$TMPROOT/backend.pl" "$BACKEND_PORT" > "$LOG_DIR/webfilter-backend.log" 2>&1 &
BACKPID=$!
wait_tcp_loopback "$BACKEND_PORT" 60 || fail "local HTTP backend did not start on $BACKEND_PORT"

# Make allowed and blocked hostnames resolve locally for Squid.
cat >> /etc/hosts <<'EOF'
127.0.0.1 allowed.ads-live.test other.ads-live.test synced.live.test keep.live.test blocked.live.test
EOF

# Squid runs as _squid and must traverse /etc/opnrs for the auth helper,
# category ACL files and deny_info block pages; config.toml stays 0600.
apply_fixture parity_webfilter.toml "$PASS" 711
# The test harness runs with umask 077, so nested artifact directories created
# by apply are closed to _squid unless made traversable here (the service itself
# runs with the normal root umask).
chmod 755 /etc/opnrs/webfilter /etc/opnrs/webfilter/categories \
    /etc/opnrs/webfilter/block_pages 2>/dev/null || true
chmod 644 /etc/opnrs/webfilter/categories/*.txt \
    /etc/opnrs/webfilter/block_pages/*.html 2>/dev/null || true
rcctl restart squid >/dev/null 2>&1 || true
wait_service_running squid 60 || fail "squid service did not start after apply"
assert_running squid
squid_conf=$(cat /etc/opnrs/squid.conf)
assert_contains "$squid_conf" 'auth_param basic program /usr/local/libexec/squid/basic_ncsa_auth /etc/opnrs/squid_users' "squid.conf uses NCSA proxy auth helper"
assert_contains "$squid_conf" 'acl wf_authenticated proxy_auth REQUIRED' "squid.conf defines authenticated proxy ACL"
assert_contains "$squid_conf" 'wf_m_' "squid.conf contains webfilter match ACLs and policy rules"
assert_contains "$squid_conf" 'delay_class 1 4' "squid.conf renders class 4 per-user delay pool"
assert_contains "$squid_conf" 'delay_access 1 allow wf_authenticated' "delay pool applies to authenticated users"
assert_contains "$squid_conf" 'error_directory /etc/opnrs/webfilter/block_pages' "squid.conf points at block page template directory"
assert_contains "$squid_conf" 'deny_info ERR_OPNRS_blocked_category.html' "deny_info points at generated block page template"
squid_cat=$(cat /etc/opnrs/webfilter/categories/blocked.txt)
assert_contains "$squid_cat" '.blocked.live.test' "blocked category file rendered"
[ -s /etc/opnrs/webfilter/block_pages/ERR_OPNRS_blocked_category.html ] || fail "block page artifact missing"
users=$(cat /etc/opnrs/squid_users)
assert_contains "$users" 'alice:$apr1$' "squid users file has salted APR1-MD5 crypt hash"
auth_check=$(printf 'alice ProxyAlice-2026!\n' | /usr/local/libexec/squid/basic_ncsa_auth /etc/opnrs/squid_users 2>&1 || true)
assert_contains "$auth_check" 'OK' "basic_ncsa_auth accepts rendered proxy hash"
/usr/local/sbin/squid -k parse -f /etc/opnrs/squid.conf > "$LOG_DIR/webfilter-squid-parse.log" 2>&1 \
    || fail "squid -k parse rejected webfilter config: $(cat "$LOG_DIR/webfilter-squid-parse.log")"
pass "squid accepted web filter, block page and delay pool configuration"

"$OPNRSD" serve --root / --no-sandbox --listen "127.0.0.1:$SERVE_PORT" \
    --admin-password "$PASS" > "$LOG_DIR/webfilter-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback "$SERVE_PORT" 80 || fail "opnrsd serve did not start on $SERVE_PORT"
BASE="http://127.0.0.1:$SERVE_PORT"
login=$(curl -sS -m 20 -c "$TMPROOT/cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" "$BASE/api/v1/auth/login")
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$csrf" ] || fail "admin login failed: $login"

api_get() { curl -sS -m 20 -b "$TMPROOT/cookies" "$BASE$1"; }
api_post() {
    _body="${2:-}"
    [ -n "$_body" ] || _body='{}'
    curl -sS -m 60 -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" \
        -H 'Content-Type: application/json' -d "$_body" "$BASE$1"
}

status=$(api_get /api/v1/webfilter/status)
assert_contains "$status" '"policy_count":5' "webfilter status counts policies"
assert_contains "$status" '"enabled":true' "webfilter status reports enabled"

test_deny=$(api_post /api/v1/webfilter/test '{"user":"alice","url":"https://blocked.live.test/x"}')
assert_contains "$test_deny" '"action":"deny"' "policy tester denies blocked category"
assert_contains "$test_deny" '"matched_policy":"blocked_category"' "policy tester reports blocked category policy"
test_allow=$(api_post /api/v1/webfilter/test '{"user":"alice","url":"https://allowed.ads-live.test/"}')
assert_contains "$test_allow" '"action":"allow"' "exact allow beats suffix deny"
assert_contains "$test_allow" '"matched_policy":"allow_exact"' "policy tester reports allow_exact"
test_suffix=$(api_post /api/v1/webfilter/test '{"user":"alice","url":"https://other.ads-live.test/"}')
assert_contains "$test_suffix" '"action":"deny"' "suffix deny matches subdomain"
assert_contains "$test_suffix" '"matched_policy":"deny_suffix"' "policy tester reports deny_suffix"
test_unauth=$(api_post /api/v1/webfilter/test '{"url":"https://blocked.live.test/"}')
assert_contains "$test_unauth" '"reason":"authentication required"' "policy tester requires authentication"
assert_contains "$test_unauth" '"action":"deny"' "unauthenticated tester request denied"

page=$(curl -sS -m 20 -b "$TMPROOT/cookies" "$BASE/services/webfilter")
assert_contains "$page" 'Web Filter Settings' "webfilter UI page renders"
assert_contains "$page" 'blocked_category' "webfilter UI lists configured policy"

sync=$(api_post /api/v1/webfilter/sources/updates/sync)
assert_contains "$sync" '"domains":["feed2.live.test","synced.live.test"]' "category source sync cached sorted domains"
assert_contains "$sync" '"last_status":"ok: 2 domains"' "category source sync recorded ok status"

sync_code=$(curl -sS -m 30 -o "$TMPROOT/broken-sync.json" -w '%{http_code}' \
    -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -d '{}' "$BASE/api/v1/webfilter/sources/broken/sync")
assert_eq "$sync_code" "502" "checksum mismatch source sync fails with 502"
config_after=$(api_get /api/v1/webfilter)
assert_contains "$config_after" '"domains":["keep.live.test"]' "failed sync kept last good category domains"
assert_contains "$config_after" 'checksum mismatch' "failed sync recorded checksum error status"

applied=$(api_post /api/v1/config/apply '{}')
assert_contains "$applied" '"applied":true' "synced category configuration applied"
wait_service_running squid 60 || fail "squid did not stay running after sync apply"
updated_cat=$(cat /etc/opnrs/webfilter/categories/updates.txt)
assert_contains "$updated_cat" '.synced.live.test' "synced category domain rendered into category file"
assert_contains "$updated_cat" '.feed2.live.test' "second synced category domain rendered"

unset http_proxy HTTP_PROXY https_proxy HTTPS_PROXY no_proxy NO_PROXY || true
noauth_code=$(curl -sS -m 20 -x "http://127.0.0.1:$PROXY_PORT" -o /dev/null \
    -w '%{http_code}' "http://127.0.0.1:$BACKEND_PORT/proxy" || true)
assert_eq "$noauth_code" "407" "unauthenticated proxy request requires proxy authentication"
auth_body=$(curl -sS -m 20 -x "http://127.0.0.1:$PROXY_PORT" \
    -U 'alice:ProxyAlice-2026!' "http://127.0.0.1:$BACKEND_PORT/proxy" || true)
assert_contains "$auth_body" 'webfilter-ok' "authenticated proxy request reaches backend"
allowed_code=$(curl -sS -m 20 -x "http://127.0.0.1:$PROXY_PORT" \
    -U 'alice:ProxyAlice-2026!' -o "$TMPROOT/allowed.out" -w '%{http_code}' \
    "http://allowed.ads-live.test:$BACKEND_PORT/" || true)
assert_eq "$allowed_code" "200" "exact allow policy permits subdomain request"
assert_contains "$(cat "$TMPROOT/allowed.out")" 'webfilter-ok' "allowed request body returned"

block_code=$(curl -sS -m 20 -x "http://127.0.0.1:$PROXY_PORT" \
    -U 'alice:ProxyAlice-2026!' -D "$TMPROOT/blocked.headers" \
    -o "$TMPROOT/blocked.out" -w '%{http_code}' \
    "http://blocked.live.test:$BACKEND_PORT/" || true)
if [ "$block_code" != "403" ]; then
    log "blocked response HTTP $block_code headers: $(sed -n '1,15p' "$TMPROOT/blocked.headers" 2>/dev/null | tr '\r\n' '  ')"
    log "blocked response body: $(sed -n '1,8p' "$TMPROOT/blocked.out" 2>/dev/null | tr '\n' ' ')"
    log "squid access tail: $(tail -n 5 /var/squid/logs/access.log 2>/dev/null | tr '\r\n' '  ')"
fi
assert_eq "$block_code" "403" "blocked category request returns 403"
assert_contains "$(cat "$TMPROOT/blocked.out")" 'OPNrs Live Blocked' "custom block page title served"
assert_contains "$(cat "$TMPROOT/blocked.out")" 'blocked_category' "custom block page names matched policy"
block_suffix=$(curl -sS -m 20 -x "http://127.0.0.1:$PROXY_PORT" \
    -U 'alice:ProxyAlice-2026!' -o "$TMPROOT/suffix.out" -w '%{http_code}' \
    "http://other.ads-live.test:$BACKEND_PORT/" || true)
assert_eq "$block_suffix" "403" "suffix deny policy blocks subdomain"
block_synced=$(curl -sS -m 20 -x "http://127.0.0.1:$PROXY_PORT" \
    -U 'alice:ProxyAlice-2026!' -o "$TMPROOT/synced.out" -w '%{http_code}' \
    "http://synced.live.test:$BACKEND_PORT/" || true)
assert_eq "$block_synced" "403" "synced category domain blocked through proxy"
block_keep=$(curl -sS -m 20 -x "http://127.0.0.1:$PROXY_PORT" \
    -U 'alice:ProxyAlice-2026!' -o "$TMPROOT/keep.out" -w '%{http_code}' \
    "http://keep.live.test:$BACKEND_PORT/" || true)
assert_eq "$block_keep" "403" "last-good cached category domain still blocked"
pass "web filter live proxy, category sync and block page test complete"
