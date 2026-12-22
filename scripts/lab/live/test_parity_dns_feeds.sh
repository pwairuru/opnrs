#!/bin/sh
# Live DNS security feeds: local HTTP feed server, API subscription CRUD and
# sync for adblock/hosts/domain-list formats, rendered Unbound blocklist and
# live NXDOMAIN denial while an allowed override still resolves.
. "$(dirname "$0")/lib.sh"

PASS='DnsFeed-Live-Passw0rd#2026'
SERVE_PORT=18164
FEED_PORT=18190
DNS_PORT=15353
TMPROOT=/tmp/opnrs-parity-dnsfeed
SPID=""
FEEDPID=""
CLEANUP_SERVICES="unbound"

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
    [ -n "${FEEDPID:-}" ] && kill "$FEEDPID" 2>/dev/null || true
    rm -rf "$TMPROOT"
    restore_system
}
trap cleanup EXIT INT TERM

backup_system
need_cmd curl
need_cmd dig
need_cmd perl
need_cmd nc
CLEANUP_IFACES="vether0"
create_vether vether0
ifconfig vether0 alias 192.0.2.10/32 || fail "cannot add TEST-NET alias for feed server"

rm -rf "$TMPROOT"
mkdir -p "$TMPROOT"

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
    if ($path =~ m{^/adblock}) {
        $body = "||ads.feed.test^\n||tracker.feed.test^\n";
    } elsif ($path =~ m{^/hosts}) {
        $body = "0.0.0.0 hostsblock.feed.test\n";
    } elsif ($path =~ m{^/domains}) {
        $body = "# comment\nplainblock.feed.test\n";
    } else {
        $status = "404 Not Found";
        $body = "missing\n";
    }
    print $c "HTTP/1.1 $status\r\nContent-Type: text/plain\r\nContent-Length: ".length($body)."\r\nConnection: close\r\n\r\n$body";
    close $c;
}
PL
perl "$TMPROOT/feed-server.pl" "$FEED_PORT" > "$LOG_DIR/dns-feed-server.log" 2>&1 &
FEEDPID=$!
i=0
while [ "$i" -lt 80 ]; do
    nc -z -w 1 192.0.2.10 "$FEED_PORT" 2>/dev/null && break
    sleep 0.25
    i=$((i + 1))
done
[ "$i" -lt 80 ] || fail "local feed HTTP server did not start on 192.0.2.10:$FEED_PORT"

apply_fixture parity_dns_feeds.toml "$PASS"
wait_service_running unbound 60 || fail "unbound service did not start after apply"

"$OPNRSD" serve --root / --no-sandbox --listen "127.0.0.1:$SERVE_PORT" \
    --admin-password "$PASS" > "$LOG_DIR/dns-feed-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback "$SERVE_PORT" 80 || fail "opnrsd serve did not start on $SERVE_PORT"

BASE="http://127.0.0.1:$SERVE_PORT"
login=$(curl -sS -m 20 -c "$STATE_DIR/dns-feed-cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" "$BASE/api/v1/auth/login")
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$csrf" ] || fail "admin login failed: $login"

api_post() {
    _body="${2:-}"
    [ -n "$_body" ] || _body='{}'
    curl -sS -m 60 -b "$STATE_DIR/dns-feed-cookies" -H "X-CSRF-Token: $csrf" \
        -H 'Content-Type: application/json' -d "$_body" "$BASE$1"
}
api_get() {
    curl -sS -m 20 -b "$STATE_DIR/dns-feed-cookies" "$BASE$1"
}
json_id() {
    perl -MJSON::PP -0777 -ne 'my $j=decode_json($_); print $j->{data}{id} // ""' "$1"
}

# Invalid URL and short refresh interval are rejected by config validation.
bad_url_code=$(curl -sS -m 20 -o "$TMPROOT/bad-url.json" -w '%{http_code}' \
    -b "$STATE_DIR/dns-feed-cookies" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -d '{"name":"Bad URL","url":"ftp://127.0.0.1/feed.txt"}' "$BASE/api/v1/dns/subscriptions")
assert_eq "$bad_url_code" "422" "bad feed URL rejected"
assert_contains "$(cat "$TMPROOT/bad-url.json")" '"validation_failed"' "bad feed URL error code validation_failed"
bad_refresh_code=$(curl -sS -m 20 -o "$TMPROOT/bad-refresh.json" -w '%{http_code}' \
    -b "$STATE_DIR/dns-feed-cookies" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -d '{"name":"Bad Refresh","url":"http://127.0.0.1:18190/hosts","refresh_interval_secs":60}' \
    "$BASE/api/v1/dns/subscriptions")
assert_eq "$bad_refresh_code" "422" "short feed refresh interval rejected"

for spec in \
    "Adblock Feed|http://192.0.2.10:$FEED_PORT/adblock|adblock" \
    "Hosts Feed|http://192.0.2.10:$FEED_PORT/hosts|hosts" \
    "Domains Feed|http://192.0.2.10:$FEED_PORT/domains|domains"
do
    name=$(printf '%s' "$spec" | cut -d'|' -f1)
    url=$(printf '%s' "$spec" | cut -d'|' -f2)
    fmt=$(printf '%s' "$spec" | cut -d'|' -f3)
    body=$(printf '{"name":"%s","url":"%s","format":"%s","enabled":true,"refresh_interval_secs":604800,"description":"live feed"}' \
        "$name" "$url" "$fmt")
    resp=$(curl -sS -m 20 -b "$STATE_DIR/dns-feed-cookies" -H "X-CSRF-Token: $csrf" \
        -H 'Content-Type: application/json' -d "$body" "$BASE/api/v1/dns/subscriptions")
    printf '%s' "$resp" > "$TMPROOT/sub.json"
    id=$(json_id "$TMPROOT/sub.json")
    [ -n "$id" ] || fail "create subscription $name failed: $resp"
    _applied=$(api_post /api/v1/config/apply '{}')
    assert_contains "$_applied" '"applied":true' "subscription $name applied before sync"
    sync=$(api_post "/api/v1/dns/subscriptions/$id/sync" '{}')
    case "$fmt" in
        adblock)
            assert_contains "$sync" '"domains":["ads.feed.test","tracker.feed.test"]' "adblock feed synced and cached domains"
            assert_contains "$sync" '"last_status":"ok: 2 domains"' "adblock feed recorded ok status"
            ;;
        hosts)
            assert_contains "$sync" '"domains":["hostsblock.feed.test"]' "hosts feed synced and cached domain"
            assert_contains "$sync" '"last_status":"ok: 1 domains"' "hosts feed recorded ok status"
            ;;
        domains)
            assert_contains "$sync" '"domains":["plainblock.feed.test"]' "domain-list feed synced and cached domain"
            assert_contains "$sync" '"last_status":"ok: 1 domains"' "domain-list feed recorded ok status"
            ;;
    esac
done
pass "API created and synced adblock, hosts and domain-list feeds"

subs=$(api_get /api/v1/dns/subscriptions)
assert_contains "$subs" '"count":3' "subscription API lists three feeds"
dns_page=$(curl -sS -m 20 -b "$STATE_DIR/dns-feed-cookies" "$BASE/services/dns")
assert_contains "$dns_page" 'Adblock Feed' "DNS UI lists configured feed subscription"

applied=$(api_post /api/v1/config/apply '{}')
assert_contains "$applied" '"applied":true' "DNS feed sync configuration applied"
wait_service_running unbound 60 || fail "unbound did not stay running after feed apply"
assert_running unbound

blocklist=$(cat /etc/opnrs/unbound-blocklist.conf)
for domain in ads.feed.test tracker.feed.test hostsblock.feed.test plainblock.feed.test; do
    assert_contains "$blocklist" "local-zone: \"$domain.\" always_nxdomain" "rendered blocklist contains $domain"
done
assert_contains "$(cat /etc/opnrs/unbound.conf)" 'include: "/etc/opnrs/unbound-blocklist.conf"' "unbound.conf includes rendered feed blocklist"

allowed=""
i=0
while [ "$i" -lt 40 ]; do
    allowed=$(dig @127.0.0.1 -p "$DNS_PORT" +short +time=2 +tries=1 allowed.live.test A 2>/dev/null | tr -d '\r' || true)
    [ "$allowed" = "10.250.0.1" ] && break
    sleep 0.5
    i=$((i + 1))
done
assert_eq "$allowed" "10.250.0.1" "unbound resolved allowed override after feed apply"

for domain in ads.feed.test tracker.feed.test hostsblock.feed.test plainblock.feed.test; do
    blocked=$(dig @127.0.0.1 -p "$DNS_PORT" "$domain" A +time=3 +tries=2 2>&1 || true)
    assert_contains "$blocked" 'status: NXDOMAIN' "unbound refuses synced blocklisted domain $domain"
done
pass "DNS security feeds live test complete"
