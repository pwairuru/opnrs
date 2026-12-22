#!/bin/sh
# Live OpenBSD relayd full test: validates the generated relayd.conf with
# `relayd -n`, applies a multi-mode/multi-check configuration through opnrsd,
# verifies the daemon and relayctl, then exercises live HTTP through relays
# backed by two local HTTP listeners on distinct loopback addresses (same
# port) so load-balancing modes distribute over a single relayd table.
. "$(dirname "$0")/lib.sh"

LO_ALIAS_ADDED=0
cleanup() {
    restore_system
    if [ "$LO_ALIAS_ADDED" = 1 ]; then
        ifconfig lo0 inet 127.0.0.2 delete >/dev/null 2>&1 || true
        LO_ALIAS_ADDED=0
    fi
}
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="relayd"
# Kill backend listeners left by an earlier relayd run (and the loops that
# respawn them): a stray nc on 18083 would answer with its own body.
for _round in 1 2 3; do
    _pids=$(fstat 2>/dev/null | grep 18083 | awk '{print $3}' | sort -u)
    [ -z "$_pids" ] && break
    for _p in $_pids; do
        _pp=$(ps -o ppid= -p "$_p" | tr -d ' ')
        kill "$_pp" "$_p" 2>/dev/null || true
    done
    sleep 1
done
# A relayd left by an earlier run would keep the test ports and serve its
# old configuration; stop it before applying this fixture.
rcctl stop relayd >/dev/null 2>&1 || true

# Two backends on the same port, distinct loopback addresses.
if ! ifconfig lo0 | grep -q 'inet 127\.0\.0\.2 '; then
    ifconfig lo0 inet 127.0.0.2/8 alias >/dev/null 2>&1 || fail "cannot add loopback alias 127.0.0.2"
    LO_ALIAS_ADDED=1
fi
# Concurrent HTTP backends: a single-threaded nc loop would make relayd's
# health check fail while a request is being served, marking a backend down and
# pinning all roundrobin traffic to the other one.
cat > "$STATE_DIR/backend.pl" <<'PL'
use IO::Socket::INET;
my ($addr, $port, $body) = @ARGV;
my $s = IO::Socket::INET->new(LocalAddr => $addr, LocalPort => $port, Listen => 64, Reuse => 1)
    or die "cannot bind $addr:$port: $!\n";
$SIG{CHLD} = 'IGNORE';
while (my $c = $s->accept) {
    next unless fork;
    close $s;
    while (my $line = <$c>) { last if $line =~ /^\r?\n$/; }
    print $c "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " . length($body)
        . "\r\nConnection: close\r\n\r\n$body";
    close $c;
    exit 0;
}
PL
perl "$STATE_DIR/backend.pl" 127.0.0.1 18083 OPNRS_RELAYD_A &
BACKEND_A_PID=$!
start_background "$BACKEND_A_PID"
perl "$STATE_DIR/backend.pl" 127.0.0.2 18083 OPNRS_RELAYD_B &
BACKEND_B_PID=$!
start_background "$BACKEND_B_PID"
wait_tcp_loopback 18083 40 || fail "loopback backend 127.0.0.1:18083 is not listening"
i=0
while [ "$i" -lt 40 ]; do
    if nc -z -w 1 127.0.0.2 18083 2>/dev/null; then break; fi
    sleep 0.25
    i=$((i + 1))
done
[ "$i" -lt 40 ] || fail "loopback backend 127.0.0.2:18083 is not listening"

CONFIG="$STATE_DIR/relayd_full.toml"
cat > "$CONFIG" <<'EOF'
# Baseline guard rules preserve SSH on the lab LAN and outbound traffic.
[[firewall.rules]]
id = "live-ssh"
enabled = true
action = "pass"
direction = "in"
interface = "em0"
family = "inet"
protocol = "tcp"
source = { address = { type = "any" }, port = { type = "any" } }
destination = { address = { type = "any" }, port = { type = "port", value = 22 } }
state = "keep"
log = true
quick = true
label = "live-ssh"
description = "keep lab SSH reachable"

[[firewall.rules]]
id = "live-out"
enabled = true
action = "pass"
direction = "out"
interface = "em0"
family = "any"
protocol = "any"
source = { address = { type = "any" }, port = { type = "any" } }
destination = { address = { type = "any" }, port = { type = "any" } }
state = "keep"
quick = true
label = "live-out"
description = "allow lab outbound traffic"

[relayd]
enabled = true
timeout_ms = 500
interval_secs = 10
prefork = 3
log_level = "verbose"
log_state_changes = true

[[relayd.relays]]
name = "rrweb"
listen_address = "127.0.0.1"
listen_port = 18082
protocol = "http"
mode = "roundrobin"
check = { type = "http", path = "/", expect = { code = 200 } }
backends = [
    { address = "127.0.0.1", port = 18083 },
    { address = "127.0.0.2", port = 18083 },
]

[[relayd.relays]]
name = "hashweb"
listen_address = "127.0.0.1"
listen_port = 18085
protocol = "http"
mode = "hash"
mode_key = "0x000102030405060708090a0b0c0d0e0f"
check = { type = "tcp" }
backends = [
    { address = "127.0.0.1", port = 18083 },
    { address = "127.0.0.2", port = 18083 },
]

[[relayd.relays]]
name = "lbweb"
listen_address = "127.0.0.1"
listen_port = 18086
protocol = "http"
mode = "loadbalance"
mode_key = "sessid"
check = { type = "icmp" }
backends = [
    { address = "127.0.0.1", port = 18083 },
    { address = "127.0.0.2", port = 18083 },
]

[[relayd.relays]]
name = "srcweb"
listen_address = "127.0.0.1"
listen_port = 18087
protocol = "http"
mode = "source-hash"
mode_key = "client-source"
check = { type = "icmp" }
backends = [
    { address = "127.0.0.1", port = 18083 },
    { address = "127.0.0.2", port = 18083 },
]

[[relayd.relays]]
name = "randweb"
listen_address = "127.0.0.1"
listen_port = 18088
protocol = "http"
mode = "random"
check = { type = "icmp" }
backends = [
    { address = "127.0.0.1", port = 18083 },
    { address = "127.0.0.2", port = 18083 },
]
EOF

[ -x "$OPNRSD" ] || fail "opnrsd binary not found/executable: $OPNRSD"
mkdir -p /etc/opnrs
chmod 700 /etc/opnrs
install_fixture_config "$CONFIG" /etc/opnrs/config.toml
if "$OPNRSD" apply > "$LOG_DIR/$TEST_NAME.apply.json" 2> "$LOG_DIR/$TEST_NAME.apply.err"; then
    grep -q '"applied": true' "$LOG_DIR/$TEST_NAME.apply.json" \
        || { cat "$LOG_DIR/$TEST_NAME.apply.json" >&2; fail "apply report did not say applied=true"; }
    log "opnrsd apply (generated relayd_full.toml) succeeded"
else
    cat "$LOG_DIR/$TEST_NAME.apply.err" >&2 || true
    cat "$LOG_DIR/$TEST_NAME.apply.json" >&2 || true
    fail "opnrsd apply failed for generated relayd_full.toml"
fi

conf=$(cat /etc/opnrs/relayd.conf)
assert_contains "$conf" 'table <opnrs_rrweb_18083> { 127.0.0.1, 127.0.0.2 }' "relayd.conf groups both backends into one table"
assert_contains "$conf" 'forward to <opnrs_rrweb_18083> port 18083 mode roundrobin check http "/" code 200' "relayd.conf renders roundrobin forward with HTTP check"
assert_contains "$conf" 'forward to <opnrs_hashweb_18083> port 18083 mode hash 0x000102030405060708090a0b0c0d0e0f check tcp' "relayd.conf renders hash mode with hex key"
assert_contains "$conf" 'forward to <opnrs_lbweb_18083> port 18083 mode loadbalance "sessid" check icmp' "relayd.conf renders loadbalance mode with key"
assert_contains "$conf" 'forward to <opnrs_srcweb_18083> port 18083 mode source-hash "client-source" check icmp' "relayd.conf renders source-hash mode with key"
assert_contains "$conf" 'forward to <opnrs_randweb_18083> port 18083 mode random check icmp' "relayd.conf renders random mode"
assert_contains "$conf" 'log state changes' "relayd.conf renders global log state changes"
assert_contains "$conf" 'listen on 127.0.0.1 port 18082' "relayd.conf listens on 127.0.0.1:18082"

if relayd -n -f /etc/opnrs/relayd.conf > "$LOG_DIR/$TEST_NAME.relayd-n.out" 2>&1; then
    pass "relayd -n -f accepted generated relayd.conf"
else
    cat "$LOG_DIR/$TEST_NAME.relayd-n.out" >&2 || true
    fail "relayd -n -f rejected generated relayd.conf"
fi

assert_running relayd
assert_contains "$(cat /etc/rc.conf.local)" 'relayd_flags="-f /etc/opnrs/relayd.conf"' "rc.conf.local starts relayd with generated config"

relay_get() {
    curl -sS -m 2 "http://127.0.0.1:$1/" 2>/dev/null || true
}

wait_relay() {
    _port="$1"
    _body=""
    _i=0
    while [ "$_i" -lt 60 ]; do
        _body=$(relay_get "$_port")
        case "$_body" in
            OPNRS_RELAYD_A|OPNRS_RELAYD_B) break ;;
        esac
        sleep 0.25
        _i=$((_i + 1))
    done
    case "$_body" in
        OPNRS_RELAYD_A|OPNRS_RELAYD_B)
            pass "HTTP request through relayd port $_port reached backend ($_body)"
            ;;
        *)
            fail "HTTP request through relayd port $_port failed (got '$_body')"
            ;;
    esac
}

wait_relay 18082
wait_relay 18085
wait_relay 18086
wait_relay 18087
wait_relay 18088

hosts_out=""
i=0
while [ "$i" -lt 60 ]; do
    hosts_out=$(relayctl show hosts 2>&1 || true)
    if printf '%s\n' "$hosts_out" | grep -E '127\.0\.0\.1.*(up|active)' >/dev/null 2>&1 \
        && printf '%s\n' "$hosts_out" | grep -E '127\.0\.0\.2.*(up|active)' >/dev/null 2>&1; then
        break
    fi
    sleep 0.25
    i=$((i + 1))
done
assert_contains "$hosts_out" '127.0.0.1' "relayctl show hosts lists loopback backend 127.0.0.1"
assert_contains "$hosts_out" '127.0.0.2' "relayctl show hosts lists loopback backend 127.0.0.2"
if printf '%s\n' "$hosts_out" | grep -E '127\.0\.0\.1.*(up|active)' >/dev/null 2>&1 \
    && printf '%s\n' "$hosts_out" | grep -E '127\.0\.0\.2.*(up|active)' >/dev/null 2>&1; then
    pass "relayctl reports both loopback backends healthy (up)"
else
    fail "relayctl did not report both loopback backends up: $hosts_out"
fi

# Round-robin spreads across both backends in the single table.
rr_seen=""
i=0
while [ "$i" -lt 8 ]; do
    rr_seen="$rr_seen$(relay_get 18082)"
    i=$((i + 1))
done
case "$rr_seen" in *OPNRS_RELAYD_A*) : ;; *) fail "roundrobin never selected backend A: $rr_seen" ;; esac
case "$rr_seen" in *OPNRS_RELAYD_B*) : ;; *) fail "roundrobin never selected backend B: $rr_seen" ;; esac
pass "roundrobin distributed requests across both backends"

# Random should reach both backends over several requests.
rand_seen=""
i=0
while [ "$i" -lt 32 ]; do
    rand_seen="$rand_seen$(relay_get 18088)"
    case "$rand_seen" in
        *OPNRS_RELAYD_A*)
            case "$rand_seen" in *OPNRS_RELAYD_B*) break ;; esac
            ;;
    esac
    i=$((i + 1))
done
case "$rand_seen" in *OPNRS_RELAYD_A*) : ;; *) fail "random never selected backend A: $rand_seen" ;; esac
case "$rand_seen" in *OPNRS_RELAYD_B*) : ;; *) fail "random never selected backend B: $rand_seen" ;; esac
pass "random distributed requests across both backends"

# Hash, loadbalance and source-hash are deterministic for a fixed client and
# fixed relay listener. Verify consistent responses (and successful traffic).
check_deterministic() {
    _port="$1"
    _label="$2"
    _first=$(relay_get "$_port")
    case "$_first" in
        OPNRS_RELAYD_A|OPNRS_RELAYD_B) : ;;
        *) fail "$_label first request failed: '$_first'" ;;
    esac
    _i=0
    while [ "$_i" -lt 4 ]; do
        _next=$(relay_get "$_port")
        [ "$_next" = "$_first" ] || fail "$_label changed backend for same client: '$_first' -> '$_next'"
        _i=$((_i + 1))
    done
    pass "$_label kept a consistent backend for the same client ($_first)"
}

check_deterministic 18085 "hash"
check_deterministic 18086 "loadbalance"
check_deterministic 18087 "source-hash"

summary=$(relayctl show summary 2>&1 || true)
for name in rrweb hashweb lbweb srcweb randweb; do
    assert_contains "$summary" "$name" "relayctl show summary lists relay $name"
done
pass "relayd live full apply/algorithm test complete"
