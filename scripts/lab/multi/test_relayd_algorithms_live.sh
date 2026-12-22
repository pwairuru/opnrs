#!/bin/sh
# Multi-VM live relayd algorithm test: gateway relayd listens on WAN
# 192.168.100.144 for five algorithm ports and forwards HTTP to two real DMZ
# HTTP backends on the client VM (10.20.0.10:80 and 10.20.0.11:80), with
# health checks and relayctl status, probed with real curl from the peer.
. "$(dirname "$0")/lib.sh"

GATEWAY_BACKED_UP=0
CLIENT_BACKED_UP=0

cleanup() {
    if [ "$GATEWAY_BACKED_UP" = 1 ]; then
        restore_system >/dev/null 2>&1 || true
    fi
    if [ "$CLIENT_BACKED_UP" = 1 ]; then
        remote_sh "$MULTI_CLIENT" <<'EOF' >/dev/null 2>&1 || true
rm -f /tmp/opnrs-multi-relayd-*.out 2>/dev/null || true
EOF
        remote_restore "$MULTI_CLIENT" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT INT TERM

need_root
backup_system
GATEWAY_BACKED_UP=1
CLEANUP_SERVICES="relayd"
CLEANUP_IFACES=""
remote_backup "$MULTI_CLIENT"
CLIENT_BACKED_UP=1

remote_sh "$MULTI_CLIENT" <<'EOF'
set -eu
. /tmp/opnrs-multi-remote.sh
if ! ifconfig em2 | grep -q 'inet 10\.20\.0\.11 '; then
    ifconfig em2 inet 10.20.0.11/24 alias
fi
start_bg http80a 'while true; do printf "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nOPNRS_ALGO_A" | nc -N -l 10.20.0.10 80 || true; done'
start_bg http80b 'while true; do printf "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nOPNRS_ALGO_B" | nc -N -l 10.20.0.11 80 || true; done'
i=0
while [ "$i" -lt 40 ]; do
    if nc -z -w 1 10.20.0.10 80 2>/dev/null && nc -z -w 1 10.20.0.11 80 2>/dev/null; then exit 0; fi
    sleep 0.25
    i=$((i + 1))
done
exit 1
EOF
pass "client DMZ HTTP backends listening on 10.20.0.10:80 and 10.20.0.11:80"

CONFIG="$STATE_DIR/relayd_algorithms_live.toml"
{
cat <<'EOF'
# Baseline management rules and per-port relayd WAN ingress rules.
[[firewall.rules]]
id = "multi-ssh"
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
label = "multi-ssh"
description = "keep lab management SSH reachable"

[[firewall.rules]]
id = "multi-out"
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
label = "multi-out"
description = "allow gateway outbound management traffic"
EOF
for port in 18082 18083 18084 18085 18086; do
cat <<EOF

[[firewall.rules]]
id = "relayd-wan-in-$port"
enabled = true
action = "pass"
direction = "in"
interface = "em0"
family = "inet"
protocol = "tcp"
source = { address = { type = "any" }, port = { type = "any" } }
destination = { address = { type = "host", value = "@MULTI_GW@" }, port = { type = "port", value = $port } }
state = "keep"
quick = true
label = "relayd-wan-in-$port"
description = "allow external HTTP requests to relayd listener port $port"
EOF
done
cat <<'EOF'

[[firewall.rules]]
id = "relayd-dmz-out-a"
enabled = true
action = "pass"
direction = "out"
interface = "em2"
family = "inet"
protocol = "tcp"
source = { address = { type = "any" }, port = { type = "any" } }
destination = { address = { type = "host", value = "10.20.0.10" }, port = { type = "port", value = 80 } }
state = "keep"
quick = true
label = "relayd-dmz-out-a"
description = "allow relayd to reach DMZ HTTP backend A"

[[firewall.rules]]
id = "relayd-dmz-out-b"
enabled = true
action = "pass"
direction = "out"
interface = "em2"
family = "inet"
protocol = "tcp"
source = { address = { type = "any" }, port = { type = "any" } }
destination = { address = { type = "host", value = "10.20.0.11" }, port = { type = "port", value = 80 } }
state = "keep"
quick = true
label = "relayd-dmz-out-b"
description = "allow relayd to reach DMZ HTTP backend B"

[[firewall.rules]]
id = "relayd-dmz-in-a"
enabled = true
action = "pass"
direction = "in"
interface = "em2"
family = "inet"
protocol = "tcp"
source = { address = { type = "host", value = "10.20.0.10" }, port = { type = "port", value = 80 } }
destination = { address = { type = "any" }, port = { type = "any" } }
state = "keep"
quick = true
label = "relayd-dmz-in-a"
description = "allow DMZ HTTP backend A replies to relayd"

[[firewall.rules]]
id = "relayd-dmz-in-b"
enabled = true
action = "pass"
direction = "in"
interface = "em2"
family = "inet"
protocol = "tcp"
source = { address = { type = "host", value = "10.20.0.11" }, port = { type = "port", value = 80 } }
destination = { address = { type = "any" }, port = { type = "any" } }
state = "keep"
quick = true
label = "relayd-dmz-in-b"
description = "allow DMZ HTTP backend B replies to relayd"

[[network.interfaces]]
name = "em1"
enabled = true
ipv4 = { mode = "static", address = "10.10.0.1", subnet_bits = 24 }
ipv6 = { mode = "none" }

[[network.interfaces]]
name = "em2"
enabled = true
ipv4 = { mode = "static", address = "10.20.0.1", subnet_bits = 24 }
ipv6 = { mode = "none" }

[[network.interfaces]]
name = "em3"
enabled = true
ipv4 = { mode = "static", address = "10.30.0.1", subnet_bits = 24 }
ipv6 = { mode = "none" }

[relayd]
enabled = true
timeout_ms = 500
interval_secs = 10
prefork = 3
log_level = "verbose"

[[relayd.relays]]
name = "rrweb"
listen_address = "@MULTI_GW@"
listen_port = 18082
protocol = "http"
mode = "roundrobin"
check = { type = "http", path = "/", expect = { code = 200 } }
backends = [
    { address = "10.20.0.10", port = 80 },
    { address = "10.20.0.11", port = 80 },
]

[[relayd.relays]]
name = "hashweb"
listen_address = "@MULTI_GW@"
listen_port = 18083
protocol = "http"
mode = "hash"
mode_key = "0x000102030405060708090a0b0c0d0e0f"
check = { type = "tcp" }
backends = [
    { address = "10.20.0.10", port = 80 },
    { address = "10.20.0.11", port = 80 },
]

[[relayd.relays]]
name = "lbweb"
listen_address = "@MULTI_GW@"
listen_port = 18084
protocol = "http"
mode = "loadbalance"
mode_key = "sessid"
backends = [
    { address = "10.20.0.10", port = 80 },
    { address = "10.20.0.11", port = 80 },
]

[[relayd.relays]]
name = "srcweb"
listen_address = "@MULTI_GW@"
listen_port = 18085
protocol = "http"
mode = "source-hash"
mode_key = "client-source"
backends = [
    { address = "10.20.0.10", port = 80 },
    { address = "10.20.0.11", port = 80 },
]

[[relayd.relays]]
name = "randweb"
listen_address = "@MULTI_GW@"
listen_port = 18086
protocol = "http"
mode = "random"
backends = [
    { address = "10.20.0.10", port = 80 },
    { address = "10.20.0.11", port = 80 },
]
EOF
} | sed "s/@MULTI_GW@/$MULTI_GW/g" > "$CONFIG"

[ -x "$OPNRSD" ] || fail "opnrsd binary not found/executable: $OPNRSD"
mkdir -p /etc/opnrs
chmod 700 /etc/opnrs
install_fixture_config "$CONFIG" /etc/opnrs/config.toml
if "$OPNRSD" apply > "$LOG_DIR/$TEST_NAME.apply.json" 2> "$LOG_DIR/$TEST_NAME.apply.err"; then
    grep -q '"applied": true' "$LOG_DIR/$TEST_NAME.apply.json" \
        || { cat "$LOG_DIR/$TEST_NAME.apply.json" >&2; fail "apply report did not say applied=true"; }
    log "opnrsd apply (generated relayd_algorithms_live.toml) succeeded"
else
    cat "$LOG_DIR/$TEST_NAME.apply.err" >&2 || true
    cat "$LOG_DIR/$TEST_NAME.apply.json" >&2 || true
    fail "opnrsd apply failed for generated relayd_algorithms_live.toml"
fi

assert_running relayd
conf=$(cat /etc/opnrs/relayd.conf)
assert_contains "$conf" "listen on $MULTI_GW port 18082" "relayd.conf listens on gateway WAN port 18082"
assert_contains "$conf" 'table <opnrs_rrweb_80> { 10.20.0.10, 10.20.0.11 }' "relayd.conf groups both DMZ backends into one table"
assert_contains "$conf" 'forward to <opnrs_rrweb_80> port 80 mode roundrobin check http "/" code 200' "relayd.conf forwards to DMZ backends with HTTP health check"
assert_contains "$conf" 'forward to <opnrs_hashweb_80> port 80 mode hash 0x000102030405060708090a0b0c0d0e0f check tcp' "relayd.conf renders hash mode"
assert_contains "$conf" 'forward to <opnrs_lbweb_80> port 80 mode loadbalance "sessid"' "relayd.conf renders loadbalance mode"
assert_contains "$conf" 'forward to <opnrs_srcweb_80> port 80 mode source-hash "client-source"' "relayd.conf renders source-hash mode"
assert_contains "$conf" 'forward to <opnrs_randweb_80> port 80 mode random' "relayd.conf renders random mode"
assert_contains "$(cat /etc/rc.conf.local)" 'relayd_flags="-f /etc/opnrs/relayd.conf"' "rc.conf.local starts relayd with generated config"

if relayd -n -f /etc/opnrs/relayd.conf > "$LOG_DIR/$TEST_NAME.relayd-n.out" 2>&1; then
    pass "relayd -n -f accepted generated relayd.conf"
else
    cat "$LOG_DIR/$TEST_NAME.relayd-n.out" >&2 || true
    fail "relayd -n -f rejected generated relayd.conf"
fi

relay_peer_get() {
    _port="$1"
    remote_sh "$MULTI_PEER" <<EOF 2>/dev/null || true
curl -sS -m 5 http://${MULTI_GW}:${_port}/ 2>/dev/null || true
EOF
}

wait_relay() {
    _port="$1"
    _body=""
    _i=0
    while [ "$_i" -lt 60 ]; do
        _body=$(relay_peer_get "$_port")
        case "$_body" in
            OPNRS_ALGO_A|OPNRS_ALGO_B) break ;;
        esac
        sleep 0.5
        _i=$((_i + 1))
    done
    case "$_body" in
        OPNRS_ALGO_A|OPNRS_ALGO_B)
            pass "peer curl through gateway relayd port $_port reached DMZ backend ($_body)"
            ;;
        *)
            fail "peer curl through gateway relayd port $_port failed (got '$_body')"
            ;;
    esac
}

wait_relay 18082
wait_relay 18083
wait_relay 18084
wait_relay 18085
wait_relay 18086

hosts_out=""
i=0
while [ "$i" -lt 60 ]; do
    hosts_out=$(relayctl show hosts 2>&1 || true)
    if printf '%s\n' "$hosts_out" | grep -E '10\.20\.0\.10.*(up|active)' >/dev/null 2>&1 \
        && printf '%s\n' "$hosts_out" | grep -E '10\.20\.0\.11.*(up|active)' >/dev/null 2>&1; then
        break
    fi
    sleep 0.25
    i=$((i + 1))
done
assert_contains "$hosts_out" '10.20.0.10' "relayctl show hosts lists DMZ backend 10.20.0.10"
assert_contains "$hosts_out" '10.20.0.11' "relayctl show hosts lists DMZ backend 10.20.0.11"
if printf '%s\n' "$hosts_out" | grep -E '10\.20\.0\.10.*(up|active)' >/dev/null 2>&1 \
    && printf '%s\n' "$hosts_out" | grep -E '10\.20\.0\.11.*(up|active)' >/dev/null 2>&1; then
    pass "relayctl reports both DMZ backends healthy (up) after HTTP/TCP checks"
else
    fail "relayctl did not report both DMZ backends up: $hosts_out"
fi

# Round-robin across the two DMZ backends.
rr_seen=""
i=0
while [ "$i" -lt 8 ]; do
    rr_seen="$rr_seen$(relay_peer_get 18082)"
    i=$((i + 1))
done
case "$rr_seen" in *OPNRS_ALGO_A*) : ;; *) fail "roundrobin never selected backend A: $rr_seen" ;; esac
case "$rr_seen" in *OPNRS_ALGO_B*) : ;; *) fail "roundrobin never selected backend B: $rr_seen" ;; esac
pass "roundrobin distributed peer requests across both DMZ backends"

# Random distribution over several requests.
rand_seen=""
i=0
while [ "$i" -lt 32 ]; do
    rand_seen="$rand_seen$(relay_peer_get 18086)"
    case "$rand_seen" in
        *OPNRS_ALGO_A*)
            case "$rand_seen" in *OPNRS_ALGO_B*) break ;; esac
            ;;
    esac
    i=$((i + 1))
done
case "$rand_seen" in *OPNRS_ALGO_A*) : ;; *) fail "random never selected backend A: $rand_seen" ;; esac
case "$rand_seen" in *OPNRS_ALGO_B*) : ;; *) fail "random never selected backend B: $rand_seen" ;; esac
pass "random distributed peer requests across both DMZ backends"

check_deterministic() {
    _port="$1"
    _label="$2"
    _first=$(relay_peer_get "$_port")
    case "$_first" in
        OPNRS_ALGO_A|OPNRS_ALGO_B) : ;;
        *) fail "$_label first request failed: '$_first'" ;;
    esac
    _i=0
    while [ "$_i" -lt 4 ]; do
        _next=$(relay_peer_get "$_port")
        [ "$_next" = "$_first" ] || fail "$_label changed backend for same peer source: '$_first' -> '$_next'"
        _i=$((_i + 1))
    done
    pass "$_label kept a consistent DMZ backend for the same peer source ($_first)"
}

check_deterministic 18083 "hash"
check_deterministic 18084 "loadbalance"
check_deterministic 18085 "source-hash"

summary=$(relayctl show summary 2>&1 || true)
for name in rrweb hashweb lbweb srcweb randweb; do
    assert_contains "$summary" "$name" "relayctl show summary lists relay $name"
done

pass "relayd multi-VM algorithm live test complete"
