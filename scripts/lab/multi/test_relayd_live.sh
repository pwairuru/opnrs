#!/bin/sh
# Multi-VM live relayd test: gateway relayd on WAN 192.168.100.144:8080
# forwards HTTP to a real backend on the client DMZ NIC 10.20.0.10:80, with
# HTTP health checks and relayctl status, probed with real curl from the peer.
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

apply_fixture relayd_live.toml
assert_running relayd
assert_contains "$(cat /etc/opnrs/relayd.conf)" 'listen on 192.168.100.144 port 8080' "relayd.conf listens on gateway WAN port 8080"
assert_contains "$(cat /etc/opnrs/relayd.conf)" 'table <opnrs_multiweb_80> { 10.20.0.10 }' "relayd.conf defines DMZ backend load-balancing table"
assert_contains "$(cat /etc/opnrs/relayd.conf)" 'forward to <opnrs_multiweb_80> port 80 mode roundrobin check http "/" code 200' "relayd.conf forwards to DMZ backend with HTTP health check"
assert_contains "$(cat /etc/rc.conf.local)" 'relayd_flags="-f /etc/opnrs/relayd.conf"' "rc.conf.local starts relayd with generated config"

remote_sh "$MULTI_CLIENT" <<'EOF'
set -eu
. /tmp/opnrs-multi-remote.sh
start_bg http80 'while true; do printf "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nOPNRS_MULTI_RELAYD_DMZ" | nc -N -l 80 || true; done'
i=0
while [ "$i" -lt 40 ]; do
    if nc -z -w 1 127.0.0.1 80 2>/dev/null; then exit 0; fi
    sleep 0.25
    i=$((i + 1))
done
exit 1
EOF
pass "client DMZ HTTP backend listening on 10.20.0.10:80"

curl_body=""
i=0
while [ "$i" -lt 60 ]; do
    curl_body=$(remote_sh "$MULTI_PEER" <<'EOF' 2>/dev/null || true
curl -sS -m 5 http://192.168.100.144:8080/ 2>/dev/null || true
EOF
)
    [ "$curl_body" = "OPNRS_MULTI_RELAYD_DMZ" ] && break
    sleep 0.5
    i=$((i + 1))
done
assert_eq "$curl_body" "OPNRS_MULTI_RELAYD_DMZ" "peer curl through gateway relayd reached DMZ backend on client"

help_out=$(relayctl show summary 2>&1 || true)
assert_contains "$help_out" 'multiweb' "relayctl show summary lists relay multiweb"

hosts_out=""
i=0
while [ "$i" -lt 40 ]; do
    hosts_out=$(relayctl show hosts 2>&1 || true)
    if printf '%s\n' "$hosts_out" | grep -E '10\.20\.0\.10.*(up|active)' >/dev/null 2>&1; then
        break
    fi
    sleep 0.25
    i=$((i + 1))
done
assert_contains "$hosts_out" '10.20.0.10' "relayctl show hosts lists DMZ backend 10.20.0.10"
if printf '%s\n' "$hosts_out" | grep -E '10\.20\.0\.10.*(up|active)' >/dev/null 2>&1; then
    pass "relayctl reports DMZ backend healthy (up) after HTTP health check"
else
    fail "relayctl did not report DMZ backend up: $hosts_out"
fi
pass "relayd multi-VM live test complete"
