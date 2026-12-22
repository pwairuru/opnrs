#!/bin/sh
# Multi-VM live data-plane test: DHCP lease on LAN, client to gateway LAN,
# WAN to DMZ port-forward, outbound NAT/SNAT, and LAN/DMZ isolation.
. "$(dirname "$0")/lib.sh"

GATEWAY_BACKED_UP=0
CLIENT_BACKED_UP=0
PEER_PROBE_STARTED=0

cleanup() {
    if [ "$GATEWAY_BACKED_UP" = 1 ]; then
        restore_system >/dev/null 2>&1 || true
    fi
    if [ "$CLIENT_BACKED_UP" = 1 ]; then
        remote_sh "$MULTI_CLIENT" <<'EOF' >/dev/null 2>&1 || true
route -qn delete -host 192.168.100.142 10.10.0.1 2>/dev/null || true
route -qn delete -host 192.168.100.142 10.20.0.1 2>/dev/null || true
route -qn delete -host 10.20.0.1 10.10.0.1 2>/dev/null || true
rm -f /tmp/opnrs-multi-iso-ping.out /tmp/opnrs-multi-*.log 2>/dev/null || true
EOF
        remote_restore "$MULTI_CLIENT" >/dev/null 2>&1 || true
    fi
    if [ "$PEER_PROBE_STARTED" = 1 ]; then
        if [ -f /tmp/opnrs-multi-snat.pid ]; then
            kill "$(cat /tmp/opnrs-multi-snat.pid)" 2>/dev/null || true
        fi
        pkill -f 'tcpdump.*18080' 2>/dev/null || true
        rm -f /tmp/opnrs-multi-snat.log /tmp/opnrs-multi-snat.pid 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

need_root
backup_system
GATEWAY_BACKED_UP=1
CLEANUP_SERVICES="dhcpd"
CLEANUP_IFACES=""
remote_backup "$MULTI_CLIENT"
CLIENT_BACKED_UP=1

apply_fixture pf_nat_lan_dmz.toml
assert_running dhcpd
assert_contains "$(cat /etc/opnrs/dhcpd.conf)" 'range 10.10.0.100 10.10.0.200' "dhcpd config rendered the LAN pool"
assert_contains "$(cat /etc/opnrs/dhcpd.conf)" 'option routers 10.10.0.1' "dhcpd config advertises the gateway router"
assert_contains "$(cat /etc/rc.conf.local)" 'dhcpd_flags="-c /etc/opnrs/dhcpd.conf"' "rc.conf.local starts dhcpd with generated config"

ensure_client_lan_lease
lease_check=$(remote_sh "$MULTI_CLIENT" "$CLIENT_LAN_IP" <<'EOF'
set -eu
ip="$1"
ifconfig em1 | grep -qF "inet $ip " || { echo "missing inet $ip"; exit 1; }
route -n show -inet | awk '$1 == "default" {print $2}' | grep -qx '10.10.0.1' || { echo "missing default route 10.10.0.1"; exit 1; }
[ -s /var/db/dhcpleased/em1 ] || { echo "missing dhcpleased lease file"; exit 1; }
i=0
while [ "$i" -lt 20 ]; do
    if grep -q '10.10.0.1' /etc/resolv.conf 2>/dev/null; then break; fi
    sleep 0.25
    i=$((i + 1))
done
grep -q '10.10.0.1' /etc/resolv.conf || { echo "resolv.conf missing 10.10.0.1"; exit 1; }
echo CLIENT_LEASE_OK
EOF
)
assert_contains "$lease_check" 'CLIENT_LEASE_OK' "client lease, default route, lease file and resolver use gateway options"

gw_lease=""
i=0
while [ "$i" -lt 20 ]; do
    if [ -f /var/db/dhcpd.leases ] && grep -Eq 'lease 10\.10\.0\.[0-9]+' /var/db/dhcpd.leases; then
        gw_lease=$(grep -E 'lease 10\.10\.0\.[0-9]+' /var/db/dhcpd.leases | head -1)
        break
    fi
    sleep 0.25
    i=$((i + 1))
done
[ -n "$gw_lease" ] || fail "gateway dhcpd.leases has no active 10.10.0.x lease"
pass "gateway dhcpd.leases recorded lease: $gw_lease"

ping_out=$(remote_sh "$MULTI_CLIENT" <<'EOF'
ping -c 2 -w 1 10.10.0.1 2>&1
EOF
) || true
assert_contains "$ping_out" '0.0% packet loss' "client can ping gateway LAN address 10.10.0.1"

# Start HTTP backend on client DMZ em2 (10.20.0.10:80).
remote_sh "$MULTI_CLIENT" <<'EOF'
set -eu
. /tmp/opnrs-multi-remote.sh
start_bg http80 'while true; do printf "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nOPNRS_MULTI_DMZ_HTTP" | nc -N -l 80 || true; done'
i=0
while [ "$i" -lt 40 ]; do
    if nc -z -w 1 127.0.0.1 80 2>/dev/null; then exit 0; fi
    sleep 0.25
    i=$((i + 1))
done
exit 1
EOF
pass "client DMZ HTTP server listening on 10.20.0.10:80"

nat_rules=$(pfctl -a opnrs-nat -sr 2>&1)
assert_contains "$nat_rules" 'rdr-to 10.20.0.10 port 80' "PF NAT anchor has WAN to DMZ rdr-to rule"
assert_contains "$nat_rules" 'nat-to (em0)' "PF NAT anchor has outbound nat-to em0 rule"
filter_rules=$(pfctl -a opnrs-filter -sr 2>&1)
assert_contains "$filter_rules" 'to 10.20.0.10 port = 80' "PF filter anchor has translated port-forward pass rule"
assert_contains "$filter_rules" 'label "multi-wan-dmz-http"' "PF filter anchor has labeled port-forward rule"
assert_contains "$filter_rules" 'label "multi-lan-dmz-block"' "PF filter anchor has LAN to DMZ block rule"

# The DMZ server VM also has a management NIC in 192.168.100.0/24, so force
# its reply to the WAN probe peer through the gateway DMZ interface instead
# of the directly connected management subnet.
remote_sh "$MULTI_CLIENT" <<'EOF'
set -eu
route -qn delete -host 192.168.100.142 10.20.0.1 2>/dev/null || true
arp -d 192.168.100.142 >/dev/null 2>&1 || true
route -n add -host 192.168.100.142 10.20.0.1
EOF
pf_out=$(remote_sh "$MULTI_PEER" <<'EOF'
curl -sS -m 10 http://192.168.100.144:8080/ 2>&1
EOF
) || { log "peer request output: $pf_out"; fail "peer HTTP request to WAN port 8080 failed"; }
remote_sh "$MULTI_CLIENT" <<'EOF' >/dev/null 2>&1 || true
route -qn delete -host 192.168.100.142 10.20.0.1 2>/dev/null || true
EOF
assert_contains "$pf_out" 'OPNRS_MULTI_DMZ_HTTP' "WAN port-forward from peer reached DMZ HTTP server on client"

# Outbound NAT/SNAT: peer captures the source address of a connection from the
# client forced through the gateway with a temporary host route.
PEER_PROBE_STARTED=1
rm -f /tmp/opnrs-multi-snat.log /tmp/opnrs-multi-snat.pid
nohup tcpdump -n -l -i em0 -c 1 tcp dst port 18080 > /tmp/opnrs-multi-snat.log 2>&1 &
echo $! > /tmp/opnrs-multi-snat.pid
sleep 0.5
remote_sh "$MULTI_CLIENT" <<'EOF'
set -eu
route -qn delete -host 192.168.100.142 10.10.0.1 2>/dev/null || true
route -qn delete -host 192.168.100.142 10.20.0.1 2>/dev/null || true
arp -d 192.168.100.142 >/dev/null 2>&1 || true
route -n add -host 192.168.100.142 10.10.0.1
trap 'route -qn delete -host 192.168.100.142 10.10.0.1 >/dev/null 2>&1 || true' EXIT
nc -w 2 192.168.100.142 18080 >/dev/null 2>&1 || true
sleep 0.5
route -qn delete -host 192.168.100.142 10.10.0.1 >/dev/null 2>&1 || true
trap - EXIT
echo SNAT_PROBE_SENT
EOF
snat_log=""
i=0
while [ "$i" -lt 20 ]; do
    snat_log=$(cat /tmp/opnrs-multi-snat.log 2>/dev/null || true)
    case "$snat_log" in
        *192.168.100.144*) break ;;
    esac
    sleep 0.5
    i=$((i + 1))
done
if ! printf '%s' "$snat_log" | grep -qF -- '192.168.100.144'; then
    log "SNAT tcpdump output: [${snat_log}]"
fi
assert_contains "$snat_log" '192.168.100.144' "outbound NAT translated client traffic to gateway WAN address before forwarding to peer"
if [ -f /tmp/opnrs-multi-snat.pid ]; then kill "$(cat /tmp/opnrs-multi-snat.pid)" 2>/dev/null || true; fi
pkill -f 'tcpdump.*18080' 2>/dev/null || true
rm -f /tmp/opnrs-multi-snat.log /tmp/opnrs-multi-snat.pid
PEER_PROBE_STARTED=0

# LAN/DMZ isolation: force a destination in 10.20.0.0/24 out em1 (via the
# gateway) using a temporary host route to the gateway's own DMZ address and
# verify the labeled block rule drops it and increments its packet counter.
before_packets=$(pf_label_packets multi-lan-dmz-block || true)
before_packets="${before_packets:-0}"
iso_out=$(remote_sh "$MULTI_CLIENT" <<'EOF'
route -qn delete -host 10.20.0.1 10.10.0.1 2>/dev/null || true
arp -d 10.20.0.1 >/dev/null 2>&1 || true
route -n add -host 10.20.0.1 10.10.0.1
trap 'route -qn delete -host 10.20.0.1 10.10.0.1 >/dev/null 2>&1 || true' EXIT
gw=$(route -n get 10.20.0.1 2>/dev/null | awk '/gateway:/ {print $2; exit}')
printf 'next-hop=%s\n' "$gw"
ping -c 2 -w 1 10.20.0.1 2>&1 || true
route -qn delete -host 10.20.0.1 10.10.0.1 >/dev/null 2>&1 || true
trap - EXIT
EOF
)
if ! printf '%s' "$iso_out" | grep -qF -- 'next-hop=10.10.0.1'; then
    log "isolation probe output: $iso_out"
fi
assert_contains "$iso_out" 'next-hop=10.10.0.1' "isolation probe routed 10.20.0.1 via the LAN gateway address"
if printf '%s' "$iso_out" | grep -qF ' 0.0% packet loss'; then
    log "isolation probe output: $iso_out"
    fail "LAN client reached gateway DMZ address directly despite isolation rule"
fi
pass "LAN client ping to 10.20.0.1 via em1 was dropped"
after_packets=$(pf_label_packets multi-lan-dmz-block || true)
after_packets="${after_packets:-0}"
if [ "$after_packets" -gt "$before_packets" ]; then
    pass "PF LAN/DMZ block label packet counter increased ($before_packets -> $after_packets)"
else
    fail "PF LAN/DMZ block label packet counter did not increase (before=$before_packets after=$after_packets)"
fi

pass "pf NAT LAN/DMZ multi-VM live test complete"
