#!/bin/sh
# Multi-VM live DHCP relay test: gateway dhcrelay on LAN em1 forwards DHCPv4
# to a temporary dhcpd server on the client DMZ NIC (10.20.0.10), and the
# client LAN NIC (dhcpleased) obtains a real lease through the relay.
. "$(dirname "$0")/lib.sh"

GATEWAY_BACKED_UP=0
CLIENT_BACKED_UP=0

cleanup() {
    if [ "$GATEWAY_BACKED_UP" = 1 ]; then
        restore_system >/dev/null 2>&1 || true
    fi
    if [ "$CLIENT_BACKED_UP" = 1 ]; then
        remote_sh "$MULTI_CLIENT" <<'EOF' >/dev/null 2>&1 || true
route -qn delete -host 10.10.0.1 10.20.0.1 2>/dev/null || true
rm -f /tmp/opnrs-multi-dhcpd.conf /tmp/opnrs-multi-dhcpd.log 2>/dev/null || true
EOF
        remote_restore "$MULTI_CLIENT" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT INT TERM

need_root
backup_system
GATEWAY_BACKED_UP=1
CLEANUP_SERVICES="dhcrelay dhcrelay6"
CLEANUP_IFACES=""
remote_backup "$MULTI_CLIENT"
CLIENT_BACKED_UP=1

# Prepare a temporary DHCP server on the client DMZ NIC.  The 10.10.0.0/24
# pool is selected by the relay giaddr 10.10.0.1; the 10.20.0.0/24 declaration
# satisfies dhcpd for its listening interface em2.
remote_sh "$MULTI_CLIENT" <<'EOF'
set -eu
if [ ! -e /var/db/dhcpd.leases ]; then
    : > /var/db/dhcpd.leases
fi
chown _dhcp:_dhcp /var/db/dhcpd.leases 2>/dev/null || chmod 666 /var/db/dhcpd.leases
cat > /tmp/opnrs-multi-dhcpd.conf <<'CONF'
authoritative;
default-lease-time 600;
max-lease-time 1200;

subnet 10.10.0.0 netmask 255.255.255.0 {
  range 10.10.0.150 10.10.0.180;
  option routers 10.10.0.1;
  option domain-name-servers 10.10.0.1;
  option domain-name "relay.test";
}

subnet 10.20.0.0 netmask 255.255.255.0 {
  range 10.20.0.200 10.20.0.201;
  option routers 10.20.0.1;
}
CONF
chmod 644 /tmp/opnrs-multi-dhcpd.conf
route -qn delete -host 10.10.0.1 10.20.0.1 2>/dev/null || true
route -n add -host 10.10.0.1 10.20.0.1
. /tmp/opnrs-multi-remote.sh
start_bg dhcpd '/usr/sbin/dhcpd -f -c /tmp/opnrs-multi-dhcpd.conf em2'
sleep 1
pgrep -f 'dhcpd.*opnrs-multi-dhcpd.conf' >/dev/null 2>&1 || { cat /tmp/opnrs-multi-remote/logs/dhcpd.log 2>/dev/null || true; exit 1; }
echo CLIENT_DHCPD_STARTED
EOF
pass "temporary dhcpd server started on client em2 (10.20.0.10)"

apply_fixture dhcrelay_live.toml
assert_running dhcrelay
assert_contains "$(cat /etc/rc.conf.local)" 'dhcrelay_flags="-o -C multi-lan -R multi-gw -i em1 10.20.0.10"' "rc.conf.local starts dhcrelay with expected flags"
if rcctl check dhcpd >/dev/null 2>&1; then
    fail "gateway dhcpd should not be running for the relay test"
fi
pass "gateway has no local dhcpd; only dhcrelay is running"
pf_rules=$(pfctl -a opnrs-filter -sr 2>&1)
assert_contains "$pf_rules" 'label "relay-server-out"' "PF filter anchor has relay-to-server rule"
assert_contains "$pf_rules" 'label "relay-server-in"' "PF filter anchor has server-reply-to-relay rule"

ensure_client_lan_lease
last_octet=$(printf '%s' "$CLIENT_LAN_IP" | awk -F. '{print $4}')
if [ "$last_octet" -lt 150 ] || [ "$last_octet" -gt 180 ]; then
    fail "client lease $CLIENT_LAN_IP is outside relayed pool 10.10.0.150-180"
fi
pass "client lease $CLIENT_LAN_IP belongs to the remote dhcpd pool served through dhcrelay"

# Remove the temporary route before renewing so the DHCP-selected router can
# be installed as the default route without a shadowing host route.
remote_sh "$MULTI_CLIENT" <<'EOF' || true
route -qn delete -host 10.10.0.1 10.20.0.1 >/dev/null 2>&1 || true
dhcpleasectl -w 15 em1 2>&1 || true
EOF

if ! lease_check=$(remote_sh "$MULTI_CLIENT" "$CLIENT_LAN_IP" <<'EOF'
set -eu
ip="$1"
# Remove the temporary route used only for the DHCP server unicast reply to giaddr.
route -qn delete -host 10.10.0.1 10.20.0.1 >/dev/null 2>&1 || true
ifconfig em1 | grep -qF "inet $ip " || { echo "missing inet $ip"; exit 1; }
i=0
while [ "$i" -lt 40 ]; do
    route -n show -inet | awk '$1 == "default" {print $2}' | grep -qx '10.10.0.1' && break
    sleep 0.25
    i=$((i + 1))
done
route -n show -inet | awk '$1 == "default" {print $2}' | grep -qx '10.10.0.1' || { echo "missing default route 10.10.0.1"; route -n show -inet; exit 1; }
i=0
while [ "$i" -lt 40 ]; do
    [ -s /var/db/dhcpd.leases ] && grep -q "lease $ip" /var/db/dhcpd.leases && break
    sleep 0.25
    i=$((i + 1))
done
[ -s /var/db/dhcpd.leases ] || { echo "missing server lease file"; exit 1; }
grep -q "lease $ip" /var/db/dhcpd.leases || { echo "server lease file does not list $ip"; exit 1; }
echo RELAY_LEASE_OK
EOF
); then
    log "remote lease check output: $lease_check"
    fail "client remote lease check failed"
fi
assert_contains "$lease_check" 'RELAY_LEASE_OK' "client received lease from remote server and recorded default route"

pass "DHCP relay live test complete (client dhcpleased through gateway dhcrelay to DMZ dhcpd)"
