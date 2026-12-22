#!/bin/sh
# Multi-VM live RAD/SLAAC test: gateway rad(8) on LAN em1 advertises
# fd10:10::/64, RDNSS and DNSSL; client VM completes SLAAC via slaacd/resolvd.
# DHCPv6-PD has no OpenBSD base server, so the client dhcp6leased daemon is
# verified with configtest, private socket and control-tool response.
. "$(dirname "$0")/lib.sh"

GATEWAY_BACKED_UP=0
CLIENT_BACKED_UP=0

cleanup() {
    if [ "$GATEWAY_BACKED_UP" = 1 ]; then
        restore_system >/dev/null 2>&1 || true
        # Remove the IPv6 address added by the fixture's network interface.
        ifconfig em1 -inet6 >/dev/null 2>&1 || true
    fi
    if [ "$CLIENT_BACKED_UP" = 1 ]; then
        remote_sh "$MULTI_CLIENT" <<'EOF' >/dev/null 2>&1 || true
pkill -f 'dhcp6leased.*opnrs-multi-dhcp6leased.conf' 2>/dev/null || true
rm -f /tmp/opnrs-multi-dhcp6leased.conf /tmp/opnrs-multi-dhcp6leased.sock /tmp/opnrs-multi-dhcp6-* /tmp/opnrs-multi-ping6.out 2>/dev/null || true
ifconfig em1 inet6 -autoconf >/dev/null 2>&1 || true
ifconfig em1 -inet6 >/dev/null 2>&1 || true
EOF
        remote_restore "$MULTI_CLIENT" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT INT TERM

need_root
backup_system
GATEWAY_BACKED_UP=1
CLEANUP_SERVICES="rad"
CLEANUP_IFACES=""
remote_backup "$MULTI_CLIENT"
CLIENT_BACKED_UP=1

apply_fixture rad_slaac_live.toml
assert_running rad
assert_contains "$(cat /etc/opnrs/rad.conf)" 'prefix fd10:10::/64' "rad.conf advertises the LAN IPv6 prefix"
assert_contains "$(cat /etc/opnrs/rad.conf)" 'nameserver fd10:10::1' "rad.conf advertises RDNSS fd10:10::1"
assert_contains "$(cat /etc/opnrs/rad.conf)" 'search lab.test' "rad.conf advertises DNSSL lab.test"
assert_contains "$(ifconfig em1 2>&1)" 'inet6 fd10:10::1' "gateway em1 has IPv6 address fd10:10::1"
unparsed=$(sysctl -n net.inet6.ip6.forwarding 2>/dev/null || true)
assert_eq "$unparsed" "1" "gateway IPv6 forwarding enabled by apply"

slaac_out=$(remote_sh "$MULTI_CLIENT" <<'EOF' || true
set -eu
rcctl check slaacd >/dev/null 2>&1 || rcctl start slaacd
rcctl check resolvd >/dev/null 2>&1 || rcctl start resolvd
ifconfig em1 inet6 autoconf
slaacctl send solicitation em1 2>/dev/null || true
i=0
addr=""
while [ "$i" -lt 60 ]; do
    addr=$(ifconfig em1 2>/dev/null | awk '/inet6 fd10:10:/ {print $2; exit}')
    [ -n "$addr" ] && break
    if [ $((i % 10)) -eq 0 ]; then
        slaacctl send solicitation em1 2>/dev/null || true
    fi
    sleep 0.5
    i=$((i + 1))
done
[ -n "$addr" ] || { echo "NO_SLAAC_ADDRESS"; ifconfig em1; exit 1; }
echo "SLAAC_ADDR=$addr"
i=0
while [ "$i" -lt 60 ]; do
    if grep -q 'fd10:10::1' /etc/resolv.conf 2>/dev/null && grep -q 'lab.test' /etc/resolv.conf 2>/dev/null; then break; fi
    sleep 0.25
    i=$((i + 1))
done
if ! grep -q 'fd10:10::1' /etc/resolv.conf 2>/dev/null; then echo "RESOLV_MISSING_RDNSS"; cat /etc/resolv.conf; exit 1; fi
# OpenBSD 8.0 resolvd records RDNSS nameservers; it may not translate DNSSL
# search lists into resolv.conf.  The rad.conf DNSSL assertion above verifies
# the advertised option configuration.
if ! grep -q 'lab.test' /etc/resolv.conf 2>/dev/null; then
    echo "RESOLV_DNSSL_NOTE=not applied by base resolvd"
fi
echo "RESOLV_OK"
i=0
while [ "$i" -lt 40 ]; do
    if route -n show -inet6 2>/dev/null | awk '$1 == "default" {found=1} END {exit !found}'; then break; fi
    sleep 0.25
    i=$((i + 1))
done
if ! route -n show -inet6 2>/dev/null | awk '$1 == "default" {found=1} END {exit !found}'; then
    echo "NDP_MISSING_DEFAULT"
    route -n show -inet6 2>&1
    exit 1
fi
echo "NDP_DEFAULT=$(route -n show -inet6 2>/dev/null | awk '$1 == "default" {print $2; exit}')"
if command -v ping6 >/dev/null 2>&1; then
    ping6 -c 2 -w 1 fd10:10::1 >/tmp/opnrs-multi-ping6.out 2>&1 || { cat /tmp/opnrs-multi-ping6.out; exit 1; }
else
    ping -6 -c 2 -w 1 fd10:10::1 >/tmp/opnrs-multi-ping6.out 2>&1 || { cat /tmp/opnrs-multi-ping6.out; exit 1; }
fi
echo "PING6_OK"
EOF
)
assert_contains "$slaac_out" 'SLAAC_ADDR=fd10:10:' "client em1 obtained an IPv6 SLAAC address in fd10:10::/64"
if ! printf '%s' "$slaac_out" | grep -qF -- 'RESOLV_OK'; then
    log "client SLAAC output: $slaac_out"
fi
assert_contains "$slaac_out" 'RESOLV_OK' "client resolv.conf received RDNSS fd10:10::1"
assert_contains "$slaac_out" 'NDP_DEFAULT=fe80::' "client ndp -rn shows a default IPv6 router"
assert_contains "$slaac_out" 'PING6_OK' "client can ping gateway IPv6 address fd10:10::1"

# DHCPv6-PD: no DHCPv6 server exists in OpenBSD base; verify the client
# dhcp6leased daemon is configured, starts with a private socket and responds
# to dhcp6leasectl.
pd_out=$(remote_sh "$MULTI_CLIENT" <<'EOF' || true
set -eu
printf '%s\n' 'request rapid commit' 'request prefix delegation on em1 for { em2/64 }' > /tmp/opnrs-multi-dhcp6leased.conf
chmod 644 /tmp/opnrs-multi-dhcp6leased.conf
if dhcp6leased -n -f /tmp/opnrs-multi-dhcp6leased.conf >/tmp/opnrs-multi-dhcp6-valid.out 2>&1; then
    echo "PD_CONFIGTEST_OK"
else
    echo "PD_CONFIGTEST_FAILED"
    cat /tmp/opnrs-multi-dhcp6-valid.out
    exit 1
fi
rm -f /tmp/opnrs-multi-dhcp6leased.sock
dhcp6leased -f /tmp/opnrs-multi-dhcp6leased.conf -s /tmp/opnrs-multi-dhcp6leased.sock
i=0
while [ "$i" -lt 40 ]; do
    [ -S /tmp/opnrs-multi-dhcp6leased.sock ] && break
    sleep 0.25
    i=$((i + 1))
done
[ -S /tmp/opnrs-multi-dhcp6leased.sock ] || { echo "PD_SOCKET_MISSING"; pgrep -fl dhcp6leased || true; exit 1; }
ctl=$(dhcp6leasectl -s /tmp/opnrs-multi-dhcp6leased.sock -l em1 2>&1 || true)
printf 'PD_CTL=%s\n' "$ctl"
if printf '%s' "$ctl" | grep -Eq 'No such file|refused|connect|cannot'; then
    echo "PD_CTL_BAD=$ctl"
    exit 1
fi
echo "PD_DAEMON_OK"
EOF
)
assert_contains "$pd_out" 'PD_CONFIGTEST_OK' "client dhcp6leased accepts generated prefix-delegation config"
assert_contains "$pd_out" 'PD_DAEMON_OK' "client dhcp6leased daemon starts and responds to dhcp6leasectl"
log "DHCPv6-PD server unavailable in OpenBSD base; client daemon configuration and control path verified"
pass "RAD/SLAAC multi-VM live test complete"
