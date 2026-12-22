#!/bin/sh
# Live advanced Unbound (blocklist, DNS64, TLS config check, DHCP lease DNS)
# and advanced dhcpd options (domain-search, next-server, boot-file, TFTP).
. "$(dirname "$0")/lib.sh"
cleanup() {
    [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null || true
    restore_system
}
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="unbound dhcpd"
need_cmd dig
CLEANUP_IFACES="vether0"
create_vether vether0
ifconfig vether0 inet 10.250.0.1/24 up
mkdir -p /var/db
cat > /var/db/dhcpd.leases <<'LEASES'
lease 10.250.0.50 {
  starts 4 2026/12/17 00:00:00;
  ends 4 2026/12/17 01:00:00;
  hardware ethernet aa:bb:cc:dd:ee:50;
  client-hostname "leasedhost";
  binding state active;
}
LEASES
apply_fixture dns_advanced.toml
assert_running unbound
sleep 1
conf=$(cat /etc/opnrs/unbound.conf)
assert_contains "$conf" 'include: "/etc/opnrs/unbound-blocklist.conf"' "unbound includes generated blocklist"
assert_contains "$conf" 'include: "/etc/opnrs/unbound-leases.conf"' "unbound includes generated lease records"
assert_contains "$conf" 'dns64-prefix: 64:ff9b::/96' "unbound config has DNS64 prefix"
assert_contains "$(cat /etc/opnrs/unbound-blocklist.conf)" 'ads.live.test.' "blocklist file contains blocked zone"
blocked=$(dig @127.0.0.1 -p 15353 ads.live.test A +time=3 +tries=1 2>&1)
assert_contains "$blocked" 'status: NXDOMAIN' "blocked domain returns NXDOMAIN"
PASS='DnsAdvanced-Passw0rd#2026'
"$OPNRSD" serve --root / --no-sandbox --listen 127.0.0.1:18092 --admin-password "$PASS" \
    > "$LOG_DIR/dns-advanced-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback 18092 40 || fail "opnrsd serve did not start"
i=0
while [ "$i" -lt 60 ]; do
    grep -q 'leasedhost' /etc/opnrs/unbound-leases.conf 2>/dev/null && break
    sleep 1
    i=$((i + 1))
done
grep -q 'leasedhost' /etc/opnrs/unbound-leases.conf || fail "DHCP lease not rendered into unbound-leases.conf"
leased=$(dig @127.0.0.1 -p 15353 leasedhost.lan A +short +time=3 +tries=2 2>&1)
assert_contains "$leased" '10.250.0.50' "Unbound resolves DHCP lease hostname from live dhcpd.leases"
kill "$SPID" 2>/dev/null || true
SPID=""
apply_fixture dhcpd_advanced.toml
assert_running dhcpd
dhcp=$(cat /etc/opnrs/dhcpd.conf)
assert_contains "$dhcp" 'option domain-search' "dhcpd.conf has domain-search"
assert_contains "$dhcp" 'next-server 10.250.0.5' "dhcpd.conf has next-server"
assert_contains "$dhcp" 'filename "pxelinux.0"' "dhcpd.conf has boot filename"
assert_contains "$dhcp" 'tftp.live' "dhcpd.conf has TFTP server"
pass "advanced DNS/DHCP live test complete"
