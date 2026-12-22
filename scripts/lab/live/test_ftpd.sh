#!/bin/sh
# Live OpenBSD ftpd(8): managed flags, PF anchor, passive port sysctl and a real
# FTP control connection.
. "$(dirname "$0")/lib.sh"
cleanup() {
    restore_system
}
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="ftpd"
need_cmd nc
need_cmd sysctl
apply_fixture ftpd.toml
assert_running ftpd
rc=$(cat /etc/rc.conf.local)
assert_contains "$rc" 'ftpd_flags="-D -d -l -n -T 3600 -t 300"' "ftpd flags in rc.conf.local"
pfirst=$(sysctl -n net.inet.ip.porthifirst)
plast=$(sysctl -n net.inet.ip.porthilast)
assert_eq "$pfirst" "49152" "ftpd passive port first sysctl applied"
assert_eq "$plast" "49160" "ftpd passive port last sysctl applied"
anchor=$(pfctl -a opnrs-plugin-ftpd -sr 2>&1)
assert_contains "$anchor" 'port = 21' "ftpd pf anchor allows control port 21"
assert_contains "$anchor" '49152:49160' "ftpd pf anchor allows configured passive range"
wait_tcp_loopback 21 40 || fail "ftpd did not listen on TCP/21"
transcript=$(printf 'USER nobody\r\nPASS wrong\r\nQUIT\r\n' | nc -w 3 127.0.0.1 21 2>&1 || true)
assert_contains "$transcript" '220' "ftpd returned 220 FTP banner"
assert_contains "$transcript" '530' "ftpd rejected invalid login with nologin configuration"
pass "ftpd live apply/start/login test complete"
