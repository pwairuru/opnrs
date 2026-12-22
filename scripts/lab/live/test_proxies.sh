#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="ftpproxy tftpproxy"
create_vether vether0
apply_fixture proxies.toml
assert_running ftpproxy
assert_running tftpproxy
assert_contains "$(cat /etc/rc.conf.local)" 'ftpproxy_flags="-A -b 127.0.0.1 -p 18021 -m 50 -T ftp-proxy"' "ftp-proxy flags in rc.conf.local"
assert_contains "$(cat /etc/rc.conf.local)" 'tftpproxy_flags="-l 127.0.0.1 -p 16969 -w 3 -v"' "tftp-proxy flags in rc.conf.local"
wait_tcp_loopback 18021 20 || fail "ftp-proxy did not listen on 127.0.0.1:18021"
anchor=$(pfctl -a opnrs-plugin-proxies -sr 2>&1 || true)
assert_contains "$anchor" 'divert-to 127.0.0.1 port 18021' "PF proxies anchor has FTP divert rule"
assert_contains "$anchor" 'divert-to 127.0.0.1 port 16969' "PF proxies anchor has TFTP divert rule"
if netstat -an -f inet | grep -q '127\.0\.0\.1\.16969 '; then
    pass "tftp-proxy bound UDP 127.0.0.1:16969"
else
    fail "tftp-proxy did not bind UDP 127.0.0.1:16969"
fi
pass "FTP/TFTP proxy daemons live apply/pf-anchor test complete"
