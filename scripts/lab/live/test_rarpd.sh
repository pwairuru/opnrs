#!/bin/sh
# Live OpenBSD rarpd(8): /etc/ethers, managed /etc/hosts block merge, flags and
# daemon startup.
. "$(dirname "$0")/lib.sh"
cleanup() {
    restore_system
}
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="rarpd"
sentinel="192.0.2.200 rarp-sentinel.live.test"
if ! grep -qF "$sentinel" /etc/hosts 2>/dev/null; then
    printf '%s\n' "$sentinel" >> /etc/hosts
fi
apply_fixture rarpd.toml
assert_running rarpd
ethers=$(cat /etc/ethers)
assert_contains "$ethers" '02:00:00:00:00:01' "ethers contains normalized MAC"
assert_contains "$ethers" 'rarp-live.lab.test' "ethers contains hostname"
hosts=$(cat /etc/hosts)
assert_contains "$hosts" '# BEGIN OPNRS RARPD' "managed hosts block begin marker"
assert_contains "$hosts" '192.168.100.240' "managed hosts block contains mapped IP"
assert_contains "$hosts" 'rarp-live.lab.test' "managed hosts block contains hostname"
assert_contains "$hosts" '# END OPNRS RARPD' "managed hosts block end marker"
assert_contains "$hosts" "$sentinel" "unrelated /etc/hosts line preserved"
rc=$(cat /etc/rc.conf.local)
assert_contains "$rc" 'rarpd_flags="-l em0"' "rarpd flags in rc.conf.local"
procs=$(ps -axo command 2>/dev/null | grep '[r]arpd' || true)
assert_contains "$procs" 'rarpd' "rarpd process is running"
assert_contains "$procs" '-l' "rarpd process has log flag"
assert_contains "$procs" 'em0' "rarpd process listens on configured interface"
# A second apply must replace the managed block without duplicating it.
apply_fixture rarpd.toml
count=$(grep -c '^# BEGIN OPNRS RARPD$' /etc/hosts || true)
assert_eq "$count" "1" "managed hosts block replaced idempotently"
pass "rarpd live apply/start test complete"
