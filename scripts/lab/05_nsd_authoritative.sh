#!/bin/sh
# Optional native nsd(8) smoke test on the lab VM (authoritative DNS in OpenBSD base).
# OPNrs currently ships no NSD plugin; this proves base nsd works on the target OS
# and validates a tiny zone on a high port without touching system config.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$here/lib.sh"
need_root
if ! command -v nsd >/dev/null 2>&1 || ! command -v nsd-checkconf >/dev/null 2>&1; then
	log "nsd/nsd-checkconf not installed; skipping"; exit 0
fi
need_cmd dig
D="$LAB_DIR/nsd"
rm -rf "$D"; mkdir -p "$D/zones"
cat > "$D/zones/lab.example.zone" <<'ZONE'
$ORIGIN lab.example.
$TTL 60
@	IN SOA	ns1.lab.example. hostmaster.lab.example. ( 1 3600 600 86400 60 )
@	IN NS	ns1.lab.example.
ns1	IN A	127.0.0.1
fw	IN A	192.168.100.140
ZONE
nsd-checkzone lab.example "$D/zones/lab.example.zone" | sed 's/^/  /'
cat > "$D/nsd.conf" <<CONF
server:
    chroot: ""
    ip-address: 127.0.0.1
    port: 15354
    username: "_nsd"
    zonesdir: "$D/zones"
    pidfile: "$D/nsd.pid"
    database: "$D/nsd.db"
    logfile: "$D/nsd.log"
remote-control:
    control-enable: no
zone:
    name: "lab.example"
    zonefile: "lab.example.zone"
CONF
chown -R _nsd "$D"
nsd-checkconf "$D/nsd.conf" || fail "nsd-checkconf rejected test config"
nsd -c "$D/nsd.conf" || fail "nsd failed to start"
trap 'nsd-control -c "$D/nsd.conf" stop >/dev/null 2>&1 || true; [ -f "$D/nsd.pid" ] && kill "$(cat "$D/nsd.pid")" 2>/dev/null || true' EXIT INT TERM
if ! wait_port 127.0.0.1 15354 15; then cat "$D/nsd.log" 2>/dev/null || true; fail "nsd did not listen on 127.0.0.1:15354"; fi
ans=$(dig @127.0.0.1 -p 15354 +short +time=3 +tries=1 fw.lab.example A | tr -d '\r')
[ "$ans" = "192.168.100.140" ] || fail "nsd answer mismatch: '$ans'"
pass "nsd authoritative answer fw.lab.example => $ans"
nsd-control -c "$D/nsd.conf" stop >/dev/null 2>&1 || true
[ -f "$D/nsd.pid" ] && kill "$(cat "$D/nsd.pid")" 2>/dev/null || true
trap - EXIT INT TERM
pass "nsd lab test complete"
