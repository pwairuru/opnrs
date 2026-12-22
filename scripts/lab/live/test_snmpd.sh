#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="snmpd"
apply_fixture snmpd.toml
assert_running snmpd
if [ "$(stat -f '%Lp' /etc/opnrs/snmpd.conf)" = "600" ]; then
    pass "snmpd.conf is private 0600"
else
    fail "snmpd.conf is not 0600"
fi
assert_contains "$(cat /etc/opnrs/snmpd.conf)" 'read-only community "LiveSnmpCommunity"' "snmpd.conf generated community"
assert_contains "$(cat /etc/opnrs/snmpd.conf)" 'oid 1.3.6.1.4.1.30155.42.1 name opnrsLive read-only string "ok"' "snmpd.conf generated custom OID"
wait_udp_loopback() {
    port="$1"; tries="${2:-20}"
    while [ "$tries" -gt 0 ]; do
        if netstat -an -f inet | grep -q "127\.0\.0\.1\.$port "; then return 0; fi
        sleep 0.25; tries=$((tries - 1))
    done
    return 1
}
wait_udp_loopback 10161 20 || fail "snmpd did not bind 127.0.0.1:10161"
out=""
for oid in 1.3.6.1.4.1.30155.42.1.0 1.3.6.1.4.1.30155.42.1; do
    out=$(snmp get -v 2c -c LiveSnmpCommunity -O n 127.0.0.1:10161 "$oid" 2>&1 || true)
    case "$out" in *'"ok"'*|*'ok'*) break;; esac
done
assert_contains "$out" 'ok' "snmpd answered SNMPv2c query for custom OID"
# SNMPv3 authenticated+encrypted query using the generated USM user.
v3=$(snmp get -v 3 -u monitor -a SHA-256 -A LiveSnmpAuthKey1 -x AES -X LiveSnmpEncKey12 -l authPriv -O n 127.0.0.1:10161 1.3.6.1.2.1.1.1.0 2>&1 || true)
case "$v3" in *OpenBSD*|*opnrs*|*fw01*) pass "snmpd answered SNMPv3 authPriv query";; *) fail "SNMPv3 query failed: $v3";; esac

snmp_v3() {
    _u=$1; _a=$2; _A=$3; _x=${4:-}; _X=${5:-}
    if [ -n "$_x" ]; then
        snmp get -v 3 -u "$_u" -a "$_a" -A "$_A" -x "$_x" -X "$_X" -l authPriv \
            -O n 127.0.0.1:10161 1.3.6.1.2.1.1.1.0 2>&1 || true
    else
        snmp get -v 3 -u "$_u" -a "$_a" -A "$_A" -l authNoPriv \
            -O n 127.0.0.1:10161 1.3.6.1.2.1.1.1.0 2>&1 || true
    fi
}
check_v3() {
    _label=$1
    shift
    _out=$(snmp_v3 "$@")
    case "$_out" in
        *OpenBSD*|*opnrs*|*fw01*) pass "snmpd answered $_label query" ;;
        *) fail "$_label query failed: $_out" ;;
    esac
}
check_v3 "SNMPv3 MD5 auth" legacy-md5 MD5 LiveMd5AuthKey01
check_v3 "SNMPv3 SHA1 auth" legacy-sha1 SHA LiveSha1AuthKey1
check_v3 "SNMPv3 SHA224 auth" sha224-user SHA-224 LiveSha224AuthKey
check_v3 "SNMPv3 SHA384 auth" sha384-user SHA-384 LiveSha384AuthKey
check_v3 "SNMPv3 SHA512 auth" sha512-user SHA-512 LiveSha512AuthKey
check_v3 "SNMPv3 DES privacy" des-user SHA-256 LiveDesAuthKey01 DES LiveDesEncKey012
intout=$(snmp get -v 2c -c LiveSnmpCommunity -O n 127.0.0.1:10161 1.3.6.1.4.1.30155.42.2.0 2>&1 || true)
assert_contains "$intout" '42' "snmpd answered integer OID"
pass "snmpd live apply/query test complete"
