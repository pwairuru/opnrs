#!/bin/sh
# Live NAT completeness test: reflection, 1:1 binat, NPTv6 and outbound mode.
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
create_vether vether0
ifconfig vether0 inet 10.250.0.1/24 up
create_vether vether1
ifconfig vether1 inet 10.251.0.1/24 up
apply_fixture nat_full.toml
nat=$(pfctl -a opnrs-nat -sr 2>&1)
assert_contains "$nat" 'rdr-to 10.250.0.10 port 8080' "port forward rendered"
assert_contains "$nat" 'received-on vether1' "NAT reflection hairpin received-on rule rendered"
assert_contains "$nat" 'nat-to (vether1)' "NAT reflection hairpin nat-to rendered"
assert_contains "$nat" 'nat-to 203.0.113.5 static-port' "1:1 binat-to rendered as nat-to"
assert_contains "$nat" 'rdr-to 10.250.0.5' "1:1 binat-to rendered as rdr-to"
assert_contains "$nat" 'nat-to 2001:db8:250::/64 static-port' "NPTv6 prefix nat-to rendered"
assert_contains "$nat" 'rdr-to fd10:250::/64' "NPTv6 prefix rdr-to rendered"
assert_contains "$nat" 'nat-to (em0) round-robin static-port' "outbound NAT rendered"
pass "NAT completeness live test complete"
