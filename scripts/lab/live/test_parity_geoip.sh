#!/bin/sh
# Live GeoIP: GeoLite2 and simple CSV imports, rendered country table files,
# pf table population, API/UI alias creation, unknown country warning and
# missing CSV render failure.
. "$(dirname "$0")/lib.sh"

PASS='Geoip-Live-Passw0rd#2026'
SERVE_PORT=18165
TMPROOT=/tmp/opnrs-parity-geoip
GEO_SRC=/var/db/opnrs/geoip-src
SPID=""

cleanup() {
    [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null || true
    rm -rf "$TMPROOT"
    restore_system
}
trap cleanup EXIT INT TERM

backup_system
need_cmd curl
need_cmd perl

rm -rf "$TMPROOT"
mkdir -p "$TMPROOT" "$GEO_SRC"

cat > "$GEO_SRC/GeoLite2-Country-Blocks-IPv4.csv" <<'CSV'
network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider
203.0.113.0/24,1,,,0,0
198.51.100.0/24,2,,,0,0
CSV
cat > "$GEO_SRC/GeoLite2-Country-Locations-en.csv" <<'CSV'
geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name,is_in_european_union
1,en,EU,Europe,FR,France,1
2,en,NA,North America,US,United States,0
CSV
cat > "$GEO_SRC/simple.csv" <<'CSV'
# simple network,country CSV
192.0.2.0/24,FR
2001:db8:1::/48,US
CSV

apply_fixture parity_geoip.toml "$PASS"
[ -f /var/db/opnrs/geoip/GEO_FR.txt ] || fail "GeoIP plugin did not render /var/db/opnrs/geoip/GEO_FR.txt"
fr_table=$(cat /var/db/opnrs/geoip/GEO_FR.txt)
assert_contains "$fr_table" '203.0.113.0/24' "GeoLite2 GeoIP table contains France network"
if printf '%s' "$fr_table" | grep -qF '198.51.100.0/24'; then
    fail "GeoIP France table contains United States network"
fi
pf_fr=$(pfctl -t GEO_FR -T show 2>&1 || true)
assert_contains "$pf_fr" '203.0.113.0/24' "pf table GEO_FR populated in kernel"
pass "GeoLite2 CSV rendered and loaded GeoIP pf table"

"$OPNRSD" serve --root / --no-sandbox --listen "127.0.0.1:$SERVE_PORT" \
    --admin-password "$PASS" > "$LOG_DIR/geoip-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback "$SERVE_PORT" 80 || fail "opnrsd serve did not start on $SERVE_PORT"

BASE="http://127.0.0.1:$SERVE_PORT"
login=$(curl -sS -m 20 -c "$STATE_DIR/geoip-cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" "$BASE/api/v1/auth/login")
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$csrf" ] || fail "admin login failed: $login"

api_get() {
    curl -sS -m 20 -b "$STATE_DIR/geoip-cookies" "$BASE$1"
}
api_post() {
    _body="${2:-}"
    [ -n "$_body" ] || _body='{}'
    curl -sS -m 60 -b "$STATE_DIR/geoip-cookies" -H "X-CSRF-Token: $csrf" \
        -H 'Content-Type: application/json' -d "$_body" "$BASE$1"
}

ui_add_alias() {
    name="$1"
    countries="$2"
    desc="$3"
    curl -sS -m 20 -o "$TMPROOT/alias-ui.out" -w '%{http_code}' \
        -b "$STATE_DIR/geoip-cookies" \
        --data-urlencode "_csrf=$csrf" \
        --data-urlencode "name=$name" \
        --data-urlencode "countries=$countries" \
        --data-urlencode "description=$desc" \
        "$BASE/firewall/geoip/aliases"
}

code=$(ui_add_alias GEO_US US "UI created US GeoIP alias")
assert_eq "$code" "303" "UI created GeoIP alias GEO_US"
status=$(api_get /api/v1/geoip/status)
assert_contains "$status" '"name":"GEO_US"' "GeoIP status API lists new alias"
assert_contains "$status" '"alias_count":2' "GeoIP status API reports two aliases"
page=$(curl -sS -m 20 -b "$STATE_DIR/geoip-cookies" "$BASE/firewall/geoip")
assert_contains "$page" 'GEO_US' "GeoIP UI lists new alias"

code=$(ui_add_alias GEO_BAD "USA" "invalid country code")
assert_eq "$code" "400" "UI rejected invalid ISO country code"
assert_contains "$(cat "$TMPROOT/alias-ui.out")" 'invalid ISO country code' "invalid country error message shown"

code=$(ui_add_alias GEO_ZZ "ZZ" "unknown country code")
assert_eq "$code" "303" "UI accepted syntactically valid unknown country alias"
applied=$(api_post /api/v1/config/apply '{}')
if ! printf '%s' "$applied" | grep -qF -- '"applied":true'; then
    log "apply response: $applied"
fi
assert_contains "$applied" '"applied":true' "configuration with unknown-country alias applied"
assert_contains "$applied" 'GeoIP alias GEO_ZZ matched no networks' "unknown country produced apply warning"
[ -f /var/db/opnrs/geoip/GEO_ZZ.txt ] || fail "unknown-country alias table file not rendered"
if grep -Eq '^[0-9a-fA-F:.]+/[0-9]+' /var/db/opnrs/geoip/GEO_ZZ.txt; then
    fail "unknown-country GeoIP table should contain no network entries"
fi
pass "unknown country produced warning and empty GeoIP table"

# Switch GeoIP configuration to the simple network,country CSV layout.
put=$(curl -sS -m 20 -b "$STATE_DIR/geoip-cookies" -H "X-CSRF-Token: $csrf" \
    -H 'Content-Type: application/json' -X PUT \
    -d '{"enabled":true,"blocks_path":"/var/db/opnrs/geoip-src/simple.csv","locations_path":null,"ipv6_blocks_path":null,"description":"live simple CSV"}' \
    "$BASE/api/v1/geoip")
assert_contains "$put" 'simple.csv' "GeoIP API accepted simple CSV configuration"
applied=$(api_post /api/v1/config/apply '{}')
assert_contains "$applied" '"applied":true' "simple CSV GeoIP configuration applied"
fr_simple=$(cat /var/db/opnrs/geoip/GEO_FR.txt)
us_simple=$(cat /var/db/opnrs/geoip/GEO_US.txt)
assert_contains "$fr_simple" '192.0.2.0/24' "simple CSV France table updated"
if printf '%s' "$fr_simple" | grep -qF '203.0.113.0/24'; then
    fail "simple CSV France table still contains old GeoLite2 network"
fi
assert_contains "$us_simple" '2001:db8:1::/48' "simple CSV US table includes IPv6 network"
pf_us=$(pfctl -t GEO_US -T show 2>&1 || true)
assert_contains "$pf_us" '2001:db8:1::/48' "pf table GEO_US populated from simple CSV"
pass "simple CSV GeoIP configuration applied and populated tables"

# Missing blocks CSV must fail the render path cleanly without applying files.
install_fixture_config "$CONFIG_DIR/parity_geoip.toml" "$TMPROOT/missing-root/etc/opnrs/config.toml"
perl -0pi -e 's#blocks_path = "[^"]*"#blocks_path = "/var/db/opnrs/geoip-src/missing-blocks.csv"#' \
    "$TMPROOT/missing-root/etc/opnrs/config.toml"
if "$OPNRSD" render --root "$TMPROOT/missing-root" > "$LOG_DIR/geoip-missing.log" 2>&1; then
    fail "opnrsd render unexpectedly succeeded with missing GeoIP blocks CSV"
fi
assert_contains "$(cat "$LOG_DIR/geoip-missing.log")" 'cannot open GeoIP blocks' "missing GeoIP CSV rejected with clear render error"
pass "GeoIP live test complete"
