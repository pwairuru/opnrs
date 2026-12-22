#!/bin/sh
# Live wireless hostap control plane on a temp root: rendered hostname.wlanN
# artifact and ifconfig plan, API/UI settings round trip with PSK redaction,
# and clean validation rejection of bad channel, SSID and WPA PSK. No radio is
# touched or assumed present.
. "$(dirname "$0")/lib.sh"

PASS='Wireless-Live-Passw0rd#2026'
SECRET='Wireless-Live-Pass-2026'
SECRET2='Wireless-5G-Pass-2026'
SERVE_PORT=18166
TMPROOT=/tmp/opnrs-parity-wireless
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
mkdir -p "$TMPROOT/etc/opnrs"
chmod 700 "$TMPROOT/etc/opnrs"
install_fixture_config "$CONFIG_DIR/parity_wireless.toml" "$TMPROOT/etc/opnrs/config.toml" "$PASS"

"$OPNRSD" serve --root "$TMPROOT" --no-sandbox --listen "127.0.0.1:$SERVE_PORT" \
    --admin-password "$PASS" > "$LOG_DIR/wireless-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback "$SERVE_PORT" 80 || fail "opnrsd serve did not start on $SERVE_PORT"

BASE="http://127.0.0.1:$SERVE_PORT"
login=$(curl -sS -m 20 -c "$TMPROOT/cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" "$BASE/api/v1/auth/login")
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$csrf" ] || fail "admin login failed: $login"

api_get() {
    curl -sS -m 20 -b "$TMPROOT/cookies" "$BASE$1"
}
extract_data() {
    perl -MJSON::PP -0777 -ne 'my $j=decode_json($_); print JSON::PP->new->canonical->encode($j->{data})' "$1"
}

api_get /api/v1/wireless > "$TMPROOT/wireless-get.json"
get_body=$(cat "$TMPROOT/wireless-get.json")
assert_contains "$get_body" '"interface":"wlan0"' "wireless API lists configured radio"
assert_contains "$get_body" '"psk":"[redacted]"' "wireless API redacts PSK"
if printf '%s' "$get_body" | grep -qF "$SECRET"; then
    fail "wireless API leaked PSK"
fi
ui_page=$(curl -sS -m 20 -b "$TMPROOT/cookies" "$BASE/interfaces/wireless")
assert_contains "$ui_page" 'Wireless Access Point' "wireless UI page renders"
assert_contains "$ui_page" 'wlan0' "wireless UI lists radio"
assert_contains "$ui_page" 'PSK set' "wireless UI marks stored PSK without showing it"
if printf '%s' "$ui_page" | grep -qF "$SECRET"; then
    fail "wireless UI leaked PSK"
fi

plan=$(api_get /api/v1/config/plan)
assert_contains "$plan" '"path":"etc/hostname.wlan0"' "config plan includes hostname.wlan0 artifact"
assert_contains "$plan" '"mode":"600"' "config plan marks hostname.wlan0 mode 600"
assert_contains "$plan" '"sensitive":true' "config plan marks PSK artifact sensitive"
assert_contains "$plan" 'ifconfig wlan0 create wlandev iwm0' "config plan includes ifconfig create command"
assert_contains "$plan" 'ifconfig [redacted' "config plan redacts sensitive ifconfig command carrying PSK"
if printf '%s' "$plan" | grep -qF "$SECRET"; then
    fail "config plan leaked PSK"
fi

"$OPNRSD" render --root "$TMPROOT" --output-dir "$TMPROOT/render-out" \
    > "$LOG_DIR/wireless-render.json" 2> "$LOG_DIR/wireless-render.err" \
    || fail "opnrsd render failed: $(cat "$LOG_DIR/wireless-render.err")"
[ -f "$TMPROOT/render-out/etc/hostname.wlan0" ] || fail "render did not write etc/hostname.wlan0"
assert_eq "$(stat -f '%Lp' "$TMPROOT/render-out/etc/hostname.wlan0")" "600" "rendered hostname.wlan0 is mode 600"
host0=$(cat "$TMPROOT/render-out/etc/hostname.wlan0")
assert_contains "$host0" 'create wlandev iwm0' "hostname.wlan0 creates wlan on parent"
assert_contains "$host0" 'nwid OPNRS-Live-AP' "hostname.wlan0 sets SSID"
assert_contains "$host0" "wpakey $SECRET" "hostname.wlan0 carries WPA PSK"
assert_contains "$host0" 'wpaprotos wpa2' "hostname.wlan0 sets WPA2 protocol"
assert_contains "$host0" 'mediaopt hostap' "hostname.wlan0 enables hostap mode"
assert_contains "$host0" 'mode 11g' "hostname.wlan0 sets band mode"
assert_contains "$host0" 'channel 6' "hostname.wlan0 sets channel"
assert_contains "$host0" 'country US' "hostname.wlan0 sets country"
assert_contains "$host0" 'txpower 14' "hostname.wlan0 sets txpower"
assert_contains "$host0" 'inet 10.250.50.1 255.255.255.0' "hostname.wlan0 sets static IPv4"
assert_contains "$host0" 'up' "hostname.wlan0 brings interface up"
if grep -qF "$SECRET" "$LOG_DIR/wireless-render.json"; then
    fail "render plan JSON leaked PSK"
fi
pass "rendered hostname.wlan0 artifact and redacted render plan verified"

# Validation rejects invalid channel, SSID and short WPA PSK through the API.
extract_data "$TMPROOT/wireless-get.json" > "$TMPROOT/wireless-data.json"
perl -MJSON::PP -0777 -ne 'my $d=decode_json($_); $d->{radios}[0]{band}="g"; $d->{radios}[0]{channel}=149; print JSON::PP->new->canonical->encode($d)' \
    "$TMPROOT/wireless-data.json" > "$TMPROOT/bad-channel.json"
code=$(curl -sS -m 20 -o "$TMPROOT/bad-channel-resp.json" -w '%{http_code}' \
    -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -X PUT --data-binary @"$TMPROOT/bad-channel.json" "$BASE/api/v1/wireless")
assert_eq "$code" "422" "invalid channel rejected"
assert_contains "$(cat "$TMPROOT/bad-channel-resp.json")" 'invalid_channel' "invalid channel error code present"

perl -MJSON::PP -0777 -ne 'my $d=decode_json($_); $d->{radios}[0]{ssid}=""; print JSON::PP->new->canonical->encode($d)' \
    "$TMPROOT/wireless-data.json" > "$TMPROOT/bad-ssid.json"
code=$(curl -sS -m 20 -o "$TMPROOT/bad-ssid-resp.json" -w '%{http_code}' \
    -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -X PUT --data-binary @"$TMPROOT/bad-ssid.json" "$BASE/api/v1/wireless")
assert_eq "$code" "422" "invalid SSID rejected"
assert_contains "$(cat "$TMPROOT/bad-ssid-resp.json")" 'invalid_ssid' "invalid SSID error code present"

perl -MJSON::PP -0777 -ne 'my $d=decode_json($_); $d->{radios}[0]{security}="wpa2_psk"; $d->{radios}[0]{psk}="short"; print JSON::PP->new->canonical->encode($d)' \
    "$TMPROOT/wireless-data.json" > "$TMPROOT/bad-psk.json"
code=$(curl -sS -m 20 -o "$TMPROOT/bad-psk-resp.json" -w '%{http_code}' \
    -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -X PUT --data-binary @"$TMPROOT/bad-psk.json" "$BASE/api/v1/wireless")
assert_eq "$code" "422" "invalid WPA PSK rejected"
assert_contains "$(cat "$TMPROOT/bad-psk-resp.json")" 'invalid_psk' "invalid WPA PSK error code present"
pass "invalid channel, SSID and WPA PSK rejected cleanly"

# Valid API round trip sends [redacted] back and preserves the stored PSK.
perl -MJSON::PP -0777 -ne 'my $d=decode_json($_); $d->{radios}[0]{description}="Updated Hostap AP"; print JSON::PP->new->canonical->encode($d)' \
    "$TMPROOT/wireless-data.json" > "$TMPROOT/wireless-put.json"
put=$(curl -sS -m 20 -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -X PUT --data-binary @"$TMPROOT/wireless-put.json" "$BASE/api/v1/wireless")
assert_contains "$put" '"description":"Updated Hostap AP"' "wireless API round trip updated description"
assert_contains "$put" '"psk":"[redacted]"' "wireless API round trip keeps PSK redacted"
if printf '%s' "$put" | grep -qF "$SECRET"; then
    fail "wireless API PUT response leaked PSK"
fi
"$OPNRSD" render --root "$TMPROOT" --output-dir "$TMPROOT/render-out2" \
    > "$LOG_DIR/wireless-render2.json" 2> "$LOG_DIR/wireless-render2.err" \
    || fail "second opnrsd render failed: $(cat "$LOG_DIR/wireless-render2.err")"
host0b=$(cat "$TMPROOT/render-out2/etc/hostname.wlan0")
assert_contains "$host0b" 'description "Updated Hostap AP"' "round trip stored updated radio description"
assert_contains "$host0b" "wpakey $SECRET" "round trip preserved stored PSK"
pass "wireless API round trip with redacted PSK preserves stored secret"

# UI settings form and radio add form round trip through curl.
code=$(curl -sS -m 20 -o "$TMPROOT/ui-settings.out" -w '%{http_code}' \
    -b "$TMPROOT/cookies" --data-urlencode "_csrf=$csrf" --data-urlencode "enabled=1" \
    "$BASE/interfaces/wireless/settings")
assert_eq "$code" "303" "wireless settings UI form saved"

code=$(curl -sS -m 20 -o "$TMPROOT/ui-radio.out" -w '%{http_code}' \
    -b "$TMPROOT/cookies" \
    --data-urlencode "_csrf=$csrf" \
    --data-urlencode "interface=wlan1" \
    --data-urlencode "parent=athn0" \
    --data-urlencode "description=5G AP" \
    --data-urlencode "ssid=OPNRS-5G-AP" \
    --data-urlencode "security=wpa1_wpa2" \
    --data-urlencode "psk=$SECRET2" \
    --data-urlencode "band=a" \
    --data-urlencode "channel=36" \
    --data-urlencode "country=US" \
    --data-urlencode "txpower=12" \
    --data-urlencode "ipv4_mode=static" \
    --data-urlencode "ipv4_address=10.250.51.1" \
    --data-urlencode "ipv4_subnet_bits=24" \
    --data-urlencode "ipv6_mode=none" \
    --data-urlencode "enabled=1" \
    "$BASE/interfaces/wireless/radios")
assert_eq "$code" "303" "wireless radio UI form added wlan1"

after=$(api_get /api/v1/wireless)
assert_contains "$after" '"interface":"wlan1"' "wireless API lists UI-added radio"
assert_contains "$after" '"ssid":"OPNRS-5G-AP"' "wireless API shows UI-added SSID"
assert_contains "$after" '"psk":"[redacted]"' "wireless API redacts UI-added PSK"
if printf '%s' "$after" | grep -qF "$SECRET2"; then
    fail "wireless API leaked UI-added PSK"
fi
ui_after=$(curl -sS -m 20 -b "$TMPROOT/cookies" "$BASE/interfaces/wireless")
assert_contains "$ui_after" 'wlan1' "wireless UI lists added radio"
assert_contains "$ui_after" 'wpa1_wpa2' "wireless UI shows added security mode"

"$OPNRSD" render --root "$TMPROOT" --output-dir "$TMPROOT/render-out3" \
    > "$LOG_DIR/wireless-render3.json" 2> "$LOG_DIR/wireless-render3.err" \
    || fail "third opnrsd render failed: $(cat "$LOG_DIR/wireless-render3.err")"
[ -f "$TMPROOT/render-out3/etc/hostname.wlan1" ] || fail "render did not write etc/hostname.wlan1"
assert_eq "$(stat -f '%Lp' "$TMPROOT/render-out3/etc/hostname.wlan1")" "600" "rendered hostname.wlan1 is mode 600"
host1=$(cat "$TMPROOT/render-out3/etc/hostname.wlan1")
assert_contains "$host1" 'create wlandev athn0' "hostname.wlan1 creates wlan on second parent"
assert_contains "$host1" 'nwid OPNRS-5G-AP' "hostname.wlan1 sets SSID"
assert_contains "$host1" "wpakey $SECRET2" "hostname.wlan1 carries mixed-mode PSK"
assert_contains "$host1" 'wpaprotos wpa1,wpa2' "hostname.wlan1 sets WPA1/WPA2 protocols"
assert_contains "$host1" 'mode 11a' "hostname.wlan1 sets 5 GHz mode"
assert_contains "$host1" 'channel 36' "hostname.wlan1 sets 5 GHz channel"
assert_contains "$host1" 'inet 10.250.51.1 255.255.255.0' "hostname.wlan1 sets static IPv4"
pass "wireless hostap control-plane live test complete"
