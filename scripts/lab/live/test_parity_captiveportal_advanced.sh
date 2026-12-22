#!/bin/sh
# Live advanced captive portal: click-through, password, voucher, local user
# and RADIUS authentication, custom template rendering, script injection
# rejection, session listing/kick and RADIUS accounting Start/Stop.
. "$(dirname "$0")/lib.sh"

PASS='Portal-Advanced-Passw0rd#2026'
PORTAL_PASS='Portal-Advanced-Pass-2026'
PORTAL_USER_PASS='Portal-Local-Passw0rd#2026'
RADIUS_PASS='Radius-Pass-2026!'
PORTAL_PORT=18188
SERVE_PORT=18167
RADIUS_PORT=18116
RADIUS_ACCT_PORT=18117
TMPROOT=/tmp/opnrs-parity-portal
SPID=""
RPID=""
ACPID=""
CLEANUP_IFACES="vether0"

cleanup() {
    [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null || true
    [ -n "${RPID:-}" ] && kill "$RPID" 2>/dev/null || true
    [ -n "${ACPID:-}" ] && kill "$ACPID" 2>/dev/null || true
    rm -rf "$TMPROOT"
    restore_system
}
trap cleanup EXIT INT TERM

backup_system
need_cmd curl
need_cmd perl
need_cmd radiusd

rm -rf "$TMPROOT"
mkdir -p "$TMPROOT"
CLEANUP_IFACES="vether0"
create_vether vether0

# Base RADIUS server for portal authentication.
cat > "$TMPROOT/radius-users" <<'USERS'
radiususer:\
	:password=Radius-Pass-2026!:
USERS
cat > "$TMPROOT/radiusd.conf" <<'RCONF'
listen on 127.0.0.1 port 18116
client 127.0.0.1/32 {
    secret "portal-live-radius-secret-2026"
    msgauth-required no
}
module file "/usr/libexec/radiusd/radiusd_file" {
    set path "/tmp/opnrs-parity-portal/radius-users"
}
module standard
authenticate * by file decorate-by standard
account * to standard
RCONF
radiusd -n -f "$TMPROOT/radiusd.conf" > "$LOG_DIR/portal-radiusd-check.log" 2>&1 \
    || fail "radiusd configtest failed: $(cat "$LOG_DIR/portal-radiusd-check.log")"
radiusd -d -f "$TMPROOT/radiusd.conf" > "$LOG_DIR/portal-radiusd.log" 2>&1 &
RPID=$!
sleep 1

# UDP listener for RFC 2866 accounting requests; replies with Accounting-Response.
cat > "$TMPROOT/radius-acct.pl" <<'PL'
use strict; use warnings; use IO::Socket::INET;
my ($port, $out) = @ARGV;
my $s = IO::Socket::INET->new(LocalAddr=>"127.0.0.1", LocalPort=>$port, Proto=>"udp", Reuse=>1)
    or die "cannot bind accounting listener: $!\n";
open(my $fh, ">>", $out) or die "cannot open accounting log: $!\n";
$fh->autoflush(1);
while (1) {
    my $buf = "";
    my $peer = $s->recv($buf, 4096, 0);
    next unless defined $peer && length($buf) >= 20;
    my $code = ord(substr($buf, 0, 1));
    my $id = ord(substr($buf, 1, 1));
    my %attrs;
    my $p = 20;
    while ($p + 2 <= length($buf)) {
        my $t = ord(substr($buf, $p, 1));
        my $l = ord(substr($buf, $p + 1, 1));
        last if $l < 2 || $p + $l > length($buf);
        my $v = substr($buf, $p + 2, $l - 2);
        if ($t == 1) { $attrs{user} = $v; }
        elsif ($t == 40 && length($v) == 4) { $attrs{status} = unpack("N", $v); }
        elsif ($t == 44) { $attrs{session} = $v; }
        elsif ($t == 46 && length($v) == 4) { $attrs{time} = unpack("N", $v); }
        $p += $l;
    }
    print $fh "code=$code user=".($attrs{user} // "")." status=".($attrs{status} // "")
        ." session=".($attrs{session} // "")." time=".($attrs{time} // "")."\n";
    my $reply = pack("C4", 5, $id, 20, 0) . ("\0" x 16);
    $s->send($reply, 0, $peer);
}
PL
perl "$TMPROOT/radius-acct.pl" "$RADIUS_ACCT_PORT" "$TMPROOT/acct.log" \
    > "$LOG_DIR/portal-acct.log" 2>&1 &
ACPID=$!

apply_fixture parity_captiveportal_advanced.toml "$PASS"
anchor=$(pfctl -a opnrs-plugin-captiveportal -sr 2>&1)
assert_contains "$anchor" 'rdr-to (vether0) port 18188' "captive portal redirect rule loaded"
assert_contains "$(pfctl -s Tables 2>&1)" 'opnrs_cp_authed' "captive portal table defined in pf.conf"

"$OPNRSD" serve --root / --no-sandbox --listen "127.0.0.1:$SERVE_PORT" \
    --admin-password "$PASS" > "$LOG_DIR/portal-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback "$SERVE_PORT" 80 || fail "opnrsd serve did not start on $SERVE_PORT"
portal_listener=0
i=0
while [ "$i" -lt 100 ]; do
    if nc -z -w 1 10.250.0.1 "$PORTAL_PORT" 2>/dev/null; then
        portal_listener=1
        break
    fi
    sleep 1
    i=$((i + 1))
done
[ "$portal_listener" = 1 ] || fail "captive portal listener did not start on 10.250.0.1:$PORTAL_PORT"

BASE="http://127.0.0.1:$SERVE_PORT"
PORTAL_URL="http://10.250.0.1:$PORTAL_PORT"
login=$(curl -sS -m 20 -c "$STATE_DIR/portal-admin-cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" "$BASE/api/v1/auth/login")
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$csrf" ] || fail "admin login failed: $login"

api_get() {
    curl -sS -m 20 -b "$STATE_DIR/portal-admin-cookies" "$BASE$1"
}
api_csrf() {
    method="$1"
    path="$2"
    data="${3:-}"
    if [ -n "$data" ]; then
        curl -sS -m 30 -b "$STATE_DIR/portal-admin-cookies" -H "X-CSRF-Token: $csrf" \
            -H 'Content-Type: application/json' -X "$method" -d "$data" "$BASE$path"
    else
        curl -sS -m 30 -b "$STATE_DIR/portal-admin-cookies" -H "X-CSRF-Token: $csrf" \
            -X "$method" "$BASE$path"
    fi
}
csrf_from_form() {
    sed -n 's/.*name="_csrf" value="\([^"]*\)".*/\1/p' | head -1
}
wait_acct_pattern() {
    pattern="$1"
    label="$2"
    i=0
    while [ "$i" -lt 30 ]; do
        if [ -f "$TMPROOT/acct.log" ] && grep -qF "$pattern" "$TMPROOT/acct.log"; then
            pass "$label"
            return 0
        fi
        sleep 0.25
        i=$((i + 1))
    done
    fail "$label (accounting log missing '$pattern': $(cat "$TMPROOT/acct.log" 2>/dev/null || true))"
}

# Create the enabled voucher before enabling the voucher auth method.
code=$(curl -sS -m 20 -o "$TMPROOT/cp-voucher.out" -w '%{http_code}' \
    -b "$STATE_DIR/portal-admin-cookies" \
    --data-urlencode "_csrf=$csrf" \
    --data-urlencode "code=LIVE-VOUCHER-2026" \
    --data-urlencode "description=live voucher" \
    --data-urlencode "max_clients=2" \
    --data-urlencode "session_timeout_secs=600" \
    --data-urlencode "enabled=1" \
    "$BASE/services/captiveportal/vouchers")
assert_eq "$code" "303" "portal voucher created via UI form"

# Configure the portal, all auth methods, template and RADIUS accounting via UI form.
code=$(curl -sS -m 30 -o "$TMPROOT/cp-settings.out" -w '%{http_code}' \
    -b "$STATE_DIR/portal-admin-cookies" \
    --data-urlencode "_csrf=$csrf" \
    --data-urlencode "enabled=1" \
    --data-urlencode "interfaces=vether0" \
    --data-urlencode "portal_port=$PORTAL_PORT" \
    --data-urlencode "redirect_url=" \
    --data-urlencode "auth_mode=click_through" \
    --data-urlencode "auth_methods=click_through" \
    --data-urlencode "auth_methods=password" \
    --data-urlencode "auth_methods=voucher" \
    --data-urlencode "auth_methods=local_users" \
    --data-urlencode "auth_methods=radius" \
    --data-urlencode "password=$PORTAL_PASS" \
    --data-urlencode "title=OPNRS Live Advanced Portal" \
    --data-urlencode "welcome_text=Welcome to the advanced live portal" \
    --data-urlencode "session_timeout_secs=600" \
    --data-urlencode "idle_timeout_secs=120" \
    --data-urlencode "allowed_hosts=" \
    --data-urlencode "radius_server=127.0.0.1" \
    --data-urlencode "radius_port=$RADIUS_PORT" \
    --data-urlencode "radius_secret=portal-live-radius-secret-2026" \
    --data-urlencode "radius_nas_identifier=opnrs-portal-live" \
    --data-urlencode "radius_timeout_secs=3" \
    --data-urlencode "radius_retries=1" \
    --data-urlencode "radius_group_attribute=25" \
    --data-urlencode "radius_accounting_enabled=1" \
    --data-urlencode "radius_accounting_port=$RADIUS_ACCT_PORT" \
    --data-urlencode "radius_description=live portal radius" \
    --data-urlencode "layout=banner" \
    --data-urlencode "accent_color=#123abc" \
    --data-urlencode "background_color=#ffffff" \
    --data-urlencode "logo_url=/static/logo.svg" \
    --data-urlencode "header_html=<h1>Live Custom Header</h1>" \
    --data-urlencode "footer_html=<p>Live Custom Footer</p>" \
    --data-urlencode "custom_css=.opnrs-live { color: #123456; }" \
    --data-urlencode "terms_text=Live Terms of Service" \
    --data-urlencode "success_text=Advanced portal connected" \
    --data-urlencode "logged_out_text=Advanced portal signed out" \
    "$BASE/services/captiveportal/settings")
assert_eq "$code" "303" "portal settings saved via UI form"
applied=$(api_csrf POST /api/v1/config/apply '{}')
assert_contains "$applied" '"applied":true' "portal settings applied via API"

user_resp=$(api_csrf POST /api/v1/users \
    "{\"username\":\"portallocal\",\"password\":\"$PORTAL_USER_PASS\",\"role\":\"viewer\",\"description\":\"portal local user\"}")
assert_contains "$user_resp" '"username":"portallocal"' "portal local user created via API"

# Secrets stay redacted in API/UI responses.
api_get /api/v1/captiveportal > "$TMPROOT/cp-get.json"
cp_body=$(cat "$TMPROOT/cp-get.json")
assert_contains "$cp_body" '"password_hash":"[redacted]"' "portal API redacts password hash"
assert_contains "$cp_body" '"secret":"[redacted]"' "portal API redacts RADIUS secret"
assert_contains "$cp_body" '"code":"[redacted]"' "portal API redacts voucher code"
for secret in "$PORTAL_PASS" "portal-live-radius-secret-2026" "LIVE-VOUCHER-2026"; do
    if printf '%s' "$cp_body" | grep -qF "$secret"; then
        fail "portal API leaked secret value"
    fi
done
ui_cp=$(curl -sS -m 20 -b "$STATE_DIR/portal-admin-cookies" "$BASE/services/captiveportal")
assert_contains "$ui_cp" 'OPNRS Live Advanced Portal' "portal settings UI renders configured title"
if printf '%s' "$ui_cp" | grep -qF 'LIVE-VOUCHER-2026'; then
    fail "portal settings UI leaked voucher code"
fi
if printf '%s' "$ui_cp" | grep -qF "$PORTAL_PASS"; then
    fail "portal settings UI leaked password"
fi
pass "portal API/UI redaction verified"

# Script injection in custom template HTML/CSS is rejected by config validation.
perl -MJSON::PP -0777 -ne 'my $j=decode_json($_); my $d=$j->{data}; $d->{template}{header_html}="<script>alert(1)</script>"; print JSON::PP->new->canonical->encode($d)' \
    "$TMPROOT/cp-get.json" > "$TMPROOT/cp-bad-header.json"
code=$(curl -sS -m 20 -o "$TMPROOT/cp-bad-header-resp.json" -w '%{http_code}' \
    -b "$STATE_DIR/portal-admin-cookies" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -X PUT --data-binary @"$TMPROOT/cp-bad-header.json" "$BASE/api/v1/captiveportal")
assert_eq "$code" "422" "portal API rejected script injection in header HTML"
assert_contains "$(cat "$TMPROOT/cp-bad-header-resp.json")" 'invalid_header_html' "script injection error code present"

perl -MJSON::PP -0777 -ne 'my $j=decode_json($_); my $d=$j->{data}; $d->{template}{custom_css}="body {}</style><script>alert(1)</script>"; print JSON::PP->new->canonical->encode($d)' \
    "$TMPROOT/cp-get.json" > "$TMPROOT/cp-bad-css.json"
code=$(curl -sS -m 20 -o "$TMPROOT/cp-bad-css-resp.json" -w '%{http_code}' \
    -b "$STATE_DIR/portal-admin-cookies" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -X PUT --data-binary @"$TMPROOT/cp-bad-css.json" "$BASE/api/v1/captiveportal")
assert_eq "$code" "422" "portal API rejected unsafe custom CSS"
assert_contains "$(cat "$TMPROOT/cp-bad-css-resp.json")" 'invalid_css' "unsafe custom CSS error code present"
pass "portal template sanitization rejected script injection"

# Public portal page renders the custom template and all enabled methods.
rm -f "$TMPROOT/click.cookies"
i=0
while [ "$i" -lt 60 ]; do
    nc -z -w 1 10.250.0.1 "$PORTAL_PORT" 2>/dev/null && break
    sleep 1
    i=$((i + 1))
done
[ "$i" -lt 60 ] || fail "portal listener not reachable before public portal checks"
page=$(curl -sS -m 15 -c "$TMPROOT/click.cookies" "$PORTAL_URL/portal")
assert_contains "$page" 'OPNRS Live Advanced Portal' "public portal renders custom title"
assert_contains "$page" 'portal-layout-banner' "public portal renders banner layout"
theme=$(curl -sS -m 15 "$PORTAL_URL/portal/theme.css")
assert_contains "$theme" '--portal-accent: #123abc' "public portal renders accent color"
assert_contains "$theme" '--portal-bg: #ffffff' "public portal renders background color"
assert_contains "$page" '&lt;h1&gt;Live Custom Header&lt;/h1&gt;' "public portal renders custom header HTML escaped"
assert_contains "$page" '&lt;p&gt;Live Custom Footer&lt;/p&gt;' "public portal renders custom footer HTML escaped"
assert_contains "$theme" '.opnrs-live { color: #123456; }' "public portal renders custom CSS"
assert_contains "$page" 'Live Terms of Service' "public portal renders terms text"
assert_contains "$page" 'value="click_through"' "portal offers click-through method"
assert_contains "$page" 'value="password"' "portal offers password method"
assert_contains "$page" 'value="voucher"' "portal offers voucher method"
assert_contains "$page" 'value="local_users"' "portal offers local user method"
assert_contains "$page" 'value="radius"' "portal offers RADIUS method"

# Click-through authorization, kernel table update, API listing and kick.
csrf_p=$(printf '%s' "$page" | csrf_from_form)
[ -n "$csrf_p" ] || fail "portal page missing csrf token"
resp=$(curl -sS -m 20 -b "$TMPROOT/click.cookies" -c "$TMPROOT/click.cookies" \
    --data-urlencode "_csrf=$csrf_p" --data-urlencode "method=click_through" "$PORTAL_URL/portal/auth")
assert_contains "$resp" 'Connected as click-through' "portal click-through authorized client"
assert_contains "$resp" 'Advanced portal connected' "portal rendered custom success text"
table_out=$(pfctl -t opnrs_cp_authed -T show 2>&1 || true)
assert_contains "$table_out" '10.250.0.1' "click-through client added to pf portal table"
sessions=$(api_get /api/v1/captiveportal/sessions)
assert_contains "$sessions" '"identity":"click-through"' "API lists click-through portal session"
assert_contains "$sessions" '"ip":"10.250.0.1"' "API session has client portal IP"
sid=$(printf '%s' "$sessions" | perl -MJSON::PP -0777 -ne 'my $j=decode_json($_); my ($s)=grep { $_->{ip} eq "10.250.0.1" } @{$j->{data}}; print $s->{id} // "";')
[ -n "$sid" ] || fail "could not extract portal session id"
kick=$(api_csrf DELETE "/api/v1/captiveportal/sessions/$sid")
assert_contains "$kick" '"deleted":true' "API kicked portal session"
if pfctl -t opnrs_cp_authed -T show 2>&1 | grep -qF '10.250.0.1'; then
    fail "portal table still contains kicked click-through client"
fi
pass "portal click-through, session listing and kick verified"

# Password authentication.
rm -f "$TMPROOT/pass.cookies"
page=$(curl -sS -m 15 -c "$TMPROOT/pass.cookies" "$PORTAL_URL/portal")
csrf_p=$(printf '%s' "$page" | csrf_from_form)
resp=$(curl -sS -m 20 -b "$TMPROOT/pass.cookies" -c "$TMPROOT/pass.cookies" \
    --data-urlencode "_csrf=$csrf_p" --data-urlencode "method=password" \
    --data-urlencode "password=$PORTAL_PASS" "$PORTAL_URL/portal/auth")
assert_contains "$resp" 'Connected as password' "portal password authentication succeeded"
csrf_out=$(printf '%s' "$resp" | csrf_from_form)
logout=$(curl -sS -m 20 -b "$TMPROOT/pass.cookies" -c "$TMPROOT/pass.cookies" \
    --data-urlencode "_csrf=$csrf_out" -X POST "$PORTAL_URL/portal/logout")
assert_contains "$logout" 'Advanced portal signed out' "portal password session logged out"
if pfctl -t opnrs_cp_authed -T show 2>&1 | grep -qF '10.250.0.1'; then
    fail "portal table still contains logged out password client"
fi
pass "portal password method verified"

# Voucher authentication (rejects an invalid code first).
rm -f "$TMPROOT/voucher.cookies"
page=$(curl -sS -m 15 -c "$TMPROOT/voucher.cookies" "$PORTAL_URL/portal")
csrf_p=$(printf '%s' "$page" | csrf_from_form)
bad_code=$(curl -sS -m 20 -o "$TMPROOT/voucher-bad.out" -w '%{http_code}' \
    -b "$TMPROOT/voucher.cookies" -c "$TMPROOT/voucher.cookies" \
    --data-urlencode "_csrf=$csrf_p" --data-urlencode "method=voucher" \
    --data-urlencode "voucher=WRONG-CODE" "$PORTAL_URL/portal/auth")
assert_eq "$bad_code" "401" "portal rejected invalid voucher"
assert_contains "$(cat "$TMPROOT/voucher-bad.out")" 'Invalid or exhausted voucher' "portal voucher failure message"
rm -f "$TMPROOT/voucher.cookies"
page=$(curl -sS -m 15 -c "$TMPROOT/voucher.cookies" "$PORTAL_URL/portal")
csrf_p=$(printf '%s' "$page" | csrf_from_form)
resp=$(curl -sS -m 20 -b "$TMPROOT/voucher.cookies" -c "$TMPROOT/voucher.cookies" \
    --data-urlencode "_csrf=$csrf_p" --data-urlencode "method=voucher" \
    --data-urlencode "voucher=LIVE-VOUCHER-2026" "$PORTAL_URL/portal/auth")
assert_contains "$resp" 'Connected as voucher:' "portal voucher authentication succeeded"
curl -sS -m 20 -b "$TMPROOT/voucher.cookies" -c "$TMPROOT/voucher.cookies" \
    -X POST "$PORTAL_URL/portal/logout" >/dev/null
pass "portal voucher method verified"

# Local user authentication.
rm -f "$TMPROOT/local.cookies"
page=$(curl -sS -m 15 -c "$TMPROOT/local.cookies" "$PORTAL_URL/portal")
csrf_p=$(printf '%s' "$page" | csrf_from_form)
resp=$(curl -sS -m 20 -b "$TMPROOT/local.cookies" -c "$TMPROOT/local.cookies" \
    --data-urlencode "_csrf=$csrf_p" --data-urlencode "method=local_users" \
    --data-urlencode "username=portallocal" --data-urlencode "password=$PORTAL_USER_PASS" \
    "$PORTAL_URL/portal/auth")
assert_contains "$resp" 'Connected as portallocal' "portal local user authentication succeeded"
curl -sS -m 20 -b "$TMPROOT/local.cookies" -c "$TMPROOT/local.cookies" \
    -X POST "$PORTAL_URL/portal/logout" >/dev/null
pass "portal local user method verified"

# RADIUS authentication plus accounting Start and Stop on portal logout.
rm -f "$TMPROOT/radius.cookies"
page=$(curl -sS -m 15 -c "$TMPROOT/radius.cookies" "$PORTAL_URL/portal")
csrf_p=$(printf '%s' "$page" | csrf_from_form)
resp=$(curl -sS -m 30 -b "$TMPROOT/radius.cookies" -c "$TMPROOT/radius.cookies" \
    --data-urlencode "_csrf=$csrf_p" --data-urlencode "method=radius" \
    --data-urlencode "username=radiususer" --data-urlencode "password=$RADIUS_PASS" \
    "$PORTAL_URL/portal/auth")
assert_contains "$resp" 'Connected as radiususer (radius)' "portal RADIUS authentication succeeded"
wait_acct_pattern 'user=radiususer (radius) status=1' "portal RADIUS accounting Start packet captured"
csrf_out=$(printf '%s' "$resp" | csrf_from_form)
logout=$(curl -sS -m 20 -b "$TMPROOT/radius.cookies" -c "$TMPROOT/radius.cookies" \
    --data-urlencode "_csrf=$csrf_out" -X POST "$PORTAL_URL/portal/logout")
assert_contains "$logout" 'Advanced portal signed out' "portal RADIUS session logged out"
wait_acct_pattern 'user=radiususer (radius) status=2' "portal RADIUS accounting Stop packet captured"
if pfctl -t opnrs_cp_authed -T show 2>&1 | grep -qF '10.250.0.1'; then
    fail "portal table still contains logged out RADIUS client"
fi
pass "captive portal advanced live test complete"
