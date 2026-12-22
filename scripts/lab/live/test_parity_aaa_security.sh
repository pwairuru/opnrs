#!/bin/sh
# Live AAA/security gaps: RBAC section permissions, API tokens, RADIUS
# accounting Start/Stop for admin sessions, automatic encrypted backup, and
# mTLS HTTPS listener with a required client certificate. TOTP, encrypted
# backup export/import and RADIUS authentication are covered by the existing
# test_auth_backup.sh and test_aaa_radius.sh scripts.
. "$(dirname "$0")/lib.sh"

PASS='AaaSecurity-Passw0rd#2026'
RADIUS_PASS='Radius-Pass-2026!'
SERVE_PORT=18168
TLS_PORT=18169
RADIUS_PORT=18118
RADIUS_ACCT_PORT=18119
TMPROOT=/tmp/opnrs-parity-aaa
ROOT="$TMPROOT/root"
TLSROOT="$TMPROOT/tlsroot"
CERTS="$TMPROOT/certs"
SPID=""
SPID2=""
TLSSPID=""
RPID=""
ACPID=""

cleanup() {
    [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null || true
    [ -n "${SPID2:-}" ] && kill "$SPID2" 2>/dev/null || true
    [ -n "${TLSSPID:-}" ] && kill "$TLSSPID" 2>/dev/null || true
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
need_cmd openssl

rm -rf "$TMPROOT"
mkdir -p "$TMPROOT"

# Base OpenBSD radiusd(8) for live external authentication.
cat > "$TMPROOT/radius-users" <<'USERS'
radiususer:\
	:password=Radius-Pass-2026!:
USERS
cat > "$TMPROOT/radiusd.conf" <<'RCONF'
listen on 127.0.0.1 port 18118
client 127.0.0.1/32 {
    secret "aaa-live-radius-secret-2026"
    msgauth-required no
}
module file "/usr/libexec/radiusd/radiusd_file" {
    set path "/tmp/opnrs-parity-aaa/radius-users"
}
module standard
authenticate * by file decorate-by standard
account * to standard
RCONF
radiusd -n -f "$TMPROOT/radiusd.conf" > "$LOG_DIR/aaa-radiusd-check.log" 2>&1 \
    || fail "radiusd configtest failed: $(cat "$LOG_DIR/aaa-radiusd-check.log")"
radiusd -d -f "$TMPROOT/radiusd.conf" > "$LOG_DIR/aaa-radiusd.log" 2>&1 &
RPID=$!
sleep 1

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
    > "$LOG_DIR/aaa-acct.log" 2>&1 &
ACPID=$!

"$OPNRSD" init --root "$ROOT" --hostname aaa --domain live.example \
    --listen "127.0.0.1:$SERVE_PORT" --admin-password "$PASS" >/dev/null
"$OPNRSD" serve --root "$ROOT" --no-sandbox --listen "127.0.0.1:$SERVE_PORT" \
    > "$LOG_DIR/aaa-serve.log" 2>&1 &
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
api_csrf() {
    method="$1"; path="$2"; data="${3:-}"
    if [ -n "$data" ]; then
        curl -sS -m 30 -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" \
            -H 'Content-Type: application/json' -X "$method" -d "$data" "$BASE$path"
    else
        curl -sS -m 30 -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" -X "$method" "$BASE$path"
    fi
}
wait_acct_pattern() {
    pattern="$1"; label="$2"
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

# RBAC per-section permissions enforced on UI and API paths.
created=$(api_csrf POST /api/v1/users \
    '{"username":"fwonly","password":"Strong-Section-Passw0rd#1","role":"operator","description":"Firewall only","permissions":["firewall"]}')
assert_contains "$created" '"username":"fwonly"' "created operator with firewall-only section permission"
assert_contains "$created" '"permissions":["firewall"]' "user view exposes section permissions"
fw_login=$(curl -sS -m 15 -c "$TMPROOT/fw-cookies" -H 'Content-Type: application/json' \
    -d '{"username":"fwonly","password":"Strong-Section-Passw0rd#1"}' "$BASE/api/v1/auth/login")
assert_contains "$fw_login" '"username":"fwonly"' "section-limited user logged in"
code=$(curl -sS -m 15 -o "$TMPROOT/fw-rules.json" -w '%{http_code}' \
    -b "$TMPROOT/fw-cookies" "$BASE/api/v1/firewall/rules")
assert_eq "$code" "200" "section-limited user can read firewall API"
code=$(curl -sS -m 15 -o "$TMPROOT/fw-dns.json" -w '%{http_code}' \
    -b "$TMPROOT/fw-cookies" "$BASE/api/v1/dns")
assert_eq "$code" "403" "section-limited user denied DNS API"
code=$(curl -sS -m 15 -o "$TMPROOT/fw-page.html" -w '%{http_code}' \
    -b "$TMPROOT/fw-cookies" "$BASE/firewall/rules")
assert_eq "$code" "200" "section-limited user can open firewall UI page"
code=$(curl -sS -m 15 -o "$TMPROOT/fw-dns-page.html" -w '%{http_code}' \
    -b "$TMPROOT/fw-cookies" "$BASE/services/dns")
assert_eq "$code" "403" "section-limited user denied DNS UI page"
pass "RBAC section permissions enforced for UI and API"

# API tokens: create, use bearer without CSRF, secret hidden, delete revokes.
token_resp=$(api_csrf POST /api/v1/tokens \
    '{"name":"live-monitor","role":"viewer","description":"live token test"}')
token_secret=$(printf '%s' "$token_resp" | perl -MJSON::PP -0777 -ne 'my $j=decode_json($_); print $j->{data}{secret} // "";')
token_id=$(printf '%s' "$token_resp" | perl -MJSON::PP -0777 -ne 'my $j=decode_json($_); print $j->{data}{token}{id} // "";')
[ -n "$token_secret" ] || fail "API token create returned no secret: $token_resp"
case "$token_secret" in
    opnrs_*) ;;
    *) fail "API token secret did not start with opnrs_" ;;
esac
[ -n "$token_id" ] || fail "API token create returned no id: $token_resp"
tokens=$(api_get /api/v1/tokens)
if printf '%s' "$tokens" | grep -qF "$token_secret"; then
    fail "API token list leaked raw secret"
fi
pass "API token list hides raw secret"
bearer_cfg=$(curl -sS -m 20 -H "Authorization: Bearer $token_secret" "$BASE/api/v1/config")
assert_contains "$bearer_cfg" '"version"' "API token bearer authenticated config read without CSRF"
code=$(curl -sS -m 20 -o "$TMPROOT/bearer-apply.json" -w '%{http_code}' \
    -H "Authorization: Bearer $token_secret" -H 'Content-Type: application/json' \
    -d '{}' "$BASE/api/v1/config/apply")
assert_eq "$code" "403" "viewer API token cannot apply configuration"
del=$(api_csrf DELETE "/api/v1/tokens/$token_id")
assert_contains "$del" '"deleted":true' "API token deleted"
code=$(curl -sS -m 15 -o "$TMPROOT/bearer-after.json" -w '%{http_code}' \
    -H "Authorization: Bearer $token_secret" "$BASE/api/v1/config")
assert_eq "$code" "401" "deleted API token rejected"
pass "API token lifecycle verified"

# RADIUS authentication plus RFC 2866 accounting Start/Stop for admin sessions.
aaa_json='{"enabled":true,"ldap":null,"radius":{"enabled":true,"server":"127.0.0.1","port":18118,"secret":"aaa-live-radius-secret-2026","nas_identifier":"opnrs-aaa-live","timeout_secs":3,"retries":1,"group_attribute":25,"accounting_enabled":true,"accounting_port":18119,"description":"live admin radius"},"totp_required_default":false,"fallback_to_local":true,"default_external_role":"operator","group_role_mappings":[]}'
put_aaa=$(api_csrf PUT /api/v1/auth/aaa "$aaa_json")
assert_contains "$put_aaa" '"enabled":true' "AAA RADIUS accounting config saved"
assert_contains "$put_aaa" '[redacted]' "AAA API redacts RADIUS secret"
if printf '%s' "$put_aaa" | grep -qF 'aaa-live-radius-secret-2026'; then
    fail "AAA API leaked RADIUS secret"
fi
applied_aaa=$(api_csrf POST /api/v1/config/apply '{}')
assert_contains "$applied_aaa" '"applied":true' "AAA RADIUS accounting configuration applied"
rad_login=$(curl -sS -m 20 -c "$TMPROOT/rad-cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"radiususer\",\"password\":\"$RADIUS_PASS\"}" "$BASE/api/v1/auth/login")
assert_contains "$rad_login" '"username":"radiususer"' "external RADIUS admin login succeeded"
assert_contains "$rad_login" '"role":"operator"' "RADIUS default external role mapped"
csrf_rad=$(printf '%s' "$rad_login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$csrf_rad" ] || fail "RADIUS login response missing csrf token"
wait_acct_pattern 'code=4 user=radiususer status=1' "RADIUS admin accounting Start packet captured"
rad_logout=$(curl -sS -m 20 -b "$TMPROOT/rad-cookies" -H "X-CSRF-Token: $csrf_rad" \
    -X POST "$BASE/api/v1/auth/logout")
assert_contains "$rad_logout" '"logged_out":true' "RADIUS admin session logged out"
wait_acct_pattern 'code=4 user=radiususer status=2' "RADIUS admin accounting Stop packet captured"
pass "RADIUS admin accounting Start/Stop live verified"

# Automatic encrypted backup configuration and immediate run.
backup_put=$(api_csrf PUT /api/v1/backup \
    '{"enabled":true,"passphrase":"Auto-Backup-Passphrase-2026","interval_secs":60,"remote_url":null,"remote_token":null,"keep":2}')
assert_contains "$backup_put" '"enabled":true' "automatic backup config saved"
assert_contains "$backup_put" '[redacted]' "automatic backup API redacts passphrase"
if printf '%s' "$backup_put" | grep -qF 'Auto-Backup-Passphrase-2026'; then
    fail "automatic backup API leaked passphrase"
fi
applied_backup=$(api_csrf POST /api/v1/config/apply '{}')
assert_contains "$applied_backup" '"applied":true' "automatic backup configuration applied"
backup_run=$(api_csrf POST /api/v1/backup/run '{}')
assert_contains "$backup_run" '"created":true' "automatic backup run created encrypted file"
if ! ls "$ROOT/var/db/opnrs/backups/auto"/*.opnrsbak >/dev/null 2>&1; then
    fail "automatic backup file not found under root var/db/opnrs/backups/auto"
fi
pass "automatic encrypted backup run verified"

# mTLS HTTPS listener: require a client certificate signed by the configured CA.
mkdir -p "$CERTS"
chmod 700 "$CERTS"
cat > "$CERTS/ca.cnf" <<'CNF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = OPNRS Live mTLS CA
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
CNF
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$CERTS/ca.key" -out "$CERTS/ca.crt" \
    -days 2 -config "$CERTS/ca.cnf" -extensions v3_ca > "$LOG_DIR/aaa-tls-ca.log" 2>&1 \
    || fail "openssl mTLS CA generation failed: $(cat "$LOG_DIR/aaa-tls-ca.log")"
for name in server client; do
    cat > "$CERTS/$name.cnf" <<CNF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = $name
CNF
    openssl req -new -newkey rsa:2048 -nodes -keyout "$CERTS/$name.key" \
        -out "$CERTS/$name.csr" -config "$CERTS/$name.cnf" \
        > "$LOG_DIR/aaa-tls-$name-csr.log" 2>&1 \
        || fail "openssl $name CSR generation failed: $(cat "$LOG_DIR/aaa-tls-$name-csr.log")"
done
cat > "$CERTS/server.ext" <<'EXT'
basicConstraints = CA:FALSE
keyUsage = digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1
EXT
cat > "$CERTS/client.ext" <<'EXT'
basicConstraints = CA:FALSE
keyUsage = digitalSignature,keyEncipherment
extendedKeyUsage = clientAuth
EXT
( cd "$CERTS" && openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key \
    -CAserial server.srl -CAcreateserial -out server.crt -days 2 -extfile server.ext ) \
    > "$LOG_DIR/aaa-tls-server-cert.log" 2>&1 \
    || fail "openssl server cert signing failed: $(cat "$LOG_DIR/aaa-tls-server-cert.log")"
( cd "$CERTS" && openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key \
    -CAserial client.srl -CAcreateserial -out client.crt -days 2 -extfile client.ext ) \
    > "$LOG_DIR/aaa-tls-client-cert.log" 2>&1 \
    || fail "openssl client cert signing failed: $(cat "$LOG_DIR/aaa-tls-client-cert.log")"

"$OPNRSD" init --root "$TLSROOT" --hostname tls --domain live.example \
    --listen "127.0.0.1:$TLS_PORT" --admin-password "$PASS" >/dev/null
"$OPNRSD" serve --root "$TLSROOT" --no-sandbox --listen "127.0.0.1:$TLS_PORT" \
    --admin-password "$PASS" > "$LOG_DIR/aaa-tls-bootstrap-serve.log" 2>&1 &
SPID2=$!
wait_tcp_loopback "$TLS_PORT" 80 || fail "bootstrap opnrsd serve did not start on $TLS_PORT"
tls_base="http://127.0.0.1:$TLS_PORT"
tls_login=$(curl -sS -m 20 -c "$TMPROOT/tls-bootstrap.cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" "$tls_base/api/v1/auth/login")
tls_csrf=$(printf '%s' "$tls_login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$tls_csrf" ] || fail "bootstrap TLS config login failed: $tls_login"
web_put=$(curl -sS -m 20 -b "$TMPROOT/tls-bootstrap.cookies" -H "X-CSRF-Token: $tls_csrf" \
    -H 'Content-Type: application/json' -X PUT \
    -d "$(printf '{"listen":"127.0.0.1:%s","tls":{"cert_path":"%s/server.crt","key_path":"%s/server.key","client_ca_path":"%s/ca.crt","require_client_cert":true}}' \
        "$TLS_PORT" "$CERTS" "$CERTS" "$CERTS")" "$tls_base/api/v1/web")
assert_contains "$web_put" '"require_client_cert":true' "mTLS web settings saved"
kill "$SPID2" 2>/dev/null || true
SPID2=""
sleep 0.5

"$OPNRSD" serve --root "$TLSROOT" --no-sandbox > "$LOG_DIR/aaa-tls-serve.log" 2>&1 &
TLSSPID=$!
tls_ready=0
i=0
while [ "$i" -lt 100 ]; do
    if curl -sS -m 2 --cacert "$CERTS/ca.crt" --cert "$CERTS/client.crt" \
        --key "$CERTS/client.key" "https://127.0.0.1:$TLS_PORT/api/v1/health" \
        > "$TMPROOT/tls-health.json" 2>/dev/null; then
        tls_ready=1
        break
    fi
    sleep 0.5
    i=$((i + 1))
done
[ "$tls_ready" = 1 ] || fail "mTLS HTTPS serve did not become ready: $(tail -20 "$LOG_DIR/aaa-tls-serve.log")"
assert_contains "$(cat "$TMPROOT/tls-health.json")" '"status":"ok"' "mTLS HTTPS health responded with client certificate"
if curl -sS -m 5 --cacert "$CERTS/ca.crt" "https://127.0.0.1:$TLS_PORT/api/v1/health" \
    > "$TMPROOT/tls-no-client.out" 2> "$TMPROOT/tls-no-client.err"; then
    fail "mTLS HTTPS accepted request without a client certificate"
fi
pass "mTLS HTTPS rejected request without client certificate"
tls_login_ok=$(curl -sS -m 15 --cacert "$CERTS/ca.crt" --cert "$CERTS/client.crt" \
    --key "$CERTS/client.key" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" \
    "https://127.0.0.1:$TLS_PORT/api/v1/auth/login")
assert_contains "$tls_login_ok" '"username":"admin"' "mTLS HTTPS admin login succeeded"
pass "mTLS listener and AAA/security live test complete"
