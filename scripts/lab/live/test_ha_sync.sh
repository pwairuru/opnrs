#!/bin/sh
# Live HA config sync round trip: sender posts full config to a peer receiver
# on the same OpenBSD host over HTTPS (real TLS, bearer token, validation and
# apply). The receiver uses a self-signed lab certificate and the sender sets
# verify_tls=false.
. "$(dirname "$0")/lib.sh"
cleanup() {
    [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null || true
    restore_system
}
trap cleanup EXIT INT TERM
backup_system
need_cmd curl
need_cmd perl
need_cmd openssl
CLEANUP_IFACES="vether0"
create_vether vether0
PASS='HaSync-Passw0rd#2026'
apply_fixture ha_sync.toml "$PASS"
cat > "$STATE_DIR/ha-ca.cnf" <<'CNF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = OPNrs HA Lab CA
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
CNF
cat > "$STATE_DIR/ha-server.cnf" <<'CNF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = 127.0.0.1
[v3]
basicConstraints = CA:FALSE
subjectAltName = IP:127.0.0.1
CNF
(
    cd "$STATE_DIR" || exit 1
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout ha-ca.key \
        -out ha-ca.crt -config ha-ca.cnf
    openssl req -newkey rsa:2048 -nodes -keyout ha.key -out ha.csr \
        -config ha-server.cnf
    openssl x509 -req -in ha.csr -CA ha-ca.crt -CAkey ha-ca.key -CAcreateserial \
        -days 2 -extfile ha-server.cnf -extensions v3 -out ha.crt
) > "$LOG_DIR/ha-cert.log" 2>&1 \
    || fail "cannot generate HA sync TLS certificate"
# The runtime HTTP client trusts SSL_CERT_FILE, so the peer's lab CA is
# trusted without touching the system bundle.
HA_CA="$STATE_DIR/ha-ca.crt"
chmod 600 "$STATE_DIR/ha.key"
BASE=https://127.0.0.1:18096
SSL_CERT_FILE="$HA_CA" "$OPNRSD" serve --root / --no-sandbox --listen 127.0.0.1:18096 \
    --tls-cert "$STATE_DIR/ha.crt" --tls-key "$STATE_DIR/ha.key" \
    --admin-password "$PASS" > "$LOG_DIR/ha-sync.log" 2>&1 &
SPID=$!
wait_tcp_loopback 18096 40 || fail "opnrsd serve did not start"
login=$(curl -ksS -m 15 -c "$STATE_DIR/cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" "$BASE/api/v1/auth/login")
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$csrf" ] || fail "admin login failed"
token_json=$(curl -ksS -m 15 -b "$STATE_DIR/cookies" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -d '{"name":"ha-peer","role":"admin"}' "$BASE/api/v1/tokens")
peertoken=$(printf '%s' "$token_json" | perl -MJSON::PP -0777 -ne '$j=decode_json($_); print $j->{data}{secret}')
[ -n "$peertoken" ] || fail "API token creation failed"
ha=$(curl -ksS -m 15 -b "$STATE_DIR/cookies" "$BASE/api/v1/ha")
new_ha=$(printf '%s' "$ha" | PEER_TOKEN="$peertoken" perl -MJSON::PP -0777 -ne '
  my $j=decode_json($_);
  my $h=$j->{data};
  $h->{enabled}=JSON::PP::true;
  $h->{config_sync}{enabled}=JSON::PP::true;
  $h->{config_sync}{peer_url}="https://127.0.0.1:18096";
  $h->{config_sync}{peer_token}=$ENV{PEER_TOKEN};
  $h->{config_sync}{auto_push}=JSON::PP::false;
  print encode_json($h);
')
put=$(curl -ksS -m 15 -b "$STATE_DIR/cookies" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -X PUT -d "$new_ha" "$BASE/api/v1/ha")
if ! printf '%s' "$put" | grep -q '"enabled":true'; then
    fail "HA config_sync saved via API (response: $(printf '%s' "$put" | sed "s/$peertoken/[redacted]/g"))"
fi
pass "HA config_sync saved via API"
if printf '%s' "$put" | grep -qF "$peertoken"; then fail "HA API leaked peer token"; fi
ha_applied=$(curl -ksS -m 30 -b "$STATE_DIR/cookies" -H "X-CSRF-Token: $csrf" \
    -H 'Content-Type: application/json' -X POST -d '{}' "$BASE/api/v1/config/apply")
assert_contains "$ha_applied" '"applied":true' "HA configuration applied before sync"
before=$(curl -ksS -m 15 -b "$STATE_DIR/cookies" "$BASE/api/v1/revisions" | perl -MJSON::PP -0777 -ne '$j=decode_json($_); print $j->{meta}{count}')
res=$(curl -ksS -m 30 -b "$STATE_DIR/cookies" -H "X-CSRF-Token: $csrf" -X POST \
    "$BASE/api/v1/ha/sync-now")
assert_contains "$res" '"ok":true' "HA sync-now succeeded"
assert_contains "$res" '"status":200' "peer receiver returned 200"
after=$(curl -ksS -m 15 -b "$STATE_DIR/cookies" "$BASE/api/v1/revisions" | perl -MJSON::PP -0777 -ne '$j=decode_json($_); print $j->{meta}{count}')
if [ "$after" -gt "$before" ]; then pass "peer saved synced configuration as new revision ($before -> $after)"; else fail "no new revision after sync ($before -> $after)"; fi
audit=$(curl -ksS -m 15 -b "$STATE_DIR/cookies" "$BASE/api/v1/audit?limit=50")
assert_contains "$audit" '"action":"config.sync"' "audit log records peer config sync"
if printf '%s' "$audit" | grep -qF "$peertoken"; then fail "audit log leaked peer token"; fi
pass "HA config sync live test complete"
