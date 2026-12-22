#!/bin/sh
# Live captive portal LDAP and Active Directory authentication.
#
# Runs a real OpenBSD ldapd(8) with TLS (LDAPS) and a directory namespace,
# then authenticates through the public captive portal:
#   Phase A: auth_methods=["ldap"]            -> alice signs in via LDAP
#   Phase B: auth_methods=["active_directory"] -> bob signs in via AD path
# Wrong passwords must be rejected in both phases, and successful logins
# must add the client address to the opnrs_cp_authed pf table.
. "$(dirname "$0")/lib.sh"
cleanup() {
    [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null || true
    [ -n "${LPID:-}" ] && kill "$LPID" 2>/dev/null || true
    if [ -d "${STATE_DIR:-}/ldap-certs-backup" ]; then
        rm -rf /etc/ldap/certs
        mkdir -p /etc/ldap/certs
        cp -Rp "$STATE_DIR/ldap-certs-backup/." /etc/ldap/certs/ 2>/dev/null || true
    fi
    rm -rf /tmp/opnrs-ldap
    restore_system
}
trap cleanup EXIT INT TERM
backup_system
need_cmd curl
need_cmd openssl
need_cmd ldapd

D=/tmp/opnrs-ldap
PASS='Portal-Ldap-Passw0rd#2026'
ALICE_PASS='Alice-Passw0rd#2026'
BOB_PASS='Bob-Passw0rd#2026'
ROOT_PW='Ldap-Root-Passw0rd#2026'
LDAPADD=${LDAPADD:-/usr/local/bin/ldapadd}
LDAPSEARCH=${LDAPSEARCH:-/usr/local/bin/ldapsearch}

CLEANUP_IFACES="vether0"
create_vether vether0

# Preserve whatever is in the system cert directory and install a lab CA and
# server certificate for 127.0.0.1.
rm -rf "$STATE_DIR/ldap-certs-backup"
mkdir -p "$STATE_DIR/ldap-certs-backup"
if [ -d /etc/ldap/certs ]; then
    cp -Rp /etc/ldap/certs/. "$STATE_DIR/ldap-certs-backup/" 2>/dev/null || true
fi
rm -rf "$D"
mkdir -p "$D/data"
chown _ldapd "$D/data" 2>/dev/null || true
chmod 700 "$D/data"
(
    cd "$D" || exit 1
    openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 2 \
        -keyout ca.key -out ca.crt -subj "/CN=OPNrs Lab CA" >/dev/null 2>&1
    openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr \
        -subj "/CN=127.0.0.1" >/dev/null 2>&1
    printf 'subjectAltName=IP:127.0.0.1\n' > san.cnf
    openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
        -days 2 -sha256 -extfile san.cnf -out server.crt >/dev/null 2>&1
) || fail "cannot generate LDAP TLS certificates"
mkdir -p /etc/ldap/certs
cp "$D/server.crt" /etc/ldap/certs/127.0.0.1.crt
cp "$D/server.key" /etc/ldap/certs/127.0.0.1.key
chmod 644 /etc/ldap/certs/127.0.0.1.crt /etc/ldap/certs/127.0.0.1.key

cat > "$D/ldapd.conf" <<EOF
schema "/etc/ldap/core.schema"
schema "/etc/ldap/inetorgperson.schema"
schema "/etc/ldap/nis.schema"
schema "/etc/ldap/bsd.schema"
listen on 127.0.0.1 port 1636 ldaps
namespace "dc=lab,dc=example" {
    rootdn "cn=admin,dc=lab,dc=example"
    rootpw "$ROOT_PW"
    index objectClass
    index uid
    index cn
}
EOF
chmod 600 "$D/ldapd.conf"
ldapd -n -r "$D/data" -f "$D/ldapd.conf" > "$LOG_DIR/ldapd-check.log" 2>&1 \
    || fail "ldapd configtest failed: $(cat "$LOG_DIR/ldapd-check.log")"
ldapd -d -r "$D/data" -f "$D/ldapd.conf" > "$LOG_DIR/ldapd.log" 2>&1 &
LPID=$!
sleep 2
kill -0 "$LPID" 2>/dev/null || fail "ldapd did not start: $(cat "$LOG_DIR/ldapd.log")"

cat > "$D/entries.ldif" <<'EOF'
dn: dc=lab,dc=example
objectClass: top
objectClass: domain
dc: lab

dn: ou=users,dc=lab,dc=example
objectClass: organizationalUnit
ou: users

dn: uid=alice,ou=users,dc=lab,dc=example
objectClass: inetOrgPerson
uid: alice
cn: Alice User
sn: User
mail: alice@lab.example
userPassword: Alice-Passw0rd#2026

dn: uid=bob,ou=users,dc=lab,dc=example
objectClass: inetOrgPerson
uid: bob
cn: Bob User
sn: User
mail: bob@lab.example
userPassword: Bob-Passw0rd#2026
EOF
LDAPTLS_CACERT="$D/ca.crt" "$LDAPADD" -x -H ldaps://127.0.0.1:1636 \
    -D "cn=admin,dc=lab,dc=example" -w "$ROOT_PW" -f "$D/entries.ldif" \
    > "$LOG_DIR/ldapadd.log" 2>&1 \
    || fail "ldapadd failed: $(cat "$LOG_DIR/ldapadd.log")"
pass "live ldapd directory started with TLS and test users"

# Verify the directory independently of OPNrs before testing the portal.
LDAPTLS_CACERT="$D/ca.crt" "$LDAPSEARCH" -x -H ldaps://127.0.0.1:1636 \
    -D "uid=alice,ou=users,dc=lab,dc=example" -w "$ALICE_PASS" \
    -b "uid=alice,ou=users,dc=lab,dc=example" -s base mail \
    > "$LOG_DIR/ldapsearch.log" 2>&1 \
    || fail "ldapsearch with alice credentials failed: $(cat "$LOG_DIR/ldapsearch.log")"
assert_contains "$(cat "$LOG_DIR/ldapsearch.log")" 'mail: alice@lab.example' \
    "ldapd accepts alice credentials and returns her entry"
if LDAPTLS_CACERT="$D/ca.crt" "$LDAPSEARCH" -x -H ldaps://127.0.0.1:1636 \
    -D "uid=alice,ou=users,dc=lab,dc=example" -w 'wrong-password' \
    -b "uid=alice,ou=users,dc=lab,dc=example" -s base mail \
    > "$LOG_DIR/ldapsearch-bad.log" 2>&1; then
    fail "ldapd accepted a wrong password"
fi
pass "ldapd rejects a wrong password"

portal_phase() {
    phase="$1"
    fixture="$2"
    method="$3"
    user="$4"
    password="$5"
    expect="$6"

    apply_fixture "$fixture" "$PASS"
    "$OPNRSD" serve --root / --no-sandbox --listen 127.0.0.1:18097 \
        --admin-password "$PASS" > "$LOG_DIR/portal-$phase-serve.log" 2>&1 &
    SPID=$!
    wait_tcp_loopback 18097 60 || fail "opnrsd serve did not start on 18097 ($phase)"
    portal_listener=0
    i=0
    while [ "$i" -lt 60 ]; do
        if nc -z -w 1 10.250.0.1 18088 2>/dev/null; then
            portal_listener=1
            break
        fi
        sleep 1
        i=$((i + 1))
    done
    [ "$portal_listener" = 1 ] || fail "portal listener did not start ($phase)"

    jar="$STATE_DIR/portal-$phase-cookies"
    # Each attempt starts from a fresh portal page: the auth response can
    # rotate the CSRF cookie, so a stale form token is rejected with 400.
    portal_attempt() {
        _page=$(curl -sS -m 20 -b "$jar" -c "$jar" \
            http://10.250.0.1:18088/portal) || fail "cannot fetch portal page ($phase)"
        _csrf=$(printf '%s' "$_page" | sed -n 's/.*name="_csrf" value="\([^"]*\)".*/\1/p' | head -1)
        [ -n "$_csrf" ] || fail "portal page missing csrf token ($phase)"
        curl -sS -m 30 -b "$jar" -c "$jar" \
            -d "_csrf=$_csrf" -d "method=$1" -d "username=$2" \
            --data-urlencode "password=$3" \
            http://10.250.0.1:18088/portal/auth
    }

    page=$(curl -sS -m 20 -c "$jar" http://10.250.0.1:18088/portal) \
        || fail "cannot fetch portal page ($phase)"
    assert_contains "$page" "Live $phase Portal" "portal page served ($phase)"

    # Wrong password must be rejected before the successful login creates a
    # session for this client address.
    bad=$(portal_attempt "$method" "$user" definitely-wrong) \
        || fail "portal auth request failed ($phase)"
    assert_contains "$bad" 'Invalid username or password' \
        "portal rejects a wrong password ($phase)"

    ok=$(portal_attempt "$method" "$user" "$password") \
        || fail "portal auth request failed ($phase)"
    assert_contains "$ok" "$expect" "portal authenticates $user ($phase)"
    table=$(pfctl -t opnrs_cp_authed -T show 2>&1)
    assert_contains "$table" '10.250.0.1' "portal login adds client to pf table ($phase)"

    kill "$SPID" 2>/dev/null || true
    SPID=""
}

# ---- Phase A: LDAP authentication ----------------------------------------
portal_phase LDAP captiveportal_ldap.toml ldap alice "$ALICE_PASS" \
    'Connected as alice (ldap)'

# ---- Phase B: Active Directory authentication ----------------------------
pfctl -t opnrs_cp_authed -T flush >/dev/null 2>&1 || true
portal_phase AD captiveportal_ad.toml active_directory bob "$BOB_PASS" \
    'Connected as bob (active directory)'

# ---- Phase C: administrator AAA LDAP login ------------------------------
# The same live directory backs the admin/API external authentication path.
"$OPNRSD" serve --root / --no-sandbox --listen 127.0.0.1:18097 \
    --admin-password "$PASS" > "$LOG_DIR/aaa-ldap-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback 18097 60 || fail "opnrsd serve did not start for AAA LDAP phase"

login=$(curl -sS -m 90 -c "$STATE_DIR/aaa-cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" \
    http://127.0.0.1:18097/api/v1/auth/login)
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$csrf" ] || fail "admin login failed for AAA LDAP phase"

aaa_json="{\"enabled\":true,\"ldap\":{\"enabled\":true,\"url\":\"ldaps://127.0.0.1:1636\",\"bind_dn\":null,\"bind_password\":null,\"base_dn\":\"ou=users,dc=lab,dc=example\",\"user_filter\":\"(uid={username})\",\"group_attribute\":\"memberOf\",\"timeout_secs\":5,\"tls_ca_path\":\"$D/ca.crt\",\"verify_tls\":true,\"description\":\"live aaa ldap\"},\"radius\":null,\"totp_required_default\":false,\"fallback_to_local\":true,\"default_external_role\":\"operator\",\"group_role_mappings\":[]}"
put=$(curl -sS -m 90 -b "$STATE_DIR/aaa-cookies" -H "X-CSRF-Token: $csrf" \
    -H 'Content-Type: application/json' -X PUT -d "$aaa_json" \
    http://127.0.0.1:18097/api/v1/auth/aaa)
assert_contains "$put" '"enabled":true' "AAA LDAP config saved"
if printf '%s' "$put" | grep -qF 'Ldap-Root-Passw0rd'; then
    fail "AAA API leaked the LDAP bind password"
fi
ok=$(curl -sS -m 90 -o "$STATE_DIR/aaa-login.json" -w '%{http_code}' \
    -H 'Content-Type: application/json' \
    -d "{\"username\":\"alice\",\"password\":\"$ALICE_PASS\"}" \
    http://127.0.0.1:18097/api/v1/auth/login)
assert_eq "$ok" "200" "administrator login through AAA LDAP succeeded"
assert_contains "$(cat "$STATE_DIR/aaa-login.json")" '"role":"operator"' \
    "AAA LDAP default external role applied"
bad=$(curl -sS -m 90 -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
    -d '{"username":"alice","password":"wrong-aaa-password"}' \
    http://127.0.0.1:18097/api/v1/auth/login)
assert_eq "$bad" "401" "AAA LDAP rejects a wrong password"

pass "captive portal LDAP and Active Directory live test complete"
