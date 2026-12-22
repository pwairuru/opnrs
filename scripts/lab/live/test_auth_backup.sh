#!/bin/sh
# Live TOTP login, external-session compatibility and encrypted backup API.
. "$(dirname "$0")/lib.sh"
cleanup() {
    [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null || true
    restore_system
}
trap cleanup EXIT INT TERM
backup_system
need_cmd curl
need_cmd perl
PASS='AuthBackup-Passw0rd#2026'
TMPROOT=/tmp/opnrs-authbackup-live
rm -rf "$TMPROOT"
"$OPNRSD" init --root "$TMPROOT" --hostname auth --domain live.example \
    --listen 127.0.0.1:18099 --admin-password "$PASS" >/dev/null
"$OPNRSD" serve --root "$TMPROOT" --no-sandbox --listen 127.0.0.1:18099 \
    > "$LOG_DIR/auth-backup.log" 2>&1 &
SPID=$!
wait_tcp_loopback 18099 40 || fail "opnrsd serve did not start on 18099"
login=$(curl -sS -m 15 -c "$TMPROOT/cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" http://127.0.0.1:18099/api/v1/auth/login)
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$csrf" ] || fail "admin login failed"

# Encrypted backup export and restore via API.
blob=$(curl -sS -m 20 -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -d '{"passphrase":"Live-Backup-Passphrase-2026"}' \
    http://127.0.0.1:18099/api/v1/config/backup/encrypt \
    | perl -MJSON::PP -0777 -ne '$j=decode_json($_); print $j->{data}{data}')
[ -n "$blob" ] || fail "encrypted backup API returned no data"
payload=$(printf '{"passphrase":"Live-Backup-Passphrase-2026","data":"%s","apply":false}' "$blob")
restored=$(curl -sS -m 20 -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -d "$payload" http://127.0.0.1:18099/api/v1/config/backup/decrypt-import)
assert_contains "$restored" '"restored":true' "encrypted backup restored over API"
wrong=$(curl -sS -m 20 -o /dev/null -w '%{http_code}' -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" \
    -H 'Content-Type: application/json' \
    -d "$(printf '{"passphrase":"Wrong-Passphrase-2026","data":"%s","apply":false}' "$blob")" \
    http://127.0.0.1:18099/api/v1/config/backup/decrypt-import)
assert_eq "$wrong" "400" "wrong backup passphrase rejected"

# TOTP enrollment and login.
uid=$(curl -sS -m 15 -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -d '{"username":"otplive","password":"Otp-Live-Passw0rd#42","role":"operator","description":"live totp"}' \
    http://127.0.0.1:18099/api/v1/users \
    | perl -MJSON::PP -0777 -ne '$j=decode_json($_); print $j->{data}{id}')
[ -n "$uid" ] || fail "user create failed"
totp=$(curl -sS -m 15 -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" -X POST \
    "http://127.0.0.1:18099/api/v1/users/$uid/totp/enable")
secret=$(printf '%s' "$totp" | perl -MJSON::PP -0777 -ne '$j=decode_json($_); print $j->{data}{secret}')
[ -n "$secret" ] || fail "totp enable returned no secret"
prev_code=$(SECRET="$secret" perl -MDigest::SHA=hmac_sha1 -e '
my $a="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
my $s=uc($ENV{SECRET}); $s =~ s/[=\s]//g;
my ($bits,$val,@bytes)=(0,0);
for my $ch (split //, $s) {
  my $i=index($a,$ch); die "bad base32" if $i<0;
  $val=($val<<5)|$i; $bits+=5;
  while ($bits>=8) { $bits-=8; push @bytes, ($val>>$bits)&255; }
}
my $key=pack("C*", @bytes);
my $counter=int(time()/30)-1;
my $msg=pack("N2", 0, $counter);
my $mac=hmac_sha1($msg, $key);
my $off=ord(substr($mac,-1)) & 0x0f;
my $bin=substr($mac,$off,4);
my @b=unpack("C4",$bin);
my $n=(($b[0]&0x7f)<<24)|($b[1]<<16)|($b[2]<<8)|$b[3];
my $c=$n % 1000000;
printf "%06d", $c;
')
confirm=$(curl -sS -m 15 -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -X POST -d "{\"code\":\"$prev_code\"}" \
    "http://127.0.0.1:18099/api/v1/users/$uid/totp/confirm")
assert_contains "$confirm" '"totp_enabled":true' "TOTP enrollment confirmed"
no_otp=$(curl -sS -m 15 -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
    -d '{"username":"otplive","password":"Otp-Live-Passw0rd#42"}' \
    http://127.0.0.1:18099/api/v1/auth/login)
assert_eq "$no_otp" "401" "password-only login rejected for TOTP user"
code=$(SECRET="$secret" perl -MDigest::SHA=hmac_sha1 -e '
my $a="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
my $s=uc($ENV{SECRET}); $s =~ s/[=\s]//g;
my ($bits,$val,@bytes)=(0,0);
for my $ch (split //, $s) {
  my $i=index($a,$ch); die "bad base32" if $i<0;
  $val=($val<<5)|$i; $bits+=5;
  while ($bits>=8) { $bits-=8; push @bytes, ($val>>$bits)&255; }
}
my $key=pack("C*", @bytes);
my $counter=int(time()/30);
my $msg=pack("N2", 0, $counter);
my $mac=hmac_sha1($msg, $key);
my $off=ord(substr($mac,-1)) & 0x0f;
my $bin=substr($mac,$off,4);
my @b=unpack("C4",$bin);
my $n=(($b[0]&0x7f)<<24)|($b[1]<<16)|($b[2]<<8)|$b[3];
my $code=$n % 1000000;
printf "%06d", $code;
')
[ -n "$code" ] || fail "failed to compute TOTP code"
ok=$(curl -sS -m 15 -c "$TMPROOT/otp-cookies" -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
    -d "{\"username\":\"otplive\",\"password\":\"Otp-Live-Passw0rd#42\",\"otp\":\"$code\"}" \
    http://127.0.0.1:18099/api/v1/auth/login)
assert_eq "$ok" "200" "TOTP login succeeded with current code"
pass "auth/TOTP/backup live test complete"
