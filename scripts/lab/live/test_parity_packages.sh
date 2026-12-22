#!/bin/sh
# Live offline package/plugin lifecycle, package manager API/UI and firmware check.
. "$(dirname "$0")/lib.sh"

PASS='Packages-Live-Passw0rd#2026'
SERVE_PORT=18160
BUNDLE=/usr/local/share/opnrs/packages
TMPROOT=/tmp/opnrs-parity-packages
PKG_BEFORE="$STATE_DIR/pkg-before.txt"
PKG_AFTER="$STATE_DIR/pkg-after.txt"
INSTALLED_BY_TEST=0
SPID=""

pkg_names() {
    pkg_info -a 2>/dev/null | awk '{print $1}' | sort -u
}

snapshot_before_packages() {
    pkg_names > "$PKG_BEFORE" || true
}

compute_new_pkgs() {
    NEW_PKGS=""
    [ -f "$PKG_BEFORE" ] || return 0
    pkg_names > "$PKG_AFTER" || true
    NEW_PKGS=$(comm -13 "$PKG_BEFORE" "$PKG_AFTER" | tr '\n' ' ')
}

remove_new_packages() {
    compute_new_pkgs
    [ -n "${NEW_PKGS:-}" ] || return 0
    to_delete=""
    for p in $NEW_PKGS; do
        if pkg_info -e "$p" >/dev/null 2>&1; then
            to_delete="$to_delete $p"
        fi
    done
    [ -n "$to_delete" ] || return 0
    log "cleanup: removing packages installed by this test:$to_delete"
    pkg_delete $to_delete >/dev/null 2>&1 || {
        for p in $to_delete; do
            pkg_delete -f "$p" >/dev/null 2>&1 || true
        done
    }
}

cleanup() {
    [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null || true
    if [ "$INSTALLED_BY_TEST" = 1 ]; then
        remove_new_packages
    fi
    rm -rf "$TMPROOT"
    restore_system
}
trap cleanup EXIT INT TERM

backup_system
need_cmd curl
need_cmd perl
need_cmd pkg_info
[ -f "$BUNDLE/manifest.txt" ] || fail "offline package bundle missing: $BUNDLE/manifest.txt"

TARGET=""
for p in openvpn squid suricata; do
    if ! pkg_info -e "$p-*" >/dev/null 2>&1; then
        TARGET="$p"
        break
    fi
done
[ -n "$TARGET" ] || {
    log "all catalog packages already installed; skipping install/remove lifecycle"
    pass "package catalog already installed; lifecycle not exercisable in this lab"
    exit 0
}
awk -F '\t' -v t="$TARGET" '$1 == t { found = 1 } END { exit !found }' "$BUNDLE/manifest.txt" \
    || fail "offline bundle manifest has no entry for $TARGET"
log "testing package lifecycle with catalog package: $TARGET"

snapshot_before_packages
rm -rf "$TMPROOT"
"$OPNRSD" init --root "$TMPROOT" --hostname pkg --domain live.example \
    --listen "127.0.0.1:$SERVE_PORT" --admin-password "$PASS" >/dev/null
mkdir -p "$TMPROOT/usr/local/share/opnrs"
ln -s "$BUNDLE" "$TMPROOT/usr/local/share/opnrs/packages"

"$OPNRSD" serve --root "$TMPROOT" --no-sandbox --listen "127.0.0.1:$SERVE_PORT" \
    > "$LOG_DIR/packages-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback "$SERVE_PORT" 80 || fail "opnrsd serve did not start on $SERVE_PORT"

BASE="http://127.0.0.1:$SERVE_PORT"
login=$(curl -sS -m 20 -c "$TMPROOT/cookies" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" "$BASE/api/v1/auth/login")
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
[ -n "$csrf" ] || fail "admin login failed: $login"

api_get() {
    curl -sS -m 30 -b "$TMPROOT/cookies" "$BASE$1"
}
api_post() {
    _body="${2:-}"
    [ -n "$_body" ] || _body='{}'
    curl -sS -m 240 -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" \
        -H 'Content-Type: application/json' -d "$_body" "$BASE$1"
}

# Package manager API lists the catalog with bundled state from the offline manifest.
pkgs=$(api_get /api/v1/packages)
assert_contains "$pkgs" "\"name\":\"$TARGET\"" "package API lists $TARGET"
assert_contains "$pkgs" '"bundled":true' "package API reports offline bundle availability"
printf '%s' "$pkgs" | TARGET="$TARGET" perl -MJSON::PP -0777 -ne '
    my $j = decode_json($_);
    my ($p) = grep { $_->{name} eq $ENV{TARGET} } @{$j->{data}};
    exit((defined $p && !$p->{installed} && $p->{bundled} && $j->{meta}{count} == 3) ? 0 : 1);
' || fail "package API did not show $TARGET uninstalled and bundled: $pkgs"
pass "package API shows catalog count, uninstalled state and bundle state"

page=$(curl -sS -m 20 -b "$TMPROOT/cookies" "$BASE/system/packages")
assert_contains "$page" "$TARGET" "packages UI lists $TARGET"
assert_contains "$page" 'offline ISO package bundle' "packages UI mentions offline ISO bundle"
assert_contains "$page" "/system/packages/$TARGET/install" "packages UI offers install action"

# Firmware metadata/status, API check and UI check (dry run only, never update).
fw=$(api_get /api/v1/firmware)
assert_contains "$fw" '"check_command":"fw_update -n"' "firmware API check command"
assert_contains "$fw" '"update_command":"fw_update -a"' "firmware API update command"
fwpage=$(curl -sS -m 20 -b "$TMPROOT/cookies" "$BASE/system/firmware")
assert_contains "$fwpage" 'fw_update -n' "firmware UI shows check command"
assert_contains "$fwpage" '/system/firmware/check' "firmware UI shows check action"
fwcheck=$(curl -sS -m 240 -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" -X POST \
    "$BASE/api/v1/firmware/check")
assert_contains "$fwcheck" '"status":' "firmware check API returned command status"
assert_contains "$fwcheck" '"stdout":' "firmware check API returned command output"
assert_contains "$fwcheck" '"stderr":' "firmware check API returned command stderr"
fwui_code=$(curl -sS -m 180 -o "$TMPROOT/fw-ui.out" -w '%{http_code}' \
    -b "$TMPROOT/cookies" --data-urlencode "_csrf=$csrf" \
    "$BASE/system/firmware/check")
assert_eq "$fwui_code" "303" "firmware check UI redirected with result"

# Plugin enable installs the catalog package from the offline bundle.
INSTALLED_BY_TEST=1
enabled=$(api_post "/api/v1/plugins/$TARGET/enable" '{}')
assert_contains "$enabled" "\"packages_installed\":[\"$TARGET\"]" "plugin enable installed package from bundle"
assert_contains "$enabled" '"enabled":true' "plugin enable response marked enabled"
pkg_info -e "$TARGET-*" >/dev/null 2>&1 || fail "pkg_info -e $TARGET-* failed after plugin enable"
compute_new_pkgs
log "packages newly installed by test: ${NEW_PKGS:-<none>}"
case " $NEW_PKGS " in
    *" $TARGET-"*) ;;
    *) fail "package $TARGET not present in pre/post package diff" ;;
esac
pass "pkg_info confirms $TARGET installed"

pkgs2=$(api_get /api/v1/packages)
printf '%s' "$pkgs2" | TARGET="$TARGET" perl -MJSON::PP -0777 -ne '
    my $j = decode_json($_);
    my ($p) = grep { $_->{name} eq $ENV{TARGET} } @{$j->{data}};
    my $required = defined $p && grep { $_ eq $ENV{TARGET} } @{$p->{required_by}};
    exit((defined $p && $p->{installed} && $required) ? 0 : 1);
' || fail "package API did not show installed/required state after enable: $pkgs2"
pass "package API reports installed and required by enabled plugin"

# Removal through the package API is rejected while the plugin requires it.
rm_code=$(curl -sS -m 20 -o "$TMPROOT/remove.json" -w '%{http_code}' \
    -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -d '{}' "$BASE/api/v1/packages/$TARGET/remove")
assert_eq "$rm_code" "409" "package remove rejected while plugin enabled"
assert_contains "$(cat "$TMPROOT/remove.json")" 'required by enabled plugin' "package remove conflict explains plugin dependency"

# Plugin disable removes the package.
disabled=$(api_post "/api/v1/plugins/$TARGET/disable" '{}')
assert_contains "$disabled" "\"packages_removed\":[\"$TARGET\"]" "plugin disable removed package"
assert_contains "$disabled" '"enabled":false' "plugin disable response marked disabled"
if pkg_info -e "$TARGET-*" >/dev/null 2>&1; then
    fail "pkg_info still reports $TARGET installed after plugin disable"
fi
pass "pkg_info confirms $TARGET removed"

audit=$(api_get '/api/v1/audit?limit=50')
assert_contains "$audit" '"action":"plugin.enable"' "audit records plugin enable"
assert_contains "$audit" '"action":"plugin.disable"' "audit records plugin disable"
pass "offline package/plugin lifecycle and firmware check live test complete"
