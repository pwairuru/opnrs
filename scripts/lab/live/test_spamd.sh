#!/bin/sh
# Live spamd greylist apply: rendered config and key, spamd-setup dry-run,
# rc.d service, SMTP tarpit banner and PF diversion anchor.
. "$(dirname "$0")/lib.sh"

LIST_DIR=/tmp/opnrs-spamd-list
MAIL_FILES="/etc/mail/spamd.conf /etc/mail/spamd.alloweddomains /etc/mail/spamd.key"

backup_mail() {
    mkdir -p "$STATE_DIR/mail-backup"
    : > "$STATE_DIR/mail-backup/existed"
    for f in $MAIL_FILES; do
        [ -e "$f" ] || continue
        tag=$(printf '%s' "$f" | sed 's#/#_#g')
        cp -p "$f" "$STATE_DIR/mail-backup/$tag"
        printf '%s\n' "$f" >> "$STATE_DIR/mail-backup/existed"
    done
}

restore_mail() {
    [ -f "$STATE_DIR/mail-backup/existed" ] || return 0
    for f in $MAIL_FILES; do
        rm -f "$f"
        if grep -qx "$f" "$STATE_DIR/mail-backup/existed" 2>/dev/null; then
            tag=$(printf '%s' "$f" | sed 's#/#_#g')
            [ -f "$STATE_DIR/mail-backup/$tag" ] && cp -p "$STATE_DIR/mail-backup/$tag" "$f"
        fi
    done
}

cleanup() {
    restore_mail
    restore_system
    rm -rf "$LIST_DIR"
}
trap cleanup EXIT INT TERM
backup_system
backup_mail
CLEANUP_SERVICES="spamd spamlogd"
need_cmd nc
create_vether vether0
rm -rf "$LIST_DIR"
mkdir -p "$LIST_DIR"
printf '192.0.2.0/24\n' > "$LIST_DIR/blacklist.txt"
apply_fixture spamd.toml

[ -f /etc/mail/spamd.conf ] || fail "/etc/mail/spamd.conf was not written"
[ -f /etc/mail/spamd.alloweddomains ] || fail "/etc/mail/spamd.alloweddomains was not written"
[ -f /etc/mail/spamd.key ] || fail "/etc/mail/spamd.key was not written"

conf=$(cat /etc/mail/spamd.conf)
assert_contains "$conf" 'all:\' "spamd.conf has all: order entry"
assert_contains "$conf" 'liveblack' "spamd.conf defines liveblack list"
assert_contains "$conf" ':file=/tmp/opnrs-spamd-list/blacklist.txt' "spamd.conf references local list source"
assert_contains "$conf" '554 5.7.1 Blacklisted by OPNrs live spamd test' "spamd.conf includes rejection message"
allowed=$(cat /etc/mail/spamd.alloweddomains)
assert_contains "$allowed" 'example.test' "spamd.alloweddomains contains allowed domain"
assert_contains "$(cat /etc/mail/spamd.key)" 'LiveSpamdSyncKey-2026' "spamd.key contains rendering of sync_key"
mode=$(stat -f '%Lp' /etc/mail/spamd.key 2>/dev/null || echo "")
assert_eq "$mode" "600" "spamd.key mode 0600 (contains sync key)"

rc=$(cat /etc/rc.conf.local 2>/dev/null || true)
assert_contains "$rc" 'spamd_flags="' "spamd flags written to rc.conf.local"
assert_contains "$rc" '-p 18025' "spamd flags contain port 18025"
assert_contains "$rc" '-h spamd.live.example' "spamd flags contain banner hostname"
if printf '%s' "$rc" | grep -qF 'LiveSpamdSyncKey-2026'; then
    fail "sync key leaked into rc.conf.local flags"
else
    pass "sync key is not present in daemon flags"
fi

setup_out="$LOG_DIR/$TEST_NAME.spamd-setup.out"
if /usr/libexec/spamd-setup -n > "$setup_out" 2>&1; then
    pass "spamd-setup -n accepted rendered spamd.conf"
else
    cat "$setup_out" >&2 || true
    fail "spamd-setup -n failed for rendered spamd.conf"
fi

assert_running spamd
wait_tcp_loopback 18025 20 || fail "spamd did not listen on 127.0.0.1:18025"
pass "spamd listening on 127.0.0.1:18025"

banner=""
for i in 1 2 3 4 5; do
    banner=$( (printf 'QUIT\r\n'; sleep 1) | nc -w 2 127.0.0.1 18025 2>/dev/null | head -1 || true)
    case "$banner" in
        *220*) break ;;
    esac
    sleep 0.3
done
assert_contains "$banner" '220' "spamd returned SMTP tarpit banner"

anchor=$(pfctl -a opnrs-plugin-spamd -sr 2>&1 || true)
assert_contains "$anchor" 'on vether0' "PF spamd anchor references vether0"
assert_contains "$anchor" 'divert-to 127.0.0.1 port 18025' "PF spamd anchor diverts SMTP to spamd"
pass "spamd live apply/config/key/service/PF test complete"
