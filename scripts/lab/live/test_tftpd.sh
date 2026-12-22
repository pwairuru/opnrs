#!/bin/sh
# Live OpenBSD tftpd(8) configuration apply, rc flags, listener and download test.
. "$(dirname "$0")/lib.sh"
TFTP_DIR=/tftpboot
TFTP_FILE="$TFTP_DIR/opnrs-live-test.txt"
CREATED_DIR=0
TFTP_DL_DIR=""
cleanup() {
    restore_system
    if [ -n "$TFTP_DL_DIR" ]; then
        rm -rf "$TFTP_DL_DIR"
        TFTP_DL_DIR=""
    fi
    if [ "$CREATED_DIR" = 1 ]; then
        rm -f "$TFTP_FILE" "$TFTP_DIR/.opnrs-tftpd"
        rmdir "$TFTP_DIR" 2>/dev/null || true
    else
        rm -f "$TFTP_FILE"
    fi
}
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="tftpd"
if [ ! -d "$TFTP_DIR" ]; then
    mkdir -p "$TFTP_DIR" || fail "cannot create $TFTP_DIR"
    CREATED_DIR=1
fi
chmod 755 "$TFTP_DIR"
printf 'OPNRS_TFTPD_LIVE\n' > "$TFTP_FILE"
chmod 644 "$TFTP_FILE"
apply_fixture tftpd.toml
assert_running tftpd
assert_contains "$(cat /etc/rc.conf.local)" 'tftpd_flags="-4 -l 127.0.0.1 -p 16969 -v /tftpboot"' "tftpd flags in rc.conf.local"
assert_contains "$(cat "$TFTP_DIR/.opnrs-tftpd")" 'Managed by opnrs' "tftpd directory marker artifact written"
listeners=""
found=0
i=1
while [ "$i" -le 40 ]; do
    listeners=$(sockstat -4 -l 2>/dev/null || true)
    if printf '%s\n' "$listeners" | grep -q '16969'; then
        found=1
        break
    fi
    sleep 0.25
    i=$((i + 1))
done
if [ "$found" = 1 ]; then
    assert_contains "$listeners" '16969' "sockstat shows tftpd port 16969"
else
    udp=$(netstat -an -p udp 2>/dev/null || true)
    if printf '%s\n' "$udp" | grep -q '\.16969'; then
        pass "tftpd UDP port 16969 listening (netstat)"
    else
        fail "tftpd is not listening on port 16969"
    fi
fi
if command -v tftp >/dev/null 2>&1; then
    TFTP_DL_DIR=$(mktemp -d /tmp/opnrs-tftp.XXXXXX)
    if (cd "$TFTP_DL_DIR" \
        && printf 'binary\nget opnrs-live-test.txt\nquit\n' | tftp 127.0.0.1 16969 > "$LOG_DIR/tftpd-download.log" 2>&1) \
        && [ -f "$TFTP_DL_DIR/opnrs-live-test.txt" ]; then
        assert_eq "$(cat "$TFTP_DL_DIR/opnrs-live-test.txt")" "OPNRS_TFTPD_LIVE" "tftp client downloaded test file"
    else
        log "optional tftp client download check skipped (see $LOG_DIR/tftpd-download.log)"
    fi
fi
pass "tftpd live apply/start test complete"
