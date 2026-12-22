#!/bin/sh
# Shared helpers for OPNrs live OpenBSD acceptance tests.
#
# Every test backs up system state, applies a real TOML fixture through
# `opnrsd apply` (real filesystem + SystemExecutor), verifies the live daemon
# with native tools, and restores system state on exit (success or failure).
# Run as root on the OpenBSD lab VM: doas sh scripts/lab/live/<test>.sh

set -eu

LIVE_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_DIR="${REPO_DIR:-$(CDPATH= cd -- "$LIVE_DIR/../../.." && pwd)}"
OPNRSD="${OPNRSD:-$REPO_DIR/target/debug/opnrsd}"
LAB_HOST_IP="${LAB_HOST_IP:-192.168.100.140}"
if [ -z "${CONFIG_DIR:-}" ]; then
    if [ "$LAB_HOST_IP" != "192.168.100.140" ] && [ -d "$LIVE_DIR/configs-$LAB_HOST_IP" ]; then
        CONFIG_DIR="$LIVE_DIR/configs-$LAB_HOST_IP"
    else
        CONFIG_DIR="$LIVE_DIR/configs"
    fi
fi
if [ -z "${STATE_DIR:-}" ]; then STATE_DIR="$(mktemp -d /tmp/opnrs-live.XXXXXX)"; fi
BACKUP_DIR="$STATE_DIR/backup"
if [ -z "${LOG_DIR:-}" ]; then LOG_DIR="$STATE_DIR/logs"; fi
umask 077
chmod 700 "$STATE_DIR"
ensure_owned_dir() {
	_d=$1
	[ -d "$_d" ] && [ ! -L "$_d" ] || fail "not a real directory: $_d"
	_owner=$(ls -nd "$_d" | awk '{print $3}')
	[ "$_owner" = "$(id -u)" ] || fail "directory $_d is owned by uid $_owner, expected $(id -u)"
}
ensure_owned_dir "$STATE_DIR"
TEST_NAME="${TEST_NAME:-$(basename "$0" .sh)}"
CLEANUP_SERVICES="${CLEANUP_SERVICES:-}"
CLEANUP_IFACES="${CLEANUP_IFACES:-}"
BACKGROUND_PIDS="${BACKGROUND_PIDS:-}"
LIVE_LOCK_DIR="/var/run/opnrs-live.lock"

log() { printf '[%s] %s\n' "$TEST_NAME" "$*"; }
pass() { printf 'PASS: %s: %s\n' "$TEST_NAME" "$*"; }
fail() { printf 'FAIL: %s: %s\n' "$TEST_NAME" "$*" >&2; exit 1; }
need_root() { [ "$(id -u)" -eq 0 ] || fail "run as root (doas sh $0)"; }
need_cmd() { command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"; }

# Serialize destructive live tests. Overlapping runs can snapshot and restore
# each other's fixture state, leaving the host with a deleted config or a test
# fixture loaded after cleanup.
acquire_live_lock() {
    if ! mkdir "$LIVE_LOCK_DIR" 2>/dev/null; then
        _owner_pid=$(cat "$LIVE_LOCK_DIR/pid" 2>/dev/null || true)
        if [ -n "$_owner_pid" ] && kill -0 "$_owner_pid" 2>/dev/null; then
            fail "another live test is already running (pid $_owner_pid)"
        fi
        rm -rf "$LIVE_LOCK_DIR"
        mkdir "$LIVE_LOCK_DIR" || fail "cannot create live test lock $LIVE_LOCK_DIR"
    fi
    chmod 700 "$LIVE_LOCK_DIR"
    printf '%s\n' "$$" > "$LIVE_LOCK_DIR/pid"
}

release_live_lock() {
    if [ -d "$LIVE_LOCK_DIR" ] \
        && [ "$(cat "$LIVE_LOCK_DIR/pid" 2>/dev/null || true)" = "$$" ]; then
        rm -rf "$LIVE_LOCK_DIR"
    fi
}

# Never run destructive tests against a host whose firewall baseline is already
# missing. That state was caused by earlier test cleanup and left the firewall
# unable to boot its control plane.
require_live_baseline() {
    # Multi-VM gateway tests intentionally bootstrap a firewall that has no
    # installed baseline configuration and clean up after themselves.
    [ "${OPNRS_LIVE_ALLOW_BOOTSTRAP:-0}" = "1" ] && return 0
    [ -f /etc/opnrs/config.toml ] \
        || fail "refusing live test: /etc/opnrs/config.toml is missing; restore or initialize the firewall baseline first"
    rcctl check opnrsd >/dev/null 2>&1 \
        || fail "refusing live test: opnrsd is not running; restore the firewall service before running tests"
    rcctl ls on 2>/dev/null | grep -qx opnrsd \
        || fail "refusing live test: opnrsd is not enabled in /etc/rc.conf.local"
}

# Snapshot every file/directory OPNrs or a live daemon test can touch.
backup_system() {
    need_root
    acquire_live_lock
    require_live_baseline
    # Previous runs leave state snapshots under /tmp; on small lab VMs their
    # thousands of backup files can exhaust the /tmp inode table. Only one
    # live test holds the lock at a time, so prune stale state directories.
    for _stale in /tmp/opnrs-live.*; do
        [ -d "$_stale" ] || continue
        [ "$_stale" = "$STATE_DIR" ] && continue
        rm -rf "$_stale" 2>/dev/null || true
    done
    rm -rf "$STATE_DIR"
    mkdir -p "$STATE_DIR" "$BACKUP_DIR/hostname" "$LOG_DIR"
    chmod 700 "$STATE_DIR"
    ensure_owned_dir "$STATE_DIR"
    : > "$BACKUP_DIR/files-existed"
    : > "$BACKUP_DIR/running-services"
    rcctl ls on 2>/dev/null | sort > "$BACKUP_DIR/enabled-services" || true
    while IFS= read -r svc; do
        [ -n "$svc" ] || continue
        if rcctl check "$svc" >/dev/null 2>&1; then
            printf '%s\n' "$svc" >> "$BACKUP_DIR/running-services"
        fi
    done < "$BACKUP_DIR/enabled-services"

    if [ -d /etc/opnrs ]; then
        cp -Rp /etc/opnrs "$BACKUP_DIR/etc-opnrs"
        echo 1 > "$BACKUP_DIR/had-etc-opnrs"
    else
        echo 0 > "$BACKUP_DIR/had-etc-opnrs"
    fi
    if [ -d /etc/npppd ]; then
        cp -Rp /etc/npppd "$BACKUP_DIR/etc-npppd"
        echo 1 > "$BACKUP_DIR/had-etc-npppd"
    else
        echo 0 > "$BACKUP_DIR/had-etc-npppd"
    fi
    if [ -d /var/nsd/opnrs ]; then
        cp -Rp /var/nsd/opnrs "$BACKUP_DIR/var-nsd-opnrs"
        echo 1 > "$BACKUP_DIR/had-nsd-opnrs"
    else
        echo 0 > "$BACKUP_DIR/had-nsd-opnrs"
    fi
    rm -rf "$BACKUP_DIR/extra-paths"
    mkdir -p "$BACKUP_DIR/extra-paths"
    : > "$BACKUP_DIR/extra-paths/existed"
    for extra in /var/db/opnrs /var/www/acme /etc/ssl/opnrs /etc/acme /var/db/dhcpd.leases /var/log/pflog /etc/isakmpd/isakmpd.conf /etc/isakmpd/isakmpd.policy; do
        [ -e "$extra" ] || continue
        tag=$(printf '%s' "$extra" | sed 's#^/##; s#/#_#g')
        printf '%s\n' "$extra" >> "$BACKUP_DIR/extra-paths/existed"
        cp -Rp "$extra" "$BACKUP_DIR/extra-paths/$tag"
    done
    for f in /etc/pf.conf /etc/rc.conf.local /etc/sysctl.conf /etc/hosts /etc/ethers /etc/inetd.conf /etc/myname /etc/resolv.conf /etc/mygate; do
        if [ -e "$f" ]; then
            name=$(printf '%s' "$f" | sed 's#/#_#g')
            cp -p "$f" "$BACKUP_DIR/$name"
            printf '%s\n' "$f" >> "$BACKUP_DIR/files-existed"
        fi
    done
    cp -p /etc/hostname.* "$BACKUP_DIR/hostname/" 2>/dev/null || true
    sysctl -n net.inet.ip.mforwarding > "$BACKUP_DIR/sysctl.mforwarding" 2>/dev/null || true
    sysctl -n net.pipex.enable > "$BACKUP_DIR/sysctl.pipex" 2>/dev/null || true
    sysctl -n net.inet.ip.forwarding > "$BACKUP_DIR/sysctl.ipforwarding" 2>/dev/null || true
    sysctl -n net.inet6.ip6.forwarding > "$BACKUP_DIR/sysctl.ip6forwarding" 2>/dev/null || true
    # Marker used by restore_system so an interrupted/failed backup never
    # triggers a partial destructive restore.
    : > "$BACKUP_DIR/complete"
}

# Kill a process and its descendants (used for background HTTP listeners/probes).
kill_tree() {
    _p="$1"
    [ -n "$_p" ] || return 0
    for _c in $(pgrep -P "$_p" 2>/dev/null || true); do
        kill_tree "$_c"
    done
    kill "$_p" 2>/dev/null || true
}

# Stop background probes/listeners, stop test daemons, destroy test interfaces,
# restore all files and baseline running services. Safe to call repeatedly.
restore_system() {
    if [ -n "${BACKGROUND_PIDS:-}" ]; then
        for pid in $BACKGROUND_PIDS; do
            kill_tree "$pid"
        done
        BACKGROUND_PIDS=""
    fi
    if [ -d "$BACKUP_DIR" ] && [ -f "$BACKUP_DIR/complete" ]; then
        for svc in $CLEANUP_SERVICES; do
            rcctl stop "$svc" >/dev/null 2>&1 || true
        done
        for iface in $CLEANUP_IFACES; do
            # OpenBSD 8.0 panics in mpw_clone_destroy/mpw_ioctl through
            # rtable_clearsource when an MPLS interface carrying a label is
            # destroyed or cleared. Leave MPE/MPW/MPIP devices untouched;
            # a reboot clears them and tests reuse an existing pseudo-device.
            case "$iface" in
                mpe*|mpw*|mpip*)
                    continue
                    ;;
            esac
            ifconfig "$iface" destroy >/dev/null 2>&1 || true
        done
        # Daemon control sockets left behind by stopped test daemons.
        for sock in bgpd.sock bgpd.sock.0 ospfd.sock ospf6d.sock ripd.sock \
            dvmrpd.sock ldpd.sock eigrpd.sock iked.sock npppd.sock relayd.sock \
            nsd.sock ifstated.sock; do
            rm -f "/var/run/$sock"
        done

        if [ "$(cat "$BACKUP_DIR/had-etc-opnrs" 2>/dev/null || echo 0)" = 1 ] \
            && [ -d "$BACKUP_DIR/etc-opnrs" ]; then
            stage="/etc/.opnrs-restore.$$"
            old="/etc/.opnrs-old.$$"
            rm -rf "$stage" "$old"
            cp -Rp "$BACKUP_DIR/etc-opnrs" "$stage"
            chmod 700 "$stage"
            if [ -d /etc/opnrs ]; then
                mv /etc/opnrs "$old" 2>/dev/null || true
            fi
            mv "$stage" /etc/opnrs
            rm -rf "$old"
        else
            log "WARNING: no /etc/opnrs baseline backup; leaving existing /etc/opnrs in place"
        fi
        if [ -d "$BACKUP_DIR/etc-npppd" ]; then
            rm -rf /etc/npppd
            cp -Rp "$BACKUP_DIR/etc-npppd" /etc/npppd
        fi
        rm -rf /var/nsd/opnrs
        if [ -d "$BACKUP_DIR/var-nsd-opnrs" ]; then
            cp -Rp "$BACKUP_DIR/var-nsd-opnrs" /var/nsd/opnrs
        fi
        if [ -f "$BACKUP_DIR/extra-paths/existed" ]; then
            for extra in /var/db/opnrs /var/www/acme /etc/ssl/opnrs /etc/acme /var/db/dhcpd.leases /var/log/pflog /etc/isakmpd/isakmpd.conf /etc/isakmpd/isakmpd.policy; do
                tag=$(printf '%s' "$extra" | sed 's#^/##; s#/#_#g')
                rm -rf "$extra"
                if grep -qx "$extra" "$BACKUP_DIR/extra-paths/existed" 2>/dev/null \
                    && [ -e "$BACKUP_DIR/extra-paths/$tag" ]; then
                    mkdir -p "$(dirname "$extra")"
                    cp -Rp "$BACKUP_DIR/extra-paths/$tag" "$extra"
                fi
            done
        fi
        for f in /etc/pf.conf /etc/rc.conf.local /etc/sysctl.conf /etc/hosts /etc/ethers /etc/inetd.conf /etc/myname /etc/resolv.conf /etc/mygate; do
            name=$(printf '%s' "$f" | sed 's#/#_#g')
            tmp="$f.tmp.$$"
            rm -f "$tmp"
            if grep -qx "$f" "$BACKUP_DIR/files-existed" 2>/dev/null; then
                cp -p "$BACKUP_DIR/$name" "$tmp" && mv "$tmp" "$f"
            else
                rm -f "$f"
            fi
        done
        rm -f /etc/hostname.*
        for hf in "$BACKUP_DIR/hostname/"*; do
            [ -e "$hf" ] || continue
            cp -p "$hf" "/etc/$(basename "$hf")"
        done
        # Never leave the management NIC without a hostname file: a backup
        # taken after an earlier restore lost it would otherwise delete it for
        # good and the VM would come back without network after a reboot.
        if [ ! -f /etc/hostname.em0 ]; then
            printf 'inet %s 255.255.255.0\n' "$LAB_HOST_IP" > /etc/hostname.em0
            log "WARNING: hostname.em0 was missing; restored management address $LAB_HOST_IP"
        fi
        for pair in "net.inet.ip.mforwarding:sysctl.mforwarding" \
            "net.pipex.enable:sysctl.pipex" \
            "net.inet.ip.forwarding:sysctl.ipforwarding" \
            "net.inet6.ip6.forwarding:sysctl.ip6forwarding"; do
            key=${pair%%:*}
            file=${pair##*:}
            val=$(cat "$BACKUP_DIR/$file" 2>/dev/null || true)
            [ -n "$val" ] && sysctl "$key=$val" >/dev/null 2>&1 || true
        done
        if [ -f /etc/pf.conf ]; then
            # pfctl -f does not unload anchors the restored ruleset no longer
            # references, so anchor content from this test would leak into the
            # next one. Flush OPNrs anchors before reloading the baseline.
            for _a in opnrs-filter opnrs-nat; do
                pfctl -a "$_a" -F all >/dev/null 2>&1 || true
            done
            for _a in $(pfctl -s Anchors 2>/dev/null | tr -d ' ' | grep '^opnrs-plugin-' || true); do
                pfctl -a "$_a" -F all >/dev/null 2>&1 || true
            done
            pfctl -f /etc/pf.conf >/dev/null 2>&1 || true
        fi
        # Restart services that were running before the test.
        while IFS= read -r svc; do
            [ -n "$svc" ] || continue
            if ! rcctl check "$svc" >/dev/null 2>&1; then
                rcctl start "$svc" >/dev/null 2>&1 || true
            fi
        done < "$BACKUP_DIR/running-services"
        # The control plane is critical: after restoring the baseline config
        # and rc.conf.local, bring opnrsd back if it was enabled or running.
        if [ -f /etc/opnrs/config.toml ] \
            && { grep -qx opnrsd "$BACKUP_DIR/enabled-services" 2>/dev/null \
                || grep -qx opnrsd "$BACKUP_DIR/running-services" 2>/dev/null; }; then
            if ! rcctl check opnrsd >/dev/null 2>&1; then
                rcctl start opnrsd >/dev/null 2>&1 || true
            fi
            if ! rcctl check opnrsd >/dev/null 2>&1; then
                log "CRITICAL: opnrsd failed to restart after restoring baseline state"
            fi
        fi
        # The verified backup copy is no longer needed; keeping only logs
        # avoids exhausting /tmp inodes across repeated test runs.
        rm -rf "$BACKUP_DIR"
    elif [ -d "$BACKUP_DIR" ]; then
        log "WARNING: incomplete live backup; skipping destructive restore"
    fi
    release_live_lock
}

# Default Argon2id hash used when a fixture only needs a syntactically valid
# enabled administrator and the test never logs in with that account.
FIXTURE_ADMIN_HASH='$argon2id$v=19$m=19456,t=2,p=1$ciDfYf+AxR1gwnoedug6Lg$I34+///y3CTV0nZTf+tddnXUVMwbY9+zEqlZ9vg0Oos'

# Append an enabled administrator to a fixture config when it omits [[users]].
# Persisted configs require an active admin, and tests that log in pass their
# own password so the stored hash matches the --admin-password they use.
ensure_fixture_admin() {
    _cfg="$1"
    _pw="${2:-}"
    if grep -Eq '^[[:space:]]*\[\[users\]\]' "$_cfg"; then
        return 0
    fi
    _hash="$FIXTURE_ADMIN_HASH"
    if [ -n "$_pw" ]; then
        _admin_hash_root="$STATE_DIR/fixture-admin-hash"
        rm -rf "$_admin_hash_root"
        mkdir -p "$_admin_hash_root"
        "$OPNRSD" init --root "$_admin_hash_root" --hostname adminhash --domain live.example \
            --admin-password "$_pw" >/dev/null 2>&1 \
            || fail "cannot hash fixture administrator password"
        _hash=$(sed -n 's/^password_hash[[:space:]]*=[[:space:]]*"\([^"]*\)"/\1/p' \
            "$_admin_hash_root/etc/opnrs/config.toml" | head -1)
        rm -rf "$_admin_hash_root"
        [ -n "$_hash" ] || fail "cannot extract fixture administrator hash"
    fi
    cat >> "$_cfg" <<EOF

[[users]]
id = "live-admin"
username = "admin"
password_hash = "$_hash"
role = "admin"
description = "live lab test administrator"
disabled = false
totp_enabled = false
permissions = []
EOF
}

# Install a fixture file at a target config path, adding a test admin if the
# fixture has no users. Optional third argument is the login password.
install_fixture_config() {
    _src="$1"
    _dst="$2"
    _pw="${3:-}"
    _dst_dir=$(dirname "$_dst")
    mkdir -p "$_dst_dir"
    _tmp=$(mktemp "${_dst}.tmp.XXXXXX") \
        || fail "cannot create temporary config beside $_dst"
    if ! cp "$_src" "$_tmp"; then
        rm -f "$_tmp"
        fail "cannot copy fixture $_src"
    fi
    if ! ensure_fixture_admin "$_tmp" "$_pw"; then
        rm -f "$_tmp"
        fail "cannot prepare fixture $_src"
    fi
    if ! chmod 600 "$_tmp"; then
        rm -f "$_tmp"
        fail "cannot set permissions on temporary config $_tmp"
    fi
    # Publish atomically: readers must never see a half-written TOML file.
    if ! mv -f "$_tmp" "$_dst"; then
        rm -f "$_tmp"
        fail "cannot install fixture config at $_dst"
    fi
}

# Install a fixture as /etc/opnrs/config.toml and run real `opnrsd apply`.
apply_fixture() {
    fixture="$1"
    fixture_pw="${2:-}"
    dir_mode="${3:-700}"
    [ -x "$OPNRSD" ] || fail "opnrsd binary not found/executable: $OPNRSD"
    [ -f "$CONFIG_DIR/$fixture" ] || fail "missing fixture $CONFIG_DIR/$fixture"
    mkdir -p /etc/opnrs
    chmod "$dir_mode" /etc/opnrs
    install_fixture_config "$CONFIG_DIR/$fixture" /etc/opnrs/config.toml "$fixture_pw"
    if "$OPNRSD" apply > "$LOG_DIR/$TEST_NAME.apply.json" 2> "$LOG_DIR/$TEST_NAME.apply.err"; then
        grep -q '"applied": true' "$LOG_DIR/$TEST_NAME.apply.json" \
            || { cat "$LOG_DIR/$TEST_NAME.apply.json" >&2; fail "apply report did not say applied=true"; }
        log "opnrsd apply ($fixture) succeeded"
    else
        cat "$LOG_DIR/$TEST_NAME.apply.err" >&2 || true
        cat "$LOG_DIR/$TEST_NAME.apply.json" >&2 || true
        fail "opnrsd apply failed for $fixture"
    fi
}

# Require an rc.d service to be running. Allow a short startup grace
# period because forked daemons can report running slightly before their
# control socket or interface state is ready, especially on small VMs.
assert_running() {
    svc="$1"
    tries=20
    while [ "$tries" -gt 0 ]; do
        if rcctl check "$svc" >/dev/null 2>&1; then
            pass "service $svc is running"
            return 0
        fi
        sleep 0.25
        tries=$((tries - 1))
    done
    log "rc.d output/state:"
    rcctl check "$svc" 2>&1 | sed 's/^/  /' >&2 || true
    fail "service $svc is not running"
}

# Assert exact string equality: assert_eq actual expected label
assert_eq() {
    if [ "$1" = "$2" ]; then
        pass "$3"
    else
        fail "$3 (got '$1', expected '$2')"
    fi
}

assert_contains() {
    haystack="$1"
    needle="$2"
    label="$3"
    printf '%s' "$haystack" | grep -qF -- "$needle" \
        && pass "$label" \
        || fail "$label (missing '$needle' in output)"
}

# Wait until a TCP port accepts connections on 127.0.0.1.
wait_tcp_loopback() {
    port="$1"
    tries="${2:-20}"
    while [ "$tries" -gt 0 ]; do
        if nc -z -w 1 127.0.0.1 "$port" 2>/dev/null; then return 0; fi
        sleep 0.25
        tries=$((tries - 1))
    done
    return 1
}

# Create a fresh test vether interface (not configured on the lab LAN).
create_vether() {
    iface="$1"
    ifconfig "$iface" destroy >/dev/null 2>&1 || true
    ifconfig "$iface" create up || fail "cannot create test interface $iface"
    CLEANUP_IFACES="$CLEANUP_IFACES $iface"
}

start_background() {
    pid="$1"
    BACKGROUND_PIDS="${BACKGROUND_PIDS:-} $pid"
}
