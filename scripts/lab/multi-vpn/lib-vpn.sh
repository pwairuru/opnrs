#!/bin/sh
# Workstation-side helpers for the OPNrs multi-VM peer-dependent live tests.
#
# Source this file from test scripts run on the workstation. The tests use
# passwordless doas over SSH on opnrs-gw and opnrs-peer, copy this directory
# to /tmp/opnrs-multi-vpn on both VMs, apply real opnrsd configurations on the
# gateway, run native OpenBSD peers, and restore both ends on exit.

set -eu

MULTI_VPN_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
GW_HOST="${GW_HOST:-192.168.100.144}"
PEER_HOST="${PEER_HOST:-192.168.100.142}"
VM_USER="${VM_USER:-wairuru}"
SSH_KEY="${SSH_KEY:-$HOME/.ssh/id_rsa}"
KNOWN_HOSTS="${KNOWN_HOSTS:-/tmp/opencode/known_hosts}"
RUN_TAG="${RUN_TAG:-$(/usr/bin/od -An -N8 -tx1 /dev/urandom | tr -d ' \n')}"
REMOTE_DIR="${REMOTE_DIR:-/tmp/opnrs-multi-vpn.$RUN_TAG}"
BUNDLE_DIR="/tmp/opnrs-multi-vpn-bundle.$RUN_TAG"
# Must match PEER_RUN_DIR used by peer_common.sh: the peer OpenVPN client
# reads its PKI from $RUN/openvpn.
PEER_OPENVPN_DIR="/tmp/opnrs-multi-vpn-peer"
TEST_NAME="${TEST_NAME:-$(basename "$0" .sh)}"

GW_BACKED_UP="${GW_BACKED_UP:-0}"
PEER_BACKED_UP="${PEER_BACKED_UP:-0}"

GW_CLEANUP_SERVICES="${GW_CLEANUP_SERVICES:-}"
GW_CLEANUP_IFACES="${GW_CLEANUP_IFACES:-}"
GW_CLEANUP_ALIASES="${GW_CLEANUP_ALIASES:-}"
GW_CLEANUP_INET6_CLEAR="${GW_CLEANUP_INET6_CLEAR:-}"
GW_CLEANUP_ROUTES="${GW_CLEANUP_ROUTES:-}"
PEER_CLEANUP_SERVICES="${PEER_CLEANUP_SERVICES:-}"
PEER_CLEANUP_IFACES="${PEER_CLEANUP_IFACES:-}"
PEER_CLEANUP_ROUTES="${PEER_CLEANUP_ROUTES:-}"

log() {
    printf '[%s] %s\n' "$TEST_NAME" "$*"
}

pass() {
    printf 'PASS: %s: %s\n' "$TEST_NAME" "$*"
}

fail() {
    printf 'FAIL: %s: %s\n' "$TEST_NAME" "$*" >&2
    exit 1
}

reset_cleanup_vars() {
    GW_CLEANUP_SERVICES=""
    GW_CLEANUP_IFACES=""
    GW_CLEANUP_ALIASES=""
    GW_CLEANUP_INET6_CLEAR=""
    GW_CLEANUP_ROUTES=""
    PEER_CLEANUP_SERVICES=""
    PEER_CLEANUP_IFACES=""
    PEER_CLEANUP_ROUTES=""
}

gw_ssh() {
    ssh -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$KNOWN_HOSTS" \
        -o LogLevel=ERROR -o ConnectTimeout=10 \
        -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
        -i "$SSH_KEY" "$VM_USER@$GW_HOST" "$@"
}

peer_ssh() {
    ssh -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$KNOWN_HOSTS" \
        -o LogLevel=ERROR -o ConnectTimeout=10 \
        -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
        -i "$SSH_KEY" "$VM_USER@$PEER_HOST" "$@"
}

shell_quote() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

# Run a command as root on the gateway (doas nopass). Arguments are quoted
# individually so remote command strings never rely on unquoted interpolation.
gw_root() {
    _cmd="doas"
    for _arg in "$@"; do
        _cmd="$_cmd $(shell_quote "$_arg")"
    done
    gw_ssh "$_cmd"
}

peer_root() {
    _cmd="doas"
    for _arg in "$@"; do
        _cmd="$_cmd $(shell_quote "$_arg")"
    done
    peer_ssh "$_cmd"
}

deploy_to_gw() {
    tar -C "$MULTI_VPN_DIR" -cf - . | gw_ssh \
        "doas sh -c 'umask 077; [ ! -L \"$REMOTE_DIR\" ] && rm -rf \"$REMOTE_DIR\" && mkdir -p \"$REMOTE_DIR\" && chmod 700 \"$REMOTE_DIR\" && tar xf - -C \"$REMOTE_DIR\"'"
}

deploy_to_peer() {
    tar -C "$MULTI_VPN_DIR" -cf - . | peer_ssh \
        "doas sh -c 'umask 077; [ ! -L \"$REMOTE_DIR\" ] && rm -rf \"$REMOTE_DIR\" && mkdir -p \"$REMOTE_DIR\" && chmod 700 \"$REMOTE_DIR\" && tar xf - -C \"$REMOTE_DIR\"'"
}

deploy_all() {
    [ -f "$SSH_KEY" ] || fail "SSH key not found: $SSH_KEY"
    log "copying $MULTI_VPN_DIR to $REMOTE_DIR on gateway and peer"
    deploy_to_gw
    deploy_to_peer
}

gw_backup() {
    gw_root sh "$REMOTE_DIR/vm_gw.sh" backup
    GW_BACKED_UP=1
}

peer_backup() {
    peer_root sh "$REMOTE_DIR/vm_peer.sh" backup
    PEER_BACKED_UP=1
}

# Apply a fixture through the real opnrsd binary on the gateway. Optional
# second argument overrides the /etc/opnrs directory mode (default 700 to
# match scripts/lab/live/lib.sh; the OpenVPN service test passes 755 so the
# unprivileged _openvpn rc.d user can read its generated config).
gw_apply() {
    _fixture=$1
    _mode=${2:-}
    if [ -n "$_mode" ]; then
        gw_root env ETC_MODE="$_mode" sh "$REMOTE_DIR/vm_gw.sh" apply "$_fixture"
    else
        gw_root sh "$REMOTE_DIR/vm_gw.sh" apply "$_fixture"
    fi
}

peer_phase() {
    _phase=$1
    shift
    peer_root sh "$REMOTE_DIR/peer/$_phase" "$@"
}

gw_restore() {
    [ "$GW_BACKED_UP" = 1 ] || return 0
    _rc=0
    gw_root env \
        CLEANUP_SERVICES="$GW_CLEANUP_SERVICES" \
        CLEANUP_IFACES="$GW_CLEANUP_IFACES" \
        CLEANUP_ALIASES="$GW_CLEANUP_ALIASES" \
        CLEANUP_INET6_CLEAR="$GW_CLEANUP_INET6_CLEAR" \
        CLEANUP_ROUTES="$GW_CLEANUP_ROUTES" \
        sh "$REMOTE_DIR/vm_gw.sh" restore || _rc=$?
    GW_BACKED_UP=0
    return "$_rc"
}

peer_restore() {
    [ "$PEER_BACKED_UP" = 1 ] || return 0
    _rc=0
        peer_root env \
        CLEANUP_SERVICES="$PEER_CLEANUP_SERVICES" \
        CLEANUP_IFACES="$PEER_CLEANUP_IFACES" \
        CLEANUP_ROUTES="$PEER_CLEANUP_ROUTES" \
        sh "$REMOTE_DIR/vm_peer.sh" restore || _rc=$?
    PEER_BACKED_UP=0
    return "$_rc"
}

cleanup_all() {
    _rc=$?
    trap - EXIT INT TERM
    if command -v test_cleanup >/dev/null 2>&1; then
        test_cleanup || true
    fi
    if [ "$PEER_BACKED_UP" = 1 ]; then
        peer_restore || true
    fi
    if [ "$GW_BACKED_UP" = 1 ]; then
        gw_restore || true
    fi
    if command -v test_after_restore >/dev/null 2>&1; then
        test_after_restore || true
    fi
    return "$_rc"
}

install_cleanup_traps() {
    trap 'cleanup_all' EXIT
    trap 'cleanup_all; exit 130' INT TERM
}

assert_eq() {
    if [ "$1" = "$2" ]; then
        pass "$3"
    else
        fail "$3 (got '$1', expected '$2')"
    fi
}

assert_contains() {
    _haystack=$1
    _needle=$2
    _label=$3
    case "$_haystack" in
        *"$_needle"*)
            pass "$_label"
            ;;
        *)
            printf '%s\n' "$_haystack" >&2
            fail "$_label (missing '$_needle')"
            ;;
    esac
}

assert_not_contains() {
    _haystack=$1
    _needle=$2
    _label=$3
    case "$_haystack" in
        *"$_needle"*)
            printf '%s\n' "$_haystack" >&2
            fail "$_label (unexpected '$_needle')"
            ;;
        *)
            pass "$_label"
            ;;
    esac
}

wait_assert_gw() {
    _needle=$1
    _tries=$2
    _label=$3
    shift 3
    _last=""
    while [ "$_tries" -gt 0 ]; do
        _last=$(gw_root "$@" 2>&1 || true)
        case "$_last" in
            *"$_needle"*)
                pass "$_label"
                return 0
                ;;
        esac
        sleep 1
        _tries=$((_tries - 1))
    done
    printf '%s\n' "$_last" >&2
    fail "$_label (missing '$_needle' from: $*)"
}

wait_assert_peer() {
    _needle=$1
    _tries=$2
    _label=$3
    shift 3
    _last=""
    while [ "$_tries" -gt 0 ]; do
        _last=$(peer_root "$@" 2>&1 || true)
        case "$_last" in
            *"$_needle"*)
                pass "$_label"
                return 0
                ;;
        esac
        sleep 1
        _tries=$((_tries - 1))
    done
    printf '%s\n' "$_last" >&2
    fail "$_label (missing '$_needle' from: $*)"
}

wait_cmd_gw() {
    _tries=$1
    _command=$2
    while [ "$_tries" -gt 0 ]; do
        if gw_root sh -c "$_command" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
        _tries=$((_tries - 1))
    done
    return 1
}

wait_cmd_peer() {
    _tries=$1
    _command=$2
    while [ "$_tries" -gt 0 ]; do
        if peer_root sh -c "$_command" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
        _tries=$((_tries - 1))
    done
    return 1
}

wait_grep_gw() {
    _pattern=$1
    _tries=$2
    _command=$3
    while [ "$_tries" -gt 0 ]; do
        if gw_root sh -c "$_command" 2>&1 | grep -q -- "$_pattern"; then
            return 0
        fi
        sleep 1
        _tries=$((_tries - 1))
    done
    return 1
}

wait_grep_peer() {
    _pattern=$1
    _tries=$2
    _command=$3
    while [ "$_tries" -gt 0 ]; do
        if peer_root sh -c "$_command" 2>&1 | grep -q -- "$_pattern"; then
            return 0
        fi
        sleep 1
        _tries=$((_tries - 1))
    done
    return 1
}

assert_wait_cmd_gw() {
    _tries=$1
    _command=$2
    _label=$3
    if wait_cmd_gw "$_tries" "$_command"; then
        pass "$_label"
    else
        gw_root sh -c "$_command" >&2 2>&1 || true
        fail "$_label"
    fi
}

assert_wait_cmd_peer() {
    _tries=$1
    _command=$2
    _label=$3
    if wait_cmd_peer "$_tries" "$_command"; then
        pass "$_label"
    else
        peer_root sh -c "$_command" >&2 2>&1 || true
        fail "$_label"
    fi
}

wait_ping_gw() {
    _target=$1
    _tries=${2:-15}
    while [ "$_tries" -gt 0 ]; do
        if gw_root ping -c 1 -w 2 "$_target" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
        _tries=$((_tries - 1))
    done
    return 1
}

wait_ping_peer() {
    _target=$1
    _tries=${2:-15}
    while [ "$_tries" -gt 0 ]; do
        if peer_root ping -c 1 -w 2 "$_target" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
        _tries=$((_tries - 1))
    done
    return 1
}

assert_ping_gw() {
    _target=$1
    _tries=${2:-15}
    _label=$3
    if wait_ping_gw "$_target" "$_tries"; then
        pass "$_label"
    else
        gw_root ping -c 1 -w 2 "$_target" >&2 2>&1 || true
        fail "$_label (ping $_target from gateway failed)"
    fi
}

assert_ping_peer() {
    _target=$1
    _tries=${2:-15}
    _label=$3
    if wait_ping_peer "$_target" "$_tries"; then
        pass "$_label"
    else
        peer_root ping -c 1 -w 2 "$_target" >&2 2>&1 || true
        fail "$_label (ping $_target from peer failed)"
    fi
}

assert_gw_running() {
    _svc=$1
    if gw_root rcctl check "$_svc" >/dev/null 2>&1; then
        pass "gateway service $_svc is running"
    else
        gw_root rcctl check "$_svc" >&2 2>&1 || true
        fail "gateway service $_svc is not running"
    fi
}

assert_peer_running() {
    _svc=$1
    if peer_root rcctl check "$_svc" >/dev/null 2>&1; then
        pass "peer service $_svc is running"
    else
        peer_root rcctl check "$_svc" >&2 2>&1 || true
        fail "peer service $_svc is not running"
    fi
}

assert_gw_file_contains() {
    _path=$1
    _needle=$2
    _label=$3
    assert_contains "$(gw_root cat "$_path" 2>&1)" "$_needle" "$_label"
}

assert_peer_file_contains() {
    _path=$1
    _needle=$2
    _label=$3
    assert_contains "$(peer_root cat "$_path" 2>&1)" "$_needle" "$_label"
}

# Copy the gateway's offline OpenBSD package bundle to the peer under
# /tmp/opnrs-multi-vpn-bundle without modifying the gateway.
copy_gw_bundle_to_peer() {
    _bundle=${OPNRS_BUNDLE_DIR:-/usr/local/share/opnrs/packages}
    gw_ssh "doas tar cf - -C $_bundle ." | peer_ssh \
        "doas sh -c 'umask 077; [ ! -L \"$BUNDLE_DIR\" ] && rm -rf \"$BUNDLE_DIR\" && mkdir -p \"$BUNDLE_DIR\" && chmod 700 \"$BUNDLE_DIR\" && tar xf - -C \"$BUNDLE_DIR\"'"
    peer_root test -f "$BUNDLE_DIR/manifest.txt" || fail "peer bundle manifest missing"
}

# Snapshot installed packages and later delete only packages that were not
# installed before the test. Must be called before the test installs anything.
gw_pkg_snapshot() {
    gw_root sh "$REMOTE_DIR/vm_gw.sh" pkg-snapshot
}

gw_pkg_remove_new() {
    gw_root sh "$REMOTE_DIR/vm_gw.sh" pkg-remove-new
}

peer_pkg_snapshot() {
    peer_root sh "$REMOTE_DIR/vm_peer.sh" pkg-snapshot
}

peer_pkg_remove_new() {
    peer_root sh "$REMOTE_DIR/vm_peer.sh" pkg-remove-new
}

# Install OpenVPN on the gateway through the real OPNrs plugin enable API run
# by a temporary opnrsd serve process rooted in a throwaway directory. The
# package is installed on the host from the ISO offline bundle; only the
# temporary root's config is mutated. The real gateway fixture is applied by
# opnrsd afterwards with the openvpn plugin listed as enabled.
gw_enable_openvpn_via_api() {
    gw_root sh "$REMOTE_DIR/vm_gw.sh" enable-openvpn-plugin-api
}

# Generate a CA, server certificate and client certificate with the base
# openssl(1) on the gateway under /etc/opnrs/openvpn-lab/pki.
gw_generate_openvpn_pki() {
    gw_root sh "$REMOTE_DIR/vm_gw.sh" gen-openvpn-pki /etc/opnrs/openvpn-lab/pki
}

# Copy selected certificate files from the gateway PKI directory to the peer.
copy_gw_openvpn_client_pki() {
    peer_root mkdir -p -m 700 "$PEER_OPENVPN_DIR/openvpn"
    gw_ssh "doas tar cf - -C /etc/opnrs/openvpn-lab/pki ca.crt client.crt client.key" | \
        peer_ssh "doas sh -c 'umask 077; tar xf - -C \"$PEER_OPENVPN_DIR/openvpn\" && chmod 600 \"$PEER_OPENVPN_DIR/openvpn/client.key\"'"
}
