#!/bin/sh
# Shared helpers for the multi-VM OPNrs OpenBSD lab tests.
#
# Tests run as root on the gateway VM (`opnrs-gw`, 192.168.100.144) and
# source the single-VM live helpers from ../live/lib.sh for gateway backup,
# restore and opnrsd apply.  Client and peer VMs are driven over SSH as
# `wairuru` with doas; the gateway root SSH key defaults to /root/.ssh/id_rsa
# (installed from the workstation by setup_access.sh).

set -eu

MULTI_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_DIR="${REPO_DIR:-$(CDPATH= cd -- "$MULTI_DIR/../../.." && pwd)}"

# Keep backups/logs separate from the single-VM live suite.
if [ -z "${STATE_DIR:-}" ]; then STATE_DIR="$(mktemp -d /tmp/opnrs-multi.XXXXXX)"; fi
chmod 700 "$STATE_DIR"
export STATE_DIR

if [ -z "${OPNRSD:-}" ]; then
    if [ -x "$REPO_DIR/target/debug/opnrsd" ]; then
        OPNRSD="$REPO_DIR/target/debug/opnrsd"
    elif [ -x /usr/local/sbin/opnrsd ]; then
        OPNRSD=/usr/local/sbin/opnrsd
    else
        OPNRSD="$REPO_DIR/target/debug/opnrsd"
    fi
    export OPNRSD
fi

# Load gateway-side backup/restore, apply_fixture, assertions and logging.
# The live lib derives LIVE_DIR from $0, which is this test script in
# scripts/lab/multi, so CONFIG_DIR resolves to scripts/lab/multi/configs.
# The gateway starts without an installed /etc/opnrs baseline; tests apply
# their own fixtures and restore the original state.
OPNRS_LIVE_ALLOW_BOOTSTRAP=1
export OPNRS_LIVE_ALLOW_BOOTSTRAP
. "$MULTI_DIR/../live/lib.sh"

# Lab VM addresses and SSH assumptions.
MULTI_GW="${MULTI_GW:-192.168.100.144}"
MULTI_CLIENT="${MULTI_CLIENT:-192.168.100.141}"
MULTI_PEER="${MULTI_PEER:-192.168.100.142}"
MULTI_SSH_KEY="${MULTI_SSH_KEY:-/root/.ssh/id_rsa}"
MULTI_SSH_USER="${MULTI_SSH_USER:-wairuru}"
if [ -z "${MULTI_KNOWN_HOSTS:-}" ]; then
    MULTI_KNOWN_HOSTS="$(mktemp /tmp/opnrs-multi-known_hosts.XXXXXX)"
fi
MULTI_REMOTE_STATE="/tmp/opnrs-multi-remote"
MULTI_REMOTE_LIB="/tmp/opnrs-multi-remote.sh"

# Remote SSH helpers.  The gateway root key is the workstation lab key copied
# by setup_access.sh; client and peer authorize that key for wairuru.
remote_ssh() {
    _r_host="$1"
    shift
    if [ ! -r "$MULTI_SSH_KEY" ]; then
        fail "SSH key not readable: $MULTI_SSH_KEY (run setup_access.sh from the workstation or set MULTI_SSH_KEY)"
    fi
    ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="$MULTI_KNOWN_HOSTS" \
        -o ConnectTimeout=10 -o LogLevel=ERROR \
        -i "$MULTI_SSH_KEY" "$MULTI_SSH_USER@$_r_host" "$@"
}

# Run a script from stdin as root on a remote VM.
remote_sh() {
    _r_host="$1"
    shift
    remote_ssh "$_r_host" "doas sh -s -- $*"
}

push_remote_lib() {
    _r_host="$1"
    remote_ssh "$_r_host" "doas tee $MULTI_REMOTE_LIB >/dev/null" < "$MULTI_DIR/remote.sh"
    remote_ssh "$_r_host" "doas chmod 755 $MULTI_REMOTE_LIB" >/dev/null
}

# Snapshot a remote client/peer VM (files, lease directories, service list,
# interface addresses, default routes) into /tmp/opnrs-multi-remote on it.
remote_backup() {
    _r_host="$1"
    push_remote_lib "$_r_host"
    remote_ssh "$_r_host" "doas sh $MULTI_REMOTE_LIB backup"
}

# Restore a remote VM snapshot and kill background processes started by tests.
remote_restore() {
    _r_host="$1"
    push_remote_lib "$_r_host"
    remote_ssh "$_r_host" "doas sh $MULTI_REMOTE_LIB restore"
}

# Wait for the client to acquire a 10.10.0.x lease on em1 from the gateway
# dhcpd and export CLIENT_LAN_IP.  Requires backup/restore of client em1 state.
ensure_client_lan_lease() {
    _lease_out=$(remote_sh "$MULTI_CLIENT" <<'EOF'
set -eu
# Force a fresh DHCP exchange so the gateway dhcpd lease file records this
# run even if the client kept a cached lease from an earlier test.
rcctl stop dhcpleased >/dev/null 2>&1 || true
rm -f /var/db/dhcpleased/em1
for addr in $(ifconfig em1 2>/dev/null | awk '/inet 10\.10\.0\./ {print $2}'); do
    ifconfig em1 inet "$addr" delete >/dev/null 2>&1 || true
done
ifconfig em1 down 2>/dev/null || true
ifconfig em1 up 2>/dev/null || true
rcctl start dhcpleased >/dev/null 2>&1 || true
ip=""
i=0
while [ "$i" -lt 40 ]; do
    ip=$(ifconfig em1 2>/dev/null | awk '/inet 10\.10\.0\./ {print $2; exit}')
    if [ -z "$ip" ] && [ "$i" -eq 2 ]; then
        dhcpleasectl -w 20 em1 >/dev/null 2>&1 || true
    fi
    [ -n "$ip" ] && break
    sleep 0.5
    i=$((i + 1))
done
[ -n "$ip" ] || exit 1
printf '%s\n' "$ip"
EOF
) || fail "client em1 did not obtain a DHCP lease from the gateway"
    CLIENT_LAN_IP=$(printf '%s' "$_lease_out" | tr -d '\r\n')
    [ -n "$CLIENT_LAN_IP" ] || fail "empty client DHCP lease address"
    log "client em1 DHCP lease address: $CLIENT_LAN_IP"
    pass "client em1 obtained DHCP lease $CLIENT_LAN_IP from gateway"
}

# Fetch the first 10.10.0.x address configured on client em1, if any.
client_lan_ip() {
    remote_sh "$MULTI_CLIENT" <<'EOF' | tr -d '\r\n'
ifconfig em1 2>/dev/null | awk '/inet 10\.10\.0\./ {print $2; exit}'
EOF
}

# Count packets total for a pf rule label.  `pfctl -s labels` columns are
# label, evaluations, packets total, bytes total, ...; the second numeric
# field after the label is packets total.  Empty output means the label was
# not present in `pfctl -s labels` (for example no packet matched yet).
pf_label_packets() {
    _label="$1"
    pfctl -a opnrs-filter -s labels 2>/dev/null | awk -v label="$_label" '
        index($0, label) {
            n = 0
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^[0-9]+$/) {
                    n++
                    if (n == 2) { print $i; exit }
                }
            }
        }
    ' | sed -n '1p' | tr -d '\r'
}

# Wait until a local TCP port accepts connections.
wait_tcp_port() {
    _port="$1"
    _tries="${2:-40}"
    _i=0
    while [ "$_i" -lt "$_tries" ]; do
        if nc -z -w 1 127.0.0.1 "$_port" 2>/dev/null; then
            return 0
        fi
        sleep 0.25
        _i=$((_i + 1))
    done
    return 1
}

# Wait for a file to contain a substring.
wait_file_contains() {
    _file="$1"
    _needle="$2"
    _tries="${3:-40}"
    _label="${4:-$_file contains $_needle}"
    _i=0
    while [ "$_i" -lt "$_tries" ]; do
        if [ -f "$_file" ] && grep -qF -- "$_needle" "$_file" 2>/dev/null; then
            pass "$_label"
            return 0
        fi
        sleep 0.25
        _i=$((_i + 1))
    done
    fail "$_label (missing '$_needle' in $_file)"
}

# wait for a gateway rc.d service to be running
wait_service_running() {
    _svc="$1"
    _tries="${2:-20}"
    _i=0
    while [ "$_i" -lt "$_tries" ]; do
        if rcctl check "$_svc" >/dev/null 2>&1; then
            pass "service $_svc is running"
            return 0
        fi
        sleep 0.25
        _i=$((_i + 1))
    done
    rcctl check "$_svc" 2>&1 | sed 's/^/  /' >&2 || true
    fail "service $_svc is not running"
}
