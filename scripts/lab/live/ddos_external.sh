#!/bin/sh
# External workstation probe for the DDoS protection live data-plane test.
#
# Runs on the workstation (not the VM). It SSHes to the OpenBSD lab VM to
# apply ddos.toml through the real opnrsd binary, uses python3 TCP sockets to
# exercise per-rule state limits, connection-rate overload, table flush and
# synproxy, and keeps SSH alive throughout. The listener echoes data because
# max-src-conn and max-src-conn-rate are enforced when the handshake completes:
# the client connect() may return after SYN-ACK even though pf drops the final
# ACK and the server never accepts the connection.
#
# Usage: sh scripts/lab/live/ddos_external.sh
# Env: VM_HOST (192.168.100.144), VM_USER (root), SSH_KEY (empty: use default
#      SSH keys/config), VM_SCRIPT_DIR (/home/wairuru/opnrs/scripts/lab/live),
#      VM_STATE_DIR (/tmp/opnrs-live-ddos), WORKSTATION_IP (detected from route)
set -eu

VM_HOST="${VM_HOST:-192.168.100.144}"
VM_USER="${VM_USER:-root}"
SSH_KEY="${SSH_KEY:-}"
VM_SCRIPT_DIR="${VM_SCRIPT_DIR:-/home/wairuru/opnrs/scripts/lab/live}"
VM_STATE_DIR="${VM_STATE_DIR:-/tmp/opnrs-live-ddos}"
KNOWN_HOSTS="${KNOWN_HOSTS:-/tmp/opencode/known_hosts}"
RESULTS_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/results"
mkdir -p "$RESULTS_DIR"
RESULTS_FILE="$RESULTS_DIR/ddos-external-latest.txt"
: > "$RESULTS_FILE"

ssh_vm() {
    if [ -n "$SSH_KEY" ]; then
        ssh -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$KNOWN_HOSTS" \
            -o ConnectTimeout=10 -i "$SSH_KEY" "$VM_USER@$VM_HOST" "$@"
    else
        ssh -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$KNOWN_HOSTS" \
            -o ConnectTimeout=10 "$VM_USER@$VM_HOST" "$@"
    fi
}

phase() {
    out="$RESULTS_DIR/.ddos-phase.tmp"
    if ssh_vm "doas env STATE_DIR='$VM_STATE_DIR' LAB_HOST_IP='$VM_HOST' sh '$VM_SCRIPT_DIR/ddos_external_phase.sh' $*" > "$out" 2>&1; then
        cat "$out" | tee -a "$RESULTS_FILE"
    else
        rc=$?
        cat "$out" | tee -a "$RESULTS_FILE" >&2
        rm -f "$out"
        fail "VM phase $* failed (exit $rc)"
    fi
    rm -f "$out"
}

fail() {
    echo "FAIL: $*" | tee -a "$RESULTS_FILE" >&2
    exit 1
}
pass() {
    echo "PASS: $*" | tee -a "$RESULTS_FILE"
}
note() {
    echo "INFO: $*" | tee -a "$RESULTS_FILE"
}
ssh_ok() {
    ssh_vm 'echo ssh-alive' >/dev/null 2>&1
}
ssh_ok_retry() {
    tries=3
    while [ "$tries" -gt 0 ]; do
        if ssh_ok; then
            return 0
        fi
        sleep 0.5
        tries=$((tries - 1))
    done
    return 1
}

if [ -z "${WORKSTATION_IP:-}" ]; then
    WORKSTATION_IP=$(python3 - "$VM_HOST" <<'PY'
import socket
import sys

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    sock.connect((sys.argv[1], 22))
    print(sock.getsockname()[0])
finally:
    sock.close()
PY
)
fi
[ -n "$WORKSTATION_IP" ] || fail "could not detect workstation IP; set WORKSTATION_IP"

cleanup_vm() {
    ssh_vm "doas env STATE_DIR='$VM_STATE_DIR' LAB_HOST_IP='$VM_HOST' sh '$VM_SCRIPT_DIR/ddos_external_phase.sh' down" \
        >> "$RESULTS_FILE" 2>&1 || true
}
trap cleanup_vm EXIT INT TERM

probe_concurrent_limit() {
    port="$1"
    label="$2"
    if python3 - "$VM_HOST" "$port" <<'PY'
import socket
import sys

host = sys.argv[1]
port = int(sys.argv[2])


def echo_roundtrip(sock, payload, timeout=2.0):
    sock.settimeout(timeout)
    sock.sendall(payload)
    got = b""
    while len(got) < len(payload):
        chunk = sock.recv(len(payload) - len(got))
        if not chunk:
            return False
        got += chunk
    return got == payload


held = []
try:
    for i in range(2):
        sock = socket.create_connection((host, port), timeout=3)
        if not echo_roundtrip(sock, f"held-{i}".encode()):
            print(f"held connection {i} to {host}:{port} failed echo", file=sys.stderr)
            sys.exit(1)
        held.append(sock)

    third = None
    established = False
    try:
        third = socket.create_connection((host, port), timeout=2)
    except OSError:
        third = None
    if third is not None:
        try:
            established = echo_roundtrip(third, b"third")
        except OSError:
            established = False
        third.close()
    if established:
        print(
            f"third connection to {host}:{port} completed data exchange despite limit",
            file=sys.stderr,
        )
        sys.exit(1)

    for i, sock in enumerate(held):
        if not echo_roundtrip(sock, f"still-{i}".encode()):
            print(
                f"held connection {i} to {host}:{port} stopped echoing after third attempt",
                file=sys.stderr,
            )
            sys.exit(1)
    print(
        f"two held connections to {host}:{port} completed echo round-trips; "
        "third did not complete data exchange"
    )
finally:
    for sock in held:
        try:
            sock.close()
        except OSError:
            pass
PY
    then
        pass "$label"
    else
        fail "$label: connection limit probe failed"
    fi
}

probe_rate_flood() {
    summary=$(python3 - "$VM_HOST" <<'PY'
import socket
import sys
import time

host = sys.argv[1]
port = 18083
ok = 0
failed = 0
for _ in range(6):
    established = False
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=1.5)
        sock.settimeout(1.5)
        sock.sendall(b"rate")
        got = b""
        while len(got) < 4:
            chunk = sock.recv(4 - len(got))
            if not chunk:
                break
            got += chunk
        established = got == b"rate"
    except OSError:
        established = False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    if established:
        ok += 1
    else:
        failed += 1
    time.sleep(0.05)
print(f"echo-established={ok} blocked={failed}")
if ok < 3 or failed < 1:
    sys.exit(1)
PY
    ) || fail "rate flood probe did not show three established connections followed by a blocked one on $VM_HOST:18083"
    note "port 18083 rapid connection attempts: $summary"
}

probe_blocked() {
    python3 - "$VM_HOST" <<'PY'
import socket
import sys

host = sys.argv[1]
try:
    sock = socket.create_connection((host, 18083), timeout=2)
except OSError as exc:
    print(f"blocked as expected: {exc}")
    sys.exit(0)
sock.close()
print("connection to 18083 unexpectedly succeeded", file=sys.stderr)
sys.exit(1)
PY
}

probe_synproxy() {
    python3 - "$VM_HOST" <<'PY'
import socket
import sys

host = sys.argv[1]
sock = socket.create_connection((host, 18085), timeout=3)
try:
    sock.settimeout(3)
    sock.sendall(b"synproxy")
    got = b""
    while len(got) < 8:
        chunk = sock.recv(8 - len(got))
        if not chunk:
            break
        got += chunk
    if got != b"synproxy":
        print(f"synproxy data echo failed: {got!r}", file=sys.stderr)
        sys.exit(1)
finally:
    sock.close()
print("synproxy handshake and data echo completed")
PY
}

probe_listeners_down() {
    python3 - "$VM_HOST" <<'PY'
import socket
import sys

host = sys.argv[1]
still_up = []
for port in (18082, 18083, 18084, 18085, 18086):
    try:
        sock = socket.create_connection((host, port), timeout=1)
    except OSError:
        continue
    sock.close()
    still_up.append(port)
if still_up:
    print(f"ports still reachable after cleanup: {still_up}", file=sys.stderr)
    sys.exit(1)
PY
}

phase up
ssh_ok_retry || fail "SSH broken after ddos apply"
pass "SSH still works after ddos apply"

probe_concurrent_limit 18082 "max-src-conn blocks third connection from completing data exchange"
ssh_ok_retry || fail "SSH broken after max-src-conn probe"
pass "SSH still works after max-src-conn probe"

probe_concurrent_limit 18084 "max-src-states blocks third connection state"
ssh_ok_retry || fail "SSH broken after max-src-states probe"
pass "SSH still works after max-src-states probe"

probe_rate_flood
phase check-overload "$WORKSTATION_IP"
ssh_ok_retry || fail "SSH broken after overload trigger"
pass "SSH still works while $WORKSTATION_IP is in the overload table"

if probe_blocked >/dev/null 2>&1; then
    pass "new connection to 18083 from overloaded workstation is blocked"
else
    fail "new connection to 18083 was not blocked while $WORKSTATION_IP is in <ddos_overloaded>"
fi

phase flush
ssh_ok_retry || fail "SSH broken after overload table flush"
pass "SSH still works after overload table flush"

probe_synproxy || fail "synproxy data exchange on $VM_HOST:18085 failed"
pass "synproxy handshake and data echo on 18085 succeed"
phase check-synproxy
ssh_ok_retry || fail "SSH broken after synproxy probe"
pass "SSH still works after synproxy probe"

phase down
trap - EXIT INT TERM
probe_listeners_down || fail "DDoS listeners still reachable after cleanup"
pass "all DDoS listener ports unreachable after cleanup"

pass "external DDoS data-plane test complete; original state restored"
