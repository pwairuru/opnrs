#!/bin/sh
# External workstation probe for the pf live data-plane test.
#
# Runs on the workstation (not the VM). It SSHes to the OpenBSD lab VM to apply
# pf_allow.toml then pf_deny.toml through the real opnrsd binary, and probes the
# VM's TCP/18081 from the workstation while keeping SSH alive throughout.
#
# Usage: sh scripts/lab/live/pf_external.sh
# Env: VM_HOST (192.168.100.140), VM_USER (wairuru), SSH_KEY (~/.ssh/id_rsa),
#      VM_SCRIPT_DIR (/home/wairuru/opnrs/scripts/lab/live)
set -eu

VM_HOST="${VM_HOST:-192.168.100.140}"
VM_USER="${VM_USER:-wairuru}"
SSH_KEY="${SSH_KEY:-$HOME/.ssh/id_rsa}"
VM_SCRIPT_DIR="${VM_SCRIPT_DIR:-/home/wairuru/opnrs/scripts/lab/live}"
KNOWN_HOSTS="${KNOWN_HOSTS:-/tmp/opencode/known_hosts}"
TEST_PORT="${TEST_PORT:-18081}"
RESULTS_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/results"
mkdir -p "$RESULTS_DIR"
RESULTS_FILE="$RESULTS_DIR/pf-external-latest.txt"
: > "$RESULTS_FILE"

ssh_vm() {
    ssh -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$KNOWN_HOSTS" \
        -o ConnectTimeout=10 -i "$SSH_KEY" "$VM_USER@$VM_HOST" "$@"
}
phase() {
    ssh_vm "doas sh $VM_SCRIPT_DIR/pf_external_phase.sh $1" 2>&1 | tee -a "$RESULTS_FILE"
}
probe() {
    nc -z -w 2 "$VM_HOST" "$TEST_PORT" >/dev/null 2>&1
}
ssh_ok() {
    ssh_vm 'echo ssh-alive' >/dev/null 2>&1
}
fail() {
    echo "FAIL: $*" | tee -a "$RESULTS_FILE" >&2
    exit 1
}
pass() {
    echo "PASS: $*" | tee -a "$RESULTS_FILE"
}

cleanup_vm() {
    phase down >/dev/null 2>&1 || true
}
trap cleanup_vm EXIT INT TERM

phase up-allow
sleep 0.3
probe || fail "port $TEST_PORT was not reachable with live-allow rule applied"
pass "external probe reachable with live-allow rule loaded in PF"
ssh_ok || fail "SSH broken after pf_allow apply"
pass "SSH still works after pf_allow apply"

phase up-deny
if probe; then
    fail "port $TEST_PORT was still reachable after pf_deny apply (default-deny failed)"
fi
pass "external probe blocked by PF after rule removal/default-deny"
ssh_ok || fail "SSH broken after pf_deny apply"
pass "SSH still works after pf_deny apply"

phase down
trap - EXIT INT TERM
if probe; then
    fail "test listener still reachable after cleanup"
fi
pass "external pf data-plane test complete; original state restored"
