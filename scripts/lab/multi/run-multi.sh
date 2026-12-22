#!/bin/sh
# Repeatable multi-VM OpenBSD lab test runner.
#
# On the gateway VM as root:
#   doas sh scripts/lab/multi/run-multi.sh [test-name ...]
# Without arguments runs every test_*.sh in this directory.  Results are
# written to scripts/lab/multi/results/latest.txt (override with RESULTS_FILE).
#
# On the workstation (non-root Linux or any non-OpenBSD host) the same command
# syncs this directory to the gateway and runs the runner there as root over
# SSH, then copies results/latest.txt back to the local checkout:
#   sh scripts/lab/multi/run-multi.sh [test-name ...]
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/../../.." && pwd)"
GW_HOST="${MULTI_GW:-192.168.100.144}"
GW_USER="${MULTI_SSH_USER:-wairuru}"
WS_KEY="${MULTI_WORKSTATION_KEY:-$HOME/.ssh/id_rsa}"
REMOTE_DIR="${MULTI_REMOTE_DIR:-/home/wairuru/opnrs/scripts/lab/multi}"
if [ -z "${MULTI_KNOWN_HOSTS:-}" ]; then
    MULTI_KNOWN_HOSTS="$(mktemp /tmp/opnrs-multi-known_hosts.XXXXXX)"
    rm -f "$MULTI_KNOWN_HOSTS"
fi
KNOWN_HOSTS="$MULTI_KNOWN_HOSTS"

is_gateway_runner() {
    if [ "$(uname -s)" = "OpenBSD" ] && [ "$(id -u)" -eq 0 ]; then
        return 0
    fi
    return 1
}

if ! is_gateway_runner; then
    if [ ! -r "$WS_KEY" ]; then
        echo "workstation SSH key not readable: $WS_KEY" >&2
        exit 1
    fi
    echo "syncing $SCRIPT_DIR to $GW_USER@$GW_HOST:$REMOTE_DIR"
    (cd "$REPO_ROOT" && tar czf - --exclude='scripts/lab/multi/results' scripts/lab/multi) \
        | ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new \
            -o UserKnownHostsFile="$KNOWN_HOSTS" -o ConnectTimeout=10 \
            -i "$WS_KEY" "$GW_USER@$GW_HOST" \
            "mkdir -p \"$REMOTE_DIR\" && tar xzf - -C /home/wairuru/opnrs"
    ARGS=""
    for arg in "$@"; do
        ARGS="$ARGS $arg"
    done
    REMOTE_ENV=""
    if [ -n "${MULTI_SKIP_PACKAGES:-}" ]; then
        REMOTE_ENV="$REMOTE_ENV MULTI_SKIP_PACKAGES=$MULTI_SKIP_PACKAGES"
    fi
    if [ -n "${OPNRSD:-}" ]; then
        REMOTE_ENV="$REMOTE_ENV OPNRSD=$OPNRSD"
    fi
    set +e
    ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="$KNOWN_HOSTS" -o ConnectTimeout=10 \
        -i "$WS_KEY" "$GW_USER@$GW_HOST" \
        "doas env$REMOTE_ENV sh \"$REMOTE_DIR/run-multi.sh\"$ARGS"
    rc=$?
    set -e
    if [ "$rc" -ne 0 ] && [ "$rc" -eq 255 ]; then
        exit "$rc"
    fi
    mkdir -p "$SCRIPT_DIR/results"
    if ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="$KNOWN_HOSTS" -o ConnectTimeout=10 \
        -i "$WS_KEY" "$GW_USER@$GW_HOST" \
        "cat \"$REMOTE_DIR/results/latest.txt\"" > "$SCRIPT_DIR/results/latest.txt"; then
        echo "results copied to $SCRIPT_DIR/results/latest.txt"
    fi
    exit "$rc"
fi

MULTI_DIR="$SCRIPT_DIR"
REPO_DIR="${REPO_DIR:-$(CDPATH= cd -- "$MULTI_DIR/../../.." && pwd)}"
if [ -z "${OPNRSD:-}" ]; then
    if [ -x "$REPO_DIR/target/debug/opnrsd" ]; then
        OPNRSD="$REPO_DIR/target/debug/opnrsd"
    elif [ -x /usr/local/sbin/opnrsd ]; then
        OPNRSD=/usr/local/sbin/opnrsd
    else
        OPNRSD="$REPO_DIR/target/debug/opnrsd"
    fi
fi
export OPNRSD REPO_DIR

RESULTS_DIR="$MULTI_DIR/results"
mkdir -p "$RESULTS_DIR"
RESULTS_FILE="${RESULTS_FILE:-$RESULTS_DIR/latest.txt}"
: > "$RESULTS_FILE"

if [ ! -x "$OPNRSD" ]; then
    echo "opnrsd binary not found/executable: $OPNRSD (set OPNRSD=/usr/local/sbin/opnrsd)" >&2
    exit 1
fi
SSH_KEY_FOR_RUN="${MULTI_SSH_KEY:-/root/.ssh/id_rsa}"
if [ ! -r "$SSH_KEY_FOR_RUN" ]; then
    echo "gateway root SSH key missing: $SSH_KEY_FOR_RUN" >&2
    echo "run scripts/lab/multi/setup_access.sh from the workstation first, or set MULTI_SSH_KEY" >&2
    exit 1
fi

if [ "$#" -gt 0 ]; then
    TESTS=""
    for name in "$@"; do
        if [ -f "$MULTI_DIR/$name" ]; then
            TESTS="$TESTS $MULTI_DIR/$name"
        elif [ -f "$MULTI_DIR/test_$name.sh" ]; then
            TESTS="$TESTS $MULTI_DIR/test_$name.sh"
        else
            echo "unknown test: $name" >&2
            exit 2
        fi
    done
else
    TESTS=$(ls "$MULTI_DIR"/test_*.sh 2>/dev/null | sort || true)
fi

if [ -z "$TESTS" ]; then
    echo "no multi-VM tests found" >&2
    exit 2
fi

passed=0
failed=0
failed_names=""
for t in $TESTS; do
    name=$(basename "$t" .sh)
    tmp="$RESULTS_DIR/.current-$name.log"
    echo "===== $name" | tee -a "$RESULTS_FILE"
    if sh "$t" > "$tmp" 2>&1; then
        rc=0
    else
        rc=$?
    fi
    cat "$tmp" >> "$RESULTS_FILE"
    cat "$tmp"
    rm -f "$tmp"
    if [ "$rc" -eq 0 ]; then
        passed=$((passed + 1))
    else
        failed=$((failed + 1))
        failed_names="$failed_names $name"
    fi
done
{
    echo "===== summary"
    echo "passed=$passed failed=$failed"
    [ -n "$failed_names" ] && echo "failed:$failed_names"
} | tee -a "$RESULTS_FILE"
[ "$failed" -eq 0 ]
