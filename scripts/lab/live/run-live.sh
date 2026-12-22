#!/bin/sh
# Repeatable live OpenBSD acceptance test runner.
#
# Usage on the OpenBSD lab VM (as root):
#   doas sh scripts/lab/live/run-live.sh [test-name ...]
# Without arguments runs every test_*.sh script in this directory.
# Writes results to scripts/lab/live/results/latest.txt (or $RESULTS_FILE).
set -eu

LIVE_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_DIR="${REPO_DIR:-$(CDPATH= cd -- "$LIVE_DIR/../../.." && pwd)}"
export REPO_DIR
RESULTS_DIR="$LIVE_DIR/results"
mkdir -p "$RESULTS_DIR"
RESULTS_FILE="${RESULTS_FILE:-$RESULTS_DIR/latest.txt}"
: > "$RESULTS_FILE"

if [ "$(id -u)" -ne 0 ]; then
    echo "run as root: doas sh $0" >&2
    exit 1
fi
if [ ! -x "${OPNRSD:-$REPO_DIR/target/debug/opnrsd}" ]; then
    echo "opnrsd binary not found; build on VM with: cd $REPO_DIR && CARGO_BUILD_JOBS=2 cargo build -p opnrsd" >&2
    exit 1
fi
if [ ! -f /etc/opnrs/config.toml ] \
    || ! rcctl check opnrsd >/dev/null 2>&1 \
    || ! rcctl ls on 2>/dev/null | grep -qx opnrsd; then
    echo "refusing live tests: opnrsd baseline configuration/service is not running and enabled" >&2
    exit 1
fi

if [ "$#" -gt 0 ]; then
    TESTS=""
    for name in "$@"; do
        if [ -f "$LIVE_DIR/$name" ]; then
            TESTS="$TESTS $LIVE_DIR/$name"
        elif [ -f "$LIVE_DIR/test_$name.sh" ]; then
            TESTS="$TESTS $LIVE_DIR/test_$name.sh"
        else
            echo "unknown test: $name" >&2
            exit 2
        fi
    done
else
    TESTS=$(ls "$LIVE_DIR"/test_*.sh 2>/dev/null | sort || true)
fi

if [ -z "$TESTS" ]; then
    echo "no live tests found" >&2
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
    if [ ! -f /etc/opnrs/config.toml ] \
        || ! rcctl check opnrsd >/dev/null 2>&1; then
        echo "CRITICAL: OPNrs baseline config or opnrsd service missing after $name; aborting suite" \
            | tee -a "$RESULTS_FILE" >&2
        exit 1
    fi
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
