#!/bin/sh
# Run the multi-VM OPNrs live tests sequentially from the workstation.
# Usage: sh scripts/lab/multi-vpn/run-multi-vpn.sh [test-name ...]
# Test names may be full script paths or names like test_bgp_live.sh or bgp_live.
set -eu

DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
RESULTS_DIR="${RESULTS_DIR:-$DIR/results}"
mkdir -p "$RESULTS_DIR"

DEFAULT_TESTS="
test_bgp_live.sh
test_ospf_live.sh
test_rip_eigrp_ldp_live.sh
test_multicast_live.sh
test_wireguard_live.sh
test_ipsec_ikev2_live.sh
test_ipsec_ikev1_live.sh
test_npppd_l2tp_live.sh
test_openvpn_live.sh
test_ha_failover_sasyncd.sh
"

if [ "$#" -gt 0 ]; then
    TESTS=""
    for name in "$@"; do
        if [ -f "$name" ]; then
            TESTS="$TESTS $name"
        elif [ -f "$DIR/$name" ]; then
            TESTS="$TESTS $DIR/$name"
        elif [ -f "$DIR/test_$name.sh" ]; then
            TESTS="$TESTS $DIR/test_$name.sh"
        else
            printf 'unknown test: %s\n' "$name" >&2
            exit 2
        fi
    done
else
    TESTS=""
    for name in $DEFAULT_TESTS; do
        TESTS="$TESTS $DIR/$name"
    done
fi

passed=0
failed=0
failed_names=""
for test_path in $TESTS; do
    base=$(basename "$test_path" .sh)
    log="$RESULTS_DIR/$base.log"
    printf '===== %s\n' "$base"
    status=0
    sh "$test_path" > "$log" 2>&1 || status=$?
    cat "$log"
    if [ "$status" -eq 0 ]; then
        passed=$((passed + 1))
    else
        failed=$((failed + 1))
        failed_names="$failed_names $base"
    fi
done

printf '===== summary\n'
printf 'passed=%s failed=%s\n' "$passed" "$failed"
if [ -n "$failed_names" ]; then
    printf 'failed:%s\n' "$failed_names"
    exit 1
fi
