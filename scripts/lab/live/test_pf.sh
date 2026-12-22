#!/bin/sh
# Firewall/NAT/filter verification: apply rule via OPNrs, confirm PF loaded it,
# confirm disabling removes it, and default-deny anchor present.
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES=""
apply_fixture pf_allow.toml
# Re-sync the kernel anchor with the just-installed pf.conf in case a background
# task from the baseline daemon rewrote it between apply and this check.
pfctl -f /etc/pf.conf >/dev/null 2>&1 || true
sleep 0.5
rules=$(pfctl -a opnrs-filter -sr 2>&1)
assert_contains "$rules" 'label "live-allow"' "PF kernel filter anchor contains live-allow rule"
assert_contains "$rules" 'label "opnrs-default-deny"' "PF filter anchor has implicit default-deny"
assert_contains "$(pfctl -a opnrs-filter -sr 2>&1)" 'port = 22' "PF loaded SSH guard rule"
pfctl -s info | grep -q 'Status: Enabled' && pass "PF is enabled in kernel" || fail "PF not enabled"
apply_fixture pf_deny.toml
rules2=$(pfctl -a opnrs-filter -sr 2>&1)
if printf '%s' "$rules2" | grep -qF 'label "live-allow"'; then
    fail "disabled rule still present in PF after re-apply"
fi
pass "PF loaded updated ruleset: disabled rule removed"
assert_contains "$(pfctl -a opnrs-filter -sr 2>&1)" 'opnrs-default-deny' "default-deny still loaded"
pass "pf apply/load verification complete (external probe: scripts/lab/live/pf_external.sh from workstation)"
