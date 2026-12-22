#!/bin/sh
# Run the non-destructive lab checks plus the external-probe pf data-plane test.
# Usage on VM: doas CLIENT_IP=192.168.100.139 WAN_IF=em0 sh scripts/lab/run-all.sh /tmp/opnrs-render-check/etc
# The pf test requires probes from an EXTERNAL host while this script is paused:
#   start -> probe (blocked) -> allow -> probe (allowed) -> block -> probe (blocked) -> stop
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
R="${1:-/tmp/opnrs-render-check/etc}"
mkdir -p "${LOG_DIR:-/tmp/opnrs-lab-logs}"
unset DOAS 2>/dev/null || true
sh "$here/00_preflight.sh" 2>&1 | tee "$LOG_DIR/00_preflight.log"
sh "$here/01_validate_generated_configs.sh" "$R" 2>&1 | tee "$LOG_DIR/01_validate.log"
if [ -f "$R/opnrs/unbound.conf" ]; then
	sh "$here/03_dns_unbound.sh" "$R/opnrs/unbound.conf" 2>&1 | tee "$LOG_DIR/03_dns.log"
fi
if [ -f "$R/opnrs/ntpd.conf" ]; then
	sh "$here/04_ntp.sh" "$R/opnrs/ntpd.conf" 2>&1 | tee "$LOG_DIR/04_ntp.log"
fi
if [ "${RUN_NSD:-0}" = "1" ]; then
	sh "$here/05_nsd_authoritative.sh" 2>&1 | tee "$LOG_DIR/05_nsd.log"
fi
if [ -x "${OPNRSD_BIN:-/usr/local/sbin/opnrsd}" ]; then
	sh "$here/05_opnrsd_smoke.sh" "${OPNRSD_BIN:-/usr/local/sbin/opnrsd}" 2>&1 | tee "$LOG_DIR/05_opnrsd.log"
else
	echo "note: opnrsd binary not installed; skipping smoke test" | tee "$LOG_DIR/05_opnrsd.log"
fi
echo "All non-pf lab checks completed. pf data-plane test is interactive:"
echo "  doas CLIENT_IP=<workstation-ip> WAN_IF=<if> TEST_PORT=18081 sh $here/02_pf_dataplane.sh start"
echo "  (from workstation) nc -z -w 2 <vm-ip> 18081   # expect blocked"
echo "  doas CLIENT_IP=<workstation-ip> sh $here/02_pf_dataplane.sh allow"
echo "  (from workstation) nc -z -w 2 <vm-ip> 18081   # expect allowed"
echo "  doas CLIENT_IP=<workstation-ip> sh $here/02_pf_dataplane.sh block"
echo "  (from workstation) nc -z -w 2 <vm-ip> 18081   # expect blocked"
echo "  doas sh $here/02_pf_dataplane.sh stop"
