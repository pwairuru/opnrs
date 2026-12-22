#!/bin/sh
# opnrs-peer CARP backup setup for the gateway CARP failover test.
. "$(dirname "$0")/peer_common.sh"
vm_peer iface-create carp0
ifconfig carp0 inet 10.30.0.100/24 vhid 100 carpdev em1 pass LabCarpPass2026 advbase 1 advskew 100 up
