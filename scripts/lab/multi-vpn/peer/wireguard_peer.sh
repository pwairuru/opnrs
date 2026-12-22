#!/bin/sh
# opnrs-peer WireGuard wg1 start for the gateway WireGuard test.
. "$(dirname "$0")/peer_common.sh"
vm_peer iface-create wg1
ifconfig wg1 wgkey "7SvFQWIeGN+4xTc2JOw1P/GKSJD2eIF5q5eO/9Svn14=" wgport 51821
ifconfig wg1 wgpeer "4fjQrZks2WT0pZVGXQbf35jl17aODwFd+BXGAGCk/yU=" wgdescr "opnrs-gw" wgaip 10.40.0.1/32 wgendpoint 10.30.0.1 51820 wgpka 25
ifconfig wg1 inet 10.40.0.2/24
ifconfig wg1 up
