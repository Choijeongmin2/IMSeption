#!/bin/bash
# Prepare the srsUE network namespace, then report the UE IP and P-CSCF(s) once srsUE has attached.
# ue.conf needs: [gw] netns = <netns>, [nas] apn/apn_protocol giving the IMS PDN (e.g. no apn, ipv4v6 -> IPv6 only).
# P-CSCFs are read from srsUE's console output (flushed per line); ue.log is written too late by srslog.
# usage: run first (srsUE needs the netns at attach), then start srsUE with sipue/ue_start.sh:
#   sudo sipue/ue_netns.sh [netns=ue1] [console=/var/tmp/sipue/srsue.out]
set -eu

ns=${1:-ue1}
ue_out=${2:-/var/tmp/sipue/srsue.out}
dev=tun_srsue

[ -e "/run/netns/$ns" ] || ip netns add "$ns"
echo "netns $ns ready; start srsUE now. Waiting for $dev to get a usable address (IPv4 or global IPv6)..."
# gw sets only a link-local IPv6 address; the global one arrives later via RA/SLAAC and must have finished DAD
until ip -n "$ns" -o addr show dev "$dev" scope global -tentative 2>/dev/null | grep -q inet; do sleep 1; done
# srsUE's gw only sets addresses, never a route; the IMS PDN may be IPv4, IPv6 or both
ip -n "$ns" route replace default dev "$dev"
ip -n "$ns" -6 route replace default dev "$dev"
ip -n "$ns" -o addr show dev "$dev" | awk '{print "UE IP: " $4}'

# P-CSCF lines of the last attach only; each is printed separately, so accept the list once two reads agree
pcscf=""
prev=""
for _ in 1 2 3 4 5 6; do
  pcscf=$(tac "$ue_out" 2>/dev/null | awk '/Network attach successful/ {exit} /P-CSCF: / {print $NF}' | tac)
  [ -n "$pcscf" ] && [ "$pcscf" = "$prev" ] && break
  prev=$pcscf
  sleep 1
done
if [ -z "$pcscf" ]; then
  echo "P-CSCF: none in $ue_out (the network may not have sent one)" >&2
  exit 1
fi
echo "$pcscf" | sed 's/^/P-CSCF: /'
