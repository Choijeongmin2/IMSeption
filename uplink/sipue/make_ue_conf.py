#!/usr/bin/env python3
"""Write the ue.conf srsUE needs for one carrier profile (docs/usage.md 5).

usage: python3 sipue/make_ue_conf.py <carrier> --earfcn <n> [--imei <n>] [--trace <pcap>] [--out <path>]

Only the keys this framework depends on are written; every other setting keeps srsUE's own default. srsUE stops at
startup on a key it does not know (main.cc parses the file without allow_unregistered), so nothing is invented here,
and comments stay on their own lines because the config parser would read a trailing one as part of the value.

The APN and the PDN type come from the first PDN connectivity request in the carrier trace, so srsUE asks for what
the commercial phone asked for and the network answers with the same default PDN.
"""
import argparse, glob, os, subprocess, sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from sipue.run import load_config  # noqa: E402

PDN_TYPES = {"1": "ipv4", "2": "ipv6", "3": "ipv4v6"}

TEMPLATE = """\
# srsUE configuration for the {carrier} profile, written by sipue/make_ue_conf.py. Regenerate rather than edit.
# APN and PDN type are what the commercial UE asked for in {trace}.
# Only what this framework needs is set; every other value stays at srsUE's own default.
[rf]
device_name = UHD
nof_antennas = 1
tx_gain = 70
freq_offset = 0

[rat.eutra]
dl_earfcn = {earfcn}

# the real card, so a soft USIM's k/opc/imsi are not used. imei must equal the one in profiles/{carrier}/vars.yaml:
# NAS sends it as IMEISV and Contact's +sip.instance is built from it, and the two must agree
[usim]
mode = pcsc
imei = {imei}

[nas]
{apn}apn_protocol = {apn_protocol}

# srsUE creates tun_srsue inside this netns, so sipue/ue_netns.sh has to make it first
[gw]
netns = {netns}

# NAS at info: a failed attach is unreadable without it, and it is a handful of lines per attach. Everything else
# stays at warning, which already floods the log with RRC paging notices
[log]
all_level = warning
nas_level = info
filename = {run_dir}/ue.log
file_max_size = -1

# the NAS capture is what shows why an attach failed. It holds IMSI and IMEI, so it stays in the 700 run dir with
# ue.log; the MAC capture is left off because the runner records the SIP side itself
[pcap]
enable = {pcap}
nas_filename = {run_dir}/ue_nas.pcap
mac_filename = {run_dir}/ue_mac.pcap
"""


def pdn_request(pcap):
    """(APN, apn_protocol) of the trace's first PDN connectivity request. No APN is the usual case: the network then
    picks its default PDN, which is the IMS one for a UE that attaches for IMS."""
    out = subprocess.run(["tshark", "-r", pcap, "-Y", "nas-eps.nas_msg_esm_type == 0xd0", "-T", "fields",
                          "-E", "separator=|", "-e", "nas-eps.esm_pdn_type", "-e", "gsm_a.gm.sm.apn"],
                         capture_output=True, text=True)
    if out.returncode:
        sys.exit(f"tshark failed on {pcap}: {out.stderr.strip()[:200]}")
    for line in out.stdout.splitlines():
        pdn, _, apn = line.partition("|")          # one frame can carry the request more than once
        if pdn.split(",")[0] in PDN_TYPES:
            return apn.split(",")[0], PDN_TYPES[pdn.split(",")[0]]
    sys.exit(f"{pcap}: no PDN connectivity request, so the APN and PDN type cannot be read from it")


def main():
    ap = argparse.ArgumentParser(prog="make_ue_conf.py")
    ap.add_argument("carrier")
    ap.add_argument("--earfcn", required=True, help="downlink EARFCN of the carrier's cell")
    ap.add_argument("--imei", help="default: imei in the profile's vars.yaml")
    ap.add_argument("--trace", help="default: the capture under profiles/<carrier>/default_packet/")
    ap.add_argument("--out", help="default: profiles/<carrier>/ue.conf")
    ap.add_argument("--mac-pcap", action="store_true",
                    help="also capture MAC, the only way to read the RRC this network sends (large)")
    args = ap.parse_args()

    profile = os.path.join(HERE, "profiles", args.carrier)
    if not os.path.isdir(profile):
        sys.exit(f"no profile {profile}; make it with make_profile.py first")
    imei = args.imei or str((yaml.safe_load(open(os.path.join(profile, "vars.yaml"))) or {}).get("imei", ""))
    if not imei.isdigit():
        sys.exit(f"no usable imei in {profile}/vars.yaml; pass --imei")
    traces = [args.trace] if args.trace else sorted(glob.glob(os.path.join(profile, "default_packet", "*.pcap*")))
    if len(traces) != 1:
        sys.exit(f"expected one trace under {profile}/default_packet, found {len(traces)}; pass --trace")

    apn, apn_protocol = pdn_request(traces[0])
    cfg = load_config()
    out = args.out or os.path.join(profile, "ue.conf")
    open(out, "w").write(TEMPLATE.format(
        carrier=args.carrier, trace=os.path.basename(traces[0]), earfcn=args.earfcn, imei=imei,
        apn=f"apn = {apn}\n" if apn else "", apn_protocol=apn_protocol,
        netns=cfg.get("netns", "ue1"), run_dir=cfg.get("run_dir", "/var/tmp/sipue"),
        pcap="mac,nas" if args.mac_pcap else "nas"))
    print(f"wrote {out}: earfcn {args.earfcn}, imei {imei}, "
          f"apn {apn or '(none, as the phone sent none)'}, apn_protocol {apn_protocol}")


if __name__ == "__main__":
    main()
