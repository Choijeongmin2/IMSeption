#!/usr/bin/env python3
"""Real-card check for sipue/sipue/sim.py (no radio, no PIN).

usage: python3 sipue/test/sim_hw_check.py   (from the repo root)

Selects ADF.USIM on the basic channel the way srsUE leaves it, runs read_identity() three times, and checks that the
basic channel still answers AUTHENTICATE (random RAND/AUTN -> 98 62 MAC failure, no SQN change) instead of a
wrong-file error. Refuses to run while srsUE is running.
"""
import os, subprocess, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from smartcard.scard import *  # noqa: E402
from sipue.sim import _tlv, _transmit, read_identity  # noqa: E402

if subprocess.run(["pgrep", "-x", "srsue"], capture_output=True).returncode == 0:
    sys.exit("srsue is running: stop it first")

rv, hc = SCardEstablishContext(SCARD_SCOPE_USER)
rv, h, proto = SCardConnect(hc, SCardListReaders(hc, [])[1][0], SCARD_SHARE_SHARED, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1)
pci = SCARD_PCI_T0 if proto == SCARD_PROTOCOL_T0 else SCARD_PCI_T1
_transmit(h, pci, [0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00])
fcp, _ = _transmit(h, pci, [0x00, 0xA4, 0x00, 0x04, 0x02, 0x2F, 0x00])
rec, _ = _transmit(h, pci, [0x00, 0xB2, 0x01, 0x04, _tlv(_tlv(fcp, 0x62), 0x82)[3]])
aid = _tlv(_tlv(rec, 0x61), 0x4F)
_, sw = _transmit(h, pci, [0x00, 0xA4, 0x04, 0x04, len(aid)] + list(aid))
assert sw == 0x9000, f"select USIM on the basic channel: {sw:04x}"


def authenticate():
    apdu = [0x00, 0x88, 0x00, 0x81, 0x22, 0x10] + list(os.urandom(16)) + [0x10] + list(os.urandom(16))
    rv, resp = SCardTransmit(h, pci, apdu)
    return (resp[-2] << 8) | resp[-1]


before = authenticate()
idents = [read_identity() for _ in range(3)]
after = authenticate()
SCardDisconnect(h, SCARD_LEAVE_CARD)
SCardReleaseContext(hc)

ident = idents[-1]
# an ISIM that holds no identities is a supported card: the runner derives them from the IMSI (run.identity)
ok = before == after == 0x9862 and all(i == ident for i in idents) and bool(ident["apps"])
print(f"basic-channel AUTHENTICATE before/after: {before:04x}/{after:04x}; reads consistent: {all(i == ident for i in idents)}; "
      f"apps: {len(ident['apps'])}, isim ids: {bool(ident['impi'])}, impu records: {len(ident['impu'])}, "
      f"msisdn: {bool(ident['msisdn'])}")
print("sim_hw_check:", "ok" if ok else "FAILED")
sys.exit(0 if ok else 1)
