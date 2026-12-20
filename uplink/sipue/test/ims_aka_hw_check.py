#!/usr/bin/env python3
"""Real-card checks for sipue/ims_aka and the pcsc_usim sharing rules (no radio).

usage: python3 -I sipue/test/ims_aka_hw_check.py <path to built ims_aka>

Needs a USIM (PIN disabled) in the first PC/SC reader and pyscard. Sends only SELECT MF and AUTHENTICATE with random
RAND/AUTN, which the USIM rejects with a MAC failure (no SQN change, no PIN tries). It refuses to run while srsUE is
running because the reset probe deliberately disconnects a handle with SCARD_UNPOWER_CARD.
The serialization check is timing based (2 s): it shows that ims_aka waits for a foreign transaction during init,
not that umts_auth's own transaction excludes srsUE.
"""
import json, os, subprocess, sys, time
from smartcard.scard import *

AKA = sys.argv[1]
SELECT_MF = [0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00]
results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS" if ok else "FAIL") + f": {name} {detail}")


def run(*args, timeout=30):
    p = subprocess.run([AKA, *args], capture_output=True, text=True, timeout=timeout)
    lines = p.stdout.splitlines()
    out = json.loads(lines[0]) if len(lines) == 1 else None  # contract: exactly one JSON line on stdout
    return p.returncode, out, p.stderr


def rand_hex():
    return os.urandom(16).hex()


def connect(hc, reader):
    rv, h, proto = SCardConnect(hc, reader, SCARD_SHARE_SHARED, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1)
    assert rv == SCARD_S_SUCCESS, SCardGetErrorMessage(rv)
    return h, (SCARD_PCI_T0 if proto == SCARD_PROTOCOL_T0 else SCARD_PCI_T1)


def select_mf(h, pci):
    rv, resp = SCardTransmit(h, pci, SELECT_MF)
    sw_ok = rv == SCARD_S_SUCCESS and len(resp) >= 2 and (resp[-2] in (0x90, 0x61, 0x9F))
    return rv, sw_ok


if subprocess.run(["pgrep", "-x", "srsue"], capture_output=True).returncode == 0:
    sys.exit("srsue is running: the UNPOWER probe would reset its card handle; stop srsUE first")

rv, hc = SCardEstablishContext(SCARD_SCOPE_USER)
reader = SCardListReaders(hc, [])[1][0]

# 1. PC/SC sharing semantics this design relies on (pcsc-lite 1.9.5 on this host)
CHILD = ("from smartcard.scard import *; import os, sys\n"
         "rv,hc=SCardEstablishContext(SCARD_SCOPE_USER); r=SCardListReaders(hc,[])[1][0]\n"
         "rv,h,p=SCardConnect(hc,r,SCARD_SHARE_SHARED,SCARD_PROTOCOL_T0|SCARD_PROTOCOL_T1)\n"
         "os._exit(0 if rv==SCARD_S_SUCCESS else 1)")
for label, expect_reset in (("LEAVE_CARD", False), ("UNPOWER_CARD", True), ("exit without disconnect", False)):
    h_long, pci = connect(hc, reader)
    assert select_mf(h_long, pci)[1]
    if label == "exit without disconnect":
        assert subprocess.run([sys.executable, "-I", "-c", CHILD]).returncode == 0, "child could not connect"
    else:
        rv, hc2 = SCardEstablishContext(SCARD_SCOPE_USER)
        h_other, _ = connect(hc2, reader)
        assert SCardDisconnect(h_other, SCARD_LEAVE_CARD if label == "LEAVE_CARD" else SCARD_UNPOWER_CARD) == 0
        SCardReleaseContext(hc2)
    rv, _ = select_mf(h_long, pci)
    check(f"other handle ended by {label}", (rv == SCARD_W_RESET_CARD) == expect_reset,
          "-> W_RESET_CARD" if rv == SCARD_W_RESET_CARD else "-> " + SCardGetErrorMessage(rv))
    SCardDisconnect(h_long, SCARD_LEAVE_CARD)

# 2. usage errors: exit 1, one error JSON line, usage text on stderr
for args in ([], ["--bogus"], ["--rand", "00" * 16], ["--rand", "zz" * 16, "--autn", "00" * 16],
             ["--info", "--rand", "00" * 16, "--autn", "00" * 16], ["--info", "--rand", ""],
             ["--rand", "", "--autn", ""], ["--reader", "--info"]):
    rc, out, err = run(*args)
    check(f"usage error {args}", rc == 1 and out == {"result": "error", "reason": "usage"} and "usage:" in err, f"rc={rc}")

# 3. identity
rc, out, err = run("--info")
ok = rc == 0 and out and out["result"] == "ok" and len(out["imsi"]) == 15 and out["mcc"].isdigit() and out["mnc"].isdigit()
check("--info", bool(ok), f"rc={rc} mcc={out and out.get('mcc')} mnc={out and out.get('mnc')}")

# 4. random RAND/AUTN must be rejected by the USIM itself (MAC failure), with no key material on stderr
rc, out, err = run("--rand", rand_hex(), "--autn", rand_hex())
check("random AUTN -> auth_failed by MAC failure",
      rc == 0 and out == {"result": "auth_failed"} and "MAC != XMAC" in err and "K_ASME" not in err, f"rc={rc}")

# 5. a long-lived shared handle (srsUE's role) survives repeated, successful helper runs
h_long, pci = connect(hc, reader)
runs_ok = True
for _ in range(3):
    rc1, out1, _ = run("--info")
    rc2, out2, _ = run("--rand", rand_hex(), "--autn", rand_hex())
    runs_ok &= rc1 == 0 and out1["result"] == "ok" and rc2 == 0 and out2 == {"result": "auth_failed"}
rv, sw_ok = select_mf(h_long, pci)
check("long-lived handle after 6 helper runs", runs_ok and sw_ok, f"runs_ok={runs_ok} transmit={SCardGetErrorMessage(rv) if rv else 'OK'}")

# 6. timing probe: the helper waits while another process holds a transaction
assert SCardBeginTransaction(h_long) == SCARD_S_SUCCESS
p = subprocess.Popen([AKA, "--rand", rand_hex(), "--autn", rand_hex()], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
time.sleep(2)
blocked = p.poll() is None
SCardEndTransaction(h_long, SCARD_LEAVE_CARD)
out, _ = p.communicate(timeout=30)
check("helper waits during a foreign transaction, then completes",
      blocked and p.returncode == 0 and json.loads(out) == {"result": "auth_failed"}, f"blocked={blocked} rc={p.returncode}")
SCardDisconnect(h_long, SCARD_LEAVE_CARD)
SCardReleaseContext(hc)

print(f"{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
