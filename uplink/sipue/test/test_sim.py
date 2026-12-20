#!/usr/bin/env python3
"""Offline checks for the SIM record parsers in sipue/sipue/sim.py (no card needed).

usage: python3 -I sipue/test/test_sim.py   (from the repo root)
"""
import os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from sipue.sim import _msisdn, _tlv  # noqa: E402


def record(length, ton_npi, bcd):
    """EF_MSISDN record: 4-byte alpha id, length, TON/NPI, 10 BCD bytes, CCP, EXT."""
    return b"\xff" * 4 + bytes([length, ton_npi]) + bcd + b"\xff" * (10 - len(bcd)) + b"\xff\xff"


assert _msisdn(record(7, 0x81, bytes.fromhex("1010325476f8"))) == "01012345678"  # national, F-padded
assert _msisdn(record(7, 0x91, bytes.fromhex("280121436587"))) == "+821012345678"  # international (TON 1)
assert _msisdn(b"\xff" * 18) is None  # unused record
assert _tlv(b"\x80\x0bimsi@domain\x81\x01x", 0x80) == b"imsi@domain"
assert _tlv(b"\x81\x01x", 0x80) is None
print("test_sim: ok")
