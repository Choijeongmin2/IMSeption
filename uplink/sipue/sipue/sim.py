"""Read IMS identities from the SIM without disturbing a running srsUE.

srsUE keeps the USIM selected on the basic channel and authenticates there. Everything here runs inside one PC/SC
transaction on a separate logical channel (MANAGE CHANNEL), so the basic channel's selection is never changed.
srsUE has no MSISDN/ISIM support to reuse, so this talks to the card directly through pyscard.

    cd sipue && python3 -m sipue.sim   # prints the identities with long digit runs masked
"""
from smartcard.scard import *

AID_USIM_PREFIX = bytes.fromhex("a0000000871002")
AID_ISIM_PREFIX = bytes.fromhex("a0000000871004")


def _transmit(h, pci, apdu):
    rv, resp = SCardTransmit(h, pci, list(apdu))
    if rv != SCARD_S_SUCCESS:
        raise OSError(SCardGetErrorMessage(rv))
    sw1, sw2 = resp[-2], resp[-1]
    if sw1 == 0x61:  # T=0: fetch the pending response on the same channel (same CLA)
        return _transmit(h, pci, [apdu[0], 0xC0, 0x00, 0x00, sw2])
    if sw1 == 0x6C:  # wrong Le: repeat with the length the card asked for
        return _transmit(h, pci, list(apdu[:4]) + [sw2])
    return bytes(resp[:-2]), (sw1 << 8) | sw2


def _tlv(data, tag):
    """Value of the first BER-TLV with a one-byte tag and one-byte length, or None."""
    i = 0
    while i + 2 <= len(data):
        t, n = data[i], data[i + 1]
        if t == tag:
            return data[i + 2:i + 2 + n]
        i += 2 + n
    return None


class _Channel:
    def __init__(self, h, pci, cla):
        self.h, self.pci, self.cla = h, pci, cla

    def select(self, p1, ident):
        """SELECT by FID (p1=0) or AID (p1=4) returning the FCP; None if the file is absent."""
        fcp, sw = _transmit(self.h, self.pci, [self.cla, 0xA4, p1, 0x04, len(ident)] + list(ident))
        return _tlv(fcp, 0x62) if sw == 0x9000 else None

    def records(self, fcp):
        """All records of a linear fixed EF (file descriptor TLV 82: type, coding, record length, record count)."""
        desc = _tlv(fcp, 0x82)
        if desc is None or len(desc) < 5:
            return []
        size, count = (desc[2] << 8) | desc[3], desc[4]
        out = []
        for n in range(1, count + 1):
            data, sw = _transmit(self.h, self.pci, [self.cla, 0xB2, n, 0x04, size])
            if sw == 0x9000:
                out.append(data)
        return out

    def binary(self, fcp):
        size = _tlv(fcp, 0x80)
        n = int.from_bytes(size, "big") if size else 0
        data, sw = _transmit(self.h, self.pci, [self.cla, 0xB0, 0x00, 0x00, min(n, 255)])
        return data if sw == 0x9000 else b""


def _msisdn(record):
    """EF_MSISDN record (TS 31.102 4.2.26): alpha id, then length, TON/NPI, 10 BCD bytes, CCP, EXT."""
    tail = record[-14:]
    n = tail[0]
    if n in (0, 0xFF) or n > 11:
        return None
    digits = "".join(f"{b & 0xF:x}{b >> 4:x}" for b in tail[2:1 + n]).split("f")[0]
    return ("+" if tail[1] & 0x70 == 0x10 else "") + digits


def read_identity(reader_index=0):
    """Return {'apps', 'msisdn', 'impi', 'domain', 'impu'} read from the SIM; missing items are None or []."""
    rv, hc = SCardEstablishContext(SCARD_SCOPE_USER)
    reader = SCardListReaders(hc, [])[1][reader_index]
    rv, h, proto = SCardConnect(hc, reader, SCARD_SHARE_SHARED, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1)
    if rv != SCARD_S_SUCCESS:
        SCardReleaseContext(hc)
        raise OSError(SCardGetErrorMessage(rv))
    pci = SCARD_PCI_T0 if proto == SCARD_PROTOCOL_T0 else SCARD_PCI_T1
    ident = {"apps": [], "msisdn": None, "impi": None, "domain": None, "impu": []}
    try:
        if SCardBeginTransaction(h) != SCARD_S_SUCCESS:
            raise OSError("could not begin PC/SC transaction")
        try:
            data, sw = _transmit(h, pci, [0x00, 0x70, 0x00, 0x00, 0x01])  # MANAGE CHANNEL: open
            if sw != 0x9000 or not data:
                raise OSError(f"MANAGE CHANNEL open failed: {sw:04x}")
            ch = data[0]
            card = _Channel(h, pci, ch if ch < 4 else 0x40 | (ch - 4))
            try:
                card.select(0x00, b"\x3f\x00")
                for rec in card.records(card.select(0x00, b"\x2f\x00") or b""):
                    aid = _tlv(_tlv(rec, 0x61) or b"", 0x4F)
                    if aid:
                        ident["apps"].append(aid)
                usim = next((a for a in ident["apps"] if a.startswith(AID_USIM_PREFIX)), None)
                isim = next((a for a in ident["apps"] if a.startswith(AID_ISIM_PREFIX)), None)
                # EF_MSISDN under ADF.USIM, else the 2G location DF_TELECOM/EF_MSISDN
                fcp = card.select(0x04, usim) and card.select(0x00, b"\x6f\x40") if usim else None
                if fcp is None and card.select(0x00, b"\x3f\x00") and card.select(0x00, b"\x7f\x10"):
                    fcp = card.select(0x00, b"\x6f\x40")
                ident["msisdn"] = next(filter(None, map(_msisdn, card.records(fcp or b""))), None)
                if isim and card.select(0x04, isim):
                    for fid, key in ((b"\x6f\x02", "impi"), (b"\x6f\x03", "domain")):
                        fcp = card.select(0x00, fid)
                        value = _tlv(card.binary(fcp), 0x80) if fcp else None
                        ident[key] = value.decode() if value else None
                    fcp = card.select(0x00, b"\x6f\x04")
                    ident["impu"] = [v.decode() for v in (_tlv(r, 0x80) for r in card.records(fcp or b"")) if v]
            finally:
                _transmit(h, pci, [0x00, 0x70, 0x80, ch])  # MANAGE CHANNEL: close (case 1, no Le)
        finally:
            SCardEndTransaction(h, SCARD_LEAVE_CARD)
    finally:
        SCardDisconnect(h, SCARD_LEAVE_CARD)
        SCardReleaseContext(hc)
    ident["apps"] = [a.hex() for a in ident["apps"]]
    return ident


if __name__ == "__main__":
    import re

    def mask(s):
        return re.sub(r"\d{5,}", lambda m: m.group()[:3] + "*" * (len(m.group()) - 6) + m.group()[-3:], s or "-")

    ident = read_identity()
    print("apps:  ", ", ".join(ident["apps"]))
    for key in ("msisdn", "impi", "domain"):
        print(f"{key + ':':7s}", mask(ident[key]))
    print("impu:  ", ", ".join(mask(u) for u in ident["impu"]) or "-")
