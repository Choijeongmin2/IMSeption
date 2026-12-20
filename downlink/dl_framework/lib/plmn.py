import re

def parse_plmn(plmn):
    if not re.fullmatch(r"\d{5,6}", str(plmn)):
        raise ValueError("PLMN must be 5 or 6 digits")
    return str(plmn)[:3], str(plmn)[3:]

def values(plmn, imsi=None):
    mcc, mnc = parse_plmn(plmn)
    realm = f"ims.mnc{int(mnc):03d}.mcc{mcc}.3gppnetwork.org"
    epc_realm = f"epc.mnc{int(mnc):03d}.mcc{mcc}.3gppnetwork.org"
    out = {"mcc": mcc, "mnc": mnc, "realm": realm, "epc_realm": epc_realm,
           "scscf": f"sip:scscf.{realm}:6060", "mme_host": f"mme.{epc_realm}"}
    if imsi:
        out.update(impi=f"{imsi}@{realm}", impu=f"sip:{imsi}@{realm}")
    return out

def rewrite_imsi(current_imsi, plmn):
    parse_plmn(plmn)
    if not re.fullmatch(r"\d{15}", current_imsi): raise ValueError("IMSI must be 15 digits")
    result = str(plmn) + current_imsi[len(str(plmn)):]
    if len(result) != 15: raise ValueError("rewritten IMSI must be 15 digits")
    return result
