"""Expected IMS security profile of a handset, compared with the REGISTER it sends.

A vendor module turns the carrier configuration stored in the handset firmware into the
effective profile the UE should offer: carrier values where present, vendor defaults for
omitted fields (the resolution described in the paper, Section V-A). The sanity run then
compares that expectation with the first REGISTER of the capture.
"""

import re

from .. import oracle
from . import apple, pixel, samsung

VENDORS = {"samsung": samsung, "apple": apple, "pixel": pixel}
FIELDS = ("ipsec", "ealg", "alg", "auth", "pcscf_port", "enforce")
SET_FIELDS = {"ealg", "alg"}
POLICIES = {"strict", "warn", "off"}


def setting_name(vendor, field):
    """The firmware setting behind a profile field, as the vendor's configuration names it."""
    return getattr(VENDORS.get(str(vendor or "").lower()), "KEYS", {}).get(field)
# iOS logs the effective ImsPrefs values when a REGISTER 200 OK arrives (iOS 26 and later).
IOS_200_OK_PREFS = re.compile(r"received Reg 200 OK\. EnableIPSec: (true|false), Enforce IPSec: (true|false)")


def settings(device):
    """Profile options of a UE definition: `profile: {source: device|file|none, path, check}`."""
    options = dict(device.get("profile") or {})
    vendor = str(device.get("vendor") or "").lower()
    options.setdefault("source", "device" if vendor in VENDORS else "none")
    options.setdefault("check", "warn")
    if options["check"] not in POLICIES:
        raise ValueError(f"profile.check must be one of {', '.join(sorted(POLICIES))}")
    if options["source"] not in {"device", "file", "none"}:
        raise ValueError("profile.source must be device, file or none")
    return vendor, options


def expected(device, driver, store_dir):
    """Return the expected profile, or a dict with `error` when it cannot be built."""
    vendor, options = settings(device)
    if options["source"] == "none" or options["check"] == "off":
        return {"error": "profile check disabled"}
    module = VENDORS.get(vendor)
    if module is None:
        return {"error": f"no profile resolver for vendor {vendor or '<unset>'}"}
    try:
        return module.expected(driver, options, store_dir, slot=int(device.get("sim_slot", 0)))
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        return {"vendor": vendor, "error": str(exc)}


def observed(messages, ue_ip, device_log=""):
    """Security parameters of the first non-deregistration REGISTER sent by the UE.

    `enforce` comes from the iOS device log (None when the log does not print it).
    """
    first = next((message for message in oracle.ue_leg_messages(messages, ue_ip)
                  if str(message.get("method") or "").upper() == "REGISTER"
                  and not oracle.is_deregistration(message)
                  and (not ue_ip or str(message.get("src") or "") == str(ue_ip))), None)
    if first is None:
        return None
    security_client = oracle._header(first, "Security-Client")
    port = first.get("dst_port")
    return {
        "ipsec": bool(security_client),
        "ealg": oracle._algorithm_values(security_client, "ealg") if security_client else [],
        "alg": oracle._algorithm_values(security_client, "alg") if security_client else [],
        "auth": oracle._param(oracle._header(first, "Authorization"), "algorithm"),
        "pcscf_port": int(port) if str(port or "").isdigit() else None,
        "enforce": _ios_enforce(device_log),
    }


def _ios_enforce(device_log):
    found = IOS_200_OK_PREFS.findall(device_log or "")
    return found[-1][1] == "true" if found else None


def compare(expectation, observation, policy):
    """Field-by-field comparison; `status` is match, mismatch or unknown."""
    result = {"policy": policy, "carrier": (expectation or {}).get("carrier"),
              "error": (expectation or {}).get("error"), "fields": {},
              "basis": (expectation or {}).get("basis"),
              "basis_notes": (expectation or {}).get("basis_notes") or []}
    values = (expectation or {}).get("expected")
    if not values or observation is None:
        result["status"] = "unknown"
        if observation is None:
            result["error"] = result["error"] or "no REGISTER from the UE in the capture"
        return result
    for field in FIELDS:
        want = (values.get(field) or {}).get("value")
        got = observation.get(field)
        if field not in values and got is None:
            continue
        if want is None or got is None:
            verdict = "unknown"
        elif field in SET_FIELDS:
            verdict = "match" if set(want) == set(got) else "mismatch"
        else:
            verdict = "match" if want == got else "mismatch"
        result["fields"][field] = {"expected": want, "source": (values.get(field) or {}).get("source"),
                                   "observed": got, "result": verdict}
    verdicts = [item["result"] for item in result["fields"].values()]
    result["status"] = "mismatch" if "mismatch" in verdicts else ("match" if "match" in verdicts else "unknown")
    return result


def passes(result):
    """Whether the comparison satisfies its policy (warn and off never fail a sanity run).

    A mismatch against a basis that is not the handset's own firmware may be a firmware
    difference rather than a deviation, so it warns instead of failing even under strict.
    """
    return (result["policy"] != "strict" or result["status"] == "match"
            or bool(result.get("basis_notes")))
