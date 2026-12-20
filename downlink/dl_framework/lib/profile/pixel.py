"""Pixel: effective IMS profile from the runtime carrier configuration.

Pixel stores carrier policies as CarrierSettings protobufs (/product/etc/CarrierSettings/*.pb).
CarrierConfigLoader layers the matched carrier's values over CarrierConfigManager defaults, and
`dumpsys carrier_config` prints both: "Default Values from CarrierConfigManager" and, per
"Phone Id = <slot>", the carrier layers (default app, carrier app, persistent and test overrides).
Keys the carrier layers omit inherit the default, which is the paper's Pixel resolution.
Pixel follows the algorithm the 401 selects, so the authentication field stays unset.
"""

import hashlib
import json
import re
import time
from pathlib import Path

CARRIER_SETTINGS_DIR = "/product/etc/CarrierSettings"
# Applied in order; later layers override earlier ones (CarrierConfigLoader merge order).
LAYERS = ("mConfigFromDefaultApp", "mConfigFromCarrierApp", "mPersistentOverrideConfigs", "mOverrideConfigs")
KEYS = {
    "ipsec": "ims.sip_over_ipsec_enabled_bool",
    "ealg": "ims.ipsec_encryption_algorithms_int_array",
    "alg": "ims.ipsec_authentication_algorithms_int_array",
    "pcscf_port": "ims.sip_server_port_number_int",
}
EALG = {0: "null", 1: "des-ede3-cbc", 2: "aes-cbc"}
ALG = {0: "hmac-md5-96", 1: "hmac-sha-1-96"}
_ENTRY = re.compile(r"^\s{8,}(\S+) = ?(.*)$")
_LAYER = re.compile(r"^\s{4}(\w+) : ?(.*)$")
_PHONE = re.compile(r"^Phone Id = (\d+)\s*$")


def _value(text):
    text = text.strip()
    if text in ("true", "false"):
        return text == "true"
    if text.startswith("[") and text.endswith("]"):
        items = [item.strip() for item in text[1:-1].split(",") if item.strip()]
        return [int(item) if re.fullmatch(r"-?\d+", item) else item for item in items]
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return text


def parse(dump):
    """{"default": {...}, "phones": {slot: {layer: {...} or None}}} from `dumpsys carrier_config`."""
    result, section = {"default": {}, "phones": {}}, None
    for line in dump.splitlines():
        phone = _PHONE.match(line)
        if phone:
            result["phones"][int(phone.group(1))] = {}
            section = None
            continue
        if line.startswith("    Default Values from CarrierConfigManager"):
            section = result["default"]
            continue
        layer = _LAYER.match(line)
        if layer and result["phones"]:
            slot = max(result["phones"])
            if layer.group(1) in LAYERS:
                section = None if layer.group(2).strip() == "null" else {}
                result["phones"][slot][layer.group(1)] = section
            else:
                section = None
            continue
        if line and not line.startswith(" "):
            section = None
            continue
        entry = _ENTRY.match(line)
        if entry and section is not None:
            section[entry.group(1)] = _value(entry.group(2))
    return result


def carrier(layers):
    """CarrierSettings name of the loaded carrier, e.g. test001_zz."""
    version = str((layers.get("mConfigFromDefaultApp") or {}).get("_gcs_carrier_version_") or "")
    return version.split(":", 1)[0].strip() or None


def _normalize(field, value):
    if field == "ealg":
        return sorted(EALG.get(item, str(item)) for item in value)
    if field == "alg":
        return sorted(ALG.get(item, str(item)) for item in value)
    return value


def resolve(dump, slot=0):
    parsed = parse(dump)
    layers = parsed["phones"].get(slot)
    if layers is None:
        raise ValueError(f"dumpsys carrier_config has no Phone Id = {slot}")
    name = carrier(layers)
    if not name or name == "no_sim":
        raise RuntimeError(f"no carrier configuration loaded for SIM slot {slot}")
    values = {}
    for field, key in KEYS.items():
        found = [layer[key] for layer_name in LAYERS
                 if (layer := layers.get(layer_name)) is not None and key in layer]
        if found:
            values[field] = {"value": _normalize(field, found[-1]), "source": "carrier"}
        elif key in parsed["default"]:
            values[field] = {"value": _normalize(field, parsed["default"][key]), "source": "default"}
        else:
            values[field] = {"value": None, "source": None}
    values["auth"] = {"value": None, "source": "401-selected"}
    return name, values


def device_artifact(driver, store_dir, dump, carrier_name=None):
    """Save this run's carrier_config dump; pull the carrier's .pb once per firmware build."""
    fingerprint = driver.getprop("ro.build.fingerprint") or "unknown"
    target = Path(store_dir) / hashlib.sha256(fingerprint.encode()).hexdigest()[:16]
    target.mkdir(parents=True, exist_ok=True)
    dump_path = target / "carrier_config.txt"
    dump_path.write_text(dump, encoding="utf-8")
    meta = {"fingerprint": fingerprint, "dump": "dumpsys carrier_config",
            "captured_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    if carrier_name:
        pb = target / f"{carrier_name}.pb"
        if not pb.exists():
            driver.pull(f"{CARRIER_SETTINGS_DIR}/{carrier_name}.pb", pb)
        meta["carrier_settings"] = f"{CARRIER_SETTINGS_DIR}/{carrier_name}.pb"
    (target / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return dump_path, fingerprint


def expected(driver, options, store_dir, slot=0):
    if options["source"] == "file":
        path, fingerprint = Path(options["path"]), None
        dump = path.read_text(encoding="utf-8")
    else:
        dump = driver.shell("dumpsys", "carrier_config")
        loaded = carrier(parse(dump)["phones"].get(slot) or {})
        path, fingerprint = device_artifact(driver, store_dir, dump, loaded if loaded != "no_sim" else None)
    name, values = resolve(dump, slot)
    return {
        "vendor": "pixel",
        "carrier": {"carrier_settings": name, "detected_by": f"dumpsys carrier_config (Phone Id = {slot})"},
        "artifact": {"path": str(path), "fingerprint": fingerprint},
        "expected": values,
    }
