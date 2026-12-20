"""Samsung: effective IMS profile from imsservice.apk's res/raw/imsprofile.json.

The carrier entry is the one the IMS stack loaded for the inserted SIM, which the device
reports in sys.smf.mnoname<slot> (a 00101 test SIM, for example, maps to the CSC default
carrier such as KT_KR). Fields the carrier entry omits inherit from the DEFAULT entry.
"""

import hashlib
import json
import tempfile
import zipfile
from pathlib import Path

PACKAGE = "com.sec.imsservice"
MEMBER = "res/raw/imsprofile.json"
# Effective-profile field -> imsprofile.json key.
KEYS = {"ipsec": "support_ipsec", "ealg": "enc_algo", "alg": "auth_algo", "auth": "regi_algo", "pcscf_port": "port"}
EMERGENCY_WORDS = ("emergency", "e911", "e112", "sos")


def carrier(driver, slot=0):
    value = driver.getprop(f"sys.smf.mnoname{slot}")
    name = value.split("|", 1)[0].strip()
    if not name:
        raise RuntimeError(f"sys.smf.mnoname{slot} is empty; is the SIM loaded in slot {slot}?")
    return name


def device_artifact(driver, store_dir):
    """imsprofile.json of the connected handset, pulled once per firmware build."""
    fingerprint = driver.getprop("ro.build.fingerprint") or "unknown"
    target = Path(store_dir) / hashlib.sha256(fingerprint.encode()).hexdigest()[:16]
    profile_path = target / "imsprofile.json"
    if not profile_path.exists():
        target.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory() as temporary:
            apk = Path(temporary) / "imsservice.apk"
            remote = driver.pull_package(PACKAGE, apk)
            with zipfile.ZipFile(apk) as archive:
                profile_path.write_bytes(archive.read(MEMBER))
            digest = hashlib.sha256(apk.read_bytes()).hexdigest()
        (target / "meta.json").write_text(json.dumps(
            {"fingerprint": fingerprint, "apk": remote, "apk_sha256": digest, "member": MEMBER}, indent=2),
            encoding="utf-8")
    return profile_path, fingerprint


def _profiles(document):
    if isinstance(document, dict):
        return document.get("profile") or []
    return document or []


def _voice_entry(entries):
    """The carrier's ordinary VoLTE/VoNR registration entry (not RCS, not emergency)."""
    def services(entry):
        return {service for network in entry.get("network") or [] for service in network.get("services") or []}
    voice = [entry for entry in entries if "mmtel" in services(entry)
             and not any(word in str(entry.get("name", "")).lower() for word in EMERGENCY_WORDS)]
    voice.sort(key=lambda entry: "volte" not in str(entry.get("name", "")).lower())
    return voice[0] if voice else None


def _normalize(field, value):
    if value in (None, ""):
        return None
    if field in ("ealg", "alg"):
        return sorted(item.strip() for item in str(value).split(",") if item.strip())
    if field == "pcscf_port":
        return int(value)
    return value


def resolve(document, mnoname):
    profiles = _profiles(document)
    default = next((entry for entry in profiles if entry.get("mnoname") == "DEFAULT"), {})
    entry = _voice_entry([entry for entry in profiles if entry.get("mnoname") == mnoname])
    if entry is None:
        raise ValueError(f"imsprofile.json has no voice profile for mnoname {mnoname}")
    values = {}
    for field, key in KEYS.items():
        if entry.get(key) not in (None, ""):
            values[field] = {"value": _normalize(field, entry[key]), "source": "carrier"}
        else:
            values[field] = {"value": _normalize(field, default.get(key)), "source": "default"}
    return entry.get("name"), values


def expected(driver, options, store_dir, slot=0):
    mnoname = carrier(driver, slot)
    if options["source"] == "file":
        path = Path(options["path"])
        path = path / "imsprofile.json" if path.is_dir() else path
        fingerprint = None
    else:
        path, fingerprint = device_artifact(driver, store_dir)
    name, values = resolve(json.loads(Path(path).read_text(encoding="utf-8")), mnoname)
    return {
        "vendor": "samsung",
        "carrier": {"mnoname": mnoname, "profile": name, "detected_by": f"getprop sys.smf.mnoname{slot}"},
        "artifact": {"path": str(path), "fingerprint": fingerprint},
        "expected": values,
    }
