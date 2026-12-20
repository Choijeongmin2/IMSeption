"""Apple: the IMS profile the paper's baseline firmware provisions for the SIM's carrier.

The iPhone reports which carrier bundle it loaded (CarrierBundleInfoArray: CFBundleIdentifier,
CFBundleVersion, MCC) and its board and firmware (HardwareModel, ProductType, BuildVersion),
but the bundle files are not readable over libimobiledevice. The expectation therefore comes
from the derived records in `imseption/profiles/apple/`, made from the firmware the paper
analysed, unless `source: file` points at a `Carrier Bundles/iPhone` directory extracted from
the handset's own IPSW. When the baseline is not the firmware the iPhone runs, the result says
so in `basis_notes`, because a mismatch may then be a firmware difference.

The merge follows the paper's iOS analysis: IMSConfig.Signaling of carrier.plist, then the
overrides_<board>.plist files whose name matches the device board, then the country bundle of
the SIM's MCC, then the libIPTelephony ImsPrefs defaults for keys still missing.
"""

import json
import plistlib
import re
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parents[2] / "profiles" / "apple"
# Effective-profile field -> IMSConfig.Signaling key.
KEYS = {"ipsec": "UseIPSec", "ealg": "SecurityAgreementEalgs", "alg": "SecurityAgreementAlgs",
        "auth": "DefaultAuthAlgorithm", "enforce": "EnforceIPSecSetupCompletionCheck",
        "pcscf_port": "DefaultRemoteSipPort"}
# ImsPrefs key defaults in libIPTelephony (confirmed static on 23E261 as IOS-PD-23E261-01;
# EnforceIPSecSetupCompletionCheck also on 23F84). An empty DefaultAuthAlgorithm means the UE
# follows the 401 challenge.
PLATFORM_DEFAULT = {"UseIPSec": False, "SecurityAgreementEalgs": ["aes-cbc", "null"],
                    "SecurityAgreementAlgs": ["hmac-md5-96", "hmac-sha-1-96"], "DefaultAuthAlgorithm": "",
                    "EnforceIPSecSetupCompletionCheck": False,
                    # Not confirmed in ImsPrefs: unknown when no bundle sets it (e.g. KT_kr V59 sets 5080).
                    "DefaultRemoteSipPort": None}
# Keys that country bundles set (South Korea and the United States, from 26.4/26.5); without
# the country bundles of the firmware their value is unknown rather than the default.
COUNTRY_KEYS = {"EnforceIPSecSetupCompletionCheck"}
SLOTS = {"kOne": 0, "kTwo": 1}


def parse_bundle_info(text):
    """`ideviceinfo -k CarrierBundleInfoArray` output -> one dict per SIM entry."""
    entries, current = [], None
    for line in str(text or "").splitlines():
        index = re.match(r"^(\d+):\s*(.*)$", line)
        if index:
            current = {}
            entries.append(current)
            line = index.group(2)
        elif current is None:
            current = {}
            entries.append(current)
        key, sep, value = line.strip().partition(": ")
        if sep:
            current[key] = value.strip()
    return [entry for entry in entries if entry.get("CFBundleIdentifier")]


def loaded_bundle(provenance, slot=0):
    entries = parse_bundle_info(provenance.get("carrier_bundle"))
    if not entries:
        raise RuntimeError("the iPhone reported no carrier bundle (CarrierBundleInfoArray); is a SIM inserted?")
    for entry in entries:
        if SLOTS.get(entry.get("Slot")) == slot:
            return entry
    if len(entries) == 1:
        return entries[0]
    raise RuntimeError(f"no carrier bundle reported for SIM slot {slot}")


def board(provenance):
    """Hardware board as used in overrides_<board>.plist (HardwareModel V59AP -> V59)."""
    value = str(provenance.get("hardware_model") or "").upper()
    return value[:-2] if value.endswith("AP") else value


def firmware(provenance):
    """The firmware the iPhone runs: ideviceinfo ProductType and BuildVersion."""
    result = {"product_type": provenance.get("model"), "build": provenance.get("os_build"),
              "version": provenance.get("os_version")}
    if not result["product_type"] or not result["build"]:
        raise RuntimeError("the iPhone did not report ProductType and BuildVersion (ideviceinfo)")
    return result


def _identity(name):
    """`<build>__<ProductType>[_<ProductType>...]`, the directory name `ipsw extract` writes."""
    build, sep, types = str(name).partition("__")
    if sep and build and types:
        return {"build": build, "product_types": types.split("_")}
    # The layout of our own extractions: `iPhone17_5_27.0_24A437`.
    named = re.fullmatch(r"(iPhone\d+)_(\d+)_(\d+(?:\.\d+)*)_([0-9A-Za-z]+)", str(name))
    if named:
        return {"build": named.group(4), "product_types": [f"{named.group(1)},{named.group(2)}"],
                "version": named.group(3)}
    return None


def firmware_of(root):
    """Firmware a Carrier Bundles directory was extracted from, or None when it is not recorded."""
    for folder in [Path(root)] + list(Path(root).parents):
        record = folder / "firmware.json"
        if record.is_file():
            data = json.loads(record.read_text(encoding="utf-8"))
            return {"build": data.get("build"), "product_types": list(data.get("product_types") or [])}
        identity = _identity(folder.name)
        if identity:
            return identity
    return None


def country_dir(root):
    """CountryBundles/iPhone next to a System/Library/Carrier Bundles/iPhone directory."""
    candidate = Path(root).parent.parent / "CountryBundles" / "iPhone"
    return candidate if candidate.is_dir() else None


def find_country(root, mcc):
    """Country bundle whose SupportedCountryIds lists the MCC: {"bundle", "signaling"}.

    No root (country bundles not extracted) gives None; no matching bundle gives empty signaling.
    """
    if root is None:
        return None
    for bundle in sorted(Path(root).glob("*.bundle")):
        plist = bundle / "carrier.plist"
        if bundle.is_symlink() or not plist.is_file():
            continue
        document = _load(plist)
        if str(mcc) in [str(item) for item in document.get("SupportedCountryIds") or []]:
            return {"bundle": bundle.name, "signaling": _signaling(document)}
    return {"bundle": None, "signaling": {}}


def countries(root):
    """Country-bundle signaling per MCC (the country part of the shipped data)."""
    result = {}
    for bundle in sorted(Path(root).glob("*.bundle")):
        plist = bundle / "carrier.plist"
        if bundle.is_symlink() or not plist.is_file():
            continue
        document = _load(plist)
        signaling = {key: value for key, value in _signaling(document).items() if key in KEYS.values()}
        for mcc in document.get("SupportedCountryIds") or []:
            if str(mcc).isdigit():
                result[str(mcc)] = {"bundle": bundle.name, "signaling": signaling}
    return result


def bundles_dir(path):
    path = Path(path).expanduser()
    for candidate in (path, path / "Carrier Bundles" / "iPhone",
                      path / "System" / "Library" / "Carrier Bundles" / "iPhone"):
        if candidate.is_dir() and any(candidate.glob("*.bundle")):
            return candidate
    found = next((match for match in path.glob("**/Carrier Bundles/iPhone") if match.is_dir()), None)
    if found is None:
        raise RuntimeError(f"no `Carrier Bundles/iPhone` directory under {path}")
    return found


def _load(path):
    with open(path, "rb") as handle:
        return plistlib.load(handle)


def find_bundle(root, bundle_id):
    guess = Path(root) / f"{bundle_id.removeprefix('com.apple.')}.bundle"
    candidates = [guess] + sorted(Path(root).glob("*.bundle"))
    for bundle in candidates:
        info = bundle / "Info.plist"
        if not bundle.is_symlink() and info.is_file() and _load(info).get("CFBundleIdentifier") == bundle_id:
            return bundle
    raise RuntimeError(f"carrier bundle {bundle_id} is not in {root}")


def _signaling(document):
    ims = document.get("IMSConfig")
    signaling = ims.get("Signaling") if isinstance(ims, dict) else None
    return signaling if isinstance(signaling, dict) else {}


def _normalize(field, value):
    if field in ("ipsec", "enforce"):
        return bool(value)
    if field in ("ealg", "alg"):
        items = value if isinstance(value, (list, tuple)) else [value]
        return sorted(part.strip() for item in items for part in str(item).split(",") if part.strip())
    if field == "pcscf_port":
        return int(value) if str(value).strip().isdigit() else None
    return str(value).strip() or None


def _apply_country(values, country):
    """Fill fields still at the platform default from the country bundle of the SIM's MCC.

    `country` None means the firmware's country bundles are not available: keys that only
    country bundles set are then unknown instead of the default.
    """
    for field, key in KEYS.items():
        if values[field]["source"] != "default":
            continue
        if country is None:
            if key in COUNTRY_KEYS:
                values[field] = {"value": None, "source": "unknown (country bundles not available)"}
        elif key in country["signaling"]:
            values[field] = {"value": _normalize(field, country["signaling"][key]),
                             "source": f"country ({country['bundle']})"}
    return values


def resolve(bundle, board_name, country=None):
    """Effective values of one bundle directory for one device board and country bundle."""
    bundle = Path(bundle)
    signaling = {key: ("carrier", value) for key, value in _signaling(_load(bundle / "carrier.plist")).items()}
    overrides = [path for path in sorted(bundle.glob("overrides_*.plist"))
                 if board_name and re.search(rf"(?:^|_){re.escape(board_name)}(?:_|$)", path.stem.upper())]
    for path in overrides:
        signaling.update({key: ("override", value) for key, value in _signaling(_load(path)).items()})
    values = {}
    for field, key in KEYS.items():
        source, value = signaling.get(key, ("default", PLATFORM_DEFAULT[key]))
        values[field] = {"value": _normalize(field, value), "source": source}
    info = _load(bundle / "Info.plist")
    return {"bundle": bundle.name, "bundle_version": str(info.get("CFBundleVersion") or "") or None,
            "overrides": [path.name for path in overrides],
            "country": (country or {}).get("bundle"), "expected": _apply_country(values, country)}


def export(root, board_name, source, country_root=None):
    """Derived records for every bundle in a directory (the data shipped in profiles/apple/).

    Records hold carrier, override and default values; the country part is kept per MCC and
    applied when the SIM's MCC is known.
    """
    records = {}
    empty = {"bundle": None, "signaling": {}}
    for bundle in sorted(Path(root).glob("*.bundle")):
        info = bundle / "Info.plist"
        if bundle.is_symlink() or not info.is_file() or not (bundle / "carrier.plist").is_file():
            continue
        bundle_id = _load(info).get("CFBundleIdentifier")
        if bundle_id:
            records[bundle_id] = resolve(bundle, board_name, empty)
            records[bundle_id].pop("country")
    data = {"source": dict(source, board=board_name), "records": records}
    if country_root is not None:
        data["countries"] = countries(country_root)
    return data


def baseline():
    """The paper's baseline firmware: its carrier bundles and its country bundles per MCC."""
    datasets = [json.loads(path.read_text(encoding="utf-8")) for path in sorted(DATA_DIR.glob("*.json"))]
    if not datasets:
        raise RuntimeError(f"no Apple baseline data in {DATA_DIR}")
    return datasets[0]


def _from_baseline(bundle_id, mcc):
    data = baseline()
    if bundle_id not in data["records"]:
        raise RuntimeError(f"carrier bundle {bundle_id} is not in the baseline "
                           f"({data['source'].get('name') or DATA_DIR})")
    record = json.loads(json.dumps(data["records"][bundle_id]))
    country = data.get("countries", {}).get(str(mcc)) or {"bundle": None, "signaling": {}}
    record["country"] = country["bundle"]
    record["expected"] = _apply_country(record["expected"], country)
    return record, data["source"]


def firmware_name(source):
    """The firmware an expectation was built from, named as Apple does: `iPhone17,5 26.4.2 (23E261)`."""
    product, version, build = (source.get("product_type"), source.get("os_version"),
                               source.get("os_build"))
    if not product and not build:
        return str(source.get("name") or "unknown firmware")
    return f"{product or '?'} {version} ({build})" if version else f"{product or '?'} {build or '?'}"


def _differences(source, device, record, device_version):
    """How that firmware differs from what the iPhone runs; empty means they are the same."""
    notes = []
    if source.get("product_type") != device["product_type"] or source.get("os_build") != device["build"]:
        notes.append(f"the iPhone runs {device['product_type']} "
                     f"{device.get('version') or ''} ({device['build']})".replace("  ", " "))
    if record["bundle_version"] != device_version:
        notes.append(f"the iPhone loaded carrier bundle {device_version}, not {record['bundle_version']}")
    return notes


def expected(driver, options, store_dir, slot=0):
    provenance = driver.provenance()
    if not provenance.get("carrier_bundle") or not provenance.get("os_build"):
        driver.preflight()
        provenance = driver.provenance()
    device = firmware(provenance)
    entry = loaded_bundle(provenance, slot)
    bundle_id, device_version = entry["CFBundleIdentifier"], entry.get("CFBundleVersion")
    mcc = entry.get("MCC")
    board_name = str(options.get("board") or board(provenance)).upper()
    if options["source"] == "file":
        # An extracted Carrier Bundles directory, for a comparison against the iPhone's own
        # firmware rather than the baseline.
        root = bundles_dir(options["path"])
        record = resolve(find_bundle(root, bundle_id), board_name, find_country(country_dir(root), mcc))
        identity = firmware_of(root) or {}
        source = {"product_type": (identity.get("product_types") or [None])[0],
                  "os_build": identity.get("build"), "os_version": identity.get("version"),
                  "name": str(root)}
        artifact = {"path": str(root), "source": "file"}
    else:
        record, source = _from_baseline(bundle_id, mcc)
        artifact = {"path": str(DATA_DIR), "source": source}
    # The paper analysed one firmware per vendor, so that is what the expectation is built from.
    # Saying so matters: on another firmware a mismatch may be a firmware difference rather than
    # the handset departing from what its carrier provisions.
    notes = _differences(source, device, record, device_version)
    basis = firmware_name(source)
    return {
        "vendor": "apple",
        "firmware": device,
        "carrier": {"bundle_id": bundle_id, "bundle": record["bundle"], "bundle_version": device_version,
                    "board": board_name, "overrides": record["overrides"], "mcc": mcc,
                    "country": record.get("country"), "detected_by": "ideviceinfo CarrierBundleInfoArray"},
        "artifact": artifact,
        "basis": basis,
        "basis_notes": notes,
        "expected": record["expected"],
    }
