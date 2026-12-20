"""Pick the UE configuration for the one handset attached to the host.

The handset is found with `adb devices` (Android) and `idevice_id -l` (iOS). Its configuration
is the `config/ue/*.yaml` whose `adb_serial` or `udid` matches; a handset seen for the first
time gets a configuration built from `example_<platform>.yaml`, named after the device model
(`ro.product.model` on Android, `ProductType` on iOS).
"""

import re
import shutil
import subprocess
from datetime import date
from pathlib import Path

import yaml

SERIAL_KEY = {"android": "adb_serial", "ios": "udid"}
VENDORS = {"samsung": "samsung", "google": "pixel"}


def _output(command, run, which):
    if not which(command[0]):
        return None
    result = run(command, check=False, text=True, capture_output=True)
    return result.stdout if result.returncode == 0 else None


def attached(run=subprocess.run, which=shutil.which):
    """[(platform, serial)] of attached handsets, plus adb serials that are not usable yet."""
    devices, unusable = [], []
    for line in (_output(["adb", "devices"], run, which) or "").splitlines()[1:]:
        serial, _, state = line.strip().partition("\t")
        if not serial:
            continue
        if state == "device":
            devices.append(("android", serial))
        else:
            unusable.append(f"{serial} ({state})")
    for serial in (_output(["idevice_id", "-l"], run, which) or "").split():
        devices.append(("ios", serial))
    return devices, unusable


def _slug(text):
    return re.sub(r"[^a-z0-9_-]+", "_", text.strip().lower()).strip("_")


def _describe(platform, serial, run, which):
    """Name, vendor and a note for a handset seen for the first time."""
    if platform == "android":
        prop = lambda name: (_output(["adb", "-s", serial, "shell", "getprop", name], run, which) or "").strip()
        model, manufacturer = prop("ro.product.model"), prop("ro.product.manufacturer").lower()
        if not model:
            raise RuntimeError(f"cannot read ro.product.model from adb device {serial}")
        return _slug(model), VENDORS.get(manufacturer, manufacturer or "android"), \
            f"{model}, Android {prop('ro.build.version.release')} ({prop('ro.build.display.id')})"
    info = lambda key: (_output(["ideviceinfo", "-u", serial, "-k", key], run, which) or "").strip()
    product = info("ProductType")
    if not product:
        raise RuntimeError(f"cannot read the iPhone {serial}; unlock it and run `idevicepair pair`")
    return _slug(product), "apple", \
        f"{product} ({info('HardwareModel')}), iOS {info('ProductVersion')} ({info('BuildVersion')})"


def resolve(config_dir, log=print, run=subprocess.run, which=shutil.which):
    """Name of the attached handset's UE configuration, created on first use."""
    devices, unusable = attached(run, which)
    if len(devices) != 1:
        found = ", ".join([f"{platform} {serial}" for platform, serial in devices] + unusable) or "none"
        raise RuntimeError(f"attach exactly one handset (adb devices / idevice_id -l found: {found})")
    platform, serial = devices[0]
    ue_dir = Path(config_dir) / "ue"
    for path in sorted(ue_dir.glob("*.yaml")):
        if path.name.startswith("example_"):
            continue
        device = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if device.get("platform") == platform and str(device.get(SERIAL_KEY[platform]) or "") == serial:
            return path.stem
    name, vendor, note = _describe(platform, serial, run, which)
    if (ue_dir / f"{name}.yaml").exists():
        name = f"{name}_{_slug(serial)[-6:]}"
    device = yaml.safe_load((ue_dir / f"example_{platform}.yaml").read_text(encoding="utf-8"))
    device.update({"name": name, "vendor": vendor, SERIAL_KEY[platform]: serial,
                   "notes": f"{note}; detected {date.today().isoformat()}"})
    path = ue_dir / f"{name}.yaml"
    path.write_text(yaml.safe_dump(device, sort_keys=False, allow_unicode=True, width=1000), encoding="utf-8")
    log(f"new handset {platform} {serial}: created {path}")
    return name
