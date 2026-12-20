import re
import shlex
import subprocess
import time

from .base import Driver

# (APN, APN type, display name) created for the testbed PLMN by `setup` on a rooted handset.
TESTBED_APNS = (("internet", "default,supl", "IMSeption internet"), ("ims", "ims", "IMSeption IMS"))
APN_URI = "content://telephony/carriers"


class Android(Driver):
    def __init__(self, serial="", run=None, popen=subprocess.Popen, sleep=time.sleep):
        self.serial, self.run, self.popen, self.sleep = serial, run, popen, sleep

    def _adb(self, *args):
        prefix = ["adb"] + (["-s", self.serial] if self.serial else [])
        return (self.run or subprocess.run)(prefix + list(args), check=True, text=True, capture_output=True)

    def reset(self, mode="airplane", **kwargs):
        if mode in (None, "none"):
            return []
        if mode != "airplane":
            raise ValueError(f"Android reset mode is unsupported: {mode}")
        warnings = []
        try:
            self._adb("shell", "svc", "wifi", "disable")
        except (subprocess.CalledProcessError, FileNotFoundError) as exc:
            warnings.append(f"could not disable Wi-Fi before airplane reset: {exc}")
        self._adb("shell", "cmd", "connectivity", "airplane-mode", "enable")
        on_offline = getattr(self, "on_offline", None)
        if on_offline:
            on_offline()  # the UE is off the air: the runner starts the case's evidence here
        self.sleep(3)
        self._adb("shell", "cmd", "connectivity", "airplane-mode", "disable")
        return warnings

    def wifi_on(self):
        value = self._adb("shell", "settings", "get", "global", "wifi_on").stdout.strip()
        return value in ("1", "2")

    def capture_log(self, path):
        # Stream to a host-side file; `adb logcat -f` would write on the device.
        # Start at the device's current time: `logcat -c` leaves the radio buffer, so each
        # case's log used to repeat the earlier cases.
        since = self._adb("shell", "date '+%m-%d %H:%M:%S.000'").stdout.strip()
        self._log_file = open(path, "w", encoding="utf-8")
        command = ["adb"] + (["-s", self.serial] if self.serial else []) + [
            "logcat", "-b", "radio", "-b", "main", "-v", "threadtime", "-T", since,
        ]
        return self.popen(command, stdout=self._log_file, stderr=subprocess.STDOUT)

    def stop_log(self, process):
        try:
            super().stop_log(process)
        finally:
            if getattr(self, "_log_file", None):
                self._log_file.close()
                self._log_file = None

    def preflight(self):
        """Return warnings about device state that can spoil a testbed run."""
        try:
            wifi = self._adb("shell", "settings", "get", "global", "wifi_on").stdout.strip()
        except (subprocess.CalledProcessError, FileNotFoundError):
            return ["could not query the device over adb"]
        if wifi not in ("", "0", "null"):
            return ["Wi-Fi is on: IMS may register over Wi-Fi (VoWiFi) instead of LTE; turn Wi-Fi off"]
        return []

    def getprop(self, name):
        return self._adb("shell", "getprop", name).stdout.strip()

    def shell(self, *args):
        return self._adb("shell", *args).stdout

    def pull(self, remote, destination):
        self._adb("pull", remote, str(destination))

    def pull_package(self, package, destination):
        """Copy an installed package's APK from the device; preloaded APKs need no root."""
        paths = [line.split(":", 1)[1].strip() for line in self._adb("shell", "pm", "path", package).stdout.splitlines()
                 if line.startswith("package:")]
        if not paths:
            raise FileNotFoundError(f"package {package} is not installed on the device")
        self._adb("pull", paths[0], str(destination))
        return paths[0]

    def ensure_volte(self):
        """Turn the Samsung VoLTE switch on when it is off; return a log line, or None if unchanged.

        Samsung keeps it in Settings.System `voicecall_type` (0 VoLTE, 1 CS voice only). A SIM that
        resolves to a profile with VoLTE off (e.g. TS32_DEFAULT for a PLMN missing from mnomap)
        otherwise never registers ("NOT_TRIGGERED : reason - USER_SETTINGS_OFF")."""
        value = self._adb("shell", "settings", "get", "system", "voicecall_type").stdout.strip()
        if value in ("", "null", "0"):  # not a Samsung handset, or VoLTE already on
            return None
        self._adb("shell", "settings", "put", "system", "voicecall_type", "0")
        return f"VoLTE was off (voicecall_type={value}); turned it on"

    def _su(self, command):
        return self._adb("shell", f"su -c {shlex.quote(command)}")

    def has_root(self):
        try:
            return "uid=0(" in self._su("id").stdout
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False

    def ensure_apns(self, mcc, mnc):
        """Add the testbed `internet` (default) and `ims` APNs for the PLMN; needs root.

        Returns (apn, type, created) per APN; an APN already present for the PLMN is kept."""
        numeric = f"{mcc}{mnc}"
        results = []
        for apn, apn_type, name in TESTBED_APNS:
            if self._has_apn(numeric, apn, apn_type):
                results.append((apn, apn_type, False))
                continue
            binds = {"name": name, "numeric": numeric, "mcc": mcc, "mnc": mnc, "apn": apn, "type": apn_type,
                     "protocol": "IPV4V6", "roaming_protocol": "IPV4V6"}
            self._su(f"content insert --uri {APN_URI} "
                     + " ".join(f"--bind {shlex.quote(f'{key}:s:{value}')}" for key, value in binds.items())
                     + " --bind carrier_enabled:b:true")
            # `content` exits 0 even when it rejects its arguments, so confirm the row exists
            if not self._has_apn(numeric, apn, apn_type):
                raise RuntimeError(f"APN {apn} ({apn_type}) was not stored for {numeric}")
            results.append((apn, apn_type, True))
        return results

    def _has_apn(self, numeric, apn, apn_type):
        rows = self._su(f"content query --uri {APN_URI} --where \"numeric='{numeric}'\" "
                        "--projection apn:type").stdout
        primary = apn_type.split(",")[0]
        for row in rows.splitlines():
            if not row.startswith("Row:"):
                continue
            # e.g. "Row: 0 apn=ims, type=ims"; type values themselves use "," without a space
            fields = dict(item.split("=", 1) for item in re.sub(r"^Row:\s*\d+\s+", "", row).split(", ")
                          if "=" in item)
            if fields.get("apn", "").lower() == apn and primary in fields.get("type", "").lower().split(","):
                return True
        return False

    def provenance(self):
        values = {"platform": "android", "model": None, "os_version": None,
                  "os_build": None, "carrier_bundle": None}
        for key, prop in (("model", "ro.product.model"), ("os_build", "ro.build.fingerprint")):
            try:
                value = self._adb("shell", "getprop", prop).stdout.strip()
            except (subprocess.CalledProcessError, FileNotFoundError):
                value = ""
            values[key] = value or None
        return values
