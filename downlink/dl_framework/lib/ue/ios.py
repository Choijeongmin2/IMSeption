import shutil
import subprocess
import time

from .base import Driver


class IOS(Driver):
    def __init__(self, udid="", run=None, popen=subprocess.Popen, prompt=input,
                 which=shutil.which, sleep=time.sleep):
        self.udid, self.run, self.popen, self.prompt = udid, run, popen, prompt
        self.which, self.sleep = which, sleep
        self._log_file = None
        self._provenance = {"platform": "ios", "model": None, "hardware_model": None, "os_version": None,
                            "os_build": None, "carrier_bundle": None}
        self.preflight_warnings = []

    def _run(self, command, *, check=True):
        return (self.run or subprocess.run)(command, check=check, text=True, capture_output=True)

    def preflight(self):
        required = ["idevice_id", "idevicepair", "ideviceinfo", "idevicesyslog"]
        missing = [name for name in required if not self.which(name)]
        if missing:
            names = ", ".join(missing)
            raise RuntimeError(f"iOS preflight: missing {names}; install libimobiledevice-utils")
        devices = self._run(["idevice_id", "-l"]).stdout.split()
        if self.udid:
            if self.udid not in devices:
                raise RuntimeError("iOS preflight: configured UDID is not present in `idevice_id -l`")
        elif not devices:
            raise RuntimeError("iOS preflight: no device found by `idevice_id -l`")
        else:
            self.udid = devices[0]
            if len(devices) > 1:
                self.preflight_warnings.append("multiple iOS devices attached; selected the first listed device")
        paired = self._run(["idevicepair", "-u", self.udid, "validate"], check=False)
        if paired.returncode:
            raise RuntimeError("iOS preflight: pairing validation failed; unlock the iPhone and run `idevicepair pair`")
        keys = {
            "model": "ProductType",
            "hardware_model": "HardwareModel",
            "os_version": "ProductVersion",
            "os_build": "BuildVersion",
        }
        for field, key in keys.items():
            result = self._run(["ideviceinfo", "-u", self.udid, "-k", key], check=False)
            if result.returncode == 0:
                self._provenance[field] = result.stdout.strip() or None
        for key in ("CarrierBundleInfoArray", "CarrierBundleInfo"):
            result = self._run(["ideviceinfo", "-u", self.udid, "-k", key], check=False)
            if result.returncode == 0 and result.stdout.strip():
                self._provenance["carrier_bundle"] = result.stdout.strip()
                break
        return self.preflight_warnings

    def provenance(self):
        return dict(self._provenance)

    def reset(self, mode="mme_detach", mme_container=None, restart_mme=False, **kwargs):
        if mode in (None, "none"):
            return
        if mode == "cancel_location":
            return
        if mode == "airplane_prompt":
            # First attach in sanity: the UE is not on this network yet, so a
            # network-initiated detach cannot reach it. Capture is already running.
            self.prompt("Turn airplane mode ON on the iPhone, wait 3 s, turn it OFF, then press Enter: ")
            return
        if mode != "mme_detach":
            raise ValueError(f"iOS reset mode is unsupported: {mode}")
        if restart_mme and mme_container:
            (self.run or subprocess.run)(["docker", "restart", mme_container], check=True, text=True, capture_output=True)
        self.prompt("Detach and reattach the iOS device, then press Enter: ")

    def capture_log(self, path):
        self._log_file = open(path, "w", encoding="utf-8")
        command = ["idevicesyslog"] + (["-u", self.udid] if self.udid else []) + ["--no-colors"]
        return self.popen(command, stdout=self._log_file, stderr=subprocess.STDOUT)

    def recover_backoff(self, reboot_on_backoff=False, wait_for_register=None,
                        timeout_s=60, sleep=None):
        sleep = sleep or self.sleep
        prompt_text = "toggle airplane mode on the iPhone, then press Enter: "
        if reboot_on_backoff:
            try:
                self._run(["idevicediagnostics", "-u", self.udid, "restart"])
                deadline = time.monotonic() + timeout_s
                saw_absent = False
                while time.monotonic() < deadline:
                    listing = self._run(["idevice_id", "-l"], check=False)
                    present = self.udid in listing.stdout.split()
                    if not present:
                        saw_absent = True
                    elif saw_absent:
                        remaining = max(0, deadline - time.monotonic())
                        registered = bool(wait_for_register and remaining > 0
                                          and wait_for_register(remaining))
                        if registered:
                            return {"method": "reboot", "registered": True}
                        break
                    sleep(min(1, max(0, deadline - time.monotonic())))
            except Exception:
                pass
        self.prompt(prompt_text)
        return {"method": "operator_prompt", "registered": False}

    def stop_log(self, process):
        try:
            super().stop_log(process)
        finally:
            if self._log_file:
                self._log_file.close()
                self._log_file = None
