import unittest
from types import SimpleNamespace
from unittest.mock import patch

from dl_framework.lib.ue.ios import IOS


class FakeProcess:
    def __init__(self):
        self.terminated = False

    def poll(self):
        return None if not self.terminated else 0

    def terminate(self):
        self.terminated = True

    def wait(self, timeout=None):
        return 0


class TestIOSDriver(unittest.TestCase):
    def test_preflight_missing_tools_names_package(self):
        driver = IOS(which=lambda _: None)
        with self.assertRaisesRegex(RuntimeError, "libimobiledevice-utils"):
            driver.preflight()

    def test_preflight_selects_udid_and_reads_provenance(self):
        calls = []

        def run(command, **kwargs):
            calls.append(command)
            if command == ["idevice_id", "-l"]:
                out = "device-a\ndevice-b\n"
            elif command[:3] == ["idevicepair", "-u", "device-a"]:
                out = "SUCCESS: Paired with device\n"
            else:
                key = command[-1]
                out = {"ProductType": "iPhone15,2", "HardwareModel": "D73AP", "ProductVersion": "17.6",
                       "BuildVersion": "21G80", "CarrierBundleInfo": "Carrier 60.0"}.get(key, "")
            return SimpleNamespace(stdout=out, stderr="", returncode=0)

        driver = IOS(run=run, which=lambda _: "/usr/bin/fake")
        warnings = driver.preflight()
        self.assertEqual(driver.udid, "device-a")
        self.assertTrue(any("multiple iOS devices" in warning for warning in warnings))
        self.assertEqual(driver.provenance(), {
            "platform": "ios", "model": "iPhone15,2", "hardware_model": "D73AP", "os_version": "17.6",
            "os_build": "21G80", "carrier_bundle": "Carrier 60.0",
        })
        self.assertIn(["idevicepair", "-u", "device-a", "validate"], calls)
        self.assertLess(calls.index(["ideviceinfo", "-u", "device-a", "-k", "CarrierBundleInfoArray"]),
                        calls.index(["ideviceinfo", "-u", "device-a", "-k", "CarrierBundleInfo"]))

    def test_carrier_bundle_array_is_preferred_when_available(self):
        def run(command, **kwargs):
            if command == ["idevice_id", "-l"]:
                out = "phone\n"
            elif command[:3] == ["idevicepair", "-u", "phone"]:
                out = "paired"
            else:
                out = {"ProductType": "iPhone15,2", "CarrierBundleInfoArray": "Bundle Array",
                       "CarrierBundleInfo": "Legacy Bundle"}.get(command[-1], "")
            return SimpleNamespace(stdout=out, stderr="", returncode=0)

        driver = IOS(run=run, which=lambda _: "/usr/bin/fake")
        driver.preflight()
        self.assertEqual(driver.provenance()["carrier_bundle"], "Bundle Array")

    def test_backoff_reboot_passes_only_remaining_register_budget(self):
        listings = iter(("", "phone\n"))

        def run(command, **kwargs):
            output = next(listings) if command[:2] == ["idevice_id", "-l"] else ""
            return SimpleNamespace(stdout=output, stderr="", returncode=0)

        registered = []
        driver = IOS("phone", run=run, sleep=lambda _: None)
        with patch("dl_framework.lib.ue.ios.time.monotonic", side_effect=(0, 1, 7, 8, 8)):
            result = driver.recover_backoff(
                True, wait_for_register=lambda budget: registered.append(budget) or True,
                timeout_s=10,
            )
        self.assertEqual(result, {"method": "reboot", "registered": True})
        self.assertEqual(registered, [2])

    def test_configured_udid_must_be_attached(self):
        driver = IOS("missing", run=lambda *a, **k: SimpleNamespace(stdout="other\n", returncode=0),
                     which=lambda _: "/usr/bin/fake")
        with self.assertRaisesRegex(RuntimeError, "configured UDID"):
            driver.preflight()

    def test_pairing_failure_has_actionable_preflight_message(self):
        def run(command, **kwargs):
            if command == ["idevice_id", "-l"]:
                return SimpleNamespace(stdout="phone\n", returncode=0)
            return SimpleNamespace(stdout="", stderr="not paired", returncode=1)

        driver = IOS(run=run, which=lambda _: "/usr/bin/fake")
        with self.assertRaisesRegex(RuntimeError, "pairing validation failed"):
            driver.preflight()

    def test_syslog_capture_uses_full_stream_command(self):
        seen = {}

        def popen(command, stdout=None, stderr=None):
            seen["command"] = command
            return FakeProcess()

        driver = IOS("test-udid", popen=popen)
        process = driver.capture_log("/tmp/ios-syslog.log")
        driver.stop_log(process)
        self.assertEqual(seen["command"], ["idevicesyslog", "-u", "test-udid", "--no-colors"])

    def test_backoff_restart_waits_for_device_reappearance_then_register(self):
        commands = []
        listings = iter(("", "phone\n"))

        def run(command, **kwargs):
            commands.append(command)
            output = next(listings) if command[:2] == ["idevice_id", "-l"] else ""
            return SimpleNamespace(stdout=output, stderr="", returncode=0)

        registered = []
        driver = IOS("phone", run=run, sleep=lambda _: None)
        result = driver.recover_backoff(True, wait_for_register=lambda timeout: registered.append(timeout) or True,
                                        timeout_s=2)
        self.assertEqual(result, {"method": "reboot", "registered": True})
        self.assertTrue(any(command[-1:] == ["restart"] for command in commands))
        self.assertEqual(len(registered), 1)

    def test_airplane_prompt_reset_asks_the_operator_and_runs_nothing(self):
        prompts, calls = [], []
        driver = IOS("phone", run=lambda *a, **k: calls.append(a), prompt=prompts.append)
        driver.reset("airplane_prompt")
        self.assertEqual(prompts, ["Turn airplane mode ON on the iPhone, wait 3 s, turn it OFF, then press Enter: "])
        self.assertEqual(calls, [])

    def test_backoff_restart_failure_uses_operator_prompt_fallback(self):
        prompts = []

        def run(command, **kwargs):
            raise FileNotFoundError(command[0])

        driver = IOS("phone", run=run, prompt=prompts.append)
        result = driver.recover_backoff(False)
        self.assertEqual(result, {"method": "operator_prompt", "registered": False})
        self.assertEqual(prompts, ["toggle airplane mode on the iPhone, then press Enter: "])

        prompts.clear()
        driver = IOS("phone", run=run, prompt=prompts.append)
        result = driver.recover_backoff(True)
        self.assertEqual(result, {"method": "operator_prompt", "registered": False})
        self.assertEqual(prompts, ["toggle airplane mode on the iPhone, then press Enter: "])


if __name__ == "__main__":
    unittest.main()
