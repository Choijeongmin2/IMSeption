import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from dl_framework.lib.ue.android import Android


class FakeProcess:
    def __init__(self):
        self.terminated = False

    def poll(self):
        return None if not self.terminated else 0

    def terminate(self):
        self.terminated = True

    def wait(self, timeout=None):
        return 0


class TestAndroidDriver(unittest.TestCase):
    def test_device_log_is_streamed_to_a_host_file_not_written_on_the_device(self):
        seen = {}
        adb_calls = []

        def run(command, **kwargs):
            adb_calls.append(command)
            return SimpleNamespace(stdout="10-19 15:27:58.000\n", stderr="", returncode=0)

        def popen(command, stdout=None, stderr=None):
            seen["command"], seen["stdout"], seen["stderr"] = command, stdout, stderr
            stdout.write("10-19 15:27:59 I PhoneGlobals: Turning radio on\n")
            return FakeProcess()

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "sanity.log"
            driver = Android("SERIAL", run=run, popen=popen)
            process = driver.capture_log(path)
            driver.stop_log(process)
            self.assertNotIn("-f", seen["command"])
            self.assertEqual(seen["command"][:3], ["adb", "-s", "SERIAL"])
            # Only lines logged from the case start: logcat -c would leave the radio buffer.
            self.assertEqual(adb_calls[0][-1], "date '+%m-%d %H:%M:%S.000'")
            self.assertEqual(seen["command"][-2:], ["-T", "10-19 15:27:58.000"])
            self.assertIs(seen["stderr"], subprocess.STDOUT)
            self.assertIn("Turning radio on", path.read_text(encoding="utf-8"))
            self.assertTrue(process.terminated)

    def test_preflight_warns_when_wifi_is_on(self):
        def run(state):
            return lambda command, **kwargs: SimpleNamespace(stdout=f"{state}\n", stderr="", returncode=0)

        self.assertTrue(any("Wi-Fi is on" in w for w in Android("S", run=run("1")).preflight()))
        self.assertEqual(Android("S", run=run("0")).preflight(), [])

    def test_wifi_disable_precedes_airplane_reset_and_is_best_effort(self):
        calls = []

        def run(command, **kwargs):
            calls.append(command)
            return SimpleNamespace(stdout="", stderr="", returncode=0)

        driver = Android("S", run=run, sleep=lambda _: None)
        self.assertEqual(driver.reset("airplane"), [])
        self.assertEqual([call[-3:] for call in calls], [
            ["svc", "wifi", "disable"],
            ["connectivity", "airplane-mode", "enable"],
            ["connectivity", "airplane-mode", "disable"],
        ])

        def fail_wifi(command, **kwargs):
            if command[-3:] == ["svc", "wifi", "disable"]:
                raise subprocess.CalledProcessError(1, command, stderr="not allowed")
            return SimpleNamespace(stdout="", stderr="", returncode=0)

        warnings = Android("S", run=fail_wifi, sleep=lambda _: None).reset("airplane")
        self.assertEqual(len(warnings), 1)
        self.assertIn("could not disable Wi-Fi", warnings[0])

    def test_wifi_on_check_treats_settings_values_one_and_two_as_on(self):
        def run(value):
            return lambda command, **kwargs: SimpleNamespace(stdout=f"{value}\n", stderr="", returncode=0)

        self.assertTrue(Android("S", run=run("1")).wifi_on())
        self.assertTrue(Android("S", run=run("2")).wifi_on())
        self.assertFalse(Android("S", run=run("0")).wifi_on())

    def test_provenance_uses_android_model_and_build_fingerprint(self):
        values = {"ro.product.model": "Test Phone", "ro.build.fingerprint": "test/build"}

        def run(command, **kwargs):
            return SimpleNamespace(stdout=values[command[-1]], stderr="", returncode=0)

        provenance = Android("SERIAL", run=run).provenance()
        self.assertEqual(provenance["platform"], "android")
        self.assertEqual(provenance["model"], "Test Phone")
        self.assertEqual(provenance["os_build"], "test/build")

    def test_ensure_apns_adds_only_the_missing_testbed_apn_as_root(self):
        calls, rows = [], ["Row: 0 apn=ims, type=ims"]

        def run(command, **kwargs):
            calls.append(command[-1])
            if "content insert" in command[-1]:
                rows.append("Row: 1 apn=internet, type=default,supl")
            if "content query" in command[-1]:
                return SimpleNamespace(stdout="\n".join(rows) + "\n", stderr="", returncode=0)
            return SimpleNamespace(stdout="", stderr="", returncode=0)

        results = Android("SERIAL", run=run).ensure_apns("450", "99")
        self.assertEqual(results, [("internet", "default,supl", True), ("ims", "ims", False)])
        inserts = [call for call in calls if "content insert" in call]
        self.assertEqual(len(inserts), 1)
        self.assertTrue(inserts[0].startswith("su -c "))
        for bind in ("numeric:s:45099", "apn:s:internet", "type:s:default,supl", "mcc:s:450", "mnc:s:99",
                     "name:s:IMSeption internet"):
            self.assertIn(bind, inserts[0])

    def test_ensure_apns_reports_an_insert_the_provider_did_not_store(self):
        def run(command, **kwargs):
            return SimpleNamespace(stdout="", stderr="", returncode=0)

        with self.assertRaisesRegex(RuntimeError, "was not stored"):
            Android("SERIAL", run=run).ensure_apns("450", "99")

    def test_ensure_volte_turns_the_samsung_switch_on_only_when_off(self):
        for current, expect_put in (("1", True), ("0", False), ("null", False)):
            calls = []

            def run(command, **kwargs):
                calls.append(command)
                return SimpleNamespace(stdout=current + "\n", stderr="", returncode=0)

            message = Android("SERIAL", run=run).ensure_volte()
            puts = [call for call in calls if "put" in call]
            self.assertEqual(bool(puts), expect_put, current)
            self.assertEqual(message is not None, expect_put, current)
            if expect_put:
                self.assertEqual(puts[0][-3:], ["system", "voicecall_type", "0"])

    def test_has_root_is_false_when_su_is_missing(self):
        def run(command, **kwargs):
            raise subprocess.CalledProcessError(127, command)

        self.assertFalse(Android("SERIAL", run=run).has_root())


if __name__ == "__main__":
    unittest.main()
