import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import yaml

from dl_framework.lib.ue import detect

CONFIG = Path(__file__).resolve().parents[1] / "config"
PROPS = {"ro.product.model": "SM-S942N", "ro.product.manufacturer": "samsung",
         "ro.build.version.release": "16", "ro.build.display.id": "S942NKSU1AZA1"}
INFO = {"ProductType": "iPhone17,5", "HardwareModel": "V59AP", "ProductVersion": "27.0", "BuildVersion": "24A435"}


def fake(adb="", ios="", props=PROPS, info=INFO):
    def run(command, **kwargs):
        if command == ["adb", "devices"]:
            out = "List of devices attached\n" + adb
        elif command == ["idevice_id", "-l"]:
            out = ios
        elif command[:2] == ["adb", "-s"]:
            out = props.get(command[-1], "")
        else:
            out = info.get(command[-1], "")
        return SimpleNamespace(stdout=out, returncode=0)
    return run


class TestDetect(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        (self.root / "ue").mkdir()
        for name in ("example_android.yaml", "example_ios.yaml"):
            shutil.copy(CONFIG / "ue" / name, self.root / "ue" / name)
        self.logs = []

    def tearDown(self):
        shutil.rmtree(self.root)

    def resolve(self, run):
        return detect.resolve(self.root, log=self.logs.append, run=run, which=lambda _: "/usr/bin/x")

    def load(self, name):
        return yaml.safe_load((self.root / "ue" / f"{name}.yaml").read_text())

    def test_known_handset_uses_its_configuration(self):
        (self.root / "ue" / "iphone16e.yaml").write_text("name: iphone16e\nplatform: ios\nudid: U1\n")
        self.assertEqual(self.resolve(fake(ios="U1\n")), "iphone16e")
        self.assertEqual(self.logs, [])

    def test_new_iphone_gets_a_configuration_named_after_its_model(self):
        self.assertEqual(self.resolve(fake(ios="U2\n")), "iphone17_5")
        device = self.load("iphone17_5")
        self.assertEqual((device["platform"], device["vendor"], device["udid"]), ("ios", "apple", "U2"))
        self.assertEqual(device["sanity_reset"], "airplane_prompt")
        self.assertIn("iPhone17,5 (V59AP), iOS 27.0 (24A435)", device["notes"])
        self.assertEqual(self.resolve(fake(ios="U2\n")), "iphone17_5")
        self.assertEqual(len(self.logs), 1)

    def test_new_android_handset_takes_vendor_from_the_manufacturer(self):
        self.assertEqual(self.resolve(fake(adb="R3KL\tdevice\n")), "sm-s942n")
        device = self.load("sm-s942n")
        self.assertEqual((device["vendor"], device["adb_serial"]), ("samsung", "R3KL"))
        pixel = dict(PROPS, **{"ro.product.model": "Pixel 10", "ro.product.manufacturer": "Google"})
        self.assertEqual(self.resolve(fake(adb="P10\tdevice\n", props=pixel)), "pixel_10")
        self.assertEqual(self.load("pixel_10")["vendor"], "pixel")

    def test_same_model_with_another_serial_gets_a_suffix(self):
        (self.root / "ue" / "iphone17_5.yaml").write_text("name: iphone17_5\nplatform: ios\nudid: U1\n")
        self.assertEqual(self.resolve(fake(ios="00008140-00162D460E82801C\n")), "iphone17_5_82801c")

    def test_exactly_one_handset_is_required(self):
        with self.assertRaisesRegex(RuntimeError, "found: none"):
            self.resolve(fake())
        with self.assertRaisesRegex(RuntimeError, "android R3KL, ios U1"):
            self.resolve(fake(adb="R3KL\tdevice\n", ios="U1\n"))
        with self.assertRaisesRegex(RuntimeError, r"R3KL \(unauthorized\)"):
            self.resolve(fake(adb="R3KL\tunauthorized\n"))

    def test_unpaired_iphone_asks_for_pairing(self):
        with self.assertRaisesRegex(RuntimeError, "idevicepair pair"):
            self.resolve(fake(ios="U3\n", info={}))


if __name__ == "__main__":
    unittest.main()
