import json
import plistlib
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import yaml

from dl_framework.lib import profile, runner
from dl_framework.lib.profile import apple, pixel, samsung

DOCUMENT = {"profile": [
    {"mnoname": "DEFAULT", "name": "default", "support_ipsec": False, "enc_algo": "null,des-ede3-cbc,aes-cbc",
     "auth_algo": "hmac-md5-96,hmac-sha-1-96", "regi_algo": "AKAv1-MD5", "port": 5060},
    {"mnoname": "KT_KR", "name": "KT RCS", "network": [{"services": ["im", "ft"]}]},
    {"mnoname": "KT_KR", "name": "KT E911", "support_ipsec": False, "network": [{"services": ["mmtel"]}]},
    {"mnoname": "KT_KR", "name": "KT VoLTE", "support_ipsec": True, "enc_algo": "null,aes-cbc",
     "auth_algo": "hmac-sha-1-96", "port": 5080, "network": [{"services": ["mmtel", "smsip"]}]},
]}
SECURITY_CLIENT = ("ipsec-3gpp;prot=esp;mod=trans;spi-c=1;spi-s=2;port-c=7901;port-s=7900;alg=hmac-sha-1-96;"
                   "ealg=aes-cbc, ipsec-3gpp;prot=esp;mod=trans;spi-c=1;spi-s=2;port-c=7901;port-s=7900;"
                   "alg=hmac-sha-1-96;ealg=null")


def register(port="5080", security_client=SECURITY_CLIENT):
    return {"method": "REGISTER", "src": "192.168.101.11", "dst": "172.22.0.21", "dst_port": port,
            "headers": {"Security-Client": security_client,
                        "Authorization": 'Digest username="x",nonce="",response="",algorithm=AKAv1-MD5'}}


class FakeDriver:
    def __init__(self, mnoname="KT_KR|LOADED", fingerprint="samsung/m1s:17/BUILD", apk=None):
        self.mnoname, self.fingerprint, self.apk, self.pulls = mnoname, fingerprint, apk, 0

    def getprop(self, name):
        return self.mnoname if name.startswith("sys.smf.mnoname") else self.fingerprint

    def pull_package(self, package, destination):
        self.pulls += 1
        Path(destination).write_bytes(Path(self.apk).read_bytes())
        return "/system/priv-app/imsservice/imsservice.apk"


class TestSamsungResolver(unittest.TestCase):
    def test_voice_entry_inherits_omitted_fields_from_default(self):
        name, values = samsung.resolve(DOCUMENT, "KT_KR")
        self.assertEqual(name, "KT VoLTE")
        self.assertEqual(values["ealg"], {"value": ["aes-cbc", "null"], "source": "carrier"})
        self.assertEqual(values["auth"], {"value": "AKAv1-MD5", "source": "default"})
        self.assertEqual(values["pcscf_port"], {"value": 5080, "source": "carrier"})

    def test_unknown_carrier_is_an_error(self):
        with self.assertRaisesRegex(ValueError, "no voice profile for mnoname SKT_KR"):
            samsung.resolve(DOCUMENT, "SKT_KR")

    def test_device_artifact_is_pulled_once_per_build(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            apk = root / "imsservice.apk"
            with zipfile.ZipFile(apk, "w") as archive:
                archive.writestr(samsung.MEMBER, json.dumps(DOCUMENT))
            driver = FakeDriver(apk=apk)
            device = {"vendor": "samsung"}
            first = profile.expected(device, driver, root / "store")
            second = profile.expected(device, driver, root / "store")
            self.assertEqual(driver.pulls, 1)
            self.assertEqual(first["carrier"]["profile"], "KT VoLTE")
            self.assertEqual(first["artifact"], second["artifact"])
            meta = json.loads((Path(first["artifact"]["path"]).parent / "meta.json").read_text())
            self.assertEqual(meta["fingerprint"], "samsung/m1s:17/BUILD")


BUNDLE_INFO = ("0: CFBundleIdentifier: com.apple.KTF_kr\n CFBundleVersion: 69.0.1\n MCC: 450\n MNC: 08\n"
               " Slot: kOne\n kCTPostponementInfoAvailable: SIMCarrierInfo")


def write_bundles(root, product_type="iPhone17,5", build="23E261", enforce=True):
    """A Carrier Bundles/iPhone tree shaped like the IPSW: base, board overrides, PLMN symlink,
    the country bundles beside it and the firmware it came from."""
    bundles = Path(root) / "Carrier Bundles" / "iPhone"
    kt = bundles / "KTF_kr.bundle"
    kt.mkdir(parents=True)
    plist = lambda folder, name, value: (folder / name).write_bytes(plistlib.dumps(value, fmt=plistlib.FMT_BINARY))
    plist(kt, "Info.plist", {"CFBundleIdentifier": "com.apple.KTF_kr", "CFBundleVersion": "69.0.1"})
    plist(kt, "carrier.plist", {"IMSConfig": {"Signaling": {"DefaultAuthAlgorithm": "AKAv2-SHA-256"}}})
    plist(kt, "overrides_V59.plist", {"IMSConfig": {"Signaling": {
        "UseIPSec": True, "SecurityAgreementEalgs": "aes-cbc,null", "SecurityAgreementAlgs": ["hmac-sha-1-96"],
        "DefaultRemoteSipPort": 5080}}})
    plist(kt, "overrides_D37.plist", {"IMSConfig": {"Signaling": {"UseIPSec": False}}})
    (bundles / "45008").symlink_to("KTF_kr.bundle")
    korea = Path(root) / "CountryBundles" / "iPhone" / "SouthKorea.bundle"
    korea.mkdir(parents=True)
    signaling = {"EnforceIPSecSetupCompletionCheck": True} if enforce else {}
    plist(korea, "carrier.plist", {"SupportedCountryIds": ["450", "com.apple.SouthKorea"],
                                   "IMSConfig": {"Signaling": signaling}})
    (Path(root) / "firmware.json").write_text(json.dumps({"build": build, "product_types": [product_type]}))
    return bundles


class FakeIOSDriver:
    def __init__(self, carrier_bundle=BUNDLE_INFO, hardware_model="V59AP", model="iPhone17,5", os_build="23E261"):
        self.info = {"platform": "ios", "hardware_model": hardware_model, "carrier_bundle": carrier_bundle,
                     "model": model, "os_build": os_build, "os_version": "26.4.2"}

    def provenance(self):
        return dict(self.info)

    def preflight(self):
        return []


class TestAppleResolver(unittest.TestCase):
    def test_bundle_info_is_parsed_per_sim_slot(self):
        two = BUNDLE_INFO + "\n1: CFBundleIdentifier: com.apple.SKT_kr\n CFBundleVersion: 68.0\n Slot: kTwo"
        self.assertEqual(apple.loaded_bundle({"carrier_bundle": two}, 1)["CFBundleIdentifier"], "com.apple.SKT_kr")
        self.assertEqual(apple.loaded_bundle({"carrier_bundle": BUNDLE_INFO})["CFBundleVersion"], "69.0.1")
        with self.assertRaisesRegex(RuntimeError, "no carrier bundle"):
            apple.loaded_bundle({"carrier_bundle": ""})

    def test_board_override_then_carrier_then_platform_default(self):
        with tempfile.TemporaryDirectory() as temporary:
            kt = write_bundles(temporary) / "KTF_kr.bundle"
            values = apple.resolve(kt, "V59")["expected"]
            self.assertEqual(values["ipsec"], {"value": True, "source": "override"})
            self.assertEqual(values["ealg"]["value"], ["aes-cbc", "null"])
            self.assertEqual(values["auth"], {"value": "AKAv2-SHA-256", "source": "carrier"})
            self.assertEqual(values["pcscf_port"], {"value": 5080, "source": "override"})
            other = apple.resolve(kt, "D16")
            self.assertEqual(other["overrides"], [])
            self.assertEqual(other["expected"]["ipsec"], {"value": False, "source": "default"})
            self.assertEqual(other["expected"]["pcscf_port"], {"value": None, "source": "default"})
            self.assertEqual(other["expected"]["alg"]["value"], ["hmac-md5-96", "hmac-sha-1-96"])

    def test_country_bundle_of_the_mcc_sets_the_200_ok_enforcement(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundles = write_bundles(temporary)
            kt = bundles / "KTF_kr.bundle"
            country = apple.find_country(apple.country_dir(bundles), "450")
            values = apple.resolve(kt, "V59", country)["expected"]
            self.assertEqual(values["enforce"], {"value": True, "source": "country (SouthKorea.bundle)"})
            other = apple.resolve(kt, "V59", apple.find_country(apple.country_dir(bundles), "262"))
            self.assertEqual(other["expected"]["enforce"], {"value": False, "source": "default"})
            unknown = apple.resolve(kt, "V59")["expected"]["enforce"]
            self.assertIsNone(unknown["value"])
            self.assertEqual(apple.countries(apple.country_dir(bundles))["450"]["signaling"],
                             {"EnforceIPSecSetupCompletionCheck": True})

    def test_file_source_uses_the_loaded_bundle_board_and_country(self):
        with tempfile.TemporaryDirectory() as temporary:
            write_bundles(temporary)
            device = {"vendor": "apple", "profile": {"source": "file", "path": temporary, "check": "strict"}}
            result = profile.expected(device, FakeIOSDriver(), Path(temporary) / "store")
            self.assertEqual(result["carrier"]["bundle"], "KTF_kr.bundle")
            self.assertEqual(result["carrier"]["overrides"], ["overrides_V59.plist"])
            self.assertEqual((result["carrier"]["mcc"], result["carrier"]["country"]), ("450", "SouthKorea.bundle"))
            self.assertEqual(result["firmware"]["product_type"], "iPhone17,5")
            self.assertTrue(result["expected"]["enforce"]["value"])
            d37 = profile.expected(device, FakeIOSDriver(hardware_model="D37AP"), Path(temporary) / "store")
            self.assertEqual(d37["expected"]["ipsec"]["value"], False)

    def test_ipsw_extract_directory_name_identifies_the_firmware(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "24A437__iPhone17,5_iPhone18,3" / "root" / "System" / "Library"
            write_bundles(root)
            (root / "firmware.json").unlink()
            self.assertEqual(apple.firmware_of(apple.bundles_dir(root)),
                             {"build": "24A437", "product_types": ["iPhone17,5", "iPhone18,3"]})

    def test_our_extraction_directory_name_identifies_the_firmware(self):
        self.assertEqual(apple._identity("iPhone17_5_27.0_24A437"),
                         {"build": "24A437", "product_types": ["iPhone17,5"], "version": "27.0"})
        self.assertEqual(apple.firmware_name({"product_type": "iPhone17,5", "os_version": "27.0",
                                              "os_build": "24A437"}), "iPhone17,5 27.0 (24A437)")
        self.assertIsNone(apple._identity("iPhone"))

    def test_the_baseline_supplies_the_expectation_for_any_firmware(self):
        result = profile.expected({"vendor": "apple"}, FakeIOSDriver(), None)
        self.assertEqual(result["artifact"]["source"]["os_build"], "23E261")
        self.assertEqual({field: item["value"] for field, item in result["expected"].items()},
                         {"ipsec": True, "ealg": ["aes-cbc", "null"], "alg": ["hmac-md5-96", "hmac-sha-1-96"],
                          "auth": "AKAv1-MD5", "enforce": False, "pcscf_port": 5080})
        self.assertEqual(result["carrier"]["country"], "SouthKorea.bundle")
        # The basis names the firmware it was built from, and this iPhone runs it.
        self.assertEqual((result["basis"], result["basis_notes"]),
                         ("iPhone17,5 26.4.2 (23E261)", []))

    def test_another_firmware_still_gets_an_expectation_but_says_how_it_differs(self):
        other = profile.expected({"vendor": "apple"},
                                 FakeIOSDriver(model="iPhone18,3", os_build="24B156"), None)
        self.assertIsNone(other.get("error"))
        self.assertEqual(other["basis"], "iPhone17,5 26.4.2 (23E261)")
        self.assertIn("the iPhone runs iPhone18,3", " ".join(other["basis_notes"]))
        self.assertIn("(24B156)", " ".join(other["basis_notes"]))

    def test_a_bundle_version_the_baseline_does_not_ship_is_noted_not_refused(self):
        drift = FakeIOSDriver(carrier_bundle=BUNDLE_INFO.replace("69.0.1", "70.0"))
        result = profile.expected({"vendor": "apple"}, drift, None)
        self.assertIsNone(result.get("error"))
        self.assertIn("the iPhone loaded carrier bundle 70.0, not 69.0.1",
                      " ".join(result["basis_notes"]))
        self.assertEqual(result["carrier"]["bundle_version"], "70.0")

    def test_a_carrier_outside_the_baseline_is_an_error(self):
        absent = BUNDLE_INFO.replace("com.apple.KTF_kr", "com.apple.NotACarrier_zz")
        result = profile.expected({"vendor": "apple"}, FakeIOSDriver(carrier_bundle=absent), None)
        self.assertIn("is not in the baseline", result["error"])

    def test_a_mismatch_against_the_baseline_warns_instead_of_failing(self):
        device = {"vendor": "apple", "profile": {"check": "strict"}}
        other = profile.expected(device, FakeIOSDriver(model="iPhone18,3", os_build="24B156"), None)
        observation = profile.observed([register(port="5060", security_client="")], "192.168.101.11")
        result = profile.compare(other, observation, "strict")
        self.assertEqual(result["status"], "mismatch")
        self.assertTrue(result["basis_notes"])
        self.assertTrue(profile.passes(result))
        # On the firmware the baseline was made from there is nothing to excuse the mismatch.
        same = profile.compare(profile.expected(device, FakeIOSDriver(), None), observation, "strict")
        self.assertEqual(same["basis_notes"], [])
        self.assertFalse(profile.passes(same))

    def test_bundles_option_is_saved_in_the_iphone_configuration(self):
        from dl_framework import imseption as cli
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_bundles(root / "ipsw")
            (root / "ue").mkdir()
            (root / "ue" / "iphone.yaml").write_text("name: iphone\nvendor: apple\nplatform: ios\nudid: U1\n")
            (root / "ue" / "s26.yaml").write_text("name: s26\nvendor: samsung\nplatform: android\n")
            config = {"config_dir": root}
            cli._remember_bundles(config, "iphone", root / "ipsw")
            saved = yaml.safe_load((root / "ue" / "iphone.yaml").read_text())
            self.assertEqual(saved["profile"], {"source": "file", "check": "warn",
                                                "path": str((root / "ipsw" / "Carrier Bundles" / "iPhone").resolve())})
            self.assertEqual(saved["udid"], "U1")
            with self.assertRaisesRegex(ValueError, "applies to iPhones"):
                cli._remember_bundles(config, "s26", root / "ipsw")
            with self.assertRaisesRegex(RuntimeError, "no `Carrier Bundles/iPhone`"):
                cli._remember_bundles(config, "iphone", root / "ue")

class TestComparison(unittest.TestCase):
    def setUp(self):
        _, values = samsung.resolve(DOCUMENT, "KT_KR")
        self.expectation = {"carrier": {"mnoname": "KT_KR"}, "expected": values}

    def test_matching_register(self):
        result = profile.compare(self.expectation, profile.observed([register()], "192.168.101.11"), "strict")
        self.assertEqual(result["status"], "match")
        self.assertTrue(profile.passes(result))

    def test_mismatch_fails_only_under_strict(self):
        observation = profile.observed([register(port="5060")], "192.168.101.11")
        strict = profile.compare(self.expectation, observation, "strict")
        warn = profile.compare(self.expectation, observation, "warn")
        self.assertEqual(strict["fields"]["pcscf_port"]["result"], "mismatch")
        self.assertFalse(profile.passes(strict))
        self.assertTrue(profile.passes(warn))

    def test_missing_expectation_or_register_is_unknown(self):
        self.assertEqual(profile.compare({"error": "no resolver"}, {}, "warn")["status"], "unknown")
        result = profile.compare(self.expectation, profile.observed([], "192.168.101.11"), "strict")
        self.assertEqual(result["status"], "unknown")
        self.assertFalse(profile.passes(result))

    def test_ios_enforcement_comes_from_the_device_log(self):
        log = ("CommCenter(libIPTelephony.dylib)[104] <Notice>: <mask.hash: 'x'>received Reg 200 OK. "
               "EnableIPSec: true, Enforce IPSec: false, DefaultTransportGroup: 0x1\n")
        observation = profile.observed([register()], "192.168.101.11", log)
        self.assertIs(observation["enforce"], False)
        expectation = {"expected": {"enforce": {"value": True, "source": "country (SouthKorea.bundle)"}}}
        self.assertEqual(profile.compare(expectation, observation, "warn")["fields"]["enforce"]["result"], "mismatch")
        self.assertIsNone(profile.observed([register()], "192.168.101.11", "received Reg 200 OK\n")["enforce"])
        android = profile.compare(self.expectation, profile.observed([register()], "192.168.101.11"), "strict")
        self.assertNotIn("enforce", android["fields"])

    def test_no_security_client_means_no_ipsec(self):
        observation = profile.observed([register(security_client="")], "192.168.101.11")
        self.assertEqual((observation["ipsec"], observation["ealg"]), (False, []))


CARRIER_CONFIG = """CarrierConfigLoader: com.android.phone.CarrierConfigLoader@a50e46
    Default Values from CarrierConfigManager : 
            ims.ipsec_authentication_algorithms_int_array = [0, 1]
            ims.ipsec_encryption_algorithms_int_array = [0, 1, 2]
            ims.sip_over_ipsec_enabled_bool = true
            ims.sip_server_port_number_int = 5060

Phone Id = 0
    mConfigFromDefaultApp : 
            _gcs_carrier_version_ = test001_zz:75000000005;default:75000000010;
            carrier_config_version_string = test001_zz-75000000005.10
            2025-11-12
            ims.ipsec_encryption_algorithms_int_array = [0, 2]

    mConfigFromCarrierApp : null 

    mPersistentOverrideConfigs : null 

    mOverrideConfigs : 
            ims.sip_server_port_number_int = 5080

Phone Id = 1
    mConfigFromDefaultApp : 
            _gcs_carrier_version_ = no_sim:75000000007;

    mConfigFromCarrierApp : null 

    mNoSimConfig : 
            ims.sip_over_ipsec_enabled_bool = false
"""


class FakePixelDriver:
    def __init__(self, dump=CARRIER_CONFIG):
        self.dump, self.pulls = dump, []

    def getprop(self, name):
        return "google/frankel/frankel:16/BUILD"

    def shell(self, *args):
        return self.dump

    def pull(self, remote, destination):
        self.pulls.append(remote)
        Path(destination).write_bytes(b"pb")


class TestPixelResolver(unittest.TestCase):
    def test_carrier_layers_override_defaults(self):
        name, values = pixel.resolve(CARRIER_CONFIG, slot=0)
        self.assertEqual(name, "test001_zz")
        self.assertEqual(values["ipsec"], {"value": True, "source": "default"})
        self.assertEqual(values["ealg"], {"value": ["aes-cbc", "null"], "source": "carrier"})
        self.assertEqual(values["alg"], {"value": ["hmac-md5-96", "hmac-sha-1-96"], "source": "default"})
        self.assertEqual(values["pcscf_port"], {"value": 5080, "source": "carrier"})
        self.assertEqual(values["auth"], {"value": None, "source": "401-selected"})

    def test_slot_without_sim_is_an_error(self):
        with self.assertRaisesRegex(RuntimeError, "slot 1"):
            pixel.resolve(CARRIER_CONFIG, slot=1)

    def test_device_source_saves_the_dump_and_pulls_the_carrier_pb_once(self):
        with tempfile.TemporaryDirectory() as temporary:
            driver = FakePixelDriver()
            options = {"source": "device", "check": "warn"}
            first = pixel.expected(driver, options, temporary)
            pixel.expected(driver, options, temporary)
            self.assertEqual(driver.pulls, ["/product/etc/CarrierSettings/test001_zz.pb"])
            self.assertEqual(Path(first["artifact"]["path"]).read_text(encoding="utf-8"), CARRIER_CONFIG)
            self.assertEqual(first["carrier"]["carrier_settings"], "test001_zz")

    def test_pixel_vendor_uses_the_device_source_by_default(self):
        self.assertEqual(profile.settings({"vendor": "pixel"})[1]["source"], "device")


class TestSettingsAndSanityHook(unittest.TestCase):
    def test_defaults_follow_the_vendor(self):
        self.assertEqual(profile.settings({"vendor": "Samsung"})[1], {"source": "device", "check": "warn"})
        self.assertEqual(profile.settings({"vendor": "android"})[1]["source"], "none")
        with self.assertRaises(ValueError):
            profile.settings({"vendor": "samsung", "profile": {"check": "maybe"}})

    def test_sanity_profile_check_uses_the_file_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "imsprofile.json"
            path.write_text(json.dumps(DOCUMENT), encoding="utf-8")
            device = {"vendor": "samsung", "profile": {"source": "file", "path": str(path), "check": "strict"}}
            config = {"config_dir": Path(temporary) / "config"}
            logs = []
            result = runner._profile_check(device, FakeDriver(), config, "s26", [register()], "192.168.101.11",
                                           lambda level, text: logs.append(level))
            self.assertEqual(result["status"], "match")
            self.assertNotIn("WARNING", logs)

    def test_check_off_skips_the_device(self):
        result = runner._profile_check({"vendor": "samsung", "profile": {"check": "off"}}, None, {}, "s26", [], None,
                                       lambda *a: None)
        self.assertEqual(result["status"], "skipped")


if __name__ == "__main__":
    unittest.main()
