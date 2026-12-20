import unittest

from dl_framework.lib.plmn import parse_plmn, rewrite_imsi, values
from dl_framework.lib.sim import build_new_gid1, build_new_imsi, build_write_script


class TestPlmn(unittest.TestCase):
    def test_two_digit_mnc_realm(self):
        result = values("45008", "450080000012345")
        self.assertEqual(result["mcc"], "450")
        self.assertEqual(result["mnc"], "08")
        self.assertEqual(result["realm"], "ims.mnc008.mcc450.3gppnetwork.org")
        self.assertEqual(result["epc_realm"], "epc.mnc008.mcc450.3gppnetwork.org")

    def test_three_digit_mnc_realm_and_imsi_rewrite(self):
        result = values("310260", "310260123456789")
        self.assertEqual(result["realm"], "ims.mnc260.mcc310.3gppnetwork.org")
        self.assertEqual(rewrite_imsi("001010123456789", "45008"), "450080123456789")
        self.assertEqual(build_new_imsi("001010123456789", "450080"), "450080123456789")
        self.assertEqual(build_new_gid1("F003", "AABBCCDD"), "F003FFFF")
        self.assertEqual(build_new_gid1(None, "AABBCCDD"), "FFFFFFFF")

    def test_ims_values_and_write_sequence(self):
        domain = values("45008", "450080000012345")
        script = build_write_script("12345678", "45008", "450080000012345", "FFFFFFFF")
        for expected in ("verify_adm 12345678", "update_imsi_plmn 45008", "EF.DOMAIN", domain["realm"],
                         domain["impi"], domain["impu"], "update_record_decoded 1", "update_binary FFFFFFFF"):
            self.assertIn(expected, script)

    def test_invalid_plmn(self):
        with self.assertRaises(ValueError):
            parse_plmn("45A08")


if __name__ == "__main__":
    unittest.main()
