import unittest

from dl_framework.lib.sim import build_write_script


class TestProgramSimScript(unittest.TestCase):
    def test_write_script_matches_fixed_command_sequence(self):
        expected = (
            "verify_adm 12345678\n"
            "select MF\nselect ADF.USIM\nselect EF.IMSI\nupdate_imsi_plmn 45008\nread_binary_decoded\n"
            "select MF\nselect ADF.ISIM\nselect EF.DOMAIN\n"
            "update_binary_decoded '{\"domain\":\"ims.mnc008.mcc450.3gppnetwork.org\"}'\nread_binary_decoded\n"
            "select MF\nselect ADF.ISIM\nselect EF.IMPI\n"
            "update_binary_decoded '{\"nai\":\"450080000012345@ims.mnc008.mcc450.3gppnetwork.org\"}'\nread_binary_decoded\n"
            "select MF\nselect ADF.ISIM\nselect EF.IMPU\n"
            "update_record_decoded 1 '{\"impu\":\"sip:450080000012345@ims.mnc008.mcc450.3gppnetwork.org\"}'\nread_record_decoded 1\n"
            "select MF\nselect ADF.USIM\nselect EF.GID1\nupdate_binary A1B2FFFFFFFF\nread_binary\n"
        )
        script = build_write_script("12345678", "45008", "450080000012345", "A1B2FFFFFFFF")
        self.assertEqual(script, expected)


if __name__ == "__main__":
    unittest.main()
