import unittest

from dl_framework.lib.report import final_result


class TestReport(unittest.TestCase):
    def test_final_result_values_are_observed_facts_not_case_ids(self):
        cases = {
            "cases": [{
                "case_id": "no_ipsec_register", "classification": "vulnerable",
                "analysis_status": {
                    "selected_ealg": "null", "selected_alg": "hmac-md5-96",
                    "xfrm_ealg": "cipher_null", "xfrm_alg": "hmac(md5)",
                    "auth_algo_in_2nd_register": "MD5", "first_register_final_response": 401,
                    "message_response_code": None, "ealg_in_2nd_register": "null",
                    "alg_in_2nd_register": "hmac-md5-96",
                },
            }],
        }
        result = final_result("ue", "suite", cases)
        self.assertEqual(result["vulnerable_case"]["cases"], ["no_ipsec_register"])
        self.assertIn("selected_ealg=null", result["vulnerable_case"]["values"])
        self.assertIn("first_register_final_response=401", result["vulnerable_case"]["values"])
        self.assertEqual(result["observed_from_2nd_register"]["ealg_values"], ["null"])
        self.assertNotEqual(result["vulnerable_case"]["values"], ["no_ipsec_register"])


if __name__ == "__main__":
    unittest.main()
