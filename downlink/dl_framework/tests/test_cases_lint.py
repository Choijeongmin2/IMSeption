import os
import tempfile
import unittest

import yaml

from dl_framework.lib.cases import load_cases


class TestLint(unittest.TestCase):
    def test_built_in_suites(self):
        for path in ("dl_framework/suites/minimum.yaml", "dl_framework/suites/sms.yaml"):
            cases, errors = load_cases(path)
            self.assertEqual(errors, [], path)
            self.assertGreater(len(cases), 0)

    def _lint(self, data):
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as file:
            yaml.safe_dump(data, file)
            path = file.name
        try:
            return load_cases(path)[1]
        finally:
            os.unlink(path)

    def test_unknown_key(self):
        self.assertTrue(any("unknown key" in error for error in self._lint({"id": "x", "unknown": 1})))

    def test_invalid_sa_value(self):
        errors = self._lint({"id": "x", "sa": {"preferred_ealg": "wat"}})
        self.assertTrue(any("invalid preferred_ealg" in error for error in errors))

    def test_no_reply_and_status_conflict(self):
        data = {"id": "x", "headers": [{"status": {"code": 406, "reason": "No"}}], "flow": ["no_reply"]}
        self.assertTrue(any("conflicts" in error for error in self._lint(data)))

    def test_duplicate_ids(self):
        errors = self._lint({"suite": "dups", "cases": [{"id": "dup"}, {"id": "dup"}]})
        self.assertTrue(any("duplicate id" in error for error in errors))

    def test_random_only_nonce_and_invalid_attempt(self):
        data = {"id": "x", "when": {"attempt": 3},
                "headers": [{"param": {"hf": "WWW-Authenticate", "name": "algorithm", "value": "random"}}]}
        errors = self._lint(data)
        self.assertTrue(any("when.attempt" in error for error in errors))
        self.assertTrue(any("only valid for the nonce" in error for error in errors))

    def test_invalid_render_inputs_are_rejected(self):
        missing_reason = {"id": "missing_reason", "headers": [{"status": {"code": 406}}]}
        class_change = {"id": "class_change", "target": "200",
                        "headers": [{"status": {"code": 406, "reason": "No"}}]}
        invalid_regex = {"id": "bad_regex", "headers": [{"subst": {"hf": "Server", "re": "[", "to": "x"}}]}
        pv_value = {"id": "pv", "headers": [{"add": {"hf": "Server", "value": "$var(x)"}}]}
        slash = {"id": "slash", "headers": [{"param": {"hf": "Server", "name": "p", "value": "a/b"}}]}
        subst_pv = {"id": "subst_pv", "headers": [{"subst": {"hf": "Server", "re": "x", "to": "$var(x)"}}]}
        unsafe_header_guard = {"id": "unsafe_guard", "when": {"has_header": 'X-Test") { exit(); #'}}
        for item, message in ((missing_reason, "reason"), (class_change, "2xx class"),
                              (invalid_regex, "invalid subst"), (pv_value, "'$'"),
                              (slash, "unescaped '/'"), (subst_pv, "subst.to cannot contain"),
                              (unsafe_header_guard, "valid header name")):
            self.assertTrue(any(message in error for error in self._lint(item)), item["id"])

    def test_empty_set_or_add_value_is_rejected(self):
        for operation in ("set", "add"):
            with self.subTest(operation=operation):
                errors = self._lint({"id": "empty_value", "headers": [{operation: {"hf": "X", "value": ""}}]})
                self.assertEqual(len(errors), 1)
                self.assertIn(f"{operation}.value cannot be empty", errors[0])

    def test_kamailio_unsafe_values_and_non_posix_regexes_are_rejected(self):
        cases = (
            ({"id": "brace", "headers": [{"param": {"hf": "Security-Server", "name": "ealg", "value": "a}b"}}]}, "param.value"),
            ({"id": "subst_brace", "headers": [{"subst": {"hf": "WWW-Authenticate", "re": "AKAv1}", "to": "x"}}]}, "subst.re"),
            ({"id": "noncapture", "headers": [{"subst": {"hf": "WWW-Authenticate", "re": "(?:AKAv1)-MD5", "to": "x"}}]}, "POSIX ERE"),
            ({"id": "digitclass", "headers": [{"subst": {"hf": "WWW-Authenticate", "re": r"AKAv\d-MD5", "to": "x"}}]}, "backslash escapes"),
        )
        for case, expected in cases:
            self.assertTrue(any(expected in error for error in self._lint(case)), case["id"])

    def test_uppercase_case_id_is_valid(self):
        self.assertEqual(self._lint({"id": "401_MD5_sms"}), [])

    def test_cancel_location_is_a_valid_case_reset(self):
        self.assertEqual(self._lint({"id": "ios_reset", "reset": "cancel_location"}), [])
        self.assertTrue(any("invalid reset" in error for error in self._lint({"id": "bad_reset", "reset": "detach"})))


if __name__ == "__main__":
    unittest.main()
