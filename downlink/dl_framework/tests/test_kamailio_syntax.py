import os
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from dl_framework.lib.kamailio import check_cases
from dl_framework.lib.cases import load_cases


class TestKamailioSyntax(unittest.TestCase):
    def test_baseline_and_builtin_cases_parse_in_kamailio(self):
        if os.environ.get("IMSEPTION_KAMAILIO_CHECK") != "1":
            self.skipTest("set IMSEPTION_KAMAILIO_CHECK=1 to run one-off docker_kamailio -c checks")
        cases = []
        for suite in ("minimum.yaml", "sms.yaml"):
            loaded, errors = load_cases(Path(__file__).resolve().parents[1] / "suites" / suite)
            self.assertEqual(errors, [], suite)
            cases.extend(loaded)
        root = Path(__file__).resolve().parents[2]
        errors = check_cases(cases, root)
        if errors is None:
            self.skipTest("docker_kamailio image is unavailable; skipped Kamailio syntax checks")
        self.assertEqual(errors, [])

    def test_minimum_and_sms_groups_parse_in_kamailio(self):
        if os.environ.get("IMSEPTION_KAMAILIO_CHECK") != "1":
            self.skipTest("set IMSEPTION_KAMAILIO_CHECK=1 to run one-off docker_kamailio -c checks")
        minimum, errors = load_cases(Path(__file__).resolve().parents[1] / "suites" / "minimum.yaml")
        self.assertEqual(errors, [])
        sms, errors = load_cases(Path(__file__).resolve().parents[1] / "suites" / "sms.yaml")
        self.assertEqual(errors, [])
        root = Path(__file__).resolve().parents[2]
        for cases in (minimum, sms):
            errors = check_cases(cases, root, grouped=True)
            if errors is None:
                self.skipTest("docker_kamailio image is unavailable; skipped Kamailio syntax checks")
            self.assertEqual(errors, [])

    def test_stderr_error_fails_even_with_zero_exit_status(self):
        root = Path(__file__).resolve().parents[2]

        def fake_run(command, **kwargs):
            return SimpleNamespace(returncode=0, stdout="config file ok", stderr='ERROR: error searching pvar "ctx"')

        with patch("dl_framework.lib.kamailio.image_available", return_value=True):
            errors = check_cases([], root, run=fake_run)
        self.assertTrue(any('ERROR: error searching pvar "ctx"' in error for error in errors))

    def test_bad_pv_is_rejected_by_one_off_kamailio_check(self):
        if os.environ.get("IMSEPTION_KAMAILIO_CHECK") != "1":
            self.skipTest("set IMSEPTION_KAMAILIO_CHECK=1 to run the throwaway invalid-PV snippet")
        root = Path(__file__).resolve().parents[2]
        bad_case = {"id": "invalid_pv_ctx", "headers": [
            {"subst": {"hf": "WWW-Authenticate", "re": "x", "to": "$ctx"}},
        ]}
        errors = check_cases([bad_case], root)
        if errors is None:
            self.skipTest("docker_kamailio image is unavailable; skipped invalid-PV check")
        self.assertTrue(any("invalid_pv_ctx" in error and "ERROR" in error for error in errors), errors)


if __name__ == "__main__":
    unittest.main()
