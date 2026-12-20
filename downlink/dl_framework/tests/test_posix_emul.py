"""Optional byte-for-byte comparison of rendered Kamailio routes with goldens."""

import unittest
from pathlib import Path
from unittest.mock import patch

from dl_framework.lib.cases import load_cases
from dl_framework.lib.mutator import render, resolve_case
from dl_framework.tests import posix_emul


ROOT = Path(__file__).resolve().parents[1]
with (ROOT / "tests" / "fixtures" / "sample_401.txt").open(encoding="utf-8", newline="") as sample_file:
    SAMPLE = sample_file.read()


class TestPosixEmulation(unittest.TestCase):
    def test_textops_primitives_use_instance_removal_and_value_assignment(self):
        message = posix_emul.Message(
            "SIP/2.0 401 Unauthorized\r\n"
            "WWW-Authenticate: Digest realm=ims, nonce=old, algorithm=AKAv1-MD5\r\n"
            "Security-Server: ipsec-3gpp\r\n"
            "WWW-Authenticate: Digest realm=other\r\n\r\n"
        )
        self.assertEqual(message.remove("WWW-Authenticate"), 1)
        self.assertEqual(len([h for h in message.headers if h[0].lower() == "www-authenticate"]), 2)
        self.assertEqual(message.append("WWW-Authenticate", "Digest realm=new"), 1)
        self.assertEqual(message.apply_changes(), 1)
        self.assertEqual(message.get("WWW-Authenticate"), "Digest realm=new")
        self.assertEqual(message.remove("WWW-Authenticate"), 1)
        self.assertEqual(message.apply_changes(), 1)
        self.assertEqual(message.remove("WWW-Authenticate"), -1)

        values = posix_emul.Message(
            "SIP/2.0 401 Unauthorized\r\n"
            "WWW-Authenticate: Digest realm=ims, nonce=old, algorithm=AKAv1-MD5\r\n\r\n"
        )
        self.assertEqual(values.assign_value("WWW-Authenticate", "Digest realm=new", 1), 1)
        self.assertEqual(values.get("WWW-Authenticate"), "Digest realm=new, nonce=old, algorithm=AKAv1-MD5")

    def test_append_emits_a_header_with_an_empty_value(self):
        message = posix_emul.Message("SIP/2.0 401 Unauthorized\r\n\r\n")
        self.assertEqual(message.append("Security-Server", ""), 1)
        self.assertEqual(message.apply_changes(), 1)
        self.assertEqual(message.wire(), b"SIP/2.0 401 Unauthorized\r\nSecurity-Server: \r\n\r\n")

    def test_kamailio_emulation_matches_all_handwritten_header_goldens(self):
        if not posix_emul.libc_available():
            self.skipTest(f"optional POSIX emulation unavailable: {posix_emul.LIBC_ERROR}")
        matched = 0
        for suite in ("minimum.yaml", "sms.yaml"):
            cases, errors = load_cases(ROOT / "suites" / suite)
            self.assertEqual(errors, [], suite)
            for raw_case in cases:
                if not raw_case.get("headers"):
                    continue
                with patch("dl_framework.lib.mutator.secrets.token_bytes", return_value=bytes(range(32))):
                    case = resolve_case(raw_case)
                rendered = render(case)
                actual = posix_emul.run_route(rendered, posix_emul.Message(SAMPLE)).wire()
                golden = (ROOT / "tests" / "golden" / f"{case['id']}.401.txt").read_bytes()
                with self.subTest(case=case["id"]):
                    self.assertEqual(actual, golden)
                matched += 1
        self.assertEqual(matched, 20)


if __name__ == "__main__":
    unittest.main()
