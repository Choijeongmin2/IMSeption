"""A case's evidence starts when its UE leaves the network, not when the capture starts."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dl_framework.lib import capture
from dl_framework.lib.ue.android import Android


class TestEvidenceWindow(unittest.TestCase):
    def test_messages_before_the_reset_are_left_out(self):
        messages = [{"method": "REGISTER", "time": "100.4", "cseq": "2 REGISTER"},
                    {"method": "REGISTER", "time": "104.6", "cseq": "1 REGISTER"},
                    {"marker": "register_trigger_log"}]
        self.assertEqual(capture._since_reset("a.pcap", messages), messages)
        capture.evidence_from("a.pcap", 103.0)
        try:
            self.assertEqual([item.get("cseq") for item in capture._since_reset("a.pcap", messages)],
                             ["1 REGISTER", None])
            self.assertEqual(capture._since_reset("other.pcap", messages), messages)
        finally:
            capture._EVIDENCE_FROM.clear()

    def test_trim_replaces_the_capture_and_ends_the_filter(self):
        with tempfile.TemporaryDirectory() as temporary:
            pcap = Path(temporary) / "tc.pcap"
            pcap.write_text("full")
            capture.evidence_from(pcap, 103.0)

            def editcap(args, **kwargs):
                self.assertEqual(args[:3], ["editcap", "-A", "103.000000"])
                Path(args[4]).write_text("trimmed")

            self.assertTrue(capture.trim_before(pcap, 103.0, run=editcap))
            self.assertEqual(pcap.read_text(), "trimmed")
            self.assertNotIn(str(pcap), capture._EVIDENCE_FROM)

    def test_a_failed_trim_keeps_the_capture_and_the_filter(self):
        with tempfile.TemporaryDirectory() as temporary:
            pcap = Path(temporary) / "tc.pcap"
            pcap.write_text("full")
            capture.evidence_from(pcap, 103.0)

            def editcap(args, **kwargs):
                raise FileNotFoundError("editcap")

            try:
                self.assertFalse(capture.trim_before(pcap, 103.0, run=editcap))
                self.assertEqual(pcap.read_text(), "full")
                self.assertIn(str(pcap), capture._EVIDENCE_FROM)
            finally:
                capture._EVIDENCE_FROM.clear()

    def test_android_reports_the_moment_airplane_mode_is_on(self):
        events = []
        ue = Android.__new__(Android)
        ue.sleep = lambda seconds: events.append(f"sleep {seconds}")
        ue._adb = lambda *args: events.append(" ".join(args[-2:]))
        ue.on_offline = lambda: events.append("offline")
        ue.reset("airplane")
        self.assertEqual(events[1:], ["airplane-mode enable", "offline", "sleep 3", "airplane-mode disable"])


if __name__ == "__main__":
    unittest.main()
