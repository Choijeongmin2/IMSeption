"""Re-classifying a finished eNB-mode run reads the eNB-side evidence."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dl_framework.lib import runner
from dl_framework.tests.test_runner_execution import normal_null_esp_registration


class TestAnalyzeEnbRun(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.run_dir = Path(self.temp.name) / "run"
        for folder in ("pcap", "cases", "pcscf_log", "enb_log", "xfrm", "device_log"):
            (self.run_dir / folder).mkdir(parents=True)
        (self.run_dir / "cases" / "tc_0001.yaml").write_text(
            "id: resp_420\nheaders:\n- status:\n    code: 420\n    reason: Bad Extension\n", encoding="utf-8")
        (self.run_dir / "pcscf_log" / "tc_0001.log").write_text(
            "[imseption] ts=2.0 reply status=401 call-id=null-call cseq=1\n", encoding="utf-8")
        (self.run_dir / "enb_log" / "tc_0001.log").write_text(
            "[imseption] ts=2.5 reply replaced status=420 call-id=null-call cseq=1 (eNB)\n", encoding="utf-8")
        (self.run_dir / "all_cases.json").write_text(json.dumps({
            "UE": "example_android", "mode": "minimum", "rat": "lte",
            "cases": [{"tc_id": "tc_0001", "case_id": "resp_420", "pcap": "pcap/tc_0001.pcap",
                       "tested_parameter": {"id": "resp_420"}, "analysis_status": {},
                       "classification": "inconclusive"}],
        }), encoding="utf-8")

    def analyze(self, read):
        with patch("dl_framework.lib.capture.extract_sip", side_effect=lambda *a, **k: read(a[0])), \
             patch("dl_framework.lib.capture.pcap_markers", return_value={"esp_observed": False}), \
             patch("dl_framework.lib.capture.extract_gtp_sip", return_value=[]):
            return runner.analyze_run(self.run_dir)

    def test_without_a_tap_the_core_side_capture_is_read(self):
        (self.run_dir / "pcap" / "tc_0001.pcap").touch()
        seen = []
        self.analyze(lambda path: seen.append(Path(path)) or normal_null_esp_registration())
        self.assertEqual(seen, [self.run_dir / "pcap" / "tc_0001.pcap"])

    def test_a_tap_beside_the_capture_is_read_instead(self):
        (self.run_dir / "pcap" / "tc_0001.pcap").touch()
        (self.run_dir / "pcap" / "tc_0001.enb.pcap").touch()
        seen = []
        self.analyze(lambda path: seen.append(Path(path)) or normal_null_esp_registration())
        self.assertEqual(seen, [self.run_dir / "pcap" / "tc_0001.enb.pcap"])

    def test_the_enb_log_is_part_of_the_record_the_oracle_reads(self):
        (self.run_dir / "pcap" / "tc_0001.pcap").touch()
        (self.run_dir / "pcap" / "tc_0001.enb.pcap").touch()
        with patch.object(runner.oracle, "analyze", wraps=runner.oracle.analyze) as analyze:
            self.analyze(lambda path: normal_null_esp_registration())
        log = analyze.call_args[0][3]
        self.assertIn("reply replaced status=420", log)
        self.assertEqual([record["status"] for record in runner.oracle.replies_from_pcscf_log(log)], [420])


if __name__ == "__main__":
    unittest.main()
