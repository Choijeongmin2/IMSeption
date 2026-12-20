import tempfile
import unittest
from pathlib import Path

from dl_framework.lib import report


class TestSortedResults(unittest.TestCase):
    def test_cases_are_linked_under_the_outcome_the_oracle_gave(self):
        with tempfile.TemporaryDirectory() as temporary:
            run_dir = Path(temporary)
            for folder, name in (("pcap", "tc_0001.pcap"), ("pcap", "tc_0001_recovery.pcap"),
                                 ("cases", "tc_0001.yaml"), ("xfrm", "tc_0001.xfrm.txt"),
                                 ("pcap", "tc_0002.pcap"), ("pcap", "tc_0010.pcap")):
                (run_dir / folder).mkdir(exist_ok=True)
                (run_dir / folder / name).write_text(name)
            cases = {"cases": [
                {"tc_id": "tc_0001", "case_id": "ipsec_null_sha1", "classification": "weak"},
                {"tc_id": "tc_0002", "case_id": "200_before_401", "classification": "vulnerable"},
            ]}
            report.sort_results(run_dir, cases)
            self.assertEqual(sorted(item.name for item in (run_dir / "result").iterdir()),
                             ["inconclusive", "policy_weakness", "safe", "vulnerability"])
            linked = run_dir / "result" / "policy_weakness" / "tc_0001_ipsec_null_sha1"
            self.assertEqual(sorted(item.name for item in linked.iterdir()),
                             ["tc_0001.pcap", "tc_0001.xfrm.txt", "tc_0001.yaml", "tc_0001_recovery.pcap"])
            self.assertEqual((linked / "tc_0001.pcap").read_text(), "tc_0001.pcap")
            # A re-classification moves the case: the folder is rebuilt, not added to.
            cases["cases"][0]["classification"] = "safe"
            report.sort_results(run_dir, cases)
            self.assertFalse(linked.exists())
            self.assertTrue((run_dir / "result" / "safe" / "tc_0001_ipsec_null_sha1" / "tc_0001.pcap").exists())


if __name__ == "__main__":
    unittest.main()
