"""Running a downlink suite with the mutation applied at the eNB."""

import copy
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from dl_framework.lib import enb as real_enb
from dl_framework.lib import mutator, runner
from dl_framework.tests.test_runner_execution import ENV, XFRM, FakeDriver, FakeWatchdog, normal_null_esp_registration


class FakeEnb:
    """Stands in for the mutator container: records what the runner asked of it."""

    def __init__(self):
        self.started = []
        self.stopped = 0
        self.delivered = []
        self.log = ""

    def tap_path(self, pcap_path):
        return Path(pcap_path).with_suffix(".enb.pcap")

    def log_text(self, pcap_path):
        return self.log

    # Reading the log is a pure function of its text: use the real one, so what the runner makes
    # of a "case not applied" record is tested and not stubbed out.
    not_applied = staticmethod(real_enb.not_applied)

    def start(self, case, pcap_path, *, ran_container, pcscf_addresses, run=None, sleep=None):
        self.started.append({"case": copy.deepcopy(case), "pcap": Path(pcap_path),
                             "ran_container": ran_container, "pcscf": list(pcscf_addresses)})
        tap = self.tap_path(pcap_path)
        tap.parent.mkdir(parents=True, exist_ok=True)
        tap.touch()

    def stop(self, run=None):
        self.stopped += 1

    def send_message(self, sip, *, src, sport, dst, dport, transport="udp", reply_timeout_s=2, run=None):
        self.delivered.append({"sip": sip, "src": src, "sport": sport, "dst": dst, "dport": dport,
                               "transport": transport})
        return {"source": f"{src}:{sport}", "destination": f"{dst}:{dport}", "sent_at": 1.0,
                "ip_id": 4242, "transport": transport}


class TestEnbDownlink(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "repo"
        (self.root / "pcscf" / "route").mkdir(parents=True)
        (self.root / "pcscf" / "kamailio_pcscf.cfg").write_text(
            'modparam("ims_ipsec_pcscf", "ipsec_preferred_ealg", "null")\n', encoding="utf-8")
        (self.root / "pcscf" / "route" / "register.cfg").write_text("route[REGISTER] { exit; }\n", encoding="utf-8")
        (self.root / "pcscf" / "route" / "imseption_mutate.cfg").write_text(mutator.BASELINE, encoding="utf-8")
        (self.root / "pcscf" / "pcscf.cfg").write_text("listen=udp:127.0.0.1:5060\n", encoding="utf-8")
        (self.root / ".env").write_text("MCC=450\nMNC=08\nUE1_IMSI=450080000012345\n", encoding="utf-8")
        self.config = {
            "repo_root": self.root, "config_dir": self.root / "dl_framework" / "config",
            "pcscf_container": "pcscf-test", "icscf_container": "icscf-test", "mme_container": "mme-test",
            "containers": ["pcscf-test", "icscf-test"],
            "core_compose": self.root / "core.yaml", "enb_compose": self.root / "enb.yaml",
            "capture": {"iface": "any", "filter": "", "tool": "dumpcap"},
            "timeouts": {"core_ready_s": 0, "cx_ready_s": 0, "pcscf_warmup_s": 0, "enb_warmup_s": 0,
                         "register_wait_s": 0, "post_register_s": 0, "post_message_s": 0, "quiet_s": 0},
            "smsc_http_url": "http://127.0.0.1:7090",
            "mutate_at": "enb",
        }
        self.messages = normal_null_esp_registration()
        self.enb = FakeEnb()
        self.read_pcaps = []
        self.patches = [
            patch.object(runner, "enb", self.enb),
            patch.object(runner, "_device_config", return_value={"platform": "android", "reset_default": "none"}),
            patch.object(runner, "_env", return_value=ENV.copy()),
            patch.object(runner, "_driver", return_value=FakeDriver()),
            patch("dl_framework.lib.testbed.ran_container", return_value="srsenb-test"),
            patch("dl_framework.lib.testbed.pcscf_addresses", return_value=["10.45.0.1"]),
            patch("dl_framework.lib.testbed.prepare_plaintext_route",
                  return_value={"available": True, "upf_ip": "u", "target": "t", "pcscf_ip": "10.45.0.1"}),
            patch("dl_framework.lib.testbed.ensure_sudo"),
            patch("dl_framework.lib.testbed.wait_cx_peers"),
            patch("dl_framework.lib.testbed.wait_pcscf_listening"),
            patch("dl_framework.lib.testbed.pcscf_log", return_value=""),
            patch("dl_framework.lib.capture.start_capture", side_effect=self._start_capture),
            patch("dl_framework.lib.capture.stop_capture"),
            patch("dl_framework.lib.capture.XfrmWatchdog",
                  side_effect=lambda container, path, **kwargs: FakeWatchdog(path)),
            patch("dl_framework.lib.capture.stop_watchdog"),
            patch("dl_framework.lib.capture.wait_for_trigger", side_effect=self._read),
            patch("dl_framework.lib.capture.extract_sip", side_effect=self._read),
            patch("dl_framework.lib.capture.extract_esp_packets", return_value=[]),
            patch("dl_framework.lib.capture.pcap_markers",
                  return_value={"esp_observed": True, "attach_packet_observed": True}),
            patch("dl_framework.lib.capture.xfrm_snapshot", return_value=XFRM),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def _start_capture(self, iface, path, *args, **kwargs):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).touch()
        return object()

    def _read(self, pcap_path, *args, **kwargs):
        self.read_pcaps.append(Path(pcap_path))
        return copy.deepcopy(self.messages)

    def _run(self, *args, **kwargs):
        if args and list(args[0][:2]) == ["docker", "inspect"]:
            return SimpleNamespace(returncode=0, stdout="10.45.0.1", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def downlink(self, cases, name="run"):
        with patch.object(runner, "_load_cases", return_value=("fake", copy.deepcopy(cases))):
            return runner.run_downlink(self.config, "example_android", suite="fake.yaml",
                                       run_dir=self.root / name, force=True,
                                       run=self._run, popen=lambda *a, **k: None, sleep=lambda _: None)

    def test_the_case_goes_to_the_enb_and_the_pcscf_keeps_only_the_logging_include(self):
        self.downlink([{"id": "no_ipsec_register", "headers": [{"remove": {"hf": "Security-Server"}}]}])
        self.assertEqual(len(self.enb.started), 1)
        self.assertEqual(self.enb.started[0]["case"]["headers"], [{"remove": {"hf": "Security-Server"}}])
        self.assertEqual(self.enb.started[0]["ran_container"], "srsenb-test")
        self.assertEqual(self.enb.started[0]["pcscf"], ["10.45.0.1"])
        installed = (self.root / "pcscf" / "route" / "imseption_mutate.cfg").read_text(encoding="utf-8")
        self.assertNotIn("remove_hf", installed)

    def test_the_mutator_is_stopped_when_the_case_ends(self):
        self.downlink([{"id": "control"}])
        self.assertGreaterEqual(self.enb.stopped, 1)

    def test_the_ue_leg_is_read_from_the_enb_tap(self):
        output = self.downlink([{"id": "control"}])
        tap = output / "pcap" / "tc_0001.enb.pcap"
        self.assertIn(tap, self.read_pcaps)
        self.assertNotIn(output / "pcap" / "tc_0001.pcap", self.read_pcaps)

    def test_a_case_is_classified_from_what_the_ue_received(self):
        output = self.downlink([{"id": "no_ipsec_register", "headers": [{"remove": {"hf": "Security-Server"}}]}])
        result = json.loads((output / "all_cases.json").read_text(encoding="utf-8"))["cases"][0]
        self.assertEqual(result["classification"], "safe")  # the fixture re-registers over ESP

    def test_a_case_the_enb_could_not_apply_is_inconclusive_and_not_safe(self):
        # Without this the UE behaves normally, nothing is mutated, and the run records `safe`:
        # a probe that never happened would be read as a UE that withstood it.
        self.enb.log = "[imseption] ts=2.5 case not applied: the reply was not a whole SIP message (eNB)\n"
        output = self.downlink([{"id": "no_ipsec_register",
                                 "headers": [{"remove": {"hf": "Security-Server"}}]}])
        result = json.loads((output / "all_cases.json").read_text(encoding="utf-8"))["cases"][0]
        self.assertEqual(result["classification"], "inconclusive")
        self.assertEqual(result["analysis_status"]["inconclusive_reason"], "mutation_not_applied")
        self.assertIn("could not apply this case",
                      (output / "events.log").read_text(encoding="utf-8"))

    def test_a_packet_the_mutator_could_not_read_is_inconclusive_too(self):
        self.enb.log = "[imseption] ts=2.5 packet not handled, carried unchanged: IndexError: x (eNB)\n"
        output = self.downlink([{"id": "no_ipsec_register",
                                 "headers": [{"remove": {"hf": "Security-Server"}}]}])
        result = json.loads((output / "all_cases.json").read_text(encoding="utf-8"))["cases"][0]
        self.assertEqual(result["classification"], "inconclusive")

    def test_an_ordinary_enb_log_stays_conclusive(self):
        self.enb.log = "[imseption] ts=2.5 reply replaced status=401 call-id=call-one cseq=1 (eNB)\n"
        output = self.downlink([{"id": "no_ipsec_register",
                                 "headers": [{"remove": {"hf": "Security-Server"}}]}])
        result = json.loads((output / "all_cases.json").read_text(encoding="utf-8"))["cases"][0]
        self.assertNotEqual(result["classification"], "inconclusive")

    def test_the_enb_log_supersedes_the_pcscf_record_of_a_mutated_reply(self):
        self.enb.log = ("[imseption] ts=2.5 reply replaced status=420 call-id=null-call cseq=1 (eNB)\n")
        with patch("dl_framework.lib.testbed.pcscf_log",
                   return_value="[imseption] ts=2.0 reply status=401 call-id=null-call cseq=1\n"):
            output = self.downlink([{"id": "resp_420",
                                     "headers": [{"status": {"code": 420, "reason": "Bad Extension"}}]}])
        log = (output / "pcscf_log" / "tc_0001.log").read_text(encoding="utf-8")
        self.assertIn("reply status=401", log)  # the core-side record is kept as evidence
        merged = log + self.enb.log
        from dl_framework.lib.oracle import replies_from_pcscf_log
        self.assertEqual([record["status"] for record in replies_from_pcscf_log(merged)], [420])

    def test_a_withheld_reply_leaves_no_delivered_reply(self):
        from dl_framework.lib.oracle import replies_from_pcscf_log
        merged = ("[imseption] ts=2.0 reply status=401 call-id=null-call cseq=1\n"
                  "[imseption] ts=2.5 reply withheld status=401 call-id=null-call cseq=1 (eNB)\n")
        self.assertEqual(replies_from_pcscf_log(merged), [])

    def test_a_plaintext_message_is_delivered_by_the_enb(self):
        output = self.downlink([{"id": "sms", "flow": [{"send_message": {
            "from": "5060", "to": "port-c", "protected": False, "body": "probe"}}]}])
        self.assertEqual(len(self.enb.delivered), 1)
        sent = self.enb.delivered[0]
        self.assertEqual((sent["src"], sent["dst"], sent["dport"], sent["transport"]),
                         ("10.45.0.1", "10.45.0.2", 5062, "udp"))
        self.assertTrue(sent["sip"].startswith(b"MESSAGE sip:450080000012345@"))
        self.assertIn("SIP MESSAGE sent through plaintext UDP from the eNB",
                      (output / "events.log").read_text(encoding="utf-8"))

    def test_an_undelivered_message_is_inconclusive(self):
        # Nothing of that identity in the tap: the probe cannot be held against the UE.
        output = self.downlink([{"id": "sms", "flow": [{"send_message": {
            "from": "5060", "to": "port-c", "protected": False, "body": "probe"}}]}])
        result = json.loads((output / "all_cases.json").read_text(encoding="utf-8"))["cases"][0]
        self.assertFalse(result["analysis_status"]["message_injected_on_gtp"])
        self.assertEqual(result["classification"], "inconclusive")

    def test_a_delivered_message_is_seen_in_the_tap(self):
        delivered = dict(self.messages[-1])
        self.messages = self.messages + [{
            "method": "MESSAGE", "cseq": 1, "cseq_method": "MESSAGE", "call_id": "probe-call",
            "src": "10.45.0.1", "dst": "10.45.0.2", "dst_port": 5062, "headers": {}}]

        def deliver(sip, **kwargs):
            return {"source": "10.45.0.1:5060", "destination": "10.45.0.2:5062", "sent_at": 1.0,
                    "ip_id": 4242, "transport": "udp"}

        with patch.object(self.enb, "send_message", side_effect=deliver), \
             patch("dl_framework.lib.sender._sip_identity", return_value=("probe-call", 1)):
            output = self.downlink([{"id": "sms", "flow": [{"send_message": {
                "from": "5060", "to": "port-c", "protected": False, "body": "probe"}}]}])
        result = json.loads((output / "all_cases.json").read_text(encoding="utf-8"))["cases"][0]
        self.assertTrue(result["analysis_status"]["message_injected_on_gtp"])
        self.assertIn("observed to the UE from the eNB", (output / "events.log").read_text(encoding="utf-8"))


class TestMutatorContainer(unittest.TestCase):
    """The host side of the mutator, without docker: the commands it issues."""

    def commands(self, call):
        issued = []

        def run(command, **kwargs):
            issued.append(list(command))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        call(run)
        return issued

    def test_stop_lets_the_daemon_exit_before_removing_the_container(self):
        from dl_framework.lib import enb as enb_api
        issued = self.commands(lambda run: enb_api.stop(run=run))
        # `docker rm` has no timeout flag, and -f alone SIGKILLs: the iptables rules the daemon
        # installed in the RAN node's namespace would survive it.
        self.assertEqual(issued, [["docker", "stop", "-t", "5", enb_api.NAME],
                                  ["docker", "rm", "-f", enb_api.NAME]])

    def test_a_failed_start_says_why(self):
        from dl_framework.lib import enb as enb_api
        with tempfile.TemporaryDirectory() as temp:
            pcap = Path(temp) / "pcap" / "tc_0001.pcap"
            pcap.parent.mkdir(parents=True)
            with self.assertRaisesRegex(RuntimeError, "did not start: boom"):
                enb_api.start({}, pcap, ran_container="srsenb", pcscf_addresses=["10.0.0.1"],
                              run=lambda command, **kwargs: SimpleNamespace(
                                  returncode=0 if command[1] in ("stop", "rm") else 1,
                                  stdout="", stderr="boom"),
                              sleep=lambda _: None)

    def test_the_message_path_names_where_it_came_from(self):
        self.assertEqual(runner._message_path({}, "udp", True), "plaintext UDP from the eNB")
        self.assertEqual(runner._message_path({}, "tcp", True), "TCP from the eNB")
        self.assertEqual(runner._message_path({}, "udp", False), "raw UDP")
        self.assertEqual(runner._message_path({}, "tcp", False), "TCP from the P-CSCF")
        self.assertEqual(runner._message_path({"protected": True}, "udp", True), "SMSC")


class TestModeSelection(unittest.TestCase):
    def test_enb_is_the_default_and_pcscf_can_be_chosen(self):
        self.assertTrue(runner.mutates_at_enb({}))
        self.assertTrue(runner.mutates_at_enb({"mutate_at": "enb"}))
        self.assertFalse(runner.mutates_at_enb({"mutate_at": "pcscf"}))

    def test_the_pcscf_include_carries_no_case_in_enb_mode(self):
        case = {"id": "x", "headers": [{"remove": {"hf": "Security-Server"}}]}
        self.assertEqual(runner._snippet(case, None, True), mutator.BASELINE)
        self.assertIn("remove_hf", runner._snippet(case, None, False))

    def test_the_ue_leg_capture_follows_the_mode(self):
        self.assertEqual(runner._ue_leg_pcap(Path("a/tc_0001.pcap"), True), Path("a/tc_0001.enb.pcap"))
        self.assertEqual(runner._ue_leg_pcap(Path("a/tc_0001.pcap"), False), Path("a/tc_0001.pcap"))


if __name__ == "__main__":
    unittest.main()
