from types import SimpleNamespace
import unittest
from unittest.mock import patch
from pathlib import Path

from dl_framework.lib.runner import _begin_case, _flush_attempts, _last_logged_port, _smsc_numbers, sanity_ok
from dl_framework.lib.oracle import latest_security_client


class FakeCapture:
    def __init__(self, events):
        self.events = events

    def start_capture(self, *args, **kwargs):
        self.events.append("capture-start")
        return object()

    class Watchdog:
        def __init__(self, events):
            self.events = events

        def start(self):
            self.events.append("xfrm-watchdog-start")
            return self

    def xfrm_flush(self, container, run=None):
        self.events.append("xfrm-flush")

    def evidence_from(self, pcap_path, epoch):
        self.events.append("evidence-from")

    def XfrmWatchdog(self, container, path, run=None):
        return self.Watchdog(self.events)

    def stop_capture(self, proc):
        self.events.append("capture-stop")

    def stop_watchdog(self, watchdog):
        self.events.append("xfrm-watchdog-stop")


class FakeUE:
    def __init__(self, events, fail_reset=False):
        self.events = events
        self.fail_reset = fail_reset

    def capture_log(self, path):
        self.events.append("ue-log-start")
        return object()

    def reset(self, mode, **kwargs):
        self.events.append("ue-reset")
        if self.fail_reset:
            raise RuntimeError("reset failed")

    def stop_log(self, proc):
        self.events.append("ue-log-stop")


class FakeMutator:
    def __init__(self, events):
        self.events = events

    def fingerprint(self, case, baseline, snippet_text=None):
        self.events.append("fingerprint")
        return "resolved-fingerprint"

    def install(self, case, root, backup, **kwargs):
        self.events.append("mutation-install")
        return {"snippet_text": "route[IMSEPTION_MUTATE] { xlog(\"test\"); }"}


class FakeTestbed:
    def __init__(self, events):
        self.events = events

    def wait_cx_peers(self, *args, **kwargs):
        self.events.append("pcscf-ready")

    def wait_pcscf_listening(self, *args, **kwargs):
        self.events.append("pcscf-listening")


class TestRunnerOrdering(unittest.TestCase):
    def test_counter_flush_resets_attempts_and_request_identity(self):
        calls = []

        def fake_run(args, **kwargs):
            calls.append(args)
            return type("Result", (), {"returncode": 0})()

        _flush_attempts({"pcscf_container": "p-test"}, fake_run, sleep=lambda _: None)
        self.assertEqual(calls, [
            ["docker", "exec", "p-test", "kamcmd", "htable.flush", "imseption_attempts"],
            ["docker", "exec", "p-test", "kamcmd", "htable.flush", "imseption_last_register"],
        ])

    def test_counter_flush_retries_before_restarting_pcscf(self):
        results = iter([1, 1, 0, 0])

        def fake_run(args, **kwargs):
            return type("Result", (), {"returncode": next(results)})()

        with patch("dl_framework.lib.testbed.restart_pcscf") as restart:
            _flush_attempts({"pcscf_container": "p-test"}, fake_run, sleep=lambda _: None)
        restart.assert_not_called()

        with patch("dl_framework.lib.testbed.restart_pcscf") as restart:
            _flush_attempts({"pcscf_container": "p-test"},
                            lambda args, **kwargs: type("Result", (), {"returncode": 1})(), sleep=lambda _: None)
        restart.assert_called_once()

    def test_smsc_uses_external_originator_and_ue_msisdn(self):
        self.assertEqual(_smsc_numbers({"UE1_MSISDN": "55501"}, "450080000012345"), ("10000", "55501"))
        self.assertEqual(_smsc_numbers({"SMSC_FROM_MSISDN": "55599", "UE1_MSISDN": "55501"},
                                       "450080000012345"), ("55599", "55501"))

    def test_sms_ports_follow_latest_security_client_after_resync(self):
        messages = [
            {"method": "REGISTER", "cseq": 1, "cseq_method": "REGISTER", "call_id": "sms-call",
             "src": "192.0.2.10", "dst": "192.0.2.20", "time": 1.0,
             "headers": {"Security-Client": "ipsec-3gpp; port-c=6601; port-s=6600"}},
            {"status": 401, "cseq": 1, "cseq_method": "REGISTER", "call_id": "sms-call",
             "src": "192.0.2.20", "dst": "192.0.2.10", "time": 2.0, "headers": {}},
            {"method": "REGISTER", "cseq": 2, "cseq_method": "REGISTER", "call_id": "sms-call",
             "src": "192.0.2.10", "dst": "192.0.2.20", "time": 3.0,
             "headers": {"Security-Client": "ipsec-3gpp; port-c=6602; port-s=6600",
                         "Authorization": 'Digest response="x", auts="y"'}},
            {"status": 401, "cseq": 2, "cseq_method": "REGISTER", "call_id": "sms-call",
             "src": "192.0.2.20", "dst": "192.0.2.10", "time": 4.0, "headers": {}},
            {"method": "REGISTER", "cseq": 3, "cseq_method": "REGISTER", "call_id": "sms-call",
             "src": "192.0.2.10", "dst": "192.0.2.20", "time": 5.0,
             "headers": {"Security-Verify": "ipsec-3gpp"}},
        ]
        client = latest_security_client(messages, ue_ip="192.0.2.10")
        self.assertIn("port-c=6602", client)
        self.assertEqual(_last_logged_port("port-c=6601\nport-c=6602", "port-c"), 6602)

    def test_capture_starts_before_counter_flush_and_ue_reset(self):
        events = []
        capture_api = FakeCapture(events)
        config = {
            "repo_root": "/repo", "pcscf_container": "p-test", "icscf_container": "i-test",
            "capture": {"iface": "any", "filter": "", "tool": "dumpcap"},
            "timeouts": {"cx_ready_s": 10, "pcscf_warmup_s": 0}, "mutate_at": "pcscf",
        }
        result = _begin_case(
            {"id": "case", "reset": "airplane"}, config=config, backup_dir=Path("backup"),
            baseline_params={"ipsec_preferred_ealg": "null", "ipsec_preferred_alg": None},
            previous_fingerprint=None, driver=FakeUE(events), pcap_path=Path("tc.pcap"),
            xfrm_path=Path("tc.xfrm"), device_path=Path("tc.device"), run=lambda *args, **kwargs: None,
            popen=lambda *args, **kwargs: None, sleep=lambda seconds: None,
            capture_api=capture_api, mutator_api=FakeMutator(events), testbed_api=FakeTestbed(events),
            flush_attempts_fn=lambda *args: events.append("counter-flush"),
        )
        self.assertEqual(result[0], "resolved-fingerprint")
        self.assertLess(events.index("mutation-install"), events.index("capture-start"))
        self.assertLess(events.index("pcscf-ready"), events.index("capture-start"))
        self.assertLess(events.index("capture-start"), events.index("counter-flush"))
        self.assertLess(events.index("counter-flush"), events.index("ue-reset"))
        self.assertLess(events.index("pcscf-listening"), events.index("ue-reset"))
        self.assertLess(events.index("ue-reset"), events.index("capture-stop") if "capture-stop" in events else len(events))

    def test_reset_failure_stops_capture_watchdog_and_device_log(self):
        events = []
        config = {
            "repo_root": "/repo", "pcscf_container": "p-test", "icscf_container": "i-test",
            "capture": {"iface": "any", "filter": "", "tool": "dumpcap"},
            "timeouts": {"cx_ready_s": 10, "pcscf_warmup_s": 0}, "mutate_at": "pcscf",
        }
        with self.assertRaisesRegex(RuntimeError, "reset failed"):
            _begin_case(
                {"id": "case", "reset": "airplane"}, config=config, backup_dir=Path("backup"),
                baseline_params={"ipsec_preferred_ealg": "null", "ipsec_preferred_alg": None},
                previous_fingerprint="resolved-fingerprint", driver=FakeUE(events, fail_reset=True),
                pcap_path=Path("tc.pcap"), xfrm_path=Path("tc.xfrm"), device_path=Path("tc.device"),
                run=lambda *args, **kwargs: None, popen=lambda *args, **kwargs: None, sleep=lambda _: None,
                capture_api=FakeCapture(events), mutator_api=FakeMutator(events), testbed_api=FakeTestbed(events),
                flush_attempts_fn=lambda *args: events.append("counter-flush"),
            )
        self.assertLess(events.index("capture-start"), events.index("counter-flush"))
        self.assertLess(events.index("counter-flush"), events.index("ue-reset"))
        self.assertIn("capture-stop", events)
        self.assertIn("xfrm-watchdog-stop", events)
        self.assertIn("ue-log-stop", events)



class WaitCompleteTests(unittest.TestCase):
    def test_zero_grace_returns_at_the_unauthenticated_200(self):
        from dl_framework.lib import runner
        messages = [
            {"method": "REGISTER", "cseq": 1, "cseq_method": "REGISTER", "call_id": "c", "src": "192.168.101.3",
             "dst": "172.22.0.21", "headers": {"Security-Client": "ipsec-3gpp; ealg=aes-cbc"}},
            {"status": 200, "cseq": 1, "cseq_method": "REGISTER", "call_id": "c", "src": "172.22.0.21",
             "dst": "192.168.101.3", "headers": {}},
        ]
        sleeps = []
        with patch("dl_framework.lib.runner.capture.extract_sip", return_value=messages):
            runner._wait_complete("x.pcap", messages, 10, sleep=sleeps.append, ue_ip="192.168.101.3",
                                  registered_grace_s=0)
        self.assertEqual(sleeps, [])
        with patch("dl_framework.lib.runner.capture.extract_sip", return_value=messages), \
                patch("dl_framework.lib.runner.time.monotonic", side_effect=[0, 0, 0, 1, 1, 2.5, 2.5, 2.5]):
            runner._wait_complete("x.pcap", messages, 10, sleep=sleeps.append, ue_ip="192.168.101.3")
        self.assertTrue(sleeps)

class SanityGateTests(unittest.TestCase):
    def test_a_record_gates_downlink_on_its_registration_checks_not_on_the_comparison(self):
        self.assertTrue(sanity_ok({"verdict": "DIFFERENT", "ok": True}))
        self.assertFalse(sanity_ok({"verdict": "INCOMPLETE", "ok": False}))

    def test_records_from_before_the_same_different_wording_still_gate(self):
        self.assertTrue(sanity_ok({"verdict": "PASS"}))
        self.assertFalse(sanity_ok({"verdict": "FAIL"}))

class ImsBearerReleaseTests(unittest.TestCase):
    LOG = ("12/10 17:49:45.906: [mme] INFO: Removed Session: UE IMSI:[262020000023530] APN:[ims] (../src/mme/mme-sm.c:498)\n"
           "12/10 17:49:59.093: [mme] INFO: Removed Session: UE IMSI:[262020000023530] APN:[internet] (x)\n")

    def _released(self, imsi, log, offset=10):
        from dl_framework.lib import runner
        run = lambda *args, **kwargs: SimpleNamespace(stdout=log, stderr="", returncode=0)
        return runner._ue_released_ims_bearer({"mme_container": "mme"}, offset, imsi, run)

    def test_only_this_ues_ims_session_counts(self):
        self.assertTrue(self._released("262020000023530", self.LOG))
        self.assertFalse(self._released("262020000099999", self.LOG))
        self.assertFalse(self._released("262020000023530", self.LOG.splitlines()[1]))
        self.assertFalse(self._released("262020000023530", self.LOG, offset=None))


if __name__ == "__main__":
    unittest.main()
