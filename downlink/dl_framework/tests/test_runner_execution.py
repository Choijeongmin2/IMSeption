import copy
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from dl_framework.lib import mutator, runner
from dl_framework.lib.cases import load_suite


ROOT = Path(__file__).resolve().parents[1]
XFRM = (ROOT / "tests" / "fixtures" / "xfrm_real.txt").read_text(encoding="utf-8")
ENV = {"MCC": "450", "MNC": "08", "UE1_IMSI": "450080000012345", "UE1_MSISDN": "01234"}


def normal_null_esp_registration():
    return [
        {"method": "REGISTER", "cseq": 1, "cseq_method": "REGISTER", "call_id": "null-call",
         "from": "<sip:450080000012345@ims.example>", "src": "10.45.0.2", "src_port": 5062,
         "headers": {"Security-Client": "ipsec-3gpp; ealg=null; alg=hmac-sha-1-96; port-c=5062; port-s=5063",
                     "Require": "sec-agree"}},
        {"status": 401, "cseq": 1, "cseq_method": "REGISTER", "call_id": "null-call",
         "src": "10.45.0.1", "dst": "10.45.0.2",
         "headers": {"WWW-Authenticate": 'Digest realm="ims", nonce="n", algorithm=AKAv1-MD5',
                     "Security-Server": "ipsec-3gpp; ealg=null; alg=hmac-sha-1-96"}},
        {"method": "REGISTER", "cseq": 2, "cseq_method": "REGISTER", "call_id": "null-call",
         "from": "<sip:450080000012345@ims.example>", "src": "10.45.0.2", "src_port": 5062,
         "via_esp": True,
         "headers": {"Authorization": 'Digest username="u", response="digest", algorithm=AKAv1-MD5',
                     "Security-Verify": "ipsec-3gpp; spi-c=12346; spi-s=1111; ealg=null; alg=hmac-sha-1-96"}},
        {"status": 200, "cseq": 2, "cseq_method": "REGISTER", "call_id": "null-call",
         "src": "10.45.0.1", "dst": "10.45.0.2", "headers": {}},
    ]


class FakeDriver:
    def __init__(self, wifi_values=None, provenance=None, prompt=None):
        self.wifi_values = list(wifi_values or [])
        self.prompt = prompt or (lambda _: None)
        self.provenance_values = provenance or {
            "platform": "android", "model": "Test Android", "os_version": None,
            "os_build": "test/fingerprint", "carrier_bundle": None,
        }

    def capture_log(self, path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).touch()
        return object()

    def stop_log(self, proc):
        pass

    def reset(self, *args, **kwargs):
        pass

    def provenance(self):
        return dict(self.provenance_values)

    def wifi_on(self):
        return self.wifi_values.pop(0) if self.wifi_values else False


class FakeWatchdog:
    def __init__(self, path):
        self.path = Path(path)

    def start(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(XFRM, encoding="utf-8")
        return self

    def stop(self):
        pass


class TestRunnerExecution(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "repo"
        (self.root / "pcscf" / "route").mkdir(parents=True)
        (self.root / "pcscf" / "kamailio_pcscf.cfg").write_text(
            'modparam("ims_ipsec_pcscf", "ipsec_preferred_ealg", "null")\n', encoding="utf-8")
        (self.root / "pcscf" / "route" / "register.cfg").write_text("route[REGISTER] { exit; }\n", encoding="utf-8")
        (self.root / "pcscf" / "route" / "imseption_mutate.cfg").write_text(mutator.BASELINE, encoding="utf-8")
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
            # These exercise the P-CSCF-side mutation path; eNB mode is in test_enb_runner.py.
            "mutate_at": "pcscf",
        }
        self.messages = normal_null_esp_registration()
        self.log = (
            '[imseption] REGISTER attempt=1 source=10.45.0.2 port=5062 call-id=null-call cseq=1 '
            '| Security-Client=ipsec-3gpp; ealg=null; alg=hmac-sha-1-96; port-c=5062; port-s=5063 '
            '| Security-Verify=<null> | Authorization=<null>\n'
            '[imseption] REGISTER attempt=2 source=10.45.0.2 port=5062 call-id=null-call cseq=2 '
            '| Security-Client=<null> | Security-Verify=ipsec-3gpp; ealg=null; alg=hmac-sha-1-96 '
            '| Authorization=Digest response="digest"\n'
            '[imseption] reply status=401 call-id=null-call cseq=1\n'
            '[imseption] reply status=200 call-id=null-call cseq=2\n'
        )
        self.patches = [
            patch.object(runner, "_device_config", return_value={"platform": "android", "reset_default": "none"}),
            patch.object(runner, "_env", return_value=ENV.copy()),
            patch.object(runner, "_driver", return_value=FakeDriver()),
            patch("dl_framework.lib.testbed.prepare_host", return_value=[]),
            patch("dl_framework.lib.testbed.compose_up"),
            patch("dl_framework.lib.testbed.wait_core"),
            patch("dl_framework.lib.testbed.wait_cx_peers"),
            patch("dl_framework.lib.testbed.wait_pcscf_listening"),
            patch("dl_framework.lib.testbed.restart_pcscf"),
            patch("dl_framework.lib.testbed.pcscf_log", return_value=self.log),
            patch("dl_framework.lib.capture.start_capture", side_effect=self._start_capture),
            patch("dl_framework.lib.capture.stop_capture"),
            patch("dl_framework.lib.capture.XfrmWatchdog", side_effect=lambda container, path, **kwargs: FakeWatchdog(path)),
            patch("dl_framework.lib.capture.stop_watchdog"),
            patch("dl_framework.lib.capture.wait_for_trigger", side_effect=lambda *args, **kwargs: copy.deepcopy(self.messages)),
            patch("dl_framework.lib.capture.extract_sip", side_effect=lambda *args, **kwargs: copy.deepcopy(self.messages)),
            patch("dl_framework.lib.capture.pcap_markers", return_value={"esp_observed": True, "attach_packet_observed": True}),
            patch("dl_framework.lib.capture.xfrm_snapshot", return_value=XFRM),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def _start_capture(self, iface, path, *args, **kwargs):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).touch()
        return object()

    def _run(self, *args, **kwargs):
        if args and list(args[0][:2]) == ["docker", "inspect"]:
            # The P-CSCF container's addresses, one per family.
            return SimpleNamespace(returncode=0, stdout="172.22.0.21 fd00:172:22::1:21", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def test_sanity_passes_and_null_esp_no_ipsec_case_is_safe(self):
        sanity_dir = self.root / "sanity-run"
        sanity = runner.run_sanity(self.config, "example_android", run_dir=sanity_dir,
                                   run=self._run, sleep=lambda _: None)
        # The example handset has no firmware profile to compare with, so the registration
        # flow is complete (`ok`) but the comparison itself is UNKNOWN.
        self.assertEqual((sanity["verdict"], sanity["ok"]), ("UNKNOWN", True))
        self.assertEqual(sanity["device_provenance"]["platform"], "android")
        saved = json.loads((sanity_dir / "sanity.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["device_provenance"]["os_build"], "test/fingerprint")
        self.assertEqual((sanity_dir / "pcscf_log" / "sanity.log").read_text(encoding="utf-8"), self.log)
        manifest = self.root / "dl_framework" / "runs" / ".pcscf_backup" / "manifest.json"
        self.assertFalse(json.loads(manifest.read_text(encoding="utf-8"))["active"])
        events = (sanity_dir / "events.log").read_text(encoding="utf-8")
        for step in ("[1/6]", "[2/6]", "[3/6]", "[4/6]", "[5/6]", "[6/6]", "OK       final_200_ok"):
            self.assertIn(step, events)

    def test_sanity_authenticates_sudo_before_host_preparation(self):
        order = []
        with patch("dl_framework.lib.testbed.ensure_sudo", side_effect=lambda **k: order.append("sudo")), \
             patch("dl_framework.lib.testbed.prepare_host", side_effect=lambda **k: order.append("prep") or []):
            runner.run_sanity(self.config, "example_android", run_dir=self.root / "sudo-run",
                              run=self._run, sleep=lambda _: None)
        self.assertEqual(order, ["sudo", "prep"])

    def test_sanity_records_wifi_on_and_names_samsung_auto_wifi_setting(self):
        driver = FakeDriver([True, False])
        with patch.object(runner, "_driver", return_value=driver):
            sanity = runner.run_sanity(self.config, "example_android", run_dir=self.root / "wifi-run",
                                       run=self._run, sleep=lambda _: None)
        self.assertTrue(sanity["facts"]["wifi_on_during_run"])
        events = (self.root / "wifi-run" / "events.log").read_text(encoding="utf-8")
        self.assertIn('Samsung "Turn on Wi-Fi automatically"', events)

    def test_ios_provenance_is_written_to_sanity_and_all_cases(self):
        provenance = {"platform": "ios", "model": "iPhone15,2", "os_version": "17.6",
                      "os_build": "21G80", "carrier_bundle": "Carrier 60.0"}
        device = {"platform": "ios", "reset_default": "none", "recovery_registration": "never",
                  "backoff_markers": []}
        driver = FakeDriver(provenance=provenance)
        with patch.object(runner, "_device_config", return_value=device), \
                patch.object(runner, "_driver", return_value=driver):
            sanity_dir = self.root / "ios-sanity"
            sanity = runner.run_sanity(self.config, "example_ios", run_dir=sanity_dir,
                                       run=self._run, sleep=lambda _: None)
        self.assertEqual(sanity["device_provenance"], provenance)
        self.assertEqual(json.loads((sanity_dir / "sanity.json").read_text(encoding="utf-8"))["device_provenance"], provenance)

        with patch.object(runner, "_device_config", return_value=device), \
                patch.object(runner, "_driver", return_value=driver), \
                patch.object(runner, "_load_cases", return_value=("fake", [{"id": "control"}])):
            output = runner.run_downlink(self.config, "example_ios", suite="fake.yaml",
                                         run_dir=self.root / "ios-downlink", no_group=True,
                                         force=True, run=self._run, sleep=lambda _: None)
        all_cases = json.loads((output / "all_cases.json").read_text(encoding="utf-8"))
        self.assertEqual(all_cases["device_provenance"], provenance)

    def test_sanity_finishes_as_soon_as_the_registration_completes(self):
        import copy as _copy
        config = _copy.deepcopy(self.config)
        config["timeouts"]["post_register_s"] = 7
        sleeps = []
        runner.run_sanity(config, "example_android", run_dir=self.root / "fast-finish",
                          run=self._run, sleep=sleeps.append)
        events = (self.root / "fast-finish" / "events.log").read_text(encoding="utf-8")
        self.assertIn("registration completed (200 OK); finishing capture", events)
        self.assertNotIn(7, sleeps)

    def test_ios_sanity_uses_manual_airplane_toggle_not_cancel_location(self):
        resets, clr = [], []
        driver = FakeDriver(provenance={"platform": "ios"})
        driver.reset = lambda mode, **kwargs: resets.append(mode)
        device = {"platform": "ios", "reset_default": "cancel_location"}
        with patch.object(runner, "_device_config", return_value=device), \
                patch.object(runner, "_driver", return_value=driver), \
                patch("dl_framework.lib.cancel_location.reset", side_effect=lambda *a, **k: clr.append(1)):
            runner.run_sanity(self.config, "example_ios", run_dir=self.root / "ios-airplane",
                              run=self._run, sleep=lambda _: None)
        self.assertEqual(resets, ["airplane_prompt"])
        self.assertEqual(clr, [])
        events = (self.root / "ios-airplane" / "events.log").read_text(encoding="utf-8")
        self.assertIn("[4/6] capture started", events)
        self.assertLess(events.index("[4/6] capture started"), events.index("[5/6] first attach"))

    def test_minimum_ipsec_pairs_follow_the_sanity_offer(self):
        _, cases, _ = load_suite("dl_framework/suites/minimum.yaml")
        offered = [["aes-cbc", "hmac-md5-96"], ["null", "hmac-md5-96"],
                   ["aes-cbc", "hmac-sha-1-96"], ["null", "hmac-sha-1-96"]]
        modes = {}
        for case in cases:
            mode = runner._ipsec_mode(case, offered)
            if mode:
                modes[case["id"]] = (mode, case.get("sa"), case.get("headers"))
        self.assertEqual({case_id: value[0] for case_id, value in modes.items()}, {
            "ipsec_aes_md5": "preference", "ipsec_aes_sha1": "preference",
            "ipsec_null_md5": "preference", "ipsec_null_sha1": "preference",
            "ipsec_3des_md5": "mismatch", "ipsec_3des_sha1": "mismatch",
        })
        self.assertEqual(modes["ipsec_null_md5"][1], {"preferred_ealg": "null", "preferred_alg": "hmac-md5-96"})
        self.assertIsNone(modes["ipsec_null_md5"][2])
        self.assertIsNone(modes["ipsec_3des_md5"][1])
        self.assertEqual(len(modes["ipsec_3des_md5"][2]), 2)

    def test_android_sanity_keeps_its_default_reset(self):
        self.assertEqual(runner._sanity_reset({"platform": "android", "reset_default": "airplane"}), "airplane")
        self.assertEqual(runner._sanity_reset({"platform": "ios"}), "airplane_prompt")
        self.assertEqual(runner._sanity_reset({"platform": "ios", "sanity_reset": "cancel_location"}), "cancel_location")

    def test_ios_sanity_prompts_once_when_initial_attach_has_no_register(self):
        prompts = []
        waits = []
        driver = FakeDriver(prompt=prompts.append, provenance={"platform": "ios"})
        device = {"platform": "ios", "reset_default": "none"}
        with patch.object(runner, "_device_config", return_value=device), \
                patch.object(runner, "_driver", return_value=driver), \
                patch("dl_framework.lib.capture.wait_for_trigger", side_effect=lambda *a, **k: waits.append(1) or []), \
                patch("dl_framework.lib.capture.extract_sip", return_value=[]):
            runner.run_sanity(self.config, "example_ios", run_dir=self.root / "ios-no-attach",
                              run=self._run, sleep=lambda _: None)
        self.assertEqual(prompts, ["Take the iPhone out of airplane mode or select the test network, then press Enter: "])
        self.assertEqual(len(waits), 2)

    def test_sanity_records_aka_resync_in_facts_and_events(self):
        messages = copy.deepcopy(self.messages[:2])
        messages.extend([
            {"method": "REGISTER", "cseq": 2, "cseq_method": "REGISTER", "call_id": "null-call",
             "src": "10.45.0.2", "dst": "10.45.0.1", "src_port": 5060,
             "headers": {"Security-Client": "ipsec-3gpp; port-c=6602; port-s=6600",
                         "Authorization": 'Digest response="digest", auts="resync"'}},
            {"status": 401, "cseq": 2, "cseq_method": "REGISTER", "call_id": "null-call",
             "src": "10.45.0.1", "dst": "10.45.0.2",
             "headers": {"WWW-Authenticate": 'Digest realm="ims", nonce="n2"',
                         "Security-Server": "ipsec-3gpp; spi-s=2002; ealg=null; alg=hmac-sha-1-96"}},
            {"method": "REGISTER", "cseq": 3, "cseq_method": "REGISTER", "call_id": "null-call",
             "src": "10.45.0.2", "dst": "10.45.0.1", "src_port": 6602, "via_esp": True,
             "headers": {"Authorization": 'Digest response="digest"',
                         "Security-Verify": "ipsec-3gpp; ealg=null; alg=hmac-sha-1-96"}},
            {"status": 200, "cseq": 3, "cseq_method": "REGISTER", "call_id": "null-call",
             "src": "10.45.0.1", "dst": "10.45.0.2", "headers": {}},
        ])
        with patch("dl_framework.lib.capture.wait_for_trigger", return_value=messages), \
                patch("dl_framework.lib.capture.extract_sip", return_value=messages):
            self.messages = messages
            sanity = runner.run_sanity(config=self.config, ue_name="example_android",
                                       run_dir=self.root / "resync-run", run=self._run, sleep=lambda _: None)
        self.assertTrue(sanity["facts"]["aka_resync_observed"])
        self.assertEqual(sanity["facts"]["second_register_cseq"], 3)
        events = (self.root / "resync-run" / "events.log").read_text(encoding="utf-8")
        self.assertIn("AKA resynchronisation REGISTER observed", events)

    def test_interrupt_restores_baseline_and_reraises(self):
        def interrupt(*args, **kwargs):
            raise KeyboardInterrupt

        with patch("dl_framework.lib.capture.wait_for_trigger", side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):
                runner.run_sanity(self.config, "example_android", run_dir=self.root / "int-run",
                                  run=self._run, sleep=lambda _: None)
        manifest = self.root / "dl_framework" / "runs" / ".pcscf_backup" / "manifest.json"
        self.assertFalse(json.loads(manifest.read_text(encoding="utf-8"))["active"])

        suite = self.root / "minimum.yaml"
        with patch.object(runner, "_load_cases", return_value=("minimum", [{"id": "no_ipsec_register",
                                                                              "headers": [{"remove": {"hf": "Security-Server"}}]}])):
            output = runner.run_downlink(self.config, "example_android", suite=suite,
                                         run_dir=self.root / "downlink-run", no_group=True,
                                         force=True, run=self._run, sleep=lambda _: None)
        result = json.loads((output / "all_cases.json").read_text(encoding="utf-8"))
        self.assertEqual(result["cases"][0]["classification"], "safe")
        self.assertEqual(result["device_provenance"]["platform"], "android")

    def test_downlink_records_failed_tc_and_continues(self):
        latest = self.root / "dl_framework" / "runs" / "plmn_45008" / "example_android" / "lte" / "sanity" / "latest.json"
        latest.parent.mkdir(parents=True)
        latest.write_text(json.dumps({"verdict": "PASS", "PLMN": "45008", "UE": "example_android",
                                      "IMSI": ENV["UE1_IMSI"]}), encoding="utf-8")
        cases = [
            {"id": "send_lookup_failure", "flow": [{"send_message": {
                "from": "5060", "to": "5060", "protected": False, "body": "test", "delay_s": 0,
            }}]},
            {"id": "no_ipsec_register", "headers": [{"remove": {"hf": "Security-Server"}}]},
        ]
        with patch.object(runner, "_load_cases", return_value=("fake", cases)), \
                patch.object(runner.testbed, "prepare_plaintext_route", return_value={"available": True,
                    "upf_ip": "172.22.0.8", "target": "192.168.101.1", "pcscf_ip": "172.22.0.21"}), \
                patch.object(runner, "_ue_ip", side_effect=RuntimeError("fake UE IP lookup failure")):
            output = runner.run_downlink(self.config, "example_android", suite="fake.yaml",
                                         run_dir=self.root / "isolated-run", no_group=True,
                                         run=self._run, sleep=lambda _: None)
        results = json.loads((output / "all_cases.json").read_text(encoding="utf-8"))["cases"]
        self.assertEqual(results[0]["classification"], "inconclusive")
        self.assertIn("fake UE IP lookup failure", results[0]["analysis_status"]["error"])
        self.assertEqual(results[1]["classification"], "safe")

    def test_downlink_retries_send_loop_capture_before_sending_message(self):
        cases = [{"id": "send_retry", "flow": [{"send_message": {
            "from": "5060", "to": "5060", "protected": False, "body": "test", "delay_s": 0,
        }}]}]
        extract = patch("dl_framework.lib.capture.extract_sip", side_effect=[
            subprocess.CalledProcessError(2, ["tshark"]), copy.deepcopy(self.messages),
            copy.deepcopy(self.messages),
        ])
        send = patch.object(runner.sender, "send_message", return_value={
            "call_id": "sent-call", "cseq": 4, "ip_id": 77, "destination": "192.0.2.9:9200",
        })
        with patch.object(runner, "_load_cases", return_value=("fake", cases)), \
                patch.object(runner.testbed, "prepare_plaintext_route", return_value={"available": True,
                    "upf_ip": "172.22.0.8", "target": "192.168.101.1", "pcscf_ip": "172.22.0.21"}), \
                extract as extract_sip, send as send_message:
            output = runner.run_downlink(self.config, "example_android", suite="fake.yaml",
                                         run_dir=self.root / "retry-run", no_group=True, force=True,
                                         run=self._run, sleep=lambda _: None)
        send_message.assert_called_once()
        self.assertEqual(extract_sip.call_count, 3)
        result = json.loads((output / "all_cases.json").read_text(encoding="utf-8"))
        self.assertNotIn("error", result["cases"][0]["analysis_status"])
        self.assertEqual(result["cases"][0]["analysis_status"]["message_identity"],
                         {"call_id": "sent-call", "cseq": 4, "ip_id": 77, "dst_port": 9200})

    def test_downlink_sends_message_over_tcp_when_ue_registered_over_tcp(self):
        cases = [{"id": "tcp_sms", "flow": [{"send_message": {
            "from": "5060", "to": "5060", "protected": False, "body": "test", "delay_s": 0,
        }}]}]
        tcp_messages = copy.deepcopy(self.messages)
        for message in tcp_messages:
            message["transport"] = "tcp"
        extract = patch("dl_framework.lib.capture.extract_sip", side_effect=lambda *a, **k: copy.deepcopy(tcp_messages))
        send = patch.object(runner.sender, "send_message", return_value={
            "call_id": "sent-call", "cseq": 1, "ip_id": None, "destination": "192.0.2.9:5060",
            "transport": "tcp", "reply": "SIP/2.0 200 OK",
        })
        with patch.object(runner, "_load_cases", return_value=("fake", cases)), \
                patch.object(runner.testbed, "prepare_plaintext_route", return_value={"available": True,
                    "upf_ip": "172.22.0.8", "target": "192.168.101.1", "pcscf_ip": "172.22.0.21"}), \
                extract, send as send_message:
            runner.run_downlink(self.config, "example_android", suite="fake.yaml",
                                run_dir=self.root / "tcp-run", no_group=True, force=True,
                                run=self._run, sleep=lambda _: None)
        send_message.assert_called_once()
        self.assertEqual(send_message.call_args.kwargs["transport"], "tcp")
        self.assertEqual(send_message.call_args.kwargs["pcscf_container"], self.config["pcscf_container"])

    def test_downlink_records_inconclusive_when_send_capture_retries_exhausted(self):
        cases = [{"id": "send_retry_exhausted", "flow": [{"send_message": {
            "from": "5060", "to": "5060", "protected": False, "body": "test", "delay_s": 0,
        }}]}]
        error = subprocess.CalledProcessError(2, ["tshark"])
        with patch.object(runner, "_load_cases", return_value=("fake", cases)), \
                patch.object(runner.testbed, "prepare_plaintext_route", return_value={"available": True,
                    "upf_ip": "172.22.0.8", "target": "192.168.101.1", "pcscf_ip": "172.22.0.21"}), \
                patch("dl_framework.lib.capture.extract_sip", side_effect=error) as extract_sip, \
                patch.object(runner.sender, "send_message") as send_message:
            output = runner.run_downlink(self.config, "example_android", suite="fake.yaml",
                                         run_dir=self.root / "retry-exhausted-run", no_group=True, force=True,
                                         run=self._run, sleep=lambda _: None)
        self.assertEqual(extract_sip.call_count, 5)
        send_message.assert_not_called()
        result = json.loads((output / "all_cases.json").read_text(encoding="utf-8"))
        self.assertEqual(result["cases"][0]["classification"], "inconclusive")

    def test_unavailable_host_route_skips_unprotected_sms_but_continues(self):
        cases = [
            {"id": "raw_sms", "flow": [{"send_message": {
                "from": "5060", "to": "5060", "protected": False, "body": "probe", "delay_s": 0,
            }}]},
            {"id": "no_ipsec_register", "headers": [{"remove": {"hf": "Security-Server"}}]},
        ]
        with patch.object(runner, "_load_cases", return_value=("fake", cases)), \
                patch.object(runner.testbed, "prepare_plaintext_route", return_value={
                    "available": False, "reason": "route_next_hop_mismatch",
                    "error": "wrong next hop",}), \
                patch.object(runner.sender, "send_message", side_effect=AssertionError("must not send")):
            output = runner.run_downlink(self.config, "example_android", suite="fake.yaml",
                                         run_dir=self.root / "route-unavailable-run", no_group=True,
                                         force=True, run=self._run, sleep=lambda _: None)
        results = json.loads((output / "all_cases.json").read_text(encoding="utf-8"))["cases"]
        self.assertEqual(results[0]["classification"], "inconclusive")
        self.assertTrue(results[0]["analysis_status"]["delivery_path_unavailable"])
        self.assertIn("delivery_path_unavailable", results[0]["analysis_status"]["error"])
        self.assertEqual(results[1]["classification"], "safe")

    def test_analyze_run_keeps_processing_after_capture_error(self):
        from dl_framework.lib import report

        run_dir = self.root / "existing-run"
        for folder in ("pcap", "xfrm", "cases"):
            (run_dir / folder).mkdir(parents=True, exist_ok=True)
        all_cases = report.make_all_cases("example_android", "minimum", ENV["UE1_IMSI"], 2)
        for index in (1, 2):
            tc_id = f"tc_{index:04d}"
            pcap_path = run_dir / "pcap" / f"{tc_id}.pcap"
            pcap_path.touch()
            (run_dir / "cases" / f"{tc_id}.yaml").write_text(
                "id: no_ipsec_register\nheaders:\n- remove:\n    hf: Security-Server\n", encoding="utf-8")
            (run_dir / "xfrm" / f"{tc_id}.xfrm.txt").write_text(XFRM, encoding="utf-8")
            report.add_case(all_cases, "no_ipsec_register", pcap_path,
                            {"id": "no_ipsec_register"}, {}, None, tc_id)
        all_cases["cases"][1]["analysis_status"]["message_identity"] = {
            "call_id": "old-call", "cseq": 1, "ip_id": 9, "dst_port": 9200,
        }
        report.write_json(run_dir / "all_cases.json", all_cases)

        def extract(path, **kwargs):
            if Path(path).name == "tc_0001.pcap":
                raise RuntimeError("fake tshark failure")
            return copy.deepcopy(self.messages)

        with patch("dl_framework.lib.capture.extract_sip", side_effect=extract), \
                patch("dl_framework.lib.capture.extract_gtp_sip", return_value=[]) as extract_gtp, \
                patch("dl_framework.lib.capture.pcap_markers", return_value={"esp_observed": False}):
            result = runner.analyze_run(run_dir, run=self._run)
        self.assertEqual(result["cases"][0]["classification"], "inconclusive")
        self.assertIn("fake tshark failure", result["cases"][0]["analysis_status"]["error"])
        self.assertEqual(result["cases"][1]["classification"], "safe")
        extract_gtp.assert_called_once_with(run_dir / "pcap" / "tc_0002.pcap", run=self._run,
                                            sip_ports=[9200])

    def test_cancel_location_reset_is_used_for_android_opt_in(self):
        driver = FakeDriver()
        with patch.object(runner.cancel_location, "reset", return_value="capture") as reset:
            result = runner._reset_ue(
                driver, "cancel_location", config={"hss_change_streams_enabled": True},
                imsi=ENV["UE1_IMSI"], pcap_path="fake.pcap", run=self._run,
                sleep=lambda _: None, log_event=None,
            )
        reset.assert_called_once()
        self.assertEqual(result, {"confirmation": "capture"})

    def test_registration_recovery_activates_baseline_then_clr_then_waits_for_200(self):
        calls = []
        with patch.object(runner, "_activate_baseline_htable", side_effect=lambda *a, **k: calls.append("baseline") or True), \
                patch.object(runner, "_flush_attempts", side_effect=lambda *a, **k: calls.append("flush")), \
                patch.object(runner.cancel_location, "reset", side_effect=lambda *a, **k: calls.append("clr") or "capture"), \
                patch.object(runner, "_wait_registration_in_capture", side_effect=lambda *a, **k: calls.append("wait_200") or True):
            result = runner._recover_registration_after_failure(
                {"id": "failed"}, config={"timeouts": {},
                                            "capture": {"iface": "any", "filter": "", "tool": "dumpcap"}},
                imsi=ENV["UE1_IMSI"],
                driver=FakeDriver(), output=self.root, tc_id="tc_0001", backup_dir=self.root / "backup",
                run=self._run, popen=lambda *a, **k: None, sleep=lambda _: None,
                log_event=lambda *a: None,
            )
        self.assertEqual(calls, ["baseline", "flush", "clr", "wait_200"])
        self.assertTrue(result["baseline_via_htable"])
        self.assertTrue(result["registered"])
        self.assertEqual(result["cancel_location_confirmation"], "capture")

    def test_backoff_recovery_activates_baseline_before_reboot_or_prompt(self):
        calls = []

        class IOSBackoffDriver(FakeDriver):
            log_count = 0

            def capture_log(self, path):
                self.log_count += 1
                Path(path).parent.mkdir(parents=True, exist_ok=True)
                Path(path).write_text(
                    "choosing actual wait time in range [240, 300]\n" if self.log_count == 1 else "",
                    encoding="utf-8",
                )
                return object()

            def recover_backoff(self, **kwargs):
                calls.append("backoff_recovery")
                return {"method": "operator_prompt", "registered": False}

        self.messages = normal_null_esp_registration()[:3]
        no_200_log = "\n".join(line for line in self.log.splitlines() if "status=200" not in line) + "\n"
        device = {"platform": "ios", "reset_default": "none", "recovery_registration": "after_failure",
                  "backoff_markers": [r"choosing actual wait time in range \[240"],
                  "reboot_on_backoff": False}
        with patch.object(runner, "_device_config", return_value=device), \
                patch.object(runner, "_driver", return_value=IOSBackoffDriver()), \
                patch.object(runner, "_load_cases", return_value=("fake", [{"id": "c1"}, {"id": "c2"}])), \
                patch("dl_framework.lib.testbed.pcscf_log", return_value=no_200_log), \
                patch.object(runner, "_activate_baseline_htable",
                             side_effect=lambda *a, **k: calls.append("baseline") or True), \
                patch.object(runner, "_flush_attempts"), \
                patch.object(runner.cancel_location, "reset",
                             side_effect=lambda *a, **k: calls.append("CLR") or "capture"), \
                patch.object(runner, "_wait_registration_in_capture",
                             side_effect=lambda *a, **k: calls.append("wait_200") or True):
            runner.run_downlink(self.config, "example_ios", suite="fake.yaml", run_dir=self.root / "order-run",
                                force=True, no_group=True, run=self._run, sleep=lambda _: None)
        self.assertEqual(calls, ["baseline", "backoff_recovery", "CLR", "wait_200"])

    def test_no_group_repeat_reinstalls_mutation_after_recovery(self):
        self.messages = normal_null_esp_registration()[:3]
        no_200_log = "\n".join(line for line in self.log.splitlines() if "status=200" not in line) + "\n"
        device = {"platform": "ios", "reset_default": "none", "recovery_registration": "after_failure",
                  "backoff_markers": []}
        case = {"id": "rm_ss", "headers": [{"remove": {"hf": "Security-Server"}}]}
        previous_fingerprints = []
        original_begin = runner._begin_case

        def record_begin(*args, **kwargs):
            previous_fingerprints.append(kwargs["previous_fingerprint"])
            return original_begin(*args, **kwargs)

        with patch.object(runner, "_device_config", return_value=device), \
                patch.object(runner, "_driver", return_value=FakeDriver()), \
                patch.object(runner, "_load_cases", return_value=("fake", [case])), \
                patch("dl_framework.lib.testbed.pcscf_log", return_value=no_200_log), \
                patch.object(runner, "_begin_case", side_effect=record_begin), \
                patch.object(runner.cancel_location, "reset", return_value="capture"), \
                patch.object(runner, "_wait_registration_in_capture", return_value=True):
            runner.run_downlink(self.config, "example_ios", suite="fake.yaml", repeat=2,
                                run_dir=self.root / "repeat-run", force=True, no_group=True,
                                run=self._run, sleep=lambda _: None)
        self.assertEqual(previous_fingerprints, [None, None])

    def test_group_fallback_invalidates_installed_group_before_next_case(self):
        self.messages = normal_null_esp_registration()[:3]
        no_200_log = "\n".join(line for line in self.log.splitlines() if "status=200" not in line) + "\n"
        device = {"platform": "ios", "reset_default": "none", "recovery_registration": "after_failure",
                  "backoff_markers": []}
        cases = [{"id": f"c{i}", "headers": [{"remove": {"hf": f"X-H{i}"}}]} for i in (1, 2, 3)]
        seti_zero_failed = False
        second_branch_live = []

        def run(command, **kwargs):
            nonlocal seti_zero_failed
            if "htable.seti" in command:
                if command[-1] == "0" and not seti_zero_failed:
                    seti_zero_failed = True
                    return SimpleNamespace(returncode=1, stdout="", stderr="P-CSCF unavailable")
                if command[-1] == "2":
                    snippet = (self.root / "pcscf" / "route" / "imseption_mutate.cfg").read_text(encoding="utf-8")
                    second_branch_live.append("else if ($sht(imseption_case=>active) == 2) {" in snippet)
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with patch.object(runner, "_device_config", return_value=device), \
                patch.object(runner, "_driver", return_value=FakeDriver()), \
                patch.object(runner, "_load_cases", return_value=("fake", cases)), \
                patch("dl_framework.lib.testbed.pcscf_log", return_value=no_200_log), \
                patch.object(runner.cancel_location, "reset", return_value="capture"), \
                patch.object(runner, "_wait_registration_in_capture", return_value=True):
            runner.run_downlink(self.config, "example_ios", suite="fake.yaml", run_dir=self.root / "group-run",
                                force=True, run=run, sleep=lambda _: None)
        self.assertEqual(second_branch_live, [True])

    def test_log_only_recovery_uses_pcscf_200_when_esp_is_not_decodable(self):
        with patch("dl_framework.lib.capture.wait_for_trigger", return_value=[]), \
                patch("dl_framework.lib.testbed.pcscf_log", return_value=self.log):
            registered = runner._wait_registration_in_capture(
                {"timeouts": {"register_wait_s": 0, "post_register_s": 0}}, "recovery.pcap",
                run=self._run, sleep=lambda _: None, imsi=ENV["UE1_IMSI"],
            )
        self.assertTrue(registered)

    def test_failed_cancel_location_recovery_stops_before_register_wait(self):
        calls = []
        with patch.object(runner, "_activate_baseline_htable", return_value=True), \
                patch.object(runner, "_flush_attempts"), \
                patch.object(runner.cancel_location, "reset",
                             side_effect=runner.cancel_location.CancelLocationNotDelivered(
                                 "cancel_location_not_delivered: no detach")), \
                patch.object(runner, "_wait_registration_in_capture",
                             side_effect=lambda *a, **k: calls.append("wait") or True):
            result = runner._recover_registration_after_failure(
                {"id": "failed"}, config={"timeouts": {},
                                          "capture": {"iface": "any", "filter": "", "tool": "dumpcap"}},
                imsi=ENV["UE1_IMSI"], driver=FakeDriver(), output=self.root, tc_id="tc_0001",
                backup_dir=self.root / "backup", run=self._run, popen=lambda *a, **k: None,
                sleep=lambda _: None, log_event=lambda *a: None,
            )
        self.assertEqual(result["inconclusive_reason"], "cancel_location_not_delivered")
        self.assertFalse(result["registered"])
        self.assertEqual(calls, [])

    def test_cancel_location_recovery_failure_marks_case_and_stops_later_cases(self):
        self.messages = normal_null_esp_registration()[:3]
        no_200_log = "\n".join(line for line in self.log.splitlines() if "status=200" not in line) + "\n"
        device = {"platform": "ios", "reset_default": "none", "recovery_registration": "after_failure",
                  "backoff_markers": []}
        begin_calls = []
        original_begin = runner._begin_case

        def begin(*args, **kwargs):
            begin_calls.append(args[0]["id"])
            return original_begin(*args, **kwargs)

        def failed_recovery(*args, **kwargs):
            return {"attempted": True, "registered": False,
                    "inconclusive_reason": "cancel_location_not_delivered",
                    "error": "cancel_location_not_delivered: no detach"}

        with patch.object(runner, "_device_config", return_value=device), \
                patch.object(runner, "_driver", return_value=FakeDriver()), \
                patch.object(runner, "_load_cases", return_value=("fake", [{"id": "c1"}, {"id": "c2"}])), \
                patch("dl_framework.lib.testbed.pcscf_log", return_value=no_200_log), \
                patch.object(runner, "_begin_case", side_effect=begin), \
                patch.object(runner, "_recover_registration_after_failure", side_effect=failed_recovery):
            output = runner.run_downlink(self.config, "example_ios", suite="fake.yaml",
                                         run_dir=self.root / "failed-reset-run", force=True,
                                         no_group=True, run=self._run, sleep=lambda _: None)
        cases = json.loads((output / "all_cases.json").read_text(encoding="utf-8"))["cases"]
        self.assertEqual(begin_calls, ["c1"])
        self.assertEqual([case["classification"] for case in cases], ["inconclusive", "inconclusive"])
        self.assertIn("cancel_location_not_delivered", cases[0]["analysis_status"]["inconclusive_reasons"])
        self.assertIn("cancel_location_not_delivered", cases[1]["analysis_status"]["inconclusive_reasons"])

    def test_case_error_still_attempts_ios_registration_recovery(self):
        device = {"platform": "ios", "reset_default": "none", "recovery_registration": "after_failure",
                  "backoff_markers": []}
        recovery_calls = []
        with patch.object(runner, "_device_config", return_value=device), \
                patch.object(runner, "_driver", return_value=FakeDriver()), \
                patch.object(runner, "_load_cases", return_value=("fake", [{"id": "broken"}, {"id": "next"}])), \
                patch.object(runner, "_begin_case", side_effect=ValueError("synthetic tc error")), \
                patch.object(runner, "_recover_registration_after_failure",
                             side_effect=lambda *a, **k: recovery_calls.append(a[0]["id"])
                             or {"registered": True, "baseline_via_htable": True}), \
                patch("dl_framework.lib.testbed.pcscf_log", return_value=""):
            output = runner.run_downlink(self.config, "example_ios", suite="fake.yaml",
                                         run_dir=self.root / "tc-error-run", force=True,
                                         no_group=True, run=self._run, sleep=lambda _: None)
        self.assertEqual(recovery_calls, ["broken"])
        cases = json.loads((output / "all_cases.json").read_text(encoding="utf-8"))["cases"]
        self.assertEqual(cases[0]["analysis_status"]["error"], "synthetic tc error")
        self.assertIn("recovery_registration", cases[0]["analysis_status"])

    def test_baseline_switch_uses_the_case_htable_without_a_restart(self):
        commands = []

        def run(command, **kwargs):
            commands.append(command)
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        runner._activate_baseline_htable(
            {"id": "failed"}, {"pcscf_container": "pcscf-test", "mutate_at": "pcscf"},
            self.root / "backup", run=run, sleep=lambda _: None,
        )
        self.assertEqual(commands, [["docker", "exec", "pcscf-test", "kamcmd", "htable.seti",
                                     "imseption_case", "active", "0"]])

    def test_successful_case_does_not_trigger_registration_recovery(self):
        profile = {"platform": "ios", "recovery_registration": "after_failure"}
        self.assertFalse(runner._needs_recovery_registration(profile, {"has_200_ok": True}, True))
        self.assertFalse(runner._needs_recovery_registration(profile, {"has_200_ok": False}, False))
        self.assertTrue(runner._needs_recovery_registration(profile, {"has_200_ok": False}, True))

    def test_synthetic_ios_syslog_backoff_markers_are_detected(self):
        syslog = "CommCenter: choosing actual wait time in range [240, 300]\\nNot clearing throttling on interface change"
        markers = [r"choosing actual wait time in range \[240", "Not clearing throttling on interface change"]
        self.assertTrue(runner._backoff_detected(syslog, markers))
        self.assertFalse(runner._backoff_detected("CommCenter: registration retry", markers))
        facts = {"has_200_ok": False, "inconclusive_reason": "mutation_not_applied",
                 "inconclusive_reasons": ["mutation_not_applied"]}
        classification, detected = runner._apply_backoff_verdict(
            {"platform": "ios", "backoff_markers": markers}, facts, "vulnerable", syslog)
        self.assertTrue(detected)
        self.assertEqual(classification, "inconclusive")
        self.assertEqual(facts["inconclusive_reason"], "mutation_not_applied")
        self.assertEqual(facts["inconclusive_reasons"],
                         ["mutation_not_applied", "ios_registration_backoff"])

    def test_ios_attach_wait_filters_registers_by_configured_imsi(self):
        target = {"method": "REGISTER", "call_id": "target", "from": "sip:001010000000001@ims"}
        unrelated = {"method": "REGISTER", "call_id": "other", "from": "sip:001010000000002@ims"}
        target_ok = {"status": 200, "call_id": "target"}
        other_ok = {"status": 200, "call_id": "other"}
        self.assertEqual(runner._messages_for_imsi(
            [target, unrelated, target_ok, other_ok], "001010000000001"), [target, target_ok])


if __name__ == "__main__":
    unittest.main()


class TestConnectRefusedByUe(unittest.TestCase):
    ERROR = RuntimeError("plaintext TCP MESSAGE sender failed in pcscf: TCP connect to 10.45.0.2:5060 "
                         "failed: [Errno 111] Connection refused")
    LOG = "[imseption] ts=1.3 reply status=200 call-id=c cseq=2\n"

    def refused(self, error=None, case=None, log=None, rst=True):
        from dl_framework.lib import runner
        with patch("dl_framework.lib.runner.capture.tcp_refused_by_ue", return_value=rst):
            return runner._connect_refused_by_ue(error or self.ERROR, case or {"flow": []}, "x.pcap", "10.45.0.2",
                                                 self.LOG if log is None else log, run=None, sleep=lambda _: None)

    def test_reset_from_a_registered_ue_is_its_refusal(self):
        self.assertTrue(self.refused())

    def test_other_failures_stay_errors(self):
        self.assertFalse(self.refused(error=RuntimeError("TCP connect to 10.45.0.2:5060 failed: timed out")))
        self.assertFalse(self.refused(rst=False))                        # no reset from the UE in the capture
        self.assertFalse(self.refused(log=""))                           # the registration never completed
        self.assertFalse(self.refused(log=self.LOG + "[imseption] ts=1.4 reply replaced status=412 call-id=c cseq=2\n"))
        # A case that alters the registration is judged without a 200, as long as the testbed was sound.
        self.assertTrue(self.refused(case={"headers": [{"param": {}}]}, log=""))
