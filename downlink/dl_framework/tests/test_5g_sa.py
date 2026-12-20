import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from dl_framework import imseption

from dl_framework.lib import deregistration, testbed
from dl_framework.lib.capture import deregistration_request_observed, pcap_markers
from dl_framework.lib.runner import _latest_sanity, _ran_ip, _reset_ue, _run_base, _sanity_record


class FakeDriver:
    def __init__(self):
        self.modes = []

    def reset(self, mode, **kwargs):
        self.modes.append(mode)
        return {"mode": mode}


class Test5gSa(unittest.TestCase):
    def test_sa_profile_uses_5gc_and_gnb(self):
        config = testbed.load_testbed("dl_framework/config/testbed_sa.yaml")
        self.assertEqual(config["core_compose"].name, "sa-vonr-deploy.yaml")
        self.assertEqual(config["enb_compose"].name, "srsgnb.yaml")
        self.assertNotIn("mme", config["containers"])
        self.assertIn("amf", config["containers"])
        self.assertEqual(testbed.cx_containers(config), ["icscf", "scscf"])
        self.assertEqual(config["ran"], "nr")
        self.assertFalse(config["hss_change_streams_enabled"])

    def test_lte_profile_keeps_epc_defaults(self):
        config = testbed.load_testbed("dl_framework/config/testbed.yaml")
        self.assertEqual(config["ran"], "lte")
        self.assertEqual(config["core_compose"].name, "volte-deploy.yaml")
        self.assertEqual(testbed.cx_containers(config), ["pcscf", "icscf"])

    def test_cx_containers_default_keeps_lte_behaviour(self):
        config = {"pcscf_container": "pcscf", "icscf_container": "icscf"}
        self.assertEqual(testbed.cx_containers(config), ["pcscf", "icscf"])

    def test_ran_ip_follows_imseption_ran(self):
        env = {"SRS_ENB_IP": "172.22.0.22", "SRS_GNB_IP": "172.22.0.37"}
        self.assertEqual(_ran_ip(env), "172.22.0.22")
        self.assertEqual(_ran_ip(env, "nr"), "172.22.0.37")

    def test_attach_marker_accepts_ngap(self):
        calls = []

        def fake_run(args, **kwargs):
            calls.append(args)
            return SimpleNamespace(stdout="1\n")

        pcap_markers("sample.pcap", run=fake_run)
        attach_filter = calls[1][calls[1].index("-Y") + 1]
        self.assertIn("ngap", attach_filter)
        self.assertIn("s1ap", attach_filter)

    def test_mme_detach_becomes_airplane_prompt_on_sa(self):
        driver, events = FakeDriver(), []
        _reset_ue(driver, "mme_detach", config={"ran": "nr"}, imsi="001010000000001", pcap_path=None,
                  run=None, sleep=None, log_event=lambda level, text: events.append(level))
        self.assertEqual(driver.modes, ["airplane_prompt"])
        self.assertEqual(events, ["WARNING"])

    def test_cancel_location_on_sa_uses_network_deregistration(self):
        driver, events = FakeDriver(), []
        with patch.object(deregistration, "current_ue_ip", return_value="192.168.101.6"), \
                patch.object(deregistration, "reset", return_value="capture") as reset, \
                patch("dl_framework.lib.runner._env", return_value={"AMF_IP": "172.22.0.10"}):
            result = _reset_ue(driver, "cancel_location", config={"ran": "nr"}, imsi="001010000000001",
                               pcap_path="tc.pcap", run=None, sleep=None,
                               log_event=lambda level, text: events.append(level))
        self.assertEqual(result, {"confirmation": "capture"})
        self.assertEqual(driver.modes, [])
        self.assertEqual(reset.call_args.kwargs["amf_ip"], "172.22.0.10")
        self.assertEqual(reset.call_args.kwargs["ue_ip"], "192.168.101.6")
        self.assertEqual(events, ["INFO"])

    def test_undelivered_deregistration_falls_back_to_the_prompt(self):
        driver, events = FakeDriver(), []
        error = deregistration.DeregistrationNotDelivered("deregistration_not_delivered: test")
        with patch.object(deregistration, "current_ue_ip", return_value=None), \
                patch.object(deregistration, "reset", side_effect=error), \
                patch("dl_framework.lib.runner._env", return_value={"AMF_IP": "172.22.0.10"}):
            _reset_ue(driver, "cancel_location", config={"ran": "nr"}, imsi="001010000000001",
                      pcap_path="tc.pcap", run=None, sleep=None, log_event=lambda level, text: events.append(level))
        self.assertEqual(driver.modes, ["airplane_prompt"])
        self.assertEqual(events, ["WARNING"])

    def test_airplane_reset_is_unchanged_on_sa(self):
        driver = FakeDriver()
        _reset_ue(driver, "airplane", config={"ran": "nr"}, imsi="001010000000001", pcap_path=None,
                  run=None, sleep=None, log_event=None)
        self.assertEqual(driver.modes, ["airplane"])

    def test_cx_wait_reports_progress(self):
        states = iter(["State: Closed", "State: I_Open"])
        config = {"pcscf_container": "pcscf", "icscf_container": "icscf", "cx_containers": ["icscf"],
                  "timeouts": {"cx_ready_s": 10}}
        messages = []
        testbed.wait_cx_peers(config, run=lambda *a, **k: SimpleNamespace(returncode=0, stdout=next(states),
                                                                        stderr=""),
                              sleep=lambda _: None, progress=messages.append)
        self.assertEqual(len(messages), 1)
        self.assertIn("0/1", messages[0])
        self.assertIn("icscf", messages[0])

    def test_container_wait_reports_missing_names(self):
        listings = iter(["mongo\n", "mongo\namf\n"])
        messages = []
        testbed.wait_containers(["mongo", "amf"], 10, run=lambda *a, **k: SimpleNamespace(stdout=next(listings)),
                                sleep=lambda _: None, progress=messages.append)
        self.assertEqual(messages, ["containers running 1/2; waiting for amf"])

    def test_ran_container_comes_from_enb_compose(self):
        sa = testbed.load_testbed("dl_framework/config/testbed_sa.yaml")
        lte = testbed.load_testbed("dl_framework/config/testbed.yaml")
        self.assertEqual(testbed.ran_container(sa), "srsgnb")
        self.assertEqual(testbed.ran_container(lte), "srsenb")

    def _ran_up(self, core_status, wait_error=None, follow=True):
        config = testbed.load_testbed("dl_framework/config/testbed_sa.yaml")
        calls = []

        def fake_run(args, **kwargs):
            calls.append(args)
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with patch.object(imseption, "_core", return_value=core_status), \
                patch.object(imseption.testbed, "wait_core", side_effect=wait_error), \
                redirect_stdout(StringIO()), patch("sys.stderr", new=StringIO()):
            code = imseption._ran("up", config, run=fake_run, follow=follow)
        return code, calls

    def test_ran_up_starts_gnb_then_follows_log(self):
        code, calls = self._ran_up(0)
        self.assertEqual(code, 0)
        self.assertEqual(calls[0][-3:], ["up", "-d", "--force-recreate"])
        self.assertIn("srsgnb.yaml", calls[0][3])
        self.assertEqual(calls[1], ["docker", "logs", "-f", "srsgnb"])

    def test_ran_up_no_follow_skips_log(self):
        code, calls = self._ran_up(0, follow=False)
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 1)

    def test_ran_up_stops_when_core_is_down_or_not_ready(self):
        code, calls = self._ran_up(1)
        self.assertEqual((code, calls), (1, []))
        code, calls = self._ran_up(0, wait_error=TimeoutError("Cx peers did not become open in: scscf"))
        self.assertEqual((code, calls), (1, []))

    def test_core_down_stops_the_ran_node_first(self):
        config = testbed.load_testbed("dl_framework/config/testbed_sa.yaml")
        calls = []
        with redirect_stdout(StringIO()):
            code = imseption._core("down", config, run=lambda args, **k: calls.append(args)
                                   or SimpleNamespace(returncode=0))
        self.assertEqual(code, 0)
        self.assertEqual(calls[0][-1], "down")
        self.assertIn("srsgnb.yaml", calls[0][3])
        self.assertIn("sa-vonr-deploy.yaml", " ".join(calls[1]))

    def test_gnb_is_an_alias_of_ran(self):
        args = imseption._parser().parse_args(["gnb", "down"])
        self.assertEqual((args.cmd, args.action), ("gnb", "down"))

    def test_rat_selects_the_profile_case_insensitively(self):
        parse = imseption._parser().parse_args
        for argv, name in ((["core", "status"], "testbed.yaml"),
                           (["--rat", "LTE", "core", "status"], "testbed.yaml"),
                           (["--rat", "sa", "core", "status"], "testbed_sa.yaml"),
                           (["core", "status", "--rat", "SA"], "testbed_sa.yaml")):
            self.assertEqual(imseption.Path(imseption._testbed_path(parse(argv))).name, name, argv)

    def test_rat_rejects_unknown_values_and_conflicts_with_testbed(self):
        with redirect_stdout(StringIO()), patch("sys.stderr", new=StringIO()), self.assertRaises(SystemExit):
            imseption._parser().parse_args(["--rat", "nsa", "core", "status"])
        args = imseption._parser().parse_args(["--rat", "sa", "--testbed", "x.yaml", "core", "status"])
        with self.assertRaisesRegex(ValueError, "either --rat or --testbed"):
            imseption._testbed_path(args)


class TestRunsSplitByRat(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        (self.root / ".env").write_text("MCC=001\nMNC=01\nUE1_IMSI=001010000000001\n", encoding="utf-8")

    def config(self, ran):
        return {"repo_root": self.root, "ran": ran}

    def test_run_directories_are_grouped_by_rat(self):
        lte = _run_base(self.config("lte"), "phone", "", "minimum", None, "minimum")
        sa = _run_base(self.config("nr"), "phone", "", "minimum", None, "minimum")
        phone = self.root / "dl_framework" / "runs" / "plmn_00101" / "phone"
        self.assertEqual((lte.parent, sa.parent), (phone / "lte" / "minimum", phone / "sa" / "minimum"))
        self.assertRegex(sa.name, r"^\d{8}_\d{6}$")

    def test_sanity_records_are_kept_per_rat(self):
        phone = self.root / "dl_framework" / "runs" / "plmn_00101" / "phone"
        self.assertEqual(_sanity_record(self.config("nr"), "phone"), phone / "sa" / "sanity" / "latest.json")
        self.assertEqual(_latest_sanity(self.config("lte"), "phone")[0], phone / "lte" / "sanity" / "latest.json")


class TestNetworkDeregistration(unittest.TestCase):
    def fake_run(self, statuses):
        self.calls = []
        statuses = iter(statuses)

        def run(command, **kwargs):
            self.calls.append(command)
            return SimpleNamespace(stdout=next(statuses) if command[0] == "curl" else "", returncode=0)
        return run

    def reset(self, statuses, observed, ue_ip="192.168.101.6"):
        observed = iter(observed)
        return deregistration.reset("001010000000001", {"timeouts": {"cancel_location_wait_s": 2}}, "tc.pcap",
                                    amf_ip="172.22.0.10", run=self.fake_run(statuses), sleep=lambda _: None,
                                    ue_ip=ue_ip, confirmation=lambda: next(observed, False))

    def test_connected_ue_is_deregistered_with_re_registration_required(self):
        self.assertEqual(self.reset(["204"], [True]), "capture")
        curl = self.calls[0]
        self.assertIn("--http2-prior-knowledge", curl)
        self.assertEqual(curl[-1], "http://172.22.0.10:7777/namf-callback/v1/imsi-001010000000001/dereg-notify")
        self.assertIn('"deregReason": "REREGISTRATION_REQUIRED"', curl[curl.index("-d") + 1])

    def test_idle_ue_is_paged_then_notified_again(self):
        with patch.object(deregistration.time, "monotonic", side_effect=[0, 0, 5, 10, 10]):
            self.assertEqual(self.reset(["204", "204"], [False, False, True]), "capture after paging")
        self.assertEqual([command[0] for command in self.calls], ["curl", "ping", "curl"])
        self.assertEqual(self.calls[1][-1], "192.168.101.6")

    def test_unknown_ue_or_no_delivery_raises(self):
        with self.assertRaisesRegex(deregistration.DeregistrationNotDelivered, "no UE imsi-001010000000001"):
            self.reset(["404"], [])
        with patch.object(deregistration.time, "monotonic", side_effect=[0, 0, 5]):
            with self.assertRaisesRegex(deregistration.DeregistrationNotDelivered, "not paged"):
                self.reset(["204"], [False], ue_ip=None)

    def test_capture_check_looks_for_ue_terminated_deregistration(self):
        calls = []

        def run(command, **kwargs):
            calls.append(command)
            return SimpleNamespace(stdout="42\n")
        self.assertTrue(deregistration_request_observed("tc.pcap", run=run))
        self.assertEqual(calls[0][calls[0].index("-Y") + 1], "ngap && nas-5gs.mm.message_type == 0x47")


if __name__ == "__main__":
    unittest.main()
