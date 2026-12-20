import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import yaml

from dl_framework import imseption
from dl_framework.lib.env import read_env
from dl_framework.lib import testbed


class TestTestbed(unittest.TestCase):
    ROUTE_ENV = {"PCSCF_IP": "172.22.0.21", "UE_IPV4_IMS": "192.168.101.0/24",
                 "UPF_IP": "172.22.0.8"}

    def setUp(self):
        # setup tests must never reach a handset that happens to be on adb
        patcher = patch.object(imseption, "_provision_apns")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_plaintext_route_replaces_and_verifies_host_next_hop(self):
        calls = []

        def fake_run(args, **kwargs):
            calls.append((args, kwargs))
            output = "" if args[0] == "sudo" else "192.168.101.1 via 172.22.0.8 dev br-ims src 172.22.0.1\n"
            return SimpleNamespace(stdout=output, stderr="", returncode=0)

        result = testbed.prepare_plaintext_route(self.ROUTE_ENV, run=fake_run)
        self.assertTrue(result["available"])
        self.assertEqual(result["target"], "192.168.101.1")
        self.assertEqual(calls[0][0], ["sudo", "-n", "ip", "route", "replace", "192.168.101.0/24", "via", "172.22.0.8"])
        self.assertEqual(calls[1][0], ["ip", "route", "get", "192.168.101.1"])

    def test_plaintext_route_rejects_wrong_next_hop(self):
        outputs = ["", "192.168.101.1 via 172.22.0.1 dev br-lan", ""]

        def fake_run(args, **kwargs):
            return SimpleNamespace(stdout=outputs.pop(0), stderr="", returncode=0)

        result = testbed.prepare_plaintext_route(self.ROUTE_ENV, run=fake_run)
        self.assertFalse(result["available"])
        self.assertEqual(result["reason"], "route_next_hop_mismatch")
        self.assertIn("expected 172.22.0.8", result["error"])

    def test_plaintext_route_reports_expired_sudo_credential(self):
        def fake_run(args, **kwargs):
            raise subprocess.CalledProcessError(1, args, stderr="sudo: a password is required")

        result = testbed.prepare_plaintext_route(self.ROUTE_ENV, run=fake_run)
        self.assertFalse(result["available"])
        self.assertEqual(result["reason"], "sudo_credential_expired")
        self.assertIn("password is required", result["error"])

    def test_load_testbed_resolves_smsc_ip_and_container_names(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_path = root / "testbed.yaml"
            config_path.write_text(
                "repo_root: .\ncore_compose: core.yaml\nenb_compose: enb.yaml\n"
                "smsc_http_url: 'http://${SMSC_IP}:7090'\n",
                encoding="utf-8",
            )
            (root / ".env").write_text("SMSC_IP=192.0.2.19\n", encoding="utf-8")
            config = testbed.load_testbed(config_path)
            self.assertEqual(config["smsc_http_url"], "http://192.0.2.19:7090")
        self.assertEqual(testbed.load_testbed()["mongo_container"], "mongo")
        self.assertEqual(testbed.load_testbed()["mysql_container"], "mysql")
        self.assertEqual(testbed.load_testbed()["icscf_container"], "icscf")

    def test_change_stream_override_is_selected_only_when_enabled(self):
        config = testbed.load_testbed()
        config["hss_change_streams_enabled"] = False
        base = yaml.safe_load((config["repo_root"] / "volte-deploy.yaml").read_text(encoding="utf-8"))
        override = yaml.safe_load(config["hss_change_streams_compose"].read_text(encoding="utf-8"))
        self.assertFalse(config["hss_change_streams_enabled"])
        disabled_command = testbed.compose_args(config, "config")
        self.assertNotIn(str(config["hss_change_streams_compose"]), disabled_command)
        self.assertNotIn("--replSet", str(base["services"]["mongo"]["command"]))
        self.assertNotIn("IMSEPTION_ENABLE_HSS_CHANGE_STREAMS",
                         str(base["services"]["hss"].get("environment", {})))

        enabled = dict(config, hss_change_streams_enabled=True)
        enabled_command = testbed.compose_args(enabled, "config")
        self.assertIn(str(config["hss_change_streams_compose"]), enabled_command)
        self.assertIn("--replSet", str(override["services"]["mongo"]["command"]))
        self.assertEqual(override["services"]["hss"]["environment"]["IMSEPTION_ENABLE_HSS_CHANGE_STREAMS"], "1")
        init_script = (config["repo_root"] / "hss" / "hss_init.sh").read_text(encoding="utf-8")
        self.assertIn('if [ "${IMSEPTION_ENABLE_HSS_CHANGE_STREAMS:-0}" = "1" ]', init_script)

    def test_hss_init_puts_change_stream_flag_inside_the_hss_section(self):
        import subprocess
        repo = Path(__file__).resolve().parents[2]
        script = (repo / "hss" / "hss_init.sh").read_text(encoding="utf-8")
        block = script[script.index('if [ "${IMSEPTION_ENABLE_HSS_CHANGE_STREAMS'):]
        block = block[:block.index("fi\n") + 3]
        for flag, expected in (("1", True), ("0", False)):
            with tempfile.TemporaryDirectory() as temporary:
                etc = Path(temporary) / "install" / "etc" / "open5gs"
                etc.mkdir(parents=True)
                (etc / "hss.yaml").write_text((repo / "hss" / "hss.yaml").read_text(encoding="utf-8"), encoding="utf-8")
                subprocess.run(["bash", "-c", block], cwd=temporary, check=True,
                               env={"PATH": "/usr/bin:/bin", "IMSEPTION_ENABLE_HSS_CHANGE_STREAMS": flag})
                rendered = yaml.safe_load((etc / "hss.yaml").read_text(encoding="utf-8"))
                self.assertNotIn("use_mongodb_change_stream", rendered)
                self.assertEqual(rendered["hss"].get("use_mongodb_change_stream", False), expected)

    def test_change_stream_environment_flag_enables_override_selection(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".env").write_text("IMSEPTION_HSS_CHANGE_STREAMS=1\n", encoding="utf-8")
            path = root / "testbed.yaml"
            path.write_text(
                "repo_root: .\ncore_compose: core.yaml\nenb_compose: enb.yaml\n"
                "hss_change_streams_compose: override.yaml\n",
                encoding="utf-8",
            )
            config = testbed.load_testbed(path)
            self.assertTrue(config["hss_change_streams_enabled"])
            self.assertEqual(testbed.compose_args(config, "config"), [
                "docker", "compose", "-f", str(root / "core.yaml"),
                "-f", str(root / "override.yaml"), "config",
            ])

    def test_core_status_reports_change_stream_activation(self):
        config = {
            "containers": ["mongo", "hss", "pcscf", "icscf"],
            "pcscf_container": "pcscf", "icscf_container": "icscf",
            "mongo_container": "mongo", "hss_container": "hss",
            "hss_change_streams_enabled": True,
        }

        repo = Path(__file__).resolve().parents[2]
        script = (repo / "hss" / "hss_init.sh").read_text(encoding="utf-8")
        block = script[script.index('if [ "${IMSEPTION_ENABLE_HSS_CHANGE_STREAMS'):]
        block = block[:block.index("fi\n") + 3]
        with tempfile.TemporaryDirectory() as temporary:
            etc = Path(temporary) / "install" / "etc" / "open5gs"
            etc.mkdir(parents=True)
            rendered_path = etc / "hss.yaml"
            rendered_path.write_text((repo / "hss" / "hss.yaml").read_text(encoding="utf-8"), encoding="utf-8")
            subprocess.run(["bash", "-c", block], cwd=temporary, check=True,
                           env={"PATH": "/usr/bin:/bin", "IMSEPTION_ENABLE_HSS_CHANGE_STREAMS": "1"})
            rendered = rendered_path.read_text(encoding="utf-8")
        self.assertIn("    use_mongodb_change_stream: true", rendered)

        log_state = ["Change Streams are Enabled.\n"]

        def run(command, **kwargs):
            if command[:2] == ["docker", "ps"]:
                out = "mongo\nhss\npcscf\nicscf\n"
            elif command[:4] in (["docker", "exec", "pcscf", "kamcmd"],
                                 ["docker", "exec", "icscf", "kamcmd"]):
                out = "Peer hss.ims State R_Open Event CEA\n"
            elif command[:3] == ["docker", "exec", "mongo"]:
                out = "true\n"
            elif command[-1:] == ["/open5gs/install/etc/open5gs/hss.yaml"]:
                out = rendered
            else:
                out = log_state[0]
            return SimpleNamespace(stdout=out, stderr="", returncode=0)

        output = StringIO()
        with redirect_stdout(output):
            status = imseption._core("status", config, run=run)
        self.assertEqual(status, 0)
        self.assertIn("HSS change streams: active", output.getvalue())
        self.assertIn("HSS log: enabled", output.getvalue())

        log_state[0] = "Change Stream Error. Enable replica sets.\n"
        output = StringIO()
        with redirect_stdout(output):
            status = imseption._core("status", config, run=run)
        self.assertEqual(status, 0)
        self.assertIn("configured but inactive (HSS log: error)", output.getvalue())

    def _core_up_config(self, root, wait_s=0):
        (root / ".env").write_text("MONGO_IP=127.0.0.1\n", encoding="utf-8")
        return {
            "repo_root": root, "core_compose": root / "core.yaml",
            "hss_change_streams_compose": root / "override.yaml",
            "hss_change_streams_enabled": True,
            "mongo_container": "mongo", "hss_container": "hss",
            "timeouts": {"core_ready_s": 2, "hss_change_stream_wait_s": wait_s},
        }

    def test_core_up_waits_for_primary_restarts_hss_and_checks_new_enabled_log(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._core_up_config(root)
            calls = []
            primary = iter(("false\n", "true\n"))

            def run(command, **kwargs):
                calls.append(command)
                if command[:2] == ["docker", "compose"]:
                    return SimpleNamespace(returncode=0, stdout="", stderr="")
                if command[-1:] == ["JSON.stringify(rs.status().myState === 1)"]:
                    return SimpleNamespace(returncode=0, stdout=next(primary), stderr="")
                if command[-1:] == ["JSON.stringify(rs.status().ok === 1 && rs.conf()._id === 'rs0')"]:
                    return SimpleNamespace(returncode=0, stdout="true\n", stderr="")
                if "mongosh" in command:
                    return SimpleNamespace(returncode=0, stdout="initialized\n", stderr="")
                if "cat" in command:
                    return SimpleNamespace(returncode=0, stdout="", stderr="")
                if "wc" in command:
                    return SimpleNamespace(returncode=0, stdout="10\n", stderr="")
                if "tail" in command:
                    return SimpleNamespace(returncode=0, stdout="Change Streams are Enabled.\n", stderr="")
                if command[:3] == ["docker", "restart", "hss"]:
                    return SimpleNamespace(returncode=0, stdout="hss\n", stderr="")
                raise AssertionError(command)

            status = imseption._core("up", config, run=run, sleep=lambda _: None)
            self.assertEqual(status, 0)
            self.assertEqual(sum("JSON.stringify(rs.status().myState === 1)" in command[-1]
                                 for command in calls), 2)
            self.assertIn(["docker", "restart", "hss"], calls)

    def test_core_up_fails_clearly_when_hss_stream_remains_disabled_after_restart(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._core_up_config(root)

            def run(command, **kwargs):
                if command[:2] == ["docker", "compose"]:
                    return SimpleNamespace(returncode=0, stdout="", stderr="")
                if command[-1:] == ["JSON.stringify(rs.status().myState === 1)"]:
                    return SimpleNamespace(returncode=0, stdout="true\n", stderr="")
                if "mongosh" in command:
                    return SimpleNamespace(returncode=0, stdout="true\n", stderr="")
                if "cat" in command:
                    return SimpleNamespace(returncode=0, stdout="", stderr="")
                if "wc" in command:
                    return SimpleNamespace(returncode=0, stdout="10\n", stderr="")
                if "tail" in command:
                    return SimpleNamespace(returncode=0, stdout="Change Stream Error.\n", stderr="")
                if command[:3] == ["docker", "restart", "hss"]:
                    return SimpleNamespace(returncode=0, stdout="hss\n", stderr="")
                raise AssertionError(command)

            with self.assertRaisesRegex(RuntimeError, "HSS change streams are not enabled after restarting hss"):
                imseption._core("up", config, run=run, sleep=lambda _: None)

    def test_core_up_initializes_single_node_replica_set_idempotently(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".env").write_text("MONGO_IP=172.22.0.2\n", encoding="utf-8")
            calls = []

            def run(command, **kwargs):
                calls.append(command)
                return SimpleNamespace(stdout="", stderr="", returncode=0)

            testbed.ensure_mongo_replica_set({"repo_root": root, "mongo_container": "mongo"}, run=run)
            command = calls[0]
            self.assertEqual(command[:5], ["docker", "exec", "mongo", "mongosh", "--quiet"])
            script = command[-1]
            self.assertIn("try { rs.status()", script)
            self.assertIn("rs.initiate", script)
            self.assertIn("172.22.0.2", script)

    def test_core_readiness_probes_open_peers_from_kamcmd(self):
        calls = []
        config = {
            "containers": ["mongo", "mysql", "p-test", "i-test"],
            "pcscf_container": "p-test", "icscf_container": "i-test",
            "timeouts": {"core_ready_s": 5, "cx_ready_s": 5, "pcscf_warmup_s": 0},
        }

        def fake_run(args, **kwargs):
            calls.append(args)
            if args[:2] == ["docker", "ps"]:
                return SimpleNamespace(stdout="mongo\nmysql\np-test\ni-test\n", stderr="", returncode=0)
            if args[:4] == ["docker", "exec", "p-test", "kamcmd"]:
                return SimpleNamespace(stdout="Peer hss.ims State R_Open Event CEA\n", stderr="", returncode=0)
            if args[:4] == ["docker", "exec", "i-test", "kamcmd"]:
                return SimpleNamespace(stdout="Peer hss.ims State I_Open Event CEA\n", stderr="", returncode=0)
            raise AssertionError(args)

        testbed.wait_core(config, run=fake_run, sleep=lambda _: None)
        probes = [call for call in calls if call[:2] == ["docker", "exec"]]
        self.assertEqual(probes, [
            ["docker", "exec", "p-test", "kamcmd", "cdp.list_peers"],
            ["docker", "exec", "i-test", "kamcmd", "cdp.list_peers"],
        ])

    def test_cx_wait_checks_an_already_open_peer_without_a_fresh_log_line(self):
        calls = []
        config = {
            "pcscf_container": "p-test", "icscf_container": "i-test",
            "timeouts": {"cx_ready_s": 5},
        }

        def fake_run(args, **kwargs):
            calls.append(args)
            output = "Peer hss.ims State R_Open Event CEA"
            return SimpleNamespace(stdout=output, stderr="", returncode=0)

        testbed.wait_cx_peers(config, run=fake_run, sleep=lambda _: self.fail("ready peers should pass immediately"))
        self.assertEqual(len(calls), 2)

    def test_setup_waits_for_core_before_subscriber_provision(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".env").write_text(
                "MCC=310\nMNC=260\nUE1_IMSI=310260123456789\nUE1_KI=" + "A" * 32 +
                "\nUE1_OP=" + "B" * 32 + "\n", encoding="utf-8"
            )
            events = []
            config = {
                "repo_root": root, "core_compose": root / "core.yaml",
                "containers": ["mongo", "mysql", "pcscf", "icscf"],
                "pcscf_container": "pcscf", "icscf_container": "icscf",
                "mongo_container": "mongo", "mysql_container": "mysql",
                "timeouts": {"core_ready_s": 5, "cx_ready_s": 5, "pcscf_warmup_s": 0},
            }

            def fake_run(args, **kwargs):
                events.append(("command", list(args)))
                if args[:2] == ["docker", "ps"]:
                    return SimpleNamespace(stdout="mongo\nmysql\npcscf\nicscf\n", stderr="", returncode=0)
                if args[:4] == ["docker", "exec", "pcscf", "kamcmd"]:
                    return SimpleNamespace(stdout="Peer hss.ims State R_Open Event CEA\n", stderr="", returncode=0)
                if args[:4] == ["docker", "exec", "icscf", "kamcmd"]:
                    return SimpleNamespace(stdout="Peer hss.ims State I_Open Event CEA\n", stderr="", returncode=0)
                return SimpleNamespace(stdout="", stderr="", returncode=0)

            args = imseption._parser().parse_args([
                "setup", "--plmn", "45008", "--imsi", "450080000012345",
                "--ki", "C" * 32, "--opc", "D" * 32,
            ])

            def provision(*args, **kwargs):
                events.append(("provision", None))

            def remove(*args, **kwargs):
                events.append(("remove", read_env(root / ".env")["UE1_IMSI"]))

            with patch.object(imseption.subscriber, "provision", side_effect=provision), \
                    patch.object(imseption.subscriber, "remove", side_effect=remove) as remove_mock:
                imseption._setup(args, config, run=fake_run)
            remove_mock.assert_called_once()

            provision_index = next(i for i, item in enumerate(events) if item[0] == "provision")
            open_peer_indexes = [i for i, item in enumerate(events)
                                 if item[0] == "command" and item[1][:2] == ["docker", "exec"]]
            remove_index = next(i for i, item in enumerate(events) if item[0] == "remove")
            self.assertLess(max(open_peer_indexes), remove_index)
            self.assertLess(remove_index, provision_index)
            self.assertEqual(events[remove_index][1], "450080000012345")

    def test_setup_earfcn_rewrites_enb_conf_stops_the_enb_and_rolls_back(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".env").write_text(
                "MCC=450\nMNC=08\nUE1_IMSI=450080000012345\nUE1_KI=" + "A" * 32 +
                "\nUE1_OP=" + "B" * 32 + "\n", encoding="utf-8"
            )
            (root / "srslte").mkdir()
            conf = root / "srslte" / "enb.conf"
            conf.write_text("[rf]\n# dl_earfcn: EARFCN code for DL\ndl_earfcn = 3150\ntx_gain = 80\n", encoding="utf-8")
            config = {"repo_root": root, "core_compose": root / "core.yaml", "enb_compose": root / "srsenb.yaml",
                      "mongo_container": "mongo", "mysql_container": "mysql"}
            calls = []

            def fake_run(args, **kwargs):
                calls.append(list(args))
                return SimpleNamespace(stdout="", stderr="", returncode=0)

            args = imseption._parser().parse_args(["setup", "--earfcn", "1300"])
            with patch.object(imseption.subscriber, "provision"), patch.object(imseption, "_provision_apns"):
                imseption._setup(args, config, run=fake_run)
            self.assertIn("dl_earfcn = 1300\n", conf.read_text())
            self.assertIn("# dl_earfcn: EARFCN code for DL", conf.read_text())
            self.assertTrue(any("srsenb.yaml" in " ".join(map(str, call)) and "down" in call for call in calls))
            self.assertEqual(testbed.enb_earfcn(config), 1300)

            args = imseption._parser().parse_args(["setup", "--earfcn", "100"])
            with patch.object(imseption.subscriber, "provision", side_effect=RuntimeError("provision failed")), \
                    patch.object(imseption, "_provision_apns"):
                with self.assertRaisesRegex(RuntimeError, "provision failed"):
                    imseption._setup(args, config, run=fake_run)
            self.assertEqual(testbed.enb_earfcn(config), 1300)

            with self.assertRaisesRegex(ValueError, "between 0 and 262143"):
                imseption._setup(imseption._parser().parse_args(["setup", "--earfcn", "300000"]), config, run=fake_run)
            with self.assertRaisesRegex(ValueError, "5G SA gNB"):
                imseption._setup(imseption._parser().parse_args(["setup", "--earfcn", "100"]),
                                 dict(config, ran="nr"), run=fake_run)

    def test_setup_rolls_back_env_and_keeps_old_subscriber_when_cx_wait_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env_path = root / ".env"
            original = (
                "MCC=310\nMNC=260\nUE1_IMSI=310260123456789\nUE1_KI=" + "A" * 32
                + "\nUE1_OP=" + "B" * 32 + "\n# preserve this comment\n"
            )
            env_path.write_text(original, encoding="utf-8")
            config = {
                "repo_root": root, "core_compose": root / "core.yaml",
                "containers": ["mongo", "mysql", "pcscf", "icscf"],
                "pcscf_container": "pcscf", "icscf_container": "icscf",
                "timeouts": {"core_ready_s": 5, "cx_ready_s": 0.001, "pcscf_warmup_s": 0},
            }

            def fake_run(args, **kwargs):
                if args[:2] == ["docker", "ps"]:
                    return SimpleNamespace(stdout="mongo\nmysql\npcscf\nicscf\n", stderr="", returncode=0)
                if args[:4] == ["docker", "exec", "pcscf", "kamcmd"]:
                    return SimpleNamespace(stdout="Peer hss.ims State Closed Event CEA", stderr="", returncode=0)
                if args[:4] == ["docker", "exec", "icscf", "kamcmd"]:
                    return SimpleNamespace(stdout="Peer hss.ims State Closed Event CEA", stderr="", returncode=0)
                return SimpleNamespace(stdout="", stderr="", returncode=0)

            args = imseption._parser().parse_args([
                "setup", "--plmn", "45008", "--imsi", "450080000012345",
                "--ki", "C" * 32, "--opc", "D" * 32,
            ])
            with patch.object(imseption.subscriber, "remove") as remove, \
                    patch.object(imseption.subscriber, "provision") as provision:
                with self.assertRaisesRegex(TimeoutError, "Cx peers"):
                    imseption._setup(args, config, run=fake_run)
            remove.assert_not_called()
            provision.assert_not_called()
            self.assertEqual(env_path.read_text(encoding="utf-8"), original)

    def test_setup_ctrl_c_restores_env_and_recreates_core_after_successful_up(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env_path = root / ".env"
            original = (
                "MCC=310\nMNC=260\nUE1_IMSI=310260123456789\nUE1_KI=" + "A" * 32
                + "\nUE1_OP=" + "B" * 32 + "\n"
            )
            env_path.write_bytes(original.encode())
            os.chmod(env_path, 0o640)
            config = {
                "repo_root": root, "core_compose": root / "core.yaml",
                "containers": ["mongo", "mysql", "pcscf", "icscf"],
                "pcscf_container": "pcscf", "icscf_container": "icscf",
                "mongo_container": "mongo", "mysql_container": "mysql",
                "timeouts": {"core_ready_s": 5, "cx_ready_s": 5, "pcscf_warmup_s": 0},
            }
            commands = []

            def fake_run(args, **kwargs):
                commands.append(list(args))
                if args[:2] == ["docker", "ps"]:
                    return SimpleNamespace(stdout="mongo\nmysql\npcscf\nicscf\n", stderr="", returncode=0)
                return SimpleNamespace(stdout="", stderr="", returncode=0)

            args = imseption._parser().parse_args([
                "setup", "--plmn", "45008", "--imsi", "450080000012345",
                "--ki", "C" * 32, "--opc", "D" * 32,
            ])
            with patch.object(imseption.testbed, "wait_cx_peers", side_effect=[KeyboardInterrupt(), None]), \
                    patch.object(imseption.subscriber, "remove") as remove, \
                    patch.object(imseption.subscriber, "provision") as provision:
                with self.assertRaises(KeyboardInterrupt):
                    imseption._setup(args, config, run=fake_run)

            self.assertEqual(env_path.read_bytes(), original.encode())
            self.assertEqual(env_path.stat().st_mode & 0o777, 0o640)
            self.assertFalse((root / "dl_framework" / "runs" / ".setup_in_progress").exists())
            remove.assert_not_called()
            provision.assert_not_called()
            self.assertEqual(sum(command[:4] == ["docker", "compose", "-f", str(root / "core.yaml")]
                                 and command[-1] == "down" for command in commands), 2)
            self.assertEqual(sum(command[:4] == ["docker", "compose", "-f", str(root / "core.yaml")]
                                 and command[-2:] == ["up", "-d"] for command in commands), 2)

    def test_setup_compose_up_failure_recreates_core_with_restored_env_once(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env_path = root / ".env"
            original = (
                "MCC=310\nMNC=260\nUE1_IMSI=310260123456789\nUE1_KI=" + "A" * 32
                + "\nUE1_OP=" + "B" * 32 + "\n"
            )
            env_path.write_bytes(original.encode())
            config = {
                "repo_root": root, "core_compose": root / "core.yaml",
                "containers": ["mongo", "mysql", "pcscf", "icscf"],
                "pcscf_container": "pcscf", "icscf_container": "icscf",
                "mongo_container": "mongo", "mysql_container": "mysql",
                "timeouts": {"core_ready_s": 5, "cx_ready_s": 5, "pcscf_warmup_s": 0},
            }
            commands = []
            up_env_mcc = []

            def fake_run(args, **kwargs):
                commands.append(list(args))
                if args[:4] == ["docker", "compose", "-f", str(root / "core.yaml")]:
                    if args[-1] == "down":
                        return SimpleNamespace(stdout="", stderr="", returncode=0)
                    if args[-2:] == ["up", "-d"]:
                        up_env_mcc.append(read_env(env_path)["MCC"])
                        if len(up_env_mcc) == 1:
                            raise subprocess.CalledProcessError(1, args, stderr="compose up failed")
                        return SimpleNamespace(stdout="", stderr="", returncode=0)
                if args[:2] == ["docker", "ps"]:
                    return SimpleNamespace(stdout="mongo\nmysql\npcscf\nicscf\n", stderr="", returncode=0)
                if args[:4] in (["docker", "exec", "pcscf", "kamcmd"],
                                ["docker", "exec", "icscf", "kamcmd"]):
                    return SimpleNamespace(stdout="Peer hss.ims State R_Open Event CEA\n", stderr="", returncode=0)
                raise AssertionError(args)

            args = imseption._parser().parse_args([
                "setup", "--plmn", "45008", "--imsi", "450080000012345",
                "--ki", "C" * 32, "--opc", "D" * 32,
            ])
            with patch("builtins.print") as print_mock, \
                    patch.object(imseption.subscriber, "remove") as remove, \
                    patch.object(imseption.subscriber, "provision") as provision:
                with self.assertRaises(subprocess.CalledProcessError):
                    imseption._setup(args, config, run=fake_run)
            remove.assert_not_called()
            provision.assert_not_called()
            self.assertEqual(env_path.read_bytes(), original.encode())
            self.assertEqual(up_env_mcc, ["450", "310"])
            self.assertEqual(sum(command[:4] == ["docker", "compose", "-f", str(root / "core.yaml")]
                                 and command[-2:] == ["up", "-d"] for command in commands), 2)
            self.assertFalse((root / "dl_framework" / "runs" / ".setup_in_progress").exists())
            self.assertIn("restored .env", " ".join(str(call) for call in print_mock.call_args_list))

    def test_setup_provision_failure_after_remove_keeps_marker_and_clear_marker_recovers(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env_path = root / ".env"
            old_imsi = "450080000012345"
            env_path.write_text(
                "MCC=450\nMNC=08\nUE1_IMSI=" + old_imsi + "\nUE1_KI=" + "A" * 32
                + "\nUE1_OP=" + "B" * 32 + "\n",
                encoding="utf-8",
            )
            original = env_path.read_bytes()
            config = {
                "repo_root": root, "mongo_container": "mongo", "mysql_container": "mysql",
            }
            args = imseption._parser().parse_args([
                "setup", "--plmn", "45008", "--imsi", "450080000054321",
                "--ki", "C" * 32, "--opc", "D" * 32,
            ])
            marker = root / "dl_framework" / "runs" / ".setup_in_progress"
            with patch.object(imseption.subscriber, "remove") as remove, \
                    patch.object(imseption.subscriber, "provision", side_effect=RuntimeError("PyHSS 500")):
                with self.assertRaisesRegex(RuntimeError, f"IMSI {old_imsi} was deleted"):
                    imseption._setup(args, config)
            remove.assert_called_once_with(
                old_imsi, root, run=subprocess.run, mongo_container="mongo", mysql_container="mysql"
            )
            self.assertEqual(env_path.read_bytes(), original)
            self.assertTrue(marker.exists())

            retry_args = imseption._parser().parse_args([
                "setup", "--plmn", "45008", "--imsi", "450080000054321",
                "--ki", "C" * 32, "--opc", "D" * 32, "--clear-marker",
            ])
            with patch.object(imseption.subscriber, "remove"), \
                    patch.object(imseption.subscriber, "provision"):
                self.assertEqual(imseption._setup(retry_args, config), 0)
            self.assertFalse(marker.exists())

    def test_setup_refuses_when_interrupted_marker_exists(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = root / "dl_framework" / "runs" / ".setup_in_progress"
            marker.parent.mkdir(parents=True)
            marker.write_text("setup in progress\n", encoding="utf-8")
            args = imseption._parser().parse_args(["setup", "--dry-run"])
            with patch("dl_framework.lib.testbed.recreate_core") as recreate:
                with self.assertRaisesRegex(RuntimeError, "interrupted setup marker"):
                    imseption._setup(args, {"repo_root": root})
            recreate.assert_not_called()
            self.assertTrue(marker.exists())

    def _sim_setup(self, argv, card_imsi, env_imsi="001010000000001"):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".env").write_text(
                f"MCC={env_imsi[:3]}\nMNC={env_imsi[3:5]}\nUE1_IMSI={env_imsi}\nUE1_KI=" + "A" * 32
                + "\nUE1_OP=" + "B" * 32 + "\n", encoding="utf-8",
            )
            args = imseption._parser().parse_args(["setup"] + argv + ["--dry-run"])
            captured = []
            with patch.object(imseption, "read_imsi", return_value=card_imsi) as reader, \
                    patch("builtins.print", side_effect=lambda *a, **k: captured.append(" ".join(str(x) for x in a))):
                code = imseption._setup(args, {"repo_root": root})
            return code, captured, reader, read_env(root / ".env")

    def test_setup_sim_without_imsi_keeps_msin_and_swaps_plmn(self):
        code, captured, _, env = self._sim_setup(["--plmn", "45008", "--sim", "--adm", "12345678"],
                                                 "001010000000001")
        self.assertEqual(code, 0)
        self.assertIn("IMSI: 450080000000001", captured)
        self.assertEqual(env["UE1_IMSI"], "001010000000001")

    def test_setup_plmn_change_takes_the_imsi_from_the_card_not_env(self):
        code, captured, reader, _ = self._sim_setup(
            ["--plmn", "45006", "--adm", "12345678", "--ki", "C" * 32, "--opc", "D" * 32],
            card_imsi="262020000023535", env_imsi="262020000023525")
        self.assertEqual(code, 0)
        reader.assert_called_once()
        self.assertIn("IMSI: 450060000023535", captured)
        self.assertIn("MSISDN: 23535", captured)
        self.assertTrue(any("SIM=yes" in line for line in captured))

    def test_setup_other_card_without_keys_fails_before_any_change(self):
        with self.assertRaisesRegex(ValueError, "pass --ki and --opc"):
            self._sim_setup(["--plmn", "45006", "--adm", "12345678"],
                            card_imsi="262020000023535", env_imsi="262020000023525")

    def test_setup_plmn_change_needs_adm_only_when_the_card_must_be_written(self):
        with self.assertRaisesRegex(ValueError, "--adm is required to write PLMN 45006"):
            self._sim_setup(["--plmn", "45006"], card_imsi="262020000023525", env_imsi="262020000023525")
        code, captured, _, _ = self._sim_setup(["--plmn", "45006"], card_imsi="450060000023525",
                                               env_imsi="262020000023525")
        self.assertEqual(code, 0)
        self.assertTrue(any("SIM=no" in line for line in captured))

    def test_setup_msisdn_argument_overrides_the_imsi_suffix(self):
        code, captured, _, _ = self._sim_setup(["--plmn", "45006", "--adm", "12345678", "--msisdn", "01012345678"],
                                               card_imsi="262020000023525", env_imsi="262020000023525")
        self.assertEqual(code, 0)
        self.assertIn("MSISDN: 01012345678", captured)

    def test_setup_explicit_imsi_must_match_the_card(self):
        with self.assertRaisesRegex(ValueError, "does not match the SIM in the reader"):
            self._sim_setup(["--plmn", "45006", "--sim", "--adm", "12345678", "--imsi", "450060000023525"],
                            card_imsi="262020000023535", env_imsi="262020000023525")

    def test_setup_clear_marker_keeps_marker_on_dry_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".env").write_text(
                "MCC=450\nMNC=08\nUE1_IMSI=450080000012345\nUE1_KI=" + "A" * 32
                + "\nUE1_OP=" + "B" * 32 + "\n", encoding="utf-8",
            )
            marker = root / "dl_framework" / "runs" / ".setup_in_progress"
            marker.parent.mkdir(parents=True)
            marker.write_text("setup in progress\n", encoding="utf-8")
            args = imseption._parser().parse_args(["setup", "--clear-marker", "--dry-run"])
            self.assertEqual(imseption._setup(args, {"repo_root": root}), 0)
            self.assertEqual(marker.read_text(encoding="utf-8"), "setup in progress\n")

    def test_setup_clear_marker_keeps_marker_when_argument_validation_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".env").write_text(
                "MCC=450\nMNC=08\nUE1_IMSI=450080000012345\nUE1_KI=" + "A" * 32
                + "\nUE1_OP=" + "B" * 32 + "\n", encoding="utf-8",
            )
            marker = root / "dl_framework" / "runs" / ".setup_in_progress"
            marker.parent.mkdir(parents=True)
            marker.write_text("setup in progress\n", encoding="utf-8")
            args = imseption._parser().parse_args(["setup", "--clear-marker", "--imsi", "invalid"])
            with self.assertRaisesRegex(ValueError, "15 digits"):
                imseption._setup(args, {"repo_root": root})
            self.assertEqual(marker.read_text(encoding="utf-8"), "setup in progress\n")


    def test_pcscf_listening_ignores_loopback_and_waits_for_its_own_address(self):
        outputs = iter(["", "LISTEN 0 1024 127.0.0.1:5060 0.0.0.0:*\n",
                        "LISTEN 0 1024 127.0.0.1:5060 0.0.0.0:*\nLISTEN 0 1024 172.22.0.21:5060 0.0.0.0:*\n"])
        calls = []

        def fake_run(args, **kwargs):
            calls.append(args)
            return SimpleNamespace(returncode=0, stdout=next(outputs), stderr="")

        testbed.wait_pcscf_listening({"pcscf_container": "pcscf", "timeouts": {}}, run=fake_run, sleep=lambda _: None)
        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[0], ["docker", "exec", "pcscf", "ss", "-Hltn", "sport", "=", ":5060"])
        with self.assertRaisesRegex(TimeoutError, "not listening"):
            testbed.wait_pcscf_listening({"pcscf_container": "pcscf", "timeouts": {"pcscf_listen_s": 3}},
                                         run=lambda *a, **k: SimpleNamespace(returncode=0, stdout="", stderr=""),
                                         sleep=lambda _: None)


if __name__ == "__main__":
    unittest.main()
