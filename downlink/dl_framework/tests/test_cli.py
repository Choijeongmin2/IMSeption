import sys
import subprocess
import tempfile
import unittest
from pathlib import Path

from dl_framework.lib.mutator import BASELINE


class TestCLI(unittest.TestCase):
    def test_render_baseline_is_available_and_read_only(self):
        result = subprocess.run(
            ["python3", "dl_framework/imseption.py", "render", "--case-id", "baseline",
             "--suite", "dl_framework/suites/minimum.yaml", "--dry-run"],
            check=True, capture_output=True, text=True,
        )
        self.assertIn(BASELINE, result.stdout)
        self.assertIn('"ipsec_preferred_alg": null', result.stdout)
        self.assertIn("Dry run: no P-CSCF files changed.", result.stdout)

    def test_render_against_preserves_crlf_and_emits_only_wire_reply(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            suite = root / "suite.yaml"
            reply = root / "reply.txt"
            suite.write_text(
                'id: wire\ntarget: 401\nheaders:\n'
                '  - param: {hf: WWW-Authenticate, name: nonce, value: n2}\n', encoding="utf-8"
            )
            original = ("SIP/2.0 401 Unauthorized\r\n"
                        'WWW-Authenticate: Digest realm="ims", nonce="n1"\r\n\r\n')
            reply.write_bytes(original.encode("ascii"))
            result = subprocess.run(
                ["python3", "dl_framework/imseption.py", "render", "--case-id", "wire",
                 "--suite", str(suite), "--dry-run", "--against", str(reply)],
                check=True, capture_output=True,
            )
            self.assertEqual(result.stdout,
                             b'SIP/2.0 401 Unauthorized\r\n'
                             b'WWW-Authenticate: Digest realm="ims", nonce=n2\r\n\r\n')
            self.assertNotIn(b"\\n", result.stdout.replace(b"\r\n", b""))



class EntryPointTests(unittest.TestCase):
    def test_setup_and_sanity_scripts_forward_to_the_subcommands(self):
        for script, command in (("setup.py", "setup"), ("sanity_check.py", "sanity"),
                                ("run_dltest.py", "downlink"), ("run_analyze.py", "analyze")):
            result = subprocess.run([sys.executable, f"dl_framework/{script}", "--help"],
                                    capture_output=True, text=True, check=True)
            self.assertIn(f"usage: imseption {command}", result.stdout)

    def test_run_dltest_also_drives_the_core(self):
        result = subprocess.run([sys.executable, "dl_framework/run_dltest.py", "core", "status"],
                                capture_output=True, text=True)
        # It reaches the core subcommand; whether a testbed answers is not this test's business.
        self.assertNotIn("usage: imseption downlink", result.stdout + result.stderr)

if __name__ == "__main__":
    unittest.main()


class TestCoreCommandAndDefaults(unittest.TestCase):
    def test_default_testbed_is_anchored_to_the_script_not_the_cwd(self):
        from dl_framework import imseption as cli
        args = cli._parser().parse_args(["restore"])
        self.assertEqual(Path(cli._testbed_path(args)),
                         Path(cli.__file__).resolve().parent / "config" / "testbed.yaml")

    def test_core_up_down_and_status_use_configured_compose_and_containers(self):
        from types import SimpleNamespace
        from dl_framework import imseption as cli
        calls = []

        def fake_run(command, **kwargs):
            calls.append(command)
            if command[:3] == ["docker", "ps", "--format"]:
                return SimpleNamespace(stdout="pcscf\nicscf\nmme\n", stderr="", returncode=0)
            if command[-1] == "cdp.list_peers":
                return SimpleNamespace(stdout="Details: {\n State: I_Open\n}\n", stderr="", returncode=0)
            return SimpleNamespace(stdout="", stderr="", returncode=0)

        config = {"core_compose": Path("/repo/volte-deploy.yaml"), "containers": ["pcscf", "icscf", "mme"],
                  "pcscf_container": "pcscf", "icscf_container": "icscf"}
        self.assertEqual(cli._core("up", config, run=fake_run), 0)
        self.assertEqual(calls[-1], ["docker", "compose", "-f", "/repo/volte-deploy.yaml", "up", "-d"])
        self.assertEqual(cli._core("down", config, run=fake_run), 0)
        self.assertEqual(calls[-1], ["docker", "compose", "-f", "/repo/volte-deploy.yaml", "down"])
        self.assertEqual(cli._core("status", config, run=fake_run), 0)
        config["containers"].append("pyhss")
        self.assertEqual(cli._core("status", config, run=fake_run), 1)
