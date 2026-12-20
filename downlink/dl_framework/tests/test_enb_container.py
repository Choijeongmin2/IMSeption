"""The eNB-side mutator in containers, without a radio: a stand-in RAN node reports what it
would have put on the radio, so a test case can be checked end to end on any machine.

    IMSEPTION_ENB_CONTAINER_CHECK=1 python3 -m unittest dl_framework.tests.test_enb_container
"""

import base64
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from dl_framework.lib import enb

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
IMAGE = "docker_open5gs"
NETWORK, PEER, CORE = "imseption-enb-test", "172.31.91.21", "172.31.91.11"
PCSCF, UE = "10.4.128.21", "10.45.0.2"

REGISTER = ("REGISTER sip:ims.test SIP/2.0\r\nVia: SIP/2.0/UDP 10.45.0.2:5060;branch=z9hG4bK1\r\n"
            "From: <sip:1@ims.test>;tag=a\r\nTo: <sip:1@ims.test>\r\nCall-ID: c1\r\nCSeq: 1 REGISTER\r\n"
            "Contact: <sip:1@10.45.0.2:5060>\r\nExpires: 600000\r\n"
            "Security-Client: ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;port-c=6100;port-s=6101\r\n"
            "Content-Length: 0\r\n\r\n")
CHALLENGE = ("SIP/2.0 401 Unauthorized\r\nVia: SIP/2.0/UDP 10.45.0.2:5060;branch=z9hG4bK1\r\n"
             "From: <sip:1@ims.test>;tag=a\r\nTo: <sip:1@ims.test>;tag=b\r\nCall-ID: c1\r\n"
             "CSeq: 1 REGISTER\r\n"
             'WWW-Authenticate: Digest realm="ims.test",nonce="abc",algorithm=AKAv1-MD5\r\n'
             "Security-Server: ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;port-c=6200;port-s=6201\r\n"
             "Content-Length: 0\r\n\r\n")


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], capture_output=True, text=True, **kwargs)


class TestEnbInContainers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("IMSEPTION_ENB_CONTAINER_CHECK") != "1":
            raise unittest.SkipTest("set IMSEPTION_ENB_CONTAINER_CHECK=1 to run the container check")
        if docker("image", "inspect", IMAGE).returncode:
            raise unittest.SkipTest(f"the {IMAGE} image is unavailable")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        (self.work / "uplink.jsonl").write_text(json.dumps(
            {"src": UE, "dst": PCSCF, "sport": 5060, "dport": 5060, "data": REGISTER}) + "\n")
        (self.work / "downlink.jsonl").write_text(json.dumps(
            {"src": PCSCF, "dst": UE, "sport": 5060, "dport": 5060, "data": CHALLENGE}) + "\n")
        for name in ("enb_tunnel_peer.py", "enb_tunnel_core.py"):
            (self.work / name).write_text((FIXTURES / name).read_text(encoding="utf-8"), encoding="utf-8")
        self.work.chmod(0o777)
        self.addCleanup(self.teardown_containers)
        self.teardown_containers()
        docker("network", "create", "--subnet", "172.31.91.0/24", NETWORK)

    def teardown_containers(self):
        docker("rm", "-f", "enb-test-peer", "enb-test-core", enb.NAME)
        docker("network", "rm", NETWORK)

    def start(self, case, uplink_delay=3.0):
        mount = ["-v", f"{self.work}:/w", "-v", f"{ROOT}:/imseption:ro"]
        docker("run", "-d", "--name", "enb-test-peer", "--network", NETWORK, "--ip", PEER, *mount,
               "--entrypoint", "python3", IMAGE, "/w/enb_tunnel_peer.py", CORE, "/w/peer.jsonl",
               "/w/uplink.jsonl", str(uplink_delay), check=True)
        time.sleep(1)
        docker("run", "-d", "--name", enb.NAME, "--network", "container:enb-test-peer",
               "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", *mount, "-w", "/imseption",
               "--entrypoint", "python3", IMAGE, "-m", "dl_framework.lib.enb.daemon",
               "--case-json", json.dumps(case), "--pcscf", PCSCF,
               "--tap", "/w/tap.pcap", "--log", "/w/enb.log", check=True)
        for _ in range(60):
            if "enb mutator ready" in self.log():
                break
            time.sleep(0.25)
        else:
            self.fail("the mutator did not become ready: " + docker("logs", enb.NAME).stderr)
        docker("run", "-d", "--name", "enb-test-core", "--network", NETWORK, "--ip", CORE, *mount,
               "--entrypoint", "python3", IMAGE, "/w/enb_tunnel_core.py", CORE, PEER,
               "/w/downlink.jsonl", "/w/core.jsonl", check=True)

    def finish(self):
        for _ in range(60):
            if "core done" in docker("logs", "enb-test-core").stdout:
                break
            time.sleep(0.5)
        time.sleep(0.5)

    def read(self, name):
        path = self.work / name
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]

    def log(self):
        path = self.work / "enb.log"
        return path.read_text(encoding="utf-8") if path.exists() else ""

    def to_ue(self):
        return self.read("peer.jsonl")

    def test_a_pinned_algorithm_reaches_the_ue_and_the_register_reaches_the_core(self):
        self.start({"headers": [{"param": {"hf": "Security-Server", "name": "ealg",
                                           "value": "des-ede3-cbc"}}]})
        self.finish()
        delivered = self.to_ue()
        self.assertEqual(len(delivered), 1)
        self.assertIn("ealg=des-ede3-cbc", delivered[0]["data"])
        self.assertNotIn("ealg=aes-cbc", delivered[0]["data"])
        self.assertIn("reply replaced status=401 call-id=c1 cseq=1", self.log())
        # The UE's own REGISTER crosses the eNB untouched.
        from_ue = self.read("core.jsonl")
        self.assertEqual(len(from_ue), 1)
        self.assertEqual(from_ue[0]["data"], REGISTER)

    def test_a_status_change_reaches_the_ue(self):
        self.start({"headers": [{"status": {"code": 420, "reason": "Bad Extension"}},
                                {"add": {"hf": "Unsupported", "value": "sec-agree"}}]})
        self.finish()
        delivered = self.to_ue()
        self.assertTrue(delivered[0]["data"].startswith("SIP/2.0 420 Bad Extension\r\n"))
        self.assertIn("Unsupported: sec-agree", delivered[0]["data"])

    def test_no_reply_keeps_the_challenge_from_the_ue(self):
        self.start({"flow": ["no_reply"]})
        self.finish()
        self.assertEqual(self.to_ue(), [])
        self.assertIn("reply withheld status=401 call-id=c1 cseq=1", self.log())
        self.assertEqual(len(self.read("core.jsonl")), 1)  # the uplink still works

    def test_the_forged_200_reaches_the_ue(self):
        self.start({"flow": ["skip_challenge_reply_200"]})
        self.finish()
        delivered = self.to_ue()
        self.assertTrue(delivered[0]["data"].startswith("SIP/2.0 200 OK\r\n"))
        self.assertIn("Service-Route: <sip:scscf.ims.test:6060;lr>", delivered[0]["data"])
        self.assertNotIn("WWW-Authenticate", delivered[0]["data"])

    def test_a_plaintext_message_is_put_on_the_radio_and_not_relayed_to_the_core(self):
        self.start({})
        time.sleep(6)  # the tunnel has to be known before a packet can be sent down it
        sip = b"MESSAGE sip:1@ims.test SIP/2.0\r\nCall-ID: m1\r\nCSeq: 1 MESSAGE\r\nContent-Length: 0\r\n\r\n"
        request = json.dumps({"src": PCSCF, "sport": 5060, "dst": UE, "dport": 6200,
                              "data": base64.b64encode(sip).decode("ascii")})
        result = docker("exec", enb.NAME, "python3", "-m", "dl_framework.lib.enb.daemon",
                        "--send", request)
        self.assertEqual(result.returncode, 0, result.stderr)
        outcome = json.loads(result.stdout.strip().splitlines()[-1])
        self.assertEqual(outcome["destination"], f"{UE}:6200")
        self.finish()
        injected = [item for item in self.to_ue() if item["data"].startswith("MESSAGE ")]
        self.assertEqual(len(injected), 1)
        self.assertEqual((injected[0]["src"], injected[0]["dport"]), (PCSCF, 6200))
        # The core never sees it: the eNB originated it, it was not relayed through the IMS.
        self.assertFalse([item for item in self.read("core.jsonl") if item["data"].startswith("MESSAGE ")])

    def rules_of_the_ran_node(self):
        """The RAN container has no NET_ADMIN of its own, so read its rules from beside it."""
        return docker("run", "--rm", "--network", "container:enb-test-peer", "--cap-add", "NET_ADMIN",
                      "--entrypoint", "iptables", IMAGE, "-S").stdout

    def test_stopping_the_mutator_removes_its_rules_and_lets_it_start_again(self):
        from dl_framework.lib import enb as enb_api
        self.start({})
        self.assertIn("NFQUEUE", docker("exec", enb_api.NAME, "iptables", "-S").stdout)
        enb_api.stop()
        self.assertNotIn(enb_api.NAME, docker("ps", "-a", "--format", "{{.Names}}").stdout)
        self.assertNotIn("NFQUEUE", self.rules_of_the_ran_node())
        # A second case can start in the same namespace.
        docker("run", "-d", "--name", enb_api.NAME, "--network", "container:enb-test-peer",
               "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
               "-v", f"{self.work}:/w", "-v", f"{ROOT}:/imseption:ro", "-w", "/imseption",
               "--entrypoint", "python3", IMAGE, "-m", "dl_framework.lib.enb.daemon",
               "--case-json", "{}", "--pcscf", PCSCF, "--tap", "/w/tap2.pcap", "--log", "/w/enb2.log",
               "--owner", f"{os.getuid()}:{os.getgid()}", check=True)
        for _ in range(60):
            if (self.work / "enb2.log").exists() and "ready" in (self.work / "enb2.log").read_text():
                break
            time.sleep(0.25)
        else:
            self.fail("the second mutator did not become ready: " + docker("logs", enb_api.NAME).stderr)
        # --owner hands the evidence files to the user who started the run.
        self.assertEqual((self.work / "tap2.pcap").stat().st_uid, os.getuid())

    def test_a_malformed_tunnel_packet_does_not_stop_the_mutator(self):
        """Before, one of these unwound the packet loop: the rules came off and the rest of the
        case ran unmutated, with the log still saying the mutator was ready."""
        self.start({"headers": [{"param": {"hf": "Security-Server", "name": "ealg",
                                           "value": "des-ede3-cbc"}}]})
        garbage = ("import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
                   # A bare GTP header, version 1, G-PDU, E flag set: the extension walk runs
                   # straight off the end of a 36-byte packet.
                   "s.sendto(bytes([0x34,0xff,0,0,0,0,1,0x23]),('127.0.0.1',2152))")
        docker("exec", enb.NAME, "python3", "-c", garbage, check=True)
        self.finish()
        # parse_outer now refuses it, so nothing is raised and the loop never sees it; the `try`
        # in serve() is the second line of defence, and its record would show up here.
        self.assertIn(enb.NAME, docker("ps", "--format", "{{.Names}}").stdout)
        delivered = self.to_ue()  # the case still reached the UE
        self.assertEqual(len(delivered), 1)
        self.assertIn("ealg=des-ede3-cbc", delivered[0]["data"])
        self.assertIn("reply replaced status=401", self.log())

    def test_the_tap_holds_both_directions_of_the_ue_leg(self):
        self.start({"headers": [{"status": {"code": 420, "reason": "Bad Extension"}}]})
        self.finish()
        fields = subprocess.run(
            ["tshark", "-r", str(self.work / "tap.pcap"), "-T", "fields",
             "-e", "ip.src", "-e", "sip.Method", "-e", "sip.Status-Code"],
            capture_output=True, text=True)
        if fields.returncode:
            self.skipTest("tshark is unavailable")
        lines = [line.split("\t") for line in fields.stdout.splitlines()]
        self.assertIn([UE, "REGISTER", ""], lines)
        self.assertIn([PCSCF, "", "420"], lines)  # the tap records what the UE received


if __name__ == "__main__":
    unittest.main()
