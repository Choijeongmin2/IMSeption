import json
import io
import socket
import struct
import sys
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from contextlib import redirect_stdout
from unittest.mock import patch

from dl_framework.lib.sender import (_checksum, _gsm7_pack, build_sip_message, build_sms_deliver_rpdu,
                                  build_udp_packet, send_message, send_plain)
from dl_framework.lib import sender_cli


class FakeSocket:
    def __init__(self, *args):
        self.args = args
        self.options = []
        self.sent = None
        self.closed = False

    def setsockopt(self, *args):
        self.options.append(args)

    def sendto(self, packet, address):
        self.sent = (packet, address)

    def close(self):
        self.closed = True


class TestSender(unittest.TestCase):
    def test_build_udp_packet_has_valid_ipv4_and_udp_checksums(self):
        payload = b"MESSAGE sip:123@ims.example SIP/2.0\r\n\r\n"
        packet = build_udp_packet("192.0.2.10", "192.0.2.20", 5060, 5062, payload, identification=7)
        ip_header = packet[:20]
        self.assertEqual(_checksum(ip_header), 0)
        total_length = struct.unpack("!H", ip_header[2:4])[0]
        udp = packet[20:total_length]
        pseudo = ip_header[12:20] + struct.pack("!BBH", 0, socket.IPPROTO_UDP, len(udp))
        self.assertEqual(_checksum(pseudo + udp), 0)
        self.assertEqual(struct.unpack("!H", udp[4:6])[0], len(udp))

    def test_protected_message_targets_ue_and_uses_injected_transport(self):
        calls = []

        def fake_run(args, **kwargs):
            calls.append((args, kwargs))
            return type("Result", (), {"stdout": "queued"})()

        result = send_message(
            {"from": "5060", "to": "5060", "protected": True, "body": "probe"},
            url="http://192.0.2.1:7090", msisdn="55501", destination="450080000012345",
            imsi="450080000012345", ue_ip="192.0.2.2", pcscf_ip="192.0.2.1", run=fake_run,
        )
        self.assertEqual(result.stdout, "queued")
        args = calls[0][0]
        self.assertEqual(args[:3], ["curl", "-fsS", "http://192.0.2.1:7090?msisdn=55501&to=450080000012345&text=probe"])
        self.assertEqual(parse_qs(urlparse(args[2]).query), {
            "msisdn": ["55501"], "to": ["450080000012345"], "text": ["probe"],
        })

    def test_send_plain_uses_raw_socket_and_returns_delivery_identity(self):
        created = []

        def sock_factory(*args):
            sock = FakeSocket(*args)
            created.append(sock)
            return sock

        result = send_plain("192.0.2.1", 5060, "192.0.2.2", 5062, "450080000012345",
                            body="probe", sock_factory=sock_factory, call_id="probe-call", identification=7)
        sock = created[0]
        self.assertEqual(sock.args, (socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW))
        self.assertTrue(sock.closed)
        packet, address = sock.sent
        self.assertEqual(address, ("192.0.2.2", 5062))
        self.assertEqual(packet[20:22], struct.pack("!H", 5060))
        self.assertEqual(result["destination"], "192.0.2.2:5062")
        self.assertEqual(result["call_id"], "probe-call")
        self.assertEqual(result["ip_id"], 7)

    def test_send_plain_returns_identity_after_header_mutation(self):
        created = []

        def sock_factory(*args):
            sock = FakeSocket(*args)
            created.append(sock)
            return sock

        result = send_plain(
            "192.0.2.1", 5060, "192.0.2.2", 5062, "subscriber",
            headers=[
                {"set": {"hf": "Call-ID", "value": "mutated-call"}},
                {"set": {"hf": "CSeq", "value": "17 MESSAGE"}},
            ], sock_factory=sock_factory, identification=7,
        )
        payload = created[0].sent[0][28:].split(b"\r\n\r\n", 1)[0].decode("utf-8") + "\r\n"
        self.assertIn("Call-ID: mutated-call\r\n", payload)
        self.assertIn("CSeq: 17 MESSAGE\r\n", payload)
        self.assertEqual(result["call_id"], "mutated-call")
        self.assertEqual(result["cseq"], 17)

    def test_injected_sms_comes_from_911(self):
        rpdu = build_sms_deliver_rpdu("x", smsc="+821000000000", reference=1, now=0)
        tpdu = rpdu[3 + rpdu[2] + 2:]
        self.assertEqual(tpdu[:5].hex(), "0403" + "81" + "19f1")

    def test_message_body_is_3gpp_sms_rp_data(self):
        self.assertEqual(_gsm7_pack("test"), (4, bytes.fromhex("f4f29c0e")))
        rpdu = build_sms_deliver_rpdu("test", originator="+821012345678", smsc="+821000000000",
                                      reference=5, now=0)
        # RP-DATA n->ms, MR 5, RP-OA +821000000000, empty RP-DA, then the TPDU.
        self.assertEqual(rpdu[:10].hex(), "01050791280100000000")
        self.assertEqual(rpdu[10], 0)
        tpdu = rpdu[12:]
        self.assertEqual(rpdu[11], len(tpdu))
        # SMS-DELIVER, TP-OA 821012345678 (12 digits), PID 0, DCS GSM 7-bit, SCTS 1970-01-01 00:00:00.
        self.assertEqual(tpdu[:11].hex(), "040c91280121436587" + "0000")
        self.assertEqual(tpdu[11:18].hex(), "07101000000000")
        self.assertEqual(tpdu[18:].hex(), "04f4f29c0e")

        message = build_sip_message("sip:a@x", "sip:b@x", "192.0.2.1", 5060, body="test", call_id="c")
        head, body = message.split(b"\r\n\r\n", 1)
        self.assertIn(b"Content-Type: application/vnd.3gpp.sms\r\n", head)
        self.assertIn(f"Content-Length: {len(body)}".encode(), head)
        self.assertEqual(body[0], 0x01)

    def test_sender_cli_accepts_body_starting_with_dash(self):
        output = io.StringIO()
        with patch("dl_framework.lib.sender_cli.send_plain", return_value={"sent": True}) as send, \
                redirect_stdout(output):
            self.assertEqual(sender_cli.main([
                "--source-ip=192.0.2.1", "--source-port=5060", "--destination-ip=192.0.2.2",
                "--destination-port=5062", "--imsi=subscriber", "--body=-x",
            ]), 0)
        self.assertEqual(send.call_args.args[5], "-x")

    def test_plain_message_invokes_sudo_helper_with_active_interpreter(self):
        calls = []

        def fake_run(args, **kwargs):
            calls.append((args, kwargs))
            return type("Result", (), {"returncode": 0, "stdout": json.dumps({
                "call_id": "probe-call", "cseq": 1, "ip_id": 7,
            }), "stderr": ""})()

        result = send_message(
            {"from": "5060", "to": "port-c", "protected": False, "body": "-x"},
            url="http://unused", msisdn="55501", destination="450080000012345", imsi="450080000012345",
            ue_ip="192.0.2.2", pcscf_ip="192.0.2.1", port_c=5062, port_s=5063, run=fake_run,
        )
        self.assertEqual(calls[0][0], ["sudo", "-n", "-v"])
        args, kwargs = calls[1]
        self.assertEqual(args[:4], ["sudo", "-n", sys.executable, "-m"])
        self.assertEqual(args[4], "dl_framework.lib.sender_cli")
        self.assertIn("--body=-x", args)
        self.assertEqual(Path(kwargs["cwd"]), Path(__file__).resolve().parents[2])
        self.assertEqual(result["call_id"], "probe-call")

    def test_plain_message_reports_expired_sudo_credential(self):
        def fake_run(args, **kwargs):
            return type("Result", (), {"returncode": 1, "stdout": "",
                                       "stderr": "sudo: a password is required"})()

        with self.assertRaisesRegex(RuntimeError, "sudo_credential_expired"):
            send_message(
                {"from": "5060", "to": "port-c", "protected": False, "body": "probe"},
                url="http://unused", msisdn="55501", destination="450080000012345", imsi="450080000012345",
                ue_ip="192.0.2.2", pcscf_ip="192.0.2.1", port_c=5062, port_s=5063, run=fake_run,
            )

    def test_plain_message_over_tcp_runs_inside_pcscf_container(self):
        calls = []

        def fake_run(args, **kwargs):
            calls.append((args, kwargs))
            return type("Result", (), {"returncode": 0, "stderr": b"", "stdout": json.dumps({
                "source": "192.0.2.1:41000", "reply": "SIP/2.0 200 OK"}).encode()})()

        result = send_message(
            {"from": "5060", "to": "5060", "protected": False, "body": "probe"},
            url="http://unused", msisdn="55501", destination="450080000012345", imsi="450080000012345",
            ue_ip="192.0.2.2", pcscf_ip="192.0.2.1", run=fake_run, transport="tcp", pcscf_container="pcscf",
        )
        self.assertEqual(len(calls), 1)  # no sudo: docker exec reaches the P-CSCF address directly
        args, kwargs = calls[0]
        self.assertEqual(args[:6], ["docker", "exec", "-i", "pcscf", "python3", "-c"])
        self.assertEqual(args[7:], ["192.0.2.1", "5060", "192.0.2.2", "5060", "2"])
        sip = kwargs["input"]
        self.assertIn(b"Via: SIP/2.0/TCP 192.0.2.1:5060;", sip)
        self.assertEqual(result["transport"], "tcp")
        self.assertIsNone(result["ip_id"])
        self.assertEqual(result["destination"], "192.0.2.2:5060")
        self.assertEqual(result["reply"], "SIP/2.0 200 OK")
        self.assertTrue(result["call_id"])
        compile(args[6], "<tcp-send>", "exec")

    def test_plain_message_leaves_from_the_carrier_profiles_pcscf_port(self):
        # KT_KR registers to P-CSCF port 5080: `from: '5060'` follows it, the UE's own 5060 does not.
        calls = []

        def fake_run(args, **kwargs):
            calls.append((args, kwargs))
            return type("Result", (), {"returncode": 0, "stderr": b"", "stdout": json.dumps({
                "source": "192.0.2.1:5080", "reply": ""}).encode()})()

        for spec_to, sent_to in (("5060", "5060"), ("port-s", "6900")):
            send_message({"from": "5060", "to": spec_to, "protected": False}, url="http://unused", msisdn="55501",
                         imsi="450080000012345", ue_ip="192.0.2.2", pcscf_ip="192.0.2.1", port_c=6901, port_s=6900,
                         run=fake_run, transport="tcp", pcscf_port=5080)
            self.assertEqual(calls[-1][0][7:], ["192.0.2.1", "5080", "192.0.2.2", sent_to, "2"])
            self.assertIn(b"Via: SIP/2.0/TCP 192.0.2.1:5080;", calls[-1][1]["input"])
        send_message({"from": "port-c", "to": "port-s", "protected": False}, url="http://unused", msisdn="55501",
                     imsi="450080000012345", ue_ip="192.0.2.2", pcscf_ip="192.0.2.1", port_c=6901, port_s=6900,
                     run=fake_run, transport="tcp", pcscf_port=5080)
        self.assertEqual(calls[-1][0][7:9], ["192.0.2.1", "6901"])

    def test_plain_message_over_tcp_reports_connect_failure(self):
        def fake_run(args, **kwargs):
            return type("Result", (), {"returncode": 1, "stderr": b"", "stdout": json.dumps({
                "error": "TCP connect to 192.0.2.2:5060 failed: refused"}).encode()})()

        with self.assertRaisesRegex(RuntimeError, "TCP connect to 192.0.2.2:5060 failed"):
            send_message(
                {"from": "5060", "to": "5060", "protected": False, "body": "probe"},
                url="http://unused", msisdn="55501", imsi="450080000012345",
                ue_ip="192.0.2.2", pcscf_ip="192.0.2.1", run=fake_run, transport="tcp",
            )


if __name__ == "__main__":
    unittest.main()
