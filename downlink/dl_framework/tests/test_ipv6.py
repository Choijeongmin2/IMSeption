"""A UE may register over IPv6 (some carrier profiles ask for an IPv6-only IMS bearer)."""

import socket
import struct
import unittest
from unittest import mock
from types import SimpleNamespace

from dl_framework.lib import capture, oracle, runner, sender, subscriber, testbed

UE6 = "2001:230:babe:2:c6b:f9be:fead:1987"
PCSCF6 = "fd00:172:22::1:21"


def register(contact, via, src=None):
    return {"method": "REGISTER", "headers": {"Contact": contact, "Via": via}, "src": src}


class FakeSocket:
    def __init__(self, *args):
        self.args, self.options, self.sent, self.closed = args, [], None, False

    def setsockopt(self, *args):
        self.options.append(args)

    def sendto(self, packet, address):
        self.sent = (packet, address)

    def close(self):
        self.closed = True


class TestIpv6Sender(unittest.TestCase):
    def test_udp6_packet_has_a_valid_checksum_and_no_ip_id(self):
        packet = sender.build_udp6_packet(PCSCF6, UE6, 5060, 5062, b"hello")
        version_class_flow, payload_length, next_header, hop_limit = struct.unpack("!IHBB", packet[:8])
        self.assertEqual((version_class_flow >> 28, payload_length, next_header), (6, 8 + 5, socket.IPPROTO_UDP))
        self.assertEqual(packet[8:24], socket.inet_pton(socket.AF_INET6, PCSCF6))
        self.assertEqual(packet[24:40], socket.inet_pton(socket.AF_INET6, UE6))
        pseudo = packet[8:40] + struct.pack("!IBBBB", payload_length, 0, 0, 0, socket.IPPROTO_UDP)
        # A correct checksum makes the one's-complement sum over the pseudo-header and datagram zero.
        self.assertEqual(sender._checksum(pseudo + packet[40:]), 0)

    def test_send_plain_to_an_ipv6_ue_uses_an_ipv6_raw_socket(self):
        created = []

        def sock_factory(*args):
            created.append(FakeSocket(*args))
            return created[-1]

        result = sender.send_plain(PCSCF6, 5060, UE6, 5062, "262020000023530", body="probe",
                                   sock_factory=sock_factory, call_id="probe-call", identification=7)
        sock = created[0]
        self.assertEqual(sock.args, (socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW))
        packet, address = sock.sent
        self.assertEqual(address, (UE6, 0))
        self.assertEqual(sock.options, [])  # IP_HDRINCL is an IPv4 option
        self.assertIn(f"Via: SIP/2.0/UDP [{PCSCF6}]:5060;".encode(), packet)
        self.assertEqual(result["destination"], f"[{UE6}]:5062")
        self.assertIsNone(result["ip_id"])
        self.assertEqual(int(result["destination"].rsplit(":", 1)[1]), 5062)


class TestIpv6Addresses(unittest.TestCase):
    def test_the_ue_address_is_read_from_a_bracketed_contact(self):
        message = register(f"<sip:[{UE6}]:5060>;+g.3gpp.smsip", f"SIP/2.0/TCP [{UE6}]:5060;branch=z9hG4bK1")
        self.assertEqual(runner._ue_ip(message), UE6)
        self.assertEqual(oracle.infer_ue_ip([message]), UE6)

    def test_ipv4_is_still_read_the_same_way(self):
        message = register("<sip:user@192.168.101.2:5060>", "SIP/2.0/UDP 192.168.101.2:5060;branch=z9hG4bK1")
        self.assertEqual(runner._ue_ip(message), "192.168.101.2")

    def test_the_pcscf_log_spelling_of_an_address_is_made_canonical(self):
        line = ("[imseption] ts=1.0 REGISTER attempt=1 source=FD00:172:22:0:0:0:1:21 port=5060 call-id=a cseq=1"
                " | Security-Client= | Security-Verify= | Authorization=")
        self.assertEqual(oracle.registers_from_pcscf_log(line)[0]["src"], PCSCF6)

    def test_the_pcscf_address_follows_the_family_of_the_ue(self):
        run = lambda *args, **kwargs: SimpleNamespace(stdout=f"172.22.0.21 {PCSCF6}\n")
        self.assertEqual(runner._pcscf_ip("pcscf", run=run, like=UE6), PCSCF6)
        self.assertEqual(runner._pcscf_ip("pcscf", run=run, like="192.168.101.2"), "172.22.0.21")
        self.assertEqual(runner._pcscf_ip("pcscf", run=run), "172.22.0.21")
        ipv4_only = lambda *args, **kwargs: SimpleNamespace(stdout="172.22.0.21 \n")
        self.assertEqual(runner._pcscf_ip("pcscf", run=ipv4_only, like=UE6), "")

    def test_delivery_is_matched_against_either_pcscf_address(self):
        identity = {"call_id": "probe-call", "cseq": 1, "ip_id": None}
        message = {"gtp": True, "method": "MESSAGE", "call_id": "probe-call", "cseq": 1, "ip_id": None,
                   "src": PCSCF6, "dst": UE6, "outer_src": "172.22.0.8", "outer_dst": "172.22.0.22"}
        found = capture.gtp_message_delivery([message], identity, ue_ip=UE6,
                                             pcscf_ip=testbed.pcscf_addresses({"PCSCF_IP": "172.22.0.21"}),
                                             upf_ip="172.22.0.8", srs_enb_ip="172.22.0.22")
        self.assertTrue(found["observed"])
        other = capture.gtp_message_delivery([dict(message, src="fd00:172:22::1:99")], identity, ue_ip=UE6,
                                             pcscf_ip=testbed.pcscf_addresses({"PCSCF_IP": "172.22.0.21"}),
                                             upf_ip="172.22.0.8", srs_enb_ip="172.22.0.22")
        self.assertFalse(other["observed"])


class TestIpv6Testbed(unittest.TestCase):
    ENV = {"PCSCF_IP": "172.22.0.21", "UE_IPV4_IMS": "192.168.101.0/24", "UPF_IP": "172.22.0.8"}

    def test_the_plaintext_route_also_covers_the_ipv6_ims_pool(self):
        calls = []

        def fake_run(args, **kwargs):
            calls.append(args)
            return SimpleNamespace(stdout="192.168.101.1 via 172.22.0.8 dev br-test", stderr="", returncode=0)

        result = testbed.prepare_plaintext_route(self.ENV, run=fake_run)
        self.assertTrue(result["available"])
        self.assertEqual(result["ipv6"], {"available": True, "upf_ip": testbed.DEFAULT_UPF_IPV6,
                                          "network": testbed.IMS_IPV6_POOL})
        self.assertIn(["sudo", "-n", "ip", "-6", "route", "replace", testbed.IMS_IPV6_POOL, "via",
                       testbed.DEFAULT_UPF_IPV6], calls)

    def test_the_ims_apn_is_subscribed_as_ipv4v6_only_when_asked(self):
        def ims_type(**kwargs):
            document = subscriber._open5gs_document("262020000023530", "23530", "A" * 32, "B" * 32, "8000", "",
                                                    "mme.example", "epc.example", **kwargs)
            return {item["name"]: item["type"] for item in document["slice"][0]["session"]}

        self.assertEqual(ims_type(), {"internet": 1, "ims": 1})
        self.assertEqual(ims_type(ims_ipv6=True), {"internet": 1, "ims": 3})
        # The SA gNB rejects IPv4v6: single-stack there, and sanity's choice for the UE wins.
        self.assertEqual(ims_type(ims_ipv6=True, ran="nr"), {"internet": 1, "ims": 2})
        self.assertEqual(ims_type(ims_ipv6=True, ran="nr", ims_type=1), {"internet": 1, "ims": 1})
        self.assertEqual(ims_type(ran="nr"), {"internet": 1, "ims": 1})

    def test_sa_sanity_grants_the_address_family_the_ue_asks_for(self):
        from dl_framework.lib import runner
        cases = [(3, 1, True, 2, True), (3, 2, True, 2, False), (1, 2, True, 1, True),
                 (2, 1, True, 2, True), (3, 1, False, 1, False), (2, 1, False, 1, False)]
        for requested, current, ipv6, wanted, changed in cases:
            written, logs = [], []
            with mock.patch.object(runner.capture, "requested_pdu_session_type", return_value=requested), \
                    mock.patch.object(runner.subscriber, "ims_session_type", return_value=current), \
                    mock.patch.object(runner.subscriber, "set_ims_session_type",
                                      side_effect=lambda imsi, value, **kw: written.append(value)), \
                    mock.patch.object(runner, "_env", return_value={"IMSEPTION_IMS_IPV6": "1" if ipv6 else ""}):
                result = runner._match_ims_session_type({"mongo_container": "mongo"}, "262020000023530", "x.pcap",
                                                        None, lambda _: None, lambda level, text: logs.append(text))
            self.assertEqual((result, written), (changed, [wanted] if changed else []), (requested, current, ipv6))


if __name__ == "__main__":
    unittest.main()
