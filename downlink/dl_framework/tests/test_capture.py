import gzip
import json
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from dl_framework.lib.capture import (deduplicate_messages, extract_sip, parse_tshark_json,
                                   extract_gtp_sip, gtp_message_delivery, pcap_markers, xfrm_snapshot,
                                   detach_request_observed)
from dl_framework.lib.oracle import is_deregistration
from dl_framework.lib.runner import _ue_ip


class TestCaptureParsing(unittest.TestCase):
    def test_detach_confirmation_requires_s1ap_downlink_and_nas_detach(self):
        calls = []

        def fake_run(command, **kwargs):
            calls.append(command)
            return SimpleNamespace(stdout=(
                "Frame 1: UplinkNASTransport\n"
                "S1AP UplinkNASTransport\n"
                "NAS EPS Mobility Management: Detach request\n"
                "Frame 2: DownlinkNASTransport\n"
                "S1AP DownlinkNASTransport\n"
                "NAS EPS Mobility Management: Attach accept\n"
            ),
                                   stderr="", returncode=0)

        self.assertFalse(detach_request_observed("capture.pcap", run=fake_run))
        self.assertEqual(calls[0][0:4], ["tshark", "-r", "capture.pcap", "-Y"])
        self.assertIn("s1ap && nas_eps", calls[0])

    def test_downlink_detach_request_in_one_tshark_packet_is_confirmed(self):
        def fake_run(command, **kwargs):
            return SimpleNamespace(stdout=(
                "Frame 7: 94 bytes on wire\n"
                "S1AP DownlinkNASTransport\n"
                "NAS EPS Mobility Management: Detach request\n"
            ), stderr="", returncode=0)

        self.assertTrue(detach_request_observed("capture.pcap", run=fake_run))

    def test_gtp_message_delivery_matches_identity_and_downlink_leg(self):
        def packet(outer_src, outer_dst, call_id="probe-call", inner_id="0x3344"):
            return {"_source": {"layers": {
                "frame": {"frame.protocols": "eth:ip:udp:gtp:ip:udp:sip"},
                "ip": [
                    {"ip.src": outer_src, "ip.dst": outer_dst, "ip.id": "0x9000"},
                    {"ip.src": "172.22.0.21", "ip.dst": "192.168.101.2", "ip.id": inner_id},
                ],
                "udp": [{"udp.srcport": "2152", "udp.dstport": "2152"},
                        {"udp.srcport": "5060", "udp.dstport": "5060"}],
                "gtp": {"gtp.teid": "0x00000001"},
                "sip": {"sip.Request-Line": "MESSAGE sip:subscriber@ims.example SIP/2.0",
                        "sip.Method": "MESSAGE", "sip.Call-ID": call_id,
                        "sip.CSeq": "1 MESSAGE"},
            }}}

        identity = {"call_id": "probe-call", "cseq": 1, "ip_id": 0x3344}
        messages = parse_tshark_json(json.dumps([
            packet("172.22.0.8", "172.22.0.6"),
            packet("172.22.0.7", "172.22.0.22"),
        ]))
        self.assertEqual(len(messages), 2)
        self.assertTrue(messages[0]["gtp"])
        self.assertEqual(messages[0]["outer_src"], "172.22.0.8")
        self.assertEqual(messages[1]["outer_dst"], "172.22.0.22")
        self.assertTrue(gtp_message_delivery(
            messages, identity, ue_ip="192.168.101.2", pcscf_ip="172.22.0.21", upf_ip="172.22.0.8",
            srs_enb_ip="172.22.0.22",
        )["observed"])

        wrong_identity = parse_tshark_json(json.dumps([packet("172.22.0.7", "172.22.0.22", inner_id="0x3345")]))
        self.assertFalse(gtp_message_delivery(
            wrong_identity, identity, ue_ip="192.168.101.2", pcscf_ip="172.22.0.21", upf_ip="172.22.0.8",
            srs_enb_ip="172.22.0.22",
        )["observed"])
        upf_copy = parse_tshark_json(json.dumps([packet("172.22.0.8", "172.22.0.6")]))
        self.assertFalse(gtp_message_delivery(
            upf_copy, identity, ue_ip="192.168.101.2", pcscf_ip="172.22.0.21", upf_ip="172.22.0.8",
            srs_enb_ip="172.22.0.22",
        )["observed"])
        # 5G SA: the UPF tunnels directly to the gNB.
        sa_copy = parse_tshark_json(json.dumps([packet("172.22.0.8", "172.22.0.37")]))
        self.assertTrue(gtp_message_delivery(
            sa_copy, identity, ue_ip="192.168.101.2", pcscf_ip="172.22.0.21", upf_ip="172.22.0.8",
            srs_enb_ip="172.22.0.37",
        )["observed"])

        # A TCP MESSAGE carries no known IP ID: Call-ID and CSeq identify it.
        tcp_identity = {"call_id": "probe-call", "cseq": 1, "ip_id": None}
        self.assertTrue(gtp_message_delivery(
            messages, tcp_identity, ue_ip="192.168.101.2", pcscf_ip="172.22.0.21", upf_ip="172.22.0.8",
            srs_enb_ip="172.22.0.22",
        )["observed"])
        other_call = parse_tshark_json(json.dumps([packet("172.22.0.7", "172.22.0.22", call_id="other")]))
        self.assertFalse(gtp_message_delivery(
            other_call, tcp_identity, ue_ip="192.168.101.2", pcscf_ip="172.22.0.21", upf_ip="172.22.0.8",
            srs_enb_ip="172.22.0.22",
        )["observed"])

    def test_gtp_sip_extraction_keeps_duplicate_ip_headers(self):
        calls = []

        def fake_run(args, **kwargs):
            calls.append(args)
            return SimpleNamespace(stdout="[]")

        self.assertEqual(extract_gtp_sip("probe.pcap", run=fake_run), [])
        self.assertIn("--no-duplicate-keys", calls[0])
        # Without this, the tunnelled copies of a TCP MESSAGE count as retransmissions of the
        # bare one and tshark leaves them undissected, hiding the RAN-bound copy.
        self.assertEqual(calls[0][calls[0].index("-o") + 1], "tcp.analyze_sequence_numbers:FALSE")

        self.assertEqual(extract_gtp_sip("probe.pcap", run=fake_run, sip_ports=[9200, 5060]), [])
        self.assertEqual([calls[1][index + 1] for index, value in enumerate(calls[1])
                          if value == "-d"], ["udp.port==9200,sip", "tcp.port==9200,sip",
                                              "udp.port==5060,sip", "tcp.port==5060,sip"])
        self.assertIn("-Y", calls[1])

    def test_sip_extraction_reads_a_capture_cut_inside_a_packet(self):
        # Heavy host traffic made every live read of a growing pcap end mid-packet (tshark status 2).
        def cut_short(command, **kwargs):
            raise subprocess.CalledProcessError(2, command, output="[]", stderr=(
                'tshark: The file "tc.pcap" appears to have been cut short in the middle of a packet.'))

        def other_failure(command, **kwargs):
            raise subprocess.CalledProcessError(2, command, output="", stderr="tshark: no such file")

        with patch("dl_framework.lib.capture._since_reset", side_effect=lambda path, messages: messages):
            self.assertEqual(extract_sip("tc.pcap", run=cut_short), [])
        with self.assertRaises(subprocess.CalledProcessError):
            extract_sip("tc.pcap", run=other_failure)

    def test_sip_extraction_decodes_the_message_port_as_sip(self):
        # tshark gives some UE port numbers to another protocol (UDP 8600 is ASTERIX); a MESSAGE
        # injected to such a port-s was not read as SIP, so the UE's 200 had no request to match.
        calls = []

        def fake_run(args, **kwargs):
            calls.append(args)
            return SimpleNamespace(stdout="[]")

        with patch("dl_framework.lib.capture._since_reset", side_effect=lambda pcap, messages: messages):
            self.assertEqual(extract_sip("probe.pcap", run=fake_run, sip_ports=[8600]), [])
        self.assertEqual([calls[0][index + 1] for index, value in enumerate(calls[0]) if value == "-d"],
                         ["udp.port==8600,sip", "tcp.port==8600,sip"])
        self.assertEqual(calls[0][calls[0].index("-Y") + 1], "sip && !gtp")

    def test_capture_merges_security_client_header_lines(self):
        packet = {"_source": {"layers": {
            "frame": {"frame.protocols": "ip:udp:sip"},
            "ip": {"ip.src": "192.0.2.2", "ip.dst": "192.0.2.1"},
            "udp": {"udp.srcport": "5060", "udp.dstport": "5060"},
            "sip": {
                "sip.Request-Line": "REGISTER sip:ims.example SIP/2.0",
                "sip.Call-ID": "capture-offers", "sip.CSeq": "1 REGISTER",
                "sip.Security-Client": [
                    "ipsec-3gpp; alg=hmac-sha-1-96",
                    "ipsec-3gpp; ealg=des-ede3-cbc; alg=hmac-md5-96",
                ],
            },
        }}}
        message = parse_tshark_json(json.dumps([packet]))[0]
        self.assertEqual(message["headers"]["Security-Client"],
                         "ipsec-3gpp; alg=hmac-sha-1-96, ipsec-3gpp; ealg=des-ede3-cbc; alg=hmac-md5-96")

    def test_capture_keeps_expires_so_deregistration_is_detected(self):
        packet = {"_source": {"layers": {
            "frame": {"frame.protocols": "ip:tcp:sip"},
            "ip": {"ip.src": "172.22.0.21", "ip.dst": "172.22.0.19"},
            "tcp": {"tcp.srcport": "5060", "tcp.dstport": "4060"},
            "sip": {
                "sip.Request-Line": "REGISTER sip:ims.example SIP/2.0",
                "sip.Call-ID": "capture-dereg", "sip.CSeq": "3 REGISTER",
                "sip.Expires": "0",
            },
        }}}
        message = parse_tshark_json(json.dumps([packet]))[0]
        self.assertEqual(message["headers"]["Expires"], "0")
        self.assertTrue(is_deregistration(message))

    def test_real_tshark_json_uses_plain_header_values(self):
        fixture = Path("dl_framework/tests/fixtures/tshark_register.json").read_text(encoding="utf-8")
        messages = parse_tshark_json(fixture)
        self.assertEqual(len(messages), 1)
        register = messages[0]
        self.assertEqual(register["method"], "REGISTER")
        self.assertEqual(register["cseq"], 1)
        self.assertEqual(register["call_id"], "fixture-call")
        self.assertEqual(register["from"], "<sip:450080000012345@ims.example>;tag=abc")
        self.assertEqual(register["headers"]["Via"],
                         "SIP/2.0/UDP 192.168.101.2:5062;branch=z9hG4bKabc;rport")
        self.assertEqual(register["headers"]["To"], "<sip:450080000012345@ims.example>")
        self.assertEqual(register["headers"]["Contact"],
                         '<sip:450080000012345@192.168.101.2:5062>;+sip.instance="<urn:gsma:imei:1>"')
        self.assertEqual(register["headers"]["Security-Client"],
                         "ipsec-3gpp; ealg=aes-cbc; alg=hmac-sha-1-96; port-c=5062; port-s=5063")
        self.assertEqual(_ue_ip(register), "192.168.101.2")

    def test_extract_sip_enables_null_esp_decode(self):
        calls = []

        def fake_run(args, **kwargs):
            calls.append(args)
            return SimpleNamespace(stdout="[]")

        self.assertEqual(extract_sip("sample.pcap", run=fake_run), [])
        self.assertIn("-o", calls[0])
        option_index = calls[0].index("-o")
        self.assertEqual(calls[0][option_index + 1], "esp.enable_null_encryption_decode_heuristic:TRUE")
        self.assertEqual(calls[0][calls[0].index("-Y") + 1], "sip && !gtp")
        # SIP-over-TCP is reassembled on the plain leg only when GTP is not dissected.
        self.assertEqual(calls[0][calls[0].index("--disable-protocol") + 1], "gtp")

    def test_tcp_sip_keeps_sip_cseq_not_tcp_sequence(self):
        packet = {"_source": {"layers": {
            "frame": {"frame.protocols": "eth:ip:tcp:sip", "frame.time_epoch": "1.0"},
            "ip": {"ip.src": "192.0.2.10", "ip.dst": "192.0.2.20", "ip.id": "0x0011"},
            "tcp": {"tcp.srcport": "5060", "tcp.dstport": "5060", "tcp.seq": "483"},
            "sip": {
                "sip.Request-Line": "REGISTER sip:ims.example SIP/2.0",
                "sip.msg_hdr_tree": {"sip.CSeq": "17 REGISTER",
                                     "sip.CSeq_tree": {"sip.CSeq.seq": "17",
                                                        "sip.CSeq.method": "REGISTER"}},
            },
        }}}
        message = parse_tshark_json(json.dumps([packet]))[0]
        self.assertEqual(message["cseq"], 17)
        self.assertEqual(message["cseq_method"], "REGISTER")
        self.assertEqual(message["transport"], "tcp")

    def test_real_sanity_fixture_collapses_six_packet_copies(self):
        fixture_path = Path("dl_framework/tests/fixtures/real_sanity_sip.json.gz")
        text = gzip.open(fixture_path, "rt", encoding="utf-8").read()
        packets = parse_tshark_json(text)
        ue_register = next(message for message in packets
                           if message.get("method") == "REGISTER" and message.get("cseq") == 1
                           and message.get("src") == "192.168.101.2")
        key = (ue_register["src"], ue_register["dst"], ue_register["ip_id"],
               ue_register["transport"], ue_register["src_port"], ue_register["dst_port"])
        copies = [message for message in packets if (
            message.get("src"), message.get("dst"), message.get("ip_id"), message.get("transport"),
            message.get("src_port"), message.get("dst_port")) == key]
        collapsed = [message for message in deduplicate_messages(packets) if (
            message.get("src"), message.get("dst"), message.get("ip_id"), message.get("transport"),
            message.get("src_port"), message.get("dst_port")) == key]
        self.assertEqual(len(copies), 6)
        self.assertEqual(len(collapsed), 1)
        self.assertIn("DEVICE-IMEI-REDACTED", text)
        self.assertNotRegex(text, r"imei:\d{8}")
        for secret_field in ("sip.auth.ck", "sip.auth.ik"):
            self.assertNotRegex(text, r'"%s":"\\"[0-9a-f]*[1-9a-f][0-9a-f]*\\"' % secret_field)

    def test_ipv6_fallback_deduplicates_only_within_fifty_ms(self):
        base = {"src": "2001:db8::1", "dst": "2001:db8::2", "transport": "udp",
                "src_port": 5060, "dst_port": 5060, "call_id": "v6-call", "cseq": 1,
                "method": "REGISTER", "status": None,
                "headers": {"Via": "SIP/2.0/UDP [2001:db8::1];branch=z9hG4bKv6"}}
        packets = [{**base, "time": 1.0}, {**base, "time": 1.04}, {**base, "time": 1.06}]
        self.assertEqual(len(deduplicate_messages(packets)), 2)

    def test_xfrm_snapshot_requests_byte_counters(self):
        calls = []
        fixture = Path("dl_framework/tests/fixtures/xfrm_real.txt").read_text(encoding="utf-8")

        def fake_run(args, **kwargs):
            calls.append(args)
            return SimpleNamespace(stdout=fixture)

        result = xfrm_snapshot("pcscf-test", run=fake_run)
        self.assertIn("lifetime current:\n", result)
        self.assertRegex(result, r"\d+\(bytes\), \d+\(packets\)")
        self.assertIn("ip -s xfrm state", calls[0][-1])
        self.assertEqual(calls[0][2], "pcscf-test")

    def test_packet_decoded_from_esp_is_marked(self):
        packet = {"_source": {"layers": {
            "frame": {"frame.protocols": "eth:ip:esp:sip"},
            "esp": {"esp.spi": "0x1234"},
            "sip": {"sip.Method": "REGISTER", "sip.CSeq.seq": "2", "sip.CSeq.method": "REGISTER",
                    "sip.Call-ID": "esp-call"},
        }}}
        message = parse_tshark_json(json.dumps([packet]))[0]
        self.assertTrue(message["via_esp"])
        self.assertEqual(message["method"], "REGISTER")

    def test_esp_marker_uses_null_encryption_heuristic(self):
        calls = []

        def fake_run(args, **kwargs):
            calls.append(args)
            return SimpleNamespace(stdout="1\n")

        self.assertEqual(pcap_markers("sample.pcap", run=fake_run), {
            "esp_observed": True, "attach_packet_observed": True,
        })
        self.assertEqual(calls[0][calls[0].index("-o") + 1],
                         "esp.enable_null_encryption_decode_heuristic:TRUE")


if __name__ == "__main__":
    unittest.main()
