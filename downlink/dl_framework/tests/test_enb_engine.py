"""The eNB-side mutator: what the UE receives when a compromised eNB applies a test case."""

import unittest

from dl_framework.lib.enb import packet as pkt
from dl_framework.lib.enb.engine import ACCEPT, DROP, Engine, headers_of, split_messages
from dl_framework.lib.enb.packet import ACK, FIN, PSH, RST, SYN

PCSCF, UE, SGW, ENB = "10.4.128.21", "10.45.0.2", "192.168.100.11", "192.168.100.21"
TEID = 0x00000123


def gtp(inner, uplink=False):
    """One G-PDU as it crosses the eNB; uplink goes eNB -> serving gateway."""
    header = b"\x30\xff\x00\x00" + TEID.to_bytes(4, "big")
    src, dst = (ENB, SGW) if uplink else (SGW, ENB)
    return pkt.build_outer(src, dst, header, inner, ip_id=7)


def udp(src, dst, sport, dport, payload):
    return pkt.build_udp(4, src, dst, sport, dport, payload.encode() if isinstance(payload, str) else payload)


REGISTER = ("REGISTER sip:ims.mnc002.mcc262.3gppnetwork.org SIP/2.0\r\n"
            "Via: SIP/2.0/UDP 10.45.0.2:5060;branch=z9hG4bK1\r\n"
            "From: <sip:262020000000001@ims.mnc002.mcc262.3gppnetwork.org>;tag=a\r\n"
            "To: <sip:262020000000001@ims.mnc002.mcc262.3gppnetwork.org>\r\n"
            "Call-ID: call-one\r\n"
            "CSeq: 1 REGISTER\r\n"
            "Contact: <sip:262020000000001@10.45.0.2:5060>;expires=600000\r\n"
            "Expires: 600000\r\n"
            "Security-Client: ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;prot=esp;mod=trans;"
            "spi-c=1111;spi-s=2222;port-c=6100;port-s=6101\r\n"
            "Content-Length: 0\r\n\r\n")

CHALLENGE = ("SIP/2.0 401 Unauthorized\r\n"
             "Via: SIP/2.0/UDP 10.45.0.2:5060;branch=z9hG4bK1\r\n"
             "From: <sip:262020000000001@ims.mnc002.mcc262.3gppnetwork.org>;tag=a\r\n"
             "To: <sip:262020000000001@ims.mnc002.mcc262.3gppnetwork.org>;tag=b\r\n"
             "Call-ID: call-one\r\n"
             "CSeq: 1 REGISTER\r\n"
             "WWW-Authenticate: Digest realm=\"ims.mnc002.mcc262.3gppnetwork.org\",nonce=\"abc\","
             "algorithm=AKAv1-MD5,qop=\"auth\"\r\n"
             "Security-Server: ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;prot=esp;mod=trans;"
             "spi-c=3333;spi-s=4444;port-c=6200;port-s=6201\r\n"
             "Content-Length: 0\r\n\r\n")


class EnbCase(unittest.TestCase):
    """Drive one engine the way the daemon does, and read what the UE would receive."""

    def engine(self, case):
        self.logs = []
        return Engine(case, [PCSCF], log=self.logs.append)

    def register(self, engine, text=REGISTER):
        verdict, replacement = engine.handle("out", gtp(udp(UE, PCSCF, 5060, 5060, text), uplink=True))
        self.assertEqual((verdict, replacement), (ACCEPT, None))

    def reply(self, engine, text=CHALLENGE):
        """Give the engine a downlink reply; return what reaches the UE, or None when dropped."""
        verdict, replacement = engine.handle("in", gtp(udp(PCSCF, UE, 5060, 5060, text)))
        if verdict == DROP:
            return None
        if replacement is None:
            return text
        return pkt.parse_inner(pkt.parse_outer(replacement).inner).data.decode()


class TestFraming(unittest.TestCase):
    def test_a_stream_yields_whole_messages_and_keeps_the_remainder(self):
        messages, rest = split_messages((CHALLENGE + REGISTER[:40]).encode())
        self.assertEqual(messages, [CHALLENGE.encode()])
        self.assertEqual(rest, REGISTER[:40].encode())

    def test_a_body_is_counted_by_content_length(self):
        message = "SIP/2.0 200 OK\r\nCall-ID: x\r\nContent-Length: 4\r\n\r\nbody"
        self.assertEqual(split_messages(message.encode()), ([message.encode()], b""))
        self.assertEqual(split_messages(message[:-1].encode()), ([], message[:-1].encode()))

    def test_compact_header_forms_are_read(self):
        headers = headers_of("SIP/2.0 200 OK\r\ni: call-one\r\nl: 0\r\nCSeq: 2 REGISTER")
        self.assertEqual(headers["call-id"], "call-one")
        self.assertEqual(headers["content-length"], "0")


class TestPacketRoundTrip(unittest.TestCase):
    def test_a_tunnel_packet_survives_parse_and_rebuild(self):
        original = gtp(udp(PCSCF, UE, 5060, 5060, CHALLENGE))
        outer = pkt.parse_outer(original)
        self.assertEqual((outer.src, outer.dst, outer.teid), (SGW, ENB, TEID))
        rebuilt = pkt.build_outer(outer.src, outer.dst, outer.gtp, outer.inner, ip_id=7)
        self.assertEqual(rebuilt, original)

    def test_an_extension_header_is_carried_over(self):
        # PDU session container (5G SA): flags say an extension follows the 4 optional bytes.
        header = b"\x34\xff\x00\x00" + TEID.to_bytes(4, "big") + b"\x00\x00\x00\x85" + b"\x01\x00\x00\x00"
        original = pkt.build_outer(SGW, ENB, header, udp(PCSCF, UE, 5060, 5060, CHALLENGE))
        outer = pkt.parse_outer(original)
        self.assertEqual(outer.gtp[:2] + outer.gtp[4:], header[:2] + header[4:])  # bytes 2:4 are the length
        self.assertEqual(pkt.parse_inner(outer.inner).data.decode(), CHALLENGE)

    def test_a_rebuilt_udp_packet_has_valid_checksums(self):
        inner = pkt.parse_inner(udp(PCSCF, UE, 5060, 5060, "x"))
        rebuilt = pkt.parse_inner(pkt.rebuild_udp(inner, b"longer payload"))
        self.assertEqual(rebuilt.data, b"longer payload")
        self.assertEqual(pkt.checksum(rebuilt.header), 0)
        self.assertEqual(pkt.checksum(pkt._pseudo(rebuilt, pkt.UDP, len(rebuilt.l4)) + rebuilt.l4), 0)

    def test_ipv6_is_parsed_and_rebuilt(self):
        inner = pkt.parse_inner(pkt.build_udp(6, "2001:db8::1", "2001:db8::2", 5060, 5060, b"x"))
        self.assertEqual((inner.version, inner.src, inner.dport), (6, "2001:db8::1", 5060))
        rebuilt = pkt.parse_inner(pkt.rebuild_udp(inner, b"xyz"))
        self.assertEqual(rebuilt.data, b"xyz")
        self.assertEqual(pkt.checksum(pkt._pseudo(rebuilt, pkt.UDP, len(rebuilt.l4)) + rebuilt.l4), 0)


class TestReplyMutation(EnbCase):
    def test_without_a_case_the_reply_is_untouched(self):
        engine = self.engine({})
        self.register(engine)
        self.assertEqual(self.reply(engine), CHALLENGE)

    def test_a_parameter_of_the_challenge_is_rewritten(self):
        engine = self.engine({"headers": [{"param": {"hf": "Security-Server", "name": "ealg",
                                                     "value": "des-ede3-cbc"}}]})
        self.register(engine)
        delivered = self.reply(engine)
        self.assertIn("ealg=des-ede3-cbc", delivered)
        self.assertNotIn("ealg=aes-cbc", delivered)
        self.assertIn("spi-s=4444", delivered)  # the rest of the header is the core's own
        self.assertIn("param Security-Server", self.logs)

    def test_a_header_is_removed(self):
        engine = self.engine({"headers": [{"remove": {"hf": "Security-Server"}}]})
        self.register(engine)
        delivered = self.reply(engine)
        self.assertNotIn("Security-Server", delivered)
        self.assertIn("WWW-Authenticate", delivered)

    def test_the_status_line_is_replaced(self):
        engine = self.engine({"headers": [{"status": {"code": 420, "reason": "Bad Extension"}},
                                          {"add": {"hf": "Unsupported", "value": "sec-agree"}}]})
        self.register(engine)
        delivered = self.reply(engine)
        self.assertTrue(delivered.startswith("SIP/2.0 420 Bad Extension\r\n"))
        self.assertIn("Unsupported: sec-agree", delivered)
        self.assertIn("reply replaced status=420 call-id=call-one cseq=1", self.logs)

    def test_only_the_targeted_status_is_mutated(self):
        engine = self.engine({"target": "200", "headers": [{"remove": {"hf": "Service-Route"}}]})
        self.register(engine)
        self.assertEqual(self.reply(engine), CHALLENGE)
        success = CHALLENGE.replace("401 Unauthorized", "200 OK") + ""
        self.assertNotIn("Service-Route", self.reply(engine, success))

    def test_a_reply_of_another_dialog_is_left_alone(self):
        engine = self.engine({"headers": [{"remove": {"hf": "Security-Server"}}]})
        self.register(engine)
        other = CHALLENGE.replace("call-one", "call-two")
        self.assertEqual(self.reply(engine, other), other)

    def test_the_second_attempt_is_reached_by_its_guard(self):
        engine = self.engine({"when": {"attempt": 2}, "headers": [{"remove": {"hf": "Security-Server"}}]})
        self.register(engine)
        self.assertEqual(self.reply(engine), CHALLENGE)
        self.register(engine, REGISTER.replace("call-one", "call-two").replace("CSeq: 1", "CSeq: 2"))
        second = CHALLENGE.replace("call-one", "call-two").replace("CSeq: 1", "CSeq: 2")
        self.assertNotIn("Security-Server", self.reply(engine, second))

    def test_a_deregistration_does_not_count_as_an_attempt(self):
        engine = self.engine({"when": {"attempt": 2}, "headers": [{"remove": {"hf": "Security-Server"}}]})
        self.register(engine)
        self.register(engine, REGISTER.replace("Expires: 600000", "Expires: 0").replace("call-one", "bye"))
        self.register(engine, REGISTER.replace("call-one", "call-two").replace("CSeq: 1", "CSeq: 2"))
        second = CHALLENGE.replace("call-one", "call-two").replace("CSeq: 1", "CSeq: 2")
        self.assertNotIn("Security-Server", self.reply(engine, second))

    def test_has_header_selects_the_protected_attempt(self):
        engine = self.engine({"when": {"attempt": "any", "has_header": "Security-Verify"}, "target": "200",
                              "headers": [{"status": {"code": 403, "reason": "Forbidden"}}]})
        self.register(engine)
        unprotected_200 = CHALLENGE.replace("401 Unauthorized", "200 OK")
        self.assertEqual(self.reply(engine, unprotected_200), unprotected_200)
        protected = (REGISTER.replace("call-one", "call-two")
                     .replace("Content-Length: 0", "Security-Verify: ipsec-3gpp;alg=hmac-sha-1-96\r\nContent-Length: 0"))
        self.register(engine, protected)
        success = unprotected_200.replace("call-one", "call-two")
        self.assertTrue(self.reply(engine, success).startswith("SIP/2.0 403 Forbidden"))


class TestFlowPrimitives(EnbCase):
    def test_no_reply_withholds_the_reply(self):
        engine = self.engine({"flow": ["no_reply"]})
        self.register(engine)
        self.assertIsNone(self.reply(engine))
        self.assertIn("no_reply", self.logs)

    def test_skip_challenge_forges_a_registration_200(self):
        engine = self.engine({"flow": ["skip_challenge_reply_200"]})
        self.register(engine)
        delivered = self.reply(engine)
        self.assertTrue(delivered.startswith("SIP/2.0 200 OK\r\n"))
        self.assertIn("Call-ID: call-one", delivered)
        self.assertIn("CSeq: 1 REGISTER", delivered)
        # As the P-CSCF path builds it: the request's own Contact, with the registered expiry after it.
        self.assertIn("Contact: <sip:262020000000001@10.45.0.2:5060>;expires=600000;expires=3240", delivered)
        self.assertIn("P-Associated-URI: <sip:262020000000001@ims.mnc002.mcc262.3gppnetwork.org>", delivered)
        self.assertIn("Service-Route: <sip:scscf.ims.mnc002.mcc262.3gppnetwork.org:6060;lr>", delivered)
        self.assertNotIn("WWW-Authenticate", delivered)
        self.assertNotIn("Require: sec-agree", delivered)
        self.assertIn("reply replaced status=200 call-id=call-one cseq=1", self.logs)

    def test_skip_challenge_withholds_a_provisional_reply(self):
        engine = self.engine({"flow": ["skip_challenge_reply_200"]})
        self.register(engine)
        self.assertIsNone(self.reply(engine, CHALLENGE.replace("401 Unauthorized", "100 Trying")))

    def test_an_unread_register_leaves_the_challenge_alone(self):
        # The REGISTER crossed before the mutator started: it cannot forge a 200 without the Contact.
        engine = self.engine({"flow": ["skip_challenge_reply_200"]})
        self.assertEqual(self.reply(engine), CHALLENGE)
        self.assertTrue(any("not applied" in line for line in self.logs))


class TestTcp(EnbCase):
    """A UE that registers over TCP: rewriting a reply shifts every later sequence number."""

    def setUp(self):
        self.engine_ = self.engine({"headers": [{"remove": {"hf": "Security-Server"}}]})
        self.dl_seq, self.ul_seq = 1000, 5000

    def downlink(self, payload, flags=PSH | ACK):
        inner = pkt.build_tcp(4, PCSCF, UE, 5060, 49152, self.dl_seq, self.ul_seq, flags, payload)
        self.dl_seq = (self.dl_seq + len(payload)) & 0xFFFFFFFF
        verdict, replacement = self.engine_.handle("in", gtp(inner))
        if verdict == DROP:
            return None
        return pkt.parse_inner(pkt.parse_outer(replacement).inner if replacement else inner)

    def uplink(self, payload=b"", ack=None, flags=PSH | ACK, options=b""):
        inner = pkt.build_tcp(4, UE, PCSCF, 49152, 5060, self.ul_seq,
                              self.dl_seq if ack is None else ack, flags, payload, options)
        self.ul_seq = (self.ul_seq + len(payload)) & 0xFFFFFFFF
        verdict, replacement = self.engine_.handle("out", gtp(inner, uplink=True))
        self.assertEqual(verdict, ACCEPT)
        return pkt.parse_inner(pkt.parse_outer(replacement).inner) if replacement else None

    def test_a_register_split_over_two_segments_is_reassembled(self):
        self.uplink(REGISTER[:100].encode())
        self.uplink(REGISTER[100:].encode())
        self.assertEqual(self.engine_.registers[("call-one", 1)]["attempt"], 1)

    def test_a_shortened_reply_shifts_the_later_stream(self):
        self.uplink(REGISTER.encode())
        delivered = self.downlink(CHALLENGE.encode())
        self.assertNotIn(b"Security-Server", delivered.data)
        self.assertEqual(delivered.seq, 1000)
        shift = len(delivered.data) - len(CHALLENGE)
        self.assertLess(shift, 0)
        following = self.downlink(b"SIP/2.0 200 OK\r\nCall-ID: call-one\r\nCSeq: 2 REGISTER\r\nContent-Length: 0\r\n\r\n")
        self.assertEqual(following.seq, (1000 + len(CHALLENGE) + shift) & 0xFFFFFFFF)

    def test_the_ue_acknowledgement_is_translated_back(self):
        self.uplink(REGISTER.encode())
        delivered = self.downlink(CHALLENGE.encode())
        seen_by_ue = (delivered.seq + len(delivered.data)) & 0xFFFFFFFF
        translated = self.uplink(ack=seen_by_ue)
        self.assertIsNotNone(translated)
        self.assertEqual(translated.ack, 1000 + len(CHALLENGE))
        self.assertEqual(pkt.checksum(pkt._pseudo(translated, pkt.TCP, len(translated.l4)) + translated.l4), 0)

    def test_a_sack_block_is_translated_back(self):
        self.uplink(REGISTER.encode())
        delivered = self.downlink(CHALLENGE.encode())
        end = (delivered.seq + len(delivered.data)) & 0xFFFFFFFF
        options = b"\x01\x01\x05\x0a" + delivered.seq.to_bytes(4, "big") + end.to_bytes(4, "big")
        translated = self.uplink(ack=delivered.seq, options=options)
        block = pkt.tcp_options(translated.tcp_header)
        kind, at, length = next(item for item in block if item[0] == 5)
        self.assertEqual(int.from_bytes(translated.tcp_header[at + 6:at + 10], "big"), 1000 + len(CHALLENGE))

    def test_a_retransmission_of_a_rewritten_segment_is_rewritten_the_same_way(self):
        self.uplink(REGISTER.encode())
        first = self.downlink(CHALLENGE.encode())
        self.dl_seq = 1000
        again = self.downlink(CHALLENGE.encode())
        self.assertEqual((again.seq, again.data), (first.seq, first.data))

    def test_a_withheld_reply_is_acknowledged_on_the_ues_behalf(self):
        engine = self.engine_ = self.engine({"flow": ["no_reply"]})
        self.uplink(REGISTER.encode())
        self.assertIsNone(self.downlink(CHALLENGE.encode()))
        self.assertEqual(len(engine.out), 1)
        inner = pkt.parse_inner(pkt.parse_outer(engine.out[0][1]).inner)
        self.assertEqual(inner.ack, 1000 + len(CHALLENGE))
        self.assertEqual((inner.src, inner.dst), (UE, PCSCF))
        self.assertEqual(inner.flags & (ACK | PSH), ACK)


class TestMessageInjection(EnbCase):
    def test_a_plaintext_message_is_sent_to_the_ue(self):
        engine = self.engine({})
        self.register(engine)
        self.reply(engine)
        identification = engine.send_message(PCSCF, 5060, UE, 6200, b"MESSAGE sip:ue SIP/2.0\r\n\r\n")
        self.assertEqual(len(engine.out), 1)
        direction, tunnel = engine.out[0]
        outer = pkt.parse_outer(tunnel)
        self.assertEqual((direction, outer.src, outer.dst, outer.teid), ("dl", SGW, ENB, TEID))
        inner = pkt.parse_inner(outer.inner)
        self.assertEqual((inner.src, inner.dst, inner.sport, inner.dport), (PCSCF, UE, 5060, 6200))
        self.assertEqual(inner.fragment, None)
        self.assertEqual(struct_ip_id(outer.inner), identification)

    def test_injection_without_a_tunnel_is_refused(self):
        engine = self.engine({})
        with self.assertRaises(RuntimeError):
            engine.send_message(PCSCF, 5060, UE, 6200, b"x")

    def test_a_tcp_message_opens_a_connection_in_the_pcscfs_name(self):
        engine = self.engine({})
        self.register(engine)
        self.reply(engine)
        client = engine.send_message(PCSCF, 5060, UE, 6200, b"MESSAGE sip:ue SIP/2.0\r\n\r\n", transport="tcp")
        syn = pkt.parse_inner(pkt.parse_outer(engine.out[0][1]).inner)
        self.assertEqual(syn.flags & (SYN | ACK), SYN)
        self.assertEqual((syn.src, syn.dst, syn.dport), (PCSCF, UE, 6200))
        engine.out.clear()
        answer = pkt.build_tcp(4, UE, PCSCF, 6200, client.sport, 900, (syn.seq + 1) & 0xFFFFFFFF, SYN | ACK)
        self.assertEqual(engine.handle("out", gtp(answer, uplink=True))[0], DROP)
        payloads = [pkt.parse_inner(pkt.parse_outer(item).inner) for _, item in engine.out]
        self.assertEqual(b"".join(item.data for item in payloads), b"MESSAGE sip:ue SIP/2.0\r\n\r\n")
        self.assertTrue(all(item.ack == 901 for item in payloads))

    def test_a_refused_tcp_connection_is_reported(self):
        engine = self.engine({})
        self.register(engine)
        self.reply(engine)
        client = engine.send_message(PCSCF, 5060, UE, 6200, b"x", transport="tcp")
        reset = pkt.build_tcp(4, UE, PCSCF, 6200, client.sport, 0, 1, RST | ACK)
        engine.handle("out", gtp(reset, uplink=True))
        self.assertIn("refused", client.error)


class TestUplinkFragments(EnbCase):
    """A REGISTER too long for one datagram arrives in IP fragments; only the first carries UDP."""

    def fragment(self, payload, offset, more):
        """One IPv4 fragment of the UDP datagram, `offset` bytes into its payload (a multiple of 8)."""
        header = bytearray(pkt.parse_inner(udp(UE, PCSCF, 5060, 5060, b"")).header)
        header[2:4] = (len(header) + len(payload)).to_bytes(2, "big")
        header[6:8] = ((0x2000 if more else 0) | (offset // 8)).to_bytes(2, "big")
        header[10:12] = b"\x00\x00"
        header[10:12] = pkt.checksum(bytes(header)).to_bytes(2, "big")
        return bytes(header) + payload

    def test_a_fragmented_register_is_reassembled(self):
        engine = self.engine({})
        datagram = pkt.parse_inner(udp(UE, PCSCF, 5060, 5060, REGISTER)).l4
        cut = len(datagram) // 2 // 8 * 8
        for packet in (self.fragment(datagram[:cut], 0, True), self.fragment(datagram[cut:], cut, False)):
            self.assertEqual(engine.handle("out", gtp(packet, uplink=True))[0], ACCEPT)
        self.assertEqual(engine.registers[("call-one", 1)]["attempt"], 1)

    def test_fragments_out_of_order_are_reassembled(self):
        engine = self.engine({})
        datagram = pkt.parse_inner(udp(UE, PCSCF, 5060, 5060, REGISTER)).l4
        cut = len(datagram) // 2 // 8 * 8
        engine.handle("out", gtp(self.fragment(datagram[cut:], cut, False), uplink=True))
        self.assertEqual(engine.registers, {})
        engine.handle("out", gtp(self.fragment(datagram[:cut], 0, True), uplink=True))
        self.assertIn(("call-one", 1), engine.registers)


def struct_ip_id(packet):
    return int.from_bytes(packet[4:6], "big")


if __name__ == "__main__":
    unittest.main()


class TestRetransmission(EnbCase):
    """TCP coalesces segments when it retransmits, so a retransmission can cover bytes this side
    already rewrote without reproducing them. Carrying it on would hand the UE the original."""

    def setUp(self):
        self.dl_seq, self.ul_seq = 1000, 5000

    def start(self, case):
        self.engine_ = self.engine(case)
        inner = pkt.build_tcp(4, UE, PCSCF, 49152, 5060, self.ul_seq, self.dl_seq, PSH | ACK,
                              REGISTER.encode())
        self.ul_seq += len(REGISTER)
        self.engine_.handle("out", gtp(inner, uplink=True))

    def downlink(self, payload, seq=None):
        """What the UE receives for one downlink segment: None when it is dropped."""
        inner = pkt.build_tcp(4, PCSCF, UE, 5060, 49152, self.dl_seq if seq is None else seq,
                              self.ul_seq, PSH | ACK, payload)
        verdict, replacement = self.engine_.handle("in", gtp(inner))
        if verdict == DROP:
            return None
        return pkt.parse_inner(pkt.parse_outer(replacement).inner if replacement else inner)

    NOTIFY = b"NOTIFY sip:1@ims SIP/2.0\r\nCall-ID: n\r\nCSeq: 1 NOTIFY\r\nContent-Length: 0\r\n\r\n"

    def test_a_coalesced_retransmission_does_not_deliver_a_withheld_reply(self):
        self.start({"flow": ["no_reply"]})
        self.assertIsNone(self.downlink(CHALLENGE.encode()))
        # The core did not see the challenge acknowledged and resends it with the next message
        # merged in, as Linux does. The withheld 401 must stay withheld, and the message that
        # followed it has to arrive at the sequence the UE is waiting on.
        carried = self.downlink(CHALLENGE.encode() + self.NOTIFY, seq=1000)
        self.assertEqual(carried.data, self.NOTIFY)
        self.assertEqual(carried.seq, 1000)

    def test_a_coalesced_retransmission_does_not_undo_a_rewritten_reply(self):
        self.start({"headers": [{"remove": {"hf": "Security-Server"}}]})
        mutated = self.downlink(CHALLENGE.encode()).data
        self.assertNotIn(b"Security-Server", mutated)
        carried = self.downlink(CHALLENGE.encode() + self.NOTIFY, seq=1000)
        self.assertEqual(carried.data, mutated + self.NOTIFY)
        self.assertNotIn(b"Security-Server", carried.data)

    def test_a_retransmission_that_starts_inside_a_rewritten_reply_is_dropped(self):
        self.start({"headers": [{"remove": {"hf": "Security-Server"}}]})
        self.downlink(CHALLENGE.encode())
        self.assertIsNone(self.downlink(CHALLENGE[40:].encode(), seq=1040))
        self.assertTrue(any("retransmission dropped" in line for line in self.logs), self.logs)

    def test_a_retransmission_that_ends_inside_a_rewritten_reply_is_dropped(self):
        self.start({"headers": [{"remove": {"hf": "Security-Server"}}]})
        self.downlink(CHALLENGE.encode())
        self.assertIsNone(self.downlink(CHALLENGE[:100].encode(), seq=1000))

    def test_an_exact_retransmission_is_still_rewritten_the_same_way(self):
        self.start({"headers": [{"remove": {"hf": "Security-Server"}}]})
        first = self.downlink(CHALLENGE.encode())
        again = self.downlink(CHALLENGE.encode(), seq=1000)
        self.assertEqual((again.data, again.seq), (first.data, first.seq))

    def test_data_after_a_rewritten_reply_is_carried_with_it(self):
        # A retransmission that covers the whole edit and more keeps the rewritten bytes and the
        # new ones, at the sequence the UE is waiting on.
        self.start({"headers": [{"remove": {"hf": "Security-Server"}}]})
        mutated = self.downlink(CHALLENGE.encode()).data
        self.engine_.tcp[(UE, 49152, PCSCF, 5060)].edits = [(0, len(CHALLENGE), mutated)]
        carried = self.downlink(CHALLENGE.encode() + self.NOTIFY, seq=1000)
        self.assertEqual(carried.data, mutated + self.NOTIFY)


class TestReplyAcrossSegments(EnbCase):
    """A reply the core did not write as one whole message in one segment is still the reply the
    case is about: this side reassembles the downlink rather than carrying it unmutated."""

    def setUp(self):
        self.engine_ = self.engine({"headers": [{"remove": {"hf": "Security-Server"}}]})
        self.engine_.handle("out", gtp(pkt.build_tcp(4, UE, PCSCF, 49152, 5060, 5000, 1000,
                                                     PSH | ACK, REGISTER.encode()), uplink=True))

    def segment(self, payload, seq):
        verdict, replacement = self.engine_.handle("in", gtp(pkt.build_tcp(
            4, PCSCF, UE, 5060, 49152, seq, 5000, PSH | ACK, payload)))
        if verdict == DROP:
            return None
        return pkt.parse_inner(pkt.parse_outer(replacement).inner) if replacement else "unchanged"

    def test_a_reply_split_over_two_segments_is_reassembled_and_mutated(self):
        self.assertIsNone(self.segment(CHALLENGE[:120].encode(), 1000))  # held, not given to the UE
        delivered = self.segment(CHALLENGE[120:].encode(), 1000 + 120)
        self.assertNotIn(b"Security-Server", delivered.data)
        self.assertTrue(delivered.data.startswith(b"SIP/2.0 401 Unauthorized\r\n"))
        self.assertEqual(delivered.seq, 1000)  # it stands in for both segments
        self.assertFalse(any("case not applied" in line for line in self.logs), self.logs)

    def test_a_reply_split_over_three_segments_is_reassembled(self):
        self.assertIsNone(self.segment(CHALLENGE[:80].encode(), 1000))
        self.assertIsNone(self.segment(CHALLENGE[80:200].encode(), 1080))
        delivered = self.segment(CHALLENGE[200:].encode(), 1200)
        self.assertNotIn(b"Security-Server", delivered.data)
        self.assertEqual(delivered.seq, 1000)

    def test_the_stream_after_a_reassembled_reply_is_shifted(self):
        self.segment(CHALLENGE[:120].encode(), 1000)
        delivered = self.segment(CHALLENGE[120:].encode(), 1120)
        shift = len(delivered.data) - len(CHALLENGE)
        following = self.segment(b"...", 1000 + len(CHALLENGE))
        self.assertEqual(following.seq, (1000 + len(CHALLENGE) + shift) & 0xFFFFFFFF)

    def test_a_reply_that_never_completes_is_given_back_rather_than_stalling_the_core(self):
        results = [self.segment(CHALLENGE[:120].encode(), 1000) for _ in range(10)]
        self.assertIsNone(results[0])                 # held while the rest might still arrive
        self.assertEqual(results[-1], "unchanged")    # then given back, with nothing rewritten
        self.assertTrue(any("case not applied" in line for line in self.logs), self.logs)

    def test_a_datagram_that_carries_more_than_the_message_is_mutated_and_keeps_the_rest(self):
        engine = self.engine({"headers": [{"remove": {"hf": "Security-Server"}}]})
        self.register(engine)
        delivered = self.reply(engine, CHALLENGE + "trailing")
        self.assertNotIn("Security-Server", delivered)
        self.assertTrue(delivered.endswith("trailing"))
        self.assertFalse(any("case not applied" in line for line in self.logs), self.logs)


class TestFragmentedReply(EnbCase):
    """A reply the core had to cut into IP fragments is still the reply the case is about."""

    def fragments(self, text, size):
        """`text` as a SIP reply from the P-CSCF, cut into IP fragments of `size` payload bytes."""
        return pkt.fragments(udp(PCSCF, UE, 5060, 5060, text), size)

    def deliver(self, engine, pieces):
        """Give the engine each fragment; return the SIP payload the UE ends up with."""
        for piece in pieces:
            verdict, replacement = engine.handle("in", gtp(piece))
            self.assertIsNone(replacement)
            if verdict == ACCEPT:
                engine.out.append(("dl", gtp(piece)))  # carried on unchanged
        out, engine.out = list(engine.out), []
        data = b""
        for _, packet in out:
            data += pkt.parse_inner(pkt.parse_outer(packet).inner).l4
        return data[8:].decode()  # past the UDP header of the first fragment

    def test_a_fragmented_reply_is_reassembled_mutated_and_cut_up_again(self):
        engine = self.engine({"headers": [{"remove": {"hf": "Security-Server"}}]})
        self.register(engine)
        pieces = self.fragments(CHALLENGE, 200)
        self.assertGreater(len(pieces), 1)
        delivered = self.deliver(engine, pieces)
        self.assertNotIn("Security-Server", delivered)
        self.assertTrue(delivered.startswith("SIP/2.0 401 Unauthorized\r\n"))
        self.assertFalse(any("case not applied" in line for line in self.logs), self.logs)

    def test_a_withheld_reply_is_withheld_in_every_fragment(self):
        engine = self.engine({"flow": ["no_reply"]})
        self.register(engine)
        self.assertEqual(self.deliver(engine, self.fragments(CHALLENGE, 200)), "")

    def test_a_fragmented_reply_a_case_does_not_touch_arrives_as_it_was_sent(self):
        engine = self.engine({})
        self.register(engine)
        self.assertEqual(self.deliver(engine, self.fragments(CHALLENGE, 200)), CHALLENGE)

    def test_a_forged_200_for_a_fragmented_challenge_carries_the_right_ports(self):
        engine = self.engine({"flow": ["skip_challenge_reply_200"]})
        self.register(engine)
        delivered = self.deliver(engine, self.fragments(CHALLENGE, 200))
        self.assertTrue(delivered.startswith("SIP/2.0 200 OK\r\n"))
        self.assertIn(f"Path: <sip:term@{PCSCF}:5060;lr>", delivered)
        self.assertNotIn("None", delivered)

    def test_fragments_of_something_else_are_not_held(self):
        engine = self.engine({"headers": [{"remove": {"hf": "Security-Server"}}]})
        pieces = pkt.fragments(udp(PCSCF, UE, 3000, 3000, "x" * 500), 200)
        for piece in pieces:
            self.assertEqual(engine.handle("in", gtp(piece)), (ACCEPT, None))

    def test_the_pieces_this_side_sends_are_not_held_again(self):
        engine = self.engine({"headers": [{"remove": {"hf": "Security-Server"}}]})
        self.register(engine)
        self.deliver(engine, self.fragments(CHALLENGE, 200))
        # Everything it re-emitted comes back past the hook: it must be carried, not re-read.
        for piece in pkt.fragments(udp(PCSCF, UE, 5060, 5060, CHALLENGE), 200):
            identification = pkt.parse_inner(piece).fragment[0]
            engine.mine[identification] = True
            self.assertEqual(engine.handle("in", gtp(piece)), (ACCEPT, None))


class TestMalformedInput(EnbCase):
    """One malformed packet must not take the mutator down: the rest of a case would then run
    unmutated with nothing in the log to say so."""

    def test_a_truncated_extension_header_is_refused_instead_of_raising(self):
        truncated = pkt.build_outer(SGW, ENB, b"\x34\xff\x00\x00" + TEID.to_bytes(4, "big"), b"")
        self.assertIsNone(pkt.parse_outer(truncated))
        engine = self.engine({})
        self.assertEqual(engine.handle("in", truncated), (ACCEPT, None))

    def test_ip_options_that_push_the_gtp_header_out_are_refused(self):
        packet = pkt.build_outer(SGW, ENB, b"\x30\xff\x00\x00" + TEID.to_bytes(4, "big"), b"")
        packet = bytes([0x46]) + packet[1:]  # ihl 24 with no room for the options
        self.assertIsNone(pkt.parse_outer(packet))

    def test_a_tcp_header_shorter_than_its_data_offset_is_refused(self):
        inner = pkt.build_tcp(4, PCSCF, UE, 5060, 49152, 1000, 5000, PSH | ACK, b"x")
        # Data offset 15 (60 bytes) in a segment whose header is 20.
        broken = inner[:32] + bytes([0xF0 | (inner[32] & 0x0F)]) + inner[33:]
        self.assertIsNone(pkt.parse_inner(broken))
        engine = self.engine({})
        self.assertEqual(engine.handle("in", gtp(broken)), (ACCEPT, None))


class TestOwnPackets(EnbCase):
    """Every copy of a synthetic ACK must pass back out untouched, not just the first."""

    def test_two_copies_of_the_same_acknowledgement_both_pass_through(self):
        engine = self.engine({"flow": ["no_reply"]})
        engine.handle("out", gtp(pkt.build_tcp(4, UE, PCSCF, 49152, 5060, 5000, 1000, PSH | ACK,
                                               REGISTER.encode()), uplink=True))
        for seq in (1000, 1000):  # the core resends the withheld reply, and this side re-acks it
            engine.handle("in", gtp(pkt.build_tcp(4, PCSCF, UE, 5060, 49152, seq, 5000 + len(REGISTER),
                                                  PSH | ACK, CHALLENGE.encode())))
        self.assertEqual(len(engine.out), 2)
        self.assertEqual(sum(engine.own.values()), 2)
        for _, outgoing in list(engine.out):
            verdict, replacement = engine.handle("out", outgoing)
            self.assertEqual((verdict, replacement), (ACCEPT, None))  # carried, never translated
        self.assertEqual(engine.own, {})
