"""What a compromised eNB does to the SIP signaling it carries.

The eNB holds the radio-layer keys, so the UE's packets are plaintext to it. This engine sits
on the GTP-U tunnel between the core and the eNB and applies a test case there: it rewrites
or drops the P-CSCF's plaintext replies to a REGISTER, answers a REGISTER with a forged 200 OK,
and originates plaintext SIP MESSAGEs toward the UE. It never touches what IPsec protects and
uses no key or state of the IMS core: everything it knows it read from packets that crossed it.
"""

import re
import secrets
import time

from .. import mutator
from . import packet as pkt
from .packet import ACK, FIN, PSH, RST, SYN, TCP, UDP

ACCEPT, DROP = "accept", "drop"
_MASK = 0xFFFFFFFF
_START_LINE = re.compile(rb"(?:[A-Z]+ [^\r\n]+ SIP/2\.0|SIP/2\.0 \d{3}[^\r\n]*)\r\n")
_CONTENT_LENGTH = re.compile(rb"(?im)^(?:Content-Length|l)[ \t]*:[ \t]*(\d+)")
_COMPACT = {"i": "call-id", "m": "contact", "t": "to", "f": "from", "v": "via", "l": "content-length"}


def split_messages(data):
    """The complete SIP messages at the start of `data`, and what is left of it."""
    messages = []
    while True:
        data = data.lstrip(b"\r\n")  # keep-alive CRLFs between messages (RFC 5626 4.4.1)
        if b"\r\n" not in data:
            return messages, data
        if not _START_LINE.match(data):
            # Not at a message boundary (the stream was joined midway): skip to the next start line.
            found = re.search(rb"\r\n(?=" + _START_LINE.pattern + rb")", data)
            if not found:
                return messages, data[data.rfind(b"\r\n") + 2:]
            data = data[found.end():]
        end = data.find(b"\r\n\r\n")
        if end < 0:
            return messages, data
        length = _CONTENT_LENGTH.search(data[:end])
        total = end + 4 + (int(length.group(1)) if length else 0)
        if len(data) < total:
            return messages, data
        messages.append(data[:total])
        data = data[total:]


def headers_of(head):
    """Header name (lower case, long form) -> value of its first occurrence."""
    headers = {}
    for line in head.split("\r\n")[1:]:
        name, separator, value = line.partition(":")
        if separator:
            name = name.strip().lower()
            headers.setdefault(_COMPACT.get(name, name), value.strip())
    return headers


def _transaction(headers):
    number, _, method = headers.get("cseq", "").partition(" ")
    return (headers.get("call-id", ""), int(number) if number.isdigit() else None), method.strip().upper()


class TcpFlow:
    """One TCP connection between the UE and the P-CSCF, as the eNB sees it."""

    def __init__(self):
        self.base = None      # first downlink sequence number seen
        self.edits = []       # (start, end, replacement): downlink offsets from base as the core sent them
        self.ul_next = None   # next uplink sequence number in order
        self.ul_pending = {}
        self.ul_buffer = b""
        self.ul_last = None   # the UE's furthest segment: the template of an ACK sent on its behalf
        self.ul_end = None
        self.dl_hold = None   # (offset, bytes) of a reply held back until the rest of it arrives
        self.dl_holds = 0     # how often it has been held, to give up rather than stall the core

    def downlink(self, offset, data):
        """The core's downlink bytes to act on now: the segment, or the held reply it completes.
        Returns (offset, bytes, whole): `whole` is False while the reply is still incomplete."""
        if self.dl_hold is not None:
            start, held = self.dl_hold
            if (start + len(held)) & _MASK == offset:
                offset, data = start, held + data
            elif offset != start:
                self.dl_hold, self.dl_holds = None, 0  # a different part of the stream: let it go
        if not data.startswith(b"SIP/2.0 "):
            return offset, data, True
        messages, rest = split_messages(data)
        if not rest:
            self.dl_hold, self.dl_holds = None, 0
            return offset, data, True
        # A reply the core wrote across segments. Hold it: half a message cannot be mutated, and
        # passing the first half on would put bytes the case must change in front of the UE.
        if self.dl_holds > 8:
            # The rest of it never came. Give the bytes back rather than hold them for ever, and
            # forget the hold: a continuation arriving now would deliver them to the UE twice.
            # The count stands until a reply does complete, so every later copy goes straight on.
            self.dl_hold = None
            return offset, data, True
        self.dl_hold, self.dl_holds = (offset, data), self.dl_holds + 1
        return offset, data, False

    def uplink(self, inner):
        """Reassemble the UE's byte stream; return the SIP messages completed by this segment."""
        end = (inner.seq + len(inner.data) + bool(inner.flags & SYN) + bool(inner.flags & FIN)) & _MASK
        if self.ul_end is None or (end - self.ul_end) & _MASK < 0x80000000:
            self.ul_end, self.ul_last = end, inner
        if inner.flags & SYN:
            self.ul_next, self.ul_pending, self.ul_buffer = (inner.seq + 1) & _MASK, {}, b""
            return []
        if not inner.data:
            return []
        if self.ul_next is None:
            self.ul_next = inner.seq
        if (inner.seq - self.ul_next) & _MASK < 0x80000000:
            self.ul_pending[inner.seq] = inner.data
        while self.ul_next in self.ul_pending:
            data = self.ul_pending.pop(self.ul_next)
            self.ul_buffer += data
            self.ul_next = (self.ul_next + len(data)) & _MASK
        if len(self.ul_pending) > 64:
            self.ul_pending.clear()
        messages, self.ul_buffer = split_messages(self.ul_buffer)
        return messages

    def shifted(self, offset):
        """Where the downlink byte at `offset` sits in the stream the UE receives."""
        return offset + sum(len(new) - (end - start) for start, end, new in self.edits if end <= offset)

    def original(self, value):
        """The core's sequence number for one the UE acknowledged."""
        offset = (value - self.base) & _MASK
        if offset >= 0x80000000:
            return value
        delta = 0
        for start, end, new in self.edits:
            new_start = start + delta
            if offset >= new_start + len(new):
                delta += len(new) - (end - start)
            elif offset > new_start:
                return (self.base + start) & _MASK  # inside a rewritten segment: not acknowledged yet
            else:
                break
        return (self.base + offset - delta) & _MASK

    def translate_uplink(self, inner):
        """The UE's segment with ACK and SACK numbers in the core's numbering, or None if equal."""
        if not self.edits or not inner.flags & ACK:
            return None
        ack = self.original(inner.ack)
        header = bytearray(inner.tcp_header)
        changed = ack != inner.ack
        for kind, at, length in pkt.tcp_options(header):
            if kind != 5:
                continue
            for cursor in range(at + 2, at + length - 3, 4):
                value = int.from_bytes(header[cursor:cursor + 4], "big")
                if self.original(value) != value:
                    header[cursor:cursor + 4] = self.original(value).to_bytes(4, "big")
                    changed = True
        return pkt.rebuild_tcp(inner, ack=ack, tcp_header=bytes(header)) if changed else None


class TcpClient:
    """A TCP connection the eNB opens to the UE in the P-CSCF's name, to deliver one MESSAGE."""

    def __init__(self, send, version, src, sport, dst, dport, data):
        self._send_packet = send
        self.version, self.src, self.sport, self.dst, self.dport = version, src, sport, dst, dport
        self.data = data
        self.seq, self.ack = secrets.randbits(32), 0
        self.state, self.error, self.reply, self.peer_closed = "syn", None, b"", False
        self._send(SYN, options=b"\x02\x04\x04\xb0")  # MSS 1200

    def _send(self, flags, data=b"", options=b""):
        self._send_packet(pkt.build_tcp(self.version, self.src, self.dst, self.sport, self.dport, self.seq,
                                        self.ack, flags, data, options, identification=secrets.randbelow(65536)))
        self.seq = (self.seq + len(data) + bool(flags & (SYN | FIN))) & _MASK

    def receive(self, inner):
        if inner.flags & RST:
            self.error = "[Errno 111] Connection refused" if self.state == "syn" else "connection reset by the UE"
            self.state = "closed"
        elif self.state == "syn":
            if inner.flags & SYN and inner.flags & ACK:
                self.ack = (inner.seq + 1) & _MASK
                self._send(ACK)
                for start in range(0, len(self.data), 1200):
                    self._send(PSH | ACK, self.data[start:start + 1200])
                self.state = "open"
        elif self.state != "closed":
            if inner.data and inner.seq == self.ack:
                self.reply += inner.data
                self.ack = (self.ack + len(inner.data)) & _MASK
                self._send(ACK)
            if inner.flags & FIN and (inner.seq + len(inner.data)) & _MASK == self.ack:
                self.ack = (self.ack + 1) & _MASK
                self.peer_closed = True
                self._send(ACK)

    def close(self):
        if self.state == "open":
            self._send(FIN | ACK)
            self.state = "closing"


class Engine:
    def __init__(self, case, pcscf, log=lambda text: None, tap=lambda packet: None):
        self.case = case or {}
        self.flow = [item for item in self.case.get("flow") or [] if isinstance(item, str)]
        self.pcscf = {pkt._text(pkt._raw(address)) for address in pcscf}
        self.log, self.tap = log, tap
        self.registers = {}   # (Call-ID, CSeq number) -> {"attempt", "headers"}
        self.attempts = {}    # UE address -> REGISTER transactions seen since start
        self.tunnels = {"dl": {}, "ul": {}}  # UE address -> latest tunnel packet (TEID, addresses, GTP header)
        self.tcp = {}         # (UE address, UE port, P-CSCF address, P-CSCF port) -> TcpFlow
        self.clients = {}     # same key -> TcpClient
        self.fragments = {}
        self.refragment = {}  # (src, dst, id) of a held reply -> how its fragments were cut
        self.mine = {}        # identification of a datagram this side re-emitted, to let it by
        self.out = []         # packets this side originates: ("dl" | "ul", tunnel packet)
        self.own = {}         # uplink packets this side originated -> copies still to pass untouched
        self._logged = set()

    # -- packets crossing the eNB -------------------------------------------------------------

    def handle(self, hook, packet):
        """`hook` is "in" for a tunnel packet arriving at the eNB and "out" for one leaving it.
        Returns (ACCEPT | DROP, replacement tunnel packet or None)."""
        outer = pkt.parse_outer(packet)
        inner = pkt.parse_inner(outer.inner) if outer else None
        if inner is None:
            return ACCEPT, None
        if hook == "in" and inner.src in self.pcscf:
            return self._downlink(outer, inner)
        if hook == "out" and inner.dst in self.pcscf:
            return self._uplink(outer, inner)
        return ACCEPT, None  # other traffic, and this side's own downlink packets on their way in

    def _downlink(self, outer, inner):
        self.tunnels["dl"][inner.dst] = outer
        if inner.fragment:
            return self._fragmented(outer, inner)
        result = None  # None: as the core sent it; b"": withheld from the UE; bytes: rewritten
        if inner.proto == UDP and inner.data.startswith(b"SIP/2.0 "):
            data = self._replies(inner.data, inner)
            if data is not None:
                result = pkt.rebuild_udp(inner, data) if data else b""
        elif inner.proto == TCP:
            result = self._tcp_downlink(inner)
        if result == b"":
            return DROP, None
        self.tap(result or outer.inner)
        if result is None:
            return ACCEPT, None
        return ACCEPT, pkt.build_outer(outer.src, outer.dst, outer.gtp, result, outer.sport, outer.dport, outer.ip_id)

    def _fragmented(self, outer, inner):
        """A reply the core had to cut into IP fragments. Hold the pieces -- half a datagram
        cannot be mutated, and letting the first through would put the original in front of the
        UE -- then put the whole reply back on the radio, cut the same way."""
        identification, offset, _ = inner.fragment
        key = (inner.src, inner.dst, identification)
        if identification in self.mine:
            self.tap(outer.inner)  # a piece this side re-emitted, on its way past the hook again
            return ACCEPT, None
        if offset == 0 and inner.proto == UDP and inner.data.startswith(b"SIP/2.0 "):
            self.refragment[key] = (len(inner.l4), inner.sport, inner.dport, inner.version)
        if key not in self.refragment:
            self.tap(outer.inner)
            return ACCEPT, None  # not a reply this side acts on
        size, sport, dport, version = self.refragment[key]
        data = self._datagram(inner)
        if data is None:
            return DROP, None  # held until the fragment that completes the datagram arrives
        del self.refragment[key]
        # The fragment that completed the datagram carries no UDP header: give `inner` the ports
        # of the datagram it now stands for, which a forged 200 OK puts in its Path header.
        inner.sport, inner.dport = sport, dport
        replacement = self._replies(data, inner)
        if replacement == b"":
            return DROP, None
        identification = secrets.randbelow(65536)
        self.mine[identification] = True
        while len(self.mine) > 64:
            del self.mine[next(iter(self.mine))]
        whole = pkt.build_udp(version, inner.src, inner.dst, sport, dport,
                              data if replacement is None else replacement, identification)
        for piece in pkt.fragments(whole, size):
            self.out.append(("dl", pkt.build_outer(outer.src, outer.dst, outer.gtp, piece,
                                                   outer.sport, outer.dport, outer.ip_id)))
        return DROP, None

    def _uplink(self, outer, inner):
        in_flight = self.own.get(outer.inner, 0)
        if in_flight:
            # A count, not a set: _acknowledge rebuilds the same bytes for every retransmission it
            # answers, and treating the second copy as the UE's own would have translate_uplink
            # move its ACK past anything the core ever sent.
            self.own[outer.inner] = in_flight - 1
            if in_flight == 1:
                del self.own[outer.inner]
            return ACCEPT, None
        self.tunnels["ul"][inner.src] = outer
        self.tap(outer.inner)
        if inner.proto == TCP and not inner.fragment:
            key = (inner.src, inner.sport, inner.dst, inner.dport)
            if key in self.clients:
                self.clients[key].receive(inner)
                return DROP, None  # the core never opened this connection
            flow = self.tcp.setdefault(key, TcpFlow())
            for message in flow.uplink(inner):
                self._request(message, inner.src)
            translated = flow.translate_uplink(inner)
            if translated is not None:
                return ACCEPT, pkt.build_outer(outer.src, outer.dst, outer.gtp, translated, outer.sport,
                                               outer.dport, outer.ip_id)
        elif inner.proto == UDP:
            data = self._datagram(inner)
            if data:
                for message in split_messages(data)[0]:
                    self._request(message, inner.src)
        return ACCEPT, None

    def _datagram(self, inner):
        """The UDP payload of an unfragmented packet, or of a datagram once its fragments are in."""
        if not inner.fragment:
            return inner.data
        identification, offset, more = inner.fragment
        key = (inner.src, inner.dst, identification)
        pieces = self.fragments.setdefault(key, {})
        pieces[offset] = (inner.l4, more)
        datagram, cursor = b"", 0
        while cursor in pieces:
            piece, more = pieces[cursor]
            datagram += piece
            cursor += len(piece)
            if not more:
                del self.fragments[key]
                return datagram[8:]
        if len(self.fragments) > 64:
            self.fragments.clear()
        return None

    def _tcp_downlink(self, inner):
        flow = self.tcp.setdefault((inner.dst, inner.dport, inner.src, inner.sport), TcpFlow())
        if flow.base is None:
            flow.base = inner.seq
        offset = (inner.seq - flow.base) & _MASK
        if offset >= 0x80000000:
            return None
        replacement = self._rewritten_span(flow, offset, inner.data)
        if replacement is False:
            # TCP coalesces segments when it retransmits, so a retransmission can cover part of a
            # reply this side rewrote. Carrying it on would hand the UE the original bytes at the
            # sequence it is waiting on. Drop it, and acknowledge it so the core stops resending.
            self._note(("split", offset), "retransmission dropped: it splits a rewritten reply")
            self._acknowledge(flow, inner)
            return b""
        if replacement is None:
            offset, data, whole = flow.downlink(offset, inner.data)
            if not whole:
                return b""  # withheld until the segment that completes it arrives
            if data.startswith(b"SIP/2.0 "):
                replacement = self._replies(data, inner)
            if replacement is not None:
                flow.edits.append((offset, offset + len(data), replacement))
                flow.edits.sort()
            elif data is not inner.data:
                # Held bytes that never completed: give them back rather than stall the core.
                self._note("framing", f"{self.NOT_APPLIED}: the reply never completed")
                replacement = data
                flow.edits.append((offset, offset + len(data), data))
                flow.edits.sort()
        if not flow.edits:
            return None
        seq = (flow.base + flow.shifted(offset)) & _MASK
        if replacement is None:
            return None if seq == inner.seq else pkt.rebuild_tcp(inner, seq=seq)
        if replacement == b"" and not inner.flags & (FIN | SYN | RST):
            # The UE never sees these bytes and so never acknowledges them: do it in its place,
            # or the core keeps retransmitting the segment.
            self._acknowledge(flow, inner)
            return b""
        return pkt.rebuild_tcp(inner, replacement, seq=seq)

    @staticmethod
    def _rewritten_span(flow, offset, data):
        """What the UE should receive for the byte range `data` covers, given what this side has
        already rewritten in this stream: None when no edit touches that range, so the segment is
        the core's own, and False when the range covers only part of an edit and the segment
        therefore cannot be reproduced."""
        pieces, cursor, end = [], offset, offset + len(data)
        for start, stop, replacement in flow.edits:  # kept sorted
            if stop <= cursor or start >= end:
                continue
            if start < cursor or stop > end:
                return False
            pieces.append(data[cursor - offset:start - offset])
            pieces.append(replacement)
            cursor = stop
        if cursor == offset:
            return None
        pieces.append(data[cursor - offset:])
        return b"".join(pieces)

    def _acknowledge(self, flow, inner):
        tunnel = self.tunnels["ul"].get(inner.dst)
        if flow.ul_last is None or tunnel is None:
            return
        segment = pkt.rebuild_tcp(flow.ul_last, b"", seq=flow.ul_end,
                                  ack=(inner.seq + len(inner.data)) & _MASK, flags=ACK)
        self.own[segment] = self.own.get(segment, 0) + 1
        while len(self.own) > 64:  # a copy the queue dropped would be remembered for ever
            del self.own[next(iter(self.own))]
        self.out.append(("ul", pkt.build_outer(tunnel.src, tunnel.dst, tunnel.gtp, segment, tunnel.sport,
                                               tunnel.dport, secrets.randbelow(65536))))

    # -- SIP ----------------------------------------------------------------------------------

    def _request(self, message, source):
        if not message.startswith(b"REGISTER "):
            return
        headers = headers_of(message.split(b"\r\n\r\n", 1)[0].decode("latin-1"))
        key, _ = _transaction(headers)
        if key in self.registers:
            return
        deregistration = headers.get("expires", "").strip() == "0" or re.search(
            r"(^|;)\s*expires\s*=\s*0\s*(;|$)", headers.get("contact", ""))
        if not deregistration:
            self.attempts[source] = self.attempts.get(source, 0) + 1
        self.registers[key] = {"attempt": self.attempts.get(source, 0), "headers": headers}

    def _guard(self, request):
        when = self.case.get("when") or {}
        attempt = when.get("attempt", 1)
        if attempt != "any" and request["attempt"] != int(attempt):
            return False
        header = when.get("has_header")
        return not header or header.lower() in request["headers"]

    def _note(self, key, text):
        if (key, text) not in self._logged:
            self._logged.add((key, text))
            self.log(text)

    NOT_APPLIED = "case not applied"

    def _replies(self, data, inner):
        """The payload to deliver instead of `data`; None to deliver it unchanged, b"" for nothing."""
        messages, rest = split_messages(data)
        if not messages:
            self._note("framing", f"{self.NOT_APPLIED}: the reply was not a whole SIP message")
            return None
        results = [self._reply(message, inner) for message in messages]
        if all(result is None for result in results):
            return None
        # Anything after the last whole message is carried as it came: the case is about the
        # messages, and dropping the remainder would cut the stream short.
        return b"".join(message if result is None else result
                        for message, result in zip(messages, results)) + rest

    def _reply(self, message, inner):
        head = message.split(b"\r\n\r\n", 1)[0].decode("latin-1")
        headers = headers_of(head)
        key, method = _transaction(headers)
        if method != "REGISTER" or not head[8:11].isdigit():
            return None
        status = int(head[8:11])
        request = self.registers.get(key)
        if request is None:
            # The REGISTER itself was not read (it crossed before this side started): count it now.
            self.attempts[inner.dst] = self.attempts.get(inner.dst, 0) + 1
            request = self.registers[key] = {"attempt": self.attempts[inner.dst], "headers": {}}
        if not self._guard(request):
            return None
        identity = f"call-id={key[0]} cseq={key[1]}"
        if "no_reply" in self.flow:
            self._note(key, "no_reply")
            if status >= 200:
                self._note(key, f"reply withheld status={status} {identity}")
            return b""
        if "skip_challenge_reply_200" in self.flow:
            if status < 200:
                return b""
            if "contact" not in request["headers"]:
                self._note(key, f"skip_challenge_reply_200 not applied, the REGISTER was not read: {identity}")
                return None
            self._note(key, "skip_challenge_reply_200")
            self._note(key, f"reply replaced status=200 {identity}")
            return self._registration_200(head, headers, request, inner)
        operations = self.case.get("headers") or []
        target = str(self.case.get("target", "401"))
        if not operations or target == "MESSAGE" or str(status) != target:
            return None
        mutated = mutator.apply_ops_text(message.decode("latin-1"), self.case).encode("latin-1", "replace")
        if mutated == message:
            return None
        for item in operations:
            operation, argument = next(iter(item.items()))
            self._note(key, f"{operation} {argument.get('hf', argument.get('code', ''))}")
        self._note(key, f"reply replaced status={mutated[8:11].decode('ascii', 'replace')} {identity}")
        return mutated

    def _registration_200(self, head, headers, request, inner):
        """The 200 OK of a successful registration, in place of the challenge the core sent."""
        kept = [line for line in head.split("\r\n")[1:]
                if _COMPACT.get(line.partition(":")[0].strip().lower(), line.partition(":")[0].strip().lower())
                in {"via", "from", "to", "call-id", "cseq"}]
        uri = re.search(r"<([^>]+)>", headers.get("to", ""))
        uri = uri.group(1) if uri else headers.get("to", "").split(";")[0].strip()
        domain = re.sub(r"[;:>].*$", "", uri.rpartition("@")[2])
        local = f"[{inner.src}]:{inner.sport}" if inner.version == 6 else f"{inner.src}:{inner.sport}"
        added = [line.replace("$ct", request["headers"]["contact"]).replace("$tu", uri).replace("$td", domain)
                 .replace("$var(imseption_local)", local) for line in mutator.REGISTRATION_200_HEADERS]
        return "\r\n".join(["SIP/2.0 200 OK", *kept, *added, "Content-Length: 0", "", ""]).encode("latin-1")

    # -- packets the eNB originates -----------------------------------------------------------

    def send_message(self, src, sport, dst, dport, data, transport="udp"):
        """Deliver a SIP MESSAGE to the UE as if the P-CSCF had sent it. Returns the TcpClient
        of a TCP delivery (its handshake completes as the UE answers), None for UDP."""
        src, dst = pkt._text(pkt._raw(src)), pkt._text(pkt._raw(dst))
        tunnel = self.tunnels["dl"].get(dst)
        if tunnel is None:
            raise RuntimeError(f"no downlink tunnel packet seen for the UE address {dst}")
        version = 6 if ":" in dst else 4

        def send(inner):
            self.out.append(("dl", pkt.build_outer(tunnel.src, tunnel.dst, tunnel.gtp, inner, tunnel.sport,
                                                   tunnel.dport, secrets.randbelow(65536))))
        if transport == "tcp":
            while (dst, dport, src, sport) in self.tcp or (dst, dport, src, sport) in self.clients:
                sport = 20000 + secrets.randbelow(40000)  # the UE's own connection uses this port pair
            client = self.clients[(dst, dport, src, sport)] = TcpClient(send, version, src, sport, dst, dport, data)
            return client
        identification = secrets.randbelow(65536)
        send(pkt.build_udp(version, src, dst, sport, dport, data, identification))
        return identification if version == 4 else None
