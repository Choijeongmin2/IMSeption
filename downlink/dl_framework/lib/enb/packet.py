"""GTP-U, IP, UDP and TCP parsing and rebuilding for the eNB-side mutator."""

import ipaddress
import socket
import struct
from dataclasses import dataclass, field

GTP_PORT = 2152
UDP, TCP, ESP = 17, 6, 50
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
_V6_EXTENSIONS = {0, 43, 60}  # hop-by-hop, routing, destination options
_V6_FRAGMENT = 44


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total >> 16) + (total & 0xFFFF)
    return (~total) & 0xFFFF


def _text(raw):
    return str(ipaddress.ip_address(raw))


def _raw(address):
    return ipaddress.ip_address(address).packed


@dataclass
class Outer:
    """One GTP-U G-PDU: the tunnel packet between the core and the eNB/gNB."""
    src: str
    dst: str
    sport: int
    dport: int
    ip_id: int
    gtp: bytes      # GTP-U header with its optional fields and extension headers
    inner: bytes    # the UE's IP packet

    @property
    def teid(self):
        return struct.unpack_from("!I", self.gtp, 4)[0]


def parse_outer(packet):
    """Return the G-PDU in an IPv4/UDP packet, or None for anything else."""
    if len(packet) < 36 or packet[0] >> 4 != 4 or packet[9] != UDP:
        return None
    if struct.unpack_from("!H", packet, 6)[0] & 0x3FFF:  # a fragment of the tunnel packet
        return None
    ihl = (packet[0] & 0x0F) * 4
    gtp = ihl + 8
    if gtp + 8 > len(packet):  # IP options can push the GTP header past a packet this short
        return None
    sport, dport = struct.unpack_from("!HH", packet, ihl)
    flags, kind = packet[gtp], packet[gtp + 1]
    if flags >> 5 != 1 or kind != 0xFF:
        return None
    cursor = gtp + 8
    if flags & 0x07:
        cursor += 4
        if cursor > len(packet):
            return None
        next_extension = packet[cursor - 1] if flags & 0x04 else 0
        while next_extension:
            if cursor >= len(packet):
                return None
            length = packet[cursor] * 4
            if not length or cursor + length > len(packet):
                return None
            cursor += length
            next_extension = packet[cursor - 1]
    return Outer(_text(packet[12:16]), _text(packet[16:20]), sport, dport,
                 struct.unpack_from("!H", packet, 4)[0], bytes(packet[gtp:cursor]), bytes(packet[cursor:]))


def build_outer(src, dst, gtp, inner, sport=GTP_PORT, dport=GTP_PORT, ip_id=0):
    gtp = gtp[:2] + struct.pack("!H", len(gtp) - 8 + len(inner)) + gtp[4:]
    udp = struct.pack("!HHHH", sport, dport, 8 + len(gtp) + len(inner), 0)  # checksum 0: not computed (IPv4)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp) + len(gtp) + len(inner), ip_id, 0x4000, 64,
                         UDP, 0, _raw(src), _raw(dst))
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + udp + gtp + inner


@dataclass
class Inner:
    """The UE's IP packet, down to its UDP or TCP payload."""
    version: int
    src: str
    dst: str
    proto: int
    header: bytes            # IP header, with the IPv6 extension headers
    l4: bytes                # everything after `header`
    fragment: tuple = None   # (identification, offset in bytes, more fragments) for a fragment
    sport: int = 0
    dport: int = 0
    data: bytes = b""
    seq: int = 0
    ack: int = 0
    flags: int = 0
    tcp_header: bytes = b""
    extra: dict = field(default_factory=dict)


def parse_inner(packet):
    if not packet:
        return None
    version = packet[0] >> 4
    fragment = None
    try:
        if version == 4:
            ihl = (packet[0] & 0x0F) * 4
            total = struct.unpack_from("!H", packet, 2)[0]
            identification, frag = struct.unpack_from("!HH", packet, 4)
            if frag & 0x3FFF:
                fragment = (identification, (frag & 0x1FFF) * 8, bool(frag & 0x2000))
            proto, header, l4 = packet[9], packet[:ihl], packet[ihl:total]
            src, dst = _text(packet[12:16]), _text(packet[16:20])
        elif version == 6:
            proto, cursor = packet[6], 40
            src, dst = _text(packet[8:24]), _text(packet[24:40])
            while proto in _V6_EXTENSIONS or proto == _V6_FRAGMENT:
                if proto == _V6_FRAGMENT:
                    offset_flags, identification = struct.unpack_from("!HI", packet, cursor + 2)
                    fragment = (identification, offset_flags & 0xFFF8, bool(offset_flags & 1))
                    proto, cursor = packet[cursor], cursor + 8
                else:
                    proto, cursor = packet[cursor], cursor + (packet[cursor + 1] + 1) * 8
            header, l4 = packet[:cursor], packet[cursor:40 + struct.unpack_from("!H", packet, 4)[0]]
        else:
            return None
    except (IndexError, struct.error):
        return None
    inner = Inner(version, src, dst, proto, bytes(header), bytes(l4), fragment)
    if fragment and fragment[1]:
        return inner  # a later fragment has no transport header
    try:
        if proto == UDP:
            inner.sport, inner.dport = struct.unpack_from("!HH", l4)
            inner.data = inner.l4[8:]
        elif proto == TCP:
            inner.sport, inner.dport, inner.seq, inner.ack, offset_flags = struct.unpack_from("!HHIIH", l4)
            inner.flags = offset_flags & 0x1FF
            length = (offset_flags >> 12) * 4
            if length < 20 or length > len(l4):  # a slice would silently truncate the header
                return None
            inner.tcp_header = inner.l4[:length]
            inner.data = inner.l4[len(inner.tcp_header):]
    except struct.error:
        return None
    return inner


def _pseudo(inner, proto, length):
    if inner.version == 4:
        return _raw(inner.src) + _raw(inner.dst) + struct.pack("!BBH", 0, proto, length)
    return _raw(inner.src) + _raw(inner.dst) + struct.pack("!IBBBB", length, 0, 0, 0, proto)


def _with_length(inner, l4):
    """The IP header of `inner` for a transport segment of another length."""
    header = inner.header
    if inner.version == 4:
        header = header[:2] + struct.pack("!H", len(header) + len(l4)) + header[4:10] + b"\0\0" + header[12:]
        return header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header[:4] + struct.pack("!H", len(header) - 40 + len(l4)) + header[6:]


def rebuild_udp(inner, data):
    udp = struct.pack("!HHHH", inner.sport, inner.dport, 8 + len(data), 0) + data
    value = checksum(_pseudo(inner, UDP, len(udp)) + udp) or 0xFFFF
    return _with_length(inner, udp) + udp[:6] + struct.pack("!H", value) + data


def rebuild_tcp(inner, data=None, seq=None, ack=None, flags=None, tcp_header=None):
    data = inner.data if data is None else data
    header = bytearray(inner.tcp_header if tcp_header is None else tcp_header)
    struct.pack_into("!II", header, 4, inner.seq if seq is None else seq, inner.ack if ack is None else ack)
    if flags is not None:
        header[12] = (header[12] & 0xF0) | (flags >> 8 & 1)
        header[13] = flags & 0xFF
    header[16:18] = b"\0\0"
    segment = bytes(header) + data
    struct.pack_into("!H", header, 16, checksum(_pseudo(inner, TCP, len(segment)) + segment))
    return _with_length(inner, segment) + bytes(header) + data


def tcp_options(header):
    """[(kind, offset of the option in the TCP header, length)] of a TCP header."""
    options, cursor = [], 20
    while cursor < len(header):
        kind = header[cursor]
        if kind == 0:
            break
        if kind == 1:
            cursor += 1
            continue
        if cursor + 1 >= len(header) or header[cursor + 1] < 2:
            break
        options.append((kind, cursor, header[cursor + 1]))
        cursor += header[cursor + 1]
    return options


def build_ip(version, src, dst, proto, l4, identification=0):
    """A fresh IP header for a packet this side originates."""
    if version == 4:
        header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), identification, 0x4000, 64, proto, 0,
                             _raw(src), _raw(dst))
        return header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return struct.pack("!IHBB16s16s", 0x60000000, len(l4), proto, 64, _raw(src), _raw(dst))


def build_udp(version, src, dst, sport, dport, data, identification=0):
    template = Inner(version, src, dst, UDP, build_ip(version, src, dst, UDP, b"", identification), b"",
                     sport=sport, dport=dport)
    return rebuild_udp(template, data)


def fragments(packet, size):
    """`packet` cut into IP fragments carrying at most `size` bytes each, as the core had cut the
    datagram it was rebuilt from. The transport checksum already covers the whole datagram, so
    fragmenting below it needs nothing but IP headers."""
    if packet[0] >> 4 != 4 or size <= 8:
        return [packet]  # only IPv4 routers fragment; an IPv6 sender does its own
    ihl = (packet[0] & 0x0F) * 4
    header, body = packet[:ihl], packet[ihl:]
    size -= size % 8  # every fragment but the last starts on an eight-byte boundary
    if len(body) <= size:
        return [packet]
    pieces = []
    for at in range(0, len(body), size):
        piece = body[at:at + size]
        flags = (0x2000 if at + len(piece) < len(body) else 0) | (at // 8)
        head = (header[:2] + struct.pack("!H", ihl + len(piece)) + header[4:6]
                + struct.pack("!H", flags) + header[8:10] + b"\0\0" + header[12:])
        pieces.append(head[:10] + struct.pack("!H", checksum(head)) + head[12:] + piece)
    return pieces


def build_tcp(version, src, dst, sport, dport, seq, ack, flags, data=b"", options=b"", window=65535,
              identification=0):
    options += b"\x01" * (-len(options) % 4)
    header = struct.pack("!HHIIHHHH", sport, dport, seq, ack, ((20 + len(options)) // 4) << 12, window, 0, 0) + options
    template = Inner(version, src, dst, TCP, build_ip(version, src, dst, TCP, b"", identification), b"",
                     sport=sport, dport=dport, seq=seq, ack=ack, tcp_header=header)
    return rebuild_tcp(template, data, flags=flags)


def family(address):
    return socket.AF_INET6 if ":" in str(address) else socket.AF_INET
