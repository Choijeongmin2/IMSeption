"""Minimal nfnetlink_queue client: receive queued packets, return a verdict or a replacement."""

import socket
import struct

NETLINK_NETFILTER = 12
_SUBSYS_QUEUE = 3
_MSG_PACKET, _MSG_VERDICT, _MSG_CONFIG = 0, 1, 2
_NLM_F_REQUEST, _NLM_F_ACK = 1, 4
_CFG_CMD, _CFG_PARAMS = 1, 2
_CMD_BIND = 1
_COPY_PACKET = 2
_ATTR_PACKET_HDR, _ATTR_VERDICT_HDR, _ATTR_PAYLOAD = 1, 2, 10
DROP, ACCEPT = 0, 1


def _attr(kind, data):
    length = 4 + len(data)
    return struct.pack("=HH", length, kind) + data + b"\0" * (-length % 4)


class Queue:
    def __init__(self, number):
        self.number = number
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        self.sock.bind((0, 0))
        self._send(_MSG_CONFIG, _attr(_CFG_CMD, struct.pack("!BxH", _CMD_BIND, socket.AF_INET)), ack=True)
        self._send(_MSG_CONFIG, _attr(_CFG_PARAMS, struct.pack("!IB", 0xFFFF, _COPY_PACKET)), ack=True)

    def fileno(self):
        return self.sock.fileno()

    def close(self):
        self.sock.close()

    def _send(self, kind, attributes, ack=False):
        body = struct.pack("!BBH", socket.AF_UNSPEC, 0, self.number) + attributes
        flags = _NLM_F_REQUEST | (_NLM_F_ACK if ack else 0)
        self.sock.send(struct.pack("=IHHII", 16 + len(body), (_SUBSYS_QUEUE << 8) | kind, flags, 0, 0) + body)
        if ack:
            reply = self.sock.recv(65535)
            error = struct.unpack_from("=i", reply, 16)[0]
            if error:
                raise OSError(-error, f"nfnetlink_queue {self.number}: configuration refused")

    def recv(self):
        """Return the queued packets of one datagram as [(packet_id, ip_packet_bytes)]."""
        try:
            data = self.sock.recv(1 << 17)
        except OSError:  # ENOBUFS: the kernel dropped queued packets, the queue itself stays usable
            return []
        packets = []
        offset = 0
        while offset + 16 <= len(data):
            length, kind = struct.unpack_from("=IH", data, offset)
            if length < 16:
                break
            if kind == (_SUBSYS_QUEUE << 8) | _MSG_PACKET:
                packet_id = payload = None
                cursor, end = offset + 20, offset + length
                while cursor + 4 <= end:
                    attr_len, attr_kind = struct.unpack_from("=HH", data, cursor)
                    if attr_len < 4:
                        break
                    value = data[cursor + 4:cursor + attr_len]
                    if attr_kind & 0x7FFF == _ATTR_PACKET_HDR:
                        packet_id = struct.unpack_from("!I", value)[0]
                    elif attr_kind & 0x7FFF == _ATTR_PAYLOAD:
                        payload = bytes(value)
                    cursor += (attr_len + 3) & ~3
                if packet_id is not None:
                    packets.append((packet_id, payload or b""))
            offset += (length + 3) & ~3
        return packets

    def verdict(self, packet_id, verdict=ACCEPT, payload=None):
        attributes = _attr(_ATTR_VERDICT_HDR, struct.pack("!II", verdict, packet_id))
        if payload is not None:
            attributes += _attr(_ATTR_PAYLOAD, payload)
        self._send(_MSG_VERDICT, attributes)
