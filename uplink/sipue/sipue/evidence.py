"""Evidence of one case run (docs/requirements.md 4.9): directory, capture, sanitized UE logs and facts."""
import collections
import datetime
import json
import os
import re
import select
import signal
import socket
import struct
import subprocess
import time

# srsUE logs keys at info level under many names (K_ASME, k_nas_*, K_RRC_*, K_UP_*, K_eNB, K_gnb, k_sk_gnb, the .ctxt
# k_asme). A record whose first line mentions a key is dropped together with its indented hex continuation lines.
KEY_RECORD = re.compile(r"(?i)\bk_[a-z0-9_]+|\bkeys?\b|\[usim")
PCAP_LINE = re.compile(r"^(\d+\.\d+) IP6? (\S+) > (\S+?):? (.*)$")
Packet = collections.namedtuple("Packet", "t src dst sport dport kind spi")


def utcnow():
    return datetime.datetime.utcnow().isoformat(timespec="microseconds")


def sanitize(text):
    """Drop key records; a slice that starts inside a record also drops those continuation lines (header unknown)."""
    out, keep = [], False
    for line in text.splitlines(keepends=True):
        if line[:1] in (" ", "\t"):
            if keep:
                out.append(line)
        else:
            keep = not KEY_RECORD.search(line)
            if keep:
                out.append(line)
    return "".join(out)


def parse_packets(tcpdump_text):
    """`tcpdump -nn -tt -r` lines -> Packet. Kinds: esp (incl. a first fragment), frag (a later fragment, carries no
    SPI and stays neutral), udp (with ports), other."""
    rows = []
    for line in tcpdump_text.splitlines():
        m = PCAP_LINE.match(line)
        if not m:
            continue
        t, src, dst, rest = float(m.group(1)), m.group(2), m.group(3), m.group(4)
        esp = re.search(r"ESP\(spi=(0x[0-9a-f]+)", rest)
        if esp:
            rows.append(Packet(t, src, dst, None, None, "esp", int(esp.group(1), 16)))
        elif rest.startswith("frag"):
            rows.append(Packet(t, src, dst, None, None, "frag", None))
        elif rest.startswith(("UDP", "SIP")):
            (s, sp), (d, dp) = src.rsplit(".", 1), dst.rsplit(".", 1)
            rows.append(Packet(t, s, d, int(sp), int(dp), "udp", None))
        else:
            rows.append(Packet(t, src, dst, None, None, "other", None))
    return rows


def classify(packets, counter_delta, t0, t1, src, dst, dst_ports, spis):
    """'esp' or 'plaintext' only when the SA counter delta and the capture agree for this flow and window; a missing
    counter (None) or mixed evidence gives 'unknown'."""
    if counter_delta is None:
        return "unknown"
    window = [p for p in packets if t0 <= p.t <= t1 and p.src == src and p.dst == dst]
    esp = any(p.kind == "esp" and p.spi in spis for p in window)
    plain = any(p.kind == "udp" and p.dport in dst_ports for p in window)
    if counter_delta > 0 and esp and not plain:
        return "esp"
    if counter_delta == 0 and plain and not esp:
        return "plaintext"
    return "unknown"


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def udp_datagram(src, dst, sport, dport, payload):
    """One IPv4 or IPv6 UDP datagram, as a LINKTYPE_RAW capture holds it (the IP header first)."""
    v6 = ":" in src
    family = socket.AF_INET6 if v6 else socket.AF_INET
    s, d = socket.inet_pton(family, src), socket.inet_pton(family, dst)
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    pseudo = s + d + struct.pack("!IHBB" if v6 else "!BBH", *((len(udp), 0, 0, 17) if v6 else (0, 17, len(udp))))
    udp = udp[:6] + struct.pack("!H", checksum(pseudo + udp) or 0xFFFF) + udp[8:]
    if v6:
        return struct.pack("!IHBB", 0x60000000, len(udp), 17, 64) + s + d + udp
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0) + s + d
    return ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:] + udp


def write_pcap(path, packets):
    """A LINKTYPE_RAW pcap of (epoch, src, sport, dst, dport, payload) tuples, for Wireshark and tcpdump."""
    with open(path, "wb") as f:
        f.write(struct.pack("!IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 101))
        for t, src, sport, dst, dport, payload in packets:
            frame = udp_datagram(src, dst, sport, dport, payload)
            f.write(struct.pack("!IIII", int(t), int(t % 1 * 1e6), len(frame), len(frame)) + frame)


def next_dir(parent, name):
    """<parent>/<name>, or <name>2, <name>3 ... when it is taken, so a repeat never overwrites. The caller holds the
    netns lock, so the create cannot race another runner."""
    os.makedirs(parent, mode=0o700, exist_ok=True)
    for n in range(1, 1000):
        path = os.path.join(parent, name if n == 1 else f"{name}{n}")
        try:
            os.makedirs(path, mode=0o700)
            return path
        except FileExistsError:
            continue
    raise RuntimeError(f"too many {name!r} directories under {parent}")


class Evidence:
    def __init__(self, session, case_id, ue=None):
        self.dir = next_dir(session, case_id)
        self.sip_log = open(self.path("sip.jsonl"), "w")
        self.tcpdump = None
        self.capture_log = []
        self.ue = ue
        self.sip_packets = []

    def path(self, name):
        return os.path.join(self.dir, name)

    def json(self, name, obj):
        with open(self.path(name), "w") as f:
            json.dump(obj, f, indent=1, default=str)

    def text(self, name, text):
        with open(self.path(name), "w") as f:
            f.write(text)

    def sip(self, raw=None, **event):
        """Log one SIP message; raw (the bytes on the socket) also goes to sip.pcap, in the clear even when ESP
        carried it on the wire."""
        now = time.time()
        if raw is not None and self.ue:
            ue_end, peer = (self.ue, event["local"]), tuple(event["remote"][:2])
            src, dst = (ue_end, peer) if event["dir"] == "tx" else (peer, ue_end)
            self.sip_packets.append((now, src[0], src[1], dst[0], dst[1], raw))
        self.sip_log.write(json.dumps(dict(t=utcnow(), epoch=now, **event)) + "\n")
        self.sip_log.flush()

    def write_sip_pcap(self):
        write_pcap(self.path("sip.pcap"), self.sip_packets)

    def start_capture(self, dev, timeout=5.0):
        """Start tcpdump and return once it reports "listening on"; raise if it exits or does not get ready."""
        self.tcpdump = subprocess.Popen(["tcpdump", "-i", dev, "-U", "-n", "-w", self.path("capture.pcap")],
                                        stderr=subprocess.PIPE, text=True)
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if select.select([self.tcpdump.stderr], [], [], max(0.0, end - time.monotonic()))[0]:
                line = self.tcpdump.stderr.readline()
                self.capture_log.append(line)
                if "listening on" in line:
                    return
                if not line:
                    break
        raise RuntimeError("tcpdump did not start: " + "".join(self.capture_log).strip()[:200])

    def stop_capture(self):
        """SIGINT, then TERM, then KILL. Returns packets dropped by the kernel (None if unknown)."""
        if self.tcpdump is None:
            return None
        proc, self.tcpdump = self.tcpdump, None
        time.sleep(0.5)
        for sig, wait in ((signal.SIGINT, 5), (signal.SIGTERM, 2), (signal.SIGKILL, 2)):
            if proc.poll() is None:
                proc.send_signal(sig)
                try:
                    proc.wait(timeout=wait)
                except subprocess.TimeoutExpired:
                    continue
            break
        self.capture_log.append(proc.stderr.read() or "")
        self.text("capture.log", "".join(self.capture_log))
        m = re.search(r"(\d+) packets? dropped by kernel", "".join(self.capture_log))
        return int(m.group(1)) if m else None

    def packets(self):
        out = subprocess.run(["tcpdump", "-nn", "-tt", "-r", self.path("capture.pcap")], capture_output=True, text=True,
                             check=True).stdout
        return parse_packets(out)


def ue_log_slice(ue_log, fifo, start, end):
    """Sanitized lines of ue.log between two UTC ISO times, after asking srsUE to flush through its stdin FIFO."""
    try:
        fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)  # fails if srsUE is not reading the FIFO
        os.write(fd, b"flush\n")
        os.close(fd)
        time.sleep(1)
    except OSError:
        pass
    if not os.path.exists(ue_log):
        return ""
    keep, inside = [], False
    for line in open(ue_log, errors="replace"):
        if line[:4].isdigit():  # a new record starts with its timestamp
            inside = start[:19] <= line[:19] <= end[:19]
        if inside:
            keep.append(line)
    return sanitize("".join(keep))


