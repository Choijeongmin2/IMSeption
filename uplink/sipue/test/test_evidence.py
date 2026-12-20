#!/usr/bin/env python3
"""Offline checks for log sanitizing, capture parsing, protection classification and SA counters.
usage: python3 sipue/test/test_evidence.py"""
import os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from sipue.evidence import classify, parse_packets, sanitize  # noqa: E402
from sipue.xfrm import sa_packets  # noqa: E402

# --- key records never survive, wherever they come from (ue.log or a stdout console capture)
log = """2026-10-19T11:09:05.1 [NAS    ] [I] Service Request successful.
2026-10-19T11:09:05.2 [NAS    ] [I] Generated k_asme:
    0000: 11 22 33 44
2026-10-19T11:09:05.3 [RRC    ] [I] RRC encryption key - k_rrc_enc
    0000: 55 66 77 88
2026-10-19T11:09:05.4 [USIM   ] [I] Initial K_eNB
    0000: 99 aa bb cc
2026-10-19T11:09:05.5 [NAS    ] [I] Read security ctxt from file .ctxt. ksi: 1, k_asme: deadbeef, tx_count: 2
2026-10-19T11:09:05.6 [RRC    ] [I] HO K_RRC_int
    0000: dd ee ff 00
2026-10-19T11:09:05.7 [GW     ] [I] RX PDU
    0000: 60 00 00 00
"""
clean = sanitize(log)
for secret in ("11 22", "55 66", "99 aa", "deadbeef", "dd ee"):
    assert secret not in clean, secret
assert "Service Request successful" in clean and "60 00 00 00" in clean  # other records and their PDUs stay
assert sanitize("    0000: 11 22 33 44\nP-CSCF: 2001:db8::2\n") == "P-CSCF: 2001:db8::2\n"  # slice starting mid-record

# --- capture parsing: IPv4 and IPv6, ESP (also as a first fragment), later fragments, UDP
pk = parse_packets("""1.0 IP 192.0.2.1.5060 > 192.0.2.9.5060: SIP: REGISTER sip:x SIP/2.0
1.1 IP 192.0.2.1 > 192.0.2.9: ESP(spi=0x00000010,seq=0x1), length 300
1.2 IP6 2001:db8::1 > 2001:db8::2: frag (0|1352) ESP(spi=0x001a222f,seq=0x1), length 1352
1.2 IP6 2001:db8::1 > 2001:db8::2: frag (1352|12)
2.0 IP6 2001:db8::2 > 2001:db8::1: frag (0|1352) ESP(spi=0x0000000b,seq=0x1), length 1352
2.0 IP6 2001:db8::2 > 2001:db8::1: frag (1352|40)
3.0 IP6 2001:db8::2.5073 > 2001:db8::1.6100: UDP, length 600
""")
assert [(p.kind, p.src, p.dst, p.sport, p.dport, p.spi) for p in pk[:2]] == [
    ("udp", "192.0.2.1", "192.0.2.9", 5060, 5060, None), ("esp", "192.0.2.1", "192.0.2.9", None, None, 0x10)]
assert [p.kind for p in pk[2:]] == ["esp", "frag", "esp", "frag", "udp"]

# --- classification needs the counter and the capture to agree
assert classify(pk, 1, 1.0, 1.5, "192.0.2.1", "192.0.2.9", {5071}, {0x10}) == "esp"  # IPv4 ESP out
assert classify(pk, 1, 1.15, 1.5, "2001:db8::1", "2001:db8::2", {5071}, {0x1A222F}) == "esp"  # fragmented out
assert classify(pk, 1, 1.9, 2.1, "2001:db8::2", "2001:db8::1", {6100, 6101}, {0xB, 0xC}) == "esp"  # fragmented in
assert classify(pk, None, 1.9, 2.1, "2001:db8::2", "2001:db8::1", {6100}, {0xB}) == "unknown"  # missing counter
assert classify(pk, 0, 2.9, 3.1, "2001:db8::2", "2001:db8::1", {6100}, {0xB}) == "plaintext"
assert classify(pk, 1, 1.9, 3.1, "2001:db8::2", "2001:db8::1", {6100}, {0xB}) == "unknown"  # ESP and plaintext mixed
assert classify(pk, 0, 0.9, 1.05, "192.0.2.1", "192.0.2.9", {5071}, {0x10}) == "unknown"  # SIP to 5060 is not 5071

# --- `ip -s xfrm state list nokeys`: only "lifetime current" counts
listing = """src 2001:db8::1 dst 2001:db8::2
\tproto esp spi 0x000493e1(300001) reqid 0(0x00000000) mode transport
\tlifetime config:
\t  limit: soft (INF)(packets), hard (INF)(packets)
\tlifetime current:
\t  1364(bytes), 1(packets)
src 2001:db8::2 dst 2001:db8::1
\tproto esp spi 0x6a895cad(1787387053) reqid 0(0x00000000) mode transport
\tlifetime current:
\t  0(bytes), 0(packets)
"""
assert sa_packets(listing) == {300001: 1, 0x6A895CAD: 0}

# --- sip.pcap: the plaintext of every SIP message, readable by tcpdump/Wireshark (LINKTYPE_RAW, valid checksums)
import subprocess, tempfile  # noqa: E402
from sipue.evidence import write_pcap  # noqa: E402

msg = b"REGISTER sip:d SIP/2.0\r\nCSeq: 2 REGISTER\r\nContent-Length: 0\r\n\r\n"
with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
    pcap = f.name
write_pcap(pcap, [(1792412019.954384, "2001:db8::1", 24239, "2001:db8::2", 1357, msg),
                  (1792412020.5, "10.0.0.2", 5060, "10.0.0.1", 5060, b"SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n")])
out = subprocess.run(["tcpdump", "-nn", "-tt", "-r", pcap], capture_output=True, text=True).stdout
rows = parse_packets(out)
assert [(p.kind, p.src, p.sport, p.dst, p.dport) for p in rows] == [
    ("udp", "2001:db8::1", 24239, "2001:db8::2", 1357),
    ("udp", "10.0.0.2", 5060, "10.0.0.1", 5060)], out
assert rows[0].t == 1792412019.954384, rows[0].t
verbose = subprocess.run(["tcpdump", "-nn", "-v", "-r", pcap], capture_output=True, text=True).stdout
assert "bad" not in verbose.lower(), verbose            # checksums are valid
assert msg in open(pcap, "rb").read()                   # the bytes are stored as they went on the socket
# Wireshark dissects SIP on any UDP port (heuristic), so the protected ports read as SIP too; tcpdump needs
# -d udp.port==<port>,sip, which is why this is checked with tshark
fields = subprocess.run(["tshark", "-r", pcap, "-T", "fields", "-e", "_ws.col.Protocol"],
                        capture_output=True, text=True).stdout.split()
assert fields == ["SIP", "SIP"], fields
os.unlink(pcap)

# --- evidence layout: <out>/<carrier>/<case>/, a repeat gets a suffix instead of overwriting
from sipue.evidence import next_dir  # noqa: E402

root = tempfile.mkdtemp()
assert [os.path.basename(next_dir(root, "demo")) for _ in range(3)] == ["demo", "demo2", "demo3"]
assert os.path.basename(next_dir(root, "other")) == "other"
session = os.path.join(root, "demo")
assert [os.path.basename(next_dir(session, "B0")) for _ in range(2)] == ["B0", "B02"]
assert oct(os.stat(session).st_mode)[-3:] == "700"
subprocess.run(["rm", "-rf", root], check=True)

print("test_evidence: ok")
