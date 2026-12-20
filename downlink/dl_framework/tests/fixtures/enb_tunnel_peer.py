"""Stand-in RAN node for the eNB-mutator container test.

It terminates the GTP-U tunnel the way srsENB does, writes down every UE packet it would put
on the radio, and sends the UE's own REGISTER up the tunnel. Run inside a container whose
network namespace the mutator shares.

    python3 enb_tunnel_peer.py <core address> <report file> <uplink file> <delay seconds>
"""
import json
import socket
import sys
import threading
import time

sys.path.insert(0, "/imseption")
from dl_framework.lib.enb import packet as pkt

GTP = b"\x30\xff\x00\x00" + (0x123).to_bytes(4, "big")


def gpdu(inner):
    return GTP[:2] + len(inner).to_bytes(2, "big") + GTP[4:] + inner


def main():
    core, report, uplink_file, delay = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
    report_file = open(report, "w")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", 2152))

    def uplink():
        for line in open(uplink_file):
            job = json.loads(line)
            inner = pkt.build_udp(4, job["src"], job["dst"], job["sport"], job["dport"],
                                  job["data"].encode("latin-1"))
            sock.sendto(gpdu(inner), (core, 2152))
            time.sleep(0.3)

    threading.Timer(delay, uplink).start()
    print("peer ready", flush=True)
    while True:
        payload, _ = sock.recvfrom(65535)
        inner = pkt.parse_inner(payload[8:])
        if inner is None:
            continue
        report_file.write(json.dumps({"src": inner.src, "dst": inner.dst, "sport": inner.sport,
                                      "dport": inner.dport,
                                      "data": inner.data.decode("latin-1")}) + "\n")
        report_file.flush()


if __name__ == "__main__":
    main()
