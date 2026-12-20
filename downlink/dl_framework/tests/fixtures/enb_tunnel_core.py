"""Stand-in core for the eNB-mutator container test: sends the P-CSCF's replies down the tunnel
and writes down what the UE sent up it.

    python3 enb_tunnel_core.py <own address> <peer address> <downlink file> <report file>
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
    me, peer, downlink_file, report = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
    report_file = open(report, "w")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((me, 2152))
    done = threading.Event()

    def listen():
        sock.settimeout(0.5)
        while not done.is_set():
            try:
                payload, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            inner = pkt.parse_inner(payload[8:])
            if inner is None:
                continue
            report_file.write(json.dumps({"src": inner.src, "dst": inner.dst, "sport": inner.sport,
                                          "dport": inner.dport,
                                          "data": inner.data.decode("latin-1")}) + "\n")
            report_file.flush()

    threading.Thread(target=listen, daemon=True).start()
    print("core listening", flush=True)
    time.sleep(4)  # let the UE's REGISTER cross first
    for line in open(downlink_file):
        job = json.loads(line)
        inner = pkt.build_udp(4, job["src"], job["dst"], job["sport"], job["dport"],
                              job["data"].encode("latin-1"))
        sock.sendto(gpdu(inner), (peer, 2152))
        time.sleep(0.5)
    time.sleep(4)
    done.set()
    print("core done", flush=True)


if __name__ == "__main__":
    main()
