"""Runs the eNB-side engine in the network namespace of the eNB (or gNB) container.

Two netfilter queues deliver every GTP-U packet that arrives at the eNB and every one it sends;
the engine decides what happens to each. Packets the engine originates are written to a raw
socket: a downlink one carries the serving gateway's address and is delivered to the eNB itself.

    python3 -m dl_framework.lib.enb.daemon --case-json '{...}' --pcscf 172.22.0.21 --tap t.pcap --log t.log
    python3 -m dl_framework.lib.enb.daemon --send '{"src": ..., "data": <base64>}'
"""

import argparse
import base64
import json
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import time

from . import nfq
from .engine import ACCEPT, Engine, TcpClient
from .packet import GTP_PORT

QUEUE_IN, QUEUE_OUT = 4601, 4602
CONTROL = "/tmp/imseption-enb.sock"
CONNECT_TIMEOUT_S = 5


def _rules():
    return [(chain, ["-p", "udp", "--dport", str(GTP_PORT), "-j", "NFQUEUE", "--queue-num", str(queue),
                     "--queue-bypass"]) for chain, queue in (("INPUT", QUEUE_IN), ("OUTPUT", QUEUE_OUT))]


def _remove_rules(run=subprocess.run):
    for chain, rule in _rules():
        while run(["iptables", "-w", "-D", chain, *rule], capture_output=True).returncode == 0:
            pass


class Tap:
    """A pcap of the UE's IP packets as they cross the eNB: what the UE sent and what it was sent."""

    def __init__(self, path, owner=None):
        self.file = open(path, "wb")
        self.file.write(struct.pack("=IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))  # LINKTYPE_RAW
        self.file.flush()
        _own(path, owner)

    def __call__(self, packet):
        now = time.time()
        self.file.write(struct.pack("=IIII", int(now), int(now % 1 * 1e6), len(packet), len(packet)) + packet)
        self.file.flush()


def _own(path, owner):
    if owner:
        uid, gid = (int(part) for part in owner.split(":"))
        os.chown(path, uid, gid)


def _result(job, client=None, error=None):
    if error:
        return (json.dumps({"error": error}) + "\n").encode()
    result = {"source": job["source"], "destination": job["destination"], "bytes": len(job["data"]),
              "sent_at": job["sent_at"], "ip_id": job.get("ip_id"), "transport": job["transport"]}
    if client is not None:
        host = f"[{client.src}]" if ":" in client.src else client.src
        result.update(source=f"{host}:{client.sport}",
                      reply=client.reply.split(b"\r\n", 1)[0].decode("ascii", "replace"))
    return (json.dumps(result) + "\n").encode()


def serve(args):
    case = json.loads(args.case_json or "{}")
    log_file = open(args.log, "a", encoding="utf-8")
    _own(args.log, args.owner)

    def log(text):
        log_file.write(f"[imseption] ts={time.time():.6f} {text} (eNB)\n")
        log_file.flush()

    engine = Engine(case, [item for item in args.pcscf.split(",") if item], log=log, tap=Tap(args.tap, args.owner))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    _remove_rules()
    queues = {}
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    if os.path.exists(CONTROL):
        os.unlink(CONTROL)
    control = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    control.bind(CONTROL)
    control.listen(4)
    jobs = []
    try:
        queues = {nfq.Queue(QUEUE_IN): "in", nfq.Queue(QUEUE_OUT): "out"}
        for chain, rule in _rules():
            subprocess.run(["iptables", "-w", "-I", chain, *rule], check=True, capture_output=True, text=True)
        log("enb mutator ready")
        while True:
            readable, _, _ = select.select([*queues, control], [], [], 0.1)
            for source in readable:
                if source is control:
                    jobs.append(_accept(control, engine))
                    continue
                for packet_id, packet in source.recv():
                    try:
                        verdict, replacement = engine.handle(queues[source], packet)
                    except Exception as exc:
                        # One malformed packet must not take the mutator down: the rest of the case
                        # would then run unmutated with nothing to say it had, and the run would
                        # read the UE as safe. Carry it unchanged and leave a record.
                        log(f"packet not handled, carried unchanged: {type(exc).__name__}: {exc}")
                        verdict, replacement = ACCEPT, None
                    source.verdict(packet_id, nfq.ACCEPT if verdict == ACCEPT else nfq.DROP, replacement)
            for _, packet in engine.out:
                raw.sendto(packet, (socket.inet_ntoa(packet[16:20]), 0))
            engine.out.clear()
            jobs = [job for job in jobs if job and not _advance(job)]
    finally:
        _remove_rules()
        for queue in queues:
            queue.close()
        if os.path.exists(CONTROL):
            os.unlink(CONTROL)


def _accept(control, engine):
    """Start one MESSAGE delivery requested over the control socket."""
    connection, _ = control.accept()
    try:
        request = json.loads(connection.makefile().readline())
        data = base64.b64decode(request["data"])
        host = lambda address: f"[{address}]" if ":" in address else address
        job = {"connection": connection, "data": data, "log": engine.log,
               "transport": request.get("transport", "udp"),
               "source": f"{host(request['src'])}:{request['sport']}",
               "destination": f"{host(request['dst'])}:{request['dport']}", "sent_at": time.time(),
               "reply_timeout_s": float(request.get("reply_timeout_s", 2)),
               "deadline": time.time() + CONNECT_TIMEOUT_S, "client": None}
        sent = engine.send_message(request["src"], int(request["sport"]), request["dst"], int(request["dport"]),
                                   data, job["transport"])
        if isinstance(sent, TcpClient):
            job["client"] = sent
        else:
            job["ip_id"] = sent
        return job
    except Exception as exc:  # the requester gets the reason
        connection.sendall(_result(None, error=str(exc)))
        connection.close()
        return None


def _advance(job):
    """Move a delivery on; True once its result went back to the requester."""
    client, now = job["client"], time.time()
    done = None
    if client is None:
        done = _result(job)
    elif client.error:
        done = _result(job, error=f"TCP connect to {job['destination']} failed: {client.error}")
    elif client.state == "syn":
        if now > job["deadline"]:
            done = _result(job, error=f"TCP connect to {job['destination']} failed: timed out")
    else:
        if "reply_deadline" not in job:
            job["reply_deadline"] = now + job["reply_timeout_s"]
        if b"\r\n" in client.reply or client.peer_closed or now > job["reply_deadline"]:
            client.close()
            done = _result(job, client)
    if done is None:
        return False
    if b'"error"' not in done:
        job["log"](f"MESSAGE injected {job['source']} -> {job['destination']} {job['transport']}")
    try:
        job["connection"].sendall(done)
    finally:
        job["connection"].close()
    return True


def send(request_json):
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.connect(CONTROL)
    connection.sendall(request_json.encode() + b"\n")
    sys.stdout.write(connection.makefile().readline())
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--send")
    parser.add_argument("--case-json")
    parser.add_argument("--pcscf", default="")
    parser.add_argument("--tap")
    parser.add_argument("--log")
    parser.add_argument("--owner")
    args = parser.parse_args(argv)
    if args.send:
        return send(args.send)
    return serve(args)


if __name__ == "__main__":
    raise SystemExit(main())
