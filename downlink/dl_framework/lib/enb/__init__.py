"""Host side of the eNB-side mutator: start it for a test case, ask it to deliver a MESSAGE, stop it.

The mutator runs in a helper container that shares the network namespace of the eNB (or gNB)
container, so it sees and changes exactly the GTP-U packets that node receives and sends.
"""

import base64
import json
import os
import subprocess
import time
from pathlib import Path

NAME = "imseption-enb"
IMAGE = "docker_open5gs"


def tap_path(pcap_path):
    """The eNB-side capture that belongs to a case's core-side capture."""
    return Path(pcap_path).with_suffix(".enb.pcap")


def log_path(pcap_path):
    path = Path(pcap_path)
    return path.parent.parent / "enb_log" / f"{path.stem}.log"


def not_applied(log_text):
    """True when the mutator reported that it could not apply the case to a message it carried,
    or that it could not read one at all. Either way the UE never saw the probe."""
    return any(marker in (log_text or "")
               for marker in ("case not applied", "packet not handled"))


def log_text(pcap_path):
    path = log_path(pcap_path)
    return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""


def stop(run=subprocess.run):
    """Remove the mutator container, giving it the chance to take its iptables rules out first."""
    # SIGTERM first: the daemon removes the NFQUEUE rules from the RAN node's namespace on its
    # way out. `docker rm -f` alone would SIGKILL it and leave them behind.
    run(["docker", "stop", "-t", "5", NAME], check=False, capture_output=True, text=True)
    run(["docker", "rm", "-f", NAME], check=False, capture_output=True, text=True)


def start(case, pcap_path, *, ran_container, pcscf_addresses, run=subprocess.run, sleep=time.sleep):
    """Run the mutator for `case` beside the RAN container; its capture and log go next to `pcap_path`."""
    stop(run=run)
    pcap_path = Path(pcap_path).resolve()
    output = pcap_path.parent.parent
    log = log_path(pcap_path)
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("", encoding="utf-8")
    source = Path(__file__).resolve().parents[3]
    inside = lambda path: "/out/" + str(Path(path).relative_to(output))
    result = run(["docker", "run", "-d", "--name", NAME, "--network", f"container:{ran_container}",
                  "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
                  "-v", f"{source}:/imseption:ro", "-v", f"{output}:/out", "-w", "/imseption",
                  "--entrypoint", "python3", IMAGE, "-m", "dl_framework.lib.enb.daemon",
                  "--case-json", json.dumps(case), "--pcscf", ",".join(pcscf_addresses),
                  "--tap", inside(tap_path(pcap_path)), "--log", inside(log),
                  "--owner", f"{os.getuid()}:{os.getgid()}"],
                 check=False, capture_output=True, text=True)
    if getattr(result, "returncode", 0):
        raise RuntimeError(f"eNB-side mutator did not start: {(result.stderr or result.stdout or '').strip()}")
    for _ in range(50):
        if "enb mutator ready" in log_text(pcap_path):
            return
        sleep(0.2)
    logs = run(["docker", "logs", NAME], check=False, capture_output=True, text=True)
    raise RuntimeError("eNB-side mutator did not become ready: "
                       + ((getattr(logs, "stdout", "") or "") + (getattr(logs, "stderr", "") or "")).strip()[-500:])


def send_message(sip, *, src, sport, dst, dport, transport="udp", reply_timeout_s=2, run=subprocess.run):
    """Have the eNB deliver the SIP MESSAGE `sip` to the UE as if the P-CSCF had sent it."""
    request = json.dumps({"src": src, "sport": int(sport), "dst": dst, "dport": int(dport),
                          "transport": transport, "reply_timeout_s": reply_timeout_s,
                          "data": base64.b64encode(sip).decode("ascii")})
    result = run(["docker", "exec", NAME, "python3", "-m", "dl_framework.lib.enb.daemon", "--send", request],
                 check=False, capture_output=True, text=True)
    stdout = (getattr(result, "stdout", "") or "").strip()
    stderr = (getattr(result, "stderr", "") or "").strip()
    if getattr(result, "returncode", 0) or not stdout:
        raise RuntimeError(f"eNB-side MESSAGE delivery failed: {stderr or stdout or 'no answer from the mutator'}")
    try:
        outcome = json.loads(stdout.splitlines()[-1])
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"eNB-side mutator returned invalid result JSON: {stdout[-200:]}") from exc
    if outcome.get("error"):
        raise RuntimeError(outcome["error"])
    return outcome
