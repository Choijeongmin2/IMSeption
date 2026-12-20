#!/usr/bin/env python3
"""Run only the null-encryption step of the bidding-down demo and say where it got stuck.

It registers once with the network choosing ealg=null from the handset's own offer, sends the
SMS the ordinary way (through the SMSC, inside the SA), and then reports the negotiated SA and
whether the SMS arrived. When it did not, it looks at the three places it can stall: the SMSC's
queue, the SMSC's log, and the capture.

For iterating on the demo; `bidding_down_demo.py` runs both steps.
"""

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from bidding_down_demo import SMS_TEXT, case_facts, demo_line, run_case

HERE = Path(__file__).resolve().parent
CASE_ID = "ipsec_preference_null_sha1"
SUITE = f"""suite: null_sms_check
cases:
- id: {CASE_ID}
  sa: {{preferred_ealg: 'null', preferred_alg: hmac-sha-1-96}}
  flow:
  - send_message:
      from: '5060'
      to: '5060'
      protected: true
      body: '{SMS_TEXT}'
"""


def mysql(statement, container="mysql", run=subprocess.run):
    result = run(["docker", "exec", container, "mysql", "-uroot", "-N", "-e", statement],
                 text=True, capture_output=True)
    return result.stdout.strip() if result.returncode == 0 else ""


def smsc_errors(since="3m", container="smsc", run=subprocess.run):
    result = run(["docker", "logs", "--since", since, container], text=True, capture_output=True)
    plain = re.sub(r"\x1b\[[0-9;]*m", "", (result.stdout or "") + (result.stderr or ""))
    return [line.strip() for line in plain.splitlines() if "ERROR" in line]


def pcap_messages(run_dir, run=subprocess.run):
    pcap = next(iter(sorted((Path(run_dir) / "pcap").glob("*.pcap"))), None)
    if pcap is None:
        return None
    result = run(["tshark", "-r", str(pcap), "-o", "tcp.analyze_sequence_numbers:FALSE",
                  "-o", "esp.enable_null_encryption_decode_heuristic:TRUE",
                  "-Y", 'sip.Method=="MESSAGE"', "-T", "fields", "-e", "sip.Call-ID"],
                 text=True, capture_output=True)
    return len({line for line in result.stdout.split() if line}) if result.returncode == 0 else None


def diagnose(run_dir, facts, out=sys.stdout):
    """Say which stage swallowed the SMS, in the order it would have passed through them."""
    queued = mysql("select id, caller, callee, text from smsc.messages;")
    errors = smsc_errors()
    seen = pcap_messages(run_dir)
    if errors:
        print("  the SMSC refused it:", file=out)
        for line in errors[-3:]:
            print(f"    {line}", file=out)
    elif queued:
        print("  the SMSC accepted it but it is still queued, so its worker did not run in time:",
              file=out)
        print(f"    {queued}", file=out)
        print("    raise timeouts.post_message_s, or lower the rtimer interval in "
              "smsc/kamailio_smsc.cfg", file=out)
    elif seen:
        print(f"  {seen} MESSAGE(s) reached the capture, so the handset did not answer it", file=out)
    else:
        print("  the SMSC queued and released it, but no MESSAGE reached the capture: check that "
              "the handset was still registered", file=out)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--keep-queue", action="store_true",
                        help="do not empty the SMSC queue first (it is emptied so an older "
                             "message cannot be mistaken for this one)")
    args = parser.parse_args(argv)

    if not args.keep_queue:
        left = mysql("select count(*) from smsc.messages;")
        mysql("delete from smsc.messages;")
        print(f"SMSC queue emptied ({left or '0'} message(s) were waiting)")

    with tempfile.TemporaryDirectory() as temporary:
        suite_path = Path(temporary) / "null_sms_check.yaml"
        suite_path.write_text(SUITE, encoding="utf-8")
        print(f"\nnull encryption + SMS \"{SMS_TEXT}\"")
        run_dir = run_case(suite_path, CASE_ID)

    facts = case_facts(run_dir, CASE_ID)
    ealg = facts.get("selected_ealg") or facts.get("xfrm_ealg")
    print(f"\n  negotiated SA : ealg={ealg} alg={facts.get('selected_alg') or facts.get('xfrm_alg')}")
    print(f"  SMS delivered : {bool(facts.get('message_delivered'))}")
    print(f"  run           : {run_dir}")
    if not facts.get("message_delivered"):
        diagnose(run_dir, facts)
        return 1
    print("  the SMS went through the SA; with ealg=null its text is readable in the capture")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
