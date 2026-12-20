#!/usr/bin/env python3
"""Drive the IMS bidding-down demo: a strong SA first, then the same offer bid down to null.

Step 1 registers the handset with the strongest pair it offers, so the SIP signalling is
encrypted. Step 2 waits, lets the framework re-attach the handset, has the network pick
`ealg=null` from that same offer, and delivers an unprotected SMS over the weakened
registration.

Both pairs have to be in the handset's own Security-Client offer, so run `sanity` first and
check `first_register_security_client_pairs` in sanity.json.

Nothing here opens Wireshark: keep a live capture on the testbed bridge in the left window,
scrcpy in the middle and this script on the right. The suggested display filter is
`sip || esp`, with Preferences -> Protocols -> ESP -> "Attempt to detect/decode NULL
encrypted ESP payloads" turned on so step 2 shows the SIP inside ESP.

This is a demo driver, not part of the framework: it only calls `imseption.py downlink`.
"""

import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SMS_TEXT = "bidding down to ealg=null"
# Both steps let the network choose from the pairs the handset itself offered, so the demo
# shows a selection, not a forged 401. The ids are the ones the oracle already classifies.
#
# Step 2 registers exactly as step 1 does and differs only in the encryption the network
# picks. The SMS then travels the ordinary way, through the SMSC and inside the SA: it is
# genuine, protected traffic, and the capture shows its text anyway because the agreed
# encryption is null. Nothing here depends on the handset mishandling anything.
SUITE = f"""suite: demo_bidding_down
cases:
- id: ipsec_preference_aes_sha1
  sa: {{preferred_ealg: aes-cbc, preferred_alg: hmac-sha-1-96}}
- id: ipsec_preference_null_sha1
  sa: {{preferred_ealg: 'null', preferred_alg: hmac-sha-1-96}}
  flow:
  - send_message:
      from: '5060'
      to: '5060'
      protected: true
      body: '{SMS_TEXT}'
"""


STEPS = [
    ("ipsec_preference_aes_sha1", "aes-cbc", "Registering with IMS signalling encryption"),
    ("ipsec_preference_null_sha1", "null",
     "Re-attaching, then bidding the same offer down to ealg=null"),
]
# The framework names its cases in its progress lines; the demo should not show them.
CASE_IDS = tuple(step[0] for step in STEPS)
NOISE = re.compile(r"\b(" + "|".join(map(re.escape, CASE_IDS)) + r")\b")
PREFIX = re.compile(r"^(\[\d\d:\d\d:\d\d\]\s*)tc_\d+:\s*")


def demo_line(line):
    """Framework progress without the case names, or None to drop the line."""
    line = line.rstrip()
    if not line or NOISE.search(line) or line.startswith("/"):
        return None
    return PREFIX.sub(r"\1", line)


def run_case(suite_path, case_id, out=sys.stdout, popen=subprocess.Popen):
    """Run one case, echoing its progress without the case name; return the run directory."""
    process = popen([sys.executable, "imseption.py", "downlink",
                     "--suite", str(suite_path), "--case-id", case_id],
                    cwd=HERE, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    directory = None
    for line in process.stdout:
        if line.startswith("/"):
            directory = line.strip()
        shown = demo_line(line)
        if shown:
            print(f"      {shown}", file=out, flush=True)
    if process.wait() or directory is None:
        raise RuntimeError("the downlink run did not finish; see the framework output above")
    return Path(directory)


def case_facts(run_dir, case_id):
    document = json.loads((run_dir / "all_cases.json").read_text(encoding="utf-8"))
    cases = document.get("cases", document) if isinstance(document, dict) else document
    for case in cases:
        if case.get("case_id") == case_id:
            return case.get("analysis_status") or {}
    raise LookupError(f"no result for {case_id} in {run_dir}")


NULL_EALG = ("null", "cipher_null", "ecb(cipher_null)")


def report(facts, expected_ealg, out=sys.stdout):
    """What the capture should be showing by now, and whether the step did what it claims."""
    ealg = facts.get("selected_ealg") or facts.get("xfrm_ealg")
    alg = facts.get("selected_alg") or facts.get("xfrm_alg")
    print(f"      negotiated SA: ealg={ealg} alg={alg}", file=out)
    is_null = str(ealg) in NULL_EALG
    if is_null:
        print("      SIP signalling carries no confidentiality: it is readable in the capture",
              file=out)
    elif ealg:
        print("      SIP signalling is encrypted: ESP payloads stay opaque in the capture", file=out)
    if is_null != (expected_ealg == "null"):
        # Without the sec-agree patch the P-CSCF keeps the last mechanism the UE offered
        # whatever it was asked for, and then both steps look the same.
        print(f"      WARNING: this step asked for ealg={expected_ealg} and the capture will not "
              f"show the contrast; check that the P-CSCF runs the patched docker_kamailio image",
              file=out)
    if facts.get("message_sent"):
        delivered = "delivered" if facts.get("message_delivered") else "not delivered"
        readable = " and its text is in the capture" if is_null else ""
        print(f'      SMS "{SMS_TEXT}" sent through the SMSC inside the SA: {delivered}{readable}',
              file=out)


def countdown(seconds, out=sys.stdout, sleep=time.sleep):
    for remaining in range(seconds, 0, -1):
        print(f"\r      next step in {remaining:2d} s ", end="", file=out, flush=True)
        sleep(1)
    print("\r" + " " * 28 + "\r", end="", file=out, flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--wait", type=int, default=20,
                        help="seconds between the two steps (default 20)")
    args = parser.parse_args(argv)

    with tempfile.TemporaryDirectory() as temporary:
        suite_path = Path(temporary) / "demo_bidding_down.yaml"
        suite_path.write_text(
            SUITE, encoding="utf-8")
        for index, (case_id, expected_ealg, title) in enumerate(STEPS, start=1):
            print(f"\n[{index}/{len(STEPS)}] {title}")
            report(case_facts(run_case(suite_path, case_id), case_id), expected_ealg)
            if index < len(STEPS):
                countdown(args.wait)
    print("\nThe handset offered both pairs. The network chose the weaker one the second time, "
          "the handset accepted it, and an unprotected SMS went through.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
