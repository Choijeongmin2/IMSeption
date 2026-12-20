"""5G SA counterpart of the HSS Cancel Location reset: network-initiated deregistration.

In the EPC the HSS sends Cancel Location and the MME detaches the UE. In the 5GC the UDM sends
Nudm_UECM DeregistrationNotification and the AMF sends the UE a NAS Deregistration request. The
testbed UDM (Open5GS) never sends that notification, so IMSeption posts it to the AMF callback
itself with deregReason REREGISTRATION_REQUIRED, which sets re-registration required in the NAS
message. Open5GS only does this for a UE in CM-CONNECTED (`amf_namf_callback_handle_dereg_notify`
logs "Not implemented" for CM-IDLE), so an idle UE is first woken by a downlink packet to its IMS
address (paging) and the notification is sent again.
"""

import json
import subprocess
import time

from . import capture, oracle, testbed

BODY = json.dumps({"deregReason": "REREGISTRATION_REQUIRED", "accessType": "3GPP_ACCESS"})


class DeregistrationNotDelivered(TimeoutError):
    reason = "deregistration_not_delivered"


def notify(amf_ip, imsi, run=subprocess.run):
    """POST the deregistration notification to the AMF; return the HTTP status code."""
    url = f"http://{amf_ip}:7777/namf-callback/v1/imsi-{imsi}/dereg-notify"
    result = run(["curl", "-sS", "--http2-prior-knowledge", "-X", "POST", "-H", "Content-Type: application/json",
                  "-d", BODY, "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5", url],
                 check=True, text=True, capture_output=True)
    return result.stdout.strip()


def current_ue_ip(config, run=subprocess.run):
    """Source address of the UE's latest REGISTER in the P-CSCF log."""
    lines = testbed.pcscf_log(config, "[imseption]", run=run, since="30m")
    records = [record for record in oracle.registers_from_pcscf_log(lines) if record.get("src")]
    return records[-1]["src"] if records else None


def wake(ue_ip, run=subprocess.run):
    """Send one downlink packet so the core pages an idle UE (a reply is not needed)."""
    run(["ping", "-c", "1", "-W", "1", ue_ip], check=False, text=True, capture_output=True)


def reset(imsi, config, pcap_path, *, amf_ip, run=subprocess.run, sleep=time.sleep, ue_ip=None,
          confirmation=None):
    wait_s = config.get("timeouts", {}).get("cancel_location_wait_s", 20)
    confirmation = confirmation or (lambda: capture.deregistration_request_observed(pcap_path, run=run))
    for attempt in range(2):
        if attempt:
            if not ue_ip:
                break
            wake(ue_ip, run=run)
        status = notify(amf_ip, imsi, run=run)
        if status == "404":
            raise DeregistrationNotDelivered(f"deregistration_not_delivered: the AMF has no UE imsi-{imsi}")
        if status not in ("200", "204"):
            raise DeregistrationNotDelivered(f"deregistration_not_delivered: AMF answered HTTP {status}")
        deadline = time.monotonic() + wait_s / 2
        while True:
            if confirmation():
                return "capture" if not attempt else "capture after paging"
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sleep(min(1, remaining))
    raise DeregistrationNotDelivered(
        f"deregistration_not_delivered: no NAS Deregistration request in the capture within {wait_s}s"
        + ("" if ue_ip else " (UE address unknown, so it was not paged)"))
