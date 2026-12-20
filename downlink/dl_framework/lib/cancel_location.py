"""Open5GS HSS Cancel Location reset used by the UE drivers."""

import re
import time

from . import capture, subscriber, testbed


class CancelLocationNotDelivered(TimeoutError):
    reason = "cancel_location_not_delivered"


def _mme_detach_confirmation(imsi, offset, config, run):
    if offset is None:
        return False
    try:
        lines = testbed.mme_log_since(config, offset, run=run).splitlines()
    except Exception:
        return False
    imsi_pattern = re.compile(re.escape(str(imsi)))
    detach_pattern = re.compile(r"\bdetach(?:\s+request)?\b", re.IGNORECASE)
    return any(imsi_pattern.search(line) and detach_pattern.search(line) for line in lines)


def reset(imsi, config, pcap_path, *, run=None, sleep=time.sleep,
          set_flag=None, log_offset=None, hss_confirmation=None, capture_confirmation=None,
          mme_log_offset=None, mme_confirmation=None):
    if not config.get("hss_change_streams_enabled"):
        raise RuntimeError("reset: cancel_location requires IMSEPTION_HSS_CHANGE_STREAMS=1 and the HSS change-streams compose override")
    container = config.get("mongo_container", "mongo")
    wait_s = config.get("timeouts", {}).get("cancel_location_wait_s", 20)
    set_flag = set_flag or (lambda value: subscriber.set_cancel_location(
        imsi, value, run=run, mongo_container=container))
    log_offset = log_offset or (lambda: testbed.hss_log_offset(config, run=run))
    if hss_confirmation is None:
        def hss_confirmation(offset):
            if offset is None:
                return False
            try:
                return bool(re.search(r"Cancel Location Requested",
                                      testbed.hss_log_since(config, offset, run=run), re.IGNORECASE))
            except Exception:
                return False
    capture_confirmation = capture_confirmation or (lambda: capture.detach_request_observed(pcap_path, run=run))
    mme_log_offset = mme_log_offset or (lambda: testbed.mme_log_offset(config, run=run))

    try:
        offset = log_offset()
    except Exception:
        offset = None
    if mme_confirmation is None:
        try:
            mme_offset = mme_log_offset()
        except Exception:
            mme_offset = None
        mme_confirmation = lambda: _mme_detach_confirmation(imsi, mme_offset, config, run)
    set_flag(False)
    try:
        set_flag(True)
        deadline = time.monotonic() + wait_s
        clr_logged = False
        while True:
            clr_logged = bool(hss_confirmation(offset)) or clr_logged
            if capture_confirmation():
                return "capture"
            if mme_confirmation():
                return "mme_log"
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                detail = "HSS logged the CLR, but no detach delivery evidence was observed" if clr_logged else \
                    "no detach delivery evidence was observed"
                raise CancelLocationNotDelivered(
                    f"cancel_location_not_delivered: {detail} within {wait_s}s"
                )
            sleep(min(1, remaining))
    finally:
        set_flag(False)
