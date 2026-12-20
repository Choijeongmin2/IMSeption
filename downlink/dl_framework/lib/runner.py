"""Sanity capture and per-case downlink execution."""

import json
import ipaddress
import re
import signal
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import yaml

from . import cancel_location, capture, deregistration, enb, mutator, oracle, profile, report, sender, subscriber, testbed
from .cases import SA_ALG, SA_EALG, load_suite
from .env import read_env
from .plmn import values as plmn_values
from .ue import DRIVERS


def timestamp():
    return datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")


def _device_config(config, name):
    path = Path(config["config_dir"]) / "ue" / f"{name}.yaml"
    if not path.exists():
        raise FileNotFoundError(f"UE configuration not found: {path}")
    device = yaml.safe_load(path.read_text(encoding="utf-8"))
    if device.get("platform") not in DRIVERS:
        raise ValueError(f"unsupported UE platform: {device.get('platform')}")
    if device.get("platform") == "ios":
        device.setdefault("backoff_markers", [
            r"choosing actual wait time in range \[240",
            "Not clearing throttling on interface change",
        ])
        if device.get("recovery_registration", "after_failure") not in {"after_failure", "never"}:
            raise ValueError("iOS recovery_registration must be after_failure or never")
        markers = device.get("backoff_markers", [])
        if not isinstance(markers, list) or any(not isinstance(item, str) for item in markers):
            raise ValueError("iOS backoff_markers must be a list of regular expressions")
        for marker in markers:
            try:
                re.compile(marker)
            except re.error as exc:
                raise ValueError(f"invalid iOS back-off marker {marker!r}: {exc}") from exc
    return device


def _default_reset(device):
    return device.get("reset_default", "cancel_location" if device.get("platform") == "ios" else "airplane")


def _sanity_reset(device):
    """Reset used for the first attach in sanity. A network-initiated detach
    (cancel_location) cannot reach a UE that is not attached yet, so iOS asks the
    operator to toggle airplane mode; Android keeps its adb airplane toggle."""
    if device.get("platform") == "ios":
        return device.get("sanity_reset", "airplane_prompt")
    return device.get("sanity_reset", _default_reset(device))


def _driver(device, run=None, popen=None, prompt=input):
    if device["platform"] == "android":
        return DRIVERS["android"](device.get("adb_serial", ""), run=run, popen=popen or subprocess.Popen)
    return DRIVERS["ios"](device.get("udid", ""), run=run, popen=popen or subprocess.Popen,
                           prompt=prompt)


class _ignore_sigint:
    """Ignore Ctrl-C (also in child processes) while the P-CSCF is being restored."""

    def __enter__(self):
        try:
            self.previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
        except ValueError:  # not in the main thread (tests)
            self.previous = None
        return self

    def __exit__(self, *exc):
        if self.previous is not None:
            signal.signal(signal.SIGINT, self.previous)
        return False


def _preflight(driver, log_event):
    for warning in getattr(driver, "preflight", lambda: [])():
        log_event("WARNING", warning)
    return getattr(driver, "provenance", lambda: {})()


def _ensure_volte(driver, log_event):
    """Switch VoLTE on before the sanity reset so the UE attempts IMS registration."""
    ensure = getattr(driver, "ensure_volte", None)
    if ensure is None:
        return
    try:
        message = ensure()
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        log_event("WARNING", f"could not check the VoLTE switch over adb ({exc}); make sure VoLTE is on")
        return
    if message:
        log_event("INFO", message)


EPC_ONLY_RESETS = {"cancel_location", "mme_detach"}


def _sa_network_reset(driver, *, config, imsi, pcap_path, run, sleep, log_event):
    """5G SA form of `cancel_location`: AMF network-initiated deregistration, else a prompt."""
    try:
        ue_ip = deregistration.current_ue_ip(config, run=run or subprocess.run)
        confirmation = deregistration.reset(imsi, config, pcap_path, amf_ip=_env(config).get("AMF_IP", ""),
                                            run=run or subprocess.run, sleep=sleep, ue_ip=ue_ip)
    except (deregistration.DeregistrationNotDelivered, subprocess.CalledProcessError, FileNotFoundError,
            OSError, KeyError) as exc:
        if log_event:
            log_event("WARNING", f"5G network deregistration not confirmed ({exc}); using an airplane-mode prompt")
        driver.reset("airplane_prompt")
        return None
    if log_event:
        log_event("INFO", f"network deregistration (re-registration required) confirmed by {confirmation}")
    return confirmation


def _reset_ue(driver, mode, *, config, imsi, pcap_path, run, sleep, log_event,
              restart_mme=False):
    if config.get("ran") == "nr" and mode == "cancel_location":
        confirmation = _sa_network_reset(driver, config=config, imsi=imsi, pcap_path=pcap_path, run=run,
                                         sleep=sleep, log_event=log_event)
        return {"confirmation": confirmation} if confirmation else None
    if config.get("ran") == "nr" and mode in EPC_ONLY_RESETS:
        # MME detach only exists in the EPC; on 5G SA the operator toggles airplane mode instead.
        if log_event:
            log_event("WARNING", f"reset '{mode}' is EPC-only; using an airplane-mode prompt on 5G SA")
        return driver.reset("airplane_prompt")
    if mode == "cancel_location":
        confirmation = cancel_location.reset(imsi, config, pcap_path, run=run, sleep=sleep)
        if log_event:
            log_event("INFO", f"Cancel Location confirmed by {confirmation}")
        return {"confirmation": confirmation}
    return driver.reset(mode, mme_container=config.get("mme_container"), restart_mme=restart_mme)


def _backoff_detected(text, markers):
    for marker in markers:
        try:
            if re.search(str(marker), text or "", re.IGNORECASE):
                return True
        except re.error as exc:
            raise ValueError(f"invalid iOS back-off marker {marker!r}: {exc}") from exc
    return False


def _message_matches_imsi(message, imsi):
    headers = message.get("headers") or {}
    values = [message.get("from"), message.get("to")]
    values.extend(value for name, value in headers.items()
                  if str(name).lower() in {"from", "to", "contact", "authorization",
                                           "p-preferred-identity", "p-asserted-identity"})
    return any(str(imsi) in str(value) for value in values if value)


def _messages_for_imsi(messages, imsi):
    registered_ids = {
        message.get("call_id") for message in messages
        if message.get("method") == "REGISTER" and _message_matches_imsi(message, imsi)
        and message.get("call_id")
    }
    return [message for message in messages
            if (message.get("method") == "REGISTER" and _message_matches_imsi(message, imsi))
            or (message.get("call_id") and message.get("call_id") in registered_ids)]


def _apply_backoff_verdict(device, facts, classification, device_log):
    detected = device.get("platform") == "ios" and _backoff_detected(
        device_log, device.get("backoff_markers", []))
    facts["ios_registration_backoff"] = bool(detected)
    if detected:
        _append_inconclusive_reason(facts, "ios_registration_backoff")
        classification = "inconclusive"
    return classification, bool(detected)


def _append_inconclusive_reason(facts, reason):
    reasons = facts.setdefault("inconclusive_reasons", [])
    if not isinstance(reasons, list):
        reasons = [reasons] if reasons else []
        facts["inconclusive_reasons"] = reasons
    existing = facts.get("inconclusive_reason")
    if existing and existing not in reasons:
        reasons.append(existing)
    if reason and reason not in reasons:
        reasons.append(reason)
    if not existing and reason:
        facts["inconclusive_reason"] = reason


def _needs_recovery_registration(device, facts, has_next_case):
    return bool(device.get("platform") == "ios"
                and device.get("recovery_registration", "after_failure") == "after_failure"
                and not facts.get("has_200_ok") and has_next_case)


def _env(testbed_config):
    return read_env(Path(testbed_config["repo_root"]) / ".env")


def _ran_ip(env, ran="lte"):
    """Address of the RAN node that terminates the UE-side GTP-U leg (eNB or gNB)."""
    if ran == "nr":
        return env.get("SRS_GNB_IP", "")
    return env.get("SRS_ENB_IP", "")


def _smsc_numbers(env, imsi):
    """Return an external SMS originator and the UE's provisioned MSISDN."""
    return env.get("SMSC_FROM_MSISDN", "10000"), env.get("UE1_MSISDN", imsi[-5:])


def _baseline_modparams(config, backup_dir):
    backup_config = Path(backup_dir) / "kamailio_pcscf.cfg"
    manifest_path = Path(backup_dir) / "manifest.json"
    active_backup = False
    if manifest_path.exists():
        try:
            active_backup = json.loads(manifest_path.read_text(encoding="utf-8")).get("active", False)
        except (OSError, json.JSONDecodeError):
            active_backup = False
    source = backup_config if active_backup and backup_config.exists() else Path(config["repo_root"]) / "pcscf" / "kamailio_pcscf.cfg"
    return mutator.read_modparams(source)


def _ipsec_mode(case, offered_pairs):
    """Turn a forced Security-Server pair that the UE offers into a P-CSCF SA preference.

    A pair the UE did not offer stays a 401 text mutation (mismatch fallback, DV6-b). For an
    offered pair that text would only describe an SA the P-CSCF never installs, so the case
    instead sets `sa:` and the P-CSCF negotiates that pair for real (weak-algorithm acceptance,
    DW1). Returns "mismatch", "preference", or None for cases that force no pair.
    """
    headers = case.get("headers") or []
    forced = {}
    for item in headers:
        operation = item.get("param") if isinstance(item, dict) else None
        if not (isinstance(operation, dict) and str(operation.get("hf", "")).lower() == "security-server"
                and operation.get("name") in {"ealg", "alg"}):
            return None
        forced[operation["name"]] = str(operation.get("value") or "null")
    if (set(forced) != {"ealg", "alg"} or len(headers) != 2 or case.get("sa") or case.get("flow")
            or forced["ealg"] not in SA_EALG or forced["alg"] not in SA_ALG):
        return None
    if [forced["ealg"].lower(), forced["alg"].lower()] not in offered_pairs:
        return "mismatch"
    del case["headers"]
    case["sa"] = {"preferred_ealg": forced["ealg"], "preferred_alg": forced["alg"]}
    return "preference"


def _plmn(env):
    return f"{env.get('MCC', '')}{env.get('MNC', '')}"


def mutates_at_enb(config):
    """Whether the attacker is emulated at the eNB (the paper's threat model) or at the P-CSCF."""
    return str((config or {}).get("mutate_at", "enb")).lower() == "enb"


def _snippet(case, group_cases, enb_mode):
    """The P-CSCF route include for a case: logging only when the eNB does the mutation."""
    if enb_mode:
        return mutator.BASELINE
    return mutator.render_group(group_cases) if group_cases else mutator.render(case)


def _ue_leg_pcap(pcap_path, enb_mode):
    """Where the UE's own traffic is read: the eNB-side tap carries what the UE really received."""
    return enb.tap_path(pcap_path) if enb_mode else Path(pcap_path)


def _rat(config):
    """Run label of the testbed profile: `sa` for `ran: nr`, otherwise `lte`."""
    return "sa" if config.get("ran") == "nr" else "lte"


def _run_base(config, ue, imsi, mode, override, suite):
    """runs/plmn_<PLMN>/<UE>/<rat>/<suite>/<timestamp>: one tree per radio access."""
    if override:
        return Path(override).resolve()
    return (Path(config["repo_root"]) / "dl_framework" / "runs" / f"plmn_{_plmn(_env(config))}" / ue / _rat(config)
            / suite / timestamp())


def _sanity_record(config, ue):
    """Where sanity stores its latest record for this RAT."""
    return (Path(config["repo_root"]) / "dl_framework" / "runs" / f"plmn_{_plmn(_env(config))}" / ue / _rat(config)
            / "sanity" / "latest.json")


def _latest_sanity(config, ue):
    env = _env(config)
    return _sanity_record(config, ue), _plmn(env), env.get("UE1_IMSI")


def _pcscf_ip(container, run=subprocess.run, like=None):
    """The P-CSCF address of the same family as `like` (the UE address): a UE registered over
    IPv6 talks to the P-CSCF's IPv6 address."""
    result = run(["docker", "inspect", "-f",
                  "{{range.NetworkSettings.Networks}}{{.IPAddress}} {{.GlobalIPv6Address}}{{end}}", container],
                 check=True, capture_output=True, text=True)
    addresses = result.stdout.split()
    version = ipaddress.ip_address(str(like)).version if like else 4
    return next((item for item in addresses if ipaddress.ip_address(item).version == version), "")


def _port(value, security_client):
    if value == "port-c":
        match = re.search(r"(?:^|[;,\s])port-c\s*=\s*(\d+)", security_client, re.IGNORECASE)
        return int(match.group(1)) if match else None
    if value == "port-s":
        match = re.search(r"(?:^|[;,\s])port-s\s*=\s*(\d+)", security_client, re.IGNORECASE)
        return int(match.group(1)) if match else None
    return int(value)


def _last_logged_port(pcscf_log, name):
    matches = re.findall(rf"(?:^|[;,\s]){re.escape(name)}\s*=\s*(\d+)",
                         pcscf_log or "", re.IGNORECASE)
    return int(matches[-1]) if matches else None


def _wait_complete(pcap, trigger_messages, budget_s, sleep=time.sleep, run=subprocess.run,
                   pcscf_log_getter=None, pcscf_log="", ue_ip=None, allow_registered_early=True,
                   completion=None, registered_grace_s=2):
    """Poll until the registration completed (200 OK) or the budget runs out.
    With `allow_registered_early`, a 200 OK to the first REGISTER ends the wait after
    `registered_grace_s` (or at the first registered-state traffic).
    `completion["done"]` tells the caller which of the two happened."""
    if completion is not None:
        completion["done"] = False
    deadline = time.monotonic() + budget_s
    messages = trigger_messages
    registered_200_at = None
    while time.monotonic() < deadline:
        try:
            messages = capture.extract_sip(pcap, run=run)
        except (subprocess.CalledProcessError, FileNotFoundError):
            pass
        if pcscf_log_getter:
            try:
                pcscf_log = pcscf_log_getter()
            except Exception:
                pass
        resolved_ue_ip = ue_ip or oracle.infer_ue_ip(messages, pcscf_log)
        facts, _ = oracle.analyze(messages, pcscf_log=pcscf_log, ue_ip=resolved_ue_ip)
        if facts["second_register_seen"] and facts["second_register_has_200_ok"]:
            if completion is not None:
                completion["done"] = True
            return messages
        if allow_registered_early and facts["has_200_ok"]:
            if registered_200_at is None:
                registered_200_at = time.monotonic()
            if facts["registered_state_traffic_after_200"] or time.monotonic() - registered_200_at >= registered_grace_s:
                if completion is not None:
                    completion["done"] = True
                return messages
        sleep(min(1, max(0, deadline - time.monotonic())))
    return messages


_WIFI_WARNING = ('Wi-Fi is on during the run; Samsung "Turn on Wi-Fi automatically" '
                 '(Intelligent Wi-Fi) may re-enable it. Turn that setting off.')


def _log_reset_result(result, log_event):
    for warning in result if isinstance(result, (list, tuple)) else []:
        log_event("WARNING", str(warning))


def _read_wifi_on(driver, log_event):
    query = getattr(driver, "wifi_on", None)
    if not callable(query):
        return None
    try:
        wifi_on = bool(query())
    except (subprocess.CalledProcessError, FileNotFoundError, RuntimeError) as exc:
        log_event("WARNING", f"could not re-check Android Wi-Fi state: {exc}")
        return None
    if wifi_on:
        log_event("WARNING", _WIFI_WARNING)
    return wifi_on


class PcscfInstallError(RuntimeError):
    """A mutation install or its P-CSCF readiness check failed."""


def _begin_case(case, *, config, backup_dir, baseline_params, previous_fingerprint, driver,
                pcap_path, xfrm_path, device_path, run, popen, sleep,
                capture_api=capture, mutator_api=mutator, testbed_api=testbed,
                flush_attempts_fn=None, log_event=None, reset_mode="airplane", skip_install=False,
                active_case=None, active_index=None, imsi="", snippet_text=None, enb_api=None):
    enb_api = enb_api or enb  # resolved here so a test can stand in for the mutator container
    enb_mode = mutates_at_enb(config)
    fingerprint = mutator_api.fingerprint(case, baseline_params, snippet_text=snippet_text)
    installed = None
    active_fallback = False
    if fingerprint != previous_fingerprint and not skip_install:
        try:
            installed = mutator_api.install(case, config["repo_root"], backup_dir, restart=True, run=run,
                                            pcscf_container=config["pcscf_container"],
                                            snippet_text=snippet_text)
            testbed_api.wait_cx_peers(config, run=run, sleep=sleep)
        except Exception as exc:
            raise PcscfInstallError(f"P-CSCF install/readiness failed for {case.get('id', 'case')}: {exc}") from exc
        sleep(config["timeouts"].get("pcscf_warmup_s", 10))
    capture_started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if log_event:
        log_event("INFO", "capture started")
    proc = watchdog = device_proc = None
    try:
        proc = capture_api.start_capture(config["capture"]["iface"], pcap_path,
                                         config["capture"].get("filter", ""),
                                         config["capture"].get("tool", "dumpcap"), popen=popen)
        capture_api.xfrm_flush(config["pcscf_container"], run=run)
        watchdog = capture_api.XfrmWatchdog(config["pcscf_container"], xfrm_path, run=run).start()
        device_proc = driver.capture_log(device_path)
        if log_event:
            log_event("INFO", "flushing attempt counter")
        (flush_attempts_fn or _flush_attempts)(config, run, sleep)
        if enb_mode:
            # The compromised eNB joins the RAN node's network namespace and takes over its
            # GTP-U traffic. It starts with the attempt counter flushed and before the UE
            # returns, so the registration it mutates is this case's own.
            if log_event:
                log_event("INFO", "starting the eNB-side mutator")
            enb_api.start(case, pcap_path, ran_container=testbed_api.ran_container(config),
                          pcscf_addresses=testbed_api.pcscf_addresses(_env(config)), run=run, sleep=sleep)
        if active_case is not None:
            active = run(["docker", "exec", config["pcscf_container"], "kamcmd", "htable.seti",
                          "imseption_case", "active", str(active_index)],
                         check=False, capture_output=True, text=True)
            if getattr(active, "returncode", 0) != 0:
                active_fallback = True
                installed = mutator_api.install(active_case, config["repo_root"], backup_dir, restart=True,
                                                run=run, pcscf_container=config["pcscf_container"])
                testbed_api.wait_cx_peers(config, run=run, sleep=sleep)
                sleep(config["timeouts"].get("pcscf_warmup_s", 3))
        testbed_api.wait_pcscf_listening(config, run=run, sleep=sleep)
        if log_event:
            log_event("INFO", f"resetting UE ({reset_mode})")
        offline = {}
        try:
            mme_offset = testbed_api.mme_log_offset(config, run=run)
        except Exception:
            mme_offset = None

        def mark_offline():
            # The case's evidence starts when the UE leaves the network: what the previous
            # registration sent between the start of the capture and this point is dropped.
            if offline:
                return
            if reset_mode == "airplane":
                # Airplane mode takes effect a moment after the command returns, and a UE in a
                # retry loop can still send a REGISTER meanwhile: wait for its detach.
                _wait_ue_detach(testbed_api, config, mme_offset, imsi, run=run, sleep=sleep)
            offline["at"] = time.time()
            driver._reset_done_at = offline["at"]
            capture_api.evidence_from(pcap_path, offline["at"])
            if enb_mode:
                capture_api.evidence_from(enb_api.tap_path(pcap_path), offline["at"])
            capture_api.xfrm_flush(config["pcscf_container"], run=run)
            if Path(xfrm_path).exists():
                Path(xfrm_path).write_text("", encoding="utf-8")

        driver.on_offline = mark_offline
        reset_result = _reset_ue(driver, reset_mode, config=config, imsi=imsi, pcap_path=pcap_path,
                                  run=run, sleep=sleep, log_event=log_event,
                                  restart_mme=reset_mode == "mme_detach")
        if log_event:
            _log_reset_result(reset_result, log_event)
        driver.on_offline = None
        if not offline and config.get("ran") != "nr" and reset_mode in EPC_ONLY_RESETS:
            mark_offline()  # a network-side detach: the UE is off once it is confirmed
        if offline:
            capture_started = datetime.fromtimestamp(offline["at"], timezone.utc).isoformat(timespec="seconds")
        driver._wifi_on_after_reset = _read_wifi_on(driver, log_event) if log_event else None
    except Exception:
        if proc:
            capture_api.stop_capture(proc)
        if watchdog:
            capture_api.stop_watchdog(watchdog)
        if device_proc:
            driver.stop_log(device_proc)
        if enb_mode:
            enb_api.stop(run=run)
        raise
    return fingerprint, installed, capture_started, proc, watchdog, device_proc, active_fallback


def profile_store(config, ue_name):
    return Path(config["config_dir"]).parent / "runs" / "profiles" / ue_name


# How a firmware-profile comparison result is worded, per field and for the whole sanity run.
PROFILE_LABELS = {"match": "SAME", "mismatch": "DIFFERENT", "unknown": "UNKNOWN", "skipped": "UNKNOWN"}
_SANITY_MARKERS = {"WARNING": "!", "MISMATCH": "x", "SAME": "="}


def _sanity_summary(profile_check, verdict, vendor):
    """How many compared settings differ and which, e.g. `1 of 6 settings DIFFERENT (X); 4 same, 1 unknown`."""
    fields = profile_check.get("fields") or {}
    if verdict == "INCOMPLETE" or not fields:
        return verdict
    named = {label: [profile.setting_name(vendor, name) or name for name, item in fields.items()
                     if PROFILE_LABELS[item["result"]] == label] for label in ("SAME", "DIFFERENT", "UNKNOWN")}
    rest = [f"{len(named[label])} {label.lower()}" for label in ("SAME", "UNKNOWN") if named[label]]
    if named["DIFFERENT"]:
        head = (f"{len(named['DIFFERENT'])} of {len(fields)} settings DIFFERENT "
                f"({', '.join(named['DIFFERENT'])})")
        return "; ".join([head] + ([", ".join(rest)] if rest else []))
    if not named["UNKNOWN"]:
        return f"all {len(fields)} settings SAME"
    return f"no setting DIFFERENT; {', '.join(rest)}"


def sanity_ok(record):
    """Whether a sanity record lets a downlink run start. Records written before the
    SAME/DIFFERENT wording carry only `verdict: PASS|FAIL`."""
    return bool(record.get("ok")) if "ok" in record else record.get("verdict") == "PASS"


def _profile_check(device, driver, config, ue_name, messages, ue_ip, log_event, device_log=""):
    """Compare the UE's first REGISTER with the profile its firmware should apply."""
    _, options = profile.settings(device)
    if options["check"] == "off":
        return {"policy": "off", "status": "skipped", "fields": {}}
    expectation = profile.expected(device, driver, profile_store(config, ue_name))
    result = profile.compare(expectation, profile.observed(messages, ue_ip, device_log), options["check"])
    result["expected_profile"] = expectation
    carrier = (result.get("carrier") or {})
    log_event("INFO", f"firmware profile comparison ({options['check']})"
              + (f" for {carrier['carrier_settings']}" if carrier.get("carrier_settings")
                 else f" for {carrier.get('mnoname') or carrier.get('bundle_id')} / "
                      f"{carrier.get('profile') or carrier.get('bundle_version')}" if carrier else "")
              + (f" ({result['error']})" if result.get("error") else ""))
    artifact = (expectation or {}).get("artifact") or {}
    if result.get("basis"):
        log_event("INFO", f"  baseline: {result['basis']}"
                  + (f" (bundles from {artifact['path']})" if artifact.get("source") == "file" else ""))
    elif artifact.get("path"):
        log_event("INFO", f"  baseline: the UE's own firmware (profile read from the handset, {artifact['path']})")
    for note in result.get("basis_notes") or []:
        log_event("MISMATCH", f"{note}, not the baseline; a difference below may be a firmware difference")
    for name, item in result["fields"].items():
        label = PROFILE_LABELS[item["result"]]
        setting = profile.setting_name(device.get("vendor"), name)
        text = (f"{setting} ({name})" if setting else name) + (
            f": baseline: {item['expected']} ({item['source']}), UE under test: {item['observed']}")
        if item["result"] == "mismatch":
            log_event("MISMATCH", f"{label} {text}")
        else:
            log_event("INFO", f"  {label:<9} {text}")
    return result


def _sanity_checks(messages, facts, xfrm_text, attach_packet_observed, ue_ip=None):
    ue_ip = ue_ip or facts.get("ue_ip") or oracle.infer_ue_ip(messages)
    messages = oracle.ue_leg_messages(messages, ue_ip)
    first = next((m for m in messages if m.get("method") == "REGISTER"
                  and not oracle.is_deregistration(m)), None)
    responses = [m for m in messages if m.get("status") is not None]
    challenge = next((m for m in responses if m.get("status") == 401 and first
                      and oracle._call_id(m) == oracle._call_id(first)
                      and oracle._cseq(m) == oracle._cseq(first)
                      and oracle._response_method(m) == "REGISTER"), None)
    headers = {str(k).lower(): str(v) for k, v in (challenge or {}).get("headers", {}).items()}
    checks = {
        "attach_observed": bool(first or attach_packet_observed),
        "first_register_security_client": bool(first and any(str(k).lower() == "security-client" and v for k, v in first.get("headers", {}).items())),
        "first_register_sec_agree": facts["first_register_has_sec_agree"],
        "challenge_401_headers": bool(challenge and headers.get("www-authenticate") and headers.get("security-server")),
        "xfrm_sa_present": facts["xfrm_sa_present"] and bool(xfrm_text.strip()),
        "second_register_security_verify": facts["second_register_seen"] and facts["second_register_has_security_verify"],
        "final_200_ok": facts.get("second_register_has_200_ok", facts["has_200_ok"]),
    }
    return checks


def _run_sanity_impl(config, ue_name, run_dir=None, clean_start=False, restart_mme=False, run=subprocess.run,
                     popen=subprocess.Popen, sleep=time.sleep):
    device = _device_config(config, ue_name)
    env = _env(config)
    plmn = _plmn(env)
    imsi = env.get("UE1_IMSI", "")
    if not plmn or not imsi:
        raise ValueError(".env must define MCC, MNC, and UE1_IMSI before sanity")
    output = _run_base(config, ue_name, imsi, "sanity", run_dir, "sanity")
    for folder in ("pcap", "xfrm", "device_log", "pcscf_log"):
        (output / folder).mkdir(parents=True, exist_ok=True)
    event_path = output / "events.log"
    log_event = lambda level, text: report.event(event_path, text, _SANITY_MARKERS.get(level, "*"))
    report.event(event_path, f"sanity check started: UE={ue_name} PLMN={plmn} IMSI={imsi}")
    report.event(event_path, f"run directory: {output}")
    if clean_start:
        log_event("INFO", "stopping core compose stack")
        testbed.compose_down(config, run=run)
    log_event("INFO", "[1/6] host preparation (sudo may ask for your password)")
    testbed.ensure_sudo(run=run)
    for item in testbed.prepare_host(log=log_event, run=run):
        if not item["ok"] and item["warning"]:
            log_event("WARNING", f"host preparation warning: {item.get('stderr', '')}")
    route = testbed.prepare_plaintext_route(env, run=run)
    log_event("INFO" if route["available"] else "WARNING",
              "plaintext MESSAGE host route " +
              (f"verified via {route['upf_ip']} for {route['target']} (PCSCF_IP={route['pcscf_ip']})"
               if route["available"] else f"unavailable: {route['error']}"))
    backup_dir = Path(config["repo_root"]) / "dl_framework" / "runs" / ".pcscf_backup"
    snippet_path = Path(config["repo_root"]) / "pcscf" / "route" / "imseption_mutate.cfg"
    try:
        baseline = _baseline_modparams(config, backup_dir)
        current = mutator.read_modparams(Path(config["repo_root"]) / "pcscf" / "kamailio_pcscf.cfg")
    except OSError:
        baseline = current = {}
    mutation_changed = (not snippet_path.exists() or snippet_path.read_text(encoding="utf-8") != mutator.render({})
                        or current != baseline)
    if _open_profile_port(config, device, ue_name, backup_dir, log_event, run=run, popen=popen)[1]:
        mutation_changed = True
    mutator.install({}, config["repo_root"], backup_dir, restart=False, run=run,
                    pcscf_container=config["pcscf_container"])
    log_event("INFO", "[2/6] baseline P-CSCF route installed (no mutation)")
    testbed.compose_up(config, run=run)
    log_event("INFO", "[3/6] core up; waiting for containers and Diameter peers")
    testbed.wait_core(config, run=run, sleep=sleep)
    if mutation_changed:
        log_event("INFO", "restarting P-CSCF to load the baseline route")
        testbed.restart_pcscf(config, run=run, sleep=sleep)
    log_event("INFO", "core ready")

    pcap_path = output / "pcap" / "sanity.pcap"
    xfrm_path = output / "xfrm" / "sanity.xfrm.txt"
    device_path = output / "device_log" / "sanity.log"
    driver = _driver(device, run=run, popen=popen)
    device_provenance = _preflight(driver, log_event)
    _ensure_volte(driver, log_event)
    capture_started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    proc = watchdog = device_proc = None
    register_wait = config["timeouts"]["register_wait_s"]
    follow_up = config["timeouts"].get("post_register_s", 10)
    try:
        proc = capture.start_capture(config["capture"]["iface"], pcap_path, config["capture"].get("filter", ""),
                                     config["capture"].get("tool", "dumpcap"), popen=popen)
        capture.xfrm_flush(config["pcscf_container"], run=run)
        watchdog = capture.XfrmWatchdog(config["pcscf_container"], xfrm_path, run=run).start()
        device_proc = driver.capture_log(device_path)
        log_event("INFO", "[4/6] capture started (pcap, P-CSCF xfrm, device log)")
        warmup = config["timeouts"].get("enb_warmup_s", 10)
        testbed.compose_up(config, enb=True, run=run)
        log_event("INFO", f"eNB up; warming up {warmup}s")
        sleep(warmup)
        reset_mode = _sanity_reset(device)
        if reset_mode == "airplane_prompt":
            log_event("INFO", "[5/6] first attach: toggle airplane mode ON then OFF on the iPhone when prompted")
        else:
            log_event("INFO", f"[5/6] resetting UE ({reset_mode}); do not touch the phone")
        reset_result = _reset_ue(driver, reset_mode, config=config, imsi=imsi, pcap_path=pcap_path,
                                 run=run, sleep=sleep, log_event=log_event, restart_mme=restart_mme)
        _log_reset_result(reset_result, log_event)
        if config.get("ran") == "nr" and _match_ims_session_type(config, imsi, pcap_path, run, sleep, log_event):
            # The registration to judge is the one after this second reset: keep the first
            # attempt's packets and P-CSCF log lines out of it.
            capture.stop_capture(proc)
            pcap_path.replace(pcap_path.with_name("sanity_session_probe.pcap"))
            capture_started = datetime.now(timezone.utc).isoformat(timespec="seconds")
            proc = capture.start_capture(config["capture"]["iface"], pcap_path, config["capture"].get("filter", ""),
                                         config["capture"].get("tool", "dumpcap"), popen=popen)
            capture.xfrm_flush(config["pcscf_container"], run=run)
            reset_result = _reset_ue(driver, reset_mode, config=config, imsi=imsi, pcap_path=pcap_path,
                                     run=run, sleep=sleep, log_event=log_event, restart_mme=restart_mme)
            _log_reset_result(reset_result, log_event)
        wifi_after_reset = _read_wifi_on(driver, log_event)
        log_event("INFO", f"waiting up to {register_wait}s for the UE's 1st REGISTER")
        attach_predicate = (lambda message: _message_matches_imsi(message, imsi)) if device.get("platform") == "ios" else None
        messages = capture.wait_for_trigger(
            pcap_path, config["timeouts"]["register_wait_s"], run=run, sleep=sleep,
            predicate=attach_predicate,
            log_trigger=(None if attach_predicate else lambda: bool(oracle.registers_from_pcscf_log(
                testbed.pcscf_log(config, "[imseption]", run=run, since=capture_started)
            ))),
        )
        if attach_predicate and messages:
            messages = _messages_for_imsi(messages, imsi)
        if messages:
            log_event("INFO", f"1st REGISTER seen; waiting up to {follow_up}s for 401 / 2nd REGISTER / 200 OK")
            completion = {}
            messages = _wait_complete(
                pcap_path, messages, follow_up, sleep=sleep, run=run,
                pcscf_log_getter=lambda: testbed.pcscf_log(
                    config, "[imseption]", run=run, since=capture_started
                ),
                completion=completion,
            )
            if completion.get("done"):
                log_event("INFO", "registration completed (200 OK); finishing capture")
        else:
            log_event("WARNING", f"no REGISTER within {register_wait}s (UE did not attach or register)")
            if device.get("platform") == "ios":
                prompt = getattr(driver, "prompt", input)
                prompt("Take the iPhone out of airplane mode or select the test network, then press Enter: ")
                log_event("INFO", f"waiting up to {register_wait}s for an iPhone REGISTER after operator action")
                messages = capture.wait_for_trigger(
                    pcap_path, register_wait, run=run, sleep=sleep,
                    predicate=attach_predicate,
                    log_trigger=(None if attach_predicate else lambda: bool(oracle.registers_from_pcscf_log(
                        testbed.pcscf_log(config, "[imseption]", run=run, since=capture_started)
                    ))),
                )
                if messages:
                    messages = _messages_for_imsi(messages, imsi)
            messages = capture.extract_sip(pcap_path, run=run)
            if attach_predicate:
                messages = _messages_for_imsi(messages, imsi)
    finally:
        capture.stop_capture(proc)
        capture.stop_watchdog(watchdog)
        driver.stop_log(device_proc)
    log_event("INFO", "[6/6] capture stopped; analyzing")
    try:
        messages = capture.extract_sip(pcap_path, run=run) if pcap_path.exists() else []
        if device.get("platform") == "ios":
            messages = _messages_for_imsi(messages, imsi)
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        log_event("WARNING", f"SIP extraction failed: {exc}")
        messages = []
    if pcap_path.exists():
        try:
            messages.extend(capture.extract_esp_packets(pcap_path, run=run))
        except (subprocess.CalledProcessError, FileNotFoundError) as exc:
            log_event("WARNING", f"ESP extraction failed: {exc}")
    try:
        markers = capture.pcap_markers(pcap_path, run=run)
    except (subprocess.CalledProcessError, FileNotFoundError):
        markers = {"esp_observed": False, "attach_packet_observed": False}
    xfrm_text = xfrm_path.read_text(encoding="utf-8") if xfrm_path.exists() else ""
    try:
        xfrm_text += f"\n===== final {datetime.now().astimezone().isoformat()} =====\n" + capture.xfrm_snapshot(config["pcscf_container"], run=run)
    except Exception as exc:
        xfrm_text += f"\n[xfrm final error] {exc}\n"
    xfrm_path.write_text(xfrm_text, encoding="utf-8")
    if markers["esp_observed"]:
        messages.append({"marker": "esp_observed"})
    pcscf_lines = testbed.pcscf_log(config, "[imseption]", run=run, since=capture_started)
    (output / "pcscf_log" / "sanity.log").write_text(pcscf_lines, encoding="utf-8")
    ue_ip = oracle.infer_ue_ip(messages, pcscf_lines)
    wifi_before_analysis = _read_wifi_on(driver, log_event)
    facts, _ = oracle.analyze(messages, xfrm_text,
                              device_path.read_text(encoding="utf-8", errors="replace") if device_path.exists() else "",
                              pcscf_lines, capture_missing=not pcap_path.exists(),
                              log_markers=device.get("log_markers", []), ue_ip=ue_ip)
    facts["wifi_on_during_run"] = bool(wifi_after_reset or wifi_before_analysis)
    if facts["aka_resync_observed"]:
        log_event("INFO", "AKA resynchronisation REGISTER observed")
    checks = _sanity_checks(messages, facts, xfrm_text, markers["attach_packet_observed"], ue_ip=ue_ip)
    profile_check = _profile_check(device, driver, config, ue_name, messages, ue_ip, log_event,
                                   device_path.read_text(encoding="utf-8", errors="replace")
                                   if device_path.exists() else "")
    if profile_check["policy"] == "strict":
        checks["profile_consistent"] = profile.passes(profile_check)
    # The verdict says how the UE's REGISTER compares with its firmware profile. Without the
    # whole registration flow in the capture there is nothing sound to compare.
    registered = all(ok for name, ok in checks.items() if name != "profile_consistent")
    verdict = PROFILE_LABELS[profile_check["status"]] if registered else "INCOMPLETE"
    register_port = (profile.observed(messages, ue_ip) or {}).get("pcscf_port")
    if not registered and register_port and register_port not in mutator.listen_ports(config["repo_root"]):
        log_event("WARNING", f"the UE sent its REGISTER to port {register_port}, where the P-CSCF does not listen")
    sanity = {
        "PLMN": plmn, "UE": ue_name, "IMSI": imsi, "RAT": _rat(config), "created_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "facts": facts, "checks": checks, "verdict": verdict, "ok": all(checks.values()),
        "UE_default_ealg": facts["first_register_security_client_ealg"],
        "UE_default_alg": facts["first_register_security_client_alg"],
        "UE_default_auth_algo": facts["auth_algo_in_2nd_register"],
        "UE_default_selected_ealg": facts["selected_ealg"],
        "UE_default_selected_alg": facts["selected_alg"],
        "device_provenance": device_provenance,
        "profile_check": profile_check,
        "run_dir": str(output),
        "pcap": str(pcap_path), "xfrm": str(xfrm_path), "device_log": str(device_path),
        "pcscf_log": str(output / "pcscf_log" / "sanity.log"),
    }
    report.write_json(output / "sanity.json", sanity)
    sanity["summary"] = _sanity_summary(profile_check, verdict, device.get("vendor"))
    report.write_json(_sanity_record(config, ue_name), sanity)
    for name, ok in checks.items():
        log_event("INFO" if ok else "WARNING", f"  {'OK     ' if ok else 'MISSING'}  {name}")
    log_event("INFO", f"UE offers ealg={facts['first_register_security_client_ealg']} "
                      f"alg={facts['first_register_security_client_alg']}; "
                      f"selected ealg={facts['selected_ealg']} alg={facts['selected_alg']}")
    log_event({"SAME": "SAME", "DIFFERENT": "MISMATCH"}.get(verdict, "WARNING"),
              f"sanity check finished: {sanity['summary']}"
              + ("; the UE runs another firmware than the baseline" if profile_check.get("basis_notes") else ""))
    rat_flag = " --rat sa" if config.get("ran") == "nr" else ""
    if verdict == "INCOMPLETE":
        log_event("INFO", f"Next: fix the items marked MISSING above, then run `python3 sanity_check.py{rat_flag}` again.")
    else:
        log_event("INFO", "Next: run the downlink tests with "
                          f"`python3 run_dltest.py{rat_flag} --suite suites/minimum.yaml`.")
    return sanity


PDU_SESSION_TYPES = {1: "IPv4", 2: "IPv6", 3: "IPv4v6"}


def _match_ims_session_type(config, imsi, pcap_path, run, sleep, log_event, wait_s=40):
    """5G SA: subscribe the `ims` DNN to the address family the UE asks for. Returns whether the
    subscription changed (the UE must then attach again).

    The EPC subscription is IPv4v6 and the MME grants what the UE asks. The SA profile's gNB rejects
    an IPv4v6 PDU session, so the subscription is single-stack and follows the UE's request: IPv4
    for an IPv4 request, IPv6 for an IPv6 or IPv4v6 one (what such a UE picks on LTE)."""
    requested = None
    for _ in range(max(1, int(wait_s / 2))):
        requested = capture.requested_pdu_session_type(pcap_path, run=run)
        if requested:
            break
        sleep(2)
    if not requested:
        log_event("WARNING", "IMS PDU session request not seen; keeping the subscribed IMS session type")
        return False
    ipv6_enabled = _env(config).get("IMSEPTION_IMS_IPV6", "") == "1"
    wanted = 1 if requested == 1 else 2
    if wanted == 2 and not ipv6_enabled:
        if requested == 2:
            log_event("WARNING", "the UE asks for an IPv6-only IMS PDU session but IMSEPTION_IMS_IPV6 is not 1 "
                                 "in .env: set it and run setup again")
        wanted = 1
    try:
        current = subscriber.ims_session_type(imsi, run=run, mongo_container=config["mongo_container"])
    except Exception as exc:
        log_event("WARNING", f"could not read the subscribed IMS session type: {exc}")
        return False
    log_event("INFO", f"IMS PDU session: UE asks {PDU_SESSION_TYPES[requested]}, subscription is "
                      f"{PDU_SESSION_TYPES.get(current, current)}, granting {PDU_SESSION_TYPES[wanted]}")
    if current == wanted:
        return False
    subscriber.set_ims_session_type(imsi, wanted, run=run, mongo_container=config["mongo_container"])
    log_event("INFO", f"IMS subscription switched to {PDU_SESSION_TYPES[wanted]}; resetting the UE again")
    return True


def run_sanity(config, ue_name, run_dir=None, clean_start=False, restart_mme=False, run=subprocess.run,
               popen=subprocess.Popen, sleep=time.sleep):
    backup_dir = Path(config["repo_root"]) / "dl_framework" / "runs" / ".pcscf_backup"
    try:
        return _run_sanity_impl(config, ue_name, run_dir, clean_start, restart_mme, run, popen, sleep)
    except KeyboardInterrupt:
        print("\ninterrupted: restoring the P-CSCF baseline, please wait (Ctrl-C is ignored until done)", flush=True)
        raise
    finally:
        with _ignore_sigint():
            manifest_path = backup_dir / "manifest.json"
            try:
                active = json.loads(manifest_path.read_text(encoding="utf-8")).get("active", False)
            except (OSError, json.JSONDecodeError):
                active = False
            if active:
                print("restoring the P-CSCF baseline...", flush=True)
                if mutator.restore(config["repo_root"], backup_dir, restart=True, run=run,
                                   pcscf_container=config["pcscf_container"]):
                    try:
                        testbed.wait_cx_peers(config, run=run, sleep=sleep)
                    except Exception as exc:
                        # Keep the error that ended the run: a core that never came up fails here too.
                        print(f"P-CSCF readiness warning after restore: {exc}", flush=True)
                print("P-CSCF baseline restored", flush=True)


def _load_cases(suite=None, case_file=None, case_id=None):
    if case_file:
        _, cases, errors = load_suite(case_file)
        name = Path(case_file).stem
    elif suite:
        name, cases, errors = load_suite(suite)
    else:
        raise ValueError("a suite or case file is required")
    if errors:
        raise ValueError("\n".join(errors))
    if case_id:
        cases = [case for case in cases if case.get("id") == case_id]
        if not cases:
            raise ValueError(f"case not found: {case_id}")
    return name, cases


def _extract_ports(security_client):
    return _port("port-c", security_client), _port("port-s", security_client)


def _header_value(message, name):
    return next((str(value) for key, value in (message.get("headers") or {}).items() if str(key).lower() == name.lower()), "")


def _ue_ip(message):
    contact = _header_value(message, "Contact")
    via = _header_value(message, "Via")
    candidates = []
    candidates.extend(re.findall(r"sip:(?:[^@>\s]+@)?" + oracle.SIP_HOST, contact, re.IGNORECASE))
    candidates.extend(re.findall(oracle.SIP_RECEIVED, via, re.IGNORECASE))
    candidates.extend(re.findall(r"SIP/2\.0/\w+\s+" + oracle.SIP_HOST, via, re.IGNORECASE))
    if message.get("src"):
        candidates.append(str(message["src"]))
    return next((address for address in map(oracle._valid_ip, candidates) if address), None)


def _flush_attempts(config, run, sleep, attempts=10):
    # Right after a restart the control socket may not answer yet; retry before restarting again.
    for table in ("imseption_attempts", "imseption_last_register"):
        for _ in range(attempts):
            result = run(["docker", "exec", config["pcscf_container"], "kamcmd", "htable.flush", table],
                         check=False, capture_output=True, text=True)
            if getattr(result, "returncode", 0) == 0:
                break
            sleep(1)
        else:
            testbed.restart_pcscf(config, run=run, sleep=sleep)
            return


def _wait_ue_detach(testbed_api, config, mme_offset, imsi, *, run, sleep, attempts=25):
    """Wait (about 5 s at most) until the MME (SA: the AMF) logs the UE's detach. Returns whether it did."""
    if mme_offset is None:
        return False
    if config.get("ran") == "nr":
        pattern = re.compile(r"\[imsi-%s\] Deregistration request" % re.escape(str(imsi)))
    else:
        pattern = re.compile(r"\[%s\] Detach request" % re.escape(str(imsi)))
    for _ in range(attempts):
        try:
            if pattern.search(testbed_api.mme_log_since(config, mme_offset, run=run)):
                return True
        except Exception:
            return False
        sleep(0.2)
    return False


def _ue_released_ims_bearer(config, mme_offset, imsi, run):
    """Whether the MME (SA: the SMF) logged the UE's IMS session being removed since its first REGISTER."""
    if mme_offset is None:
        return False
    sa = config.get("ran") == "nr"
    try:
        log = testbed.mme_log_since(config, mme_offset, run=run, **({"nf": "smf"} if sa else {}))
    except Exception:
        return False
    if sa:
        return bool(re.search(r"Removed Session: UE IMSI:\[imsi-%s\] DNN:\[%s:" % (
            re.escape(str(imsi)), re.escape(str(config.get("ims_apn", "ims")))), log))
    return bool(re.search(r"Removed Session: UE IMSI:\[%s\] APN:\[%s\]" % (
        re.escape(str(imsi)), re.escape(str(config.get("ims_apn", "ims")))), log))


def _open_profile_port(config, device, ue_name, backup_dir, log_event, run=None, popen=None):
    """Make the P-CSCF listen on the port the UE's IMS profile registers to, when it is not 5060.

    Returns the P-CSCF's plain SIP port for this UE, and whether pcscf.cfg changed (the P-CSCF
    must then be restarted to load it).
    """
    try:
        expectation = profile.expected(device, _driver(device, run=run, popen=popen), profile_store(config, ue_name))
    except (subprocess.CalledProcessError, FileNotFoundError):
        return 5060, False
    port = (((expectation or {}).get("expected") or {}).get("pcscf_port") or {}).get("value")
    if not isinstance(port, int) or port == 5060:
        return 5060, False
    carrier = (expectation.get("carrier") or {})
    name = carrier.get("mnoname") or carrier.get("carrier_settings") or carrier.get("bundle_id") or "the UE"
    added = mutator.listen_also(config["repo_root"], backup_dir, [port])
    log_event("INFO", f"P-CSCF also listens on port {port}: the IMS profile of {name} registers there")
    return port, bool(added)


def _message_sip_ports(message_identity):
    """The injected MESSAGE's destination port, for tshark to decode as SIP."""
    port = (message_identity or {}).get("dst_port")
    return [port] if port is not None else []


def _message_path(spec, transport, enb_mode):
    """How a case's SIP MESSAGE reached the UE, for the run's event log."""
    if spec.get("protected"):
        return "SMSC"
    if enb_mode:
        return "TCP from the eNB" if transport == "tcp" else "plaintext UDP from the eNB"
    return "TCP from the P-CSCF" if transport == "tcp" else "raw UDP"


def _connect_refused_by_ue(error, case, pcap_path, ue_ip, pcscf_log, *, run, sleep, over_gtp=True):
    """Whether a failed plaintext TCP send is the UE's own refusal while the testbed was sound.

    It is when the UE's reset is in the capture on the GTP leg, the P-CSCF did not replace a
    registration reply with its own error (e.g. 412 after a failed N5 request), and, for a case
    that leaves the registration untouched, that registration completed with 200."""
    match = re.search(r"TCP connect to \S+:(\d+) failed: .*Connection refused", str(error))
    if not match or re.search(r"\[imseption\] (?:ts=\S+ )?reply replaced ", pcscf_log or ""):
        return False
    untouched = not case.get("headers") and not any(
        (item if isinstance(item, str) else next(iter(item), "")) == "skip_challenge_reply_200"
        for item in case.get("flow") or [])
    if untouched and not any(reply["status"] == 200 for reply in oracle.replies_from_pcscf_log(pcscf_log)):
        return False
    for _ in range(10):  # the capture file trails the wire by a moment
        try:
            if capture.tcp_refused_by_ue(pcap_path, ue_ip, match.group(1), run=run, over_gtp=over_gtp):
                return True
        except Exception:
            return False
        sleep(0.5)
    return False


def _save_case_evidence(config, output, tc_id, xfrm_path, capture_started, *, run):
    """The final XFRM state/policy and the P-CSCF log of a case that ended in an error."""
    try:
        with Path(xfrm_path).open("a", encoding="utf-8") as xfrm_file:
            xfrm_file.write(f"\n===== final {datetime.now().astimezone().isoformat()} =====\n")
            xfrm_file.write(capture.xfrm_snapshot(config["pcscf_container"], run=run))
    except Exception:
        pass
    if capture_started:
        try:
            (Path(output) / "pcscf_log" / f"{tc_id}.log").write_text(
                testbed.pcscf_log(config, "[imseption]", run=run, since=capture_started), encoding="utf-8")
        except Exception:
            pass


def _record_inconclusive_case(all_cases, output, event_path, case, tc_id, pcap_path, error,
                             extra_facts=None):
    message = str(error) or error.__class__.__name__
    try:
        facts, _ = oracle.analyze([], capture_missing=True)
    except Exception:
        facts = {
            "first_register_seen": False, "second_register_seen": False,
            "message_delivered": False, "xfrm_sa_present": False,
        }
    facts["error"] = message
    facts["delivery_path_unavailable"] = message.startswith("delivery_path_unavailable:")
    if message.startswith("sudo_credential_expired:"):
        _append_inconclusive_reason(facts, "sudo_credential_expired")
    reason = getattr(error, "reason", None)
    if reason:
        _append_inconclusive_reason(facts, reason)
    if extra_facts:
        extra = dict(extra_facts)
        for item in extra.pop("inconclusive_reasons", []) or []:
            _append_inconclusive_reason(facts, item)
        facts.update(extra)
    report.add_case(all_cases, case["id"], pcap_path, case, facts, "inconclusive", tc_id)
    report.append_csv(Path(output) / "results.csv", {
        "tc_id": tc_id, "case_id": case["id"], "classification": "inconclusive",
        "first_register_seen": False, "second_register_seen": False,
        "message_delivered": False, "message_injected_on_gtp": False,
        "xfrm_sa_present": False, "error": message,
    })
    report.write_json(Path(output) / "all_cases.json", all_cases)
    report.write_json(Path(output) / "final_result.json", report.final_result(all_cases["UE"], all_cases["mode"], all_cases))
    report.sort_results(Path(output), all_cases)
    report.event(event_path, f"{tc_id}: {case['id']} inconclusive: {message}", "!")


def _wait_registration_in_capture(config, pcap_path, *, run, sleep, timeout_s=None, imsi=None,
                                 pcscf_since=None):
    wait_s = config["timeouts"]["register_wait_s"] if timeout_s is None else timeout_s
    predicate = (lambda message: _message_matches_imsi(message, imsi)) if imsi else None

    def log_register_trigger():
        log_text = testbed.pcscf_log(config, "[imseption]", run=run, since=pcscf_since)
        registers = oracle.registers_from_pcscf_log(log_text)
        if imsi:
            registers = [message for message in registers if _message_matches_imsi(message, imsi)]
        return bool(registers)

    messages = capture.wait_for_trigger(
        pcap_path, wait_s, run=run, sleep=sleep, predicate=predicate,
        log_trigger=log_register_trigger,
    )
    if imsi and messages:
        messages = _messages_for_imsi(messages, imsi) or messages
    if messages:
        messages = _wait_complete(
            pcap_path, messages, config["timeouts"].get("post_register_s", 10),
            sleep=sleep, run=run,
            pcscf_log_getter=lambda: testbed.pcscf_log(
                config, "[imseption]", run=run, since=pcscf_since),
            allow_registered_early=False,
        )
    pcscf_log = testbed.pcscf_log(config, "[imseption]", run=run, since=pcscf_since)
    facts, _ = oracle.analyze(messages, pcscf_log=pcscf_log)
    return bool(facts.get("has_200_ok"))


def _wait_ims_registration(config, driver, output, label, *, run, popen, sleep, timeout_s=None, imsi=None):
    pcap_path = Path(output) / "pcap" / f"{label}.pcap"
    device_path = Path(output) / "device_log" / f"{label}.log"
    pcscf_since = datetime.now(timezone.utc).isoformat(timespec="seconds")
    proc = device_proc = None
    try:
        proc = capture.start_capture(config["capture"]["iface"], pcap_path,
                                     config["capture"].get("filter", ""),
                                     config["capture"].get("tool", "dumpcap"), popen=popen)
        device_proc = driver.capture_log(device_path)
        registered = _wait_registration_in_capture(config, pcap_path, run=run, sleep=sleep,
                                                    timeout_s=timeout_s, imsi=imsi,
                                                    pcscf_since=pcscf_since)
        return registered, {"pcap": str(pcap_path), "device_log": str(device_path)}
    finally:
        capture.stop_capture(proc)
        driver.stop_log(device_proc)


def _activate_baseline_htable(case, config, backup_dir, *, run, sleep, dispatch_installed=True):
    if mutates_at_enb(config):
        # Nothing in the P-CSCF carries the case: stopping the eNB mutator is the baseline.
        enb.stop(run=run)
        return True
    command = ["docker", "exec", config["pcscf_container"], "kamcmd", "htable.seti",
               "imseption_case", "active", "0"]
    if dispatch_installed:
        result = run(command, check=False, capture_output=True, text=True)
        if getattr(result, "returncode", 0) == 0:
            return True
    snippet = mutator.render_group([case])
    mutator.install(case, config["repo_root"], backup_dir, restart=True, run=run,
                    pcscf_container=config["pcscf_container"], snippet_text=snippet)
    testbed.wait_cx_peers(config, run=run, sleep=sleep)
    result = run(command, check=False, capture_output=True, text=True)
    if getattr(result, "returncode", 0) == 0:
        return True
    mutator.install({}, config["repo_root"], backup_dir, restart=True, run=run,
                    pcscf_container=config["pcscf_container"])
    testbed.wait_cx_peers(config, run=run, sleep=sleep)
    return False


def _recover_registration_after_failure(case, *, config, imsi, driver, output, tc_id,
                                        backup_dir, run, popen, sleep, log_event,
                                        dispatch_installed=True, baseline_already_active=False):
    result = {"attempted": True, "baseline_via_htable": False,
              "cancel_location_confirmation": None, "registered": False}
    try:
        if baseline_already_active:
            result["baseline_via_htable"] = True
        else:
            log_event("INFO", "activating the baseline through the P-CSCF case htable")
            result["baseline_via_htable"] = _activate_baseline_htable(
                case, config, backup_dir, run=run, sleep=sleep,
                dispatch_installed=dispatch_installed)
        _flush_attempts(config, run, sleep)
        testbed.wait_pcscf_listening(config, run=run, sleep=sleep)
        pcap_path = Path(output) / "pcap" / f"{tc_id}_recovery.pcap"
        device_path = Path(output) / "device_log" / f"{tc_id}_recovery.log"
        proc = device_proc = None
        try:
            proc = capture.start_capture(config["capture"]["iface"], pcap_path,
                                         config["capture"].get("filter", ""),
                                         config["capture"].get("tool", "dumpcap"), popen=popen)
            device_proc = driver.capture_log(device_path)
            pcscf_since = datetime.now(timezone.utc).isoformat(timespec="seconds")
            if config.get("ran") == "nr":
                confirmation = _sa_network_reset(driver, config=config, imsi=imsi, pcap_path=pcap_path, run=run,
                                                 sleep=sleep, log_event=log_event)
                if confirmation:
                    result["cancel_location_confirmation"] = confirmation
            else:
                confirmation = cancel_location.reset(imsi, config, pcap_path, run=run, sleep=sleep)
                result["cancel_location_confirmation"] = confirmation
                log_event("INFO", f"recovery Cancel Location confirmed by {confirmation}")
                pcscf_since = datetime.now(timezone.utc).isoformat(timespec="seconds")
            result["registered"] = _wait_registration_in_capture(
                config, pcap_path, run=run, sleep=sleep, imsi=imsi,
                pcscf_since=pcscf_since)
            result.update({"pcap": str(pcap_path), "device_log": str(device_path)})
        finally:
            capture.stop_capture(proc)
            driver.stop_log(device_proc)
        log_event("INFO" if result["registered"] else "WARNING",
                  "recovery registration received 200 OK" if result["registered"]
                  else "recovery registration did not receive 200 OK before timeout")
    except Exception as exc:
        result["error"] = str(exc)
        reason = getattr(exc, "reason", None)
        if reason:
            result["inconclusive_reason"] = reason
        log_event("WARNING", f"recovery registration failed: {exc}")
    return result


def run_downlink(config, ue_name, suite=None, case_file=None, case_id=None, only=None, skip=None,
                 repeat=1, run_dir=None, no_group=False, force=False, run=subprocess.run,
                 popen=subprocess.Popen, sleep=time.sleep, restart_per_case=False):
    device = _device_config(config, ue_name)
    env = _env(config)
    plmn, imsi = _plmn(env), env.get("UE1_IMSI", "")
    if not plmn or not imsi:
        raise ValueError(".env must define MCC, MNC, and UE1_IMSI before downlink")
    latest, expected_plmn, expected_imsi = _latest_sanity(config, ue_name)
    if not force:
        if not latest.exists():
            raise ValueError(f"sanity record missing: {latest}; run `python3 sanity_check.py"
                             f"{' --rat sa' if config.get('ran') == 'nr' else ''}` first or use --force")
        record = json.loads(latest.read_text(encoding="utf-8"))
        if not sanity_ok(record) or record.get("PLMN") != expected_plmn or record.get("UE") != ue_name or record.get("IMSI") != expected_imsi:
            raise ValueError("no usable sanity record for the current PLMN, UE, and IMSI")
    suite_name, cases = _load_cases(suite, case_file, case_id)
    if only:
        allowed = set(only.split(","))
        cases = [case for case in cases if case["id"] in allowed]
        missing = allowed - {case["id"] for case in cases}
        if missing:
            raise ValueError(f"unknown --only case ids: {', '.join(sorted(missing))}")
    if skip:
        skipped = set(skip.split(","))
        cases = [case for case in cases if case["id"] not in skipped]
    if not cases:
        raise ValueError("no cases selected")
    if repeat < 1:
        raise ValueError("--repeat must be at least 1")
    enb_mode = mutates_at_enb(config)
    expanded = [(mutator.resolve_case(case), repetition) for case in cases for repetition in range(1, repeat + 1)]
    sanity_data = json.loads(latest.read_text(encoding="utf-8")) if latest.exists() else {}
    offered_pairs = (sanity_data.get("facts") or {}).get("first_register_security_client_pairs")
    ipsec_modes = {}
    for resolved, _ in expanded:
        resolved.setdefault("reset", _default_reset(device))
        if offered_pairs is not None:
            mode_for_case = _ipsec_mode(resolved, offered_pairs)
            if mode_for_case:
                ipsec_modes[resolved["id"]] = mode_for_case
    backup_dir = Path(config["repo_root"]) / "dl_framework" / "runs" / ".pcscf_backup"
    baseline_params = _baseline_modparams(config, backup_dir)
    group_keys = {}
    if not no_group and not restart_per_case:
        for case, _ in expanded:
            key = json.dumps(mutator.modparams(case, baseline_params), sort_keys=True)
            group_keys.setdefault(key, []).append(case)
        ordered_keys = sorted(group_keys)
        grouped_expanded = []
        for key in ordered_keys:
            members = group_keys[key]
            grouped_expanded.extend((case, repetition) for case, repetition in expanded if case in members)
        expanded = grouped_expanded
    else:
        group_keys = {}
    mode = suite_name if not case_file else Path(case_file).stem
    output = _run_base(config, ue_name, imsi, mode, run_dir, mode)
    for folder in ("pcap", "xfrm", "device_log", "pcscf_log", "cases"):
        (output / folder).mkdir(parents=True, exist_ok=True)
    if enb_mode:
        (output / "enb_log").mkdir(parents=True, exist_ok=True)
    event_path = output / "events.log"
    report.event(event_path, f"downlink started: {len(expanded)} test cases")
    report.event(event_path, "downlink messages are mutated at " +
                 ("the eNB (compromised-eNB threat model)" if enb_mode else "the P-CSCF"))
    if ipsec_modes:
        report.event(event_path, "IPsec pair cases: " + ", ".join(
            f"{case_id}={'P-CSCF SA preference (offered)' if value == 'preference' else '401 mismatch (not offered)'}"
            for case_id, value in ipsec_modes.items()))
    try:
        testbed.ensure_sudo(run=run)
        route_status = testbed.prepare_plaintext_route(env, run=run)
    except Exception as exc:
        route_status = {"available": False, "reason": "sudo_credential_expired",
                        "error": f"sudo credential unavailable during host preparation: {exc}"}
    report.event(event_path, "plaintext MESSAGE host route " +
                 (f"verified via {route_status['upf_ip']} for {route_status['target']} "
                  f"(PCSCF_IP={route_status['pcscf_ip']})" if route_status.get("available")
                  else f"unavailable: {route_status.get('error', 'unknown route error')}"),
                 "*" if route_status.get("available") else "!")
    pcscf_plain_port, _ = _open_profile_port(
        config, device, ue_name, backup_dir,
        lambda level, text: report.event(event_path, text, "!" if level == "WARNING" else "*"), run=run, popen=popen)
    defaults = {"ealg": sanity_data.get("UE_default_ealg", []), "alg": sanity_data.get("UE_default_alg", []),
                "auth_algo": sanity_data.get("UE_default_auth_algo")}
    all_cases = report.make_all_cases(ue_name, mode, imsi, len(expanded), defaults)
    all_cases["rat"] = _rat(config)
    report.write_json(output / "all_cases.json", all_cases)
    driver = _driver(device, run=run, popen=popen)
    device_provenance = _preflight(driver, lambda level, text: report.event(event_path, text, "!" if level == "WARNING" else "*"))
    all_cases["device_provenance"] = device_provenance
    report.write_json(output / "all_cases.json", all_cases)
    previous_fingerprint = None
    installed_group = None
    run_index = 0
    registration_recovery_failed = False
    registration_recovery_failure_reason = None
    try:
        for case, repetition in expanded:
            run_index += 1
            tc_id = f"tc_{run_index:04d}"
            pcap_path = output / "pcap" / f"{tc_id}.pcap"
            ue_pcap = _ue_leg_pcap(pcap_path, enb_mode)
            if registration_recovery_failed:
                _record_inconclusive_case(
                    all_cases, output, event_path, case, tc_id, pcap_path,
                    RuntimeError("previous iOS registration recovery did not receive 200 OK"),
                    extra_facts={"inconclusive_reasons": [registration_recovery_failure_reason]
                                 if registration_recovery_failure_reason else []},
                )
                continue
            xfrm_path = output / "xfrm" / f"{tc_id}.xfrm.txt"
            device_path = output / "device_log" / f"{tc_id}.log"
            case_yaml_path = output / "cases" / f"{tc_id}.yaml"
            snippet_path = output / "cases" / f"{tc_id}.kamailio.cfg"
            case_yaml_path.write_text(yaml.safe_dump(case, sort_keys=False), encoding="utf-8")
            send_specs = [item["send_message"] for item in (case.get("flow", []) or [])
                          if isinstance(item, dict) and "send_message" in item]
            if not route_status.get("available") and any(not spec.get("protected") for spec in send_specs):
                _record_inconclusive_case(
                    all_cases, output, event_path, case, tc_id, pcap_path,
                    RuntimeError(f"delivery_path_unavailable: {route_status.get('error', 'host route unavailable')}"),
                )
                sleep(config["timeouts"].get("quiet_s", 3))
                continue
            report.event(event_path, f"{tc_id}: installing mutation for {case['id']}")
            proc = watchdog = device_proc = None
            messages = []
            message_sent = False
            message_identity = None
            ue_released_ims_bearer = False
            message_connect_refused = False
            mme_offset = None
            tc_error = None
            capture_started = None
            try:
                if restart_per_case:
                    previous_fingerprint = None
                case_log = lambda level, text: report.event(event_path, f"{tc_id}: {text}", "!" if level == "WARNING" else "*")
                group_key = json.dumps(mutator.modparams(case, baseline_params), sort_keys=True)
                if group_keys and group_key != installed_group:
                    members = group_keys[group_key]
                    group_cases = []
                    for member, _ in expanded:
                        if member in members and member not in group_cases:
                            group_cases.append(member)
                    group_text = _snippet(group_cases[0], group_cases, enb_mode)
                    mutator.install(group_cases[0], config["repo_root"], backup_dir, restart=True, run=run,
                                    pcscf_container=config["pcscf_container"], snippet_text=group_text)
                    testbed.wait_cx_peers(config, run=run, sleep=sleep)
                    sleep(config["timeouts"].get("pcscf_warmup_s", 3))
                    installed_group = group_key
                # In eNB mode the P-CSCF holds no per-case code, so there is no case to select in it.
                dispatch = bool(group_keys) and not enb_mode
                current_fingerprint, installed, capture_started, proc, watchdog, device_proc, active_fallback = _begin_case(
                    case, config=config, backup_dir=backup_dir, baseline_params=baseline_params,
                    previous_fingerprint=previous_fingerprint, driver=driver, pcap_path=pcap_path,
                    xfrm_path=xfrm_path, device_path=device_path, run=run, popen=popen, sleep=sleep,
                    log_event=case_log, reset_mode=case["reset"],
                    skip_install=bool(group_keys),
                    active_case=case if dispatch else None,
                    active_index=group_cases.index(case) + 1 if dispatch else None,
                    imsi=imsi, snippet_text=_snippet(case, None, enb_mode),
                )
                if active_fallback:
                    group_keys = {}
                    installed_group = None
                previous_fingerprint = current_fingerprint
                snippet_path.write_text(mutator.render(case), encoding="utf-8")
                messages = capture.wait_for_trigger(
                    ue_pcap, config["timeouts"]["register_wait_s"], run=run, sleep=sleep,
                    log_trigger=lambda: bool(oracle.registers_from_pcscf_log(
                        testbed.pcscf_log(config, "[imseption]", run=run, since=capture_started)
                    )),
                )
                # 200_before_401: the MESSAGE goes right after the unauthenticated 200 OK, before the
                # UE can abandon that registration; other cases wait for the full registration.
                skip_challenge = "skip_challenge_reply_200" in (case.get("flow") or [])
                if send_specs:
                    # From the first REGISTER on; the reset's own session removal is before this.
                    try:
                        mme_offset = testbed.mme_log_offset(
                            config, run=run, **({"nf": "smf"} if config.get("ran") == "nr" else {}))
                    except Exception:
                        mme_offset = None
                if messages:
                    messages = _wait_complete(
                        ue_pcap, messages, config["timeouts"].get("post_register_s", 10), sleep=sleep, run=run,
                        pcscf_log_getter=lambda: testbed.pcscf_log(
                            config, "[imseption]", run=run, since=capture_started
                        ),
                        allow_registered_early=not bool(send_specs) or skip_challenge,
                        registered_grace_s=0 if skip_challenge and send_specs else 2,
                    )
                for spec in send_specs:
                    sleep(spec.get("delay_s", 0))
                    for attempt in range(5):
                        try:
                            messages = capture.extract_sip(ue_pcap, run=run)
                            break
                        except (subprocess.CalledProcessError, FileNotFoundError):
                            if attempt == 4:
                                raise
                            sleep(1)
                    current_pcscf_log = testbed.pcscf_log(config, run=run, since=capture_started)
                    ue_ip = oracle.infer_ue_ip(messages, current_pcscf_log)
                    ue_messages = oracle.ue_leg_messages(messages, ue_ip)
                    first_register = next((item for item in ue_messages if item.get("method") == "REGISTER"
                                           and not oracle.is_deregistration(item)), None)
                    logged_registers = oracle.registers_from_pcscf_log(current_pcscf_log)
                    if first_register is None and logged_registers:
                        first_register = next((item for item in logged_registers
                                               if not ue_ip or item.get("src") == ue_ip), None)
                    if not first_register:
                        report.event(event_path, f"{tc_id}: MESSAGE skipped because no REGISTER was captured", "!")
                        continue
                    security_client = oracle.latest_security_client(messages, current_pcscf_log, ue_ip)
                    port_c, port_s = _extract_ports(security_client)
                    if not port_c or not port_s:
                        port_c = port_c or _last_logged_port(current_pcscf_log, "port-c")
                        port_s = port_s or _last_logged_port(current_pcscf_log, "port-s")
                    ue_ip = _ue_ip(first_register) or ue_ip
                    if logged_registers:
                        ue_ip = oracle._valid_ip(logged_registers[-1].get("src")) or ue_ip
                    if not ue_ip:
                        raise RuntimeError("could not determine UE IP from the first REGISTER")
                    pcscf_ip = _pcscf_ip(config["pcscf_container"], run=run, like=ue_ip)
                    if not pcscf_ip:
                        raise RuntimeError(f"the P-CSCF has no address of the UE's family ({ue_ip})")
                    if ":" in ue_ip and not enb_mode and not (route_status.get("ipv6") or {}).get("available"):
                        raise RuntimeError("delivery_path_unavailable: " + (route_status.get("ipv6") or {}).get(
                            "error", "no IPv6 host route to the UE"))
                    # Follow the transport of the UE's first REGISTER: a UE on TCP may not listen on UDP.
                    sms_transport = "tcp" if first_register.get("transport") == "tcp" else "udp"
                    smsc_originator, ue_msisdn = _smsc_numbers(env, imsi)
                    try:
                        send_result = sender.send_message(spec, url=config["smsc_http_url"], msisdn=smsc_originator,
                                                          destination=ue_msisdn,
                                                          imsi=imsi, ue_ip=ue_ip, pcscf_ip=pcscf_ip,
                                                          port_c=port_c, port_s=port_s,
                                                          realm=plmn_values(plmn, imsi)["realm"], case=case, run=run,
                                                          transport=sms_transport,
                                                          pcscf_container=config["pcscf_container"],
                                                          pcscf_port=pcscf_plain_port,
                                                          deliver=enb.send_message if enb_mode else None)
                    except RuntimeError as exc:
                        if not spec.get("protected") and _connect_refused_by_ue(
                                exc, case, ue_pcap, ue_ip, current_pcscf_log, run=run, sleep=sleep,
                                over_gtp=not enb_mode):
                            # A registered UE that resets a plaintext TCP connection has refused the
                            # message: that is its answer to the probe, not a failed test.
                            message_connect_refused = True
                            report.event(event_path, f"{tc_id}: MESSAGE refused: the UE reset the plaintext "
                                                     f"TCP connection; {exc}")
                            break
                        if spec.get("protected") or not _ue_released_ims_bearer(config, mme_offset, imsi, run):
                            raise
                        # The UE tore down its IMS bearer after the probe, so there is nothing to
                        # inject into: it aborted without an insecure fallback.
                        ue_released_ims_bearer = True
                        report.event(event_path, f"{tc_id}: MESSAGE not sent: the UE released its IMS bearer "
                                                 f"after the probe (MME log); {exc}")
                        break
                    message_sent = True
                    if not spec.get("protected") and isinstance(send_result, dict):
                        message_identity = {key: send_result.get(key) for key in ("call_id", "cseq", "ip_id")}
                        destination = send_result.get("destination", "")
                        try:
                            message_identity["dst_port"] = int(destination.rsplit(":", 1)[1])
                        except (IndexError, ValueError):
                            pass
                    report.event(event_path, f"{tc_id}: SIP MESSAGE sent through "
                                             f"{_message_path(spec, sms_transport, enb_mode)}"
                                             + (f" (UE reply: {send_result['reply']})"
                                                if isinstance(send_result, dict) and send_result.get("reply") else ""))
                    sleep(config["timeouts"].get("post_message_s", 5))
            except PcscfInstallError:
                raise
            except Exception as exc:
                tc_error = exc
                report.event(event_path, f"{tc_id}: test case failed: {exc}", "!")
            finally:
                for stop in (
                    lambda: capture.stop_capture(proc),
                    lambda: capture.stop_watchdog(watchdog),
                    lambda: driver.stop_log(device_proc),
                    lambda: enb.stop(run=run) if enb_mode else None,
                ):
                    try:
                        stop()
                    except Exception as exc:
                        if tc_error is None:
                            tc_error = exc
                reset_done_at = getattr(driver, "_reset_done_at", None)
                if reset_done_at:
                    for path in {pcap_path, ue_pcap}:
                        if Path(path).exists():
                            capture.trim_before(path, reset_done_at, run=run)
                driver._reset_done_at = None
            if tc_error is not None:
                # A failed case keeps the same evidence as a classified one.
                _save_case_evidence(config, output, tc_id, xfrm_path, capture_started, run=run)
                error_facts = {}
                if _needs_recovery_registration(device, {"has_200_ok": False}, run_index < len(expanded)):
                    error_facts["recovery_registration"] = _recover_registration_after_failure(
                        case, config=config, imsi=imsi, driver=driver, output=output, tc_id=tc_id,
                        backup_dir=backup_dir, run=run, popen=popen, sleep=sleep,
                        log_event=lambda level, text: report.event(
                            event_path, f"{tc_id}: {text}", "!" if level == "WARNING" else "*"),
                        dispatch_installed=bool(group_keys),
                    )
                    previous_fingerprint = None
                    installed_group = None
                    recovery = error_facts["recovery_registration"]
                    if not recovery.get("registered", False):
                        registration_recovery_failed = True
                        registration_recovery_failure_reason = recovery.get(
                            "inconclusive_reason", "registration_recovery_failed")
                        error_facts["inconclusive_reasons"] = [registration_recovery_failure_reason]
                _record_inconclusive_case(all_cases, output, event_path, case, tc_id, pcap_path,
                                          tc_error, extra_facts=error_facts)
                sleep(config["timeouts"].get("quiet_s", 3))
                continue
            try:
                if Path(ue_pcap).exists():
                    messages = capture.extract_sip(ue_pcap, run=run, sip_ports=_message_sip_ports(message_identity))
                    try:
                        messages.extend(capture.extract_esp_packets(ue_pcap, run=run))
                    except (subprocess.CalledProcessError, FileNotFoundError):
                        pass
                    packet_facts = capture.pcap_markers(ue_pcap, run=run)
                    if packet_facts["esp_observed"]:
                        messages.append({"marker": "esp_observed"})
                else:
                    packet_facts = {"esp_observed": False, "attach_packet_observed": False}
                # Evidence that the injected MESSAGE really went to the UE: in eNB mode it is in
                # the eNB-side tap, which is the radio leg itself; otherwise on the GTP leg the
                # core sends toward the eNB.
                message_injected_on_gtp = False
                if message_identity and Path(ue_pcap).exists():
                    toward = "to the UE from the eNB" if enb_mode else "on GTP toward eNB"
                    try:
                        if enb_mode:
                            delivery = capture.enb_message_delivery(
                                messages, message_identity, ue_ip=ue_ip or "",
                                pcscf_ip=testbed.pcscf_addresses(env))
                        else:
                            gtp_messages = capture.extract_gtp_sip(pcap_path, run=run,
                                                                   sip_ports=_message_sip_ports(message_identity))
                            delivery = capture.gtp_message_delivery(
                                gtp_messages, message_identity, ue_ip=ue_ip or "",
                                pcscf_ip=testbed.pcscf_addresses(env), upf_ip=env.get("UPF_IP", ""),
                                srs_enb_ip=_ran_ip(env, config.get("ran", "lte")),
                            )
                        message_injected_on_gtp = delivery["observed"]
                    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
                        report.event(event_path, f"{tc_id}: MESSAGE delivery evidence unavailable: {exc}", "!")
                    report.event(event_path, f"{tc_id}: injected MESSAGE " +
                                 ("observed " if message_injected_on_gtp else "not observed ") + toward,
                                 "*" if message_injected_on_gtp else "!")
                with xfrm_path.open("a", encoding="utf-8") as xfrm_file:
                    xfrm_file.write(f"\n===== final {datetime.now().astimezone().isoformat()} =====\n")
                    xfrm_file.write(capture.xfrm_snapshot(config["pcscf_container"], run=run))
                xfrm_text = xfrm_path.read_text(encoding="utf-8") if xfrm_path.exists() else ""
                device_log = device_path.read_text(encoding="utf-8", errors="replace") if device_path.exists() else ""
                pcscf_lines = testbed.pcscf_log(config, "[imseption]", run=run, since=capture_started)
                (output / "pcscf_log" / f"{tc_id}.log").write_text(pcscf_lines, encoding="utf-8")
                enb_text = ""
                if enb_mode:
                    # What the eNB did to each reply, in the same records the P-CSCF writes: a
                    # `reply replaced` line supersedes the P-CSCF's own record of that reply.
                    enb_text = enb.log_text(pcap_path)
                    pcscf_lines = pcscf_lines + enb_text
                    if enb.not_applied(enb_text):
                        report.event(event_path, f"{tc_id}: the eNB could not apply this case, see enb_log/", "!")
                ue_ip = oracle.infer_ue_ip(messages, pcscf_lines)
                wifi_on_after_reset = getattr(driver, "_wifi_on_after_reset", None)
                wifi_on_before_analysis = _read_wifi_on(driver, case_log)
                wifi_on_during_run = bool(wifi_on_after_reset or wifi_on_before_analysis)
                if message_sent:
                    messages.append({"marker": "message_sent"})
                facts, classification = oracle.analyze(messages, xfrm_text, device_log, pcscf_lines,
                                                        capture_missing=not Path(ue_pcap).exists(), log_markers=device.get("log_markers", []),
                                                        ue_ip=ue_ip, tested_case=case,
                                                        message_injected_on_gtp=message_injected_on_gtp,
                                                        delivery_path_required=any(not spec.get("protected") for spec in send_specs),
                                                        mutation_not_applied=enb_mode and enb.not_applied(enb_text))
                facts["esp_observed"] = packet_facts["esp_observed"]
                facts["ue_released_ims_bearer"] = ue_released_ims_bearer
                facts["message_connect_refused_by_ue"] = message_connect_refused
                facts["wifi_on_during_run"] = wifi_on_during_run
                facts["delivery_path_unavailable"] = False
                if device.get("platform") == "ios":
                    classification, backoff = _apply_backoff_verdict(device, facts, classification, device_log)
                    baseline_already_active = False
                    if backoff:
                        case_log("WARNING", "iOS registration back-off marker detected")
                        case_log("INFO", "activating the baseline before iOS back-off recovery")
                        _activate_baseline_htable(
                            case, config, backup_dir, run=run, sleep=sleep,
                            dispatch_installed=bool(group_keys))
                        previous_fingerprint = None
                        installed_group = None
                        baseline_already_active = True
                        recovery = driver.recover_backoff(
                            reboot_on_backoff=bool(device.get("reboot_on_backoff", False)),
                            wait_for_register=lambda budget: _wait_ims_registration(
                                config, driver, output, f"{tc_id}_backoff_recovery",
                                run=run, popen=popen, sleep=sleep, timeout_s=budget, imsi=imsi,
                            )[0],
                            timeout_s=device.get("backoff_recovery_wait_s", config["timeouts"]["register_wait_s"]),
                            sleep=sleep,
                        )
                        facts["ios_backoff_recovery"] = recovery
                        case_log("INFO", f"iOS back-off recovery used {recovery['method']}")
                    if _needs_recovery_registration(device, facts, run_index < len(expanded)):
                        facts["recovery_registration"] = _recover_registration_after_failure(
                            case, config=config, imsi=imsi, driver=driver, output=output, tc_id=tc_id,
                            backup_dir=backup_dir, run=run, popen=popen, sleep=sleep, log_event=case_log,
                            dispatch_installed=bool(group_keys),
                            baseline_already_active=baseline_already_active,
                        )
                        previous_fingerprint = None
                        installed_group = None
                        registration_recovery_failed = not facts["recovery_registration"].get("registered", False)
                        if registration_recovery_failed:
                            registration_recovery_failure_reason = facts["recovery_registration"].get(
                                "inconclusive_reason", "registration_recovery_failed")
                            _append_inconclusive_reason(facts, registration_recovery_failure_reason)
                            classification = "inconclusive"
                if message_identity:
                    facts["message_identity"] = message_identity
                if facts.get("delivery_reason"):
                    report.event(event_path, f"{tc_id}: {facts['delivery_reason']}", "!")
                if facts["aka_resync_observed"]:
                    report.event(event_path, f"{tc_id}: AKA resynchronisation REGISTER observed")
                report.add_case(all_cases, case["id"], pcap_path, case, facts, classification, tc_id)
                report.append_csv(output / "results.csv", {
                    "tc_id": tc_id, "case_id": case["id"], "classification": classification or "facts_only",
                    "first_register_seen": facts["first_register_seen"], "second_register_seen": facts["second_register_seen"],
                    "message_delivered": facts["message_delivered"], "xfrm_sa_present": facts["xfrm_sa_present"],
                })
                report.write_json(output / "all_cases.json", all_cases)
                report.write_json(output / "final_result.json", report.final_result(ue_name, mode, all_cases))
                report.sort_results(output, all_cases)
                report.event(event_path, f"{tc_id}: {case['id']} classified {classification or 'facts_only'}")
            except Exception as exc:
                _record_inconclusive_case(all_cases, output, event_path, case, tc_id, pcap_path, exc)
            sleep(config["timeouts"].get("quiet_s", 3))
        return output
    except KeyboardInterrupt:
        report.event(event_path, "interrupted: restoring the P-CSCF baseline, please wait (Ctrl-C is ignored until done)", "!")
        raise
    finally:
        with _ignore_sigint():
            if enb_mode:
                enb.stop(run=run)
            report.event(event_path, "restoring saved P-CSCF files")
            if mutator.restore(config["repo_root"], backup_dir, restart=True, run=run,
                               pcscf_container=config["pcscf_container"]):
                try:
                    testbed.wait_cx_peers(config, run=run, sleep=sleep)
                except Exception as exc:
                    report.event(event_path, f"P-CSCF readiness warning after restore: {exc}", "!")
            report.event(event_path, "downlink finished")


def restore_pcscf(config, run=subprocess.run, sleep=time.sleep):
    enb.stop(run=run)
    backup = Path(config["repo_root"]) / "dl_framework" / "runs" / ".pcscf_backup"
    restored = mutator.restore(config["repo_root"], backup, restart=True, run=run,
                               pcscf_container=config["pcscf_container"])
    if not restored:
        raise FileNotFoundError(f"P-CSCF backup not found: {backup}")
    testbed.wait_cx_peers(config, run=run, sleep=sleep)
    return True


def analyze_run(run_dir, run=subprocess.run, ran="lte"):
    run_dir = Path(run_dir)
    all_path = run_dir / "all_cases.json"
    if not all_path.exists():
        raise FileNotFoundError(f"all_cases.json not found under {run_dir}")
    all_cases = json.loads(all_path.read_text(encoding="utf-8"))
    ran = {"sa": "nr", "lte": "lte"}.get(all_cases.get("rat"), ran)
    ue_config_path = Path(__file__).resolve().parents[1] / "config" / "ue" / f"{all_cases.get('UE', '')}.yaml"
    ue_config = yaml.safe_load(ue_config_path.read_text(encoding="utf-8")) if ue_config_path.exists() else {}
    for item in all_cases.get("cases", []):
        tc_id = item.get("tc_id")
        case = item.get("tested_parameter", {})
        try:
            case_path = run_dir / "cases" / f"{tc_id}.yaml"
            stored_pcap = Path(item["pcap"])
            if not stored_pcap.is_absolute():
                stored_pcap = run_dir / stored_pcap
            local_pcap = run_dir / "pcap" / f"{tc_id}.pcap"
            pcap_path = local_pcap if local_pcap.exists() else stored_pcap
            # An eNB-side tap beside the capture says the run mutated at the eNB: the UE leg,
            # and the delivery of an injected MESSAGE, are read from it.
            tap_path = enb.tap_path(pcap_path)
            enb_mode = tap_path.exists()
            if enb_mode:
                pcap_path = tap_path
            case = yaml.safe_load(case_path.read_text(encoding="utf-8")) if case_path.exists() else case
            messages = (capture.extract_sip(pcap_path, run=run, include_esp=True, sip_ports=_message_sip_ports(
                item.get("analysis_status", {}).get("message_identity"))) if pcap_path.exists() else [])
            packet_facts = capture.pcap_markers(pcap_path, run=run) if pcap_path.exists() else {"esp_observed": False}
            if packet_facts.get("esp_observed"):
                messages.append({"marker": "esp_observed"})
            xfrm_path = run_dir / "xfrm" / f"{tc_id}.xfrm.txt"
            device_path = run_dir / "device_log" / f"{tc_id}.log"
            pcscf_path = run_dir / "pcscf_log" / f"{tc_id}.log"
            pcscf_text = pcscf_path.read_text(encoding="utf-8", errors="replace") if pcscf_path.exists() else ""
            enb_log_path = run_dir / "enb_log" / f"{tc_id}.log"
            enb_text = enb_log_path.read_text(encoding="utf-8", errors="replace") if (
                enb_mode and enb_log_path.exists()) else ""
            pcscf_text += enb_text
            ue_ip = oracle.infer_ue_ip(messages, pcscf_text)
            events_path = run_dir / "events.log"
            events_text = events_path.read_text(encoding="utf-8", errors="replace") if events_path.exists() else ""
            if re.search(rf"{re.escape(tc_id)}: SIP MESSAGE sent through", events_text):
                messages.append({"marker": "message_sent"})
            message_identity = item.get("analysis_status", {}).get("message_identity")
            send_specs = [entry["send_message"] for entry in (case.get("flow", []) or [])
                          if isinstance(entry, dict) and "send_message" in entry]
            delivery_required = any(not spec.get("protected") for spec in send_specs)
            message_injected_on_gtp = False
            if message_identity and pcap_path.exists():
                env = read_env(Path(__file__).resolve().parents[2] / ".env")
                if enb_mode:
                    delivery = capture.enb_message_delivery(
                        messages, message_identity, ue_ip=ue_ip or "",
                        pcscf_ip=testbed.pcscf_addresses(env))
                else:
                    delivery = capture.gtp_message_delivery(
                        capture.extract_gtp_sip(pcap_path, run=run, sip_ports=_message_sip_ports(message_identity)),
                        message_identity,
                        ue_ip=ue_ip or "",
                        pcscf_ip=testbed.pcscf_addresses(env), upf_ip=env.get("UPF_IP", ""),
                        srs_enb_ip=_ran_ip(env, ran),
                    )
                message_injected_on_gtp = delivery["observed"]
            facts, classification = oracle.analyze(messages,
                xfrm_path.read_text(encoding="utf-8") if xfrm_path.exists() else "",
                device_path.read_text(encoding="utf-8", errors="replace") if device_path.exists() else "",
                pcscf_text,
                capture_missing=not pcap_path.exists(), log_markers=ue_config.get("log_markers", []),
                ue_ip=ue_ip, tested_case=case, message_injected_on_gtp=message_injected_on_gtp,
                delivery_path_required=delivery_required,
                mutation_not_applied=enb.not_applied(enb_text))
            if message_identity:
                facts["message_identity"] = message_identity
            facts["esp_observed"] = packet_facts.get("esp_observed", False)
            facts["ue_released_ims_bearer"] = bool(
                item.get("analysis_status", {}).get("ue_released_ims_bearer"))
            facts["message_connect_refused_by_ue"] = bool(
                item.get("analysis_status", {}).get("message_connect_refused_by_ue"))
            facts.setdefault("wifi_on_during_run",
                             bool(item.get("analysis_status", {}).get("wifi_on_during_run", False)))
        except Exception as exc:
            try:
                facts, _ = oracle.analyze([], capture_missing=True)
            except Exception:
                facts = {"first_register_seen": False, "second_register_seen": False,
                         "message_delivered": False, "xfrm_sa_present": False}
            facts["error"] = str(exc) or exc.__class__.__name__
            classification = "inconclusive"
        item["tested_parameter"] = case
        item["analysis_status"] = facts
        item["classification"] = classification
    all_cases["updated_at"] = datetime.now().astimezone().isoformat(timespec="seconds")
    report.write_json(all_path, all_cases)
    report.write_json(run_dir / "final_result.json", report.final_result(all_cases["UE"], all_cases["mode"], all_cases))
    report.sort_results(run_dir, all_cases)
    return all_cases
