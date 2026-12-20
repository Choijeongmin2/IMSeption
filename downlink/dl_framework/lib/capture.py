"""Packet capture, xfrm watchdog, SIP extraction, and live trigger polling."""

import json
import ipaddress
import re
import signal
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path

from .oracle import is_deregistration


def start_capture(iface, path, capture_filter="", tool="dumpcap", popen=subprocess.Popen):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    cmd = [tool, "-i", iface, "-w", str(path)]
    if capture_filter:
        cmd += ["-f", capture_filter]
    return popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def stop_capture(proc):
    if proc and proc.poll() is None:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.terminate()
            proc.wait(timeout=5)


def xfrm_snapshot(container, run=None):
    command = ["docker", "exec", container, "sh", "-c", "ip -s xfrm state; ip xfrm policy"]
    result = (run or subprocess.run)(command, check=True, text=True, capture_output=True)
    return result.stdout


def xfrm_flush(container, run=None):
    """Drop the SAs and policies left by earlier registrations, so a case's snapshots hold only
    what that case negotiated. Called before the UE is reset, never while a case is running."""
    command = ["docker", "exec", container, "sh", "-c", "ip xfrm state flush; ip xfrm policy flush"]
    (run or subprocess.run)(command, check=True, text=True, capture_output=True)


class XfrmWatchdog:
    def __init__(self, container, path, interval_s=1, run=None):
        self.container, self.path, self.interval_s, self.run = container, Path(path), interval_s, run
        self.stop_event = threading.Event()
        self.thread = None

    def start(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.thread = threading.Thread(target=self._run, name="imseption-xfrm", daemon=True)
        self.thread.start()
        return self

    def _run(self):
        with self.path.open("a", encoding="utf-8") as output:
            while not self.stop_event.is_set():
                stamp = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z")
                output.write(f"===== {stamp} =====\n")
                output.flush()
                try:
                    output.write(xfrm_snapshot(self.container, run=self.run))
                except Exception as exc:
                    output.write(f"[xfrm error] {exc}\n")
                output.flush()
                self.stop_event.wait(self.interval_s)

    def stop(self):
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout=max(2, self.interval_s + 1))


def stop_watchdog(watchdog):
    if watchdog:
        watchdog.stop()


def _first(value):
    while isinstance(value, list) and value:
        value = value[0]
    return value


def _walk(node, prefix=""):
    if isinstance(node, dict):
        for key, value in node.items():
            full_key = f"{prefix}.{key}" if prefix else str(key)
            yield full_key, _first(value)
            yield from _walk(value, full_key)
    elif isinstance(node, list):
        for value in node:
            yield from _walk(value, prefix)


def _walk_plain(node, prefix=""):
    """Walk tshark's simple protocol fields, skipping its nested *_tree copies."""
    if isinstance(node, dict):
        for key, value in node.items():
            lower_key = str(key).lower()
            if lower_key.endswith("_tree"):
                if lower_key.endswith("msg_hdr_tree") and isinstance(value, dict):
                    for header_key, header_value in value.items():
                        if not str(header_key).lower().endswith("_tree"):
                            full_key = f"{prefix}.{header_key}" if prefix else str(header_key)
                            yield full_key, _first(header_value)
                continue
            full_key = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, list) and value and all(not isinstance(item, (dict, list)) for item in value):
                for item in value:
                    yield full_key, item
            else:
                yield full_key, _first(value)
            yield from _walk_plain(value, full_key)
    elif isinstance(node, list):
        for value in node:
            yield from _walk_plain(value, prefix)


_KNOWN_HEADERS = {
    "security-client": "Security-Client", "security-server": "Security-Server",
    "security-verify": "Security-Verify", "www-authenticate": "WWW-Authenticate",
    "proxy-authenticate": "Proxy-Authenticate", "authorization": "Authorization",
    "proxy-authorization": "Proxy-Authorization", "require": "Require",
    "proxy-require": "Proxy-Require", "unsupported": "Unsupported", "via": "Via",
    "contact": "Contact", "from": "From", "to": "To", "call-id": "Call-ID",
    "cseq": "CSeq", "content-type": "Content-Type", "expires": "Expires",
}


def _packet_to_message(packet):
    source = packet.get("_source", {}).get("layers", packet)
    fields = list(_walk_plain(source))
    by_suffix = {}
    for key, value in fields:
        key = str(key)
        suffix = key.rsplit(".", 1)[-1].lower()
        by_suffix.setdefault(suffix, []).append(value)
    def get(*names):
        for name in names:
            values = by_suffix.get(name.lower())
            if values:
                return values[0]
        return None
    def get_last(*names):
        for name in names:
            values = by_suffix.get(name.lower())
            if values:
                return values[-1]
        return None
    sip = source.get("sip", {}) if isinstance(source, dict) else {}
    headers = {}
    security_client_values = []
    for key, value in _walk_plain(sip):
        key = str(key)
        lower = key.lower()
        suffix = lower.rsplit(".", 1)[-1]
        header = _KNOWN_HEADERS.get(suffix)
        if header is None:
            header = next((name for token, name in _KNOWN_HEADERS.items() if token != "cseq" and f".{token}." in lower), None)
        if header and value not in (None, "") and not isinstance(value, (dict, list)):
            if header == "Security-Client":
                normalized = str(value).strip()
                if normalized not in security_client_values:
                    security_client_values.append(normalized)
                headers[header] = ", ".join(security_client_values)
            else:
                headers[header] = str(value)
    method = next((value for key, value in fields if str(key).lower().endswith("method") and "cseq" not in str(key).lower()), None)
    request_line = get("request-line")
    if method is None and isinstance(request_line, str):
        request_match = re.match(r"([A-Z]+)\s", request_line, re.IGNORECASE)
        method = request_match.group(1) if request_match else None
    cseq_method = next((value for key, value in fields if str(key).lower().endswith("cseq.method")), None)
    status = get("status-code", "response-code")
    status_line = get("status-line", "status")
    if status is None and isinstance(status_line, str):
        match = re.search(r"SIP/2\.0\s+(\d{3})", status_line)
        if match:
            status = match.group(1)
    try:
        status = int(str(status)) if status is not None else None
    except ValueError:
        status = None
    cseq_raw = next((value for key, value in fields if str(key).lower().endswith("cseq.seq")), None)
    cseq_raw = cseq_raw or headers.get("CSeq", "") or get("cseq")
    cseq_match = re.search(r"(\d+)\s*([A-Z]+)?", str(cseq_raw), re.IGNORECASE)
    cseq = int(cseq_match.group(1)) if cseq_match else None
    if cseq_method is None and cseq_match and cseq_match.group(2):
        cseq_method = cseq_match.group(2).upper()
    if not headers.get("CSeq") and cseq is not None:
        headers["CSeq"] = f"{cseq} {cseq_method or method or ''}".strip()
    for label, key in (("Call-ID", "call-id"), ("From", "from"), ("To", "to"), ("Via", "via")):
        value = get(key)
        if value is not None and not isinstance(value, (dict, list)):
            headers.setdefault(label, str(value))
    frame_time = get("time-epoch", "time_epoch")
    protocols = str(get("protocols") or "").lower().split(":")
    gtp = "gtp" in protocols or any("gtp" in str(key).lower().split(".") for key, _ in fields)
    via_esp = "esp" in {str(key).lower() for key in source} if isinstance(source, dict) else False
    if not via_esp:
        via_esp = any(
            str(value).lower().split(":") and "esp" in str(value).lower().split(":")
            for key, value in fields if str(key).lower().endswith("protocols")
        ) or any(str(key).lower().endswith("esp.spi") for key, _ in fields)
    esp_spi = next((value for key, value in fields if str(key).lower().endswith("esp.spi")), None)
    if method is None and status is None:
        if not via_esp:
            return None
        return {
            "esp": True, "esp_spi": str(esp_spi or "").lower(),
            "src": get_last("src"), "dst": get_last("dst"),
            "ip_id": get_last("id"), "transport": "esp",
            "src_port": None, "dst_port": None, "time": frame_time, "raw": packet,
        }
    transport = "sctp" if any(str(key).lower().endswith("sctp.srcport") for key, _ in fields) else (
        "tcp" if any(str(key).lower().endswith("tcp.srcport") for key, _ in fields) else (
            "udp" if any(str(key).lower().endswith("udp.srcport") for key, _ in fields) else "unknown"
        )
    )
    result = {
        "method": str(method).upper() if method is not None else None,
        "status": status,
        "cseq": cseq,
        "cseq_method": cseq_method,
        "call_id": str(get("call-id") or headers.get("Call-ID") or ""),
        "from": str(headers.get("From") or ""),
        "to": str(headers.get("To") or ""),
        "headers": headers,
        "time": frame_time,
        "src": get_last("src"), "dst": get_last("dst"),
        "outer_src": get("src"), "outer_dst": get("dst"), "gtp": gtp,
        "ip_id": get_last("id"), "transport": transport,
        "src_port": get("srcport"), "dst_port": get("dstport"),
        "via_esp": via_esp, "esp_spi": str(esp_spi or "").lower(),
        "raw": packet,
    }
    return result


def parse_tshark_json(text):
    try:
        packets = json.loads(text)
    except json.JSONDecodeError:
        return []
    messages = []
    for packet in packets if isinstance(packets, list) else []:
        message = _packet_to_message(packet)
        if message:
            messages.append(message)
    return messages


def _float_time(message):
    """Frame time as epoch seconds. tshark 4.6 prints it as ISO 8601 with nanoseconds."""
    value = message.get("time")
    try:
        return float(value)
    except (TypeError, ValueError):
        pass
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:?\d\d)?", str(value or ""))
    if not match:
        return None
    zone = (match.group(3) or "Z").replace("Z", "+00:00")
    zone = zone if ":" in zone else zone[:3] + ":" + zone[3:]
    return datetime.fromisoformat(match.group(1) + zone).timestamp() + float(match.group(2) or 0)


def _ipv6_dedup_signature(message):
    via = (message.get("headers") or {}).get("Via", "")
    branch = re.search(r"(?:^|;)\s*branch\s*=\s*([^;\s]+)", str(via), re.IGNORECASE)
    return (
        message.get("src"), message.get("dst"), message.get("transport"),
        message.get("src_port"), message.get("dst_port"), message.get("call_id"),
        message.get("cseq"), message.get("method"), message.get("status"),
        branch.group(1) if branch else None,
    )


def _is_ipv6(value):
    try:
        return ipaddress.ip_address(str(value)).version == 6
    except ValueError:
        return False


def deduplicate_messages(messages):
    """Collapse copies using inner IP identity, with a short IPv6 SIP fallback."""
    result = []
    seen_ip = set()
    seen_v6 = {}
    for message in messages or []:
        src, dst, ip_id = message.get("src"), message.get("dst"), message.get("ip_id")
        if src and dst and ip_id not in (None, ""):
            key = (src, dst, str(ip_id), message.get("transport"),
                   message.get("src_port"), message.get("dst_port"))
            if key in seen_ip:
                continue
            seen_ip.add(key)
            result.append(message)
            continue
        signature = _ipv6_dedup_signature(message)
        ipv6 = _is_ipv6(src) or _is_ipv6(dst)
        if ipv6:
            stamp = _float_time(message)
            previous = seen_v6.get(signature)
            if stamp is not None and previous is not None and 0 <= stamp - previous <= 0.05:
                continue
            if stamp is not None:
                seen_v6[signature] = stamp
        result.append(message)
    return result


# A case's evidence starts when its UE reset completes. The capture has to start earlier (it
# confirms the reset), so what a still-registered UE sent before that belongs to the previous
# case and is left out here, then cut from the file by trim_before().
_EVIDENCE_FROM = {}


def evidence_from(pcap_path, epoch):
    _EVIDENCE_FROM[str(pcap_path)] = float(epoch)


def _since_reset(pcap_path, messages):
    cutoff = _EVIDENCE_FROM.get(str(pcap_path))
    if cutoff is None:
        return messages
    return [message for message in messages
            if _float_time(message) is None or _float_time(message) >= cutoff]


def trim_before(pcap_path, epoch, run=subprocess.run):
    """Cut the packets before `epoch` out of the capture file. Returns whether it was trimmed."""
    pcap_path = Path(pcap_path)
    trimmed = pcap_path.with_name(pcap_path.name + ".trim")
    try:
        run(["editcap", "-A", f"{float(epoch):.6f}", str(pcap_path), str(trimmed)],
            check=True, text=True, capture_output=True)
        trimmed.replace(pcap_path)
    except (subprocess.CalledProcessError, FileNotFoundError, OSError):
        trimmed.unlink(missing_ok=True)
        return False
    _EVIDENCE_FROM.pop(str(pcap_path), None)
    return True


def extract_sip(pcap_path, run=subprocess.run, include_esp=False, sip_ports=()):
    # GTP stays undissected: the capture holds each UE packet both GTP-encapsulated and plain,
    # and tshark reassembles a SIP-over-TCP request only in the first copy it sees (the GTP
    # one), which `!gtp` would then drop. SIP inside GTP is read by extract_gtp_sip().
    # `sip_ports` are decoded as SIP: tshark assigns some UE port numbers to another protocol
    # (UDP 8600 is ASTERIX), which would hide a MESSAGE injected to that port.
    command = ["tshark", "-r", str(pcap_path), "--disable-protocol", "gtp",
               "-o", "esp.enable_null_encryption_decode_heuristic:TRUE"]
    for port in sip_ports:
        command.extend(["-d", f"udp.port=={int(port)},sip", "-d", f"tcp.port=={int(port)},sip"])
    try:
        output = run(command + ["-Y", "sip && !gtp", "-T", "json"], check=True, text=True, capture_output=True).stdout
    except subprocess.CalledProcessError as exc:
        # A capture still being written can end inside a packet. tshark then exits with status 2
        # after printing every complete packet, which is all a live read needs.
        if exc.returncode != 2 or "cut short" not in (exc.stderr or ""):
            raise
        output = exc.stdout
    messages = parse_tshark_json(output)
    if include_esp:
        try:
            messages.extend(extract_esp_packets(pcap_path, run=run))
        except (subprocess.CalledProcessError, FileNotFoundError):
            pass
    return deduplicate_messages(_since_reset(pcap_path, messages))


def detach_request_observed(pcap_path, run=subprocess.run):
    """Return whether the capture contains an S1AP downlink NAS Detach Request."""
    try:
        result = run(["tshark", "-r", str(pcap_path), "-Y", "s1ap && nas_eps", "-V"],
                     check=True, text=True, capture_output=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False
    text = result.stdout + result.stderr
    packet_blocks = re.split(r"(?m)(?=^Frame\s+\d+\s*:)", text)
    if len(packet_blocks) == 1:
        packet_blocks = [text]
    return any(re.search(r"DownlinkNAS\s*Transport", packet, re.IGNORECASE)
               and re.search(r"Detach\s+request", packet, re.IGNORECASE)
               for packet in packet_blocks)


def deregistration_request_observed(pcap_path, run=subprocess.run):
    """Return whether the capture contains a 5GMM Deregistration request (UE terminated)."""
    try:
        result = run(["tshark", "-r", str(pcap_path), "-Y", "ngap && nas-5gs.mm.message_type == 0x47",
                      "-T", "fields", "-e", "frame.number"], check=True, text=True, capture_output=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False
    return bool(result.stdout.strip())


def extract_esp_packets(pcap_path, run=subprocess.run):
    result = run(["tshark", "-r", str(pcap_path), "-Y", "esp && !gtp", "-T", "json"],
                 check=True, text=True, capture_output=True)
    return deduplicate_messages(parse_tshark_json(result.stdout))


def extract_gtp_sip(pcap_path, run=subprocess.run, sip_ports=()):
    """Extract SIP messages inside GTP-U without collapsing the separate tunnel legs."""
    # A capture on `any` sees each TCP segment once per leg (bare, then inside each GTP tunnel).
    # With sequence analysis on, tshark calls the tunnelled copies retransmissions of the bare one
    # and leaves them undissected, so the MESSAGE headed for the RAN never appears as SIP.
    command = ["tshark", "-r", str(pcap_path), "-o", "tcp.analyze_sequence_numbers:FALSE"]
    for port in sip_ports:
        command.extend(["-d", f"udp.port=={int(port)},sip", "-d", f"tcp.port=={int(port)},sip"])
    command.extend(["-Y", "gtp && sip", "-T", "json", "--no-duplicate-keys"])
    result = run(command,
                 check=True, text=True, capture_output=True)
    return [message for message in parse_tshark_json(result.stdout) if message.get("gtp")]


def _same_address(value, expected):
    """`expected` is one address or several (the P-CSCF has one per family)."""
    def canonical(item):
        try:
            return str(ipaddress.ip_address(str(item)))
        except ValueError:
            return str(item or "")
    wanted = expected if isinstance(expected, (list, tuple, set)) else [expected]
    return canonical(value) in {canonical(item) for item in wanted if item}


def enb_message_delivery(messages, identity, *, ue_ip, pcscf_ip):
    """Find the injected MESSAGE in the eNB-side tap: the eNB put it on the radio toward the UE.

    The tap holds the UE's own IP packets, so there is no outer tunnel to check here; a MESSAGE
    of this identity in it was carried by the eNB to the UE."""
    identity = identity or {}
    call_id, cseq = str(identity.get("call_id") or ""), identity.get("cseq")
    if not call_id or cseq is None:
        return {"observed": False, "outer_src": None, "outer_dst": None}
    for message in messages or []:
        if (str(message.get("method") or "").upper() == "MESSAGE"
                and str(message.get("call_id") or "") == call_id
                and message.get("cseq") == int(cseq)
                and _same_address(message.get("src"), pcscf_ip)
                and _same_address(message.get("dst"), ue_ip)):
            return {"observed": True, "outer_src": None, "outer_dst": None,
                    "call_id": call_id, "cseq": int(cseq)}
    return {"observed": False, "outer_src": None, "outer_dst": None}


def gtp_message_delivery(messages, identity, *, ue_ip, pcscf_ip, upf_ip, srs_enb_ip):
    """Find the injected MESSAGE on the GTP leg after UPF, headed toward the eNB."""
    identity = identity or {}
    expected_call = str(identity.get("call_id") or "")
    expected_cseq = identity.get("cseq")
    expected_ip_id = identity.get("ip_id")
    if not expected_call or expected_cseq is None:
        return {"observed": False, "outer_src": None, "outer_dst": None}

    def same_ip_id(value):
        # A TCP MESSAGE leaves from the P-CSCF container's kernel, which picks the IP ID.
        if expected_ip_id is None:
            return True
        try:
            return int(str(value), 0) == int(str(expected_ip_id), 0)
        except (TypeError, ValueError):
            return str(value) == str(expected_ip_id)

    for message in messages or []:
        if (not message.get("gtp") or str(message.get("method") or "").upper() != "MESSAGE"
                or str(message.get("call_id") or "") != expected_call
                or message.get("cseq") != int(expected_cseq)
                or not same_ip_id(message.get("ip_id"))
                or not _same_address(message.get("src"), pcscf_ip)
                or not _same_address(message.get("dst"), ue_ip)):
            continue
        # The RAN-bound copy is the one whose outer destination is the eNB/gNB. In 5G SA the UPF
        # tunnels straight to the gNB, so the outer source may be the UPF itself.
        if str(message.get("outer_dst") or "") != str(srs_enb_ip):
            continue
        return {"observed": True, "outer_src": message.get("outer_src"),
                "outer_dst": message.get("outer_dst"), "call_id": expected_call,
                "cseq": int(expected_cseq), "ip_id": expected_ip_id}
    return {"observed": False, "outer_src": None, "outer_dst": None}


def tcp_refused_by_ue(pcap_path, ue_ip, port, run=subprocess.run, over_gtp=True):
    """Whether the UE itself answered a TCP connection to `port` with a reset: an RST from the
    UE's address and that port, seen inside GTP (so it came over the radio, not from the core).

    The eNB-side tap is already the radio leg and carries no tunnel, so `over_gtp` is False there."""
    family = "ipv6" if ":" in str(ue_ip) else "ip"
    result = run(["tshark", "-r", str(pcap_path), "-Y",
                  f"{'gtp && ' if over_gtp else ''}tcp.flags.reset == 1 && tcp.srcport == {int(port)}"
                  f" && {family}.src == {ue_ip}",
                  "-T", "fields", "-e", "frame.number"], check=False, text=True, capture_output=True)
    return bool((result.stdout or "").strip())


def pcap_markers(pcap_path, run=subprocess.run):
    esp = run(["tshark", "-r", str(pcap_path), "-o", "esp.enable_null_encryption_decode_heuristic:TRUE",
               "-Y", "esp", "-T", "fields", "-e", "frame.number"],
              check=True, text=True, capture_output=True)
    attach = run(["tshark", "-r", str(pcap_path), "-Y", "s1ap || nas-eps || ngap || nas-5gs",
                  "-T", "fields", "-e", "frame.number"],
                 check=True, text=True, capture_output=True)
    return {"esp_observed": bool(esp.stdout.strip()), "attach_packet_observed": bool(attach.stdout.strip())}


def requested_pdu_session_type(pcap_path, dnn="ims", run=subprocess.run):
    """PDU session type the UE last asked for on `dnn` in 5G SA (1 IPv4, 2 IPv6, 3 IPv4v6), or None.

    Read from the UE's UL NAS transport on N2 (the testbed AMF selects NEA0, so it is readable) or,
    when the capture holds the start of the AMF-SMF HTTP/2 connection, from the SM-context request."""
    try:
        result = run(["tshark", "-r", str(pcap_path), "-o", "nas-5gs.null_decipher:TRUE", "-Y",
                      f'nas-5gs.sm.message_type == 0xc1 && (nas-5gs.cmn.dnn == "{dnn}" || '
                      f'json.member_with_value == "dnn:{dnn}")',
                      "-T", "fields", "-e", "nas-5gs.sm.pdu_session_type"],
                     check=True, text=True, capture_output=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None
    values = [item for line in (getattr(result, "stdout", "") or "").splitlines()
              for item in line.replace(",", " ").split() if item.isdigit() and int(item) in (1, 2, 3)]
    return int(values[-1]) if values else None


def wait_for_trigger(pcap_path, timeout_s, run=subprocess.run, sleep=time.sleep, log_trigger=None, predicate=None):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            messages = extract_sip(pcap_path, run=run)
        except (subprocess.CalledProcessError, FileNotFoundError):
            messages = []
        matched = [message for message in messages if message.get("method") == "REGISTER"
                   and not is_deregistration(message)
                   and (predicate is None or predicate(message))]
        if matched:
            return messages
        if log_trigger:
            try:
                if log_trigger():
                    return messages + [{"marker": "register_trigger_log"}]
            except Exception:
                pass
        sleep(min(1, max(0, deadline - time.monotonic())))
    return []
