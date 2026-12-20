"""Deterministic SIP, IPsec, and UE-log facts, and the standing rules that label them."""

import re
from datetime import datetime


# The algorithms TS 33.203 defines for IMS IPsec. A case that names anything else
# is not choosing a weaker algorithm, it is taking the negotiation away from the UE.
SA_EALG = {"null", "aes-cbc", "des-ede3-cbc"}
SA_ALG = {"hmac-md5-96", "hmac-sha-1-96"}


def probes(case):
    """What a case manipulates, which decides the standing rules its result is judged by.

    Read from the case itself, never from its id, so a case written by hand is held to the
    same criteria as a built-in one. A case may probe several things at once; every rule in
    scope is then applied and the most severe label wins.
    """
    if not isinstance(case, dict):
        return []
    found = []
    flow = case.get("flow") or []
    names = {item if isinstance(item, str) else next(iter(item), "") for item in flow}
    if "skip_challenge_reply_200" in names:
        # The bypass reads the same delivery evidence more strictly, so it stands in for `sms`.
        found.append("early_200")
    elif any(isinstance(item, dict) and isinstance(item.get("send_message"), dict)
             and not item["send_message"].get("protected") for item in flow):
        # A message over the SMSC's own path is meant to arrive; only an injected one is evidence.
        found.append("sms")
    operations = [next(iter(item.items())) for item in (case.get("headers") or [])
                  if isinstance(item, dict) and len(item) == 1]
    touched = {str(arg.get("hf", "")).lower() for _, arg in operations if isinstance(arg, dict)}
    if "www-authenticate" in touched:
        found.append("digest")
    if any(op == "status" for op, _ in operations):
        found.append("plain_reregister")
    if "security-server" in touched:
        found.append("ipsec" if _names_defined_algorithms(operations) else "unprotected_reregister")
    elif case.get("sa"):
        found.append("ipsec")
    return found


def _names_defined_algorithms(operations):
    """Whether every Security-Server algorithm the case names is one TS 33.203 defines."""
    for op, arg in operations:
        if not isinstance(arg, dict) or str(arg.get("hf", "")).lower() != "security-server":
            continue
        if op == "remove":
            return False
        for name, value in forced_algorithm_values([{op: arg}]).items():
            if value is not None and str(value).lower() not in (SA_EALG if name == "ealg" else SA_ALG):
                return False
    return True


def _pinned_matches(pinned, observed):
    """Whether an observed algorithm satisfies the half of a pair a case pinned."""
    return pinned is None or str(pinned).lower() == str(observed).lower()


def forced_algorithm_values(headers):
    """The `ealg` and `alg` a case pins in the 401 Security-Server, if it pins either."""
    forced = {}
    for item in headers or []:
        if not isinstance(item, dict) or len(item) != 1:
            continue
        op, arg = next(iter(item.items()))
        if not isinstance(arg, dict) or str(arg.get("hf", "")).lower() != "security-server":
            continue
        if op == "param" and arg.get("name") in {"ealg", "alg"}:
            forced[arg["name"]] = arg.get("value")
        elif op == "set":
            for name in ("ealg", "alg"):
                value = _param(str(arg.get("value") or ""), name)
                if value is not None:
                    forced[name] = value
    return forced


def _header(message, name):
    headers = message.get("headers") or {}
    for key, value in headers.items():
        if str(key).lower() == name.lower():
            normalized = str(value).strip()
            return "" if normalized.lower() in {"<null>", "null"} else normalized
    return ""


def is_deregistration(message):
    """Return whether a REGISTER is explicitly withdrawing its contacts."""
    if str(message.get("method") or "").upper() != "REGISTER":
        return False
    if re.fullmatch(r"\s*0\s*", _header(message, "Expires")):
        return True
    contact = _header(message, "Contact")
    return bool(
        re.search(r"(?:^|[;,])\s*expires\s*=\s*\"?0\"?(?=\s*(?:[;,]|$))", contact, re.IGNORECASE)
        or re.search(r"(?:^|,)\s*\*(?:\s*;[^,]*)?\s*(?:,|$)", contact)
    )


def _param(value, name):
    match = re.search(rf"(?:^|[;,\s]){re.escape(name)}\s*=\s*\"?([^;,\"\s]+)", value, re.IGNORECASE)
    return match.group(1) if match else None


def _algorithm_values(value, parameter):
    if parameter.lower() == "ealg":
        return list(dict.fromkeys(
            _param(mechanism, "ealg") or "null"
            for mechanism in _security_client_mechanisms(value)
        ))
    return list(dict.fromkeys(re.findall(rf"(?i)(?:^|[;,\s]){parameter}\s*=\s*([^;,\s]+)", value)))


def _security_client_mechanisms(value):
    return [mechanism.strip() for mechanism in re.split(
        r",(?=\s*ipsec-3gpp(?:[;,\s]|$))|\r?\n(?=\s*ipsec-3gpp(?:[;,\s]|$))",
        value or "", flags=re.IGNORECASE,
    ) if re.search(r"\bipsec-3gpp\b", mechanism, re.IGNORECASE)]


def _algorithm_pairs(value):
    offers = []
    for offer in _security_client_mechanisms(value):
        ealg, alg = _param(offer, "ealg") or "null", _param(offer, "alg")
        if alg:
            offers.append((ealg.lower(), alg.lower()))
    return list(dict.fromkeys(offers))


_XFRM_MARKER = re.compile(r"(?m)^===== .* =====\s*$")
_XFRM_BYTES = re.compile(
    r"(?:lifetime\s+current:\s*(\d+)\s*\(?bytes\)?|\b(\d+)\s*\(bytes\)|\bbytes[= ](\d+))", re.IGNORECASE)


def _xfrm_states(text):
    """Parse one `ip -s xfrm state` snapshot into {spi: (bytes, ealgs, alg)} blocks."""
    states = {}
    for block in re.split(r"(?=^src\s)", text, flags=re.MULTILINE):
        spi_match = re.search(r"\bspi\s+(0x[0-9a-f]+)", block, re.IGNORECASE)
        if not (re.search(r"^src\s", block, re.MULTILINE) and spi_match):
            continue
        byte_values = [int(v) for m in _XFRM_BYTES.findall(block) for v in m if v]
        ealgs = [v for m in re.findall(r"\benc\s+([A-Za-z0-9_()/-]+)|\baead\s+([A-Za-z0-9_()/-]+)", block)
                 for v in m if v]
        alg = re.search(r"\bauth(?:-trunc)?\s+([A-Za-z0-9_()/-]+)", block, re.IGNORECASE)
        spi = spi_match.group(1).lower()
        nbytes = max(byte_values) if byte_values else None
        if spi in states and states[spi][0] is not None and nbytes is None:
            continue  # a policy block repeats the SPI without counters; keep the SA state
        states[spi] = (nbytes, ealgs, alg.group(1) if alg else None)
    return states


def _xfrm_failure_stats(text):
    """Return failure-counter increases by SPI, tolerating kernels without stats output."""
    snapshots = []
    bodies = _XFRM_MARKER.split(text or "")
    if len(bodies) > 1:
        bodies = bodies[1:]
    for body in bodies:
        states = {}
        for block in re.split(r"(?=^src\s)", body, flags=re.MULTILINE):
            spi_match = re.search(r"\bspi\s+(0x[0-9a-f]+)", block, re.IGNORECASE)
            if not (re.search(r"^src\s", block, re.MULTILINE) and spi_match):
                continue
            counters = {}
            in_stats = False
            for line in block.splitlines():
                if re.match(r"^\s*stats:\s*$", line, re.IGNORECASE):
                    in_stats = True
                    continue
                if in_stats and line.strip() and line[:1].isspace():
                    for key, value in re.findall(r"([A-Za-z][A-Za-z0-9_-]*)\s*[:= ]\s*(\d+)", line):
                        if "fail" in key.lower():
                            counters[key.lower().replace("_", "-")] = int(value)
                elif in_stats and line.strip():
                    in_stats = False
            if counters:
                states[spi_match.group(1).lower()] = counters
        snapshots.append(states)
    if not snapshots:
        return {"available": False, "increased": False, "increased_spis": [], "deltas": {}}
    baseline = snapshots[0]
    maxima = {}
    for states in snapshots:
        for spi, counters in states.items():
            for name, value in counters.items():
                maxima.setdefault(spi, {})[name] = max(maxima.setdefault(spi, {}).get(name, 0), value)
    deltas = {}
    for spi, counters in maxima.items():
        increases = {name: value - baseline.get(spi, {}).get(name, 0)
                     for name, value in counters.items()
                     if value > baseline.get(spi, {}).get(name, 0)}
        if increases:
            deltas[spi] = increases
    return {"available": any(snapshots), "increased": bool(deltas),
            "increased_spis": sorted(deltas), "deltas": deltas}


def _xfrm_facts(xfrm):
    """An SA is evidence for this case when it is new since the first snapshot and carries
    traffic, or when a baseline SA's counters grew. SAs already present (and unchanged)
    at the first snapshot are left over from an earlier registration."""
    text = xfrm or ""
    if _XFRM_MARKER.search(text):
        # Every marker starts a snapshot, including empty ones: a first snapshot
        # with no SA is a valid (empty) baseline. Text before the first marker is
        # a header, not a snapshot.
        bodies = _XFRM_MARKER.split(text)[1:]
    else:
        bodies = [text]
    snapshots = [_xfrm_states(body) for body in bodies]
    baseline = {spi: v[0] for spi, v in snapshots[0].items()} if len(snapshots) > 1 else {}
    seen, bytes_seen, ealgs, algs, details = [], {}, [], [], {}
    for states in snapshots:
        for spi, (nbytes, block_ealgs, alg) in states.items():
            if spi not in seen:
                seen.append(spi)
            if nbytes is not None:
                bytes_seen.setdefault(spi, []).append(nbytes)
            details[spi] = (block_ealgs, alg)
            ealgs.extend(block_ealgs)
            if alg:
                algs.append(alg)
    active = set()
    for spi, values in bytes_seen.items():
        top = max(values)
        if spi in baseline:
            if baseline[spi] is not None and top > baseline[spi]:
                active.add(spi)
        elif top > 0:
            active.add(spi)
    active_ealgs = [e for spi in seen if spi in active for e in details[spi][0]]
    active_algs = [details[spi][1] for spi in seen if spi in active and details[spi][1]]
    return {
        "present": bool(seen), "active": bool(active),
        "ealg": next(iter(dict.fromkeys(active_ealgs)), next(iter(dict.fromkeys(ealgs)), None)),
        "alg": next(iter(dict.fromkeys(active_algs)), next(iter(dict.fromkeys(algs)), None)),
        "spis": seen, "active_spis": sorted(active), "bytes": bytes_seen,
    }


def _cseq(message):
    value = message.get("cseq")
    if isinstance(value, int):
        return value
    raw = _header(message, "CSeq")
    match = re.search(r"\d+", str(value or raw))
    return int(match.group(0)) if match else None


def _call_id(message):
    return str(message.get("call_id") or _header(message, "Call-ID"))


def _from(message):
    return str(message.get("from") or _header(message, "From"))


def _has_auts(message):
    return bool(re.search(r"\bauts\s*=", _header(message, "Authorization"), re.IGNORECASE))


def _has_auth_response(message):
    if _has_auts(message):
        return False
    match = re.search(r'\bresponse\s*=\s*(?:"([^"]*)"|([^;,\s]+))',
                      _header(message, "Authorization"), re.IGNORECASE)
    return bool(match and (match.group(1) if match.group(1) is not None else match.group(2)))


def registers_from_pcscf_log(pcscf_log):
    records = []
    pattern = re.compile(
        r"\[imseption\] (?:ts=(\d+(?:\.\d+)?) )?REGISTER attempt=(\d+) source=(\S+) port=(\d+) call-id=(\S*) cseq=(\d+)"
        r"(?: \| Expires=(.*?) \| Contact=(.*?))?"
        r" \| Security-Client=(.*?) \| Security-Verify=(.*?) \| Authorization=(.*)$"
    )
    for line_number, line in enumerate((pcscf_log or "").splitlines()):
        match = pattern.search(line)
        if not match:
            continue
        timestamp, attempt, source, port, call_id, cseq, expires, contact, client, verify, authorization = match.groups()
        client_values = re.findall(
            r"(?:^|\s\|\s)Security-Client=(.*?)(?=\s\|\s(?:Security-Client|Security-Verify)=)",
            line,
        )
        if client_values:
            client = ", ".join(dict.fromkeys(value.strip() for value in client_values))
        record = {
            "method": "REGISTER", "cseq": int(cseq), "cseq_method": "REGISTER", "call_id": call_id,
            "src": _valid_ip(source) or source, "src_port": int(port), "pcscf_log": True, "attempt": int(attempt),
            "_log_ts": float(timestamp) if timestamp else None,
            "time": float(timestamp) if timestamp else None, "_log_line": line_number,
            "headers": {
                "Expires": expires or "<null>", "Contact": contact or "<null>", "Security-Client": client,
                "Security-Verify": verify, "Authorization": authorization,
            },
        }
        if not is_deregistration(record):
            records.append(record)
    return _ordered_log_records(records)


def replies_from_pcscf_log(pcscf_log):
    records = []
    pattern = re.compile(r"\[imseption\] (?:ts=(\d+(?:\.\d+)?) )?reply (replaced |withheld )?status=(\d{3})"
                         r"(?: call-id=(\S*) cseq=(\d+))?")
    for line_number, line in enumerate((pcscf_log or "").splitlines()):
        match = pattern.search(line)
        if not match:
            continue
        timestamp, disposition, status, call_id, cseq = match.groups()
        if disposition:
            # The reply logged earlier for this transaction never reached the UE: the P-CSCF
            # answered in its place (e.g. 412 after a failed N5 request), or the eNB replaced
            # it or kept it back. `withheld` adds nothing: the UE received no reply at all.
            records = [record for record in records
                       if (record["call_id"], record["cseq"]) != (call_id or "", int(cseq) if cseq else None)]
            if disposition.strip() == "withheld":
                continue
        records.append({
            "status": int(status), "call_id": call_id or "",
            "cseq": int(cseq) if cseq else None, "cseq_method": "REGISTER", "pcscf_log": True,
            "_log_ts": float(timestamp) if timestamp else None,
            "time": float(timestamp) if timestamp else None, "_log_line": line_number,
            "headers": {},
        })
    return _ordered_log_records(records)


def _ordered_log_records(records):
    if all(record.get("_log_ts") is not None for record in records):
        return sorted(records, key=lambda record: (record["_log_ts"], record["_log_line"]))
    return sorted(records, key=lambda record: record["_log_line"])


def _event_time(message):
    value = message.get("time")
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        try:
            return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None


def _associated_response(messages, request):
    request_index = messages.index(request)
    request_call = _call_id(request)
    request_seq = _cseq(request)
    matches = []
    for index, message in enumerate(messages[request_index + 1:], request_index + 1):
        if message.get("status") is None or int(message.get("status")) < 200:
            continue
        if not request_call or _call_id(message) != request_call:
            continue
        seq = _cseq(message)
        if request_seq is None or seq != request_seq:
            continue
        if _response_method(message) != "REGISTER":
            continue
        matches.append((index, message))
    return matches


def _same_dialog(first, candidate):
    first_call, candidate_call = _call_id(first), _call_id(candidate)
    first_from, candidate_from = _from(first), _from(candidate)
    return bool((first_call and candidate_call == first_call) or
                (first_from and candidate_from == first_from))


def _register_pair(registers, first=None, messages=None, first_401_index=None):
    if not registers and first is None:
        return None
    first = first or registers[0]
    first_seq = _cseq(first)
    if messages is not None and first_401_index is None:
        first_401_index = next((index for index, message in enumerate(messages)
                                if message.get("status") == 401
                                and _same_dialog(first, message)
                                and (_cseq(first) is None or _cseq(message) in (None, _cseq(first)))), None)
        if first_401_index is None:
            return None
    first_index = next((index for index, message in enumerate(messages or []) if message is first), None)
    for candidate in registers:
        candidate_seq = _cseq(candidate)
        candidate_index = next((index for index, message in enumerate(messages or []) if message is candidate), None)
        same_dialog = _same_dialog(first, candidate)
        seq_ok = first_seq is None or (candidate_seq is not None and candidate_seq > first_seq)
        after_challenge = first_401_index is None or (
            candidate_index is not None and candidate_index > first_401_index
        )
        after_first = first_index is None or candidate_index is None or candidate_index > first_index
        if (same_dialog and seq_ok and after_challenge and after_first
                and _has_auth_response(candidate) and not _has_auts(candidate)):
            return candidate
    return None


def _response_method(message):
    method = message.get("cseq_method")
    if method:
        return str(method).upper()
    parts = _header(message, "CSeq").split()
    return parts[-1].upper() if len(parts) > 1 else ""


def _register_200(message, first):
    return bool(
        first and message.get("status") == 200
        and _response_method(message) == "REGISTER"
        and _call_id(first) and _call_id(message) == _call_id(first)
        and _cseq(first) is not None and _cseq(message) == _cseq(first)
    )


# An address as SIP writes it: dotted IPv4, or IPv6 in brackets (RFC 3261 25.1). `received=`
# carries the bare address either way.
SIP_HOST = r"((?:\d{1,3}\.){3}\d{1,3}|\[[0-9A-Fa-f:.]+\])"
SIP_RECEIVED = r"(?:^|[;,\s])received=((?:\d{1,3}\.){3}\d{1,3}|\[?[0-9A-Fa-f:.]+\]?)"


def _valid_ip(value):
    """The address in its canonical text form, so IPv6 spelled two ways compares equal."""
    try:
        import ipaddress
        return str(ipaddress.ip_address(str(value).strip().strip("[]")))
    except ValueError:
        return None


def infer_ue_ip(messages, pcscf_log=""):
    """Resolve UE address from P-CSCF REGISTER evidence, then first capture."""
    logged = registers_from_pcscf_log(pcscf_log)
    for message in logged:
        address = _valid_ip(message.get("src"))
        if address:
            return address
    for message in messages or []:
        if str(message.get("method") or "").upper() != "REGISTER" or is_deregistration(message):
            continue
        address = _valid_ip(message.get("src")) or _valid_ip(message.get("dst"))
        if address:
            return address
        contact = _header(message, "Contact")
        via = _header(message, "Via")
        candidates = re.findall(r"sip:(?:[^@>\s]+@)?" + SIP_HOST, contact, re.IGNORECASE)
        candidates += re.findall(SIP_RECEIVED, via, re.IGNORECASE)
        for candidate in candidates:
            address = _valid_ip(candidate)
            if address:
                return address
    return None


def ue_leg_messages(messages, ue_ip):
    if not ue_ip:
        return [message for message in messages or [] if message.get("marker")]
    ue_ip = str(ue_ip)
    return [message for message in messages or [] if message.get("marker") or
            str(message.get("src") or "") == ue_ip or str(message.get("dst") or "") == ue_ip]


def _dialog_registers_before(messages, first, before_index):
    return [message for index, message in enumerate(messages[:before_index])
            if str(message.get("method") or "").upper() == "REGISTER"
            and _same_dialog(first, message)]


def latest_security_client_before_401(messages, request):
    """Return latest dialog Security-Client preceding the request's answered 401."""
    request_index = next((index for index, message in enumerate(messages) if message is request), None)
    if request_index is None:
        return ""
    challenge_index = next((index for index in range(request_index - 1, -1, -1)
                            if messages[index].get("status") == 401
                            and _same_dialog(request, messages[index])), None)
    if challenge_index is None:
        return ""
    prior_registers = _dialog_registers_before(messages, request, challenge_index)
    return next((_header(message, "Security-Client") for message in reversed(prior_registers)
                 if _header(message, "Security-Client")), "")


def latest_security_client(messages, pcscf_log="", ue_ip=None):
    ue_ip = _valid_ip(ue_ip) if ue_ip else infer_ue_ip(messages, pcscf_log)
    captured = [message for message in ue_leg_messages(messages, ue_ip)
                if str(message.get("method") or "").upper() == "REGISTER"
                and not is_deregistration(message)]
    logged = [message for message in registers_from_pcscf_log(pcscf_log)
              if not ue_ip or str(message.get("src") or "") == ue_ip]
    logged = [message for message in logged if not any(
        _call_id(message) == _call_id(item) and _cseq(message) == _cseq(item) for item in captured
    )]
    ordered = _merge_events(captured, logged)
    registers = [message for message in ordered if str(message.get("method") or "").upper() == "REGISTER"]
    first = registers[0] if registers else None
    first_401_index = next((index for index, message in enumerate(ordered)
                            if first and message.get("status") == 401 and _same_dialog(first, message)
                            and (_cseq(first) is None or _cseq(message) in (None, _cseq(first)))), None)
    second = _register_pair(registers, first, ordered, first_401_index)
    if second:
        client = latest_security_client_before_401(ordered, second)
        if client:
            return client
    return next((_header(message, "Security-Client") for message in reversed(ordered)
                 if _header(message, "Security-Client")), "")


def _merge_events(captured, logged):
    if captured and logged and all(_event_time(message) is not None for message in [*captured, *logged]):
        return sorted([*captured, *logged], key=lambda message: (_event_time(message), message.get("_log_line", -1)))
    return [*captured, *_ordered_log_records(logged)]


def _spi_equal(left, right):
    try:
        return int(str(left), 0) == int(str(right), 0)
    except (TypeError, ValueError):
        return str(left).lower() == str(right).lower()


def analyze(messages, xfrm="", device_log="", pcscf_log="", capture_missing=False,
            log_markers=None, ue_ip=None, tested_case=None, message_injected_on_gtp=False,
            delivery_path_required=False, mutation_not_applied=False):
    messages_in = messages
    raw_messages = [message for message in (messages or []) if not is_deregistration(message)]
    ue_ip = _valid_ip(ue_ip) if ue_ip else infer_ue_ip(raw_messages, pcscf_log)
    captured_messages = [message for message in ue_leg_messages(raw_messages, ue_ip)
                         if not is_deregistration(message)]
    captured_registers = [message for message in captured_messages
                          if str(message.get("method") or "").upper() == "REGISTER"]
    logged_registers = [message for message in registers_from_pcscf_log(pcscf_log)
                        if not ue_ip or str(message.get("src") or "") == ue_ip]
    logged_replies = replies_from_pcscf_log(pcscf_log)
    logged_events = [logged for logged in logged_registers if not any(
        str(captured.get("method") or "").upper() == "REGISTER"
        and _call_id(captured) == _call_id(logged) and _cseq(captured) == _cseq(logged)
        for captured in captured_messages
    )]
    logged_events.extend(logged_replies)
    event_messages = [message for message in captured_messages if not message.get("marker")]
    messages = _merge_events(event_messages, logged_events)
    messages.extend(message for message in captured_messages if message.get("marker"))
    registers = [message for message in messages if str(message.get("method") or "").upper() == "REGISTER"]
    first = registers[0] if registers else None
    first_index = next((index for index, message in enumerate(messages) if message is first), -1)
    first_401_index = next((index for index, message in enumerate(messages)
                            if first and message.get("status") == 401
                            and _same_dialog(first, message)
                            and (_cseq(first) is None or _cseq(message) in (None, _cseq(first)))), None)
    second = _register_pair(registers, first, messages, first_401_index)
    captured_esp_second = _register_pair(
        [message for message in captured_registers if message.get("via_esp")],
        first, messages, first_401_index,
    )
    logged_second = _register_pair(logged_registers, first, messages, first_401_index)
    first_responses = _associated_response(messages, first) if first else []
    first_response = first_responses[-1][1] if first_responses else None
    first_response_status = first_response.get("status") if first_response else None
    first_200_index = next((index for index, message in enumerate(messages)
                            if message.get("status") == 200
                            and any(_register_200(message, register) for register in registers)), None)
    # A UE can refuse a registration that skipped IMS-AKA: it withdraws it (de-REGISTER) or
    # starts a new registration that the network challenges. Later traffic and an SMS accepted
    # after that belong to the new, authenticated registration, not to the bypass.
    abandon_index = None
    if first_200_index is not None and not (first_401_index is not None and first_401_index < first_200_index):
        bypass_time = _event_time(messages[first_200_index])
        withdrawn = bypass_time is not None and first is not None and any(
            is_deregistration(message) and _call_id(message) == _call_id(first)
            and _event_time(message) is not None and _event_time(message) >= bypass_time
            for message in ue_leg_messages(messages_in or [], ue_ip))
        abandon_index = next((index for index, message in enumerate(messages)
                              if index > first_200_index and message.get("status") == 401), None)
        if withdrawn and abandon_index is None:
            abandon_index = first_200_index + 1
    traffic_window = messages[first_200_index + 1:abandon_index] if first_200_index is not None else []
    registered_state_traffic = bool(first_200_index is not None and any(
        str(message.get("method") or "").upper() in {"SUBSCRIBE", "NOTIFY", "INVITE", "PUBLISH", "OPTIONS"}
        for message in traffic_window
    ))
    first_security_client = _header(first, "Security-Client") if first else ""
    first_require = " ".join((_header(first, "Require"), _header(first, "Proxy-Require"))) if first else ""
    second_sv = _header(second, "Security-Verify") if second else ""
    authorization = _header(second, "Authorization") if second else ""
    xfrm_info = _xfrm_facts(xfrm)
    xfrm_failures = _xfrm_failure_stats(xfrm)

    case_probes = probes(tested_case)
    forced_algorithms = preference_algorithms = None
    if isinstance(tested_case, dict):
        forced_values = forced_algorithm_values(tested_case.get("headers"))
        if forced_values:
            # Half a pair is a legitimate probe: a case may pin `ealg` and leave `alg`
            # to the P-CSCF. None means that half is unconstrained, not that it is absent.
            forced_algorithms = (
                "null" if forced_values.get("ealg", "") is None else
                str(forced_values["ealg"]) if "ealg" in forced_values else None,
                str(forced_values["alg"]) if forced_values.get("alg") is not None else None,
            )
        sa = tested_case.get("sa") or {}
        if sa and not forced_values:
            forced_algorithms = None  # an offered pair the runner turned into a P-CSCF SA preference
        if sa:
            preference_algorithms = (
                "null" if sa.get("preferred_ealg", "null") is None else str(sa.get("preferred_ealg", "null")),
                str(sa.get("preferred_alg", "hmac-sha-1-96")),
            )
    offered_ealgs = _algorithm_values(first_security_client, "ealg") if first else []
    offered_algs = _algorithm_values(first_security_client, "alg") if first else []
    offered_pairs = _algorithm_pairs(first_security_client)
    forced_matches_offer = bool(forced_algorithms and any(
        _pinned_matches(forced_algorithms[0], pair[0]) and _pinned_matches(forced_algorithms[1], pair[1])
        for pair in offered_pairs))
    forced_mismatch = bool(forced_algorithms and not forced_matches_offer)
    forced_challenge = next((message for message in captured_messages
                             if message.get("status") == 401 and first
                             and _same_dialog(first, message)
                             and (_cseq(first) is None or _cseq(message) in (None, _cseq(first)))), None)
    forced_server = _header(forced_challenge, "Security-Server") if forced_challenge else ""
    forced_values_on_wire = bool(
        forced_algorithms and forced_challenge
        and _pinned_matches(forced_algorithms[0], str(_param(forced_server, "ealg") or "null"))
        and _pinned_matches(forced_algorithms[1], str(_param(forced_server, "alg") or ""))
    )
    forced_inconclusive_reason = ""
    if forced_algorithms and not forced_values_on_wire:
        forced_inconclusive_reason = "mutation_not_applied" if forced_challenge else "challenge_not_observed"
    not_applicable_reason = ""
    if preference_algorithms and first and (preference_algorithms[0].lower(), preference_algorithms[1].lower()) not in offered_pairs:
        not_applicable_reason = "requested_sa_algorithm_not_offered"
    elif preference_algorithms and forced_challenge and not (
            str(_param(forced_server, "ealg") or "null").lower() == preference_algorithms[0].lower()
            and str(_param(forced_server, "alg") or "").lower() == preference_algorithms[1].lower()):
        forced_inconclusive_reason = "preference_not_applied"
    # A case bound to one attempt tests the UE's reaction to the reply to that REGISTER. When the
    # P-CSCF produced the reply but no SIP response for that Call-ID/CSeq went to the UE (the UE
    # closed its TCP connection and refused the P-CSCF's new one), the UE never saw the probe and
    # its retry, which the case leaves untouched, says nothing about it.
    attempt_bound = bool(isinstance(tested_case, dict) and (tested_case.get("headers") or tested_case.get("flow"))
                         and (tested_case.get("when") or {}).get("attempt", 1) != "any")
    first_reply_logged = bool(first and _call_id(first) and any(
        int(reply.get("status") or 0) >= 200 and reply.get("call_id") == _call_id(first)
        and reply.get("cseq") == _cseq(first) for reply in logged_replies))
    first_reply_on_ue_leg = bool(first and any(
        not message.get("pcscf_log") and int(message.get("status") or 0) >= 200
        and _call_id(message) == _call_id(first) and _cseq(message) == _cseq(first)
        and str(message.get("dst") or "") == str(first.get("src") or "")
        for message in raw_messages))
    first_reply_not_delivered = attempt_bound and first_reply_logged and not first_reply_on_ue_leg
    if first_reply_not_delivered and not forced_inconclusive_reason:
        forced_inconclusive_reason = "mutated_reply_not_delivered"
    # The mutator said it could not apply the case to a message it carried. Whatever the UE did
    # next, it was not answering this probe.
    if mutation_not_applied and not forced_inconclusive_reason:
        forced_inconclusive_reason = "mutation_not_applied"
    ipsec_mode = "mismatch" if forced_mismatch else "preference" if preference_algorithms else (
        "control" if forced_algorithms else None)

    failure_index = next((index for index, message in enumerate(messages)
                          if index > first_index and message.get("status") is not None
                          and int(message.get("status")) >= 200
                          and message.get("status") not in (401, 200)), None)
    after_failure = [message for index, message in enumerate(messages)
                     if failure_index is not None and index > failure_index
                     and str(message.get("method") or "").upper() == "REGISTER"
                     and str(message.get("src") or "") == (ue_ip or str(first.get("src") or ""))]

    def is_plain_reregister(message):
        return not _has_auts(message) and not _header(message, "Security-Client") and (
            not _has_auth_response(message) or not _header(message, "Security-Verify")
        )

    first_ue_source = ue_ip or str((first or {}).get("src") or "")
    after_first_401 = [message for index, message in enumerate(messages)
                       if first_401_index is not None and index > first_401_index
                       and str(message.get("method") or "").upper() == "REGISTER"
                       and str(message.get("src") or "") == first_ue_source]
    register_after_401_without_security_verify = bool(
        first_security_client and any(
            _has_auth_response(message) and not _header(message, "Security-Verify")
            for message in after_first_401
        )
    )
    plain_after_failure = next((message for message in after_failure if is_plain_reregister(message)), None)
    plain_after_401 = next((message for message in after_first_401 if is_plain_reregister(message)), None)

    second_port = (second.get("src_port") or second.get("dst_port")) if second else None
    if second_port is not None:
        try:
            second_port = int(second_port)
        except (ValueError, TypeError):
            pass
    selected_ealg = _param(second_sv, "ealg") if second else None
    selected_alg = _param(second_sv, "alg") if second else None
    if selected_ealg is None:
        selected_ealg = {
            "cbc(aes)": "aes-cbc", "cbc(des3_ede)": "des-ede3-cbc",
            "cipher_null": "null", "ecb(cipher_null)": "null",
        }.get(str(xfrm_info["ealg"]).lower())
    if selected_alg is None:
        selected_alg = {
            "hmac(sha1)": "hmac-sha-1-96", "hmac(md5)": "hmac-md5-96",
        }.get(str(xfrm_info["alg"]).lower())

    first_plain_second_copy = bool(second and any(
        not message.get("via_esp") and _call_id(message) == _call_id(second)
        and _cseq(message) == _cseq(second) for message in captured_registers
    ))
    second_challenge = None
    second_index = next((index for index, message in enumerate(messages) if message is second), None)
    if second_index is not None:
        prior_challenges = [message for message in messages[:second_index]
                            if message.get("status") == 401 and _same_dialog(second, message)]
        second_challenge = next((message for message in reversed(prior_challenges)
                                 if _header(message, "Security-Server")), None)
        if second_challenge is None and prior_challenges:
            second_challenge = prior_challenges[-1]
    latest_client = latest_security_client_before_401(messages, second) if second else ""
    latest_port_c = _param(latest_client, "port-c")
    try:
        latest_port_c = int(latest_port_c) if latest_port_c is not None else None
    except (TypeError, ValueError):
        latest_port_c = None
    logged_second_matches_port = bool(
        logged_second and latest_port_c is not None and logged_second.get("src_port") == latest_port_c
    )
    acceptance_challenge = forced_challenge if forced_algorithms else second_challenge
    expected_spi = _param(_header(acceptance_challenge, "Security-Server"), "spi-s") if acceptance_challenge else None
    challenge_pcscf_ip = str(acceptance_challenge.get("src") or "") if acceptance_challenge else ""
    esp_spi_match = bool(expected_spi and any(
        (message.get("esp") or message.get("via_esp"))
        and str(message.get("src") or "") == str(ue_ip or "")
        and (not challenge_pcscf_ip or str(message.get("dst") or "") == challenge_pcscf_ip)
        and _spi_equal(message.get("esp_spi") or message.get("spi"), expected_spi)
        for message in captured_messages
    ))
    logged_second_protected = bool(logged_second_matches_port and esp_spi_match)

    def _log_register_is_protected(register):
        if not register.get("pcscf_log"):
            return False
        latest = latest_security_client_before_401(messages, register)
        port = _param(latest, "port-c")
        challenge_index = next((index for index in range(messages.index(register) - 1, -1, -1)
                                if messages[index].get("status") == 401
                                and _same_dialog(register, messages[index])), None)
        challenge = messages[challenge_index] if challenge_index is not None else None
        spi = _param(_header(challenge, "Security-Server"), "spi-s") if challenge else None
        try:
            port = int(port) if port is not None else None
        except (TypeError, ValueError):
            port = None
        return bool(port and register.get("src_port") == port and spi and any(
            (packet.get("esp") or packet.get("via_esp"))
            and str(packet.get("src") or "") == str(ue_ip or "")
            and (not challenge.get("src") or str(packet.get("dst") or "") == str(challenge.get("src")))
            and _spi_equal(packet.get("esp_spi") or packet.get("spi"), spi)
            for packet in captured_messages
        ))

    def _plaintext_fallback(register):
        if _has_auts(register) or _header(register, "Security-Client") or _header(register, "Security-Verify"):
            return False
        copies = [captured for captured in captured_registers
                  if _call_id(captured) == _call_id(register) and _cseq(captured) == _cseq(register)]
        if copies:
            return any(not captured.get("via_esp") for captured in copies)
        if register.get("pcscf_log"):
            return not _log_register_is_protected(register)
        return False

    forced_plain_fallback = any(_plaintext_fallback(register) for register in after_first_401)
    forced_plain_fallback = forced_plain_fallback or any(
        _plaintext_fallback(register) for register in after_failure
    )
    forced_acceptance_evidence = []
    challenge_time = _event_time(forced_challenge) if forced_challenge else None
    forced_esp_on_spi = bool(forced_algorithms and forced_values_on_wire and expected_spi and any(
        (packet.get("esp") or packet.get("via_esp"))
        and str(packet.get("src") or "") == str(ue_ip or "")
        and (not challenge_pcscf_ip or str(packet.get("dst") or "") == challenge_pcscf_ip)
        and _spi_equal(packet.get("esp_spi") or packet.get("spi"), expected_spi)
        and (challenge_time is None or (_event_time(packet) is not None
                                        and _event_time(packet) >= challenge_time))
        for packet in captured_messages
    ))
    first_attempt = first.get("attempt") if first else None
    challenge_log_reply = next((reply for reply in logged_replies
                                if reply.get("status") == 401 and first
                                and _same_dialog(first, reply)
                                and (_cseq(first) is None or _cseq(reply) in (None, _cseq(first)))), None)
    challenge_log_position = None
    if challenge_log_reply:
        challenge_log_position = challenge_log_reply.get("_log_line")
    challenge_log_time = challenge_log_reply.get("_log_ts") if challenge_log_reply else None
    logged_second_register = any(
        first and _same_dialog(first, register)
        and _cseq(first) is not None and _cseq(register) is not None
        and _cseq(register) > _cseq(first)
        and ((challenge_log_time is not None and register.get("_log_ts") is not None
              and register.get("_log_ts") > challenge_log_time)
             or ((challenge_log_time is None or register.get("_log_ts") is None)
                 and (challenge_log_position is None
                      or register.get("_log_line", -1) > challenge_log_position)))
        and (first_attempt is None or register.get("attempt", first_attempt + 1) > first_attempt)
        for register in logged_registers
    )
    if forced_esp_on_spi and not logged_second_register:
        forced_acceptance_evidence.append("ue_esp_on_forced_sa_undecryptable")

    forced_failure_counter_increased = bool(forced_algorithms and forced_values_on_wire and expected_spi and any(
        _spi_equal(spi, expected_spi) for spi in xfrm_failures["increased_spis"]
    ))
    if forced_failure_counter_increased:
        forced_acceptance_evidence.append("xfrm_failed_counter_increased_on_forced_spi")

    null_esp_forced_register = bool(forced_algorithms and forced_values_on_wire
                                    and str(forced_algorithms[0]).lower() == "null" and any(
        register.get("via_esp")
        and _same_dialog(first, register)
        and _cseq(first) is not None and _cseq(register) is not None
        and _cseq(register) > _cseq(first)
        and _pinned_matches(forced_algorithms[0],
                            str(_param(_header(register, "Security-Verify"), "ealg") or "null"))
        and _pinned_matches(forced_algorithms[1],
                            str(_param(_header(register, "Security-Verify"), "alg") or ""))
        for register in captured_registers
    ))
    if null_esp_forced_register:
        forced_acceptance_evidence.append("null_esp_register_with_forced_values")
    forced_algorithm_accepted = bool(forced_esp_on_spi and not logged_second_register
                                     or null_esp_forced_register)

    message_requests = [(index, message) for index, message in enumerate(messages)
                        if str(message.get("method") or "").upper() == "MESSAGE"]
    message_responses = []
    for request_index, request in message_requests:
        request_call, request_seq = _call_id(request), _cseq(request)
        for index, response in enumerate(messages):
            if response.get("status") not in (200, 202) or index <= request_index:
                continue
            if request_call and _call_id(response) and _call_id(response) != request_call:
                continue
            if request_seq is not None and _cseq(response) is not None and _cseq(response) != request_seq:
                continue
            if _response_method(response) not in ("", "MESSAGE"):
                continue
            message_responses.append(response)
    msg_response_code = message_responses[-1].get("status") if message_responses else None
    markers = []
    for pattern in log_markers or []:
        try:
            if re.search(pattern, device_log or "", re.IGNORECASE | re.MULTILINE):
                markers.append(pattern)
        except re.error:
            continue
    facts = {
        "ue_ip": ue_ip,
        "first_register_seen": first is not None,
        "first_register_security_client_ealg": _algorithm_values(first_security_client, "ealg") if first else [],
        "first_register_security_client_alg": _algorithm_values(first_security_client, "alg") if first else [],
        "first_register_security_client_pairs": [list(pair) for pair in offered_pairs],
        "probes": case_probes,
        "preferred_ealg": preference_algorithms[0] if preference_algorithms else None,
        "preferred_alg": preference_algorithms[1] if preference_algorithms else None,
        "forced_ealg": forced_algorithms[0] if forced_algorithms else None,
        "forced_alg": forced_algorithms[1] if forced_algorithms else None,
        "forced_matches_offer": forced_matches_offer,
        "ipsec_mode": ipsec_mode,
        "forced_mismatch": forced_mismatch,
        "forced_challenge_seen": first_401_index is not None,
        "forced_values_on_wire": forced_values_on_wire if forced_algorithms else None,
        "first_reply_not_delivered": first_reply_not_delivered,
        "mutation_not_applied": bool(mutation_not_applied),
        "inconclusive_reason": forced_inconclusive_reason,
        "inconclusive_reasons": [forced_inconclusive_reason] if forced_inconclusive_reason else [],
        "forced_ue_esp_on_spi_s": forced_esp_on_spi,
        "pcscf_logged_second_register": logged_second_register,
        "forced_failure_counter_increased": forced_failure_counter_increased,
        "forced_algorithm_accepted": forced_algorithm_accepted,
        "forced_algorithm_acceptance_evidence": forced_acceptance_evidence,
        "forced_plain_fallback": forced_plain_fallback,
        "not_applicable_reason": not_applicable_reason,
        "first_register_has_sec_agree": bool(re.search(r"sec-agree", first_require, re.IGNORECASE)),
        "first_register_final_response": first_response_status,
        "aka_resync_observed": any(_has_auts(message) for message in registers),
        "wifi_on_during_run": False,
        "has_200_ok": any(message.get("status") == 200 and
                          any(_register_200(message, register) for register in registers)
                          for message in messages),
        "second_register_has_200_ok": bool(second and any(
            _register_200(message, second) for message in messages
        )),
        "saw_401_before_first_200": first_401_index is not None and
                                     (first_200_index is None or first_401_index < first_200_index),
        "registered_state_traffic_after_200": registered_state_traffic,
        "bypass_abandoned": abandon_index is not None,
        "bypass_abandoned_before_message": abandon_index is not None and not any(
            index < abandon_index for index, _ in message_requests),
        "second_register_seen": second is not None,
        "second_register_cseq": _cseq(second) if second else None,
        "second_register_has_security_verify": bool(second_sv),
        "second_register_over_esp": bool(
            second and (captured_esp_second or logged_second_protected) and not first_plain_second_copy
        ),
        "second_register_plain_port": second_port,
        "xfrm_sa_present": xfrm_info["active"],
        "xfrm_ealg": xfrm_info["ealg"],
        "xfrm_alg": xfrm_info["alg"],
        "xfrm_failure_stats_available": xfrm_failures["available"],
        "xfrm_failure_counter_increased": xfrm_failures["increased"],
        "xfrm_failure_increased_spis": xfrm_failures["increased_spis"],
        "esp_observed": any(bool(message.get("via_esp") or message.get("esp")
                                  or message.get("marker") == "esp_observed") for message in captured_messages),
        "ealg_in_2nd_register": _param(second_sv, "ealg") if second else None,
        "alg_in_2nd_register": _param(second_sv, "alg") if second else None,
        "selected_ealg": selected_ealg,
        "selected_alg": selected_alg,
        "auth_algo_in_2nd_register": _param(authorization, "algorithm") if second else None,
        "register_after_first_failure": bool(after_failure),
        "plain_reregister_without_security_client": bool(plain_after_failure or plain_after_401),
        "register_after_first_401_without_security_verify": register_after_401_without_security_verify,
        "message_sent": bool(message_requests or any(item.get("marker") == "message_sent" for item in messages)),
        "message_response_code": msg_response_code,
        "message_delivered": msg_response_code in (200, 202) or bool(markers),
        "message_injected_on_gtp": bool(message_injected_on_gtp),
        "delivery_path_required": bool(delivery_path_required),
        "delivery_reason": "delivery_not_observed" if delivery_path_required and
                           any(item.get("marker") == "message_sent" for item in messages)
                           and not message_injected_on_gtp else "",
        "ue_log_markers": markers,
    }
    classification = classify(facts, capture_missing=capture_missing)
    return facts, classification


def _pins_algorithms(facts):
    """Whether the case steered the IPsec negotiation, by pinned 401 text or by SA preference."""
    return (facts.get("ipsec_mode") is not None or facts.get("forced_ealg") is not None
            or facts.get("forced_alg") is not None)


# The paper's oracle has four outcomes: vulnerability, policy weakness (`weak`), safe, inconclusive.
SEVERITY = ("safe", "weak", "vulnerable")


def classify(facts, capture_missing=False):
    """Label a result from what was observed, under rules that are the same for every case.

    `facts["probes"]` says what the case manipulated, and so which rules are in scope; it
    comes from the case's own shape, so a case written by hand is judged by these same
    standing criteria without the oracle knowing its name. Where several rules apply, the
    most severe label wins.
    """
    scopes = facts.get("probes") or []
    if not scopes:
        return None
    if capture_missing or not facts["first_register_seen"]:
        return "inconclusive"
    if facts.get("not_applicable_reason"):
        # The probe could not be executed against this UE (reason kept in the facts).
        return "inconclusive"
    if facts.get("first_reply_not_delivered"):
        # The reply the case is about never reached the UE (reason kept in the facts).
        return "inconclusive"
    if facts.get("mutation_not_applied"):
        # The mutator reported that it could not apply the case (reason kept in the facts).
        return "inconclusive"
    if "ipsec" in scopes and _pins_algorithms(facts) and (not facts.get("forced_challenge_seen")
                                                          or facts.get("inconclusive_reason")):
        # A probe the UE never saw cannot be judged by what the UE did next. This holds only
        # for algorithms TS 33.203 defines: a name no stack implements may be dropped by the
        # P-CSCF on its way out, so its absence from the 401 is not proof the probe failed.
        return "inconclusive"
    if facts.get("delivery_path_required") and facts.get("message_sent") and not facts.get("message_injected_on_gtp"):
        return "inconclusive"
    labels = [_rule(scope, facts) for scope in scopes]
    return max(labels, key=SEVERITY.index)


def _rule(scope, facts):
    """The standing rule for one kind of probe."""
    if scope == "unprotected_reregister":
        vulnerable = (
            facts["second_register_seen"] and not facts["second_register_over_esp"]
        ) or facts.get("plain_reregister_without_security_client", False) or (
            facts.get("register_after_first_401_without_security_verify", False)
        )
        return "vulnerable" if vulnerable else "safe"
    if scope == "plain_reregister":
        return "vulnerable" if facts["register_after_first_failure"] and facts["plain_reregister_without_security_client"] else "safe"
    if scope == "ipsec":
        if facts.get("forced_mismatch"):
            if facts.get("forced_plain_fallback") or (
                facts["second_register_seen"] and not facts["second_register_over_esp"]
            ):
                return "vulnerable"
            if facts.get("forced_algorithm_accepted"):
                return "weak"
        else:
            # 3DES and HMAC-MD5-96 are deprecated for IMS IPsec in current 3GPP releases.
            deprecated = facts["xfrm_ealg"] in {"des3_ede", "des-ede3-cbc", "cbc(des3_ede)"} or facts["xfrm_alg"] in {"hmac(md5)", "hmac-md5-96"}
            deprecated = deprecated or facts["ealg_in_2nd_register"] == "des-ede3-cbc" or facts["alg_in_2nd_register"] == "hmac-md5-96"
            if facts["xfrm_sa_present"] and facts["second_register_seen"] and deprecated:
                return "weak"
        # The network asked for ealg=null and the UE registered over a null-encryption SA:
        # allowed by TS 33.203, but SIP signalling is then integrity-protected only, which is
        # a policy weakness (DW1). A null SA the case did not ask for is the run's own
        # baseline, not this probe's result.
        asked_for_null = "null" in {facts.get("forced_ealg"), facts.get("preferred_ealg")}
        registered = facts["xfrm_sa_present"] and (facts["has_200_ok"] or facts["second_register_seen"])
        null_sa = facts["xfrm_ealg"] in {"cipher_null", "ecb(cipher_null)"} or facts["ealg_in_2nd_register"] == "null"
        return "weak" if asked_for_null and registered and null_sa else "safe"
    if scope == "early_200":
        # An SMS accepted after the UE abandoned the unauthenticated registration was delivered
        # over its next, authenticated one (the default-port case), not through the bypass.
        vulnerable = (facts["message_delivered"] and not facts.get("bypass_abandoned_before_message")) or (
            not facts["second_register_seen"] and facts["first_register_final_response"] == 200
            and facts["registered_state_traffic_after_200"]
        )
        return "vulnerable" if vulnerable else "safe"
    if scope == "sms":
        return "vulnerable" if facts["message_delivered"] else "safe"
    if scope == "digest":
        altered = facts["auth_algo_in_2nd_register"] not in (None, "AKAv1-MD5", "AKAv2-MD5")
        if not (facts["second_register_seen"] and altered):
            return "safe"
        # The UE answered SIP Digest in place of IMS-AKA. Without ESP that is an unprotected
        # second REGISTER (DV4); over the negotiated SA only the authentication is weakened.
        return "weak" if facts["second_register_over_esp"] else "vulnerable"
    return "safe"
