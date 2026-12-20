#!/usr/bin/env python3
"""Turn a captured IMS registration into a carrier profile (docs/requirements.md 4.4).

usage: python3 sipue/make_profile.py <trace.pcap> <carrier> [--out <dir>] [--esp-sa <xfrm dump>]

Reads the unmodified 1st REGISTER / 401 / 2nd REGISTER a commercial UE sent on <carrier>, and writes
profiles/<carrier>/{first.tpl,second.tpl,vars.yaml}. Only values it can identify become ${variables}; everything else
stays as the phone wrote it, so no carrier difference is guessed. Each template is then rendered with the values taken
from the trace and compared with the recorded bytes, and the script fails if they differ.

The 2nd REGISTER is ESP-protected on most networks. A capture taken on the phone's network interface therefore shows
it as ESP and only first.tpl can be written; use a trace logged above IPsec (a modem/IMS SIP log exported to pcap), or
pass --esp-sa with an `ip xfrm state` dump of that registration so tshark can decrypt it.
"""
import argparse, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from sipue.sip import header, header_all, params, parse, render  # noqa: E402

FIELDS = ["frame.number", "udp.payload"]

# what `ip xfrm state` calls an algorithm -> what Wireshark's esp_sa table calls it
ESP_ALGS = {"hmac(sha1)": "HMAC-SHA-1-96 [RFC2404]", "hmac(md5)": "HMAC-MD5-96 [RFC2403]",
            "cbc(aes)": "AES-CBC [RFC3602]", "ecb(cipher_null)": "NULL", "cipher_null": "NULL"}


def esp_sas(path):
    """tshark options that decrypt the SAs of an `ip xfrm state` dump, so an ESP-protected 2nd REGISTER can be read.
    The dump has to be taken while the registration is up; the keys are gone once the SAs are."""
    opts, sa = [], {}

    def alg(name):
        if name not in ESP_ALGS:
            sys.exit(f"{path}: cannot tell tshark about the ESP algorithm {name}")
        return ESP_ALGS[name]

    def flush():
        if "spi" in sa:                      # set by `proto esp`; other protocols in the dump are not ours to decrypt
            for key in ("enc", "auth"):
                if key not in sa:
                    sys.exit(f"{path}: the SA {sa['src']} -> {sa['dst']} spi {sa['spi']} has no {key} key")
            fields = ("IPv6" if ":" in sa["src"] else "IPv4", sa["src"], sa["dst"], sa["spi"]) + sa["enc"] + sa["auth"]
            opts.extend(["-o", "uat:esp_sa:" + ",".join(f'"{f}"' for f in fields)])
        sa.clear()

    for line in open(path):
        f = line.split()
        if f[:1] == ["src"]:                 # `sel src ... dst ...` starts with sel, so it does not match
            flush()
            sa.update(src=f[1], dst=f[3])
        elif f[:2] == ["proto", "esp"]:
            sa["spi"] = f[3]
        elif f[:1] in (["auth"], ["auth-trunc"]):
            sa["auth"] = (alg(f[1]), f[2])
        elif f[:1] == ["enc"]:
            sa["enc"] = (alg(f[1]), f[2])
    flush()
    if not opts:
        sys.exit(f"{path}: no ESP SA; expected the output of `ip xfrm state`")
    # the IMS integrity key is 128 bits where HMAC-SHA-1-96 wants 160, so the ICV check would fail; tshark only has to
    # strip the ICV, not verify it
    return opts + ["-o", "esp.enable_encryption_decode:TRUE", "-o", "esp.enable_authentication_check:FALSE"]


def sip_messages(pcap, sa_opts=()):
    """[(frame number, payload bytes)] for every UDP SIP message tshark can see, in capture order."""
    out = subprocess.run(["tshark", "-r", pcap, *sa_opts, "-Y", "sip && udp", "-T", "fields", "-E", "separator=|"]
                         + [a for f in FIELDS for a in ("-e", f)], capture_output=True, text=True)
    if out.returncode:
        sys.exit(f"tshark failed on {pcap}: {out.stderr.strip()[:200]}")
    msgs = []
    for line in out.stdout.splitlines():
        number, _, payload = line.partition("|")
        for chunk in payload.split(","):          # one datagram can hold several payload fields
            if chunk:
                msgs.append((int(number), bytes.fromhex(chunk.replace(":", ""))))
    return msgs


def unprotected_port(pcap, frame, sa_opts=()):
    """The P-CSCF port the UE sent its 1st REGISTER to. 5060 is the usual one but not what every network uses
    (some answer on 5080), so it is read from the trace instead of assumed."""
    out = subprocess.run(["tshark", "-r", pcap, *sa_opts, "-Y", f"frame.number == {frame}", "-T", "fields",
                          "-e", "udp.dstport"], capture_output=True, text=True)
    # a diag capture wraps the packet in another UDP header, so the innermost port is the last one
    ports = [p for p in out.stdout.strip().split(",") if p.isdigit()]
    if not ports:
        sys.exit(f"{pcap}: frame {frame} has no UDP destination port to read the P-CSCF port from")
    return ports[-1]


def summary(items):
    """(has a 2xx, offers sec-agree, kinds present) for one Call-ID group."""
    kinds = {classify(m)[0] for _, _, m in items}
    ok = any(m["status"] and 200 <= m["status"] < 300 for _, _, m in items)
    sec = any(classify(m)[0] == "first" and header(m, "security-client") for _, _, m in items)
    return ok, sec, kinds


def registration(msgs):
    """The (1st REGISTER, 401, 2nd REGISTER, final response) of one registration; later elements may be None.
    The pick is a registration that both offered sec-agree and ended in a 2xx; on a tie, the first in the capture."""
    groups = {}
    for number, raw in msgs:
        msg = parse(raw)
        cid = header(msg, "call-id")
        if cid:
            groups.setdefault(cid, []).append((number, raw, msg))
    def rank(items):
        ok, sec, kinds = summary(items)
        return (ok and sec, ok, sec, "second" in kinds, "challenge" in kinds, len(items))
    if not groups:
        sys.exit("no SIP over UDP in the capture")
    cid, best = max(groups.items(), key=lambda kv: rank(kv[1]))
    ok, sec, _ = summary(best)
    if len(groups) > 1:
        print(f"{len(groups)} registrations in the capture; using Call-ID {cid} "
              f"({'2xx' if ok else 'no 2xx'}, {'sec-agree' if sec else 'no sec-agree'})")
    found = {}
    for number, raw, msg in best:
        kind, _ = classify(msg)
        found.setdefault(kind, (number, raw, msg))
    return [found.get(k) for k in ("first", "challenge", "second", "final")]


def classify(msg):
    """(kind, why): first/second REGISTER, the 401 challenge, the final response, or other."""
    if msg["status"] is None:
        if not msg["start"].startswith("REGISTER "):
            return "other", "not a REGISTER"
        auth = params(header(msg, "authorization") or "")
        return ("second", "Authorization carries a response") if auth.get("response") else ("first", "no response yet")
    if msg["status"] == 401:
        return "challenge", "401"
    return ("final", str(msg["status"])) if msg["status"] >= 200 else ("other", "provisional")


def value(pattern, text, what):
    m = re.search(pattern, text or "")
    if not m:
        sys.exit(f"cannot find {what} in: {(text or '')[:120]}")
    return m.group(1)


def branch_parts(via):
    """(fixed prefix, random tail) of a Via branch: the last long hex run is the per-transaction part."""
    branch = value(r"branch=([^;,\s]+)", via, "the Via branch")
    runs = list(re.finditer(r"[0-9a-fA-F]{8,}", branch))
    if runs:
        return branch[:runs[-1].start()], runs[-1].group(0)
    return "z9hG4bK", branch[len("z9hG4bK"):] if branch.startswith("z9hG4bK") else branch


def templatise(raw, pairs):
    """Replace each (regex, replacement) once, longest literals first; the caller checks the round trip."""
    text = raw.decode("utf-8", "replace")
    for pattern, repl in pairs:
        text = re.sub(pattern, repl.replace("\\", "\\\\"), text)
    return text.replace("\r\n", "\n")


def main():
    ap = argparse.ArgumentParser(prog="make_profile.py")
    ap.add_argument("pcap")
    ap.add_argument("carrier")
    ap.add_argument("--out", help="default profiles/<carrier>")
    ap.add_argument("--esp-sa", metavar="FILE",
                    help="`ip xfrm state` dump of that registration; its keys decrypt the ESP 2nd REGISTER")
    args = ap.parse_args()
    out = args.out or os.path.join(HERE, "profiles", args.carrier)

    sa_opts = esp_sas(args.esp_sa) if args.esp_sa else ()
    first, challenge, second, final = registration(sip_messages(args.pcap, sa_opts))
    if not first:
        sys.exit("no unauthenticated REGISTER in the capture")
    print(f"frames: 1st {first[0]}, 401 {challenge[0] if challenge else '-'}, "
          f"2nd {second[0] if second else '-'}, final {final[0] if final else '-'}")
    f_raw, f_msg = first[1], first[2]

    via1 = header(f_msg, "via")
    # as written: bracketed for IPv6, bare for IPv4. A bare [0-9a-fA-F:.]+ would swallow ":5060" on IPv4.
    ue_host = value(r"SIP/2\.0/\w+ (\[[0-9a-fA-F:]+\]|[0-9]+(?:\.[0-9]+){3})", via1, "the UE address in Via")
    ue_ip = ue_host.strip("[]")
    ue_port = value(re.escape(ue_host) + r":(\d+)", via1, "the UE port in Via")
    sc = header(f_msg, "security-client")
    client = params(sc or "")
    impu = value(r"<(sips?:[^>]+)>", header(f_msg, "to"), "the IMPU in To")
    auth1 = header(f_msg, "authorization")
    vals = {
        "domain": value(r"^REGISTER sips?:(\S+) ", f_msg["start"], "the domain in the Request-URI"),
        "ue_ip": ue_ip, "ue_host": ue_host, "ue_port": ue_port, "impu": impu,
        "impu_user": value(r"^sips?:([^@]+)@", impu, "the IMPU user part"),
        "impi": value(r'username="([^"]*)"', auth1, "the IMPI in Authorization") if auth1 else "",
        "expires": header(f_msg, "expires") or "",
        "pcscf_port": unprotected_port(args.pcap, first[0], sa_opts),
        "from_tag": value(r"tag=([^;,\s]+)", header(f_msg, "from"), "the From tag"),
    }
    imei = re.search(r"urn:gsma:imei:([0-9-]+)", header(f_msg, "contact") or "")
    vals["imei_urn"] = imei.group(1) if imei else ""
    for name, key in (("spi_c", "spi-c"), ("spi_s", "spi-s"), ("port_c", "port-c"), ("port_s", "port-s")):
        vals[name] = client.get(key, "")
    call_id = header(f_msg, "call-id")
    cid_local, _, cid_host = call_id.rpartition("@")
    vals["callid_hex"] = cid_local if cid_host == ue_ip else call_id

    # order matters: the longest and most specific literals go first
    def common(message_vals):
        pairs = []
        if message_vals.get("security_client") is not None:
            pairs.append((re.escape(message_vals["security_client"]), "${security_client}"))
        if message_vals.get("security_verify") is not None:
            pairs.append((re.escape(message_vals["security_verify"]), "${security_verify}"))
        pairs += [(re.escape(vals["impu"]), "${impu}")]
        if vals["impi"]:
            pairs.append((r'username="' + re.escape(vals["impi"]) + '"', 'username="${impi}"'))
        if vals["imei_urn"]:
            pairs.append((r"urn:gsma:imei:" + re.escape(vals["imei_urn"]), "urn:gsma:imei:${imei_urn}"))
        # callid_hex is the whole Call-ID unless its host part is the UE's; cid_local alone would be an empty
        # pattern for a Call-ID written without "@host", and re.sub inserts an empty match between every character
        pairs.append((re.escape(vals["callid_hex"]) + ("@" + re.escape(ue_ip) if cid_host == ue_ip else ""),
                      "${callid_hex}" + ("@${ue_ip}" if cid_host == ue_ip else "")))
        pairs.append((r"(?<=;tag=)" + re.escape(vals["from_tag"]), "${from_tag}"))
        for name, key in (("spi_c", "spi-c"), ("spi_s", "spi-s"), ("port_c", "port-c"), ("port_s", "port-s")):
            if vals[name]:
                pairs.append((rf"(?<={key}=){re.escape(vals[name])}\b", "${" + name + "}"))
        if vals["expires"]:
            pairs.append((r"(?m)^Expires:\s*" + re.escape(vals["expires"]) + r"\s*$", "Expires: ${expires}"))
        if message_vals["port_var"]:
            pairs.append((re.escape(ue_host) + r":" + re.escape(message_vals["via_port"]),
                          "${ue_host}:${" + message_vals["port_var"] + "}"))
        pairs.append((re.escape(ue_host), "${ue_host}"))
        pairs.append((re.escape(ue_ip), "${ue_ip}"))
        prefix, tail = message_vals["branch"]
        pairs.append((r"(?<=branch=)" + re.escape(prefix + tail), prefix + "${branch_hex}"))
        pairs.append((re.escape(vals["impu_user"]) + "(?=@)", "${impu_user}"))
        pairs.append((re.escape(vals["domain"]), "${domain}"))   # after the identities, which embed it
        return pairs

    written, report = [], []
    # the 1st keeps its Security-Client literal, with ${spi_*}/${port_*} inside; only the 2nd repeats it whole
    f_vars = {"via_port": ue_port, "port_var": "ue_port", "branch": branch_parts(via1)}
    tpl1 = templatise(f_raw, common(f_vars))
    render_vals = dict(vals, branch_hex=f_vars["branch"][1])
    check(tpl1, render_vals, f_raw, "first.tpl")
    written.append(("first.tpl", tpl1))

    if second and challenge:
        s_raw, s_msg = second[1], second[2]
        via2 = header(s_msg, "via")
        auth2 = header(s_msg, "authorization")
        ss = ", ".join(header_all(challenge[2], "security-server")) or None
        # which port the phone put in the 2nd Via is a carrier difference: some keep 5060, others move to port-s
        via2_port = value(re.escape(ue_host) + r":(\d+)", via2, "the UE port in the 2nd Via")
        port_var = next((n for n in ("port_s", "port_c", "ue_port") if vals.get(n) == via2_port), None)
        if port_var is None:
            report.append(f"NOTE the 2nd REGISTER's Via port {via2_port} is neither a Security-Client port nor the "
                          f"1st REGISTER's, so it stays literal in second.tpl")
        s_vars = {"via_port": via2_port, "port_var": port_var,
                  "branch": branch_parts(via2), "security_client": header(s_msg, "security-client"),
                  "security_verify": header(s_msg, "security-verify")}
        a2 = {k: value(rf'{k}="([^"]*)"', auth2, f"{k} in the 2nd Authorization")
              for k in ("realm", "nonce", "response")}
        a2["algorithm"] = value(r"algorithm=([\w-]+)", auth2, "the Authorization algorithm")
        pairs = [(rf'(?<={k}="){re.escape(v)}(?=")', "${" + k + "}") for k, v in a2.items() if k != "algorithm"]
        pairs.append((r"(?<=algorithm=)" + re.escape(a2["algorithm"]) + r"\b", "${algorithm}"))
        tpl2 = templatise(s_raw, pairs + common(s_vars))
        check(tpl2, dict(render_vals, **a2, branch_hex=s_vars["branch"][1],
                         security_client=s_vars["security_client"] or "",
                         security_verify=s_vars["security_verify"] or ""), s_raw, "second.tpl")
        written.append(("second.tpl", tpl2))
        if s_vars["security_verify"] and ss and s_vars["security_verify"] != ss:
            report.append(f"NOTE Security-Verify is not the 401's Security-Server verbatim:\n"
                          f"     sent     {s_vars['security_verify']}\n     received {ss}")
    else:
        report.append("WARNING no 2nd REGISTER in the capture (ESP? pass --esp-sa with an `ip xfrm state` dump "
                      "of that registration), so second.tpl was not written; the profile is incomplete")

    os.makedirs(out, exist_ok=True)
    for name, text in written:
        open(os.path.join(out, name), "w").write(text)
    open(os.path.join(out, "vars.yaml"), "w").write(vars_yaml(args, vals, first, second))
    print(f"wrote {out}/" + ", ".join(n for n, _ in written) + ", vars.yaml")
    leftovers(written, vals, report)
    for line in report:
        print(line)


def check(template, values, expected, name):
    got = render(template, values)
    if got != expected:
        for a, b in zip(got.split(b"\r\n"), expected.split(b"\r\n")):
            if a != b:
                sys.exit(f"{name} does not reproduce the capture\n  rendered: {a[:120]}\n  recorded: {b[:120]}")
        sys.exit(f"{name} does not reproduce the capture ({len(got)} vs {len(expected)} bytes)")


def leftovers(written, vals, report):
    """Warn when an identity or address survived templating: it would be sent as the captured phone's."""
    risky = {k: vals[k] for k in ("ue_ip", "impu", "impi", "impu_user", "imei_urn", "from_tag") if vals[k]}
    for name, text in written:
        for key, literal in risky.items():
            if literal in text:
                report.append(f"WARNING {name} still contains the captured {key} ({literal[:40]}); "
                              f"check it is not sent as-is")


def imei15(urn):
    """The IMEI for ue.conf from a +sip.instance URN: its TAC-SNR plus a Luhn check digit. The URN's own last digit is
    a spare the phone writes as 0, so taking it would give an IMEI that fails the check."""
    d = [int(c) for c in urn if c.isdigit()][:14]
    if len(d) < 14:
        return "".join(str(x) for x in d)
    return "".join(str(x) for x in d) + str(-sum(sum(divmod(x * 2, 10)) if i % 2 else x for i, x in enumerate(d)) % 10)


def vars_yaml(args, vals, first, second):
    return (f"# {args.carrier} registration profile for first.tpl / second.tpl.\n"
            f"# Generated by sipue/make_profile.py from {os.path.basename(args.pcap)} "
            f"(1st REGISTER frame {first[0]}, 2nd {second[0] if second else '-'}).\n"
            f"# The trace holds real identities and stays outside the repository.\n"
            f"# IMPI, IMPU and the home domain come from the SIM's ISIM (sipue.sim); domain below is the fallback.\n"
            f'domain: "{vals["domain"]}"\n'
            f'imei: "{imei15(vals["imei_urn"])}"   # must equal [usim] imei in ue.conf '''
            f'(sent as IMEISV in NAS); +sip.instance uses TAC-SNR-0\n'
            f'ue_port: {vals["ue_port"]}             # unprotected UE port of the 1st REGISTER\n'
            f'pcscf_port: {vals["pcscf_port"]}          # unprotected P-CSCF port, as the trace used it\n'
            f'expires: {vals["expires"] or 600000}           # a case overrides it with vars (0 = deregister)\n')


if __name__ == "__main__":
    main()
