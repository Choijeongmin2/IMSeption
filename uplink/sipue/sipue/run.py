"""Run one SIP-over-srsUE case (docs/requirements.md 4.3-4.9). Runs as root inside the UE netns.

A case is the carrier profile's registration with per-step vars, ops and transport (4.6); campaigns, repeat and
`pcscf: all` are step 5.
"""
import base64
import fcntl
import json
import os
import random
import select
import shutil
import signal
import socket
import subprocess
import time

import yaml

from . import sim, sip, xfrm
from .evidence import Evidence, classify, next_dir, sanitize, ue_log_slice, utcnow

DEV = "tun_srsue"
RND = random.SystemRandom()
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CONFIG = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.yaml")
CONFIG_KEYS = {"aka", "out", "run_dir", "netns", "gap", "vars", "pcscf", "profile"}
OPS = {"del": ("header",), "set": ("header", "value"), "add": ("header", "value"), "param": ("header", "name"),
       "regex": ("pattern", "value")}
TRANSPORT = {"first": {"src": "default", "dst": "default", "esp": False},
             "second": {"src": "protected", "dst": "protected", "esp": True}}
# RFC 3261 non-INVITE timers, in seconds: retransmission base and its cap, and when the transaction gives up.
# LINGER keeps the sockets open after the final response so a late packet is recorded here, not in the next case (R5).
T1, T2, TIMER_F, LINGER = 0.5, 4.0, 32.0, 2.0


def hexid(n):
    return "".join(RND.choice("0123456789abcdef") for _ in range(n))


def load_config(path=CONFIG):
    """Defaults for the CLI and run_cases.sh; a flag always wins. An unknown key is rejected rather than ignored, so
    a typo does not silently leave a setting at its built-in default. A commented-out or absent key is simply absent."""
    cfg = (yaml.safe_load(open(path)) or {}) if os.path.exists(path) else {}
    if not isinstance(cfg, dict):
        raise ValueError(f"{path}: expected a mapping of settings")
    unknown = sorted(set(cfg) - CONFIG_KEYS)
    if unknown:
        raise ValueError(f"{path}: unknown setting(s) {unknown}; known: {sorted(CONFIG_KEYS)}")
    paths = ("aka", "out", "run_dir", "vars")
    # A relative path is the repository's own, so the shipped default works from any clone -- and under sudo, where
    # `~` would expand to /root. os.path.join keeps an absolute path (or an expanded `~`) as it is.
    return {k: os.path.join(REPO, os.path.expanduser(v)) if k in paths and isinstance(v, str) else v
            for k, v in cfg.items() if v is not None}


def load_case(path, vars_file=None):
    """Case with defaults filled in; vars_file overlays vars kept outside the repository (subscriber B of UV3)."""
    case = yaml.safe_load(open(path))
    if vars_file:
        case.setdefault("vars", {}).update(yaml.safe_load(open(vars_file)) or {})
    for key, v in case.get("vars", {}).items():
        if v is None:  # a case marks a value that must come from --vars with null
            raise ValueError(f"{path}: vars.{key} needs a value (--vars <file>)")
        if isinstance(v, bool) or not isinstance(v, (str, int)):
            raise ValueError(f"{path}: vars.{key} must be a string or an integer, not {v!r}")
    if case.get("stop_after") not in (None, "first"):
        raise ValueError(f"{path}: stop_after can only be first")
    for step in ("first", "second"):
        spec = case.setdefault(step, {})
        kept = []
        for op in spec.setdefault("ops", []):
            if op.get("op") not in OPS or any(k not in op for k in OPS[op["op"]]):
                raise ValueError(f"{path}: {step} op {op}: one of {sorted(OPS)} with its fields")
            for k in ("header", "name", "pattern", "value"):
                if k in op and not isinstance(op[k], str):
                    raise ValueError(f"{path}: quote {step} op {k} (YAML read it as {op[k]!r})")
            # `when: <var>` leaves the op out unless that var is on, so one case file can be a grid of combinations
            # (U1-secagree-grid). The var must be one of the case's own, or a typo would silently keep the op.
            if "when" in op:
                if op["when"] not in case.get("vars", {}):
                    raise ValueError(f"{path}: {step} op when: '{op['when']}' is not one of this case's vars")
                if str(case["vars"][op["when"]]).strip().lower() in ("", "0", "off", "no", "false"):
                    continue
            kept.append(op)
        spec["ops"] = kept
        t = spec["transport"] = dict(TRANSPORT[step], **spec.get("transport", {}))
        dst_ok = t["dst"] in ("default", "protected") or type(t["dst"]) is int and 0 < t["dst"] < 65536
        if set(t) != {"src", "dst", "esp"} or t["src"] not in ("default", "protected") or not dst_ok \
                or not isinstance(t["esp"], bool):
            raise ValueError(f"{path}: {step} transport {t}: src default|protected, dst default|protected|<port>, "
                             "esp true|false")
    return case


def netns_lock():
    """One runner per network namespace (R5): every runner flushes the namespace's XFRM state. None if taken."""
    fd = os.open(f"/run/lock/sipue-net-{os.stat('/proc/self/ns/net').st_ino}.lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BlockingIOError:
        os.close(fd)
        return None


def ue_addresses():
    """Usable source addresses: IPv4 or non-tentative global IPv6 on the UE TUN (the gw link-local one is not)."""
    out = subprocess.run(["ip", "-o", "addr", "show", "dev", DEV, "scope", "global", "-tentative"],
                         capture_output=True, text=True).stdout
    return [line.split()[3].split("/")[0] for line in out.splitlines()]


def console_pcscfs(console):
    """P-CSCF lines after the last attach in srsUE's console capture (flushed per line, unlike ue.log)."""
    lines = open(console, errors="replace").read().splitlines() if os.path.exists(console) else []
    starts = [i for i, line in enumerate(lines) if "Network attach successful" in line]
    return [line.split()[-1] for line in lines[starts[-1] + 1:] if line.startswith("P-CSCF: ")] if starts else []


def family(pcscfs, ue):
    """The P-CSCFs the UE's single address can reach, in the order srsUE printed them."""
    return [p for p in pcscfs if (":" in p) == (":" in ue)]


def usable_pcscfs(run_dir):
    """Same list, read from the console capture; empty when the UE has no single usable address."""
    addrs = ue_addresses()
    return family(console_pcscfs(os.path.join(run_dir, "srsue.out")), addrs[0]) if len(addrs) == 1 else []


def select_pcscf(pcscfs, ue, want):
    """The P-CSCF a case targets, or None: an address, or a 1-based index into the family ("first" = "1"). One runner
    targets exactly one; "all" is run_cases.sh looping over the indices (requirements 4.7, 4.8)."""
    group = family(pcscfs, ue)
    want = "1" if want == "first" else str(want)
    if want.isdigit():
        return group[int(want) - 1] if 0 < int(want) <= len(group) else None
    return want if want in group else None


def precondition(case, run_dir):
    """(ue, pcscf, None) or (None, None, reason) per docs/requirements.md 4.3."""
    if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        return None, None, "running in the host network namespace (the runner flushes all XFRM state)"
    addrs, pcscfs = ue_addresses(), console_pcscfs(os.path.join(run_dir, "srsue.out"))
    if len(addrs) != 1 or not pcscfs:
        return None, None, f"UE addresses {addrs}, P-CSCFs {pcscfs}"
    ue = addrs[0]
    want = case.get("pcscf", "first")
    if want == "all":
        return None, None, "pcscf: all is for run_cases.sh --pcscf all; one runner targets one P-CSCF"
    pcscf = select_pcscf(pcscfs, ue, want)
    if pcscf is None:
        return None, None, f"no P-CSCF '{want}' of the UE address family in {pcscfs}"
    route = subprocess.run(["ip", "route", "get", pcscf], capture_output=True, text=True).stdout
    if f"dev {DEV}" not in route or f"src {ue}" not in route:
        return None, None, f"route to {pcscf} does not leave {DEV} from {ue}: {route.strip()}"
    return ue, pcscf, None


def numbers_problem(mech):
    """Why a mechanism's SPIs/ports cannot key an SA (None if they can): SPI 0-255 is reserved (RFC 4303)."""
    vals = [mech.get(k, "") for k in ("spi-c", "spi-s", "port-c", "port-s")]
    if not all(v.isdigit() for v in vals):
        return "missing or non-numeric spi/port"
    if not all(256 <= int(v) < 2 ** 32 for v in vals[:2]) or not all(0 < int(v) < 65536 for v in vals[2:]):
        return "spi/port out of range"
    return None


def sa_problem(client, server):
    """Why no SA can be built from the Security-Client actually sent and the Security-Server received (None if it can).
    Unsupported values are not swapped for others (docs/requirements.md 4.5)."""
    if client is None or server is None:
        return "no ipsec-3gpp Security-Client sent" if client is None else "no ipsec-3gpp Security-Server"
    if server.get("alg") not in xfrm.AUTH or server.get("ealg", "null") not in xfrm.ENC:
        return f"unsupported alg/ealg {server.get('alg')}/{server.get('ealg', 'null')}"
    return numbers_problem(client) or numbers_problem(server)


def aka_nonce(challenge):
    """RAND||AUTN from an IMS-AKA nonce (RFC 3310), or None when it is absent or not base64 of at least 32 bytes."""
    try:
        nonce = base64.b64decode(challenge.get("nonce", ""), validate=True)
    except ValueError:
        return None
    return nonce if len(nonce) >= 32 else None


def identity(aka_bin, ident=None):
    """The UE's IMS identities: what the ISIM holds, or, when the ISIM is empty, what TS 23.003 13.2-13.4 derives from
    the IMSI and home PLMN that `ims_aka --info` reads (docs/requirements.md 4.4) -- the MNC padded to the three digits
    the domain name uses. b0_loopback.sh asks for the same value, so the fake P-CSCF expects the identity we send."""
    ident = sim.read_identity() if ident is None else ident
    if ident["impi"]:
        return dict(ident, derived=False)
    out = subprocess.run([aka_bin, "--info"], capture_output=True, text=True, timeout=60)
    info = json.loads(out.stdout) if out.stdout.strip() else {}
    if (info.get("result") != "ok" or not info.get("imsi", "").isdigit()
            or len(info.get("mcc", "")) != 3 or len(info.get("mnc", "")) not in (2, 3)):
        return dict(ident, derived=False)   # a wrong split would be another subscriber's identity, so do not guess
    domain = f"ims.mnc{info['mnc']:0>3}.mcc{info['mcc']}.3gppnetwork.org"
    return dict(ident, derived=True, domain=domain, impi=f"{info['imsi']}@{domain}",
                impu=[f"sip:{info['imsi']}@{domain}"])


def route(t, socks, pvars, server, sa_ok):
    """(socket, P-CSCF port, out SPI or None) for a step's transport, or None when it needs what the negotiation did
    not give; the step is then not sent rather than sent in plaintext (docs/requirements.md 4.6)."""
    sock = socks[0] if t["src"] == "default" else socks[1]
    if t["dst"] == "protected" and not (server and server.get("port-s", "").isdigit()):
        return None
    port = int({"default": pvars["pcscf_port"], "protected": server and server["port-s"]}.get(t["dst"], t["dst"]))
    if not t["esp"]:
        return sock, port, None
    if not sa_ok:
        return None
    return sock, port, int(server["spi-c"] if port == int(server["port-c"]) else server["spi-s"])


def header_refs(prefix, msg):
    """${<prefix>.<header>} for ops values: the first value of each header, '-' written as '_'."""
    refs = {}
    for name, value in msg["headers"]:
        refs.setdefault(f"{prefix}.{name.replace('-', '_')}", value)
    return refs


def udp(ip, port):
    s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, int(port)))
    return s


def transact(ev, step, sock, dst, data, socks):
    """Send and retransmit unchanged (RFC 3261 non-INVITE timers E/F) until a final response of this transaction.
    Returns (final message or None, local port, retransmissions, epoch of the final response)."""
    sent = sip.parse(data)
    call_id, cseq = sip.header(sent, "call-id"), sip.header(sent, "cseq")
    branch = sip.params(sip.header(sent, "via") or "").get("branch")
    now = time.monotonic()
    deadline, interval, next_tx, retransmits = now + TIMER_F, T1, now, -1
    while time.monotonic() < deadline:
        if time.monotonic() >= next_tx:
            sock.sendto(data, dst)
            retransmits += 1
            ev.sip(dir="tx", step=step, local=sock.getsockname()[1], remote=list(dst), retransmit=retransmits > 0,
                   text=data.decode("utf-8", "replace"), raw=data)
            next_tx = time.monotonic() + interval
            interval = min(interval * 2, T2)
        wait = max(0.0, min(deadline, next_tx) - time.monotonic())
        for s in select.select(socks, [], [], wait)[0]:
            pkt, addr = s.recvfrom(65535)
            msg = sip.parse(pkt)
            mine = msg["status"] is not None and sip.matches(msg, call_id, cseq, branch)
            ev.sip(dir="rx", step=step if mine else None, match="step" if mine else "stray", local=s.getsockname()[1],
                   remote=list(addr[:2]), text=msg["text"], raw=pkt)
            if mine and msg["status"] >= 200:
                return msg, s.getsockname()[1], max(retransmits, 0), time.time()
            if mine:  # provisional: keep retransmitting every T2 until the final response (Timer E)
                interval = T2
                next_tx = time.monotonic() + interval
    return None, None, max(retransmits, 0), time.time()


def linger(ev, socks):
    """Keep receiving after the final response so a late or stray packet is recorded here instead of landing in the
    next case (R5)."""
    end = time.monotonic() + LINGER
    while time.monotonic() < end:
        for s in select.select(socks, [], [], max(0.0, end - time.monotonic()))[0]:
            pkt, addr = s.recvfrom(65535)
            ev.sip(dir="rx", step=None, match="late", local=s.getsockname()[1], remote=list(addr[:2]),
                   text=pkt.decode("utf-8", "replace"), raw=pkt)


def counters():
    """{spi: packets}, or None when the XFRM listing fails."""
    try:
        return xfrm.sa_packets(xfrm.snapshot())
    except (OSError, subprocess.CalledProcessError):
        return None


def delta(before, after, spis):
    """Packet delta summed over SPIs; None unless both listings exist and contain every SPI."""
    if before is None or after is None or any(s not in before or s not in after for s in spis):
        return None
    return sum(after[s] - before[s] for s in spis)


def note_registration(path, case_id, step, expires, response, impu):
    """Keep what the network may still hold. A 200 to Expires 0 is recorded as an attempt, never as proof that the
    earlier binding is gone."""
    reg = json.load(open(path)) if os.path.exists(path) else {}
    entry = {"time": utcnow(), "case": case_id, "step": step}
    if int(expires) == 0:
        reg.setdefault("deregistration_attempts", []).append(entry)
    else:
        reg["registered"] = dict(entry, impu=impu, contact=sip.header(response, "contact"))
    with open(path, "w") as f:
        json.dump(reg, f, indent=1)


def note_session(path, meta, case_dir):
    """One file per session under the carrier directory: what this attach looked like and what ran in it. Each runner
    appends its own case; the netns lock keeps the read-modify-write serialised."""
    doc = json.load(open(path)) if os.path.exists(path) else {}
    doc.setdefault("profile", meta.get("profile"))
    doc.setdefault("started", meta["start"])
    doc.setdefault("git", meta["git"])
    doc["ue"] = meta.get("ue", doc.get("ue"))
    doc["pcscfs"] = meta.get("pcscfs") or doc.get("pcscfs", [])
    doc.setdefault("cases", []).append({"case": meta["case"], "dir": case_dir, "pcscf": meta.get("pcscf"),
                                        "time": meta["start"]})
    with open(path, "w") as f:
        json.dump(doc, f, indent=1, default=str)


def git_revision():
    # --no-optional-locks: the runner is root, and a plain `git status` refreshes .git/index, leaving it root-owned
    git = ["git", "-C", REPO, "-c", "safe.directory=*", "--no-optional-locks"]
    rev = subprocess.run(git + ["rev-parse", "HEAD"], capture_output=True, text=True)
    dirty = subprocess.run(git + ["status", "--porcelain"], capture_output=True, text=True)
    return {"head": rev.stdout.strip(), "dirty": bool(dirty.stdout.strip())}


def safe_root(path):
    """Evidence root must be ours and not a symlink (root writes there)."""
    os.makedirs(path, mode=0o700, exist_ok=True)
    st = os.lstat(path)
    return not os.path.islink(path) and st.st_uid == os.geteuid()


def run(case_path, aka_bin, out_root, run_dir, vars_file=None, pcscf_want=None, profile_name=None, session=None):
    os.umask(0o077)
    case = load_case(case_path, vars_file)
    if pcscf_want:
        case["pcscf"] = pcscf_want
    # a case says what to test, not which carrier; the profile comes from --profile or config.yaml
    case["profile"] = profile_name or case.get("profile")
    if not case["profile"]:
        print("no carrier profile: pass --profile <name>, or set profile: in sipue/config.yaml")
        return 2
    profile = os.path.join(os.path.dirname(os.path.abspath(case_path)), "..", "profiles", case["profile"])
    pvars = yaml.safe_load(open(os.path.join(profile, "vars.yaml")))
    if not safe_root(out_root):
        print(f"refusing evidence root {out_root}: symlink or not owned by uid {os.geteuid()}")
        return 2
    lock = netns_lock()
    if lock is None:
        print("another sipue runner holds this network namespace")
        return 3
    # one session per campaign: <out>/<carrier>, then <carrier>2 ... run_cases.sh names it so every case shares one
    session_dir = os.path.join(out_root, session) if session else next_dir(out_root, case["profile"])
    os.makedirs(session_dir, mode=0o700, exist_ok=True)

    def stop(signum, frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGHUP, stop)
    facts, meta, secagree, cleanup = {}, {"case": case["id"], "start": utcnow(), "git": git_revision()}, \
        {"declared": {}, "installed": None, "actual": {}}, {}
    console = os.path.join(run_dir, "srsue.out")
    console_start = os.path.getsize(console) if os.path.exists(console) else 0
    ev, socks, stage, values, owns_xfrm = None, [], "precondition", {}, False
    try:
        pcscfs = console_pcscfs(console)  # every P-CSCF of this attach, so results can be compared per node (R1)
        ue, pcscf, reason = precondition(case, run_dir)
        if reason:
            ev = Evidence(session_dir, case["id"])
            facts["precondition"] = reason
            print(f"precondition failed: {reason}")
            return 2
        ident = identity(aka_bin)
        domain = ident["domain"] or pvars["domain"]
        impu = next((u for u in ident["impu"] if u.endswith("@" + domain)), None)
        if not (ident["impi"] and impu):
            ev = Evidence(session_dir, case["id"])
            facts["precondition"] = "no IMPI/IMPU: the ISIM holds none and `ims_aka --info` gave no usable IMSI"
            return 2
        facts["ids.derived"] = ident["derived"]

        stage = "setup"
        imei = str(pvars["imei"])
        port_s = RND.randrange(10000, 60000, 2)
        values = {"domain": domain, "ue_ip": ue, "ue_host": f"[{ue}]" if ":" in ue else ue, "ue_port": pvars["ue_port"],
                  "impu": impu, "impi": ident["impi"],
                  "imei_urn": f"{imei[:8]}-{imei[8:14]}-0", "from_tag": hexid(8), "callid_hex": hexid(24),
                  "spi_c": RND.randrange(0x1000, 0x7FFFFFFF), "spi_s": RND.randrange(0x1000, 0x7FFFFFFF),
                  "port_c": port_s + 1, "port_s": port_s, "expires": pvars["expires"]}
        values.update(case.get("vars", {}))  # case-level overrides (docs/requirements.md 4.6), e.g. expires: 0, UV3 ids
        values.setdefault("impu_user", values["impu"].split(":", 1)[1].split("@")[0])
        ev = Evidence(session_dir, case["id"], ue)
        shutil.copy(case_path, ev.path("case.yaml"))
        # registration state is per P-CSCF and outlives a session, so it is not inside one
        reg_dir = os.path.join(out_root, "registrations")
        os.makedirs(reg_dir, mode=0o700, exist_ok=True)
        last_reg = os.path.join(reg_dir, pcscf.replace(":", "_") + ".json")
        meta.update(ue=ue, pcscf=pcscf, ports={"c": values["port_c"], "s": values["port_s"]},
                    spis={"c": values["spi_c"], "s": values["spi_s"]}, srsue_console=console, vars_file=vars_file,
                    vars=case.get("vars", {}), pcscf_want=case.get("pcscf", "first"), pcscfs=pcscfs,
                    profile=case["profile"],
                    network_may_hold_registration=json.load(open(last_reg)) if os.path.exists(last_reg) else None)
        ev.text("xfrm_before.txt", xfrm.snapshot())
        owns_xfrm = True  # from here on the runner manages (and cleans up) this namespace's XFRM state
        xfrm.flush("state")
        xfrm.flush("policy")
        socks = [udp(ue, values["ue_port"]), udp(ue, values["port_c"]), udp(ue, values["port_s"])]
        ev.start_capture(DEV)

        stage = "first"
        first = sip.render(open(os.path.join(profile, "first.tpl")).read(), dict(values, branch_hex=hexid(16)))
        first = sip.apply_ops(first, case["first"]["ops"], values)
        first_msg = sip.parse(first)
        # every Security-Client line, as the 401's Security-Server lines are joined for Security-Verify
        sent_sc = ", ".join(sip.header_all(first_msg, "security-client")) or None
        secagree["declared"]["first.security_client"] = sent_sc
        path = route(case["first"]["transport"], socks, pvars, None, False)
        if path is None:
            facts.update({"first.status": "transport_unavailable", "stopped": "first transport needs an SA"})
            return 0
        r1, _, rtx, _ = transact(ev, "first", path[0], (pcscf, path[1]), first, socks)
        facts.update({"first.status": r1["status"] if r1 else "timeout", "first.retransmits": rtx,
                      "first.outcome": "timeout", "ids.from_sim": values["impi"] == ident["impi"] or
                      values["impu"] in ident["impu"]})
        if r1:
            www = sip.header(r1, "www-authenticate") or ""
            digest = www.lower().startswith("digest") and "nonce" in sip.params(www)
            facts["first.status_class"] = r1["status"] // 100
            facts["first.outcome"] = ("challenge" if digest else "other") if r1["status"] == 401 else \
                "accept" if r1["status"] < 300 else "reject" if r1["status"] >= 400 else "other"
            if r1["status"] == 200:
                note_registration(last_reg, case["id"], "first", values["expires"], r1, values["impu"])
        if not r1 or r1["status"] != 401:
            facts["stopped"] = "no 401 to the first REGISTER"
            linger(ev, socks)
            return 0

        stage = "challenge"
        www = sip.header(r1, "www-authenticate")
        challenge = sip.params(www or "")
        ss_values = sip.header_all(r1, "security-server")
        ss_raw = ", ".join(ss_values) if ss_values else None
        secagree["declared"]["401.security_server"] = ss_raw
        server, offered = sip.select_mechanism(ss_values, sent_sc)
        algorithm = challenge.get("algorithm", "MD5") if www else None  # RFC 2617 default, only for a real challenge
        nonce = aka_nonce(challenge)
        facts.update({"first.auth.algorithm": algorithm, "first.ss.present": server is not None,
                      "first.ss.valid": server is not None and "alg" in server and numbers_problem(server) is None,
                      "first.aka_challenge": bool(algorithm and algorithm.lower().startswith("akav") and nonce),
                      "first.ss.alg": server.get("alg") if server else None,
                      "first.ss.ealg": server.get("ealg") if server else None, "first.ss.offered": offered})
        if case.get("stop_after") == "first":
            facts["stopped"] = "stop_after: first"
            linger(ev, socks)
            return 0
        if "qop" in challenge or not facts["first.aka_challenge"]:
            facts["stopped"] = "no IMS-AKA challenge, or one with qop"  # shortcut: the profiles seen so far carry no qop
            return 0

        stage = "aka"
        aka = subprocess.run([aka_bin, "--rand", nonce[:16].hex(), "--autn", nonce[16:32].hex()],
                             capture_output=True, text=True, timeout=60)
        result = json.loads(aka.stdout) if aka.stdout.strip() else {"result": "error"}
        facts["aka.result"] = result["result"]
        if result["result"] != "ok":
            facts["stopped"] = "no AKA result"
            return 0
        res, ck, ik = (bytes.fromhex(result[k]) for k in ("res", "ck", "ik"))

        stage = "sa"
        client = next((p for m, p in sip.mechanisms(sent_sc or "") if m == "ipsec-3gpp"), None)
        problem = sa_problem(client, server)
        if problem is None:
            try:
                xfrm.apply(xfrm.sa_batch(ue, pcscf, client, server, ik, ck))
            except OSError:
                problem = "ip xfrm state add failed"  # ip's stderr is not kept: it may echo the key-bearing batch
                xfrm.flush("state")  # no partly installed SA set stays behind
        installed = xfrm.snapshot()
        ev.text("xfrm_after_install.txt", installed)
        secagree["installed"] = {"problem": problem} if problem else {
            "spis": sorted(xfrm.sa_packets(installed)), "alg": server.get("alg"), "ealg": server.get("ealg"),
            "kernel_algorithms_match": xfrm.installed_as(installed, server)}
        sa_ok = facts["sa.installed"] = problem is None
        if problem:
            facts["sa.problem"] = problem

        stage = "second"
        realm, uri = challenge.get("realm", values["domain"]), f"sip:{values['domain']}"
        password = sip.aka_password(algorithm, res, ik, ck)
        fill = dict(values, branch_hex=hexid(16), realm=realm, nonce=challenge["nonce"], algorithm=algorithm,
                    response=sip.digest_response(algorithm, values["impi"], realm, password, "REGISTER", uri,
                                                 challenge["nonce"]),
                    security_client=sent_sc or "", security_verify=ss_raw or "")
        second = sip.render(open(os.path.join(profile, "second.tpl")).read(), fill)
        stage = "second.ops"  # op errors name only the op, so their message is kept
        refs = dict(fill, **header_refs("first.sent", first_msg), **header_refs("401", r1))
        if ss_raw:
            refs["401.security_server"] = ss_raw  # every Security-Server value, as Security-Verify repeats them
        second = sip.apply_ops(second, case["second"]["ops"], refs)
        stage = "second"
        second_msg = sip.parse(second)
        sc2 = secagree["declared"]["second.security_client"] = ", ".join(sip.header_all(second_msg, "security-client"))
        sv2 = secagree["declared"]["second.security_verify"] = ", ".join(sip.header_all(second_msg, "security-verify"))
        facts["second.sc_repeats_first"] = sc2 == (sent_sc or "")  # UV6-a/U2 prerequisites: the mismatch was sent
        facts["second.sv_repeats_401"] = sv2 == (ss_raw or "")
        path = route(case["second"]["transport"], socks, pvars, server, sa_ok)
        if path is None:
            facts.update({"second.status": "transport_unavailable",
                          "stopped": "second transport needs what the 401 did not give"})
            return 0
        sock2, dst_port, spi = path
        if spi is not None:  # one out policy, for this step's flow only (docs/requirements.md 4.6)
            xfrm.apply(xfrm.out_policy(ue, pcscf, sock2.getsockname()[1], dst_port, spi))
        out_spis = {int(server["spi-c"]), int(server["spi-s"])} if sa_ok else set()
        in_spis = {int(client["spi-c"]), int(client["spi-s"])} if sa_ok else set()
        before, t_second = counters(), time.time()
        r2, port2, rtx, t_final = transact(ev, "second", sock2, (pcscf, dst_port), second, socks)
        after = counters()  # right after the final response, before linger
        facts.update({"second.status": r2["status"] if r2 else "timeout", "second.retransmits": rtx,
                      "second.final_local_port": port2})
        if r2:
            facts["second.status_class"] = r2["status"] // 100
            if r2["status"] == 200:
                note_registration(last_reg, case["id"], "second", values["expires"], r2, values["impu"])
        linger(ev, socks)
        ev.text("xfrm_after_second.txt", xfrm.snapshot())
        d_out, d_in = delta(before, after, out_spis), delta(before, after, in_spis)
        secagree["actual"] = {"out_sa_packets": d_out, "in_sa_packets": d_in}

        stage = "evidence"
        dropped = ev.stop_capture()
        facts["capture.dropped"] = dropped
        packets = ev.packets() if dropped == 0 else []  # a lossy or unreadable capture leaves the protection unknown
        facts["second.sent_as"] = classify(packets, d_out, t_second - 0.2, t_final + 0.2, ue, pcscf, {dst_port},
                                           out_spis)
        if r2:
            facts["second.final_via"] = classify(packets, d_in, t_final - 0.5, t_final + 0.05, pcscf, ue, {port2},
                                                 in_spis)
        want = "esp" if spi is not None else "plaintext"
        secagree["consistency"] = {
            "second.transport": "ok" if facts["second.sent_as"] == want else
                                f"transport asked for {want}, observed {facts['second.sent_as']}",
            "second.security_client_repeats_first": facts["second.sc_repeats_first"],
            "second.security_verify_repeats_401": facts["second.sv_repeats_401"],
            "installed_is_selected": secagree["installed"].get("kernel_algorithms_match")}
        return 0
    except (Exception, SystemExit) as e:
        # stage and exception type only: helper output and key material must not reach the evidence
        facts["error"] = {"stage": stage, "type": type(e).__name__,
                          "message": str(e)[:200] if stage not in ("aka", "sa", "second") else None}
        print(f"error at {stage}: {type(e).__name__}")
        return 1
    finally:
        steps = [("capture", lambda: ev.stop_capture() if ev else None)]
        steps += [(f"close {i}", s.close) for i, s in enumerate(socks)]
        if owns_xfrm:  # never flush a namespace the runner did not take over (e.g. the host's)
            steps += [("flush state", lambda: xfrm.flush("state")), ("flush policy", lambda: xfrm.flush("policy"))]
        if ev and owns_xfrm:
            steps += [("xfrm after cleanup", lambda: ev.text("xfrm_after_cleanup.txt", xfrm.snapshot()))]
        for name, fn in steps:
            try:
                fn()
                cleanup[name] = "ok"
            except Exception as e:  # every cleanup step is attempted independently
                cleanup[name] = f"{type(e).__name__}: {str(e)[:120]}"
        meta["end"] = utcnow()
        if ev is None:  # failed before a P-CSCF was chosen: keep the facts anyway
            try:
                ev = Evidence(session_dir, case["id"])
            except OSError:
                pass
        if ev:
            try:
                ev.write_sip_pcap()  # every SIP message in the clear, whatever carried it on the wire
                cleanup["sip.pcap"] = "ok"
            except Exception as e:
                cleanup["sip.pcap"] = f"{type(e).__name__}: {str(e)[:120]}"
            for name, fn in (("srsue.out", lambda: _console_slice(console, console_start)),
                             ("ue.log", lambda: ue_log_slice(os.path.join(run_dir, "ue.log"),
                                                             os.path.join(run_dir, "srsue.in"), meta["start"], meta["end"]))):
                try:
                    ev.text(name, fn())
                except Exception as e:
                    cleanup[name] = f"{type(e).__name__}"
            for name, obj in (("meta.json", meta), ("secagree.json", secagree), ("facts.json", facts),
                              ("cleanup.json", cleanup)):
                ev.json(name, obj)
            try:
                note_session(os.path.join(session_dir, "session.json"), meta, os.path.basename(ev.dir))
                cleanup["session.json"] = "ok"
            except Exception as e:
                cleanup["session.json"] = f"{type(e).__name__}: {str(e)[:120]}"
            ev.json("cleanup.json", cleanup)
            print(f"{case['id']}  {json.dumps(facts)}\nevidence: {ev.dir}")
        os.close(lock)


def _console_slice(console, start):
    if not os.path.exists(console):
        return ""
    with open(console, "rb") as f:
        f.seek(start)
        return sanitize(f.read().decode("utf-8", "replace"))
