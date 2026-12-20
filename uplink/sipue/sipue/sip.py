"""SIP rendering, parsing and digest for SIP-over-srsUE (docs/requirements.md 4.4-4.6).

Rendering substitutes ${vars} into a carrier template and turns LF line ends into the CRLF SIP requires; the bytes it
returns are then sent and retransmitted unchanged.
"""
import base64
import hashlib
import hmac
import re
import string

COMPACT = {"i": "call-id", "v": "via", "f": "from", "t": "to", "m": "contact", "l": "content-length"}


def render(template_text, values):
    text = string.Template(template_text).substitute(values)
    return text.replace("\r\n", "\n").replace("\n", "\r\n").encode()


REF = re.compile(r"\$\{([\w.-]+)\}")


def substitute(text, refs, escape=str):
    """Replace ${name} references only (any other $ stays literal); a missing reference raises KeyError."""
    return REF.sub(lambda m: escape(str(refs[m.group(1)])), text)


def param_spans(field):
    """[(name, name start, value start, value end, segment start, segment end)] for each name=value of one header
    field, split at ; and , outside quoted strings (backslash escapes honoured); a name may follow a scheme (Digest)."""
    out, seg, quote, esc = [], field.index(":") + 1, False, False
    for i in range(seg, len(field) + 1):
        ch = field[i] if i < len(field) else ";"
        if esc:
            esc = False
        elif quote:
            esc, quote = ch == "\\", ch != '"'
        elif ch == '"':
            quote = True
        elif ch in ";,":
            text = field[seg:i]
            eq = text.find("=")
            if eq > 0 and '"' not in text[:eq] and text[:eq].split():
                name = text[:eq].split()[-1]
                lead = len(text[eq + 1:]) - len(text[eq + 1:].lstrip())
                out.append((name.lower(), seg + len(text[:eq].rstrip()) - len(name), seg + eq + 1 + lead,
                            seg + len(text.rstrip()), seg, i))
            seg = i + 1
    return out


def edit_param(field, span, value):
    """Replace one param's value, or delete the param (value None) with one adjacent delimiter."""
    _, name_at, value_at, end, seg, seg_end = span
    if value is not None:
        return field[:value_at] + value + field[end:]
    if field[seg - 1] in ";,":
        return field[:seg - 1] + field[end:]
    after = seg_end + 1 + len(field[seg_end + 1:]) - len(field[seg_end + 1:].lstrip()) if seg_end < len(field) else end
    return field[:name_at] + field[after:]


def apply_ops(data, ops, refs):
    """docs/requirements.md 4.6 ops on rendered bytes: del/set/add a header (full name; a folded header is one field),
    param (replace, or delete when there is no value), regex. ${name} references are filled from refs (escaped inside
    a regex). Values are used as written and Content-Length is not recomputed. An op that matches nothing or leaves
    the bytes unchanged raises, so a case never runs with a mutation that silently did not happen. Lines end in CRLF
    and a regex runs with re.M, where `.` matches the CR and `$` only matches before LF: match the rest of a line
    with [^\\r\\n]* and no `$`."""
    text = data.decode()
    for i, op in enumerate(ops):
        before, what = text, f"op {i} ({op['op']} {op.get('header', op.get('pattern'))})"
        if op["op"] == "regex":
            text, n = re.subn(substitute(op["pattern"], refs, re.escape),
                              substitute(op["value"], refs, lambda v: v.replace("\\", "\\\\")), text, flags=re.M)
        else:
            head, sep, body = text.partition("\r\n\r\n")
            fields = []
            for line in head.split("\r\n"):
                if len(fields) > 1 and line[:1] in (" ", "\t"):
                    fields[-1] += "\r\n" + line  # a folded continuation belongs to its header
                else:
                    fields.append(line)
            name = op["header"].lower()
            hits = [j for j in range(1, len(fields)) if fields[j].split(":", 1)[0].strip().lower() == name]
            n = len(hits)
            if op["op"] == "add":
                fields.append(f"{op['header']}: {substitute(op['value'], refs)}")
                n = 1
            elif op["op"] == "del":
                fields = [f for j, f in enumerate(fields) if j not in hits]
            elif op["op"] == "set":
                for j in hits:
                    fields[j] = fields[j].split(":", 1)[0] + ": " + substitute(op["value"], refs)
            elif op["op"] == "param":
                value, n = substitute(op["value"], refs) if "value" in op else None, 0
                for j in hits:
                    for span in reversed([p for p in param_spans(fields[j]) if p[0] == op["name"].lower()]):
                        fields[j] = edit_param(fields[j], span, value)
                        n += 1
            text = "\r\n".join(fields) + sep + body
        if n == 0:
            raise ValueError(f"{what} matched nothing")
        if text == before:
            raise ValueError(f"{what} left the message unchanged")
    return text.encode()


def parse(data):
    """Start line, status code (None for requests) and the headers in order, with folded lines joined."""
    text = data.decode("utf-8", "replace")
    lines = text.split("\r\n\r\n", 1)[0].split("\r\n")
    headers = []
    for line in lines[1:]:
        if line[:1] in (" ", "\t") and headers:
            headers[-1] = (headers[-1][0], headers[-1][1] + " " + line.strip())
        elif ":" in line:
            name, value = line.split(":", 1)
            headers.append((COMPACT.get(name.strip().lower(), name.strip().lower()), value.strip()))
    start = lines[0]
    parts = start.split()
    status = int(parts[1]) if len(parts) > 1 and parts[0] == "SIP/2.0" and parts[1].isdigit() else None
    return {"start": start, "status": status, "headers": headers, "text": text}


def header(msg, name):
    """First value of a header (case-insensitive, compact forms accepted) or None."""
    name = name.lower()
    return next((v for n, v in msg["headers"] if n == name), None)


def header_all(msg, name):
    """Every value of a header, in order (a header may appear on several lines)."""
    name = name.lower()
    return [v for n, v in msg["headers"] if n == name]


def params(value):
    """key=value pairs of a Digest challenge or a Via, quotes removed."""
    pairs = re.finditer(r'([\w-]+)=(?:"([^"]*)"|([^,;\s]+))', value)
    return {m.group(1).lower(): m.group(2) if m.group(2) is not None else m.group(3) for m in pairs}


def mechanisms(value):
    """Security-Client/Server/Verify value -> [(mechanism, {param: value})] in order."""
    out = []
    for mech in value.split(","):
        parts = [p.strip() for p in mech.split(";") if p.strip()]
        if parts:
            out.append((parts[0], {k.strip().lower(): v.strip() for k, _, v in (p.partition("=") for p in parts[1:])}))
    return out


def select_mechanism(server_values, client_value):
    """Highest-q ipsec-3gpp mechanism of all Security-Server values, and whether its alg/ealg were in our offer."""
    def q(p):
        try:
            return float(p.get("q", 1))
        except ValueError:
            return 0.0

    offers = [p for m, p in mechanisms(", ".join(server_values)) if m == "ipsec-3gpp"]
    if not offers:
        return None, None
    best = max(offers, key=q)  # first of the highest q
    ours = [p for m, p in mechanisms(client_value or "") if m == "ipsec-3gpp"]
    offered = any(best.get("alg") == c.get("alg") and best.get("ealg", "null") == c.get("ealg", "null") for c in ours)
    return best, offered


def matches(msg, call_id, cseq, branch):
    """True when a response belongs to our transaction (Call-ID, CSeq and top Via branch)."""
    via = header(msg, "via") or ""
    return header(msg, "call-id") == call_id and header(msg, "cseq") == cseq and params(via).get("branch") == branch


def aka_password(algorithm, res, ik, ck):
    """RFC 3310 (AKAv1: password = RES) and RFC 4169 (AKAv2: base64(PRF(RES||IK||CK, "http-digest-akav2-password")))."""
    alg = algorithm.lower()
    if alg == "akav1-md5":
        return res
    prf = {"akav2-md5": hashlib.md5, "akav2-sha-256": hashlib.sha256}.get(alg)
    if prf is None:
        raise ValueError(f"unsupported AKA algorithm {algorithm}")
    return base64.b64encode(hmac.new(res + ik + ck, b"http-digest-akav2-password", prf).digest())


def digest_response(algorithm, username, realm, password, method, uri, nonce, qop=None, nc=None, cnonce=None):
    """RFC 2617 response; password is bytes (raw RES for AKAv1-MD5)."""
    h = hashlib.sha256 if algorithm.lower().endswith("sha-256") else hashlib.md5
    ha1 = h(f"{username}:{realm}:".encode() + password).hexdigest()
    ha2 = h(f"{method}:{uri}".encode()).hexdigest()
    data = f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}" if qop else f"{ha1}:{nonce}:{ha2}"
    return h(data.encode()).hexdigest()
