#!/usr/bin/env python3
"""Fake P-CSCF for sipue/test/b0_loopback.sh (runs as root in its own netns), one registration per run.

FAKE_MODE=strict enforces the network-side rules of docs/requirements.md 1.2 and rejects with 4xx; FAKE_MODE=lax fails
open the way the paper's affected networks did (Tab. VI), so each case can be recorded against both. Mirror
SAs use the fixed keys of the fake ims_aka. The 2nd REGISTER is answered where it arrived: over ESP from port-c to the
UE's port-s (through this side's out policy), otherwise in plaintext back to its source.
"""
import base64, os, select, socket, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from sipue import sip, xfrm  # noqa: E402

P = "2001:db8::2"
RES, CK, IK = bytes.fromhex(os.environ["FAKE_RES"]), bytes.fromhex(os.environ["FAKE_CK"]), bytes.fromhex(os.environ["FAKE_IK"])
SPI_PS, PORT_PC, PORT_PS = 300002, 5073, 5071
SPI_PC = int(os.environ.get("FAKE_SPI_PC", "300001"))  # = SPI_PS makes the UE's SA install fail (duplicate SA)
MODE = os.environ.get("FAKE_MODE", "strict")
EALG = os.environ.get("FAKE_EALG")  # forces the selected ealg; an unsupported one exercises the runner's SA failure
ACCESS_IMPI = os.environ.get("FAKE_ACCESS_IMPI")  # the subscriber of the LTE access; strict rejects others (UV3)


def sock(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.bind((P, port))
    return s


def reply(req, status, extra, to_tag=True):
    h = {n: v for n, v in reversed(req["headers"])}  # first occurrence wins
    lines = [f"SIP/2.0 {status}", f"Via: {h['via']}", f"From: {h['from']}",
             f"To: {h['to']};tag=fakepcscf" if to_tag else f"To: {h['to']}", f"Call-ID: {h['call-id']}", f"CSeq: {h['cseq']}"]
    return ("\r\n".join(lines + extra) + "\r\nContent-Length: 0\r\n\r\n").encode()


def valid(m):
    nums = [m.get(k, "") for k in ("spi-c", "spi-s", "port-c", "port-s")]
    return all(n.isdigit() for n in nums) and min(map(int, nums[:2])) > 255 and 0 < min(map(int, nums[2:])) < 65536


def answer_first(first):
    """(status, Digest algorithm, chosen client mechanism or None)."""
    auth = sip.params(sip.header(first, "authorization") or "")
    proposed = auth.get("algorithm", "AKAv1-MD5")
    offers = [p for m, p in sip.mechanisms(sip.header(first, "security-client") or "") if m == "ipsec-3gpp"]
    sec_agree = all("sec-agree" in (sip.header(first, h) or "") for h in ("require", "proxy-require"))
    if MODE == "lax":  # challenges anyone, keeps AKAv1-MD5 over a stronger proposal, follows weaker ones
        algorithm = "AKAv1-MD5" if proposed == "AKAv2-SHA-256" else proposed
        return "401 Unauthorized", algorithm, offers[0] if offers and sec_agree else None
    if ACCESS_IMPI and auth.get("username") != ACCESS_IMPI:
        return "403 Forbidden", None, None
    if not sec_agree:
        return "421 Extension Required", None, None
    if not offers:
        return "494 Security Agreement Required", None, None
    if not all(valid(m) for m in offers):
        return "400 Bad Request", None, None
    good = [m for m in offers if m.get("alg") == "hmac-sha-1-96" and m.get("ealg") == "aes-cbc"]
    if not good:
        return "494 Security Agreement Required", None, None
    return "401 Unauthorized", "AKAv2-SHA-256" if proposed == "AKAv2-SHA-256" else "AKAv1-MD5", good[0]


xfrm.flush("state")
xfrm.flush("policy")
s5060, s_ps, s_pc = sock(5060), sock(PORT_PS), sock(PORT_PC)
data, ue = s5060.recvfrom(65535)
first = sip.parse(data)
status, algorithm, client = answer_first(first)
print("1st:", status, algorithm, client and (client.get("alg"), client.get("ealg")))
if not status.startswith("401"):
    s5060.sendto(reply(first, status, []), ue)
    sys.exit(0)
nonce = base64.b64encode(os.urandom(32)).decode()
realm = "fake-realm." + first["start"].split()[1].split(":", 1)[1]  # the P-CSCF's own realm, not the UE's guess
extra, ss = [f'WWW-Authenticate: Digest realm="{realm}", nonce="{nonce}", algorithm={algorithm}'], None
if client:
    alg, ealg = client.get("alg"), EALG or client.get("ealg", "null")
    ss = f"ipsec-3gpp; mod=trans; alg={alg}; ealg={ealg}; spi-c={SPI_PC}; spi-s={SPI_PS}; port-c={PORT_PC}; port-s={PORT_PS}"
    extra.append(f"Security-Server: {ss}")
    if alg in xfrm.AUTH and ealg in xfrm.ENC and valid(client) and SPI_PC != SPI_PS:
        xfrm.apply(xfrm.sa_batch(ue[0], P, client, sip.mechanisms(ss)[0][1], IK, CK) +
                   xfrm.out_policy(P, ue[0], PORT_PC, client["port-s"], client["spi-s"]))
s5060.sendto(reply(first, "401 Unauthorized", extra), ue)

ready = select.select([s5060, s_ps, s_pc], [], [], float(os.environ.get("FAKE_WAIT", "30")))[0]
if not ready:
    print("no 2nd REGISTER")
    sys.exit(0)
s = ready[0]
data, ue2 = s.recvfrom(65535)
second = sip.parse(data)
auth = sip.params(sip.header(second, "authorization") or "")
request_uri = second["start"].split()[1]
over_esp = s is s_ps and xfrm.sa_packets(xfrm.snapshot()).get(SPI_PS, 0) > 0
checks = {  # Digest recomputed from what this peer challenged and the actual Request-URI, not from the UE's fields
    "challenge_echoed": auth.get("realm") == realm and auth.get("nonce") == nonce and auth.get("algorithm") == algorithm
                        and auth.get("uri") == request_uri,
    "digest": auth.get("response") == sip.digest_response(algorithm, auth.get("username", ""), realm,
                                                          sip.aka_password(algorithm, RES, IK, CK), "REGISTER",
                                                          request_uri, nonce),
    "security_verify": sip.header(second, "security-verify") == ss,
    "security_client": sip.header(second, "security-client") == sip.header(first, "security-client"),
    "from_port_c": client is not None and ue2[1] == int(client["port-c"]),
    "arrived_over_esp": over_esp,
}
print("fake P-CSCF checks:", checks)
ok = all(checks.values()) if MODE == "strict" else checks["challenge_echoed"] and checks["digest"]
contact = sip.header(second, "contact")
extra = [f"Contact: {contact};expires=10800", f"P-Associated-Uri: <{sip.header(second, 'to').strip('<>')}>"] if ok else \
        [f"Warning: 399 fake \"{[k for k, v in checks.items() if not v]}\""]
answer = reply(second, "200 OK" if ok else "403 Forbidden", extra)
if over_esp:
    s_pc.sendto(answer, (ue2[0], int(client["port-s"])))
else:
    s.sendto(answer, ue2)
xfrm.flush("state")
xfrm.flush("policy")
sys.exit(0 if ok else 1)
