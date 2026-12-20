#!/usr/bin/env python3
"""Round trip for sipue/make_profile.py: render a profile with known values, put the messages in a pcap,
regenerate a profile from it and check the result reproduces the same bytes.  usage: python3 sipue/test/test_make_profile.py
"""
import os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from sipue.evidence import write_pcap  # noqa: E402
from sipue.sip import header, parse, render  # noqa: E402
from make_profile import esp_sas  # noqa: E402

UE, PCSCF = "2001:db8::1", "2001:db8::2"
SS = ("ipsec-3gpp; mod=trans; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=300001; spi-s=300002; "
      "port-c=5073; port-s=5071")
V = {"domain": "ims.example.net", "ue_ip": UE, "ue_host": f"[{UE}]", "ue_port": "5060",
     "impu": "sip:821012345678@ims.example.net", "impu_user": "821012345678",
     "impi": "001011234567890@ims.example.net", "imei_urn": "35349006-987331-0",
     "from_tag": "a1b2c3d4", "callid_hex": "0123456789abcdef01234567",
     "spi_c": "1111111", "spi_s": "1111112", "port_c": "6101", "port_s": "6100", "expires": "600000"}
A2 = {"realm": "ims.example.net", "nonce": "bm9uY2UtdmFsdWU=", "response": "0123456789abcdef0123456789abcdef",
      "algorithm": "AKAv1-MD5"}

# A representative carrier profile, inlined so this test needs no profiles/ directory. It keeps the shapes the
# generator has to survive: a Call-ID whose local part ends in dots, a vendor header, and a second REGISTER that
# moves Via and Contact to the protected port.
FIRST_TPL = """\
REGISTER sip:${domain} SIP/2.0
Via: SIP/2.0/UDP ${ue_host}:${ue_port};branch=z9hG4bK-524287-1---${branch_hex};rport;transport=UDP
Max-Forwards: 70
Proxy-Require: sec-agree
Require: sec-agree
Contact: <sip:${impu_user}@${ue_host}:${ue_port}>;+sip.instance="<urn:gsma:imei:${imei_urn}>";q=1.0;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";video;+g.3gpp.smsip
To: <${impu}>
From: <${impu}>;tag=${from_tag}
Call-ID: ${callid_hex}..@${ue_ip}
CSeq: 1 REGISTER
Expires: ${expires}
Supported: path, sec-agree
User-Agent: Example-VoLTE/3.0 Device_Type/Android_Phone
Authorization: Digest username="${impi}",realm="${domain}",uri="sip:${domain}",nonce="",response="",algorithm=AKAv1-MD5
Security-Client: ipsec-3gpp;prot=esp;mod=trans;spi-c=${spi_c};spi-s=${spi_s};port-c=${port_c};port-s=${port_s};alg=hmac-sha-1-96;ealg=aes-cbc
X-Example-Info: ver=1.0
Content-Length: 0

"""

SECOND_TPL = """\
REGISTER sip:${domain} SIP/2.0
Via: SIP/2.0/UDP ${ue_host}:${port_s};branch=z9hG4bK-524287-1---${branch_hex};rport;transport=UDP
Max-Forwards: 70
Proxy-Require: sec-agree
Require: sec-agree
Contact: <sip:${impu_user}@${ue_host}:${port_s}>;+sip.instance="<urn:gsma:imei:${imei_urn}>";q=1.0;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";video;+g.3gpp.smsip
To: <${impu}>
From: <${impu}>;tag=${from_tag}
Call-ID: ${callid_hex}..@${ue_ip}
CSeq: 2 REGISTER
Expires: ${expires}
Supported: path, sec-agree
User-Agent: Example-VoLTE/3.0 Device_Type/Android_Phone
Authorization: Digest username="${impi}",realm="${realm}",uri="sip:${domain}",nonce="${nonce}",response="${response}",algorithm=${algorithm}
Security-Client: ${security_client}
Security-Verify: ${security_verify}
X-Example-Info: ver=1.0
Content-Length: 0

"""

first = render(FIRST_TPL, dict(V, branch_hex="aaaabbbbccccdddd"))
sc = header(parse(first), "security-client")
second = render(SECOND_TPL,
                dict(V, branch_hex="1111222233334444", security_client=sc, security_verify=SS, **A2))
def challenge_for(req):
    """The 401 the P-CSCF would answer this REGISTER with; its Call-ID must match or it is another registration."""
    m = parse(req)
    return (f'SIP/2.0 401 Unauthorized\r\nVia: {header(m, "via")}\r\nFrom: {header(m, "from")}\r\n'
            f'To: {header(m, "to")};tag=x\r\nCall-ID: {header(m, "call-id")}\r\nCSeq: 1 REGISTER\r\n'
            f'WWW-Authenticate: Digest realm="{A2["realm"]}", nonce="{A2["nonce"]}", algorithm={A2["algorithm"]}\r\n'
            f"Security-Server: {SS}\r\nContent-Length: 0\r\n\r\n").encode()


challenge = challenge_for(first)

work = tempfile.mkdtemp()
pcap = os.path.join(work, "trace.pcap")
write_pcap(pcap, [(1792412000.0, UE, 5060, PCSCF, 5060, first),
                  (1792412000.3, PCSCF, 5060, UE, 5060, challenge),
                  (1792412000.5, UE, 6101, PCSCF, 5071, second)])
out = os.path.join(work, "generated")
run = subprocess.run([sys.executable, "-B", os.path.join(HERE, "..", "make_profile.py"), pcap, "testco", "--out", out],
                     capture_output=True, text=True)
print(run.stdout.strip() or run.stderr.strip())
assert run.returncode == 0, run.stderr
assert "WARNING" not in run.stdout, run.stdout          # nothing identity-like survived templating

# the generated templates reproduce the captured bytes, and carry the variables the runner fills in.
# The source first.tpl writes "${callid_hex}..@", so in the generated one the dots are part of callid_hex.
gen1 = open(os.path.join(out, "first.tpl")).read()
gen2 = open(os.path.join(out, "second.tpl")).read()
G = dict(V, callid_hex=V["callid_hex"] + "..")
assert render(gen1, dict(G, branch_hex="aaaabbbbccccdddd")) == first
assert render(gen2, dict(G, branch_hex="1111222233334444", security_client=sc, security_verify=SS, **A2)) == second
for want in ("${impi}", "${impu}", "${ue_host}", "${branch_hex}", "${callid_hex}", "${spi_c}", "${port_s}",
             "${expires}", "${imei_urn}", "${from_tag}"):
    assert want in gen1, f"first.tpl lost {want}"
for want in ("${response}", "${nonce}", "${realm}", "${algorithm}", "${security_client}", "${security_verify}"):
    assert want in gen2, f"second.tpl lost {want}"
assert V["impi"] not in gen1 and V["impu"] not in gen1 and UE not in gen1
assert A2["response"] not in gen2 and V["impi"] not in gen2

# an IPv4 UE: the Via host must not swallow ":5060" (a real trace hit this)
def regenerate(ue, port_s_in_via, name, callid=("${callid_hex}..@${ue_ip}", V["callid_hex"] + "..")):
    """callid is (the Call-ID the handset writes, the callid_hex the generated profile should then take)."""
    v = dict(V, ue_ip=ue, ue_host=f"[{ue}]" if ":" in ue else ue)
    f_tpl, s_tpl = (t.replace("${callid_hex}..@${ue_ip}", callid[0]) for t in (FIRST_TPL, SECOND_TPL))
    one = render(f_tpl, dict(v, branch_hex="aaaabbbbccccdddd"))
    sc1 = header(parse(one), "security-client")
    two = render(s_tpl,
                 dict(v, branch_hex="1111222233334444", security_client=sc1, security_verify=SS, **A2))
    if not port_s_in_via:      # some carriers keep the 2nd REGISTER on 5060 instead of moving to port-s
        two = two.replace(f"{v['ue_host']}:{V['port_s']}".encode(), f"{v['ue_host']}:{V['ue_port']}".encode())
    chal = challenge_for(one)
    pc = "10.22.33.2" if "." in ue else PCSCF        # the pcap needs both ends in one address family
    p = os.path.join(work, name + ".pcap")
    write_pcap(p, [(1792412000.0, ue, 5060, pc, 5060, one),
                   (1792412000.3, pc, 5060, ue, 5060, chal),
                   (1792412000.5, ue, 6101, pc, 5071, two)])
    d = os.path.join(work, name)
    r = subprocess.run([sys.executable, "-B", os.path.join(HERE, "..", "make_profile.py"), p, name, "--out", d],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    g = dict(v, callid_hex=callid[1])
    assert render(open(os.path.join(d, "first.tpl")).read(), dict(g, branch_hex="aaaabbbbccccdddd")) == one
    t1, t2 = (open(os.path.join(d, n)).read() for n in ("first.tpl", "second.tpl"))
    assert render(t2, dict(g, branch_hex="1111222233334444", security_client=sc1, security_verify=SS, **A2)) == two
    return t1, t2


t1, t2 = regenerate("10.22.33.234", True, "v4")
assert "10.22.33.234" not in t1 and "${ue_host}:${ue_port}" in t1    # the IPv4 Via host did not swallow ":5060"
assert "${port_s}" in t2
assert "${port_s}" in regenerate("2001:db8::7", True, "v6")[1]       # one shape: the 2nd moves to port-s
assert "${ue_port}" in regenerate("2001:db8::8", False, "v6b")[1]    # the other: it stays on the default port
# RFC 3261 makes the Call-ID's "@host" optional: the local part is then empty and must not become an empty pattern
assert "${callid_hex}" in regenerate("2001:db8::9", True, "noat", ("${callid_hex}", V["callid_hex"]))[0]

cfg = open(os.path.join(out, "vars.yaml")).read()
assert 'domain: "ims.example.net"' in cfg and "ue_port: 5060" in cfg and "expires: 600000" in cfg, cfg
assert 'imei: "353490069873319"' in cfg, cfg        # the Luhn check digit, not the URN's spare 0
# esp_sas turns an `ip xfrm state` dump into tshark esp_sa rows; the decryption itself is checked by hand on a
# real capture, since building ESP packets here would only test this script's own crypto
xfrm = os.path.join(work, "xfrm.txt")
open(xfrm, "w").write("src 2001:db8::2 dst 2001:db8::1\n"
                      "\tproto esp spi 0x0000d1c0 reqid 8 mode transport\n"
                      "\treplay-window 4 \n"
                      "\tauth-trunc hmac(sha1) 0xaabb 96\n"
                      "\tenc cbc(aes) 0xccdd\n"
                      "\tanti-replay context: seq 0x3, oseq 0x0, bitmap 0x00000007\n"
                      "\tsel src ::/0 dst ::/0 \n"
                      "src 10.0.0.1 dst 10.0.0.2\n"
                      "\tproto esp spi 0xb0447c63 reqid 7 mode transport\n"
                      "\tauth hmac(md5) 0x1122 96\n"
                      "\tenc ecb(cipher_null) 0x\n")
o = esp_sas(xfrm)
assert o.count("-o") == 4, o                                  # two SAs and the two esp preferences
assert o[1] == ('uat:esp_sa:"IPv6","2001:db8::2","2001:db8::1","0x0000d1c0","AES-CBC [RFC3602]","0xccdd",'
                '"HMAC-SHA-1-96 [RFC2404]","0xaabb"'), o[1]   # sel/anti-replay lines did not start a new SA
assert o[3] == ('uat:esp_sa:"IPv4","10.0.0.1","10.0.0.2","0xb0447c63","NULL","0x",'
                '"HMAC-MD5-96 [RFC2403]","0x1122"'), o[3]
assert o[-1] == "esp.enable_authentication_check:FALSE", o

print("test_make_profile: ok")
