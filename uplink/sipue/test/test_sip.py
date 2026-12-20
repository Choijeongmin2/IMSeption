#!/usr/bin/env python3
"""Offline checks for sipue/sipue/sip.py.  usage: python3 sipue/test/test_sip.py (from the repo root)"""
import os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from sipue.sip import aka_password, digest_response, header, matches, mechanisms, params, parse, render  # noqa: E402

# RFC 2617 section 3.5 example
assert digest_response("MD5", "Mufasa", "testrealm@host.com", b"Circle Of Life", "GET", "/dir/index.html",
                       "dcd98b7102dd2f0e8b11d0f600bfb0c093", "auth", "00000001", "0a4f113b") == "6629fae49393a05397450978507c4ef1"
# without qop: MD5(HA1:nonce:HA2)
import hashlib  # noqa: E402
ha1 = hashlib.md5(b"u:r:" + b"\x01\x02").hexdigest()
ha2 = hashlib.md5(b"REGISTER:sip:d").hexdigest()
assert digest_response("AKAv1-MD5", "u", "r", b"\x01\x02", "REGISTER", "sip:d", "n") == hashlib.md5(f"{ha1}:n:{ha2}".encode()).hexdigest()
assert aka_password("AKAv1-MD5", b"\x01\x02", b"ik", b"ck") == b"\x01\x02"  # RFC 3310: raw RES

# rendering: ${vars} and CRLF
assert render("A ${x}\nB: 1\n\n", {"x": "y"}) == b"A y\r\nB: 1\r\n\r\n"

# parsing a 401 as a carrier sends it
r401 = (b"SIP/2.0 401 UNAUTHORIZED\r\nVia: SIP/2.0/UDP [2001:db8::1]:5060;branch=z9hG4bK-1;rport=5060\r\n"
        b"Call-ID: abc..@2001:db8::1\r\nCSeq: 1 REGISTER\r\n"
        b'WWW-Authenticate: Digest realm="d.example", nonce="bm9uY2U=", algorithm=AKAv1-MD5\r\n'
        b"Security-Server: ipsec-3gpp; mod=trans; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=10; spi-s=11; port-c=5073; port-s=5071\r\n\r\n")
m = parse(r401)
assert m["status"] == 401
assert params(header(m, "www-authenticate")) == {"realm": "d.example", "nonce": "bm9uY2U=", "algorithm": "AKAv1-MD5"}
assert mechanisms(header(m, "security-server")) == [("ipsec-3gpp", {"mod": "trans", "alg": "hmac-sha-1-96", "ealg": "aes-cbc",
                                                                     "spi-c": "10", "spi-s": "11", "port-c": "5073", "port-s": "5071"})]
assert matches(m, "abc..@2001:db8::1", "1 REGISTER", "z9hG4bK-1")
assert not matches(m, "abc..@2001:db8::1", "2 REGISTER", "z9hG4bK-1")
assert parse(b"SIP/2.0 200 OK\r\ni: x\r\n\r\n")["headers"] == [("call-id", "x")]  # compact form
assert parse(b"SIP/2.0 \r\n\r\n")["status"] is None and parse(b"SIP/2.0\r\n\r\n")["status"] is None  # truncated
from sipue.sip import header_all, select_mechanism  # noqa: E402
two = parse(b"SIP/2.0 401 X\r\nSecurity-Server: ipsec-3gpp; q=0.1; alg=hmac-md5-96; ealg=null\r\n"
            b"Security-Server: ipsec-3gpp; q=0.5; alg=hmac-sha-1-96; ealg=aes-cbc\r\n\r\n")
assert len(header_all(two, "security-server")) == 2
best, offered = select_mechanism(header_all(two, "security-server"), "ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc")
assert best["alg"] == "hmac-sha-1-96" and offered  # highest q, and it was in our offer
best, offered = select_mechanism(header_all(two, "security-server"), "ipsec-3gpp;alg=hmac-md5-96;ealg=aes-cbc")
assert best["alg"] == "hmac-sha-1-96" and not offered  # selected something we did not offer

# AKAv2 passwords, fixed answers computed independently (hmac + base64 by hand, RFC 4169 formula)
res, ik, ck = bytes.fromhex("0102030405060708"), bytes(range(16)), bytes(range(16, 32))
assert aka_password("AKAv2-MD5", res, ik, ck) == b"68EkS66DfadchGVf7V0VUw=="
assert aka_password("AKAv2-SHA-256", res, ik, ck) == b"+GW38Q/2IYgCkPvYC8rhog2APdJ54ZsUx9Rphuwrjrg="

# SA commands: TS 33.203 SPI mapping and Annex I key layout, fixed expected text
from sipue.xfrm import sa_batch, out_policy  # noqa: E402
client = {"spi-c": "11", "spi-s": "12", "port-c": "6101", "port-s": "6100"}
server = {"alg": "hmac-sha-1-96", "ealg": "des-ede3-cbc", "spi-c": "21", "spi-s": "22", "port-c": "5073", "port-s": "5071"}
keys = ('auth-trunc "hmac(sha1)" 0x000102030405060708090a0b0c0d0e0f00000000 96 '
        'enc "cbc(des3_ede)" 0x101112131415161718191a1b1c1d1e1f1011121314151617')
assert sa_batch("U", "P", client, server, ik, ck) == (
    f"xfrm state add src U dst P proto esp spi 22 mode transport {keys}\n"
    f"xfrm state add src P dst U proto esp spi 11 mode transport {keys}\n"
    f"xfrm state add src P dst U proto esp spi 12 mode transport {keys}\n"
    f"xfrm state add src U dst P proto esp spi 21 mode transport {keys}\n")
assert 'enc "ecb(cipher_null)" ""' in sa_batch("U", "P", client, dict(server, ealg="null"), ik, ck)
assert out_policy("2001:db8::1", "2001:db8::2", "6101", "5071", "22") == (
    "xfrm policy add src 2001:db8::1/128 dst 2001:db8::2/128 proto udp sport 6101 dport 5071 dir out "
    "tmpl src 2001:db8::1 dst 2001:db8::2 proto esp spi 22 mode transport\n")
# ops (docs/requirements.md 4.6): exact bytes, values as written, every op must hit
from sipue.sip import apply_ops  # noqa: E402
msg = (b"REGISTER sip:d SIP/2.0\r\nVia: SIP/2.0/UDP [::1]:6100;branch=z9\r\nRequire: sec-agree\r\n"
       b"Authorization: Digest username=\"u\",realm=\"d\",algorithm=AKAv1-MD5\r\n"
       b"Security-Client: ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=1\r\nContent-Length: 0\r\n\r\n")
assert apply_ops(msg, [], {}) == msg
out = apply_ops(msg, [{"op": "del", "header": "require"},
                      {"op": "param", "header": "Security-Client", "name": "ealg", "value": "null"},
                      {"op": "param", "header": "Security-Client", "name": "spi-c"},
                      {"op": "param", "header": "Authorization", "name": "algorithm", "value": "${a}"},
                      {"op": "set", "header": "Content-Length", "value": "99"},
                      {"op": "add", "header": "Security-Verify", "value": "${401.security_server}"}],
                {"a": "MD5", "401.security_server": "ipsec-3gpp;alg=x"})
assert out == (b"REGISTER sip:d SIP/2.0\r\nVia: SIP/2.0/UDP [::1]:6100;branch=z9\r\n"
               b"Authorization: Digest username=\"u\",realm=\"d\",algorithm=MD5\r\n"
               b"Security-Client: ipsec-3gpp;alg=hmac-sha-1-96;ealg=null\r\nContent-Length: 99\r\n"
               b"Security-Verify: ipsec-3gpp;alg=x\r\n\r\n"), out
assert b"alg=hmac-md5-96;ealg=aes-cbc" in apply_ops(msg, [{"op": "param", "header": "Security-Client", "name": "alg",
                                                           "value": "hmac-md5-96"}], {})  # "ealg" is not "alg"
assert b"username=other," in apply_ops(msg, [{"op": "param", "header": "Authorization", "name": "username",
                                              "value": "other"}], {})  # quotes are not added back
assert b"[::1]:5060;" in apply_ops(msg, [{"op": "regex", "pattern": r":${p}([;>])", "value": r":5060\1"}], {"p": 6100})
for bad in ({"op": "del", "header": "Supported"}, {"op": "param", "header": "Require", "name": "x", "value": "1"},
            {"op": "regex", "pattern": "nomatch", "value": ""},
            {"op": "param", "header": "Security-Client", "name": "ealg", "value": "aes-cbc"},   # already that value
            {"op": "set", "header": "Require", "value": "sec-agree"},
            {"op": "regex", "pattern": "sec-agree", "value": "sec-agree"}):
    try:
        apply_ops(msg, [bad], {})
        raise AssertionError(f"{bad} should not pass silently")
    except ValueError:
        pass
try:
    apply_ops(msg, [{"op": "set", "header": "Require", "value": "${missing}"}], {})
    raise AssertionError("a missing reference should fail")
except KeyError:
    pass
# quoted strings, escapes, the first Digest parameter, spaces around "=", folded headers (exact bytes)
def one(header, op, refs=None):
    return apply_ops(b"R sip:x SIP/2.0\r\n" + header + b"\r\n\r\n", [op], refs or {})[17:-4]


assert one(b'Authorization: Digest username="u",nonce="x,algorithm=MD5",algorithm=AKAv1-MD5',
           {"op": "param", "header": "Authorization", "name": "algorithm", "value": "bogus"}) == \
    b'Authorization: Digest username="u",nonce="x,algorithm=MD5",algorithm=bogus'
assert one(b'Authorization: Digest username="a\\"b",realm="d"',
           {"op": "param", "header": "Authorization", "name": "username", "value": '"c"'}) == \
    b'Authorization: Digest username="c",realm="d"'
assert one(b'Authorization: Digest username="u", realm="d"',
           {"op": "param", "header": "Authorization", "name": "username"}) == b'Authorization: Digest realm="d"'
assert one(b"Security-Client: ipsec-3gpp; alg = x ;ealg=y", {"op": "param", "header": "Security-Client", "name": "alg",
                                                              "value": "z"}) == b"Security-Client: ipsec-3gpp; alg = z ;ealg=y"
folded = b"Security-Client: ipsec-3gpp;\r\n alg=hmac-sha-1-96;ealg=aes-cbc\r\nRequire: sec-agree"
assert one(folded, {"op": "del", "header": "Security-Client"}) == b"Require: sec-agree"
assert one(folded, {"op": "set", "header": "Security-Client", "value": "x"}) == b"Security-Client: x\r\nRequire: sec-agree"
assert one(folded, {"op": "param", "header": "Security-Client", "name": "ealg", "value": "null"}) == \
    b"Security-Client: ipsec-3gpp;\r\n alg=hmac-sha-1-96;ealg=null\r\nRequire: sec-agree"
# only ${name} is a reference; inside a regex, references match literally and keep their backslashes
assert one(b"Require: sec-agree", {"op": "set", "header": "Require", "value": "cost$amount ${a}"}, {"a": "X"}) == \
    b"Require: cost$amount X"
assert one(b"Require: sec-agree", {"op": "regex", "pattern": "^Require: [^\\r\\n]*", "value": "Require: x"}) == \
    b"Require: x"
assert one(b"Require: sec.agree", {"op": "regex", "pattern": "sec${a}", "value": "${b}"}, {"a": ".agree", "b": "\\1"}) == \
    b"Require: \\1"
try:
    one(b"Require: secXagree", {"op": "regex", "pattern": "sec${a}", "value": "y"}, {"a": ".agree"})
    raise AssertionError("a reference inside a regex must match literally")
except ValueError:
    pass
print("test_sip: ok")
