#!/usr/bin/env python3
"""Offline checks for case loading, per-step transport and SA preconditions in sipue/sipue/run.py.
usage: python3 sipue/test/test_case.py"""
import glob, os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from sipue.run import load_case, route, sa_problem  # noqa: E402

# every shipped case loads, except the ones whose vars must come from --vars (UV3, UW1-sweep); run_cases.sh skips
# those the same way, by looking for a null in the file
cases = glob.glob(os.path.join(HERE, "..", "cases", "*.yaml"))
assert len(cases) >= 23
for path in cases:
    if ": null" not in open(path).read():
        load_case(path)


def load(text, vars_text=None):
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f, \
            tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as v:
        f.write(text)
        v.write(vars_text or "")
    try:
        return load_case(f.name, v.name if vars_text else None)
    finally:
        os.unlink(f.name)
        os.unlink(v.name)


def rejected(text, vars_text=None):
    try:
        load(text, vars_text)
    except ValueError:
        return True
    return False


uv3 = "id: X\nvars: {impi: null, impu: null}\n"
assert rejected(uv3)
assert load(uv3, 'impi: "b@x"\nimpu: "sip:b@x"\n')["vars"] == {"impi": "b@x", "impu": "sip:b@x"}
assert rejected("id: X\nsecond: {ops: [{op: param, header: Security-Client, name: ealg, value: null}]}\n")  # YAML null

# `when: <var>` keeps an op only while that var is on, which is how one case file holds a grid of combinations
g = "id: X\nvars: {a: null, b: null}\nfirst: {ops: [{op: del, header: Require, when: a}, {op: del, header: Supported, when: b}]}\n"
assert [o["header"] for o in load(g, 'a: 1\nb: 0\n')["first"]["ops"]] == ["Require"]
assert [o["header"] for o in load(g, 'a: "off"\nb: "yes"\n')["first"]["ops"]] == ["Supported"]
assert load(g, 'a: 0\nb: "false"\n')["first"]["ops"] == []
assert rejected("id: X\nvars: {a: 1}\nfirst: {ops: [{op: del, header: Require, when: typo}]}\n")  # not a case var
assert rejected("id: X\nfirst: {ops: [{op: set, header: Expires}]}\n")             # set needs a value
assert rejected("id: X\nfirst: {ops: [{op: drop, header: Expires}]}\n")
assert rejected("id: X\nsecond: {transport: {dst: other}}\n")
assert rejected("id: X\nsecond: {transport: {esp: \"no\"}}\n")
assert rejected("id: X\nstop_after: second\n")
c = load("id: X\nsecond: {transport: {esp: false, dst: 5060}}\n")
assert c["first"]["transport"] == {"src": "default", "dst": "default", "esp": False}
assert c["second"]["transport"] == {"src": "protected", "dst": 5060, "esp": False}

# transport: never plaintext in place of ESP, and the out SPI follows the destination port
socks, pvars = ["s5060", "s_port_c", "s_port_s"], {"pcscf_port": 5060}
server = {"alg": "hmac-sha-1-96", "ealg": "aes-cbc", "spi-c": "1111", "spi-s": "2222", "port-c": "5073", "port-s": "5071"}
client = {"spi-c": "3333", "spi-s": "4444", "port-c": "6101", "port-s": "6100"}
T = {"src": "protected", "dst": "protected", "esp": True}
assert route(T, socks, pvars, server, True) == ("s_port_c", 5071, 2222)
assert route(dict(T, dst=5073), socks, pvars, server, True) == ("s_port_c", 5073, 1111)
assert route(T, socks, pvars, server, False) is None                              # no SA: not sent at all
assert route(T, socks, pvars, None, False) is None                                # no Security-Server
assert route(dict(T, esp=False, dst="default", src="default"), socks, pvars, None, False) == ("s5060", 5060, None)
assert route(dict(T, esp=False), socks, pvars, server, True) == ("s_port_c", 5071, None)

# config.yaml: defaults for the CLI and run_cases.sh, with ~ expanded and unknown keys rejected
from sipue.run import REPO, load_config  # noqa: E402

def config(text):
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
        f.write(text)
    try:
        return load_config(f.name)
    finally:
        os.unlink(f.name)


assert config("") == {}                                           # empty file: no defaults, not an error
assert config("gap: 2\npcscf: all\nprofile: demo\n") == {"gap": 2, "pcscf": "all", "profile": "demo"}
assert config("aka: ~/b/ims_aka\n")["aka"] == os.path.expanduser("~/b/ims_aka")
# a relative path is the repository's own: the shipped default must not depend on the cwd or on sudo's /root
assert config("aka: build/sipue/ims_aka\n")["aka"] == os.path.join(REPO, "build/sipue/ims_aka")
assert config("out: /var/tmp/x\nvars:\n") == {"out": "/var/tmp/x"}   # a key left blank is simply absent
assert load_config("/nonexistent/config.yaml") == {}
for bad in ("akka: /x\n", "- a\n"):
    try:
        config(bad)
        raise AssertionError(f"{bad!r} should be rejected")
    except ValueError:
        pass

# --pcscf / case pcscf: address or 1-based index into the P-CSCFs of the UE's family, in srsUE's order
from sipue.run import select_pcscf  # noqa: E402
seen = ["2001:db8:1::1", "10.0.0.1", "2001:db8:2::2"]
assert select_pcscf(seen, "2001:db8::9", "first") == "2001:db8:1::1"
assert select_pcscf(seen, "2001:db8::9", "1") == "2001:db8:1::1"
assert select_pcscf(seen, "2001:db8::9", 2) == "2001:db8:2::2"      # the IPv4 one is not of the UE's family
assert select_pcscf(seen, "10.0.0.9", "first") == "10.0.0.1"
assert select_pcscf(seen, "10.0.0.9", "2") is None                  # only one IPv4 P-CSCF
assert select_pcscf(seen, "2001:db8::9", "2001:db8:2::2") == "2001:db8:2::2"
assert select_pcscf(seen, "2001:db8::9", "2001:db8:9::9") is None   # not one of the offered addresses
assert select_pcscf(seen, "2001:db8::9", "0") is None
assert select_pcscf([], "2001:db8::9", "first") is None

assert sa_problem(client, server) is None
assert sa_problem(None, server).startswith("no ipsec-3gpp Security-Client")
assert sa_problem(client, None) == "no ipsec-3gpp Security-Server"
assert sa_problem(client, dict(server, ealg="aes-gcm")).startswith("unsupported")
assert sa_problem(dict(client, **{"port-c": "0x1"}), server) == "missing or non-numeric spi/port"
for bad in ({"spi-c": "255"}, {"spi-s": str(2 ** 32)}, {"port-s": "0"}, {"port-c": "65536"}):
    assert sa_problem(dict(client, **bad), server) == "spi/port out of range", bad
    assert sa_problem(client, dict(server, **bad)) == "spi/port out of range", bad

# the installed layer: kernel algorithm names of the selected alg/ealg on all four SAs (nokeys listing)
from sipue.xfrm import installed_as  # noqa: E402
listing = "\tauth-trunc hmac(sha1) <<Keys hidden>> 96\n\tenc cbc(des3_ede) <<Keys hidden>>\n" * 4
assert installed_as(listing, dict(server, ealg="des-ede3-cbc"))
assert not installed_as(listing, server)                                          # aes-cbc selected, des3 installed
assert not installed_as(listing[:len(listing) // 2], dict(server, ealg="des-ede3-cbc"))   # two SAs only
print("test_case: ok")
