"""ESP SAs for sec-agree (TS 33.203 7.1 and Annex I), installed with `ip -batch -` so keys never reach argv.

Runs inside the UE netns, where flushing touches only the test's SAs.
"""
import re
import subprocess

AUTH = {"hmac-md5-96": ("hmac(md5)", lambda ik: ik), "hmac-sha-1-96": ("hmac(sha1)", lambda ik: ik + bytes(4))}
ENC = {"aes-cbc": ("cbc(aes)", lambda ck: ck),
       "des-ede3-cbc": ("cbc(des3_ede)", lambda ck: ck + ck[:8]),  # CK1 || CK2 || CK1
       "null": ("ecb(cipher_null)", lambda ck: b"")}


def sa_batch(ue, pcscf, client, server, ik, ck):
    """Four transport-mode SAs. client = our Security-Client as sent, server = the chosen Security-Server mechanism;
    the receiver of each direction picked its SPI."""
    if server.get("alg") not in AUTH or server.get("ealg", "null") not in ENC:
        raise ValueError(f"unsupported alg/ealg {server.get('alg')}/{server.get('ealg')}")
    auth_name, auth_key = AUTH[server["alg"]]
    enc_name, enc_key = ENC[server.get("ealg", "null")]
    enc = enc_key(ck)
    keys = f'auth-trunc "{auth_name}" 0x{auth_key(ik).hex()} 96 enc "{enc_name}" ' + (f"0x{enc.hex()}" if enc else '""')
    sas = ((ue, pcscf, server["spi-s"]),   # UE port-c -> P-CSCF port-s
           (pcscf, ue, client["spi-c"]),   # P-CSCF port-s -> UE port-c
           (pcscf, ue, client["spi-s"]),   # P-CSCF port-c -> UE port-s
           (ue, pcscf, server["spi-c"]))   # UE port-s -> P-CSCF port-c
    return "".join(f"xfrm state add src {s} dst {d} proto esp spi {spi} mode transport {keys}\n" for s, d, spi in sas)


def installed_as(snapshot_text, server):
    """True when the nokeys listing shows the kernel algorithms of the selected alg/ealg on all four SAs."""
    auth, enc = AUTH[server["alg"]][0], ENC[server.get("ealg", "null")][0]
    return snapshot_text.count(f"auth-trunc {auth} ") >= 4 and snapshot_text.count(f"enc {enc} ") >= 4


def out_policy(src, dst, sport, dport, spi):
    """Send one UDP flow through the SA with this SPI."""
    plen = 128 if ":" in src else 32
    return (f"xfrm policy add src {src}/{plen} dst {dst}/{plen} proto udp sport {sport} dport {dport} dir out "
            f"tmpl src {src} dst {dst} proto esp spi {spi} mode transport\n")


def apply(batch):
    p = subprocess.run(["ip", "-batch", "-"], input=batch, capture_output=True, text=True)
    if p.returncode:
        raise OSError(f"ip xfrm failed: {p.stderr.strip()}")


def flush(kind):
    """Remove every SA ("state") or policy ("policy") of the namespace."""
    subprocess.run(["ip", "xfrm", kind, "flush"], check=True, capture_output=True)


def snapshot():
    """States without keys (with counters) and policies; raises when either listing fails."""
    states = subprocess.run(["ip", "-s", "xfrm", "state", "list", "nokeys"], capture_output=True, text=True, check=True).stdout
    policies = subprocess.run(["ip", "xfrm", "policy", "list"], capture_output=True, text=True, check=True).stdout
    return states + "# policies\n" + policies


def sa_packets(snapshot_text):
    """{spi: packets} from `ip -s xfrm state` (the "N(bytes), M(packets)" line under "lifetime current:")."""
    out, spi = {}, None
    for line in snapshot_text.splitlines():
        m = re.search(r"\bspi (0x[0-9a-f]+)", line)
        if m:
            spi = int(m.group(1), 16)
        m = re.match(r"\s*\d+\(bytes\), (\d+)\(packets\)", line)
        if m and spi is not None:
            out[spi] = int(m.group(1))
    return out
