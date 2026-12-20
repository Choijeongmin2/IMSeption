#!/bin/bash
# Cases without radio: UE netns <-veth-> fake P-CSCF netns, fake ims_aka with fixed RES/CK/IK. Needs root and the card
# (sipue.sim reads the real ISIM identities, read-only). Scenarios: runner lock, unsupported ESP algorithm, normal B0,
# then every case against a strict and a lax fake P-CSCF, checking each run happened and was recorded.
# usage: sudo sipue/test/b0_loopback.sh [case-id ...]   (KEEP=1 keeps the temporary directory)
set -eu
ONLY="$*"   # read before `set --` below reuses the positional parameters
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d)
UE=sipue_ut PC=sipue_pt
cleanup() { ip netns del $UE 2>/dev/null || true; ip netns del $PC 2>/dev/null || true; [ -n "${KEEP:-}" ] || rm -rf "$T"; }
trap cleanup EXIT
export FAKE_RES=0102030405060708 FAKE_CK=00112233445566778899aabbccddeeff FAKE_IK=ffeeddccbbaa99887766554433221100
export PYTHONDONTWRITEBYTECODE=1
ip netns add $UE; ip netns add $PC
ip link add tun_srsue netns $UE type veth peer name pcscf0 netns $PC
ip -n $UE addr add 2001:db8::1/64 dev tun_srsue nodad; ip -n $PC addr add 2001:db8::2/64 dev pcscf0 nodad
for ns_dev in "$UE tun_srsue" "$UE lo" "$PC pcscf0" "$PC lo"; do set -- $ns_dev; ip -n $1 link set $2 up; done
printf 'Network attach successful. IPv6 interface Id: 0000:0000:0000:0001\nP-CSCF: 2001:db8::2\n' > "$T/srsue.out"
cat > "$T/fake_aka" <<EOF
#!/bin/sh
# --info: what the runner derives identities from when the card's ISIM is empty, with an IMSI that is nobody's
case "\$1" in
  --info) echo '{"result":"ok","imsi":"001011234567890","mcc":"001","mnc":"01"}' ;;
  *) echo '{"result":"ok","res":"$FAKE_RES","ck":"$FAKE_CK","ik":"$FAKE_IK"}' ;;
esac
EOF
chmod +x "$T/fake_aka"
# runner <results subdir> [case file] [extra args]
runner() { (cd "$REPO/sipue" && ip netns exec $UE python3 -m sipue run "${2:-cases/b0.yaml}" --aka "$T/fake_aka" \
            --run-dir "$T" --out "$T/results/$1" "${@:3}"); }
# the same call the runner makes, so the strict fake P-CSCF expects the identity the runner will send
export FAKE_ACCESS_IMPI=$(cd "$REPO/sipue" && python3 -c \
  'import sys; from sipue.run import identity; print(identity(sys.argv[1])["impi"])' "$T/fake_aka")
printf 'impi: "subscriber-b@fake.invalid"\nimpu: "sip:subscriber-b@fake.invalid"\n' > "$T/subscriber_b.yaml"
fail=0

echo "== 1. a second runner in the same netns is refused"
lock="/run/lock/sipue-net-$(ip netns exec $UE stat -L -c %i /proc/self/ns/net).lock"
ip netns exec $UE flock -n "$lock" sleep 5 & holder=$!
sleep 0.5
rc=0; runner lock > "$T/lock.out" 2>&1 || rc=$?
wait $holder
[ $rc -eq 3 ] && echo "PASS refused (rc=3)" || { echo "FAIL rc=$rc"; fail=1; }

echo "== 2. unsupported ESP algorithm: no SA, 2nd REGISTER not sent (transport_unavailable), cleanup done"
FAKE_EALG=aes-gcm FAKE_WAIT=3 ip netns exec $PC python3 "$REPO/sipue/test/fake_pcscf.py" > "$T/pcscf_fail.log" 2>&1 & pc=$!
sleep 1
runner fail > "$T/fail.out" 2>&1 || true
wait $pc || true
d=$(ls -d "$T"/results/fail/*/B0)
python3 - "$d" <<'PY' || fail=1
import json, sys
d = sys.argv[1]
facts, cleanup = json.load(open(d + "/facts.json")), json.load(open(d + "/cleanup.json"))
steps = [json.loads(l).get("step") for l in open(d + "/sip.jsonl")]
ok = facts.get("sa.installed") is False and facts.get("second.status") == "transport_unavailable" \
     and "error" not in facts and "second" not in steps and all(v == "ok" for v in cleanup.values())
print(("PASS" if ok else "FAIL"), facts.get("sa.problem"), facts.get("second.status"), cleanup)
sys.exit(0 if ok else 1)
PY

echo "== 2b. SA install fails half-way (duplicate server SPIs): nothing partial stays, 2nd REGISTER not sent"
FAKE_SPI_PC=300002 FAKE_WAIT=3 ip netns exec $PC python3 "$REPO/sipue/test/fake_pcscf.py" > "$T/pcscf_dup.log" 2>&1 & pc=$!
sleep 1
runner dup > "$T/dup.out" 2>&1 || true
wait $pc || true
d=$(ls -d "$T"/results/dup/*/B0)
python3 - "$d" <<'PY' || fail=1
import json, sys
d = sys.argv[1]
facts, cleanup = json.load(open(d + "/facts.json")), json.load(open(d + "/cleanup.json"))
steps = [json.loads(l).get("step") for l in open(d + "/sip.jsonl")]
ok = facts.get("sa.problem") == "ip xfrm state add failed" and facts.get("second.status") == "transport_unavailable" \
     and "spi" not in open(d + "/xfrm_after_install.txt").read() and "error" not in facts and "second" not in steps \
     and all(v == "ok" for v in cleanup.values())
print(("PASS" if ok else "FAIL"), facts.get("sa.problem"), facts.get("second.status"), cleanup)
sys.exit(0 if ok else 1)
PY

echo "== 3. normal B0"
ip netns exec $PC python3 "$REPO/sipue/test/fake_pcscf.py" > "$T/pcscf.log" 2>&1 & pc=$!
sleep 1
runner ok
wait $pc && pc_rc=0 || pc_rc=$?
cat "$T/pcscf.log"
f=$(ls "$T"/results/ok/*/B0/facts.json)
python3 - "$f" "$pc_rc" <<'PY' || fail=1
import json, sys
facts = json.load(open(sys.argv[1]))
want = {"first.status": 401, "aka.result": "ok", "sa.installed": True, "second.status": 200, "capture.dropped": 0,
        "second.sent_as": "esp", "second.final_via": "esp", "first.ss.ealg": "aes-cbc", "first.ss.offered": True,
        "first.auth.algorithm": "AKAv1-MD5"}
bad = {k: facts.get(k) for k, v in want.items() if facts.get(k) != v}
cleanup = json.load(open(sys.argv[1].replace("facts.json", "cleanup.json")))
ok = not bad and sys.argv[2] == "0" and all(v == "ok" for v in cleanup.values())
print("cleanup:", cleanup)
print("PASS" if ok else f"FAIL {bad}")
sys.exit(0 if ok else 1)
PY
echo "== 3b. --pcscf picks by index; an index pointing elsewhere stops before sending"
mkdir -p "$T/two"
printf 'Network attach successful.\nP-CSCF: 2001:db9::ff\nP-CSCF: 2001:db8::2\n' > "$T/two/srsue.out"
ip netns exec $PC python3 "$REPO/sipue/test/fake_pcscf.py" > "$T/pcscf_idx.log" 2>&1 & pc=$!
sleep 1
(cd "$REPO/sipue" && ip netns exec $UE python3 -m sipue run cases/b0.yaml --aka "$T/fake_aka" --run-dir "$T/two" \
    --out "$T/results/idx" --pcscf 2) > "$T/idx.out" 2>&1 || true
wait $pc || true
rc=0
(cd "$REPO/sipue" && ip netns exec $UE python3 -m sipue run cases/b0.yaml --aka "$T/fake_aka" --run-dir "$T/two" \
    --out "$T/results/idx1" --pcscf 1) > "$T/idx1.out" 2>&1 || rc=$?
python3 - "$T" "$rc" <<'PY' || fail=1
import glob, json, sys
T, rc = sys.argv[1:]
ok2 = [d for d in glob.glob(T + "/results/idx/*/B0/") if json.load(open(d + "meta.json")).get("pcscf") == "2001:db8::2"]
facts = json.load(open(ok2[0] + "facts.json")) if ok2 else {}
bad1 = glob.glob(T + "/results/idx1/*/B0/facts.json")
sent = any(json.loads(l)["dir"] == "tx" for f in bad1 for l in open(f.replace("facts.json", "sip.jsonl")))
ok = bool(ok2) and facts.get("second.status") == 200 and rc == "2" and not sent
print(("PASS" if ok else "FAIL"), "index 2 ->", ok2[0].split("/")[-3] if ok2 else None,
      facts.get("second.status"), "| index 1 rc", rc, "sent", sent)
sys.exit(0 if ok else 1)
PY

echo "== 4. every case against a strict and a lax P-CSCF: it does what the case defines and records the exchange"
cases="B0 00_deregister U1-auth-akav2 U1-auth-md5 U1-auth-bogus U1-no-sc U1-no-secagree UV2
UW1-des UW1-md5 U1-alg-null U1-alg-bogus U1-spi U1-port UV3 U2-no-sc U2-no-sv UV6-a UV6-b UV4-a UV4-b"
ran=0
for id in $cases; do
  [ -z "$ONLY" ] || [[ " $ONLY " == *" $id "* ]] || continue
  ran=$((ran + 1))
  file=cases/$id.yaml; [ $id = B0 ] && file=cases/b0.yaml
  extra=(); [ $id = UV3 ] && extra=(--vars "$T/subscriber_b.yaml")
  for mode in strict lax; do
    FAKE_MODE=$mode ip netns exec $PC python3 "$REPO/sipue/test/fake_pcscf.py" > "$T/pcscf_${id}_$mode.log" 2>&1 & pc=$!
    sleep 0.5
    runner "$id-$mode" "$file" "${extra[@]}" > "$T/run_${id}_$mode.out" 2>&1 || true
    kill $pc 2>/dev/null || true; wait $pc 2>/dev/null || true
    # what the network answered is for a person to read; this only checks the run happened and was recorded
    if python3 - "$T/results/$id-$mode" "$REPO/sipue/$file" <<'PY'
import glob, json, sys, yaml
root, case_file = sys.argv[1:]
dirs = glob.glob(root + "/*/*/")
if len(dirs) != 1:
    sys.exit(print("  no single evidence directory:", dirs) or 1)
d = dirs[0]
facts, cleanup, secagree = (json.load(open(d + n)) for n in ("facts.json", "cleanup.json", "secagree.json"))
tx = {json.loads(line)["step"] for line in open(d + "sip.jsonl") if json.loads(line)["dir"] == "tx"}
problems = [f"error {facts['error']}"] if "error" in facts else []
problems += [f"cleanup {cleanup}"] if any(v != "ok" for v in cleanup.values()) else []
if yaml.safe_load(open(case_file)).get("stop_after") == "first" or facts.get("first.outcome") != "challenge":
    problems += ["2nd REGISTER sent after a stop"] if "second" in tx else []
else:
    problems += [] if isinstance(facts.get("second.status"), int) else [f"no 2nd exchange: {facts.get('second.status')}"]
    problems += [] if secagree.get("consistency", {}).get("second.transport") == "ok" else ["transport not as asked"]
    if facts.get("sa.installed"):
        problems += [] if secagree["installed"].get("kernel_algorithms_match") else ["kernel SA algorithms differ"]
print(f'  first={facts.get("first.status")}/{facts.get("first.outcome")} '
      f'second={facts.get("second.status")}' + ("; " + "; ".join(problems) if problems else ""), end="")
sys.exit(1 if problems else 0)
PY
    then echo " PASS $id $mode"; else echo " <- FAIL $id $mode ($T/run_${id}_$mode.out)"; fail=1; KEEP=1; fi
  done
done
[ $ran -gt 0 ] || { echo "FAIL no case matched '$ONLY'"; fail=1; }
[ $fail -eq 0 ] && echo "b0_loopback: ok" || { echo "b0_loopback: FAILED"; exit 1; }
