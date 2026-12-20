#!/bin/bash
# Run cases one at a time against an attached srsUE, each in its own process (R5, R6).
# Defaults come from sipue/config.yaml; an option here wins.
# usage: sudo sipue/run_cases.sh [options] [case-id ...]
#   --aka <path>     the built sipue/ims_aka (config: aka)
#   --gap <s>        seconds between cases; the network sees them back to back (config: gap)
#   --pcscf one|all  test one P-CSCF (the one each case names) or every P-CSCF this attach handed out (config: pcscf)
#   --out <dir>      evidence root, root-owned, outside the repository (config: out)
#   --run-dir <dir>  srsUE run dir written by ue_start.sh (config: run_dir)
#   --netns <name>   UE netns (config: netns)
#   --vars <file>    YAML overriding case vars, kept outside the repository (config: vars)
#   --profile <name> carrier templates under profiles/ to use for every case (config: profile)
# Every case of one invocation lands in one session directory, <out>/<carrier>, then <carrier>2 next time.
#   --dereg          run 00_deregister after every case instead of only at the end
#   --dry-run        print the commands without sending anything
# Without case ids: b0, then every other case except 00_deregister, then 00_deregister. A case whose vars are null
# (UV3) is skipped unless --vars is given; naming it explicitly always runs it.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
setting() {   # setting <key> <fallback>: one value from sipue/config.yaml
  python3 -c "
import os, sys, yaml
p = os.path.join(sys.argv[1], 'config.yaml')
v = ((yaml.safe_load(open(p)) or {}) if os.path.exists(p) else {}).get(sys.argv[2])
print(os.path.expanduser(v) if isinstance(v, str) else sys.argv[3] if v is None else v)" "$HERE" "$1" "$2"
}
AKA= GAP= PCSCF= OUT= RUN_DIR= NETNS= VARS= PROFILE= DEREG= DRY= SESSION=
while [ $# -gt 0 ]; do
  case $1 in
    --aka) AKA=$2; shift 2;;
    --gap) GAP=$2; shift 2;;
    --pcscf) PCSCF=$2; shift 2;;
    --out) OUT=$2; shift 2;;
    --run-dir) RUN_DIR=$2; shift 2;;
    --netns) NETNS=$2; shift 2;;
    --vars) VARS=$2; shift 2;;
    --profile) PROFILE=$2; shift 2;;
    --dereg) DEREG=1; shift;;
    --dry-run) DRY=1; shift;;
    -h|--help) sed -n '2,16p' "$0"; exit 0;;
    --*) echo "unknown option $1" >&2; exit 2;;
    *) break;;
  esac
done
# unset options fall back to config.yaml; --aka, --out, --run-dir and --vars are left to the runner, which reads it
[ -n "$GAP" ] || GAP=$(setting gap 1)
[ -n "$NETNS" ] || NETNS=$(setting netns ue1)
[ -n "$PCSCF" ] || PCSCF=$(setting pcscf one)
case $PCSCF in
  one) TARGETS=("");;                      # empty: each case keeps the P-CSCF it names
  all) mapfile -t FOUND < <(cd "$HERE" && ip netns exec "$NETNS" python3 -B -m sipue pcscfs --run-dir "${RUN_DIR:-$(setting run_dir /var/tmp/sipue)}" 2>/dev/null)
       [ "${#FOUND[@]}" -gt 0 ] || { echo "--pcscf all: no reachable P-CSCF; is srsUE attached?" >&2; exit 2; }
       TARGETS=($(seq 1 "${#FOUND[@]}"))
       echo "P-CSCFs this attach: ${FOUND[*]}" >&2;;
  *) echo "--pcscf takes one or all (a case file names its own target)" >&2; exit 2;;
esac
if [ $# -gt 0 ]; then
  CASES=("$@")
else
  CASES=(b0)
  for f in "$HERE"/cases/*.yaml; do
    id=$(basename "$f" .yaml)
    [ "$id" = b0 ] || [ "$id" = 00_deregister ] || {
      if [ -z "$VARS" ] && [ -z "$(setting vars '')" ] && grep -q ': null' "$f"; then
        echo "$id: skipped, its vars need --vars <file>" >&2
      else
        CASES+=("$id")
      fi
    }
  done
  CASES+=(00_deregister)
fi

run_one() {   # run_one <case id> [1-based P-CSCF index]
  local file="$HERE/cases/$1.yaml" args=(run "cases/$1.yaml")
  [ -f "$file" ] || { echo "$1: no such case ($file)" >&2; return 2; }
  [ -z "$AKA" ] || args+=(--aka "$AKA")
  [ -z "$OUT" ] || args+=(--out "$OUT")
  [ -z "$RUN_DIR" ] || args+=(--run-dir "$RUN_DIR")
  [ -z "${2:-}" ] || args+=(--pcscf "$2")
  [ -z "$VARS" ] || args+=(--vars "$VARS")
  [ -z "$PROFILE" ] || args+=(--profile "$PROFILE")
  [ -z "$SESSION" ] || args+=(--session "$SESSION")
  if [ -n "$DRY" ]; then
    echo "ip netns exec $NETNS python3 -B -m sipue ${args[*]}"
    return 0
  fi
  (cd "$HERE" && ip netns exec "$NETNS" python3 -B -m sipue "${args[@]}") | grep -E " -> |^evidence:|^precondition|^error|^another|^refusing"
  return "${PIPESTATUS[0]}"
}

if [ -z "$DRY" ]; then
  sess=(session)
  [ -z "$OUT" ] || sess+=(--out "$OUT")
  [ -z "$PROFILE" ] || sess+=(--profile "$PROFILE")
  SESSION=$(cd "$HERE" && python3 -B -m sipue "${sess[@]}") || exit $?
  echo "session: ${OUT:-$(setting out /var/tmp/sipue/results)}/$SESSION"
fi

rc=0
for id in "${CASES[@]}"; do
  for target in "${TARGETS[@]}"; do
    run_one "$id" "$target" || rc=$?
    if [ -n "$DEREG" ] && [ "$id" != 00_deregister ]; then
      sleep "$GAP"
      run_one 00_deregister "$target" || rc=$?
    fi
    sleep "$GAP"
  done
done
exit $rc
