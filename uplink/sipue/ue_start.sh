#!/bin/bash
# Start srsUE the way the framework expects:
#   <run_dir>/srsue.out  console (stdout+stderr), flushed per line -> source of UE state such as P-CSCF lines
#   <run_dir>/srsue.in   stdin FIFO kept open: `echo flush > srsue.in` writes ue.log to disk, `echo q > srsue.in` stops srsUE
#   cwd = <run_dir>      srsUE keeps .ctxt (GUTI, K_ASME) here, outside the repo
# Point [log] filename and the [pcap] paths of ue.conf into <run_dir> as well: they hold keys and identities and are not
# relocated by this script.
# Pass this repo's srsue build explicitly: /usr/local/bin/srsue may be a stock build without the P-CSCF change.
# Stop srsUE with `echo q > <run_dir>/srsue.in` or Ctrl-C.
# shortcut: SIGTERM/SIGHUP sent only to this launcher's PID are not forwarded to srsUE; add forwarding when a supervisor
# has to stop it that way.
# usage: sudo sipue/ue_start.sh <srsue binary> <ue.conf> [run_dir=/var/tmp/sipue]
set -euo pipefail
umask 077

srsue_bin=$(realpath "$1")
conf=$(realpath "$2")
run_dir=${3:-/var/tmp/sipue}

mkdir -p "$run_dir"
# a directory someone else created (or a symlink) could expose .ctxt and logs or redirect root's writes
if [ -L "$run_dir" ] || [ "$(stat -c %u "$run_dir")" != "$(id -u)" ]; then
  echo "refusing run_dir $run_dir: symlink or not owned by $(id -un)" >&2
  exit 1
fi
chmod 700 "$run_dir"
cd "$run_dir"
# one launcher per run_dir: a second one would truncate srsue.out and share the FIFO
exec 9> launcher.lock
flock -n 9 || { echo "another ue_start.sh holds $run_dir" >&2; exit 1; }
[ -p srsue.in ] || mkfifo srsue.in
# a writer that never writes keeps srsUE's stdin from hitting EOF; it must not hold the lock
sleep infinity > srsue.in 9>&- &
keeper=$!
trap 'kill $keeper 2>/dev/null' EXIT
# tee -i: on Ctrl-C keep the pipe open so srsUE can still detach instead of dying on SIGPIPE.
# pipefail makes the launcher return srsUE's exit status instead of tee's.
"$srsue_bin" "$conf" < srsue.in 2>&1 | tee -i srsue.out
