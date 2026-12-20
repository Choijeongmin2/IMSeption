"""python3 -B -m sipue run <case.yaml>   (as root inside the UE netns, from sipue/; -B keeps root-owned
__pycache__ out of the repository). Defaults come from sipue/config.yaml; a flag given here wins."""
import argparse
import os

from .run import REPO, load_config, run

cfg = load_config()
parser = argparse.ArgumentParser(prog="python3 -m sipue", epilog="defaults for --aka/--run-dir/--out/--vars come from "
                                                                "sipue/config.yaml")
sub = parser.add_subparsers(dest="cmd", required=True)
cmd = sub.add_parser("run", help="run one case")
cmd.add_argument("case")
cmd.add_argument("--aka", default=cfg.get("aka", os.path.join(REPO, "build/sipue/ims_aka")),
                 help="the built sipue/ims_aka; by default the one README step 3 builds")
cmd.add_argument("--run-dir", default=cfg.get("run_dir", "/var/tmp/sipue"),
                 help="ue_start.sh run_dir (srsue.out, srsue.in, ue.log)")
cmd.add_argument("--out", default=cfg.get("out", "/var/tmp/sipue/results"), help="evidence root, outside the repository")
cmd.add_argument("--vars", default=cfg.get("vars"),
                 help="YAML vars kept outside the repository, overlaid on the case's (subscriber B of UV3)")
cmd.add_argument("--pcscf", help="override the case: an address, or a 1-based index into the P-CSCFs srsUE printed")
cmd.add_argument("--profile", default=cfg.get("profile"),
                 help="override the case: the carrier templates under sipue/profiles/ to render")
cmd.add_argument("--session", help="evidence session directory under --out; run_cases.sh names one for the campaign")

show = sub.add_parser("pcscfs", help="print the P-CSCFs of this attach that the UE can reach, one per line")
show.add_argument("--run-dir", default=cfg.get("run_dir", "/var/tmp/sipue"))

new = sub.add_parser("session", help="make the next evidence session directory and print its name")
new.add_argument("--out", default=cfg.get("out", "/var/tmp/sipue/results"))
new.add_argument("--profile", default=cfg.get("profile"))

args = parser.parse_args()
if args.cmd == "session":
    import os

    from .run import next_dir
    if not args.profile:
        parser.error("no carrier profile: pass --profile <name>, or set profile: in sipue/config.yaml")
    print(os.path.basename(next_dir(args.out, args.profile)))
    raise SystemExit(0)
if args.cmd == "pcscfs":
    from .run import usable_pcscfs
    print("\n".join(usable_pcscfs(args.run_dir)))
    raise SystemExit(0)
if not os.path.exists(args.aka):
    parser.error(f"no ims_aka at {args.aka}: build it (README step 3), or pass --aka <path>")
raise SystemExit(run(args.case, args.aka, args.out, args.run_dir, args.vars, args.pcscf, args.profile,
                     args.session))
