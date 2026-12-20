#!/usr/bin/env python3
"""IMSeption setup, sanity, mutation, capture, and analysis CLI."""

import argparse
import itertools
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
DEFAULT_TESTBED = HERE / "config" / "testbed.yaml"
# --rat selects a testbed profile; --testbed names one explicitly instead.
RAT_TESTBEDS = {"lte": HERE / "config" / "testbed.yaml", "sa": HERE / "config" / "testbed_sa.yaml"}
sys.path.insert(0, str(HERE))

from lib import mutator, profile, runner, subscriber, testbed
from lib.cases import load_cases
from lib.env import read_env, write_env
from lib.plmn import parse_plmn, values
from lib.sim import PySimError, build_new_imsi, program_sim, read_imsi
from lib.ue import detect
from lib.ue.android import Android


class _Progress:
    """Step lines plus one self-updating status line (elapsed time) for long waits."""

    def __init__(self, stream=None):
        self.stream = stream or sys.stdout
        self.tty = self.stream.isatty()
        self.start = time.monotonic()
        self.inline = False
        self.last = None

    def step(self, text):
        self.done()
        print(text, file=self.stream, flush=True)

    def __call__(self, text):
        line = f"  [{int(time.monotonic() - self.start):>3}s] {text}"
        if self.tty:
            self.stream.write("\r\033[K" + line)
            self.stream.flush()
            self.inline = True
        elif text != self.last:
            print(line, file=self.stream, flush=True)
        self.last = text

    def done(self):
        if self.inline:
            self.stream.write("\n")
            self.stream.flush()
            self.inline = False


def _rat(value):
    rat = str(value).lower()
    if rat not in RAT_TESTBEDS:
        raise argparse.ArgumentTypeError(f"invalid RAT {value!r} (choose from LTE, SA)")
    return rat


def _add_common(parser):
    parser.add_argument("--testbed", default=argparse.SUPPRESS)
    parser.add_argument("--rat", type=_rat, default=argparse.SUPPRESS,
                        help="testbed profile: LTE (EPC + srsENB, default) or SA (5GC + srsgNB); case-insensitive")
    parser.add_argument("--verbose", action="store_true", default=argparse.SUPPRESS)


def _testbed_path(args):
    if args.testbed and args.rat:
        raise ValueError("pass either --rat or --testbed, not both")
    if args.testbed:
        return args.testbed
    return str(RAT_TESTBEDS[args.rat or "lte"])


def _parser():
    parser = argparse.ArgumentParser(prog="imseption")
    parser.add_argument("--testbed", default=None)
    parser.add_argument("--rat", type=_rat, default=None,
                        help="testbed profile: LTE (EPC + srsENB, default) or SA (5GC + srsgNB); case-insensitive")
    parser.add_argument("--verbose", action="store_true")
    sub = parser.add_subparsers(dest="cmd", required=True)

    command = sub.add_parser("lint")
    _add_common(command)
    command.add_argument("files", nargs="+")
    command.add_argument("--kamailio-check", action="store_true")

    command = sub.add_parser("render")
    _add_common(command)
    command.add_argument("--case-id", required=True)
    command.add_argument("--suite", required=True)
    command.add_argument("--dry-run", action="store_true")
    command.add_argument("--against")

    command = sub.add_parser("setup")
    _add_common(command)
    command.add_argument("--plmn")
    command.add_argument("--imsi")
    command.add_argument("--ki")
    command.add_argument("--opc")
    command.add_argument("--amf")
    command.add_argument("--imeisv")
    command.add_argument("--msisdn")
    command.add_argument("--sim", action="store_true")
    command.add_argument("--earfcn", type=int,
                         help="LTE: DL EARFCN of the eNB cell, written to srslte/enb.conf (default 3150, band 7)")
    command.add_argument("--reader", default="0")
    command.add_argument("--adm")
    command.add_argument("--gid1")
    command.add_argument("--pysim-shell")
    command.add_argument("--skip-core-restart", action="store_true")
    command.add_argument("--dry-run", action="store_true")
    command.add_argument("--clear-marker", action="store_true")

    command = sub.add_parser("sanity")
    _add_common(command)
    command.add_argument("--bundles", help="iPhone: extracted Carrier Bundles directory of its IPSW; "
                         "saved as the handset's profile source")
    command.add_argument("--run-dir")
    command.add_argument("--clean-start", action="store_true")
    command.add_argument("--restart-mme", action="store_true")

    command = sub.add_parser("downlink")
    _add_common(command)
    command.add_argument("--suite")
    command.add_argument("--case")
    command.add_argument("--case-id")
    command.add_argument("--only")
    command.add_argument("--skip")
    command.add_argument("--repeat", type=int, default=1)
    command.add_argument("--run-dir")
    command.add_argument("--no-group", action="store_true")
    command.add_argument("--restart-per-case", action="store_true")
    command.add_argument("--force", action="store_true")
    command.add_argument("--mutate-at", choices=["enb", "pcscf"],
                         help="where the downlink mutation is applied; the testbed profile's "
                              "`mutate_at` (enb) when not given")

    command = sub.add_parser("analyze")
    _add_common(command)
    command.add_argument("run_dir")

    command = sub.add_parser("core", help="start, stop or inspect the core network (core_compose)")
    _add_common(command)
    command.add_argument("action", choices=["up", "down", "status"],
                         help="down also stops the RAN node from enb_compose first")

    command = sub.add_parser("ran", aliases=["gnb"],
                             help="start, stop or follow the RAN node (enb_compose: srsgnb or srsenb)")
    _add_common(command)
    command.add_argument("action", choices=["up", "down", "logs"])
    command.add_argument("--no-follow", action="store_true",
                         help="ran up: do not follow the RAN log after starting it")

    command = sub.add_parser("profile", help="show the IMS security profile the UE's firmware should apply")
    _add_common(command)
    command.add_argument("action", choices=["show"])
    command.add_argument("--bundles", help="iPhone: extracted Carrier Bundles directory of its IPSW; "
                         "saved as the handset's profile source")

    command = sub.add_parser("restore")
    _add_common(command)

    return parser


def _provision_apns(mcc, mnc, run=subprocess.run):
    """Create the testbed APNs on the attached Android handset when it is rooted; otherwise
    say which APNs to add by hand. Never fails setup."""
    manual = (f"Add two APNs for MCC {mcc} / MNC {mnc} on the UE by hand: APN `internet` "
              "(type default,supl) and APN `ims` (type ims). See docs/REFERENCE.md, 'Handset setup'.")
    try:
        devices, _ = detect.attached(run=run)
        android = [serial for platform, serial in devices if platform == "android"]
        if len(android) != 1:
            if not any(platform == "ios" for platform, _ in devices):
                print(f"APN: no single Android handset on adb. {manual}")
            return
        driver = Android(android[0], run=run)
        if not driver.has_root():
            print(f"APN: handset {android[0]} is not rooted. {manual}")
            return
        for apn, apn_type, created in driver.ensure_apns(mcc, mnc):
            print(f"APN {apn} ({apn_type}) for {mcc}{mnc}: {'created' if created else 'already present'}")
    except (subprocess.CalledProcessError, FileNotFoundError, RuntimeError) as exc:
        print(f"APN: could not create APNs over adb ({exc}). {manual}")


def _setup(args, config, run=subprocess.run):
    env_path = Path(config["repo_root"]) / ".env"
    marker_path = Path(config["repo_root"]) / "dl_framework" / "runs" / ".setup_in_progress"
    if marker_path.exists() and not args.clear_marker:
        raise RuntimeError(
            f"an interrupted setup marker exists at {marker_path}; inspect .env and the core state, "
            "then rerun setup successfully or pass --clear-marker after recovery"
        )
    old = read_env(env_path)
    plmn = args.plmn or (old.get("MCC", "") + old.get("MNC", ""))
    if not plmn:
        raise ValueError("--plmn is required when MCC/MNC are absent from .env")
    mcc, mnc = parse_plmn(plmn)
    old_plmn = old.get("MCC", "") + old.get("MNC", "")
    old_imsi = old.get("UE1_IMSI", "")
    # A PLMN change without an explicit --imsi takes the subscriber from the card in the
    # reader, never from the previous .env entry (which may belong to another card).
    card_imsi = None
    if args.sim or (plmn != old_plmn and not args.imsi):
        shell = args.pysim_shell or config.get("pysim_shell", "pySim-shell.py")
        try:
            card_imsi = read_imsi(shell, args.reader, run=run)
        except (subprocess.CalledProcessError, FileNotFoundError, PySimError) as exc:
            raise ValueError(
                f"changing the PLMN reads the SIM in reader {args.reader}; put the card in the reader "
                f"(or pass --imsi for a card that already carries PLMN {plmn}): {exc}"
            ) from exc
        print(f"SIM in reader {args.reader}: IMSI {card_imsi}")
    if args.imsi:
        imsi = args.imsi
    elif card_imsi:
        imsi = build_new_imsi(card_imsi, plmn)
    else:
        imsi = old_imsi
    write_sim = bool(card_imsi) and (args.sim or not card_imsi.startswith(plmn))
    if not re.fullmatch(r"\d{15}", imsi):
        raise ValueError("--imsi or .env UE1_IMSI must be 15 digits")
    if not imsi.startswith(plmn):
        raise ValueError("IMSI must begin with the selected 5- or 6-digit PLMN")
    if card_imsi and build_new_imsi(card_imsi, plmn) != imsi:
        raise ValueError(f"--imsi {imsi} does not match the SIM in the reader ({card_imsi} -> "
                         f"{build_new_imsi(card_imsi, plmn)} for PLMN {plmn})")
    if (card_imsi and re.fullmatch(r"\d{15}", old_imsi or "")
            and build_new_imsi(old_imsi, plmn) != imsi and not (args.ki and args.opc)):
        raise ValueError(f"the SIM in the reader ({card_imsi}) is not the subscriber in .env ({old_imsi}); "
                         "pass --ki and --opc for this card (K/OPc cannot be read from a SIM)")
    ki = args.ki or old.get("UE1_KI", "")
    opc = args.opc or old.get("UE1_OP", "")
    amf = args.amf or old.get("UE1_AMF", "8000")
    imeisv = args.imeisv if args.imeisv is not None else old.get("UE1_IMEISV", "")
    msisdn = args.msisdn or imsi[-5:]
    if not re.fullmatch(r"[0-9a-fA-F]{32}", ki):
        raise ValueError("--ki or .env UE1_KI must be 32 hexadecimal characters")
    if not re.fullmatch(r"[0-9a-fA-F]{32}", opc):
        raise ValueError("--opc or .env UE1_OP must be 32 hexadecimal characters")
    if not re.fullmatch(r"[0-9a-fA-F]{4}", amf):
        raise ValueError("AMF must be four hexadecimal characters")
    if imeisv and not re.fullmatch(r"\d{16}", imeisv):
        raise ValueError("IMEISV must be 16 digits")
    if not re.fullmatch(r"\d+", msisdn):
        raise ValueError("MSISDN must be numeric")
    old_earfcn = new_earfcn = None
    if args.earfcn is not None:
        if config.get("ran") == "nr":
            raise ValueError("--earfcn sets the LTE eNB (srslte/enb.conf); the 5G SA gNB uses srsran/gnb.yml")
        if not 0 <= args.earfcn <= 262143:
            raise ValueError("--earfcn must be between 0 and 262143")
        old_earfcn, new_earfcn = testbed.enb_earfcn(config), args.earfcn
    derived = values(plmn, imsi)
    changed = {
        "PLMN": old_plmn != plmn,
        "IMSI": old.get("UE1_IMSI") != imsi,
        "subscriber": old.get("UE1_IMSI") != imsi or old.get("UE1_KI") != ki or old.get("UE1_OP") != opc,
        "SIM": write_sim,
        "EARFCN": new_earfcn is not None and new_earfcn != old_earfcn,
    }
    print("IMSeption setup")
    print(f"IMSI: {imsi}")
    print(f"MSISDN: {msisdn}")
    print(f"realm: {derived['realm']}")
    print(f"S-CSCF: {derived['scscf']}")
    print(f"MME host: {derived['mme_host']}")
    if new_earfcn is not None:
        print(f"EARFCN: {old_earfcn} -> {new_earfcn}")
    print("Changed: " + ", ".join(f"{key}={'yes' if value else 'no'}" for key, value in changed.items()))
    if write_sim and not args.adm:
        raise ValueError(f"--adm is required to write PLMN {plmn} to the SIM (card IMSI {card_imsi}); "
                         "ADM authorizes writes to the card's IMSI and ISIM files")
    if args.dry_run:
        print("Dry run: no files, SIM, subscribers, or containers changed.")
        return 0

    if args.clear_marker and marker_path.exists():
        marker_path.unlink()
        print(f"Cleared interrupted setup marker: {marker_path}")

    updates = {
        "MCC": mcc, "MNC": mnc, "UE1_IMSI": imsi, "UE1_KI": ki.upper(), "UE1_OP": opc.upper(),
        "UE1_AMF": amf.upper(), "UE1_IMEISV": imeisv, "UE1_MSISDN": msisdn,
    }
    enb_conf_bytes = testbed.enb_conf(config).read_bytes() if changed["EARFCN"] else None
    env_existed = env_path.exists()
    old_env_bytes = env_path.read_bytes() if env_existed else None
    old_env_mode = env_path.stat().st_mode & 0o777 if env_existed else None
    marker_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with marker_path.open("x", encoding="utf-8") as marker:
            marker.write("setup in progress; inspect .env and core state before retrying\n")
    except FileExistsError as exc:
        raise RuntimeError(
            f"an interrupted setup marker exists at {marker_path}; inspect .env and the core state, "
            "then remove the marker after recovery"
        ) from exc

    env_write_started = False
    earfcn_written = False
    core_restart_attempted = False
    rollback_succeeded = False
    preserve_marker = False
    previous_imsi = old.get("UE1_IMSI")
    previous_subscriber_removed = False

    restart_core = changed["PLMN"] and not args.skip_core_restart
    # Provisioning writes to MongoDB and PyHSS, so a stopped core (e.g. after switching --rat) is started.
    start_core = not restart_core and not testbed.core_running(config, run=run)
    total = (2 + int(restart_core) + int(start_core) + int(write_sim)
             + int(bool(previous_imsi and previous_imsi != imsi)) + int(changed["EARFCN"]))
    progress, step = _Progress(), itertools.count(1)
    try:
        if changed["EARFCN"]:
            progress.step(f"[{next(step)}/{total}] setting the eNB EARFCN to {new_earfcn} and stopping the eNB")
            earfcn_written = True
            testbed.set_enb_earfcn(config, new_earfcn)
            # The eNB reads enb.conf when its container starts; sanity starts it again.
            testbed.compose_down(config, enb=True, run=run)
        progress.step(f"[{next(step)}/{total}] writing .env")
        env_write_started = True
        write_env(env_path, updates)
        if restart_core:
            core_restart_attempted = True
            progress.step(f"[{next(step)}/{total}] recreating the core for the new PLMN (usually 1-3 min)")
            testbed.recreate_core(config, run=run, progress=progress)
            progress.done()
        elif start_core:
            progress.step(f"[{next(step)}/{total}] the core is not running: starting it (usually 1-3 min)")
            testbed.compose_up(config, run=run)
            testbed.wait_core(config, run=run, progress=progress)
            progress.done()

        if write_sim:
            progress.step(f"[{next(step)}/{total}] programming the SIM")
            program_sim(plmn, args.adm, args.pysim_shell or config.get("pysim_shell", "pySim-shell.py"),
                        args.reader, args.gid1, expected_imsi=imsi, run=run)
        if previous_imsi and previous_imsi != imsi:
            progress.step(f"[{next(step)}/{total}] removing the previous subscriber {previous_imsi}")
            subscriber.remove(previous_imsi, config["repo_root"], run=run,
                              mongo_container=config["mongo_container"],
                              mysql_container=config["mysql_container"])
            previous_subscriber_removed = True
        progress.step(f"[{next(step)}/{total}] provisioning the subscriber (5GC/EPC + PyHSS)")
        # 5G SA: keep the IMS session type that sanity matched to this UE (see runner._match_ims_session_type).
        sa_ims_type = None
        if config.get("ran") == "nr" and previous_imsi == imsi:
            try:
                sa_ims_type = subscriber.ims_session_type(imsi, run=run, mongo_container=config["mongo_container"])
            except Exception:
                sa_ims_type = None
            if sa_ims_type not in (1, 2):
                sa_ims_type = None
        subscriber.provision(imsi, config["repo_root"], plmn=plmn, ki=ki.upper(), opc=opc.upper(), amf=amf.upper(),
                             imeisv=imeisv, msisdn=msisdn,
                             pyhss_api=old.get("PYHSS_API", "http://127.0.0.1:8080"), run=run,
                             mongo_container=config["mongo_container"],
                             ims_ipv6=old.get("IMSEPTION_IMS_IPV6", "") == "1", ran=config.get("ran", "lte"),
                             ims_type=sa_ims_type)
        _provision_apns(mcc, mnc, run=run)
        sanity_cmd = "python3 sanity_check.py" + (" --rat sa" if config.get("ran") == "nr" else "")
        if write_sim:
            print(f"Setup completed: SIM programmed for PLMN {plmn} (IMSI {imsi}) and subscriber "
                  "provisioned (read-back verified).")
            print("Next: remove the SIM from the card reader, insert it into the UE, then run "
                  f"`{sanity_cmd}`.")
        else:
            print(f"Setup completed: subscriber {imsi} provisioned (read-back verified).")
            print(f"Next: make sure the UE carries this SIM, then run `{sanity_cmd}`.")
        rollback_succeeded = True
        return 0
    except BaseException as setup_error:
        progress.done()
        try:
            if earfcn_written:
                testbed.enb_conf(config).write_bytes(enb_conf_bytes)
            if env_write_started:
                if env_existed:
                    rollback = env_path.with_name(env_path.name + ".rollback")
                    try:
                        rollback.write_bytes(old_env_bytes)
                        os.chmod(rollback, old_env_mode)
                        os.replace(rollback, env_path)
                    finally:
                        rollback.unlink(missing_ok=True)
                else:
                    env_path.unlink(missing_ok=True)
            if core_restart_attempted:
                testbed.recreate_core(config, run=run)
                print("Setup rollback recreated the core using the restored .env.")
            rollback_succeeded = True
        except BaseException as rollback_error:
            print(
                "setup rollback incomplete: .env may be restored while the core is still running "
                f"with the requested PLMN; inspect both states ({rollback_error}); "
                f"the recovery marker remains at {marker_path}",
                file=sys.stderr,
            )
        if previous_subscriber_removed:
            preserve_marker = True
            message = (
                f"setup failed after the previous subscriber IMSI {previous_imsi} was deleted; "
                f"the recovery marker remains at {marker_path}. Rerun setup successfully or "
                "pass --clear-marker after manual recovery."
            )
            if isinstance(setup_error, Exception):
                raise RuntimeError(message) from setup_error
            print(message, file=sys.stderr)
        raise
    finally:
        if rollback_succeeded and not preserve_marker:
            marker_path.unlink(missing_ok=True)


def _core(action, config, run=None, sleep=None):
    if action in ("up", "down"):
        if action == "down" and config.get("enb_compose"):
            # Never leave the RAN node transmitting without a core behind it.
            print(f"stopping the RAN node first ({Path(config['enb_compose']).name})", flush=True)
            (run or subprocess.run)(["docker", "compose", "-f", str(config["enb_compose"]), "down"], check=False)
        # Stream docker compose's own progress output to the terminal.
        command = testbed.compose_args(config, action)
        if action == "up":
            command.append("-d")
        result = (run or subprocess.run)(command, check=False)
        if action == "up" and result.returncode == 0 and config.get("hss_change_streams_enabled"):
            testbed.ensure_hss_change_streams_ready(config, run=run,
                                                    **({"sleep": sleep} if sleep is not None else {}))
        return result.returncode
    running = testbed._container_names(run=run)
    missing = [name for name in config["containers"] if name not in running]
    print("containers: " + ("all running" if not missing else "missing " + ", ".join(missing)))
    for container in testbed.cx_containers(config):
        if container not in running:
            continue
        try:
            output = testbed.run_command(["docker", "exec", container, "kamcmd", "cdp.list_peers"], run=run).stdout
            state = "open" if testbed._cx_peer_open(output) else "not open"
        except subprocess.CalledProcessError:
            state = "unknown"
        print(f"{container} Diameter peers: {state}")
    active, hss_log_state = testbed.hss_change_streams_status(config, run=run)
    if not config.get("hss_change_streams_enabled"):
        state = "disabled"
    else:
        state = "active" if active else "configured but inactive"
        state += f" (HSS log: {hss_log_state})"
    print(f"HSS change streams: {state}")
    return 0 if not missing else 1


def _remember_bundles(config, ue_name, path):
    """Store an extracted Carrier Bundles directory as the iPhone's profile source."""
    file = Path(config["config_dir"]) / "ue" / f"{ue_name}.yaml"
    device = yaml.safe_load(file.read_text(encoding="utf-8")) or {}
    if str(device.get("vendor") or "").lower() != "apple":
        raise ValueError(f"--bundles applies to iPhones; {ue_name} is vendor {device.get('vendor')}")
    bundles = profile.apple.bundles_dir(path).resolve()
    device["profile"] = {**(device.get("profile") or {}), "source": "file", "path": str(bundles)}
    device["profile"].setdefault("check", "warn")
    file.write_text(yaml.safe_dump(device, sort_keys=False, allow_unicode=True, width=1000), encoding="utf-8")
    print(f"{ue_name}: profile source set to {bundles}")


def _profile_show(config, ue_name):
    device = runner._device_config(config, ue_name)
    result = profile.expected(device, runner._driver(device), runner.profile_store(config, ue_name))
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 1 if result.get("error") else 0


def _follow_ran_log(name, run=None):
    print(f"following `docker logs -f {name}` (Ctrl-C stops following; the RAN node keeps running)", flush=True)
    try:
        (run or subprocess.run)(["docker", "logs", "-f", name], check=False)
    except KeyboardInterrupt:
        print()
    print(f"{name} is still running. Stop it with: python3 imseption.py ran down")
    return 0


def _ran(action, config, run=None, sleep=None, follow=True):
    name = testbed.ran_container(config)
    compose = ["docker", "compose", "-f", str(config["enb_compose"])]
    if action == "down":
        return (run or subprocess.run)(compose + ["down"], check=False).returncode
    if action == "logs":
        return _follow_ran_log(name, run=run)

    print("[1/3] checking the core")
    if _core("status", config, run=run) != 0:
        print("core is not running; start it with: python3 imseption.py core up", file=sys.stderr)
        return 1
    progress = _Progress()
    try:
        testbed.wait_core(config, run=run, progress=progress,
                          **({"sleep": sleep} if sleep is not None else {}))
    except TimeoutError as exc:
        progress.done()
        print(f"core is not ready: {exc}", file=sys.stderr)
        return 1
    progress.done()
    # Recreate so the RAN node re-reads .env (PLMN/TAC) after a setup that changed it.
    print(f"[2/3] starting {name} ({Path(config['enb_compose']).name}, recreated to pick up .env)")
    result = (run or subprocess.run)(compose + ["up", "-d", "--force-recreate"], check=False)
    if result.returncode != 0:
        print(f"docker compose failed to start {name}", file=sys.stderr)
        return result.returncode
    if not follow:
        print(f"{name} started. Follow it with: python3 imseption.py ran logs")
        return 0
    print(f"[3/3] {name} log")
    return _follow_ran_log(name, run=run)


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        if args.verbose and args.cmd != "render":
            print(f"imseption: command={args.cmd}", file=sys.stderr)
        if args.cmd == "lint":
            total = 0
            syntax_cases = []
            for path in args.files:
                cases, errors = load_cases(path)
                total += len(errors)
                for error in errors:
                    print(f"{path}: {error}")
                if not errors:
                    syntax_cases.extend(cases)
            if args.kamailio_check and total == 0:
                from lib.kamailio import check_cases
                syntax_errors = check_cases(syntax_cases, testbed.load_testbed(_testbed_path(args))["repo_root"])
                if syntax_errors is None:
                    print("notice: docker_kamailio image is unavailable; skipped Kamailio syntax check")
                else:
                    total += len(syntax_errors)
                    for error in syntax_errors:
                        print(f"kamailio syntax: {error}")
            print(f"{total} errors")
            return int(bool(total))

        if args.cmd == "render":
            if args.case_id == "baseline":
                case = {"id": "baseline"}
            else:
                cases, errors = load_cases(args.suite)
                if errors:
                    raise ValueError("\n".join(errors))
                case = next((item for item in cases if item["id"] == args.case_id), None)
                if case is None:
                    raise ValueError(f"case not found: {args.case_id}")
            if args.against:
                if not args.dry_run:
                    raise ValueError("--against requires --dry-run")
                with Path(args.against).open("r", encoding="utf-8", newline="") as source:
                    original = source.read()
                print(mutator.apply_ops_text(original, mutator.resolve_case(case)), end="")
            else:
                if args.verbose:
                    print(f"rendering {args.case_id} without installing it", file=sys.stderr)
                print(mutator.render(mutator.resolve_case(case)), end="")
                print("modparams: " + json.dumps(mutator.modparams(case), sort_keys=True))
                if args.dry_run:
                    print("Dry run: no P-CSCF files changed.")
            return 0

        if args.cmd == "setup":
            return _setup(args, testbed.load_testbed(_testbed_path(args)))

        config = testbed.load_testbed(_testbed_path(args))
        if args.cmd == "core":
            return _core(args.action, config)
        if args.cmd == "profile":
            ue_name = detect.resolve(config["config_dir"])
            if args.bundles:
                _remember_bundles(config, ue_name, args.bundles)
            return _profile_show(config, ue_name)
        if args.cmd in ("ran", "gnb"):
            return _ran(args.action, config, follow=not args.no_follow)
        if args.cmd == "sanity":
            ue_name = detect.resolve(config["config_dir"])
            if args.bundles:
                _remember_bundles(config, ue_name, args.bundles)
            result = runner.run_sanity(config, ue_name, args.run_dir, args.clean_start, args.restart_mme)
            print(json.dumps({"run_dir": result["run_dir"], "verdict": result.get("summary") or result["verdict"]}, indent=2))
            return 0 if result["ok"] else 1
        if args.cmd == "downlink":
            if not args.suite and not args.case:
                raise ValueError("downlink requires --suite or --case")
            if args.case_id and not args.suite:
                raise ValueError("--case-id requires --suite")
            if args.mutate_at:
                config["mutate_at"] = args.mutate_at
            path = runner.run_downlink(config, detect.resolve(config["config_dir"]), args.suite, args.case, args.case_id,
                                       args.only, args.skip, args.repeat, args.run_dir, args.no_group, args.force,
                                       restart_per_case=args.restart_per_case)
            print(path)
            return 0
        if args.cmd == "analyze":
            result = runner.analyze_run(args.run_dir, ran=config.get("ran", "lte"))
            print(f"Analyzed {result.get('executed_cases', 0)} cases in {args.run_dir}")
            return 0
        if args.cmd == "restore":
            runner.restore_pcscf(config)
            print("P-CSCF configuration restored and ready.")
            return 0
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip()
        print(f"error: subprocess failed with exit status {exc.returncode}" + (f": {detail}" if detail else ""), file=sys.stderr)
        return 2
    except (ValueError, RuntimeError, FileNotFoundError, TimeoutError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
