"""Docker Compose, host preparation, and readiness helpers."""

import ipaddress
import re
import subprocess
import time
from pathlib import Path

import yaml


def load_testbed(path="dl_framework/config/testbed.yaml"):
    path = Path(path).resolve()
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    root = Path(config.get("repo_root", "../.."))
    config["repo_root"] = (path.parent / root).resolve()
    for key in ("core_compose", "enb_compose", "hss_change_streams_compose"):
        if key not in config:
            continue
        compose = Path(config[key])
        config[key] = compose if compose.is_absolute() else config["repo_root"] / compose
    config["config_dir"] = path.parent
    env_path = config["repo_root"] / ".env"
    env_values = {}
    if env_path.exists():
        for line in env_path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#") and "=" in stripped:
                name, value = stripped.split("=", 1)
                env_values[name.strip()] = value.strip().strip('"').strip("'")
    config["smsc_http_url"] = re.sub(
        r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", lambda match: env_values.get(match.group(1), ""),
        str(config.get("smsc_http_url", "http://${SMSC_IP}:7090")),
    )
    # The HSS change-stream override only exists for the EPC profile; a 5G SA profile
    # has no hss container, so the .env flag is ignored when the profile omits it.
    config["hss_change_streams_enabled"] = ("hss_change_streams_compose" in config and
                                            env_values.get("IMSEPTION_HSS_CHANGE_STREAMS", "").lower()
                                            in {"1", "true", "yes", "on"})
    config["ran"] = str(config.get("ran", "lte")).lower()
    return config


def run_command(args, run=None, **kwargs):
    return (run or subprocess.run)(args, check=True, text=True, capture_output=True, **kwargs)


def compose_args(config, *action):
    compose_file = config["core_compose"]
    if isinstance(compose_file, (list, tuple)):
        files = list(compose_file)
    else:
        files = [compose_file]
    override = config.get("hss_change_streams_compose")
    if config.get("hss_change_streams_enabled") and override:
        files.append(override)
    command = ["docker", "compose"]
    for path in files:
        command.extend(("-f", str(path)))
    return command + list(action)


def compose(compose_file, *action, run=None):
    if isinstance(compose_file, dict):
        command = compose_args(compose_file, *action)
    else:
        files = list(compose_file) if isinstance(compose_file, (list, tuple)) else [compose_file]
        command = ["docker", "compose"]
        for path in files:
            command.extend(("-f", str(path)))
        command.extend(action)
    return run_command(command, run=run)


def compose_up(config, enb=False, run=None):
    key = "enb_compose" if enb else "core_compose"
    if not enb:
        _refuse_other_core(config, run=run)
    result = compose(config[key] if enb else config, "up", "-d", run=run)
    if not enb and config.get("hss_change_streams_enabled"):
        ensure_hss_change_streams_ready(config, run=run)
    return result


def _refuse_other_core(config, run=None):
    """The LTE and SA cores share container names and the Docker network, so only one can be up."""
    sa = config.get("ran") == "nr"
    marker, other = ("mme", "lte") if sa else ("amf", "sa")
    if marker in _container_names(run=run):
        raise RuntimeError(f"the {other.upper()} core is running ({marker} is up); stop it first: "
                           f"python3 run_dltest.py --rat {other} core down")


def core_running(config, run=None):
    """Whether every container of this profile's core is up."""
    containers = set(config.get("containers") or ())
    return not containers or containers <= _container_names(run=run)


def ran_container(config):
    """Container name of the RAN node (srsenb or srsgnb) defined by enb_compose."""
    compose_file = yaml.safe_load(Path(config["enb_compose"]).read_text(encoding="utf-8")) or {}
    name, service = next(iter((compose_file.get("services") or {}).items()))
    return service.get("container_name") or name


EARFCN_LINE = re.compile(r"^(dl_earfcn[ \t]*=[ \t]*)(\d+)[ \t]*$", re.MULTILINE)


def enb_conf(config):
    """srsenb configuration of the LTE profile; its [rf] dl_earfcn sets the cell (single-cell rr.conf)."""
    return Path(config["repo_root"]) / "srslte" / "enb.conf"


def enb_earfcn(config):
    found = EARFCN_LINE.search(enb_conf(config).read_text(encoding="utf-8"))
    if found is None:
        raise ValueError(f"no `dl_earfcn = <n>` line in {enb_conf(config)}")
    return int(found.group(2))


def set_enb_earfcn(config, earfcn):
    path = enb_conf(config)
    text, count = EARFCN_LINE.subn(lambda match: f"{match.group(1)}{int(earfcn)}", path.read_text(encoding="utf-8"),
                                   count=1)
    if not count:
        raise ValueError(f"no `dl_earfcn = <n>` line in {path}")
    path.write_text(text, encoding="utf-8")


def compose_down(config, enb=False, run=None):
    key = "enb_compose" if enb else "core_compose"
    return compose(config[key] if enb else config, "down", run=run)


def ensure_mongo_replica_set(config, run=None, sleep=time.sleep, timeout_s=30):
    env_path = Path(config["repo_root"]) / ".env"
    env = {}
    if env_path.exists():
        for line in env_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                env[key.strip()] = value.strip().strip('"').strip("'")
    host = env.get("MONGO_IP", "mongo")
    js = (
        "try { rs.status(); print('already initialized'); } catch (e) { "
        "if (e.codeName !== 'NotYetInitialized' && !String(e).includes('not yet initialized')) throw e; "
        f"rs.initiate({{_id:'rs0',members:[{{_id:0,host:{host!r} + ':27017'}}]}}); "
        "}"
    )
    command = ["docker", "exec", config.get("mongo_container", "mongo"), "mongosh",
               "--quiet", "--eval", js]
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return run_command(command, run=run)
        except (subprocess.CalledProcessError, FileNotFoundError):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            sleep(min(1, remaining))


def wait_mongo_primary(config, run=None, sleep=time.sleep, timeout_s=30):
    command = ["docker", "exec", config.get("mongo_container", "mongo"), "mongosh",
               "--quiet", "--eval", "JSON.stringify(rs.status().myState === 1)"]
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = run_command(command, run=run)
            if result.stdout.strip().lower() == "true":
                return
        except (subprocess.CalledProcessError, FileNotFoundError):
            pass
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"Mongo replica set did not reach PRIMARY within {timeout_s}s")
        sleep(min(1, remaining))


def hss_change_stream_log_state(text):
    state = "missing"
    for line in (text or "").splitlines():
        if re.search(r"Change Streams are Enabled\.", line, re.IGNORECASE):
            state = "enabled"
        elif re.search(r"Change Stream Error", line, re.IGNORECASE):
            state = "error"
    return state


def _hss_configured(config, run=None):
    path = "/open5gs/install/etc/open5gs/hss.yaml"
    result = run_command(["docker", "exec", config.get("hss_container", "hss"), "cat", path], run=run)
    try:
        parsed = yaml.safe_load(result.stdout) or {}
    except yaml.YAMLError:
        return False
    if not isinstance(parsed, dict):
        return False
    section = parsed.get("hss") or {}
    return bool(isinstance(section, dict) and section.get("use_mongodb_change_stream"))


def _hss_log_text(config, run=None, offset=None):
    if offset is None:
        result = run_command(["docker", "exec", config.get("hss_container", "hss"), "cat",
                              "/open5gs/install/var/log/open5gs/hss.log"], run=run)
        return result.stdout + result.stderr
    current = hss_log_offset(config, run=run)
    if current >= offset:
        return hss_log_since(config, offset, run=run)
    return _hss_log_text(config, run=run)


def _wait_hss_change_stream_log(config, *, run=None, sleep=time.sleep, timeout_s=30, offset=None):
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            state = hss_change_stream_log_state(_hss_log_text(config, run=run, offset=offset))
        except (subprocess.CalledProcessError, FileNotFoundError):
            state = "unavailable"
        if state in {"enabled", "error"}:
            return state
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return state
        sleep(min(1, remaining))


def ensure_hss_change_streams_ready(config, run=None, sleep=time.sleep, timeout_s=30):
    timeout_s = config.get("timeouts", {}).get("hss_change_stream_wait_s", timeout_s)
    ensure_mongo_replica_set(config, run=run)
    wait_mongo_primary(config, run=run, sleep=sleep,
                       timeout_s=config.get("timeouts", {}).get("core_ready_s", timeout_s))
    state = _wait_hss_change_stream_log(config, run=run, sleep=sleep, timeout_s=timeout_s)
    if state == "enabled":
        return
    try:
        offset = hss_log_offset(config, run=run)
    except (subprocess.CalledProcessError, FileNotFoundError, ValueError):
        offset = None
    run_command(["docker", "restart", config.get("hss_container", "hss")], run=run)
    state = _wait_hss_change_stream_log(config, run=run, sleep=sleep, timeout_s=timeout_s,
                                        offset=offset)
    if state != "enabled":
        raise RuntimeError(
            "core up failed: HSS change streams are not enabled after restarting "
            f"{config.get('hss_container', 'hss')} (HSS log state: {state})"
        )


def hss_change_streams_status(config, run=None):
    if not config.get("hss_change_streams_enabled"):
        return False, "disabled"
    try:
        rs = run_command(["docker", "exec", config.get("mongo_container", "mongo"), "mongosh", "--quiet",
                          "--eval", "JSON.stringify(rs.status().ok === 1 && rs.conf()._id === 'rs0')"],
                         run=run).stdout.strip()
        configured = _hss_configured(config, run=run)
        log_state = hss_change_stream_log_state(_hss_log_text(config, run=run))
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False, "unavailable"
    return rs.lower() == "true" and configured and log_state == "enabled", log_state


def hss_log_offset(config, run=None):
    result = run_command(["docker", "exec", config.get("hss_container", "hss"), "wc", "-c",
                          "/open5gs/install/var/log/open5gs/hss.log"], run=run)
    values = result.stdout.split()
    if not values or not values[0].isdigit():
        raise ValueError("could not read the HSS log size")
    return int(values[0])


def hss_log_since(config, offset, run=None):
    result = run_command(["docker", "exec", config.get("hss_container", "hss"), "tail", "-c",
                          f"+{int(offset) + 1}", "/open5gs/install/var/log/open5gs/hss.log"], run=run)
    return result.stdout + result.stderr


def _core_log(config, nf=None):
    """Container and log file of the network function that logs the UE's mobility events: the MME,
    or in the SA profile the AMF (`nf="smf"` for its session events)."""
    if config.get("ran") == "nr":
        nf = nf or "amf"
        return config.get(f"{nf}_container", nf), f"/open5gs/install/var/log/open5gs/{nf}.log"
    return config.get("mme_container", "mme"), "/open5gs/install/var/log/open5gs/mme.log"


def mme_log_offset(config, run=None, nf=None):
    container, path = _core_log(config, nf)
    result = run_command(["docker", "exec", container, "wc", "-c", path], run=run)
    values = result.stdout.split()
    if not values or not values[0].isdigit():
        raise ValueError(f"could not read the size of {path}")
    return int(values[0])


def mme_log_since(config, offset, run=None, nf=None):
    container, path = _core_log(config, nf)
    command = ["docker", "exec", container, "tail", "-c", f"+{int(offset) + 1}", path]
    result = run_command(command, run=run)
    return result.stdout + result.stderr


def recreate_core(config, run=None, sleep=time.sleep, on_up=None, progress=None):
    if progress:
        progress("stopping the core (docker compose down)")
    compose_down(config, run=run)
    if progress:
        progress("starting the core (docker compose up -d)")
    result = compose_up(config, run=run)
    if on_up:
        on_up()
    wait_core(config, run=run, sleep=sleep, progress=progress)
    return result


def ensure_sudo(run=None):
    """Authenticate sudo on the terminal (prompt and errors visible) and cache it."""
    (run or subprocess.run)(["sudo", "-v"], check=True)


def prepare_host(log=None, run=None):
    results = []
    commands = [
        (["sudo", "ufw", "disable"], False),
        (["sudo", "sysctl", "-w", "net.ipv4.ip_forward=1"], False),
        (["sudo", "cpupower", "frequency-set", "-g", "performance"], True),
    ]
    for command, warning_only in commands:
        try:
            result = run_command(command, run=run)
            entry = {"command": command, "ok": True, "stdout": result.stdout.strip(), "warning": False}
        except (subprocess.CalledProcessError, FileNotFoundError) as exc:
            entry = {"command": command, "ok": False, "stdout": getattr(exc, "stdout", "") or "",
                     "stderr": getattr(exc, "stderr", str(exc)) or str(exc), "warning": warning_only}
            if not warning_only:
                raise
        results.append(entry)
        if log:
            log("WARNING" if entry.get("warning") and not entry["ok"] else "INFO", f"host prep: {command} -> {'ok' if entry['ok'] else 'failed'}")
    return results


# The IPv6 addressing of the test network. The IMS pool is fixed in smf.yaml and upf_init.sh;
# the container addresses default to the ones in the Compose file.
IMS_IPV6_POOL = "2001:230:babe::/48"
DEFAULT_PCSCF_IPV6 = "fd00:172:22::1:21"
DEFAULT_UPF_IPV6 = "fd00:172:22::1:8"


def pcscf_addresses(env):
    """Every address the P-CSCF answers on: IPv4, and IPv6 for UEs that register over it."""
    return [item for item in ((env or {}).get("PCSCF_IP", ""),
                              (env or {}).get("PCSCF_IPV6") or DEFAULT_PCSCF_IPV6) if item]


def _plaintext_route6(env, run=None):
    """Host route for raw plaintext MESSAGE probes toward a UE that registered over IPv6."""
    upf = (env or {}).get("UPF_IPV6") or DEFAULT_UPF_IPV6
    try:
        run_command(["sudo", "-n", "ip", "-6", "route", "replace", IMS_IPV6_POOL, "via", upf], run=run)
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        return {"available": False, "upf_ip": upf,
                "error": f"ip -6 route replace failed: {getattr(exc, 'stderr', '') or exc}"}
    return {"available": True, "upf_ip": upf, "network": IMS_IPV6_POOL}


def prepare_plaintext_route(env, run=None):
    """Install and verify the host route used by raw plaintext MESSAGE probes."""
    values = {name: str((env or {}).get(name, "")).strip()
              for name in ("PCSCF_IP", "UE_IPV4_IMS", "UPF_IP")}
    missing = [name for name, value in values.items() if not value]
    if missing:
        return {"available": False, "reason": "route_configuration_missing",
                "error": "missing .env value(s): " + ", ".join(missing), **values}
    try:
        pcscf_ip = ipaddress.IPv4Address(values["PCSCF_IP"])
        network = ipaddress.ip_network(values["UE_IPV4_IMS"], strict=False)
        upf_ip = ipaddress.IPv4Address(values["UPF_IP"])
        if network.version != 4:
            raise ValueError("UE_IPV4_IMS must be an IPv4 network")
        target = next(network.hosts(), network.network_address)
    except ValueError as exc:
        return {"available": False, "reason": "route_configuration_invalid", "error": str(exc), **values}

    replace = ["sudo", "-n", "ip", "route", "replace", str(network), "via", str(upf_ip)]
    lookup = ["ip", "route", "get", str(target)]
    try:
        replaced = run_command(replace, run=run)
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        stderr = getattr(exc, "stderr", "") or str(exc)
        reason = ("sudo_credential_expired" if re.search(
            r"password is required|a terminal is required|no tty present", stderr, re.IGNORECASE
        ) else "route_replace_failed")
        return {"available": False, "reason": reason,
                "error": f"ip route replace failed: {stderr}", "route_command": replace,
                "lookup_command": lookup, "target": str(target), "pcscf_ip": str(pcscf_ip),
                "upf_ip": str(upf_ip), "stdout": ""}
    try:
        verified = run_command(lookup, run=run)
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        stderr = getattr(exc, "stderr", "") or str(exc)
        return {"available": False, "reason": "route_lookup_failed",
                "error": f"ip route get failed: {stderr}", "route_command": replace,
                "lookup_command": lookup, "target": str(target), "pcscf_ip": str(pcscf_ip),
                "upf_ip": str(upf_ip), "stdout": getattr(replaced, "stdout", "").strip()}

    output = getattr(verified, "stdout", "") or ""
    match = re.search(r"\bvia\s+(\S+)", output)
    next_hop = match.group(1) if match else None
    available = next_hop == str(upf_ip)
    return {
        "available": available,
        "reason": "" if available else "route_next_hop_mismatch",
        "error": "" if available else f"ip route get used next hop {next_hop or '<none>'}; expected {upf_ip}",
        "route_command": replace, "lookup_command": lookup, "target": str(target),
        "pcscf_ip": str(pcscf_ip), "upf_ip": str(upf_ip), "next_hop": next_hop,
        "stdout": output.strip(), "ipv6": _plaintext_route6(env, run=run),
    }


def _container_names(run=None):
    result = run_command(["docker", "ps", "--format", "{{.Names}}"], run=run)
    return {line.strip() for line in result.stdout.splitlines() if line.strip()}


def wait_containers(names, timeout_s, interval_s=2, run=None, sleep=time.sleep, progress=None):
    deadline = time.monotonic() + timeout_s
    missing = list(names)
    while time.monotonic() < deadline:
        running = _container_names(run=run)
        missing = [name for name in names if not any(item == name or item.endswith("_" + name + "_1") or item.endswith("-" + name + "-1") for item in running)]
        if not missing:
            return
        if progress:
            progress(f"containers running {len(names) - len(missing)}/{len(names)}; waiting for {', '.join(missing)}")
        sleep(min(interval_s, max(0, deadline - time.monotonic())))
    raise TimeoutError(f"containers did not become running: {', '.join(missing)}")


def cx_containers(config):
    # In 5G SA the P-CSCF talks to the PCF over N5 (HTTP) instead of Rx, so it may have
    # no Diameter peer; testbed.yaml can then list only the Cx containers to wait for.
    return list(config.get("cx_containers") or [config["pcscf_container"], config["icscf_container"]])


def _cx_peer_open(output):
    return bool(re.search(r"[\"']?State[\"']?\s*[:=]?\s*[\"']?(?:I_Open|R_Open)\b",
                          output or "", re.IGNORECASE))


def wait_cx_peers(config, timeout_s=None, interval_s=2, run=None, sleep=time.sleep, containers=None,
                  progress=None):
    timeout_s = timeout_s if timeout_s is not None else config["timeouts"]["cx_ready_s"]
    containers = list(containers or cx_containers(config))
    deadline = time.monotonic() + timeout_s
    ready = set()
    while True:
        for container in containers:
            if container in ready:
                continue
            try:
                result = (run or subprocess.run)(
                    ["docker", "exec", container, "kamcmd", "cdp.list_peers"],
                    check=False, text=True, capture_output=True,
                )
            except (subprocess.CalledProcessError, FileNotFoundError):
                continue
            if getattr(result, "returncode", 0) == 0 and _cx_peer_open(result.stdout + result.stderr):
                ready.add(container)
        if len(ready) == len(containers):
            return
        if progress:
            waiting = [container for container in containers if container not in ready]
            progress(f"Diameter (Cx) peers open {len(ready)}/{len(containers)}; waiting for {', '.join(waiting)} "
                     "(PyHSS takes about a minute to start)")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sleep(min(interval_s, remaining))
    missing = [container for container in containers if container not in ready]
    raise TimeoutError(f"Cx peers did not become open in: {', '.join(missing)}")


def wait_core(config, run=None, sleep=time.sleep, progress=None):
    timeouts = config["timeouts"]
    wait_containers(config["containers"], timeouts["core_ready_s"], run=run, sleep=sleep, progress=progress)
    wait_cx_peers(config, run=run, sleep=sleep, progress=progress)
    if progress:
        progress(f"core ready; P-CSCF warm-up {timeouts['pcscf_warmup_s']}s")
    sleep(timeouts["pcscf_warmup_s"])


def wait_pcscf_listening(config, run=None, sleep=time.sleep, interval_s=1):
    """Wait until the P-CSCF accepts SIP on TCP 5060 at its own address (not loopback).

    A REGISTER that reaches a P-CSCF still starting up gets a TCP RST, and some handsets
    (Pixel) then wait minutes before registering again, so the UE is reset only after this.
    """
    timeout_s = config["timeouts"].get("pcscf_listen_s", 60)
    for _ in range(max(1, int(timeout_s / interval_s))):
        result = (run or subprocess.run)(
            ["docker", "exec", config["pcscf_container"], "ss", "-Hltn", "sport", "=", ":5060"],
            check=False, text=True, capture_output=True,
        )
        lines = str(getattr(result, "stdout", "") or "").splitlines()
        if getattr(result, "returncode", 0) == 0 and any(line.strip() and "127.0.0.1:" not in line
                                                          for line in lines):
            return
        sleep(interval_s)
    raise TimeoutError(f"P-CSCF is not listening on TCP 5060 after {timeout_s}s")


def restart_pcscf(config, run=None, sleep=time.sleep):
    run_command(["docker", "restart", "-t", "1", config["pcscf_container"]], run=run)
    wait_cx_peers(config, run=run, sleep=sleep)
    sleep(config["timeouts"]["pcscf_warmup_s"])


def pcscf_log(config, filter_text=None, run=None, since=None):
    command = ["docker", "logs"]
    if since:
        command += ["--since", since]
    command.append(config["pcscf_container"])
    result = run_command(command, run=run)
    lines = (result.stdout + result.stderr).splitlines()
    if filter_text is not None:
        lines = [line for line in lines if filter_text in line]
    return "\n".join(lines) + ("\n" if lines else "")
