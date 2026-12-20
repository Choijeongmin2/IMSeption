"""One-off Kamailio syntax checks for rendered P-CSCF mutation includes."""

import shutil
import subprocess
import tempfile
import re
from pathlib import Path

from . import mutator


IMAGE = "docker_kamailio"


def image_available(run=subprocess.run):
    try:
        result = run(["docker", "run", "--rm", "--entrypoint", "kamailio", IMAGE, "-V"],
                     check=False, capture_output=True, text=True)
    except FileNotFoundError:
        return False
    return getattr(result, "returncode", 0) == 0


def _prepare_tree(source, destination):
    shutil.copytree(source, destination)
    replacements = {
        "PCSCF_IP": "127.0.0.1", "PCSCF_V6_ADDR": "::1", "PCSCF_PUB_IP": "127.0.0.1", "SCP_IP": "127.0.0.1",
        "IMS_DOMAIN": "ims.mnc008.mcc450.3gppnetwork.org",
        "EPC_DOMAIN": "epc.mnc008.mcc450.3gppnetwork.org",
        "MYSQL_IP": "127.0.0.1", "REGISTRATION_EXPIRES_ENV": "3600",
        "RTPENGINE_IP": "127.0.0.1", "PCRF_BIND_PORT": "7777", "PCSCF_BIND_PORT": "5060",
    }
    for path in destination.rglob("*"):
        if not path.is_file() or path.suffix not in {".cfg", ".xml", ".conf"}:
            continue
        text = path.read_text(encoding="utf-8")
        for token, value in replacements.items():
            text = text.replace(token, value)
        path.write_text(text, encoding="utf-8")


def check_cases(cases, repo_root, run=subprocess.run, grouped=False):
    """Return None when the local image is absent, otherwise syntax errors."""
    if not image_available(run=run):
        return None
    pcscf_source = Path(repo_root) / "pcscf"
    errors = []
    with tempfile.TemporaryDirectory(prefix="imseption-kamailio-") as temporary:
        staged = Path(temporary) / "pcscf"
        _prepare_tree(pcscf_source, staged)
        snippet = staged / "route" / "imseption_mutate.cfg"
        config_path = staged / "kamailio_pcscf.cfg"
        original_config = config_path.read_text(encoding="utf-8")
        baseline = mutator.read_modparams(config_path)
        checks = ([(cases[0], mutator.render_group([mutator.resolve_case(item) for item in cases]))]
                  if grouped and cases else [])
        if not grouped:
            checks = [(case, mutator.render(mutator.resolve_case(case)))
                      for case in [{"id": "baseline"}, *cases]]
        for case, rendered in checks:
            snippet.write_text(rendered, encoding="utf-8")
            configured = original_config
            params = mutator.modparams(case, baseline)
            configured = mutator._write_modparam(configured, "ipsec_preferred_ealg", params["ipsec_preferred_ealg"])
            configured = mutator._write_modparam(configured, "ipsec_preferred_alg", params.get("ipsec_preferred_alg"))
            config_path.write_text(configured, encoding="utf-8")
            command = [
                "docker", "run", "--rm", "--entrypoint", "kamailio",
                "-v", f"{staged}:/etc/kamailio_pcscf", IMAGE,
                "-c", "-f", "/etc/kamailio_pcscf/kamailio_pcscf.cfg",
            ]
            result = run(command, check=False, capture_output=True, text=True)
            stdout = getattr(result, "stdout", "") or ""
            stderr = getattr(result, "stderr", "") or ""
            if getattr(result, "returncode", 0) != 0 or re.search(r"\b(?:ERROR|CRITICAL)\b", stderr, re.IGNORECASE):
                output = stdout + stderr
                errors.append(f"{case.get('id', 'case')}: {output.strip() or 'kamailio -c failed'}")
    return errors
