"""pySim-shell ISIM programming ported from change_plmn.py."""

import json
import os
import re
import shlex
import subprocess
import tempfile

from .plmn import parse_plmn, values


class PySimError(RuntimeError):
    pass


def run_pysim(shell, reader, script, run=subprocess.run):
    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt", encoding="utf-8") as file:
        file.write(script)
        path = file.name
    try:
        # `shell` may carry its interpreter, e.g. "<pysim venv>/bin/python pySim-shell.py".
        command = shlex.split(shell) if isinstance(shell, str) else list(shell)
        command = [os.path.expanduser(part) for part in command]
        return run(command + ["-p", str(reader), "--noprompt", "--script", path],
                   check=True, text=True, capture_output=True)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def iter_json_objects(text):
    start = 0
    while True:
        start = text.find("{", start)
        if start < 0:
            return
        depth = 0
        quoted = escaped = False
        for index in range(start, len(text)):
            char = text[index]
            if quoted:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    quoted = False
            elif char == '"':
                quoted = True
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    try:
                        item = json.loads(text[start:index + 1])
                    except json.JSONDecodeError:
                        item = None
                    if isinstance(item, dict):
                        yield item
                    start = index + 1
                    break
        else:
            return


def extract_value(text, key):
    for item in iter_json_objects(text):
        if key in item:
            return str(item[key])
    return None


def extract_hex_line(text):
    for line in reversed(text.splitlines()):
        line = line.strip()
        if line and len(line) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", line):
            return line.upper()
    return None


def validate_gid1(gid1):
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2})+", gid1):
        raise ValueError("GID1 must be byte-aligned hexadecimal")


def build_new_imsi(current_imsi, plmn):
    parse_plmn(plmn)
    if not re.fullmatch(r"\d{15}", current_imsi):
        raise ValueError("current IMSI must be 15 digits")
    rewritten = str(plmn) + current_imsi[len(str(plmn)):]
    if len(rewritten) != 15:
        raise ValueError("rewritten IMSI must remain 15 digits")
    return rewritten


def build_new_gid1(requested, current):
    validate_gid1(current)
    if requested is None:
        return "FF" * (len(current) // 2)
    validate_gid1(requested)
    requested = requested.upper()
    if len(requested) > len(current):
        raise ValueError("GID1 value exceeds EF.GID1 length")
    return requested + "FF" * ((len(current) - len(requested)) // 2)


def build_write_script(adm, plmn, imsi, gid1):
    derived = values(plmn, imsi)
    def json_arg(item):
        return json.dumps(item, separators=(",", ":"))
    lines = [
        f"verify_adm {adm}",
        "select MF", "select ADF.USIM", "select EF.IMSI", f"update_imsi_plmn {plmn}", "read_binary_decoded",
        "select MF", "select ADF.ISIM", "select EF.DOMAIN",
        f"update_binary_decoded '{json_arg({'domain': derived['realm']})}'", "read_binary_decoded",
        "select MF", "select ADF.ISIM", "select EF.IMPI",
        f"update_binary_decoded '{json_arg({'nai': derived['impi']})}'", "read_binary_decoded",
        "select MF", "select ADF.ISIM", "select EF.IMPU",
        f"update_record_decoded 1 '{json_arg({'impu': derived['impu']})}'", "read_record_decoded 1",
        "select MF", "select ADF.USIM", "select EF.GID1", f"update_binary {gid1}", "read_binary",
    ]
    return "\n".join(lines) + "\n"


def _read_values(shell, reader, include_gid1=False, run=subprocess.run):
    commands = [
        "select MF", "select ADF.USIM", "select EF.IMSI", "read_binary_decoded",
        "select MF", "select ADF.ISIM", "select EF.DOMAIN", "read_binary_decoded",
        "select MF", "select ADF.ISIM", "select EF.IMPI", "read_binary_decoded",
        "select MF", "select ADF.ISIM", "select EF.IMPU", "read_record_decoded 1",
    ]
    if include_gid1:
        commands += ["select MF", "select ADF.USIM", "select EF.GID1", "read_binary"]
    proc = run_pysim(shell, reader, "\n".join(commands) + "\n", run=run)
    return {
        "imsi": extract_value(proc.stdout, "imsi"),
        "domain": extract_value(proc.stdout, "domain"),
        "impi": extract_value(proc.stdout, "nai"),
        "impu": extract_value(proc.stdout, "impu"),
        "gid1": extract_hex_line(proc.stdout) if include_gid1 else None,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }


def read_imsi(shell="pySim-shell.py", reader=0, run=subprocess.run):
    """Read EF.IMSI from the card in the reader. Reading needs no ADM; only writes do."""
    if not re.fullmatch(r"\d+", str(reader)):
        raise ValueError("reader index must be numeric")
    script = "select MF\nselect ADF.USIM\nselect EF.IMSI\nread_binary_decoded\n"
    imsi = extract_value(run_pysim(shell, reader, script, run=run).stdout, "imsi")
    if not imsi or not re.fullmatch(r"\d{15}", imsi):
        raise PySimError(f"could not read a 15-digit IMSI from the SIM in reader {reader}")
    return imsi


def program_sim(plmn, adm, shell="pySim-shell.py", reader=0, gid1=None, expected_imsi=None, run=subprocess.run):
    if not adm:
        raise ValueError("--adm is required when programming a SIM")
    if not re.fullmatch(r"\d+", str(adm)):
        raise ValueError("ADM must contain only digits")
    if not re.fullmatch(r"\d+", str(reader)):
        raise ValueError("reader index must be numeric")
    current = _read_values(shell, reader, include_gid1=True, run=run)
    new_imsi = build_new_imsi(current["imsi"] or "", plmn)
    if expected_imsi and new_imsi != expected_imsi:
        raise ValueError(f"SIM IMSI derived from its MSIN ({new_imsi}) does not match requested IMSI ({expected_imsi})")
    new_gid1 = build_new_gid1(gid1, current["gid1"] or "")
    expected = values(plmn, new_imsi)
    proc = run_pysim(shell, reader, build_write_script(adm, plmn, new_imsi, new_gid1), run=run)
    actual = _read_values(shell, reader, include_gid1=True, run=run)
    comparisons = {
        "imsi": new_imsi, "domain": expected["realm"], "impi": expected["impi"],
        "impu": expected["impu"], "gid1": new_gid1,
    }
    for key, value in comparisons.items():
        if actual[key] != value:
            # pySim-shell exits 0 even when a script command fails, so show what it reported.
            output = "\n".join(line for line in (proc.stdout + proc.stderr).splitlines()
                               if re.search(r"error|exception|SW|fail|denied|verify", line, re.IGNORECASE))
            raise PySimError(f"SIM read-back mismatch for {key}: expected {value}, got {actual[key]}"
                             + (f"\npySim-shell output:\n{output.replace(str(adm), '<ADM>')}" if output else ""))
    return {"imsi": new_imsi, "gid1": new_gid1, "write_stdout": proc.stdout, "read_back": actual}
