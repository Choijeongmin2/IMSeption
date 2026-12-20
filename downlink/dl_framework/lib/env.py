"""Small .env reader/writer that preserves comments and unrelated lines."""

import os
import re
from pathlib import Path


_ASSIGNMENT = re.compile(r"^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)\s*=.*$")


def _comment_start(value):
    quote = None
    escaped = False
    for index, char in enumerate(value):
        if escaped:
            escaped = False
        elif char == "\\" and quote:
            escaped = True
        elif quote:
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char == "#" and index > 0 and value[index - 1].isspace():
            start = index
            while start > 0 and value[start - 1].isspace():
                start -= 1
            return start
    return None


def read_env(path):
    values = {}
    for raw in Path(path).read_text(encoding="utf-8").splitlines() if Path(path).exists() else []:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _ASSIGNMENT.match(raw)
        if match:
            value = raw.split("=", 1)[1].strip()
            comment = _comment_start(value)
            if comment is not None:
                value = value[:comment].rstrip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            values[match.group(2)] = value
    return values


def write_env(path, values):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    original_bytes = path.read_bytes() if path.exists() else b""
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    newline = "\r\n" if b"\r\n" in original_bytes else "\n"
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o600
    pending = {str(k): str(v) for k, v in values.items()}
    output = []
    for line in lines:
        match = _ASSIGNMENT.match(line)
        if match and match.group(2) in pending:
            key = match.group(2)
            current_value = line.split("=", 1)[1]
            comment = _comment_start(current_value)
            suffix = current_value[comment:] if comment is not None else ""
            output.append(f"{match.group(1)}{key}={pending.pop(key)}{suffix}")
        else:
            output.append(line)
    if pending:
        if output and output[-1] != "":
            output.append("")
        output.extend(f"{key}={value}" for key, value in pending.items())
    temp = path.with_name(path.name + ".tmp")
    with temp.open("w", encoding="utf-8", newline="") as file:
        file.write(newline.join(output) + (newline if output else ""))
    os.chmod(temp, mode)
    os.replace(temp, path)
