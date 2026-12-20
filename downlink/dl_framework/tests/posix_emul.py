"""Small emulator for the Kamailio reply-route subset used by built-in cases."""

import ctypes
import re


REG_EXTENDED = 1
REG_ICASE = 2
REG_NEWLINE = 4
REG_NOSUB = 8
_REGEX_T = ctypes.c_char * 4096

try:
    _libc = ctypes.CDLL("libc.so.6")
    _libc.regcomp.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
    _libc.regcomp.restype = ctypes.c_int
    _libc.regexec.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int]
    _libc.regexec.restype = ctypes.c_int
    _libc.regfree.argtypes = [ctypes.c_void_p]
    _libc.regfree.restype = None
except (AttributeError, OSError) as exc:
    _libc = None
    LIBC_ERROR = str(exc)
else:
    LIBC_ERROR = None


class regmatch_t(ctypes.Structure):
    _fields_ = [("rm_so", ctypes.c_int), ("rm_eo", ctypes.c_int)]


def libc_available():
    return _libc is not None


def _require_libc():
    if _libc is None:
        raise RuntimeError(f"glibc POSIX regex functions are unavailable: {LIBC_ERROR}")


def _compile(pattern, flags):
    _require_libc()
    compiled = _REGEX_T()
    result = _libc.regcomp(ctypes.byref(compiled), pattern.encode(), flags)
    if result:
        raise ValueError(f"regcomp returned {result} for {pattern!r}")
    return compiled


def regex_matches(pattern, value, flags=REG_EXTENDED | REG_NOSUB | REG_ICASE):
    compiled = _compile(pattern, flags)
    try:
        return _libc.regexec(ctypes.byref(compiled), value.encode(), 0, None, 0) == 0
    finally:
        _libc.regfree(ctypes.byref(compiled))


def _parse_subst(expression):
    delimiter = expression[0]
    end = 1
    while end < len(expression):
        if expression[end] == delimiter:
            slashes = 0
            cursor = end - 1
            while cursor >= 0 and expression[cursor] == "\\":
                slashes += 1
                cursor -= 1
            if slashes % 2 == 0:
                break
        end += 1
    pattern = expression[1:end]
    cursor = end + 1
    replacement = []
    escaped = False
    while cursor < len(expression):
        char = expression[cursor]
        if escaped:
            replacement.append(("ref", int(char)) if char.isdigit()
                               else ("char", {"n": "\n", "r": "\r", "t": "\t"}.get(char, char)))
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == delimiter:
            break
        else:
            replacement.append(("char", char))
        cursor += 1
    flags = expression[cursor + 1:]
    return pattern, replacement, flags


def _substitute(value, expression):
    pattern, replacement, flags = _parse_subst(expression)
    compile_flags = REG_EXTENDED | REG_NEWLINE | (REG_ICASE if "i" in flags else 0)
    compiled = _compile(pattern, compile_flags)
    matches = (regmatch_t * 10)()
    data = value.encode()
    pieces = []
    position = 0
    count = 0
    try:
        while position <= len(data):
            suffix = data[position:]
            rc = _libc.regexec(ctypes.byref(compiled), ctypes.c_char_p(suffix), len(matches), matches,
                               0 if position == 0 else 1)
            if rc != 0:
                break
            count += 1
            pieces.append(suffix[:matches[0].rm_so].decode())
            for kind, item in replacement:
                if kind == "char":
                    pieces.append(item)
                elif matches[item].rm_so >= 0:
                    pieces.append(suffix[matches[item].rm_so:matches[item].rm_eo].decode())
            start, end = matches[0].rm_so, matches[0].rm_eo
            advance = end if end > start else start + 1
            if end == start:
                pieces.append(suffix[start:advance].decode())
            position += advance
            if "g" not in flags:
                break
        pieces.append(data[position:].decode())
    finally:
        _libc.regfree(ctypes.byref(compiled))
    return "".join(pieces) if count else value


class Message:
    def __init__(self, text):
        head = text.split("\r\n\r\n", 1)[0].split("\r\n")
        self.start_line = head[0]
        self.headers = []
        for line in head[1:]:
            if ":" in line:
                name, value = line.split(":", 1)
                self.headers.append((name, value.strip()))
        self.pending_remove = set()
        self.pending_append = []

    def get(self, name):
        return next((value for key, value in self.headers if key.lower() == name.lower()), None)

    def is_present(self, name):
        return 1 if any(key.lower() == name.lower() for key, _ in self.headers) else -1

    def remove(self, name):
        found = self.is_present(name) > 0
        if found:
            self.pending_remove.add(name.lower())
        return 1 if found else -1

    def append(self, name, value):
        if len(f"{name}: {value}\r\n") == 0:
            return -1
        self.pending_append.append((name, value))
        return 1

    def assign_value(self, name, value, index=1):
        """Model textopsx assign_hf_value: index selects a comma value, not an instance."""
        remaining = index
        for position, (key, body) in enumerate(self.headers):
            if key.lower() != name.lower():
                continue
            start = 0
            while start <= len(body):
                value_start, value_end, next_start, more = _find_next_value(body, start)
                remaining -= 1
                if remaining == 0:
                    self.headers[position] = (key, body[:value_start] + value + body[value_end:])
                    return 1
                if not more:
                    break
                start = next_start
        return 0

    def apply_changes(self):
        if self.pending_remove:
            self.headers = [(key, value) for key, value in self.headers
                            if key.lower() not in self.pending_remove]
        self.headers.extend(self.pending_append)
        self.pending_remove.clear()
        self.pending_append.clear()
        return 1

    def wire(self):
        rows = [self.start_line, *(f"{name}: {value}" for name, value in self.headers)]
        return ("\r\n".join(rows) + "\r\n\r\n").encode()


def _render_status_macro(config_text, message):
    for match in re.finditer(r"^#!define IMSEPTION_STATUS_401 (.*)$", config_text, re.MULTILINE):
        status = re.search(r'change_reply_status\((\d+), "([^"]*)"\)', match.group(1))
        if status:
            code, reason = status.groups()
            message.start_line = re.sub(r"^(SIP/2\.0\s+)\d{3}[^\r\n]*",
                                        lambda prefix: f"{prefix.group(1)}{code} {reason}",
                                        message.start_line, count=1)


def _find_next_value(body, start):
    end = len(body)
    position = start
    quoted = False
    while position < end and body[position] in " \t\r\n":
        position += 1
    value_start = position
    while position < end and (body[position] != "," or quoted):
        if body[position] == '"' and (not quoted or position == 0 or body[position - 1] != "\\"):
            quoted = not quoted
        position += 1
    value_end = position
    while value_end > value_start and body[value_end - 1] in " \t\r\n":
        value_end -= 1
    while position < end and body[position] != ",":
        position += 1
    if position < end:
        position += 1
    return value_start, value_end, position, position < end


def _decode_config_string(value):
    return value.encode().decode("unicode_escape")


def run_route(config_text, message):
    """Execute the subset of rendered route statements used by the goldens."""
    _render_status_macro(config_text, message)
    if "route[IMSEPTION_MUTATE] {" not in config_text:
        return message
    body = config_text.split("route[IMSEPTION_MUTATE] {", 1)[1].split("\nroute[", 1)[0]
    lines = [line.strip() for line in body.splitlines()]
    variables = {}

    def evaluate(expression):
        expression = expression.strip()
        header = re.fullmatch(r"\$hdr\(([^)]+)\)", expression)
        if header:
            return message.get(header.group(1)) or ""
        variable = re.fullmatch(r'"(.*)"', expression)
        if variable:
            return _decode_config_string(variable.group(1))
        direct_variable = re.fullmatch(r"\$var\((\w+)\)", expression)
        if direct_variable:
            return variables[direct_variable.group(1)]
        subst = re.fullmatch(r"\$\(var\((\w+)\)\{re\.subst,(.*)\}\)", expression)
        if subst:
            return _substitute(variables[subst.group(1)], subst.group(2))
        append = re.fullmatch(r'\$var\((\w+)\) \+ "(.*)"', expression)
        if append:
            return variables[append.group(1)] + _decode_config_string(append.group(2))
        raise ValueError(f"unsupported route expression: {expression}")

    stack = [True]
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        if not line or line.startswith("xlog(") or line == "msg_apply_changes();":
            if line == "msg_apply_changes();":
                message.apply_changes()
            continue
        if line in {"}", "}}"}:
            stack.pop()
            continue
        if line == "} else {":
            stack[-1] = not stack[-1] and stack[-2]
            continue
        active = all(stack)
        condition = re.fullmatch(r"if \((.*)\) \{", line)
        if condition:
            if not active:
                stack.append(False)
                continue
            clause = condition.group(1)
            if "imseption_attempts" in clause:
                result = True
            elif (header := re.fullmatch(r'is_present_hf\("([^"]+)"\)', clause)):
                result = message.is_present(header.group(1)) > 0
            elif (regex := re.fullmatch(r'\$var\((\w+)\) =~ "(.*)"', clause)):
                result = regex_matches(regex.group(2).encode().decode("unicode_escape"), variables[regex.group(1)])
            elif (nonempty := re.fullmatch(r'\$var\((\w+)\) != ""', clause)):
                result = variables[nonempty.group(1)] != ""
            else:
                raise ValueError(f"unsupported route condition: {clause}")
            stack.append(active and result)
            continue
        if not active:
            continue
        assignment = re.fullmatch(r"\$var\((\w+)\) = (.*);", line)
        if assignment:
            variables[assignment.group(1)] = evaluate(assignment.group(2))
            continue
        removed = re.fullmatch(r'remove_hf\("([^"]+)"\);', line)
        if removed:
            message.remove(removed.group(1))
            continue
        assigned = re.fullmatch(r'assign_hf_value\("([^\[]+)\[(\d+)\]", "(.*)"\);', line)
        if assigned:
            name, position, raw_value = assigned.groups()
            value = re.sub(r"\$var\((\w+)\)", lambda match: variables[match.group(1)], raw_value)
            message.assign_value(name, _decode_config_string(value), int(position))
            continue
        appended = re.fullmatch(r'append_hf\("(.*)"\);', line)
        if appended:
            rendered = re.sub(r"\$var\((\w+)\)", lambda match: variables[match.group(1)], appended.group(1))
            rendered = _decode_config_string(rendered)
            header_name, separator, value = rendered.partition(":")
            if not separator or not rendered.endswith("\r\n"):
                raise ValueError(f"unsupported append_hf value: {rendered!r}")
            message.append(header_name, value[:-2].strip())
            continue
        conditional_append = re.fullmatch(
            r'if \(\$var\((\w+)\) != ""\) append_hf\("(.*)"\);', line,
        )
        if conditional_append:
            if variables[conditional_append.group(1)] != "":
                rendered = re.sub(r"\$var\((\w+)\)", lambda match: variables[match.group(1)], conditional_append.group(2))
                rendered = _decode_config_string(rendered)
                header_name, separator, value = rendered.partition(":")
                if not separator or not rendered.endswith("\r\n"):
                    raise ValueError(f"unsupported append_hf value: {rendered!r}")
                message.append(header_name, value[:-2].strip())
            continue
        raise ValueError(f"unsupported rendered route statement: {line}")
    return message
