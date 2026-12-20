"""Kamailio mutation rendering and reversible P-CSCF file installation."""

import base64
import copy
import hashlib
import json
import re
import shutil
import subprocess
import secrets
from pathlib import Path


BASELINE = f'''route[IMSEPTION_MUTATE] {{
\txlog("L_NOTICE", "[imseption] ts=$TV(Sn) reply status=$rs call-id=$ci cseq=$cs\\n");
}}
route[IMSEPTION_MUTATE_200] {{
\txlog("L_NOTICE", "[imseption] ts=$TV(Sn) reply status=$rs call-id=$ci cseq=$cs\\n");
}}
route[IMSEPTION_REQ] {{
\txlog("L_NOTICE", "[imseption] ts=$TV(Sn) REGISTER attempt=$sht(imseption_attempts=>$si) source=$si port=$sp call-id=$ci cseq=$cs | Expires=$hdr(Expires) | Contact=$ct | Security-Client=$hdr(Security-Client) | Security-Verify=$hdr(Security-Verify) | Authorization=$hdr(Authorization)\\n");
}}
#!define IMSEPTION_STATUS_401 xlog("L_NOTICE", "[imseption] ts=$TV(Sn) status unchanged\\n")
#!define IMSEPTION_STATUS_200 xlog("L_NOTICE", "[imseption] ts=$TV(Sn) status unchanged\\n")
'''
_MODPARAM = re.compile(r'modparam\("ims_ipsec_pcscf", "(ipsec_preferred_(?:ealg|alg))", "([^"]*)"\)')
_SENSITIVE_HEADERS = {"www-authenticate", "security-server"}
_NEWLINE = re.compile(r"\r?\n")


def _ops(case):
    return case.get("headers", []) or []


def resolve_case(case):
    """Copy a case and draw each random nonce exactly once for this test case."""
    resolved = copy.deepcopy(case)
    for item in _ops(resolved):
        op, arg = next(iter(item.items()))
        if op == "param" and arg.get("value") == "random":
            arg["value"] = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
            arg["_quoted_value"] = True
    return resolved


def _attempt_test(case, request=False):
    attempt = (case.get("when") or {}).get("attempt", 1)
    if attempt == "any":
        return None
    key = "$si" if request else "$T_req($si)"
    return f"$sht(imseption_attempts=>{key}) == {int(attempt)}"


def _guard(case, body, request=False):
    conditions = []
    attempt = _attempt_test(case, request=request)
    if attempt:
        conditions.append(attempt)
    header = (case.get("when") or {}).get("has_header")
    if header:
        header_pv = f"$hdr({header})" if request else f"$T_req($hdr({header}))"
        conditions.append(f"{header_pv} != $null")
    result = body
    for condition in reversed(conditions):
        result = "\n".join("\t" + line if line else line for line in result.splitlines())
        result = f"if ({condition}) {{\n{result}\n}}"
    return result


def _log(op, arg):
    summary = f"{op} {arg.get('hf', arg.get('code', ''))}".replace('"', "'").replace("\\", "\\\\")
    return f'xlog("L_NOTICE", "[imseption] ts=$TV(Sn) {summary}\\n");'


def _quoted(value):
    return str(value).replace("\\", "\\\\").replace('"', r'\"').replace("\r", r"\r").replace("\n", r"\n")


def _re_delimited(value):
    """Escape unescaped slash delimiters while preserving escaped slashes."""
    value = str(value)
    output = []
    for index, char in enumerate(value):
        if char == "/":
            backslashes = 0
            cursor = index - 1
            while cursor >= 0 and value[cursor] == "\\":
                backslashes += 1
                cursor -= 1
            if backslashes % 2 == 0:
                output.append("\\")
        output.append(char)
    return "".join(output)


def _param_re(name, hf):
    if hf.lower() == "www-authenticate":
        prefix = r'(^[[:blank:]]*Digest[[:blank:]]+|[;,][[:blank:]]*)'
    else:
        prefix = r'([;,][[:blank:]]*)'
    return rf'{prefix}{re.escape(name)}[[:blank:]]*=[[:blank:]]*("[^"]*"|[^;,[:blank:]]*)'


def _param_delete_first_digest_re(name):
    return rf'(^[[:blank:]]*Digest[[:blank:]]+){re.escape(name)}[[:blank:]]*=[[:blank:]]*("[^"]*"|[^;,[:blank:]]*)[;,]?[[:blank:]]*'


def _param_value(arg):
    value = arg.get("value")
    if value is None:
        return None
    value = str(value).replace(r"\/", "/")
    return f'"{value}"' if arg.get("_quoted_value") else str(value)


def _render_header_op(op, arg, case_index):
    if op == "status":
        return []
    hf = arg["hf"]
    variable = f"imseption_hdr_{case_index}"
    if op == "remove":
        return [f'remove_hf("{hf}");', "msg_apply_changes();"]
    if op == "set":
        return [
            f'$var({variable}) = "{_quoted(arg["value"])}";',
            f'remove_hf("{hf}");',
            f'append_hf("{hf}: $var({variable})\\r\\n");',
            "msg_apply_changes();",
        ]
    if op == "add":
        value = arg["value"]
        if hf.lower() in _SENSITIVE_HEADERS:
            return [
                f'$var({variable}) = "{_quoted(value)}";',
                f'remove_hf("{hf}");',
                f'append_hf("{hf}: $var({variable})\\r\\n");',
                "msg_apply_changes();",
            ]
        return [f'append_hf("{hf}: {_quoted(value)}\\r\\n");', "msg_apply_changes();"]
    if op == "param":
        name = arg["name"]
        value = _param_value(arg)
        pattern = _re_delimited(_param_re(name, hf))
        if value is None:
            replacement = ""
        else:
            replacement = _re_delimited(rf"\1{name}={value}")
        lines = [
            f'if (is_present_hf("{hf}")) {{',
            f"\t$var({variable}) = $hdr({hf});",
        ]
        if value is None:
            if hf.lower() == "www-authenticate":
                first_pattern = _re_delimited(_param_delete_first_digest_re(name))
                lines.append(f"\t$var({variable}) = $(var({variable}){{re.subst,/{first_pattern}/\\1/gi}});")
            lines.append(f"\t$var({variable}) = $(var({variable}){{re.subst,/{pattern}//gi}});")
        else:
            if hf.lower() == "www-authenticate":
                test_pattern = _quoted(
                    rf"(^[[:blank:]]*Digest[[:blank:]]+{re.escape(name)}[[:blank:]]*=|.*[;,][[:blank:]]*{re.escape(name)}[[:blank:]]*=)"
                )
                delimiter = ", "
            else:
                test_pattern = _quoted(rf".*[;,][[:blank:]]*{re.escape(name)}[[:blank:]]*=.*")
                delimiter = ";"
            lines.extend([
                f'\tif ($var({variable}) =~ "{test_pattern}") {{',
                f"\t\t$var({variable}) = $(var({variable}){{re.subst,/{pattern}/{replacement}/gi}});",
                "\t} else {",
                f'\t\t$var({variable}) = $var({variable}) + "{delimiter}{name}={_quoted(value)}";',
                "\t}",
            ])
        lines.extend([
            f'\tremove_hf("{hf}");',
            f'\tif ($var({variable}) != "") append_hf("{hf}: $var({variable})\\r\\n");',
            "\tmsg_apply_changes();",
            "}",
        ])
        return lines
    if op == "subst":
        pattern = _re_delimited(arg["re"])
        replacement = _re_delimited(arg["to"])
        return [
            f'if (is_present_hf("{hf}")) {{',
            f"\t$var({variable}) = $hdr({hf});",
            f"\t$var({variable}) = $(var({variable}){{re.subst,/{pattern}/{replacement}/g}});",
            f'\tremove_hf("{hf}");',
            f'\tif ($var({variable}) != "") append_hf("{hf}: $var({variable})\\r\\n");',
            "\tmsg_apply_changes();",
            "}",
        ]
    return []


# A bare "200 OK" carries no binding, so a UE discards the registration and registers again
# (TS 24.229 5.1.1.5.1 stores Service-Route and the P-Associated-URIs; RFC 3261 10.2.4 expects
# the Contact bindings with their expiry). skip_challenge_reply_200 therefore answers with the
# headers a successful registration carries, built from the request and the UE's own realm.
# `Require: sec-agree` is deliberately absent: the reply establishes no security association.
REGISTRATION_200_HEADERS = (
    "Contact: $ct;expires=3240",
    "P-Associated-URI: <$tu>",
    "Service-Route: <sip:scscf.$td:6060;lr>",
    "Path: <sip:term@$var(imseption_local);lr>",
    "Supported: path, sec-agree",
)


def _render_parts(case):
    """Build route and status macro bodies without formatting the include."""
    if not case or set(case) <= {"id", "description"}:
        return None

    request_lines = [
            'xlog("L_NOTICE", "[imseption] ts=$TV(Sn) REGISTER attempt=$sht(imseption_attempts=>$si) source=$si port=$sp call-id=$ci cseq=$cs | Expires=$hdr(Expires) | Contact=$ct | Security-Client=$hdr(Security-Client) | Security-Verify=$hdr(Security-Verify) | Authorization=$hdr(Authorization)\\n");',
    ]
    flow = case.get("flow", []) or []
    if "no_reply" in flow:
        body = [_log("no_reply", {}), "exit;"]
        request_lines.extend([_guard(case, "\n".join(body), request=True), ""])
    if "skip_challenge_reply_200" in flow:
        body = [
            _log("skip_challenge_reply_200", {}),
            # The P-CSCF normally saves the pending contact before relaying the REGISTER; this
            # path replies instead, so save it here or the contact is never recorded.
            'pcscf_save_pending("pcscf_location");',
            # An IPv6 host is bracketed in a SIP URI (RFC 3261 25.1).
            'if (af == INET6) {',
            '\t$var(imseption_local) = "[" + $Ri + "]:" + $Rp;',
            '} else {',
            '\t$var(imseption_local) = $Ri + ":" + $Rp;',
            '}',
            *[f'append_to_reply("{header}\\r\\n");' for header in REGISTRATION_200_HEADERS],
            'xlog("L_NOTICE", "[imseption] ts=$TV(Sn) reply status=200 call-id=$ci cseq=$cs\\n");',
            'send_reply("200", "OK");',
            "exit;",
        ]
        request_lines.extend([_guard(case, "\n".join(body), request=True), ""])

    target = str(case.get("target", "401"))
    response_route = "IMSEPTION_MUTATE_200" if target == "200" else "IMSEPTION_MUTATE"
    reply_ops = [item for item in _ops(case) if next(iter(item)) != "status"]
    status_ops = [item["status"] for item in _ops(case) if "status" in item]
    statements = []
    if target != "MESSAGE":
        if reply_ops:
            statements.append("msg_apply_changes();")
        for index, item in enumerate(reply_ops):
            op, arg = next(iter(item.items()))
            lines = _render_header_op(op, arg, index)
            for line in lines:
                if line.startswith("if (") or line in {"}", "} else {"}:
                    statements.append(line)
                elif line.startswith("\t"):
                    statements.append(line)
                else:
                    statements.extend([_log(op, arg), line])
        if any(arg.get("hf", "").lower() == "www-authenticate" for item in reply_ops
               for arg in [next(iter(item.values()))]):
            statements.extend([
                _log("strip_ck_ik", {"hf": "WWW-Authenticate"}),
                'if (is_present_hf("WWW-Authenticate")) {',
                '\t$var(imseption_challenge) = $hdr(WWW-Authenticate);',
                '\t$var(imseption_challenge) = $(var(imseption_challenge){re.subst,/([;,][[:blank:]]*)?(ck|ik)[[:blank:]]*=[[:blank:]]*"[^"]*"//gi});',
                '\tremove_hf("WWW-Authenticate");',
                '\tif ($var(imseption_challenge) != "") {',
                '\t\tappend_hf("WWW-Authenticate: $var(imseption_challenge)\\r\\n");',
                '\t}',
                '\tmsg_apply_changes();',
                '}',
            ])
    if status_ops:
        response_lines = ['xlog("L_NOTICE", "[imseption] ts=$TV(Sn) status mutation configured\\n");'] + statements
    else:
        response_lines = ['xlog("L_NOTICE", "[imseption] ts=$TV(Sn) reply status=$rs call-id=$ci cseq=$cs\\n");'] + statements
    response_body = _guard(case, "\n".join(response_lines))

    request_body = "\n".join(line for line in request_lines if line)
    routes = {response_route: response_body}
    if response_route != "IMSEPTION_MUTATE":
        routes["IMSEPTION_MUTATE"] = 'xlog("L_NOTICE", "[imseption] ts=$TV(Sn) reply unchanged\\n");'
    if response_route != "IMSEPTION_MUTATE_200":
        routes["IMSEPTION_MUTATE_200"] = 'xlog("L_NOTICE", "[imseption] ts=$TV(Sn) reply unchanged\\n");'
    routes["IMSEPTION_REQ"] = request_body
    status_target = "200" if target == "200" else "401"
    status_macro_lines = []
    for macro_target in ("401", "200"):
        if macro_target == status_target and status_ops:
            conditions = []
            attempt = _attempt_test(case)
            if attempt:
                conditions.append(attempt)
            header = (case.get("when") or {}).get("has_header")
            if header:
                conditions.append(f"$T_req($hdr({header})) != $null")
            condition = " && ".join(f"({part})" for part in conditions)
            commands = []
            for arg in status_ops:
                reason = _quoted(arg["reason"])
                commands.append(
                    f'xlog("L_NOTICE", "[imseption] ts=$TV(Sn) status={arg["code"]} '
                    f'reason={reason}\\n"); '
                    f'change_reply_status({arg["code"]}, "{reason}")'
                )
            final_status = status_ops[-1]["code"]
            applied_log = (
                f'xlog("L_NOTICE", "[imseption] ts=$TV(Sn) reply status={final_status} '
                'call-id=$ci cseq=$cs\\n")'
            )
            unchanged_log = 'xlog("L_NOTICE", "[imseption] ts=$TV(Sn) reply status=$rs call-id=$ci cseq=$cs\\n")'
            applied_body = "; ".join([*commands, applied_log])
            body = f"if ({condition}) {{ {applied_body}; }} else {{ {unchanged_log}; }}" if condition else f"{applied_body}"
        else:
            body = 'xlog("L_NOTICE", "[imseption] ts=$TV(Sn) reply status=$rs call-id=$ci cseq=$cs\\n")'
        status_macro_lines.append(body)
    return routes, dict(zip(("401", "200"), status_macro_lines))


def render(case):
    """Render the full route include. Call resolve_case once before fingerprinting."""
    parts = _render_parts(case)
    if parts is None:
        return BASELINE
    routes, status_macros = parts
    status_macro_lines = [f"#!define IMSEPTION_STATUS_{target} {status_macros[target]}"
                          for target in ("401", "200")]
    route_lines = [f"route[{name}] {{\n\t{body.replace(chr(10), chr(10) + chr(9))}\n}}"
                   for name, body in routes.items()]
    return "\n".join([*status_macro_lines, *route_lines]) + "\n"


def render_group(cases):
    """Render cases behind runtime dispatch while keeping single-case render stable."""
    snippets = [(index, _render_parts(case)) for index, case in enumerate(cases, 1)]
    routes = []
    for index, parts in snippets:
        if parts is None:
            continue
        route_bodies, _ = parts
        for name in ("IMSEPTION_MUTATE", "IMSEPTION_MUTATE_200", "IMSEPTION_REQ"):
            body = route_bodies[name]
            routes.append(f"route[{name}_c{index}] {{\n\t{body.replace(chr(10), chr(10) + chr(9))}\n}}")
    dispatch = []
    for name in ("IMSEPTION_MUTATE", "IMSEPTION_MUTATE_200", "IMSEPTION_REQ"):
        lines = [f"route[{name}] {{"]
        for branch, (index, _) in enumerate(snippets):
            keyword = "if" if branch == 0 else "else if"
            lines.append(f"\t{keyword} ($sht(imseption_case=>active) == {index}) route({name}_c{index});")
        lines.append('\telse { xlog("L_NOTICE", "[imseption] ts=$TV(Sn) dispatch baseline\\n"); }')
        lines.append("}")
        dispatch.append("\n".join(lines))
    macros = []
    for target in (401, 200):
        cases_by_index = []
        for index, parts in snippets:
            if parts is not None:
                cases_by_index.append((index, parts[1][str(target)]))
        baseline = 'xlog("L_NOTICE", "[imseption] ts=$TV(Sn) status unchanged\\n")'
        branches = [f"if ($sht(imseption_case=>active) == {index}) {{ {body.rstrip(';')}; }}"
                    for index, body in cases_by_index]
        if branches:
            macros.append(f"#!define IMSEPTION_STATUS_{target} " + " else ".join(branches) + f" else {{ {baseline}; }}")
        else:
            macros.append(f"#!define IMSEPTION_STATUS_{target} {baseline}")
    return "\n".join([*macros, *routes, *dispatch]) + "\n"


def modparams(case, baseline=None):
    baseline = baseline or {"ipsec_preferred_ealg": "null", "ipsec_preferred_alg": None}
    sa = case.get("sa", {}) or {}
    out = dict(baseline)
    if "preferred_ealg" in sa:
        out["ipsec_preferred_ealg"] = "null" if sa["preferred_ealg"] is None else sa["preferred_ealg"]
    if "preferred_alg" in sa:
        out["ipsec_preferred_alg"] = sa["preferred_alg"]
    return out


def fingerprint(case, baseline=None, snippet_text=None):
    rendered = render(case) if snippet_text is None else snippet_text
    params = modparams(case, baseline)
    return hashlib.sha256((rendered + json.dumps(params, sort_keys=True)).encode()).hexdigest()


def _header_section(text):
    match = re.search(r"\r?\n\r?\n", text)
    if not match:
        return text, "", ""
    return text[:match.start()], text[match.end():], match.group(0)


def _parse_header_lines(header_text, newline):
    lines = _NEWLINE.split(header_text) if header_text else []
    if not lines:
        return "", []
    return lines[0], [line for line in lines[1:] if line]


def _header_name(line):
    return line.split(":", 1)[0].strip() if ":" in line else None


def _header_value(line):
    return line.split(":", 1)[1].strip() if ":" in line else ""


def _put_header(header_lines, name, value):
    """Replace all matching headers in place for the pre-hook ck/ik strip."""
    indexes = [index for index, line in enumerate(header_lines)
               if _header_name(line) and _header_name(line).lower() == name.lower()]
    replacement = f"{name}: {value}"
    if not indexes:
        return [*header_lines, replacement]
    first = indexes[0]
    duplicates = set(indexes[1:])
    return [replacement if index == first else line
            for index, line in enumerate(header_lines) if index not in duplicates]


def _replace_header(header_lines, name, value):
    """Model remove_hf followed by one-argument append_hf."""
    replacement = f"{name}: {value}"
    kept = [line for line in header_lines
            if not (_header_name(line) and _header_name(line).lower() == name.lower())]
    return [*kept, replacement]


def _param_pattern(name, hf):
    if hf.lower() == "www-authenticate":
        prefix = r'(^[ \t]*Digest[ \t]+|[;,]\s*)'
    else:
        prefix = r'([;,]\s*)'
    return re.compile(rf'{prefix}{re.escape(name)}\s*=\s*("(?:[^"\\]|\\.)*"|[^;,\s]*)', re.IGNORECASE)


def _is_quoted_value(arg):
    return bool(arg.get("_quoted_value"))


def _apply_param(value, arg):
    name, replacement = arg["name"], arg.get("value")
    if isinstance(replacement, str):
        replacement = replacement.replace(r"\/", "/")
    hf = arg.get("hf", "")
    pattern = _param_pattern(name, hf)
    if replacement is None:
        if hf.lower() == "www-authenticate":
            first = re.compile(
                rf'(^([ \t]*Digest[ \t]+)){re.escape(name)}\s*=\s*("(?:[^"\\]|\\.)*"|[^;,\s]*)[;,]?[ \t]*',
                re.IGNORECASE,
            )
            value = first.sub(lambda match: match.group(1), value, count=1)
        return pattern.sub("", value)
    shown = f'"{replacement}"' if _is_quoted_value(arg) else str(replacement)
    if pattern.search(value):
        return pattern.sub(lambda match: f"{match.group(1)}{name}={shown}", value)
    delimiter = ", " if hf.lower() == "www-authenticate" else ";"
    return value + f"{delimiter}{name}={shown}"


def _apply_one_text(header_lines, item):
    op, arg = next(iter(item.items()))
    name = arg.get("hf", "")
    indexes = [index for index, line in enumerate(header_lines) if _header_name(line) and _header_name(line).lower() == name.lower()]
    if op == "remove":
        return [line for line in header_lines if not (_header_name(line) and _header_name(line).lower() == name.lower())]
    if op == "set":
        return _replace_header(header_lines, name, arg["value"])
    if op == "add":
        if name.lower() in _SENSITIVE_HEADERS:
            return _replace_header(header_lines, name, arg["value"])
        return header_lines + [f"{name}: {arg['value']}"]
    if op == "param" and indexes:
        index = indexes[0]
        current = _header_value(header_lines[index])
        changed = _apply_param(current, arg)
        if not changed:
            return [line for line in header_lines if not (_header_name(line) and _header_name(line).lower() == name.lower())]
        return _replace_header(header_lines, name, changed)
    if op == "subst" and indexes:
        index = indexes[0]
        changed = re.sub(arg["re"].replace(r"\/", "/"), arg["to"].replace(r"\/", "/"), _header_value(header_lines[index]))
        return _replace_header(header_lines, name, changed)
    return header_lines


def _strip_challenge_keys(header_lines):
    indexes = [index for index, line in enumerate(header_lines)
               if _header_name(line) and _header_name(line).lower() == "www-authenticate"]
    if not indexes:
        return header_lines
    first = _header_value(header_lines[indexes[0]])
    first = re.sub(r"([;,]\s*)?(ck|ik)\s*=\s*\"[^\"]*\"", "", first, flags=re.IGNORECASE)
    if not first:
        return [line for line in header_lines
                if not (_header_name(line) and _header_name(line).lower() == "www-authenticate")]
    return _put_header(header_lines, "WWW-Authenticate", first)


def apply_ops_text(text, case):
    """Apply reply operations while preserving the message's line ending style."""
    head, body, separator = _header_section(text)
    newline = "\r\n" if "\r\n" in head or separator.startswith("\r\n") else "\n"
    status, header_lines = _parse_header_lines(head, newline)
    header_lines = _strip_challenge_keys(header_lines)
    for item in _ops(case):
        op, arg = next(iter(item.items()))
        if op == "status":
            status = re.sub(
                r"^(SIP/2\.0\s+)\d{3}[^\r\n]*",
                lambda match: f"{match.group(1)}{arg['code']} {arg['reason']}",
                status,
                count=1,
            )
        else:
            header_lines = _apply_one_text(header_lines, item)
    if any((next(iter(item.values())).get("hf", "").lower() == "www-authenticate")
           for item in _ops(case)):
        header_lines = _strip_challenge_keys(header_lines)
    if not separator:
        separator = newline * 2
    return newline.join([status, *header_lines]) + separator + body


def read_modparams(config_path):
    text = Path(config_path).read_text(encoding="utf-8")
    values = {key: value for key, value in _MODPARAM.findall(text)}
    return {
        "ipsec_preferred_ealg": values.get("ipsec_preferred_ealg", "null"),
        "ipsec_preferred_alg": values.get("ipsec_preferred_alg"),
    }


def _paths(repo_root):
    pcscf = Path(repo_root) / "pcscf"
    return {
        "config": pcscf / "kamailio_pcscf.cfg",
        "register": pcscf / "route" / "register.cfg",
        "snippet": pcscf / "route" / "imseption_mutate.cfg",
        "listen": pcscf / "pcscf.cfg",
    }


def _backup(repo_root, backup_dir):
    backup_dir = Path(backup_dir)
    backup_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = backup_dir / "manifest.json"
    paths = _paths(repo_root)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    if manifest.get("active"):
        return read_modparams(backup_dir / "kamailio_pcscf.cfg")
    # A completed prior run leaves an inactive manifest. Refresh it from the
    # current baseline so subsequent user edits are restored by the next run.
    for key, path in paths.items():
        manifest[key] = path.exists()
        if path.exists():
            shutil.copy2(path, backup_dir / ("kamailio_pcscf.cfg" if key == "config" else path.name))
    manifest["active"] = False
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return read_modparams(backup_dir / "kamailio_pcscf.cfg")


def _write_modparam(config, name, value):
    pattern = re.compile(rf'modparam\("ims_ipsec_pcscf", "{re.escape(name)}", "[^"]*"\)')
    matches = list(pattern.finditer(config))
    if value is None:
        return pattern.sub("", config)
    line = f'modparam("ims_ipsec_pcscf", "{name}", "{value}")'
    if matches:
        return pattern.sub(line, config, count=1)
    if name == "ipsec_preferred_alg":
        anchor = re.compile(r'modparam\("ims_ipsec_pcscf", "ipsec_preferred_ealg", "[^"]*"\)')
        match = anchor.search(config)
        if match:
            return config[:match.end()] + "\n" + line + config[match.end():]
    raise ValueError(f"could not find {name} modparam in kamailio_pcscf.cfg")


def install(case, repo_root, backup_dir, restart=True, run=subprocess.run, pcscf_container=None,
            snippet_text=None):
    """Back up once per run, install a case, and optionally restart P-CSCF."""
    if restart and not pcscf_container:
        raise ValueError("pcscf_container must come from testbed configuration when restarting")
    repo_root, backup_dir = Path(repo_root), Path(backup_dir)
    baseline = _backup(repo_root, backup_dir)
    paths = _paths(repo_root)
    paths["snippet"].parent.mkdir(parents=True, exist_ok=True)
    snippet_text = render(case) if snippet_text is None else snippet_text
    paths["snippet"].write_text(snippet_text, encoding="utf-8")
    config = paths["config"].read_text(encoding="utf-8")
    params = modparams(case, baseline)
    config = _write_modparam(config, "ipsec_preferred_ealg", params["ipsec_preferred_ealg"])
    config = _write_modparam(config, "ipsec_preferred_alg", params.get("ipsec_preferred_alg"))
    paths["config"].write_text(config, encoding="utf-8")
    manifest_path = backup_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["active"] = True
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    if restart:
        run(["docker", "restart", "-t", "1", pcscf_container], check=True, capture_output=True, text=True)
    fingerprint_value = hashlib.sha256((snippet_text + json.dumps(params, sort_keys=True)).encode()).hexdigest()
    return {"snippet": paths["snippet"], "snippet_text": snippet_text, "modparams": params, "fingerprint": fingerprint_value}


def listen_ports(repo_root):
    """Ports of the plain SIP `listen` lines in pcscf.cfg."""
    text = _paths(repo_root)["listen"].read_text(encoding="utf-8")
    return {int(port) for port in re.findall(r"^listen=(?:udp|tcp):\S+:(\d+)\s*$", text, re.MULTILINE)}


def listen_also(repo_root, backup_dir, ports):
    """Make the P-CSCF also listen on `ports` until restore(); return the ports added.

    Some carrier profiles send the REGISTER to another port than 5060 (KT_KR uses 5080). Each
    5060 `listen` line of pcscf.cfg is repeated for the extra port; the container reads the
    file when it (re)starts.
    """
    repo_root, backup_dir = Path(repo_root), Path(backup_dir)
    _backup(repo_root, backup_dir)
    path = _paths(repo_root)["listen"]
    lines = path.read_text(encoding="utf-8").splitlines()
    base = [line for line in lines if re.fullmatch(r"listen=(udp|tcp):\S+:5060", line.strip())]
    added = []
    for port in ports:
        extra = [line.strip()[:-len("5060")] + str(int(port)) for line in base]
        extra = [line for line in extra if line not in lines]
        if extra:
            lines.extend(extra)
            added.append(int(port))
    if added:
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        manifest_path = backup_dir / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["active"] = True
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return added


def restore(repo_root, backup_dir, restart=True, run=subprocess.run, pcscf_container=None):
    """Restore the exact pre-install files and the tracked baseline include."""
    if restart and not pcscf_container:
        raise ValueError("pcscf_container must come from testbed configuration when restarting")
    repo_root, backup_dir = Path(repo_root), Path(backup_dir)
    manifest_path = backup_dir / "manifest.json"
    if not manifest_path.exists():
        return False
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for key, path in _paths(repo_root).items():
        backup = backup_dir / ("kamailio_pcscf.cfg" if key == "config" else path.name)
        if key not in manifest and key != "snippet":
            continue  # a backup taken before this file was tracked: leave the file alone
        if key == "snippet":
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(BASELINE, encoding="utf-8")
        elif manifest.get(key):
            shutil.copy2(backup, path)
        elif path.exists():
            path.unlink()
    manifest["active"] = False
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    if restart:
        if not pcscf_container:
            raise ValueError("pcscf_container must come from testbed configuration when restarting")
        run(["docker", "restart", "-t", "1", pcscf_container], check=True, capture_output=True, text=True)
    return True
