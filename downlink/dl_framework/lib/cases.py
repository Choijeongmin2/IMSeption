"""Case loading, expansion, and linting for IMSeption YAML files."""

import re
import string
import unicodedata
from pathlib import Path

import yaml

from . import oracle


# The oracle reads the same vocabulary to tell a weaker algorithm from one no UE implements.
SA_EALG = {None} | oracle.SA_EALG
SA_ALG = oracle.SA_ALG
OPS = {"set", "remove", "add", "param", "subst", "status"}
FLOW = {"skip_challenge_reply_200", "no_reply", "send_message"}
CASE_KEYS = {"id", "description", "target", "when", "sa", "headers", "flow", "reset"}


def _lint_case(case, number, seen):
    errors = []
    if not isinstance(case, dict):
        return [f"case {number}: expected mapping"]
    cid = case.get("id", f"case {number}")
    for key in case.keys() - CASE_KEYS:
        errors.append(f"{cid}: unknown key {key}")
    if not isinstance(case.get("id"), str) or not re.fullmatch(r"[A-Za-z0-9_-]+", case["id"]):
        errors.append(f"case {number}: invalid id")
    elif case["id"] in seen:
        errors.append(f"case {number}: duplicate id {case['id']}")
    else:
        seen.add(case["id"])
    if case.get("description") is not None and not isinstance(case["description"], str):
        errors.append(f"{cid}: description must be text")
    target = str(case.get("target", "401"))
    if target not in {"401", "200", "MESSAGE"}:
        errors.append(f"{cid}: invalid target")
    reset = case.get("reset", "airplane")
    if not isinstance(reset, str) or reset not in {"airplane", "mme_detach", "cancel_location", "none"}:
        errors.append(f"{cid}: invalid reset")

    when = case.get("when", {}) or {}
    if not isinstance(when, dict) or set(when) - {"attempt", "has_header"}:
        errors.append(f"{cid}: invalid when")
    else:
        attempt = when.get("attempt", 1)
        if attempt not in (1, 2, "any"):
            errors.append(f"{cid}: when.attempt must be 1, 2, or any")
        if "has_header" in when and (
            not isinstance(when["has_header"], str)
            or not re.fullmatch(r"[A-Za-z0-9-]+", when["has_header"])
        ):
            errors.append(f"{cid}: when.has_header must be a valid header name")

    sa = case.get("sa", {}) or {}
    if not isinstance(sa, dict) or set(sa) - {"preferred_ealg", "preferred_alg"}:
        errors.append(f"{cid}: invalid sa keys")
    else:
        ealg = sa.get("preferred_ealg", "null")
        if not (ealg is None or isinstance(ealg, str) and ealg in SA_EALG):
            errors.append(f"{cid}: invalid preferred_ealg")
        alg = sa.get("preferred_alg", "hmac-sha-1-96")
        if not (isinstance(alg, str) and alg in SA_ALG):
            errors.append(f"{cid}: invalid preferred_alg")

    headers = case.get("headers", []) or []
    if not isinstance(headers, list):
        errors.append(f"{cid}: headers must be a list")
        headers = []
    status_present = False
    for item in headers:
        if not isinstance(item, dict) or len(item) != 1 or next(iter(item), None) not in OPS:
            errors.append(f"{cid}: invalid header operation")
            continue
        op, arg = next(iter(item.items()))
        if not isinstance(arg, dict):
            errors.append(f"{cid}: {op} arguments must be a mapping")
            continue
        expected = {
            "set": {"hf", "value"}, "add": {"hf", "value"}, "remove": {"hf"},
            "param": {"hf", "name", "value"}, "subst": {"hf", "re", "to"},
            "status": {"code", "reason"},
        }[op]
        required = expected
        if set(arg) - expected or required - set(arg):
            errors.append(f"{cid}: invalid {op} arguments")
        if op == "status":
            status_present = True
            if target not in {"401", "200"}:
                errors.append(f"{cid}: status is only valid for target 401 or 200")
            if not isinstance(arg.get("code"), int) or not 100 <= arg.get("code", 0) <= 699:
                errors.append(f"{cid}: status code must be an integer from 100 to 699")
            if not isinstance(arg.get("reason"), str) or not arg.get("reason", "").strip():
                errors.append(f"{cid}: status reason must be text")
            elif _has_control(arg["reason"]):
                errors.append(f"{cid}: status reason cannot contain control characters")
            elif "$" in arg["reason"]:
                errors.append(f"{cid}: status reason cannot contain '$'")
            if isinstance(arg.get("code"), int):
                code = arg["code"]
                if target == "401" and not 400 <= code < 500:
                    errors.append(f"{cid}: status on target 401 must stay in the 4xx class")
                if target == "200" and not 200 <= code < 300:
                    errors.append(f"{cid}: status on target 200 must stay in the 2xx class")
        elif not isinstance(arg.get("hf"), str) or not re.fullmatch(r"[A-Za-z0-9-]+", arg.get("hf", "")):
            errors.append(f"{cid}: invalid header name in {op}")
        if op in {"set", "add"} and not isinstance(arg.get("value"), str):
            errors.append(f"{cid}: {op}.value must be text")
        elif op in {"set", "add"}:
            if not arg["value"]:
                errors.append(f"{cid}: {op}.value cannot be empty")
            errors.extend(_lint_literal(arg["value"], f"{cid}: {op}.value"))
        if op == "param":
            if not isinstance(arg.get("name"), str) or not re.fullmatch(r"[A-Za-z0-9_-]+", arg.get("name", "")):
                errors.append(f"{cid}: invalid parameter name")
            if arg.get("value") is not None and not isinstance(arg.get("value"), str):
                errors.append(f"{cid}: param.value must be text or null")
            elif isinstance(arg.get("value"), str):
                errors.extend(_lint_literal(arg["value"], f"{cid}: param.value"))
            if arg.get("value") == "random" and (not isinstance(arg.get("name"), str) or arg["name"].lower() != "nonce"):
                errors.append(f"{cid}: random is only valid for the nonce parameter")
        if op == "subst" and any(not isinstance(arg.get(k), str) for k in ("re", "to")):
            errors.append(f"{cid}: subst re and to must be text")
        elif op == "subst":
            pattern = arg["re"].replace(r"\/", "/")
            if _has_control(arg["re"]):
                errors.append(f"{cid}: subst.re cannot contain control characters")
            if "{" in pattern or "}" in pattern:
                errors.append(f"{cid}: subst.re cannot contain '{{' or '}}'")
            errors.extend(_lint_literal(arg["to"], f"{cid}: subst.to"))
            if "(?" in pattern:
                errors.append(f"{cid}: subst.re must use POSIX ERE, not '(?' extensions")
            if re.search(r"(?<!\\)(?:\*|\+|\?|\{[0-9]+(?:,[0-9]*)?\})\?", pattern):
                errors.append(f"{cid}: subst.re cannot use non-greedy quantifiers")
            if any(char not in string.punctuation for _, char in _backslash_escapes(pattern)):
                errors.append(f"{cid}: subst.re only permits backslash escapes of punctuation")
            try:
                re.sub(pattern, arg["to"].replace(r"\/", "/"), "")
            except re.error as exc:
                errors.append(f"{cid}: invalid subst expression: {exc}")

    flow = case.get("flow", []) or []
    if not isinstance(flow, list):
        errors.append(f"{cid}: flow must be a list")
        flow = []
    flow_names = []
    for item in flow:
        if isinstance(item, str) and item in {"skip_challenge_reply_200", "no_reply"}:
            flow_names.append(item)
        elif isinstance(item, dict) and set(item) == {"send_message"} and isinstance(item["send_message"], dict):
            arg = item["send_message"]
            allowed = {"from", "to", "protected", "body", "delay_s"}
            if set(arg) - allowed or not {"from", "to", "protected", "body"} <= set(arg):
                errors.append(f"{cid}: invalid send_message arguments")
            else:
                if str(arg["from"]) not in {"5060", "port-c"} or str(arg["to"]) not in {"5060", "port-c", "port-s"}:
                    errors.append(f"{cid}: invalid send_message port")
                if not isinstance(arg["protected"], bool) or not isinstance(arg["body"], str):
                    errors.append(f"{cid}: send_message protected/body have invalid type")
                if "delay_s" in arg and (not isinstance(arg["delay_s"], (int, float)) or arg["delay_s"] < 0):
                    errors.append(f"{cid}: send_message delay_s must be non-negative")
            flow_names.append("send_message")
        else:
            errors.append(f"{cid}: invalid flow primitive")
    if status_present and any(x in flow_names for x in ("skip_challenge_reply_200", "no_reply")):
        errors.append(f"{cid}: status conflicts with skip_challenge_reply_200/no_reply")
    if "skip_challenge_reply_200" in flow_names and "no_reply" in flow_names:
        errors.append(f"{cid}: skip_challenge_reply_200 and no_reply conflict")
    if "no_reply" in flow_names and (target != "401" or headers):
        errors.append(f"{cid}: no_reply is only valid on an unmodified target 401")
    if target == "MESSAGE" and headers and "send_message" not in flow_names:
        errors.append(f"{cid}: target MESSAGE header operations require flow.send_message")
    if target == "MESSAGE" and headers and any(
        isinstance(item, dict) and isinstance(item.get("send_message"), dict) and item["send_message"].get("protected")
        for item in flow
    ):
        errors.append(f"{cid}: target MESSAGE header operations require an unprotected raw UDP send_message")
    return errors


def _has_unescaped_slash(value):
    for index, char in enumerate(value):
        if char != "/":
            continue
        backslashes = 0
        cursor = index - 1
        while cursor >= 0 and value[cursor] == "\\":
            backslashes += 1
            cursor -= 1
        if backslashes % 2 == 0:
            return True
    return False


def _has_control(value):
    return any(unicodedata.category(char) == "Cc" for char in value)


def _lint_literal(value, label):
    errors = []
    if any(char in value for char in "{}$"):
        errors.append(f"{label} cannot contain '{{', '}}', or '$'")
    if _has_unescaped_slash(value):
        errors.append(f"{label} contains an unescaped '/'")
    if _has_control(value):
        errors.append(f"{label} cannot contain control characters")
    return errors


def _backslash_escapes(value):
    index = 0
    while index < len(value) - 1:
        if value[index] == "\\":
            yield index, value[index + 1]
            index += 2
        else:
            index += 1


def load_cases(path):
    path = Path(path)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        return [], [f"{path}: {exc}"]
    if not isinstance(data, dict):
        return [], [f"{path}: document must be a mapping"]
    if "id" in data:
        cases = [data]
        top_errors = []
    else:
        top_errors = [f"{path}: unknown top-level key {key}" for key in data.keys() - {"suite", "cases"}]
        if "cases" not in data or not isinstance(data.get("cases"), list):
            return [], top_errors + [f"{path}: expected a case or suite with a cases list"]
        if not isinstance(data.get("suite", "custom"), str):
            top_errors.append(f"{path}: suite must be text")
        cases = data["cases"]
    errors = list(top_errors)
    seen = set()
    for number, case in enumerate(cases, 1):
        errors.extend(_lint_case(case, number, seen))
    return cases, errors


def load_suite(path):
    cases, errors = load_cases(path)
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) if not errors else {}
    name = data.get("suite", Path(path).stem) if isinstance(data, dict) else Path(path).stem
    return name, cases, errors
