"""Run-directory report files and aggregate output schema."""

import shutil
import sys
import csv
import json
from datetime import datetime
from pathlib import Path


def write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=False, default=str) + "\n", encoding="utf-8")


def append_csv(path, row):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    exists = path.exists()
    fields = list(row)
    with path.open("a", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields, extrasaction="ignore")
        if not exists:
            writer.writeheader()
        writer.writerow(row)


ECHO = True  # mirror every event line to the terminal
# Terminal prefix and ANSI colour per marker; the events.log file keeps the bare marker.
_ECHO_STYLE = {"!": ("WARNING: ", ""), "x": ("MISMATCH: ", "1;31"), "=": ("", "1;32")}


def event(path, message, marker="*"):
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as file:
        file.write(f"[{stamp}] [{marker}] {message}\n")
    if ECHO:
        prefix, colour = _ECHO_STYLE.get(marker, ("", ""))
        text = f"{prefix}{message}"
        if colour and sys.stdout.isatty():
            text = f"\033[{colour}m{text}\033[0m"
        print(f"[{stamp[11:]}] {text}", flush=True)


def make_all_cases(ue, mode, imsi, total_cases, default_values=None, device_provenance=None):
    defaults = default_values or {}
    return {
        "updated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "UE": ue,
        "mode": mode,
        "imsi": imsi,
        "total_cases": total_cases,
        "executed_cases": 0,
        "UE_default_ealg": defaults.get("ealg", []),
        "UE_default_alg": defaults.get("alg", []),
        "UE_default_auth_algo": defaults.get("auth_algo"),
        "device_provenance": dict(device_provenance or {}),
        "cases": [],
    }


def add_case(all_cases, case_id, pcap, tested_parameter, facts, classification, test_case_id):
    all_cases["cases"].append({
        "tc_id": test_case_id,
        "case_id": case_id,
        "pcap": str(pcap),
        "tested_parameter": tested_parameter,
        "analysis_status": facts,
        "classification": classification,
    })
    all_cases["executed_cases"] = len(all_cases["cases"])
    all_cases["updated_at"] = datetime.now().astimezone().isoformat(timespec="seconds")


def final_result(ue, mode, all_cases):
    facts_by_case = {}
    vulnerable_cases, weak_cases = set(), set()
    vulnerable_values, weak_values = set(), set()
    ealgs, algs, auth_algos = set(), set(), set()
    for item in all_cases.get("cases", []):
        cid = item["case_id"]
        facts = item["analysis_status"]
        facts_by_case.setdefault(cid, []).append(facts)
        if item.get("classification") == "vulnerable":
            vulnerable_cases.add(cid)
            target = vulnerable_values
        elif item.get("classification") == "weak":
            weak_cases.add(cid)
            target = weak_values
        else:
            target = None
        if target is not None:
            for key in ("selected_ealg", "selected_alg", "xfrm_ealg", "xfrm_alg",
                        "auth_algo_in_2nd_register", "first_register_final_response", "message_response_code"):
                value = facts.get(key)
                if value not in (None, "", [], {}):
                    target.add(f"{key}={value}")
        for value, target in ((facts.get("ealg_in_2nd_register"), ealgs), (facts.get("alg_in_2nd_register"), algs),
                              (facts.get("auth_algo_in_2nd_register"), auth_algos)):
            if value:
                target.add(value)

    def summary(cases, values):
        return {"observed": bool(cases), "values": sorted(values), "cases": sorted(cases)}

    return {
        "UE": ue,
        "mode": mode,
        "vulnerable_case": summary(vulnerable_cases, vulnerable_values),
        "weak_case": summary(weak_cases, weak_values),
        "observed_from_2nd_register": {
            "ealg_values": sorted(ealgs), "alg_values": sorted(algs), "auth_algo_values": sorted(auth_algos),
        },
        "facts_by_case": facts_by_case,
    }


# Oracle label -> result folder, named as the paper names the four outcomes.
RESULT_FOLDERS = {"vulnerable": "vulnerability", "weak": "policy_weakness", "safe": "safe",
                  "inconclusive": "inconclusive"}
_EVIDENCE_DIRS = ("cases", "pcap", "device_log", "pcscf_log", "enb_log", "xfrm")


def sort_results(run_dir, all_cases):
    """Rebuild `result/<outcome>/<tc_id>_<case_id>/`: each case's evidence, linked under the
    outcome the oracle gave it. The files stay where the run wrote them."""
    run_dir = Path(run_dir)
    root = run_dir / "result"
    shutil.rmtree(root, ignore_errors=True)
    for folder in RESULT_FOLDERS.values():
        (root / folder).mkdir(parents=True, exist_ok=True)
    for item in all_cases.get("cases", []):
        folder = RESULT_FOLDERS.get(item.get("classification"))
        tc_id = item.get("tc_id")
        if not folder or not tc_id:
            continue
        target = root / folder / f"{tc_id}_{item['case_id']}"
        target.mkdir(parents=True, exist_ok=True)
        for name in _EVIDENCE_DIRS:
            for path in sorted((run_dir / name).glob(f"{tc_id}[._]*")):
                link = target / path.name
                if not link.exists():
                    link.symlink_to(Path("..", "..", "..", name, path.name))
