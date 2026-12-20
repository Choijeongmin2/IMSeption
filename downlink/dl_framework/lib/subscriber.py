"""Open5GS Mongo and PyHSS subscriber provisioning/removal subprocesses."""

import json
import re
import subprocess

from .plmn import values


DEFAULT_PCC_RULES = [
    {"flow": [], "qos": {"index": 1, "arp": {"priority_level": 2, "pre_emption_capability": 2, "pre_emption_vulnerability": 2},
                            "mbr": {"downlink": {"value": 128, "unit": 1}, "uplink": {"value": 128, "unit": 1}},
                            "gbr": {"downlink": {"value": 128, "unit": 1}, "uplink": {"value": 128, "unit": 1}}}},
    {"flow": [], "qos": {"index": 2, "arp": {"priority_level": 4, "pre_emption_capability": 2, "pre_emption_vulnerability": 2},
                            "mbr": {"downlink": {"value": 128, "unit": 1}, "uplink": {"value": 128, "unit": 1}},
                            "gbr": {"downlink": {"value": 128, "unit": 1}, "uplink": {"value": 128, "unit": 1}}}},
]


def _check_imsi(imsi):
    if not re.fullmatch(r"\d{5,16}", str(imsi)):
        raise ValueError("IMSI must contain only digits")


def run_command(args, run=None, **kwargs):
    return (run or subprocess.run)(args, check=True, text=True, capture_output=True, **kwargs)


def mongo_eval(js, run=None, *, container):
    return run_command(["docker", "exec", container, "mongosh", "open5gs", "--quiet", "--eval", js], run=run)


def ims_session_type(imsi, run=None, *, mongo_container):
    """Session type of the subscriber's `ims` DNN (1 IPv4, 2 IPv6, 3 IPv4v6), or None when unknown."""
    js = (f"var s=db.subscribers.findOne({{imsi:{json.dumps(imsi)}}});"
          "print(s?((s.slice[0].session.filter(x=>x.name=='ims')[0]||{}).type||''):'')")
    value = mongo_eval(js, run=run, container=mongo_container).stdout.strip()
    return int(value) if value.isdigit() else None


def set_ims_session_type(imsi, session_type, run=None, *, mongo_container):
    js = (f"db.subscribers.updateOne({{imsi:{json.dumps(imsi)}}},"
          f"{{$set:{{'slice.0.session.$[s].type':{int(session_type)}}}}},{{arrayFilters:[{{'s.name':'ims'}}]}})")
    mongo_eval(js, run=run, container=mongo_container)
    if ims_session_type(imsi, run=run, mongo_container=mongo_container) != int(session_type):
        raise RuntimeError("IMS session type read-back mismatch")


def set_cancel_location(imsi, value, run=None, *, mongo_container):
    """Set Open5GS' change-stream-triggered Cancel Location request flag."""
    _check_imsi(imsi)
    if not isinstance(value, bool):
        raise ValueError("request_cancel_location must be boolean")
    js = (
        f"const result=db.subscribers.updateOne({{imsi:{json.dumps(imsi)}}}, "
        f"{{$set:{{request_cancel_location:{str(value).lower()}}}}}); "
        "if(result.matchedCount !== 1) throw new Error('subscriber not found'); "
        "print(JSON.stringify({matchedCount:result.matchedCount,modifiedCount:result.modifiedCount}));"
    )
    return mongo_eval(js, run=run, container=mongo_container)


def mysql_query(sql, run=None, *, container):
    return run_command(["docker", "exec", container, "sh", "-lc", f"mysql -N -uroot -D ims_hss_db -e {json.dumps(sql)}"], run=run)


def remove(imsi, repo_root=None, run=None, *, mongo_container, mysql_container):
    _check_imsi(imsi)
    mongo = mongo_eval(f"JSON.stringify(db.subscribers.deleteMany({{imsi:{json.dumps(imsi)}}}))", run=run, container=mongo_container)
    mongo_readback = mongo_eval(f"JSON.stringify(db.subscribers.findOne({{imsi:{json.dumps(imsi)}}}))", run=run, container=mongo_container)
    if mongo_readback.stdout.strip() not in {"null", "undefined"}:
        raise RuntimeError(f"Open5GS subscriber removal read-back failed: {mongo_readback.stdout}")
    sql = (f"DELETE FROM ims_subscriber WHERE imsi='{imsi}'; "
           f"DELETE FROM subscriber WHERE imsi='{imsi}'; "
           f"DELETE FROM auc WHERE imsi='{imsi}';")
    mysql_query(sql, run=run, container=mysql_container)
    counts = mysql_query(
        f"SELECT 'subscriber', COUNT(*) FROM subscriber WHERE imsi='{imsi}'; "
        f"SELECT 'ims_subscriber', COUNT(*) FROM ims_subscriber WHERE imsi='{imsi}'; "
        f"SELECT 'auc', COUNT(*) FROM auc WHERE imsi='{imsi}';", run=run, container=mysql_container)
    remaining = [line.split() for line in counts.stdout.splitlines() if line.strip()]
    if {row[0] for row in remaining if len(row) >= 2} != {"subscriber", "ims_subscriber", "auc"} or any(row[-1] != "0" for row in remaining):
        raise RuntimeError(f"subscriber removal read-back failed: {counts.stdout}")
    return {"mongo": mongo.stdout.strip(), "mongo_readback": mongo_readback.stdout.strip(), "mysql_counts": counts.stdout.strip()}


def _curl(method, url, data=None, run=None, allow_missing=False):
    cmd = ["curl", "-fsS", "-X", method, url]
    if data is not None:
        cmd += ["-H", "Content-Type: application/json", "-d", json.dumps(data, separators=(",", ":"))]
    try:
        result = run_command(cmd, run=run)
    except subprocess.CalledProcessError:
        if allow_missing:
            return {}
        raise
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"PyHSS returned invalid JSON for {url}: {result.stdout}") from exc


def _first_item(payload, predicate):
    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict) and isinstance(payload.get("items"), list):
        items = payload["items"]
    elif isinstance(payload, dict) and isinstance(payload.get("data"), list):
        items = payload["data"]
    else:
        items = [payload]
    return next((item for item in items if isinstance(item, dict) and predicate(item)), None)


def _id(payload, keys):
    if isinstance(payload, dict):
        for key in keys:
            if payload.get(key) not in (None, ""):
                return payload[key]
    return None


def _numeric_id(value):
    return int(value) if isinstance(value, (int, str)) and re.fullmatch(r"\d+", str(value)) else value


def _open5gs_document(imsi, msisdn, ki, opc, amf, imeisv, mme_host, mme_realm, ims_ipv6=False, ran="lte",
                      ims_type=None):
    return {
        "schema_version": 1, "imsi": imsi, "msisdn": [msisdn], "imeisv": imeisv,
        "mme_host": mme_host, "mme_realm": mme_realm, "purge_flag": False,
        "security": {"k": ki, "op": None, "opc": opc, "amf": amf, "sqn": "992"},
        "ambr": {"downlink": {"value": 1, "unit": 3}, "uplink": {"value": 1, "unit": 3}},
        "slice": [{"sst": 1, "default_indicator": True, "session": [
            {"name": "internet", "type": 1, "qos": {"index": 9, "arp": {"priority_level": 8, "pre_emption_capability": 1, "pre_emption_vulnerability": 1}},
             "ambr": {"downlink": {"value": 1, "unit": 3}, "uplink": {"value": 1, "unit": 3}}, "pcc_rule": DEFAULT_PCC_RULES},
            # PDN type 3 is IPv4v6: the MME then grants whichever family the UE asks for. Some carrier
            # profiles make the UE ask for IPv6 only, which an IPv4-only subscription rejects outright.
            # The SA profile's gNB (srsRAN Project) rejects an IPv4v6 PDU session, so the SA subscription is
            # single-stack (IPv6 when opted in): sanity switches it to what the UE asks for (`ims_type`).
            {"name": "ims", "type": ims_type or ((2 if ran == "nr" else 3) if ims_ipv6 else 1), "qos": {"index": 5, "arp": {"priority_level": 1, "pre_emption_capability": 1, "pre_emption_vulnerability": 1}},
             "ambr": {"downlink": {"value": 3850, "unit": 1}, "uplink": {"value": 1530, "unit": 1}}, "pcc_rule": DEFAULT_PCC_RULES},
        ]}],
        "access_restriction_data": 32, "network_access_mode": 0, "subscriber_status": 0,
        "operator_determined_barring": 0, "subscribed_rau_tau_timer": 12,
    }


def provision(imsi, repo_root=None, *, plmn=None, ki=None, opc=None, amf="8000", imeisv="", msisdn=None,
              pyhss_api="http://127.0.0.1:8080", run=None, mongo_container, ims_ipv6=False, ran="lte",
              ims_type=None):
    _check_imsi(imsi)
    if not all((ki, opc, amf)):
        raise ValueError("KI, OPC and AMF are required for provisioning")
    for name, key in (("KI", ki), ("OPC", opc)):
        if not re.fullmatch(r"[0-9a-fA-F]{32}", str(key)):
            raise ValueError(f"{name} must be 32 hexadecimal characters")
    msisdn = msisdn or imsi[-5:]
    plmn = plmn or imsi[:5]
    derived = values(plmn, imsi)
    realm, scscf_host = derived["realm"], f"scscf.{derived['realm']}"

    document = _open5gs_document(imsi, msisdn, ki, opc, amf, imeisv, derived["mme_host"], derived["epc_realm"],
                                 ims_ipv6=ims_ipv6, ran=ran, ims_type=ims_type)
    serialized = json.dumps(document, separators=(",", ":"))
    mongo_document = serialized.replace('"sqn":"992"', '"sqn":NumberLong("992")')
    mongo_js = (
        f"db.subscribers.replaceOne({{imsi:{json.dumps(imsi)}}}, "
        f"{mongo_document}, {{upsert:true}})"
    )
    mongo_eval(mongo_js, run=run, container=mongo_container)
    readback = mongo_eval(f"JSON.stringify(db.subscribers.findOne({{imsi:{json.dumps(imsi)}}}))", run=run, container=mongo_container)
    try:
        stored = json.loads(readback.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Open5GS Mongo read-back was not JSON: {readback.stdout}") from exc
    if not stored or stored.get("imsi") != imsi or stored.get("security", {}).get("k") != ki:
        raise RuntimeError("Open5GS subscriber read-back mismatch")

    def get(path, allow_missing=False):
        return _curl("GET", f"{pyhss_api}{path}", run=run, allow_missing=allow_missing)

    apns = get("/apn/list")
    internet = _first_item(apns, lambda item: item.get("apn") == "internet")
    ims = _first_item(apns, lambda item: item.get("apn") == "ims")
    internet_id = _id(internet, ("apn_id", "id"))
    ims_id = _id(ims, ("apn_id", "id"))
    if internet_id is None:
        _curl("PUT", f"{pyhss_api}/apn/", {"apn": "internet", "apn_ambr_dl": 0, "apn_ambr_ul": 0}, run=run)
        apns = get("/apn/list")
        internet_id = _id(_first_item(apns, lambda item: item.get("apn") == "internet"), ("apn_id", "id"))
    if ims_id is None:
        _curl("PUT", f"{pyhss_api}/apn/", {"apn": "ims", "apn_ambr_dl": 0, "apn_ambr_ul": 0}, run=run)
        apns = get("/apn/list")
        ims_id = _id(_first_item(apns, lambda item: item.get("apn") == "ims"), ("apn_id", "id"))
    if internet_id is None or ims_id is None:
        raise RuntimeError("PyHSS APN lookup failed")
    internet_id, ims_id = _numeric_id(internet_id), _numeric_id(ims_id)

    auc = get(f"/auc/imsi/{imsi}", allow_missing=True)
    auc_id = _id(auc, ("auc_id", "id"))
    if auc_id is None:
        auc = _curl("PUT", f"{pyhss_api}/auc/", {"imsi": imsi, "ki": ki, "opc": opc, "amf": amf, "sqn": 0}, run=run)
        auc_id = _id(auc, ("auc_id", "id")) or _id(get(f"/auc/imsi/{imsi}", allow_missing=True), ("auc_id", "id"))
    else:
        _curl("PATCH", f"{pyhss_api}/auc/{auc_id}",
              {"imsi": imsi, "ki": ki, "opc": opc, "amf": amf, "sqn": 0}, run=run)
    if auc_id is None:
        raise RuntimeError("PyHSS AUC lookup failed")
    auc_id = _numeric_id(auc_id)

    subscriber = get(f"/subscriber/imsi/{imsi}", allow_missing=True)
    subscriber_id = _id(subscriber, ("subscriber_id", "id"))
    if subscriber_id is None:
        _curl("PUT", f"{pyhss_api}/subscriber/", {
            "imsi": imsi, "enabled": True, "auc_id": auc_id, "default_apn": internet_id,
            "apn_list": f"{internet_id},{ims_id}", "msisdn": msisdn,
        }, run=run)

    ims_subscriber = get(f"/ims_subscriber/ims_subscriber_imsi/{imsi}", allow_missing=True)
    ims_subscriber_id = _id(ims_subscriber, ("ims_subscriber_id", "id"))
    if ims_subscriber_id is None:
        _curl("PUT", f"{pyhss_api}/ims_subscriber/", {
            "imsi": imsi, "msisdn": msisdn, "sh_profile": "string", "msisdn_list": f"[{msisdn}]",
            "scscf": derived["scscf"], "scscf_realm": realm, "scscf_peer": scscf_host,
            "ifc_path": "default_ifc.xml",
        }, run=run)
    verify = {
        "auc": _id(get(f"/auc/imsi/{imsi}"), ("auc_id", "id")),
        "subscriber": _id(get(f"/subscriber/imsi/{imsi}"), ("subscriber_id", "id")),
        "ims_subscriber": _id(get(f"/ims_subscriber/ims_subscriber_imsi/{imsi}"), ("ims_subscriber_id", "id")),
    }
    if any(value is None for value in verify.values()):
        raise RuntimeError(f"PyHSS subscriber read-back failed: {verify}")
    return {"imsi": imsi, "msisdn": msisdn, "realm": realm, "scscf": derived["scscf"],
            "mme_host": derived["mme_host"], "mongo": stored, "pyhss": verify}
